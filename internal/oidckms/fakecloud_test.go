package oidckms

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeHosting models the static hosting at the issuer address:
// a path-to-bytes store behind an HTTP server. Verifiers in
// these tests fetch discovery and JWKS from here, never from a
// node — the same shape as production.
type fakeHosting struct {
	mu    sync.Mutex
	files map[string][]byte
	srv   *httptest.Server
}

func newFakeHosting(t *testing.T) *fakeHosting {
	h := &fakeHosting{files: map[string][]byte{}}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		body, ok := h.files[r.URL.Path]
		h.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *fakeHosting) put(path string, body []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	cp := make([]byte, len(body))
	copy(cp, body)
	h.files[path] = cp
}

// publishFromDir copies the publishable documents out of a
// node's publish directory to their issuer-address paths, as
// the deployment does.
func (h *fakeHosting) publishFromDir(t *testing.T, dir string) {
	t.Helper()
	disc, err := os.ReadFile(filepath.Join(dir, AliyunDiscoveryFile))
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := os.ReadFile(filepath.Join(dir, AliyunJWKSFile))
	if err != nil {
		t.Fatal(err)
	}
	h.put("/oidc/.well-known/openid-configuration", disc)
	h.put("/oidc/.well-known/jwks.json", jwks)
}

func (h *fakeHosting) get(t *testing.T, path string) []byte {
	t.Helper()
	resp, err := http.Get(h.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %s (%s)", path, resp.Status, body)
	}
	return body
}

// tokenVerifier models a cloud verifier (RAM's
// AssumeRoleWithOIDC, or any holder of the JWKS): it fetches
// the discovery document and the JWKS from the published
// hosting and checks a token against them and against the
// registered claims. Verification lives here, on the holder's
// side — exactly where the design puts it; the host has no
// verify function.
type tokenVerifier struct {
	hosting   *fakeHosting
	issuerURL string
	clientID  string
	subject   string
}

func (v *tokenVerifier) fetchJWKS() (*jwksDoc, error) {
	resp, err := http.Get(v.hosting.srv.URL + "/oidc/.well-known/openid-configuration")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var disc discoveryDoc
	if err := json.NewDecoder(resp.Body).Decode(&disc); err != nil {
		return nil, err
	}
	if disc.Issuer != v.issuerURL {
		return nil, fmt.Errorf("discovery issuer %q is not the registered %q", disc.Issuer, v.issuerURL)
	}
	jwksURL, err := url.Parse(disc.JWKSURI)
	if err != nil {
		return nil, err
	}
	resp2, err := http.Get(v.hosting.srv.URL + jwksURL.Path)
	if err != nil {
		return nil, err
	}
	defer resp2.Body.Close()
	var jwks jwksDoc
	if err := json.NewDecoder(resp2.Body).Decode(&jwks); err != nil {
		return nil, err
	}
	return &jwks, nil
}

// verify checks a token against the published JWKS and the
// registered claims, returning a failure reason.
func (v *tokenVerifier) verify(token string) error {
	jwks, err := v.fetchJWKS()
	if err != nil {
		return fmt.Errorf("fetch the issuer documents: %w", err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fmt.Errorf("malformed token")
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return err
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return err
	}
	if header.Alg != "RS256" {
		return fmt.Errorf("alg %q not accepted", header.Alg)
	}
	var key *jwk
	for i := range jwks.Keys {
		if jwks.Keys[i].Kid == header.Kid {
			key = &jwks.Keys[i]
			break
		}
	}
	if key == nil {
		return fmt.Errorf("kid %q not in the published JWKS", header.Kid)
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(key.N)
	if err != nil {
		return err
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(key.E)
	if err != nil {
		return err
	}
	pub := &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: int(new(big.Int).SetBytes(eBytes).Int64()),
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return fmt.Errorf("signature does not verify: %w", err)
	}
	claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return err
	}
	var claims struct {
		Iss string `json:"iss"`
		Aud string `json:"aud"`
		Sub string `json:"sub"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		return err
	}
	now := time.Now().Unix()
	if claims.Iss != v.issuerURL {
		return fmt.Errorf("iss %q is not the registered issuer", claims.Iss)
	}
	if claims.Aud != v.clientID {
		return fmt.Errorf("aud %q is not the registered client ID", claims.Aud)
	}
	if claims.Sub != v.subject {
		return fmt.Errorf("sub %q does not match the trust policy", claims.Sub)
	}
	if claims.Exp <= now {
		return fmt.Errorf("token expired")
	}
	if now-claims.Iat > 3600 {
		return fmt.Errorf("token issued longer ago than the provider's issuance limit")
	}
	return nil
}
