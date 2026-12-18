package oidckms

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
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

// verifySignature is the holder-side JWS verification over
// the published key form, one branch per key family, written
// from the JOSE forms themselves (RFC 7515, RFC 8037's EC
// encoding rules, RFC 9964's AKP form): RSASSA-PKCS1-v1_5
// with the algorithm's hash for an RSA key, ECDSA over the
// fixed-width r||s signature for an EC key, and ML-DSA over
// the signing input itself for an AKP key. An alg the key
// form does not carry, or a key form the verifier does not
// know, is a refusal, never a guess.
func verifySignature(key *jwk, alg, signingInput string, sig []byte) error {
	digestFor := func() ([]byte, crypto.Hash, error) {
		switch alg {
		case "RS256", "ES256":
			sum := sha256.Sum256([]byte(signingInput))
			return sum[:], crypto.SHA256, nil
		case "RS384", "ES384":
			sum := sha512.Sum384([]byte(signingInput))
			return sum[:], crypto.SHA384, nil
		case "RS512", "ES512":
			sum := sha512.Sum512([]byte(signingInput))
			return sum[:], crypto.SHA512, nil
		}
		return nil, 0, fmt.Errorf("alg %q has no digest here", alg)
	}
	switch key.Kty {
	case "RSA":
		if key.Alg != alg || (alg != "RS256" && alg != "RS384" && alg != "RS512") {
			return fmt.Errorf("alg %q does not belong to the RSA key form", alg)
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
		digest, hash, err := digestFor()
		if err != nil {
			return err
		}
		return rsa.VerifyPKCS1v15(pub, hash, digest, sig)
	case "EC":
		var curve elliptic.Curve
		switch key.Crv {
		case "P-256":
			curve = elliptic.P256()
			if alg != "ES256" {
				return fmt.Errorf("alg %q does not belong to a P-256 key", alg)
			}
		case "P-384":
			curve = elliptic.P384()
			if alg != "ES384" {
				return fmt.Errorf("alg %q does not belong to a P-384 key", alg)
			}
		case "P-521":
			curve = elliptic.P521()
			if alg != "ES512" {
				return fmt.Errorf("alg %q does not belong to a P-521 key", alg)
			}
		default:
			return fmt.Errorf("crv %q not accepted", key.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(key.X)
		if err != nil {
			return err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(key.Y)
		if err != nil {
			return err
		}
		pub := &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}
		size := (curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return fmt.Errorf("ECDSA signature is %d bytes, want %d", len(sig), 2*size)
		}
		r := new(big.Int).SetBytes(sig[:size])
		s := new(big.Int).SetBytes(sig[size:])
		digest, _, err := digestFor()
		if err != nil {
			return err
		}
		if !ecdsa.Verify(pub, digest, r, s) {
			return fmt.Errorf("ECDSA signature does not verify")
		}
		return nil
	case "AKP":
		if alg != "ML-DSA-65" {
			return fmt.Errorf("alg %q does not belong to the AKP key form", alg)
		}
		pubBytes, err := base64.RawURLEncoding.DecodeString(key.Pub)
		if err != nil {
			return err
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubBytes)
		if err != nil {
			return err
		}
		return mldsa.Verify(pub, []byte(signingInput), sig, nil)
	}
	return fmt.Errorf("kty %q not accepted", key.Kty)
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
	if key.Alg != header.Alg {
		return fmt.Errorf("the JWKS names alg %q for the key, the token header names %q", key.Alg, header.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return err
	}
	if err := verifySignature(key, header.Alg, parts[0]+"."+parts[1], sig); err != nil {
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
