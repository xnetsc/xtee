package appgw

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// OAuthVerifier verifies Google and Apple identity tokens (JWTs
// signed with RS256) against the providers' published JWKS, checking
// issuer, audience, and expiry. The verified subject is the user id.
type OAuthVerifier struct {
	GoogleClientIDs []string
	AppleClientIDs  []string
	GoogleJWKSURL   string
	AppleJWKSURL    string
	HTTP            *http.Client

	mu   sync.Mutex
	keys map[string]*rsa.PublicKey // by provider/kid
}

func NewOAuthVerifier(googleIDs, appleIDs []string) *OAuthVerifier {
	return &OAuthVerifier{
		GoogleClientIDs: googleIDs,
		AppleClientIDs:  appleIDs,
		GoogleJWKSURL:   "https://www.googleapis.com/oauth2/v3/certs",
		AppleJWKSURL:    "https://appleid.apple.com/auth/keys",
		HTTP:            &http.Client{Timeout: 10 * time.Second},
		keys:            make(map[string]*rsa.PublicKey),
	}
}

type jwtClaims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud"`
	Expiry   int64  `json:"exp"`
}

func b64urlDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

// Verify checks an identity token from the named provider ("google"
// or "apple") and returns the user id (the token subject).
func (v *OAuthVerifier) Verify(ctx context.Context, provider, token string) (string, error) {
	var issuers, audiences []string
	var jwksURL string
	switch provider {
	case "google":
		issuers = []string{"https://accounts.google.com", "accounts.google.com"}
		audiences = v.GoogleClientIDs
		jwksURL = v.GoogleJWKSURL
	case "apple":
		issuers = []string{"https://appleid.apple.com"}
		audiences = v.AppleClientIDs
		jwksURL = v.AppleJWKSURL
	default:
		return "", fmt.Errorf("unsupported provider %q", provider)
	}
	if len(audiences) == 0 {
		return "", fmt.Errorf("no client IDs configured for provider %q", provider)
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("malformed token")
	}
	headerRaw, err := b64urlDecode(parts[0])
	if err != nil {
		return "", err
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return "", err
	}
	if header.Alg != "RS256" {
		return "", fmt.Errorf("unexpected token alg %q", header.Alg)
	}
	key, err := v.keyFor(ctx, provider, jwksURL, header.Kid)
	if err != nil {
		return "", err
	}
	signingInput := parts[0] + "." + parts[1]
	sig, err := b64urlDecode(parts[2])
	if err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, h[:], sig); err != nil {
		return "", fmt.Errorf("token signature invalid: %w", err)
	}
	payloadRaw, err := b64urlDecode(parts[1])
	if err != nil {
		return "", err
	}
	var claims jwtClaims
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		return "", err
	}
	if !contains(issuers, claims.Issuer) {
		return "", fmt.Errorf("unexpected issuer %q", claims.Issuer)
	}
	if !contains(audiences, claims.Audience) {
		return "", fmt.Errorf("unexpected audience %q", claims.Audience)
	}
	if claims.Expiry <= time.Now().Unix() {
		return "", fmt.Errorf("token expired")
	}
	if claims.Subject == "" {
		return "", fmt.Errorf("token has no subject")
	}
	return claims.Subject, nil
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

type jwks struct {
	Keys []struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		N   string `json:"n"`
		E   string `json:"e"`
	} `json:"keys"`
}

func (v *OAuthVerifier) keyFor(ctx context.Context, provider, url, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.keys[provider+"/"+kid]; ok {
		return k, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("fetch JWKS: %s", resp.Status)
	}
	var set jwks
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		return nil, err
	}
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		nb, err := b64urlDecode(k.N)
		if err != nil {
			continue
		}
		eb, err := b64urlDecode(k.E)
		if err != nil {
			continue
		}
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}
		v.keys[provider+"/"+k.Kid] = pub
		if k.Kid == kid {
			return pub, nil
		}
	}
	return nil, fmt.Errorf("no JWKS key with kid %q", kid)
}
