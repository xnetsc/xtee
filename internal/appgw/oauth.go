package appgw

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// defaultJWKSRefetchInterval is the minimum time between two JWKS
// fetches for the same provider, applied on cache misses. It damps
// fetch amplification: a stream of tokens with invented key ids
// must not turn into a stream of fetches against the provider.
const defaultJWKSRefetchInterval = 5 * time.Second

// OAuthVerifier verifies Google and Apple identity tokens (JWTs
// signed with RS256) against the providers' published JWKS, checking
// issuer, audience, and expiry. The verified subject is the user id.
// It also verifies the demo deployment's own OAuth provider
// (provider name "demo"): that provider is not a public service,
// so its issuer, audiences and JWKS URL are configuration, set
// from the deployment's DemoIssuer, DemoClientIDs and
// DemoJWKSURL fields; an unconfigured demo provider verifies
// nothing.
type OAuthVerifier struct {
	GoogleClientIDs []string
	AppleClientIDs  []string
	GoogleJWKSURL   string
	AppleJWKSURL    string
	DemoClientIDs   []string
	DemoJWKSURL     string
	DemoIssuer      string
	HTTP            *http.Client
	// JWKSRefetchInterval is the minimum interval between JWKS
	// fetches per provider on cache misses. Zero (or negative)
	// selects defaultJWKSRefetchInterval.
	JWKSRefetchInterval time.Duration
	// Now supplies the current time for the token expiry check:
	// the host wires it to the coordinated clock, so token expiry
	// is judged on coordinated time. When nil, time.Now is used.
	Now func() time.Time

	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey // by provider/kid
	lastFetch map[string]time.Time      // by provider
}

func NewOAuthVerifier(googleIDs, appleIDs []string) *OAuthVerifier {
	return &OAuthVerifier{
		GoogleClientIDs: googleIDs,
		AppleClientIDs:  appleIDs,
		GoogleJWKSURL:   "https://www.googleapis.com/oauth2/v3/certs",
		AppleJWKSURL:    "https://appleid.apple.com/auth/keys",
		HTTP:            &http.Client{Timeout: 10 * time.Second},
		keys:            make(map[string]*rsa.PublicKey),
		lastFetch:       make(map[string]time.Time),
	}
}

// now returns the verifier's current time: Now when set, the
// system wall clock otherwise.
func (v *OAuthVerifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

type jwtClaims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud"`
	Expiry   int64  `json:"exp"`
	Nonce    string `json:"nonce"`
}

func b64urlDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

// Verify checks an identity token from the named provider ("google",
// "apple" or "demo") and returns the user id (the token subject) and the
// token's nonce claim. The nonce is how the client's key-negotiation
// public key participates in the OAuth flow: the client places the
// SHA-256 hash of its combined (X25519MLKEM768) encapsulation key
// in the nonce when it starts the flow, the provider signs it into
// the token, and the caller of Verify (the /auth handler) checks
// the submitted key against it. Verify returns the nonce as found,
// possibly empty; requiring its presence is the handler's decision.
func (v *OAuthVerifier) Verify(ctx context.Context, provider, token string) (string, string, error) {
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
	case "demo":
		if v.DemoIssuer == "" || v.DemoJWKSURL == "" {
			return "", "", fmt.Errorf("the demo provider is not configured for this deployment")
		}
		issuers = []string{v.DemoIssuer}
		audiences = v.DemoClientIDs
		jwksURL = v.DemoJWKSURL
	default:
		return "", "", fmt.Errorf("unsupported provider %q", provider)
	}
	if len(audiences) == 0 {
		return "", "", fmt.Errorf("no client IDs configured for provider %q", provider)
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", "", fmt.Errorf("malformed token")
	}
	headerRaw, err := b64urlDecode(parts[0])
	if err != nil {
		return "", "", err
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return "", "", err
	}
	if header.Alg != "RS256" {
		return "", "", fmt.Errorf("unexpected token alg %q", header.Alg)
	}
	key, err := v.keyFor(ctx, provider, jwksURL, header.Kid)
	if err != nil {
		return "", "", err
	}
	signingInput := parts[0] + "." + parts[1]
	sig, err := b64urlDecode(parts[2])
	if err != nil {
		return "", "", err
	}
	h := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, h[:], sig); err != nil {
		return "", "", fmt.Errorf("token signature invalid: %w", err)
	}
	payloadRaw, err := b64urlDecode(parts[1])
	if err != nil {
		return "", "", err
	}
	var claims jwtClaims
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		return "", "", err
	}
	if !contains(issuers, claims.Issuer) {
		return "", "", fmt.Errorf("unexpected issuer %q", claims.Issuer)
	}
	if !contains(audiences, claims.Audience) {
		return "", "", fmt.Errorf("unexpected audience %q", claims.Audience)
	}
	if claims.Expiry <= v.now().Unix() {
		return "", "", fmt.Errorf("token expired")
	}
	if claims.Subject == "" {
		return "", "", fmt.Errorf("token has no subject")
	}
	return claims.Subject, claims.Nonce, nil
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

func (v *OAuthVerifier) refetchInterval() time.Duration {
	if v.JWKSRefetchInterval > 0 {
		return v.JWKSRefetchInterval
	}
	return defaultJWKSRefetchInterval
}

// keyFor returns the provider's public key with the given kid,
// fetching the provider's JWKS on a cache miss. Two properties of
// the cache matter:
//
//   - A refetch REPLACES the provider's cached key set with the
//     fetched set. A key the provider has removed from its JWKS
//     (for example a compromised key) stops being trusted at the
//     next refetch instead of verifying tokens for the life of
//     the process.
//   - Refetches are damped: at most one fetch per provider per
//     refetch interval. An unknown kid inside the interval is
//     rejected without fetching, so invented kids cannot amplify
//     into JWKS traffic. The cost is that a newly published key
//     can take up to one interval to be picked up.
func (v *OAuthVerifier) keyFor(ctx context.Context, provider, url, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keys == nil {
		v.keys = make(map[string]*rsa.PublicKey)
	}
	if v.lastFetch == nil {
		v.lastFetch = make(map[string]time.Time)
	}
	if k, ok := v.keys[provider+"/"+kid]; ok {
		return k, nil
	}
	if last, ok := v.lastFetch[provider]; ok && v.now().Sub(last) < v.refetchInterval() {
		return nil, fmt.Errorf("no JWKS key with kid %q", kid)
	}
	v.lastFetch[provider] = v.now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.HTTP.Do(req)
	if err != nil {
		log.Printf("appgw: fetching the JWKS for provider %s from %s (for key %q) failed: %v; authentication for this provider cannot proceed until a fetch succeeds", provider, url, kid, err)
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		log.Printf("appgw: fetching the JWKS for provider %s from %s (for key %q) answered %s; authentication for this provider cannot proceed until a fetch succeeds", provider, url, kid, resp.Status)
		return nil, fmt.Errorf("fetch JWKS: %s", resp.Status)
	}
	var set jwks
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		log.Printf("appgw: decoding the JWKS fetched for provider %s from %s failed: %v; the fetched set was not installed", provider, url, err)
		return nil, err
	}
	// The fetched set is validated before it is installed, as a
	// whole: a set carrying an invalid RSA key (an even, tiny, or
	// absurd exponent; a trivially small modulus) is not
	// installed at all — the previously installed set stays in
	// force — because a garbage-but-decodable response must not
	// silently replace the provider's real keys.
	fetched := make(map[string]*rsa.PublicKey)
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
		if len(eb) > 4 {
			log.Printf("appgw: JWKS set from %s not installed: key %q has an absurd exponent length %d", url, k.Kid, len(eb))
			return nil, fmt.Errorf("JWKS key %q has an absurd exponent", k.Kid)
		}
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		if e < 3 || e%2 == 0 {
			log.Printf("appgw: JWKS set from %s not installed: key %q has invalid exponent %d", url, k.Kid, e)
			return nil, fmt.Errorf("JWKS key %q has invalid exponent %d", k.Kid, e)
		}
		n := new(big.Int).SetBytes(nb)
		if n.BitLen() < 2048 {
			log.Printf("appgw: JWKS set from %s not installed: key %q has a trivially small modulus (%d bits)", url, k.Kid, n.BitLen())
			return nil, fmt.Errorf("JWKS key %q has a trivially small modulus", k.Kid)
		}
		fetched[provider+"/"+k.Kid] = &rsa.PublicKey{N: n, E: e}
	}
	for id := range v.keys {
		if strings.HasPrefix(id, provider+"/") {
			delete(v.keys, id)
		}
	}
	for id, k := range fetched {
		v.keys[id] = k
	}
	if k, ok := v.keys[provider+"/"+kid]; ok {
		return k, nil
	}
	return nil, fmt.Errorf("no JWKS key with kid %q", kid)
}
