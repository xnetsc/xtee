package appgw

import (
	"context"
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

// jwksKey is one key of a provider's downloaded set, held in
// the form the login signature menu consumes: the key's
// canonical bytes and its canonical form, exactly as a JWK
// reduces in jwkPublicKey.canonicalKey (jwtauth.go). The
// provider's own labels for the key are read at download and
// never trusted past it: what a key is, is what its bytes are.
type jwksKey struct {
	pubKey []byte
	form   string
}

// OAuthVerifier verifies identity tokens from the named
// providers ("google", "apple" and the deployment's own demo
// provider) against the providers' published JWKS, checking
// issuer, audience, and expiry. The verified subject is the
// user id.
//
// Token signatures are verified under the login signature
// menu of pubkey.go, the one menu for every login path (user
// ruling 2026-12-17: signature verification is aligned across
// OAuth and public-key login, the JWT form included): the
// token's alg together with its key's form must name a type
// of the menu, and the signature is verified by that type's
// verifier. An algorithm outside the menu is refused here
// exactly as the other paths refuse it, however good the
// signature under it would be. The menu carries the
// RSASSA-PKCS1-v1_5 algorithms (RS256 and its siblings) on
// every path alike, by the same ruling that aligned the menu
// ("要加都拉齐，不区分"): the providers sign their tokens with
// the scheme their own systems use, RS256 first among them,
// and a token correctly signed under a menu algorithm
// verifies here. The verifier never simply verifies whatever
// algorithm a token presents.
//
// The demo provider is not a public service,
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
	keys      map[string]jwksKey   // by provider/kid
	lastFetch map[string]time.Time // by provider
}

func NewOAuthVerifier(googleIDs, appleIDs []string) *OAuthVerifier {
	return &OAuthVerifier{
		GoogleClientIDs: googleIDs,
		AppleClientIDs:  appleIDs,
		GoogleJWKSURL:   "https://www.googleapis.com/oauth2/v3/certs",
		AppleJWKSURL:    "https://appleid.apple.com/auth/keys",
		HTTP:            &http.Client{Timeout: 10 * time.Second},
		keys:            make(map[string]jwksKey),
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
// "apple" or "demo") and returns the user id (the token subject), the
// token's nonce claim, and the token's full claim set. The claim set
// is the payload exactly as the provider signed it, parsed only
// after the signature has verified and the issuer, audience and
// expiry checks have passed: every claim in it is a fact the
// provider attested and this verifier checked the attestation of,
// which is what entitles the caller to retain it as the login's
// verified identity information (see SessionDetails).
//
// The nonce is how the client's key-negotiation
// public key participates in the OAuth flow: the client places the
// SHA-256 hash of its negotiation key's bytes (of whichever
// negotiation group it selected; the binding is over the key
// bytes, the same for every group) in the nonce when it starts
// the flow, the provider signs it into
// the token, and the caller of Verify (the /auth handler) checks
// the submitted key against it. Verify returns the nonce as found,
// possibly empty; requiring its presence is the handler's decision.
func (v *OAuthVerifier) Verify(ctx context.Context, provider, token string) (string, string, map[string]any, error) {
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
			return "", "", nil, fmt.Errorf("the demo provider is not configured for this deployment")
		}
		issuers = []string{v.DemoIssuer}
		audiences = v.DemoClientIDs
		jwksURL = v.DemoJWKSURL
	default:
		return "", "", nil, fmt.Errorf("unsupported provider %q", provider)
	}
	if len(audiences) == 0 {
		return "", "", nil, fmt.Errorf("no client IDs configured for provider %q", provider)
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", "", nil, fmt.Errorf("malformed token")
	}
	headerRaw, err := b64urlDecode(parts[0])
	if err != nil {
		return "", "", nil, err
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return "", "", nil, err
	}
	key, err := v.keyFor(ctx, provider, jwksURL, header.Kid)
	if err != nil {
		return "", "", nil, err
	}
	// The algorithm the token is verified under is named by
	// the token's alg together with the key's own form, and
	// must be a type of the login signature menu: an alg the
	// menu does not carry names no type and is refused,
	// whatever the signature under it.
	keyType := jwsDeclaredKeyType(header.Alg, key.form)
	if keyType == "" {
		return "", "", nil, fmt.Errorf("token alg %q with a key of form %q is not in the login signature menu", header.Alg, key.form)
	}
	signingInput := parts[0] + "." + parts[1]
	sig, err := b64urlDecode(parts[2])
	if err != nil {
		return "", "", nil, err
	}
	if err := verifyLoginTokenSignature(keyType, key.pubKey, []byte(signingInput), sig); err != nil {
		return "", "", nil, fmt.Errorf("token signature invalid: %w", err)
	}
	payloadRaw, err := b64urlDecode(parts[1])
	if err != nil {
		return "", "", nil, err
	}
	var claims jwtClaims
	if err := json.Unmarshal(payloadRaw, &claims); err != nil {
		return "", "", nil, err
	}
	if !contains(issuers, claims.Issuer) {
		return "", "", nil, fmt.Errorf("unexpected issuer %q", claims.Issuer)
	}
	if !contains(audiences, claims.Audience) {
		return "", "", nil, fmt.Errorf("unexpected audience %q", claims.Audience)
	}
	if claims.Expiry <= v.now().Unix() {
		return "", "", nil, fmt.Errorf("token expired")
	}
	if claims.Subject == "" {
		return "", "", nil, fmt.Errorf("token has no subject")
	}
	// The full claim set, parsed from the same signature-verified
	// payload the checks above judged: nothing enters it that the
	// provider did not sign.
	var claimSet map[string]any
	if err := json.Unmarshal(payloadRaw, &claimSet); err != nil {
		return "", "", nil, err
	}
	return claims.Subject, claims.Nonce, claimSet, nil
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
		jwkPublicKey
		Kid string `json:"kid"`
	} `json:"keys"`
}

func (v *OAuthVerifier) refetchInterval() time.Duration {
	if v.JWKSRefetchInterval > 0 {
		return v.JWKSRefetchInterval
	}
	return defaultJWKSRefetchInterval
}

// keyFor returns the provider's key with the given kid, in the
// canonical form the login signature menu consumes,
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
func (v *OAuthVerifier) keyFor(ctx context.Context, provider, url, kid string) (jwksKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keys == nil {
		v.keys = make(map[string]jwksKey)
	}
	if v.lastFetch == nil {
		v.lastFetch = make(map[string]time.Time)
	}
	if k, ok := v.keys[provider+"/"+kid]; ok {
		return k, nil
	}
	if last, ok := v.lastFetch[provider]; ok && v.now().Sub(last) < v.refetchInterval() {
		return jwksKey{}, fmt.Errorf("no JWKS key with kid %q", kid)
	}
	v.lastFetch[provider] = v.now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return jwksKey{}, err
	}
	resp, err := v.HTTP.Do(req)
	if err != nil {
		log.Printf("appgw: fetching the JWKS for provider %s from %s (for key %q) failed: %v; authentication for this provider cannot proceed until a fetch succeeds", provider, url, kid, err)
		return jwksKey{}, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		log.Printf("appgw: fetching the JWKS for provider %s from %s (for key %q) answered %s; authentication for this provider cannot proceed until a fetch succeeds", provider, url, kid, resp.Status)
		return jwksKey{}, fmt.Errorf("fetch JWKS: %s", resp.Status)
	}
	var set jwks
	if err := json.NewDecoder(resp.Body).Decode(&set); err != nil {
		log.Printf("appgw: decoding the JWKS fetched for provider %s from %s failed: %v; the fetched set was not installed", provider, url, err)
		return jwksKey{}, err
	}
	// The fetched set is reduced and validated before it is
	// installed, as a whole. Every entry is reduced to its
	// canonical key form by the same reduction the JWT login
	// form uses; an entry that does not reduce (a key kind
	// this system does not use, a member that does not decode)
	// is skipped, as such entries always were. An RSA entry
	// that reduces but carries garbage parameters (an even,
	// tiny, or absurd exponent; a trivially small modulus)
	// rejects the whole set: it is not installed at all — the
	// previously installed set stays in force — because a
	// garbage-but-decodable response must not silently replace
	// the provider's real keys.
	fetched := make(map[string]jwksKey)
	for _, k := range set.Keys {
		pubKey, form, err := k.jwkPublicKey.canonicalKey()
		if err != nil {
			continue
		}
		if form == "RSA" {
			if err := checkOAuthRSAParameters(k.jwkPublicKey); err != nil {
				log.Printf("appgw: JWKS set from %s not installed: key %q: %v", url, k.Kid, err)
				return jwksKey{}, fmt.Errorf("JWKS key %q: %w", k.Kid, err)
			}
		}
		fetched[provider+"/"+k.Kid] = jwksKey{pubKey: pubKey, form: form}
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
	return jwksKey{}, fmt.Errorf("no JWKS key with kid %q", kid)
}

// checkOAuthRSAParameters judges the RSA parameters of one
// JWKS entry the way the verifier has always judged them:
// the exponent must decode to at most 4 bytes, be odd and at
// least 3, and the modulus must be at least 2048 bits. (That
// the members are present and decode at all is the
// reduction's own judgement, in canonicalKey.)
func checkOAuthRSAParameters(j jwkPublicKey) error {
	nb, err := b64urlDecode(j.N)
	if err != nil {
		return fmt.Errorf("modulus does not decode: %w", err)
	}
	eb, err := b64urlDecode(j.E)
	if err != nil {
		return fmt.Errorf("exponent does not decode: %w", err)
	}
	if len(eb) > 4 {
		return fmt.Errorf("has an absurd exponent length %d", len(eb))
	}
	e := 0
	for _, b := range eb {
		e = e<<8 | int(b)
	}
	if e < 3 || e%2 == 0 {
		return fmt.Errorf("has invalid exponent %d", e)
	}
	if n := new(big.Int).SetBytes(nb); n.BitLen() < 2048 {
		return fmt.Errorf("has a trivially small modulus (%d bits)", n.BitLen())
	}
	return nil
}
