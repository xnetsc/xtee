package appgw

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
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
	"strings"
	"sync"
	"testing"
	"time"
)

// testJWKS is a local JWKS endpoint whose key set can change while
// the test runs, so key rotation behaviour is observable. It also
// counts how often it was fetched.
type testJWKS struct {
	mu      sync.Mutex
	keys    map[string]*rsa.PrivateKey
	fetches int
	srv     *httptest.Server
}

func newTestJWKS(t *testing.T) *testJWKS {
	t.Helper()
	j := &testJWKS{keys: map[string]*rsa.PrivateKey{}}
	j.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		j.mu.Lock()
		defer j.mu.Unlock()
		j.fetches++
		var set struct {
			Keys []map[string]any `json:"keys"`
		}
		for kid, key := range j.keys {
			set.Keys = append(set.Keys, map[string]any{
				"kid": kid,
				"kty": "RSA",
				"n":   base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(j.srv.Close)
	return j
}

func (j *testJWKS) addKey(t *testing.T, kid string) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	j.mu.Lock()
	j.keys[kid] = key
	j.mu.Unlock()
	return key
}

func (j *testJWKS) url() string { return j.srv.URL }

func (j *testJWKS) removeKey(kid string) {
	j.mu.Lock()
	delete(j.keys, kid)
	j.mu.Unlock()
}

func (j *testJWKS) fetchCount() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.fetches
}

// mintToken signs a JWT with the given key and kid, under
// PS256: one of the RSA algorithms of the login signature
// menu. Claims are the full claim set; callers set iss, aud,
// sub, and exp explicitly.
func mintToken(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]any{"alg": "PS256", "kid": kid, "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	h := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// mintTokenRS256 signs a JWT the way the real providers
// sign: RS256, a correct RSASSA-PKCS1-v1_5 signature under
// the given key.
func mintTokenRS256(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": kid, "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	h := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func validClaims(iss, aud, sub string) map[string]any {
	return map[string]any{
		"iss": iss,
		"aud": aud,
		"sub": sub,
		"exp": time.Now().Add(time.Hour).Unix(),
	}
}

// oauthFixture wires a verifier to two local JWKS endpoints, one
// per provider, each with its own signing key.
type oauthFixture struct {
	verifier  *OAuthVerifier
	google    *testJWKS
	apple     *testJWKS
	googleKey *rsa.PrivateKey
	appleKey  *rsa.PrivateKey
}

const (
	googleClientID = "google-client-1"
	appleClientID  = "apple-client-1"
	googleIssuer   = "https://accounts.google.com"
	appleIssuer    = "https://appleid.apple.com"
)

func newOAuthFixture(t *testing.T) *oauthFixture {
	t.Helper()
	f := &oauthFixture{
		google: newTestJWKS(t),
		apple:  newTestJWKS(t),
	}
	f.googleKey = f.google.addKey(t, "google-1")
	f.appleKey = f.apple.addKey(t, "apple-1")
	f.verifier = NewOAuthVerifier([]string{googleClientID}, []string{appleClientID})
	f.verifier.GoogleJWKSURL = f.google.url()
	f.verifier.AppleJWKSURL = f.apple.url()
	return f
}

func TestOAuthVerifyValidGoogle(t *testing.T) {
	f := newOAuthFixture(t)
	tok := mintToken(t, f.googleKey, "google-1",
		validClaims(googleIssuer, googleClientID, "user-google"))
	uid, _, _, err := f.verifier.Verify(context.Background(), "google", tok)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if uid != "user-google" {
		t.Fatalf("user id = %q, want %q", uid, "user-google")
	}

	// The nonce claim is returned for the caller (the /auth
	// handler) to check the key binding against.
	bound := validClaims(googleIssuer, googleClientID, "user-google")
	bound["nonce"] = "binding-value"
	tok = mintToken(t, f.googleKey, "google-1", bound)
	_, nonce, _, err := f.verifier.Verify(context.Background(), "google", tok)
	if err != nil {
		t.Fatalf("Verify with nonce: %v", err)
	}
	if nonce != "binding-value" {
		t.Fatalf("nonce = %q, want %q", nonce, "binding-value")
	}
}

func TestOAuthVerifyValidGoogleBareIssuer(t *testing.T) {
	f := newOAuthFixture(t)
	tok := mintToken(t, f.googleKey, "google-1",
		validClaims("accounts.google.com", googleClientID, "user-google"))
	if _, _, _, err := f.verifier.Verify(context.Background(), "google", tok); err != nil {
		t.Fatalf("Verify with bare issuer: %v", err)
	}
}

func TestOAuthVerifyValidApple(t *testing.T) {
	f := newOAuthFixture(t)
	tok := mintToken(t, f.appleKey, "apple-1",
		validClaims(appleIssuer, appleClientID, "user-apple"))
	uid, _, _, err := f.verifier.Verify(context.Background(), "apple", tok)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if uid != "user-apple" {
		t.Fatalf("user id = %q, want %q", uid, "user-apple")
	}
}

func TestOAuthVerifyRejections(t *testing.T) {
	f := newOAuthFixture(t)
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	expired := validClaims(googleIssuer, googleClientID, "user-google")
	expired["exp"] = time.Now().Add(-time.Hour).Unix()
	noSubject := validClaims(googleIssuer, googleClientID, "user-google")
	delete(noSubject, "sub")

	// A token whose payload segment is not base64url at all, signed
	// over that exact signing input so the failure is the payload
	// decode, not the signature.
	header, _ := json.Marshal(map[string]any{"alg": "PS256", "kid": "google-1", "typ": "JWT"})
	badPayloadInput := base64.RawURLEncoding.EncodeToString(header) + ".%%%"
	h := sha256.Sum256([]byte(badPayloadInput))
	sig, err := rsa.SignPSS(rand.Reader, f.googleKey, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	badPayloadToken := badPayloadInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	// A token with an alg header the signature menu does not
	// carry at all.
	hsHeader, _ := json.Marshal(map[string]any{"alg": "HS256", "kid": "google-1", "typ": "JWT"})
	hsPayload, _ := json.Marshal(validClaims(googleIssuer, googleClientID, "user-google"))
	hsToken := base64.RawURLEncoding.EncodeToString(hsHeader) + "." +
		base64.RawURLEncoding.EncodeToString(hsPayload) + "." +
		base64.RawURLEncoding.EncodeToString([]byte("fakesig"))

	cases := []struct {
		name     string
		provider string
		token    string
	}{
		{"expired", "google", mintToken(t, f.googleKey, "google-1", expired)},
		{"wrong audience", "google", mintToken(t, f.googleKey, "google-1",
			validClaims(googleIssuer, "someone-else", "user-google"))},
		{"wrong issuer", "google", mintToken(t, f.googleKey, "google-1",
			validClaims("https://evil.example.com", googleClientID, "user-google"))},
		{"apple token with google issuer", "apple", mintToken(t, f.appleKey, "apple-1",
			validClaims(googleIssuer, appleClientID, "user-apple"))},
		{"signed by a different key", "google", mintToken(t, otherKey, "google-1",
			validClaims(googleIssuer, googleClientID, "user-google"))},
		{"unknown kid", "google", mintToken(t, otherKey, "no-such-kid",
			validClaims(googleIssuer, googleClientID, "user-google"))},
		{"missing subject", "google", mintToken(t, f.googleKey, "google-1", noSubject)},
		{"not a jwt", "google", "not-a-jwt"},
		{"two segments", "google", "abc.def"},
		{"bad base64 header", "google", "!!!.e30.c2ln"},
		{"bad base64 payload", "google", badPayloadToken},
		{"wrong alg", "google", hsToken},
		{"unknown provider", "github", mintToken(t, f.googleKey, "google-1",
			validClaims(googleIssuer, googleClientID, "user-google"))},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, err := f.verifier.Verify(context.Background(), tc.provider, tc.token); err == nil {
				t.Fatalf("Verify(%s) succeeded, want error", tc.name)
			}
		})
	}
}

// TestOAuthVerifyKeyAddedLater pins the unknown-kid behaviour: the
// verifier refetches the JWKS on a cache miss, so a token whose
// kid is not yet published is rejected, and the same token is
// accepted once the provider publishes that key. The refetch
// interval is set to a nanosecond here so the damping added
// against bogus kids does not mask the rotation; with the default
// interval the second lookup would wait out the interval first.
func TestOAuthVerifyKeyAddedLater(t *testing.T) {
	f := newOAuthFixture(t)
	f.verifier.JWKSRefetchInterval = time.Nanosecond
	lateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tok := mintToken(t, lateKey, "google-2",
		validClaims(googleIssuer, googleClientID, "user-google"))
	if _, _, _, err := f.verifier.Verify(context.Background(), "google", tok); err == nil {
		t.Fatal("Verify succeeded before the key was published, want error")
	}
	f.google.mu.Lock()
	f.google.keys["google-2"] = lateKey
	f.google.mu.Unlock()
	uid, _, _, err := f.verifier.Verify(context.Background(), "google", tok)
	if err != nil {
		t.Fatalf("Verify after key publication: %v", err)
	}
	if uid != "user-google" {
		t.Fatalf("user id = %q, want %q", uid, "user-google")
	}
}

// TestAuthEndpointProviders runs the full /auth flow once per
// provider: OAuth verification, X25519MLKEM768 hybrid key
// agreement, session creation, and an encrypted round trip to
// the business logic that observes the authenticated user id.
func TestAuthEndpointProviders(t *testing.T) {
	f := newOAuthFixture(t)

	biz := http.NewServeMux()
	biz.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "user=%s provider=%s", r.Header.Get("X-User-Id"), r.Header.Get("X-User-Provider"))
	})

	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	srv := NewServer(f.verifier, store, businessTransport(biz))
	srv.QuoteSource = newFakeQuoteSource()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	cases := []struct {
		provider string
		mint     func(nonce string) string
		wantUser string
	}{
		{"google", func(nonce string) string {
			claims := validClaims(googleIssuer, googleClientID, "user-google")
			claims["nonce"] = nonce
			return mintToken(t, f.googleKey, "google-1", claims)
		}, "user-google"},
		{"apple", func(nonce string) string {
			claims := validClaims(appleIssuer, appleClientID, "user-apple")
			claims["nonce"] = nonce
			return mintToken(t, f.appleKey, "apple-1", claims)
		}, "user-apple"},
	}
	for _, tc := range cases {
		t.Run(tc.provider, func(t *testing.T) {
			sessionID, sessKey := doAuth(t, ts.URL, tc.provider, tc.mint)
			row, ok := db.sessions[sessionID]
			if !ok {
				t.Fatalf("session %q not stored", sessionID)
			}
			if row[0] != tc.wantUser || row[1] != tc.provider {
				t.Fatalf("stored session = (%v, %v), want (%q, %q)",
					row[0], row[1], tc.wantUser, tc.provider)
			}

			env, err := SealRequest(sessKey, 1, http.MethodPost, "/whoami", []byte("ping"))
			if err != nil {
				t.Fatal(err)
			}
			body, _ := EncodeEnvelope(env)
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/whoami", strings.NewReader(string(body)))
			req.Header.Set("X-Session-Id", sessionID)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("forward status = %d, body = %s", resp.StatusCode, raw)
			}
			respEnv, err := DecodeEnvelope(raw)
			if err != nil {
				t.Fatalf("response not an envelope: %v (%s)", err, raw)
			}
			sealedStatus, plain, err := OpenResponse(sessKey, respEnv)
			if err != nil {
				t.Fatal(err)
			}
			if sealedStatus != http.StatusOK {
				t.Fatalf("sealed status = %d, want the plugin's 200", sealedStatus)
			}
			if want := "user=" + tc.wantUser + " provider=" + tc.provider; string(plain) != want {
				t.Fatalf("business logic saw %q, want %q (user id and provider forwarded)", plain, want)
			}
		})
	}

	t.Run("bad token rejected", func(t *testing.T) {
		reqBody, _ := json.Marshal(map[string]any{
			"provider": "google",
			"idToken":  "not-a-jwt",
			"kemKey":   "",
		})
		resp, err := http.Post(ts.URL+"/auth", "application/json", strings.NewReader(string(reqBody)))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("/auth status = %d, want 401, body = %s", resp.StatusCode, raw)
		}
	})
}

// keyBindingNonce computes the /auth key binding for an
// encapsulation key: base64url of its SHA-256 hash, the value the
// OAuth flow carries in the token's nonce claim.
func keyBindingNonce(encapsulationKey []byte) string {
	h := sha256.Sum256(encapsulationKey)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// fakeQuoteSource is a test ratls.QuoteSource: it answers every
// issuance with a stand-in quote embedding the report data it
// was asked to bind, and records the last report data it saw, so
// tests can check what the gateway bound into the attestation.
// Real quote issuance and verification are covered on the client
// side by the software-authority tests.
type fakeQuoteSource struct {
	lastRD [64]byte
}

func newFakeQuoteSource() *fakeQuoteSource { return &fakeQuoteSource{} }

func (f *fakeQuoteSource) GetQuote(reportData [64]byte) ([]byte, error) {
	f.lastRD = reportData
	return append([]byte("fake-quote:"), reportData[:]...), nil
}

// doAuth performs one /auth exchange and returns the session id
// and the derived session key. The mint function receives the key
// binding nonce for the freshly generated key and returns the ID
// token carrying it, as the OAuth flow would.
func doAuth(t *testing.T, baseURL, provider string, mint func(nonce string) string) (string, []byte) {
	t.Helper()
	dk, err := GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	ekBytes := dk.EncapsulationKey()
	token := mint(keyBindingNonce(ekBytes))
	reqBody, _ := json.Marshal(map[string]any{
		"provider": provider,
		"idToken":  token,
		"kemKey":   base64.StdEncoding.EncodeToString(ekBytes),
	})
	resp, err := http.Post(baseURL+"/auth", "application/json", strings.NewReader(string(reqBody)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/auth status = %d, body = %s", resp.StatusCode, raw)
	}
	var authResp struct {
		SessionID      string `json:"sessionId"`
		NegotiationKey string `json:"negotiationKey"`
		ExpiresAt      int64  `json:"expiresAt"`
	}
	if err := json.Unmarshal(raw, &authResp); err != nil {
		t.Fatal(err)
	}
	ct, err := base64.StdEncoding.DecodeString(authResp.NegotiationKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(ct) != HybridCiphertextSize {
		t.Fatalf("negotiationKey is %d bytes, want the hybrid negotiation key's %d", len(ct), HybridCiphertextSize)
	}
	shared, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	sessKey, err := DeriveSessionKey(shared, authResp.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	return authResp.SessionID, sessKey
}

// TestAuthNonceBinding pins the /auth key binding: the submitted
// encapsulation key must be the key whose SHA-256 hash the ID
// token carries in its nonce claim. A token bound to a different
// key, and a token without a nonce, are both rejected with 401
// before any session is created; the correctly bound request is
// accepted and its response carries the bare attestation whose
// report data binds the response's negotiation key.
func TestAuthNonceBinding(t *testing.T) {
	f := newOAuthFixture(t)
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	srv := NewServer(f.verifier, store, nil)
	source := newFakeQuoteSource()
	srv.QuoteSource = source
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	post := func(token string, ekBytes []byte) (int, []byte) {
		t.Helper()
		reqBody, _ := json.Marshal(map[string]any{
			"provider": "google",
			"idToken":  token,
			"kemKey":   base64.StdEncoding.EncodeToString(ekBytes),
		})
		resp, err := http.Post(ts.URL+"/auth", "application/json", strings.NewReader(string(reqBody)))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}
	boundToken := func(ekBytes []byte) string {
		claims := validClaims(googleIssuer, googleClientID, "user-google")
		claims["nonce"] = keyBindingNonce(ekBytes)
		return mintToken(t, f.googleKey, "google-1", claims)
	}
	newKey := func() *HybridDecapsulationKey {
		t.Helper()
		dk, err := GenerateHybridKey()
		if err != nil {
			t.Fatal(err)
		}
		return dk
	}

	// Token bound to key A, request submits key B: rejected, and
	// no session is created.
	dkA, dkB := newKey(), newKey()
	status, raw := post(boundToken(dkA.EncapsulationKey()), dkB.EncapsulationKey())
	if status != http.StatusUnauthorized {
		t.Fatalf("mismatched key: status = %d, want 401, body = %s", status, raw)
	}
	if len(db.sessions) != 0 {
		t.Fatalf("mismatched key created %d sessions, want 0", len(db.sessions))
	}

	// Token without a nonce: rejected even with a well-formed key.
	dk := newKey()
	status, raw = post(mintToken(t, f.googleKey, "google-1",
		validClaims(googleIssuer, googleClientID, "user-google")), dk.EncapsulationKey())
	if status != http.StatusUnauthorized {
		t.Fatalf("missing nonce: status = %d, want 401, body = %s", status, raw)
	}
	if len(db.sessions) != 0 {
		t.Fatalf("missing nonce created %d sessions, want 0", len(db.sessions))
	}

	// Correct binding: accepted, session stored, and the response
	// carries the bare attestation the quote source issued for
	// this exchange, its report data the SHA-512 hash of the
	// response's negotiation key.
	dk = newKey()
	ekBytes := dk.EncapsulationKey()
	status, raw = post(boundToken(ekBytes), ekBytes)
	if status != http.StatusOK {
		t.Fatalf("bound request: status = %d, body = %s", status, raw)
	}
	if len(db.sessions) != 1 {
		t.Fatalf("bound request stored %d sessions, want 1", len(db.sessions))
	}
	var authResp struct {
		SessionID      string `json:"sessionId"`
		NegotiationKey string `json:"negotiationKey"`
		ExpiresAt      int64  `json:"expiresAt"`
		UserID         string `json:"userId"`
		Attestation    string `json:"attestation"`
	}
	if err := json.Unmarshal(raw, &authResp); err != nil {
		t.Fatal(err)
	}
	if authResp.UserID != "user-google" {
		t.Fatalf("response user id = %q", authResp.UserID)
	}
	negotiationKey, err := base64.StdEncoding.DecodeString(authResp.NegotiationKey)
	if err != nil {
		t.Fatal(err)
	}
	wantRD := sha512.Sum512(negotiationKey)
	if source.lastRD != wantRD {
		t.Fatal("the gateway did not bind the SHA-512 hash of the negotiation key into the attestation report data")
	}
	quote, err := base64.StdEncoding.DecodeString(authResp.Attestation)
	if err != nil {
		t.Fatal(err)
	}
	if want := append([]byte("fake-quote:"), wantRD[:]...); !bytes.Equal(quote, want) {
		t.Fatal("response does not carry the attestation issued for this exchange")
	}
}

// TestOAuthVerifyKeyRemovedStopsVerifying: once the provider
// removes a key from its JWKS, a refetch replaces the cached set,
// and tokens signed by the removed key stop verifying. The token
// under the replacement key is what triggers the refetch; after
// it, the old key is gone from the cache.
func TestOAuthVerifyKeyRemovedStopsVerifying(t *testing.T) {
	f := newOAuthFixture(t)
	f.verifier.JWKSRefetchInterval = time.Nanosecond
	ctx := context.Background()

	oldToken := mintToken(t, f.googleKey, "google-1",
		validClaims(googleIssuer, googleClientID, "user-google"))
	if _, _, _, err := f.verifier.Verify(ctx, "google", oldToken); err != nil {
		t.Fatalf("Verify with published key: %v", err)
	}

	// The provider rotates: google-1 is removed, google-2 appears.
	f.google.removeKey("google-1")
	newKey := f.google.addKey(t, "google-2")
	newToken := mintToken(t, newKey, "google-2",
		validClaims(googleIssuer, googleClientID, "user-google"))
	if _, _, _, err := f.verifier.Verify(ctx, "google", newToken); err != nil {
		t.Fatalf("Verify with replacement key: %v", err)
	}

	// The removed key must no longer verify anything.
	if _, _, _, err := f.verifier.Verify(ctx, "google", oldToken); err == nil {
		t.Fatal("Verify succeeded with a key the provider removed from its JWKS")
	}
}

// TestOAuthVerifyBogusKidFetchDamping: inside the refetch
// interval, repeated tokens with invented kids are rejected
// without further JWKS fetches: at most one fetch happens.
func TestOAuthVerifyBogusKidFetchDamping(t *testing.T) {
	f := newOAuthFixture(t)
	f.verifier.JWKSRefetchInterval = time.Minute
	ctx := context.Background()
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, kid := range []string{"bogus-1", "bogus-2", "bogus-3"} {
		tok := mintToken(t, otherKey, kid,
			validClaims(googleIssuer, googleClientID, "user-google"))
		if _, _, _, err := f.verifier.Verify(ctx, "google", tok); err == nil {
			t.Fatalf("Verify with kid %q succeeded, want error", kid)
		}
	}
	if n := f.google.fetchCount(); n != 1 {
		t.Fatalf("JWKS fetches = %d, want at most 1 inside the refetch interval", n)
	}
}

// TestOAuthVerifyRS256Accepted pins the signature alignment
// as corrected on 2026-12-17: a token signed correctly under
// RS256, valid in every other respect (the provider's own
// published key, the right issuer, audience and expiry),
// verifies through the OAuth path, because the login
// signature menu carries the RSASSA-PKCS1-v1_5 types on
// every path alike and RS256 is the scheme real providers
// sign with. The same token signed under a different key
// still fails: carrying the algorithm is not accepting any
// signature under it.
func TestOAuthVerifyRS256Accepted(t *testing.T) {
	f := newOAuthFixture(t)
	tok := mintTokenRS256(t, f.googleKey, "google-1",
		validClaims(googleIssuer, googleClientID, "user-google"))
	sub, _, _, err := f.verifier.Verify(context.Background(), "google", tok)
	if err != nil {
		t.Fatalf("Verify refused an RS256 token: %v", err)
	}
	if sub != "user-google" {
		t.Fatalf("Verify subject = %q, want %q", sub, "user-google")
	}
	forged := mintTokenRS256(t, f.appleKey, "google-1",
		validClaims(googleIssuer, googleClientID, "user-google"))
	if _, _, _, err := f.verifier.Verify(context.Background(), "google", forged); err == nil {
		t.Fatal("Verify accepted an RS256 token signed under the wrong key")
	}
}

// TestOAuthVerifyES256 runs a token of another family of the
// menu through the OAuth path: an EC P-256 provider key
// published in the JWKS, an ES256 signature in the JWS
// fixed-width encoding.
func TestOAuthVerifyES256(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		set := map[string]any{"keys": []map[string]any{{
			"kid": "ec-1",
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(padCoord(priv.PublicKey.X, 32)),
			"y":   base64.RawURLEncoding.EncodeToString(padCoord(priv.PublicKey.Y, 32)),
		}}}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	defer jwksSrv.Close()
	verifier := NewOAuthVerifier([]string{googleClientID}, nil)
	verifier.GoogleJWKSURL = jwksSrv.URL

	header, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": "ec-1", "typ": "JWT"})
	payload, _ := json.Marshal(validClaims(googleIssuer, googleClientID, "user-ec"))
	input := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	h := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, priv, h[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := append(padCoord(r, 32), padCoord(s, 32)...)
	tok := input + "." + base64.RawURLEncoding.EncodeToString(sig)
	uid, _, _, err := verifier.Verify(context.Background(), "google", tok)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if uid != "user-ec" {
		t.Fatalf("user id = %q, want %q", uid, "user-ec")
	}
}

// TestOAuthVerifyMLDSA65 runs a post-quantum token through
// the OAuth path (Segment 47): the provider publishes an
// ML-DSA-65 key in its JWKS in the AKP form of RFC 9964, and
// the ID token is signed with ML-DSA-65. The verifier reduces
// the JWKS entry and judges the token's alg through the same
// jwk machinery the JWT login form uses
// (jwkPublicKey.canonicalKey and jwsDeclaredKeyType in
// jwtauth.go), so the post-quantum type stands on this path
// by those same entries, not by a second implementation. The
// refusal legs pin the shared judgement: an alg that names
// no type over the key's form is refused before the signature
// is judged, and a signature under another key does not
// verify.
func TestOAuthVerifyMLDSA65(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(*mldsa.PublicKey).Bytes()
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		set := map[string]any{"keys": []map[string]any{{
			"kid": "pq-1",
			"kty": "AKP",
			"pub": base64.RawURLEncoding.EncodeToString(pub),
		}}}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	defer jwksSrv.Close()
	verifier := NewOAuthVerifier([]string{googleClientID}, nil)
	verifier.GoogleJWKSURL = jwksSrv.URL

	mint := func(t *testing.T, alg string, key *mldsa.PrivateKey) string {
		t.Helper()
		header, _ := json.Marshal(map[string]any{"alg": alg, "kid": "pq-1", "typ": "JWT"})
		payload, _ := json.Marshal(validClaims(googleIssuer, googleClientID, "user-pq"))
		input := base64.RawURLEncoding.EncodeToString(header) + "." +
			base64.RawURLEncoding.EncodeToString(payload)
		sig, err := key.Sign(rand.Reader, []byte(input), nil)
		if err != nil {
			t.Fatal(err)
		}
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	tok := mint(t, "ML-DSA-65", priv)
	uid, _, _, err := verifier.Verify(context.Background(), "google", tok)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if uid != "user-pq" {
		t.Fatalf("user id = %q, want %q", uid, "user-pq")
	}

	mismatched := mint(t, "ES256", priv)
	if _, _, _, err := verifier.Verify(context.Background(), "google", mismatched); err == nil {
		t.Fatal("Verify accepted a token whose alg names no type over its key's form")
	}

	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	forged := mint(t, "ML-DSA-65", other)
	if _, _, _, err := verifier.Verify(context.Background(), "google", forged); err == nil {
		t.Fatal("Verify accepted an ML-DSA-65 token signed under the wrong key")
	}
}

// TestAuthEndpointOAuthFixedNegotiation runs the OAuth /auth
// flow under its one fixed negotiation type, the hybrid
// X25519MLKEM768: the request carries no negotiation type
// (none exists on this path), the token's nonce binds the
// hybrid key, and the session is established under the
// agreement's key, proven by a sealed round trip. The refusal
// leg pins the fixed shape: another group's key (a secp256r1
// point alone) is refused, not as a declared type that does
// not match, there being no declaration, but as a key that is
// not the hybrid combined key this flow encapsulates against,
// and no session is created.
func TestAuthEndpointOAuthFixedNegotiation(t *testing.T) {
	f := newOAuthFixture(t)
	biz := http.NewServeMux()
	biz.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "user=%s provider=%s", r.Header.Get("X-User-Id"), r.Header.Get("X-User-Provider"))
	})
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	srv := NewServer(f.verifier, store, businessTransport(biz))
	srv.QuoteSource = newFakeQuoteSource()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	post := func(t *testing.T, dk kemClientKey) (int, []byte) {
		t.Helper()
		ekBytes := dk.EncapsulationKey()
		claims := validClaims(googleIssuer, googleClientID, "user-google")
		claims["nonce"] = keyBindingNonce(ekBytes)
		token := mintToken(t, f.googleKey, "google-1", claims)
		reqBody, _ := json.Marshal(map[string]any{
			"provider": "google",
			"idToken":  token,
			"kemKey":   base64.StdEncoding.EncodeToString(ekBytes),
		})
		resp, err := http.Post(ts.URL+"/auth", "application/json", strings.NewReader(string(reqBody)))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	t.Run("hybrid key, the fixed type", func(t *testing.T) {
		dk := generateKemClientKey(t, KemTypeX25519MLKEM768)
		status, raw := post(t, dk)
		if status != http.StatusOK {
			t.Fatalf("/auth status = %d, body = %s", status, raw)
		}
		var authResp struct {
			SessionID      string `json:"sessionId"`
			NegotiationKey string `json:"negotiationKey"`
		}
		if err := json.Unmarshal(raw, &authResp); err != nil {
			t.Fatal(err)
		}
		ct, err := base64.StdEncoding.DecodeString(authResp.NegotiationKey)
		if err != nil {
			t.Fatal(err)
		}
		shared, err := dk.Decapsulate(ct)
		if err != nil {
			t.Fatal(err)
		}
		sessKey, err := DeriveSessionKey(shared, authResp.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		env, err := SealRequest(sessKey, 1, http.MethodPost, "/whoami", []byte("ping"))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := EncodeEnvelope(env)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/whoami", strings.NewReader(string(body)))
		req.Header.Set("X-Session-Id", authResp.SessionID)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		respRaw, _ := io.ReadAll(resp.Body)
		respEnv, err := DecodeEnvelope(respRaw)
		if err != nil {
			t.Fatalf("response not an envelope: %v (%s)", err, respRaw)
		}
		_, plain, err := OpenResponse(sessKey, respEnv)
		if err != nil {
			t.Fatal(err)
		}
		if want := "user=user-google provider=google"; string(plain) != want {
			t.Fatalf("business logic saw %q, want %q", plain, want)
		}
		if len(db.sessions) != 1 {
			t.Fatalf("sessions created = %d, want 1", len(db.sessions))
		}
	})

	t.Run("secp256r1 key is not the hybrid combined key", func(t *testing.T) {
		before := len(db.sessions)
		status, raw := post(t, generateKemClientKey(t, KemTypeSecp256r1))
		if status != http.StatusBadRequest {
			t.Fatalf("/auth status = %d, want 400, body = %s", status, raw)
		}
		if len(db.sessions) != before {
			t.Fatalf("sessions after refusal = %d, want unchanged %d", len(db.sessions), before)
		}
	})
}
