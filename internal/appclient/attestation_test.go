package appclient_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appclient"
	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

// The tests of this file drive the whole /auth chain in its
// Segment 39 shape, end to end, in the software quote mode: a
// real gateway whose quote source is a software authority's
// node source, and the real client verifying the responses.
// Every login form establishes its session through the same
// tail (bare attestation, report data binding the negotiation
// key, PBKDF2 session derivation), and each form has a leg
// here: the field form, the public-key-signed JWT form, and
// the HS form chained from it.

// memSessions is an in-memory appgw.SessionRepository.
type memSessions struct {
	mu   sync.Mutex
	byID map[string]*appgw.Session
	seen map[string]map[uint64]bool
}

func newMemSessions() *memSessions {
	return &memSessions{byID: map[string]*appgw.Session{}, seen: map[string]map[uint64]bool{}}
}

func (f *memSessions) Create(ctx context.Context, userID, provider string, key []byte) (*appgw.Session, error) {
	return f.CreateWithID(ctx, "mem-session", userID, provider, key, nil)
}

func (f *memSessions) CreateWithID(_ context.Context, id, userID, provider string, key []byte, details *appgw.SessionDetails) (*appgw.Session, error) {
	s := &appgw.Session{ID: id, UserID: userID, Provider: provider, Key: key,
		ExpiresAt: time.Now().Add(time.Hour).Unix(), Details: details}
	f.mu.Lock()
	f.byID[id] = s
	f.mu.Unlock()
	return s, nil
}

func (f *memSessions) Get(_ context.Context, id string) (*appgw.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.byID[id]
	if !ok || time.Now().Unix() > s.ExpiresAt {
		return nil, nil
	}
	return s, nil
}

func (f *memSessions) Delete(_ context.Context, id string) error {
	f.mu.Lock()
	delete(f.byID, id)
	f.mu.Unlock()
	return nil
}

func (f *memSessions) UpdateKey(_ context.Context, id string, key []byte) error {
	f.mu.Lock()
	if s, ok := f.byID[id]; ok {
		s.Key = key
	}
	f.mu.Unlock()
	return nil
}

func (f *memSessions) RecordSequence(_ context.Context, sessionID string, seq uint64) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.seen[sessionID]
	if !ok {
		m = map[uint64]bool{}
		f.seen[sessionID] = m
	}
	if m[seq] {
		return false, nil
	}
	m[seq] = true
	return true, nil
}

// stubLoginKeys is an in-memory appgw.LoginKeySource.
type stubLoginKeys struct {
	keys map[[32]byte]loginKeyReg
}

type loginKeyReg struct {
	keyType  string
	kemTypes []string
}

func (f *stubLoginKeys) register(keyType string, pubKey []byte, kemTypes []string) {
	if f.keys == nil {
		f.keys = map[[32]byte]loginKeyReg{}
	}
	f.keys[sha256.Sum256(pubKey)] = loginKeyReg{keyType: keyType, kemTypes: kemTypes}
}

func (f *stubLoginKeys) LoginKey(_ context.Context, pubKeyHash [32]byte) (string, []string, bool, error) {
	reg, ok := f.keys[pubKeyHash]
	if !ok {
		return "", nil, false, nil
	}
	return reg.keyType, reg.kemTypes, true, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// authChainFixture is the whole chain: the software authority,
// its collateral endpoint, and the gateway taking its /auth
// attestations from the authority's node quote source.
type authChainFixture struct {
	ts         *httptest.Server
	collateral string
	rootPEM    []byte
	expected   []string
	keys       *stubLoginKeys
}

func newAuthChainFixture(t *testing.T) *authChainFixture {
	t.Helper()
	return newMeasuredFixture(t, [32]byte{7})
}

func newMeasuredFixture(t *testing.T, measurement [32]byte) *authChainFixture {
	t.Helper()
	auth, err := ratls.NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	spec := platformSpec(16)
	docs, err := auth.Collateral(spec, false)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/sgx/certification/v4/tcb", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("SGX-TCB-Info-Issuer-Chain", url.QueryEscape(string(docs.IssuerChainPEM)))
		_, _ = w.Write(docs.TCBInfoJSON)
	})
	mux.HandleFunc("/sgx/certification/v4/qe/identity", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("SGX-QE-Identity-Issuer-Chain", url.QueryEscape(string(docs.IssuerChainPEM)))
		_, _ = w.Write(docs.QEIdentityJSON)
	})
	mux.HandleFunc("/sgx/certification/v4/rootcacrl", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(docs.RootCACRL)
	})
	mux.HandleFunc("/sgx/certification/v4/pckcrl", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(docs.PCKCRL)
	})
	collateral := httptest.NewServer(mux)
	t.Cleanup(collateral.Close)

	src, err := auth.IssueNodeEx(measurement, [32]byte{9}, spec)
	if err != nil {
		t.Fatal(err)
	}
	keys := &stubLoginKeys{}
	business := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        make(http.Header),
			Body:          io.NopCloser(strings.NewReader("business-ok")),
			ContentLength: int64(len("business-ok")),
			Request:       req,
		}, nil
	})
	gw := appgw.NewServer(appgw.NewOAuthVerifier(nil, nil), newMemSessions(), business)
	gw.QuoteSource = src
	gw.LoginKeys = keys
	ts := httptest.NewServer(gw.Handler())
	t.Cleanup(ts.Close)
	return &authChainFixture{
		ts:         ts,
		collateral: collateral.URL,
		rootPEM:    pemEncodeRoot(t, auth),
		expected:   []string{registry.FormatMeasurement(measurement)},
		keys:       keys,
	}
}

func pemEncodeRoot(t *testing.T, auth *ratls.SoftAuthority) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: auth.RootCert.Raw})
}

func hmacSHA256(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}

// answerSession completes the negotiation of one /auth
// response: decapsulate its negotiation key and derive the
// session key, as the client does.
func answerSession(t *testing.T, resp *appclient.AuthResponse, dk *appgw.HybridDecapsulationKey) (string, []byte) {
	t.Helper()
	ct, err := base64.StdEncoding.DecodeString(resp.NegotiationKey)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	sessKey, err := appgw.DeriveSessionKey(shared, resp.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	return resp.SessionID, sessKey
}

// sealedRoundTrip runs one sealed request under a session and
// checks the business answer comes back intact.
func (f *authChainFixture) sealedRoundTrip(t *testing.T, sessionID string, sessKey []byte) {
	t.Helper()
	env, err := appclient.SealRequest(sessKey, 1, http.MethodPost, "/whoami", []byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, f.ts.URL+"/whoami", bytes.NewReader(env))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Session-Id", sessionID)
	resp, err := f.ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("sealed request: status = %d, body = %s", resp.StatusCode, raw)
	}
	status, plain, err := appclient.OpenResponse(sessKey, 1, raw)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || string(plain) != "business-ok" {
		t.Fatalf("sealed round trip = status %d, body %q", status, plain)
	}
}

// TestFieldFormLoginNewResponseShape: the field form's login
// establishes its session through the new tail, and the client
// verifies the response's bare attestation in full before a
// sealed round trip runs under the derived session key.
func TestFieldFormLoginNewResponseShape(t *testing.T) {
	f := newAuthChainFixture(t)
	ctx := context.Background()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	f.keys.register(appgw.LoginKeyTypeEd25519, pub, []string{appgw.KemTypeX25519MLKEM768})
	dk, err := appgw.GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := appclient.AuthenticatePubkey(ctx, f.ts.Client(), f.ts.URL,
		appclient.NewEd25519PubkeyLogin(priv), appgw.KemTypeX25519MLKEM768, dk.EncapsulationKey())
	if err != nil {
		t.Fatalf("field form login: %v", err)
	}
	if resp.Attestation == "" || resp.NegotiationKey == "" {
		t.Fatalf("response lacks the new shape's fields: %+v", resp)
	}
	wantUser := appgw.LoginUserID(pub)
	if err := resp.Verify(f.rootPEM, f.collateral, f.expected, wantUser, nil); err != nil {
		t.Fatalf("verify field form response: %v", err)
	}

	// A negotiation key with one byte changed fails the report
	// data comparison.
	tampered := *resp
	keyBytes, _ := base64.StdEncoding.DecodeString(resp.NegotiationKey)
	keyBytes[0] ^= 1
	tampered.NegotiationKey = base64.StdEncoding.EncodeToString(keyBytes)
	if err := tampered.Verify(f.rootPEM, f.collateral, f.expected, wantUser, nil); err == nil {
		t.Fatal("tampered negotiation key passed verification")
	}

	// An attestation with one byte changed fails quote
	// verification.
	tampered = *resp
	quoteBytes, _ := base64.StdEncoding.DecodeString(resp.Attestation)
	quoteBytes[100] ^= 1
	tampered.Attestation = base64.StdEncoding.EncodeToString(quoteBytes)
	if err := tampered.Verify(f.rootPEM, f.collateral, f.expected, wantUser, nil); err == nil {
		t.Fatal("tampered attestation passed verification")
	}

	// A measurement outside the expected set fails.
	if err := resp.Verify(f.rootPEM, f.collateral,
		[]string{registry.FormatMeasurement([32]byte{99})}, wantUser, nil); err == nil {
		t.Fatal("response with an unexpected measurement passed verification")
	}

	sessionID, sessKey := answerSession(t, resp, dk)
	f.sealedRoundTrip(t, sessionID, sessKey)
}

// mintEdDSAJWT assembles one EdDSA login token of the JWT form:
// the issuer's public key in the jwk header, the claims carrying
// the composed nonce.
func mintEdDSAJWT(t *testing.T, priv ed25519.PrivateKey, claims map[string]any) string {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	header, _ := json.Marshal(map[string]any{
		"alg": "EdDSA", "typ": "JWT",
		"jwk": map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64url(pub)},
	})
	payload, _ := json.Marshal(claims)
	input := b64url(header) + "." + b64url(payload)
	return input + "." + b64url(ed25519.Sign(priv, []byte(input)))
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// jwtLogin runs one public-key-signed JWT login against the
// fixture and returns the response and the decapsulation key of
// the negotiation it declared.
func (f *authChainFixture) jwtLogin(t *testing.T, issuerPriv ed25519.PrivateKey) (*appclient.AuthResponse, *appgw.HybridDecapsulationKey) {
	t.Helper()
	ctx := context.Background()
	challenge, err := appclient.FetchLoginChallenge(ctx, f.ts.Client(), f.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	dk, err := appgw.GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{
		"iss":   "https://issuer.example",
		"sub":   "user-123",
		"exp":   time.Now().Add(time.Hour).Unix(),
		"nonce": appgw.ComposeLoginNonce(appgw.KemTypeX25519MLKEM768, dk.EncapsulationKey(), challenge),
	}
	token := mintEdDSAJWT(t, issuerPriv, claims)
	resp, err := appclient.AuthenticateJWT(ctx, f.ts.Client(), f.ts.URL, token)
	if err != nil {
		t.Fatalf("JWT login: %v", err)
	}
	return resp, dk
}

// TestJWTLoginNewResponseShape: the public-key-signed JWT form
// establishes its session through the same new tail, and the HS
// form chained from that session does the same.
func TestJWTLoginNewResponseShape(t *testing.T) {
	f := newAuthChainFixture(t)
	ctx := context.Background()
	_, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub := issuerPriv.Public().(ed25519.PublicKey)
	f.keys.register(appgw.LoginKeyTypeEd25519, issuerPub, []string{appgw.KemTypeX25519MLKEM768})

	resp, dk := f.jwtLogin(t, issuerPriv)
	if err := resp.Verify(f.rootPEM, f.collateral, f.expected, "user-123", nil); err != nil {
		t.Fatalf("verify JWT form response: %v", err)
	}
	sessionID, sessKey := answerSession(t, resp, dk)
	f.sealedRoundTrip(t, sessionID, sessKey)

	// The HS form: a token signed with the session key just
	// negotiated, naming that session in its kid, negotiates
	// the next session through the same tail.
	challenge, err := appclient.FetchLoginChallenge(ctx, f.ts.Client(), f.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	dk2, err := appgw.GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{
		"iss":   "https://issuer.example",
		"sub":   "user-123",
		"exp":   time.Now().Add(time.Hour).Unix(),
		"nonce": appgw.ComposeLoginNonce(appgw.KemTypeX25519MLKEM768, dk2.EncapsulationKey(), challenge),
	}
	header, _ := json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT", "kid": sessionID})
	payload, _ := json.Marshal(claims)
	input := b64url(header) + "." + b64url(payload)
	hsToken := input + "." + b64url(hmacSHA256(sessKey, []byte(input)))
	resp2, err := appclient.AuthenticateJWT(ctx, f.ts.Client(), f.ts.URL, hsToken)
	if err != nil {
		t.Fatalf("HS login: %v", err)
	}
	if resp2.SessionID == sessionID {
		t.Fatal("HS login answered the kid session instead of negotiating a new one")
	}
	if err := resp2.Verify(f.rootPEM, f.collateral, f.expected, "user-123", nil); err != nil {
		t.Fatalf("verify HS form response: %v", err)
	}
	sessionID2, sessKey2 := answerSession(t, resp2, dk2)
	f.sealedRoundTrip(t, sessionID2, sessKey2)
}
