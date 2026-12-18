package host

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/pluginapi"
)

// infoSessions is an in-memory appgw.SessionRepository for the
// client information tests: the same repository serves the
// gateway (which stores each login's details in its session
// record through it) and the framework's client information
// query (which reads them back out of it).
type infoSessions struct {
	mu   sync.Mutex
	byID map[string]*appgw.Session
	seen map[string]map[uint64]bool
}

func newInfoSessions() *infoSessions {
	return &infoSessions{byID: map[string]*appgw.Session{}, seen: map[string]map[uint64]bool{}}
}

var _ appgw.SessionRepository = (*infoSessions)(nil)

func (f *infoSessions) Create(ctx context.Context, userID, provider string, key []byte) (*appgw.Session, error) {
	return f.CreateWithID(ctx, "info-session", userID, provider, key, nil)
}

func (f *infoSessions) CreateWithID(_ context.Context, id, userID, provider string, key []byte, details *appgw.SessionDetails) (*appgw.Session, error) {
	s := &appgw.Session{ID: id, UserID: userID, Provider: provider, Key: key,
		ExpiresAt: time.Now().Add(time.Hour).Unix(), Details: details}
	f.mu.Lock()
	f.byID[id] = s
	f.mu.Unlock()
	return s, nil
}

func (f *infoSessions) Get(_ context.Context, id string) (*appgw.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.byID[id]
	if !ok || time.Now().Unix() > s.ExpiresAt {
		return nil, nil
	}
	return s, nil
}

func (f *infoSessions) Delete(_ context.Context, id string) error {
	f.mu.Lock()
	delete(f.byID, id)
	f.mu.Unlock()
	return nil
}

func (f *infoSessions) UpdateKey(_ context.Context, id string, key []byte) error {
	f.mu.Lock()
	if s, ok := f.byID[id]; ok {
		s.Key = key
	}
	f.mu.Unlock()
	return nil
}

func (f *infoSessions) RecordSequence(_ context.Context, sessionID string, seq uint64) (bool, error) {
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

// infoLoginKeys is an in-memory appgw.LoginKeySource: the
// registrations a test installs under its keys' hashes.
type infoLoginKeys struct {
	keys map[[32]byte]infoLoginKeyReg
}

type infoLoginKeyReg struct {
	keyType  string
	kemTypes []string
}

var _ appgw.LoginKeySource = (*infoLoginKeys)(nil)

func (f *infoLoginKeys) LoginKey(_ context.Context, pubKeyHash [32]byte) (string, []string, bool, error) {
	reg, ok := f.keys[pubKeyHash]
	if !ok {
		return "", nil, false, nil
	}
	return reg.keyType, reg.kemTypes, true, nil
}

func (f *infoLoginKeys) register(keyType string, pubKey []byte, kemTypes []string) {
	if f.keys == nil {
		f.keys = map[[32]byte]infoLoginKeyReg{}
	}
	f.keys[sha256.Sum256(pubKey)] = infoLoginKeyReg{keyType: keyType, kemTypes: kemTypes}
}

// infoSigner is a test appgw.AuthSigner: an ML-DSA key and a
// self-signed certificate without a quote.
type infoSigner struct {
	priv *mldsa.PrivateKey
	der  []byte
}

func newInfoSigner(t *testing.T) *infoSigner {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-host"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	return &infoSigner{priv: priv, der: der}
}

var _ appgw.AuthSigner = (*infoSigner)(nil)

func (s *infoSigner) CertificateDER() []byte { return s.der }

func (s *infoSigner) Sign(digest []byte) ([]byte, error) {
	return s.priv.Sign(rand.Reader, digest, nil)
}

// infoJWKS serves one RSA key as a JWKS endpoint and mints
// PS256 tokens with it, standing in for an OAuth provider.
type infoJWKS struct {
	srv *httptest.Server
	key *rsa.PrivateKey
}

func newInfoJWKS(t *testing.T) *infoJWKS {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	j := &infoJWKS{key: key}
	j.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		set := map[string]any{"keys": []map[string]any{{
			"kid": "info-1",
			"kty": "RSA",
			"n":   base64.RawURLEncoding.EncodeToString(key.PublicKey.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.PublicKey.E)).Bytes()),
		}}}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(j.srv.Close)
	return j
}

func (j *infoJWKS) mint(t *testing.T, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]any{"alg": "PS256", "kid": "info-1", "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString(payload)
	h := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPSS(rand.Reader, j.key, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// infoAuthAnswer performs the /auth exchange's response half:
// decapsulate the gateway's answer and derive the session key.
func infoAuthAnswer(t *testing.T, raw []byte, dk *appgw.HybridDecapsulationKey) (string, []byte) {
	t.Helper()
	var authResp struct {
		SessionID     string `json:"sessionId"`
		KemCiphertext string `json:"kemCiphertext"`
	}
	if err := json.Unmarshal(raw, &authResp); err != nil {
		t.Fatal(err)
	}
	ct, err := base64.StdEncoding.DecodeString(authResp.KemCiphertext)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	sessKey, err := appgw.DeriveSessionKey(shared, authResp.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	return authResp.SessionID, sessKey
}

func infoOAuthLogin(t *testing.T, baseURL string, jwks *infoJWKS, claims map[string]any) (string, []byte) {
	t.Helper()
	dk, err := appgw.GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	ek := dk.EncapsulationKey()
	nonceHash := sha256.Sum256(ek)
	claims["nonce"] = base64.RawURLEncoding.EncodeToString(nonceHash[:])
	token := jwks.mint(t, claims)
	body, _ := json.Marshal(map[string]any{
		"provider": "google",
		"idToken":  token,
		"kemKey":   base64.StdEncoding.EncodeToString(ek),
	})
	resp, err := http.Post(baseURL+"/auth", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/auth status = %d, body = %s", resp.StatusCode, raw)
	}
	return infoAuthAnswer(t, raw, dk)
}

func infoPubkeyLogin(t *testing.T, baseURL string, priv ed25519.PrivateKey) (string, []byte) {
	t.Helper()
	pub := priv.Public().(ed25519.PublicKey)
	resp, err := http.Post(baseURL+"/auth/challenge", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/auth/challenge status = %d, body = %s", resp.StatusCode, raw)
	}
	var chal struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(raw, &chal); err != nil {
		t.Fatal(err)
	}
	dk, err := appgw.GenerateHybridKey()
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, appgw.LoginMessage(chal.Challenge))
	body, _ := json.Marshal(map[string]any{
		"provider":  "pubkey",
		"publicKey": base64.StdEncoding.EncodeToString(pub),
		"kemType":   appgw.KemTypeX25519MLKEM768,
		"kemKey":    base64.StdEncoding.EncodeToString(dk.EncapsulationKey()),
		"challenge": chal.Challenge,
		"signature": base64.StdEncoding.EncodeToString(sig),
	})
	resp2, err := http.Post(baseURL+"/auth", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	raw, _ = io.ReadAll(resp2.Body)
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("/auth status = %d, body = %s", resp2.StatusCode, raw)
	}
	return infoAuthAnswer(t, raw, dk)
}

// infoDataRequest sends one sealed business request through
// the gateway and returns the opened response body.
func infoDataRequest(t *testing.T, baseURL, sessionID string, sessKey []byte, seq uint64, target string) []byte {
	t.Helper()
	env, err := appgw.SealRequest(sessKey, seq, http.MethodPost, target, []byte("ping"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := appgw.EncodeEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, baseURL+target, strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Session-Id", sessionID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("data request status = %d, body = %s", resp.StatusCode, raw)
	}
	respEnv, err := appgw.DecodeEnvelope(raw)
	if err != nil {
		t.Fatalf("response not an envelope: %v (%s)", err, raw)
	}
	_, plain, err := appgw.OpenResponse(sessKey, respEnv)
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

// infoFixturePluginC is the C fixture business library for the
// client information query: its request targets name the probe
// each request runs against the framework's client_info
// callback, and the probe's outcome is the response body.
//
//	/info           query own id and an unknown id, answer
//	                {"self": ..., "unknown": ...}
//	/info-after-end query own id, answer and end the client
//	                with the empty send, then query own id
//	                again; the before/after outcome is kept for
//	                /probe-report
//	/probe-report   answer the kept report
const infoFixturePluginC = `
#include "ratls_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const RatlsFrameworkAPI *fw;
static char req_buf[65536];
static size_t req_len;
static char saved_report[256];
/* 0 = no report, 1 = the after-end probe has ended its client
 * but not yet recorded its outcome, 2 = recorded. The probe's
 * record is written after its client ends, which is also the
 * moment its caller sees the response complete: /probe-report
 * waits out state 1 so it never reads the record early. */
static volatile int report_state;

static int query_json(uint64_t id, char *dst, size_t dst_size) {
	char *out = NULL, *err = NULL;
	if (fw->client_info(id, &out, &err) != 0) {
		if (err != NULL) fw->free_string(err);
		return -1;
	}
	if (out == NULL) {
		snprintf(dst, dst_size, "null");
		return 0;
	}
	snprintf(dst, dst_size, "%s", out);
	fw->free_string(out);
	return 0;
}

static int send_response(uint64_t id, const char *content_type, const char *body) {
	char resp[20480];
	int n = snprintf(resp, sizeof resp,
		"HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %zu\r\n\r\n%s",
		content_type, strlen(body), body);
	if (n < 0 || (size_t)n >= sizeof resp) return -1;
	if (fw->client_send(id, resp, (size_t)n) != 0) return -1;
	if (fw->client_send(id, NULL, 0) != 0) return -1;
	return 0;
}

static int ev_open(uint64_t id) { (void)id; req_len = 0; return 0; }
static int ev_close(uint64_t id) { (void)id; return 0; }

static int ev_data(uint64_t id, const void *data, size_t len) {
	if (len != 0) {
		if (req_len + len > sizeof req_buf) return 1;
		memcpy(req_buf + req_len, data, len);
		req_len += len;
		return 0;
	}
	char path[64] = "";
	{
		char line[192];
		size_t i = 0;
		while (i + 1 < sizeof line && i < req_len && req_buf[i] != '\r' && req_buf[i] != '\n') {
			line[i] = req_buf[i];
			i++;
		}
		line[i] = '\0';
		char method[16] = "";
		if (sscanf(line, "%15s %63s", method, path) != 2) return 1;
	}
	if (strcmp(path, "/info") == 0) {
		char self[8192], unknown[8192], body[16640];
		if (query_json(id, self, sizeof self) != 0) return 1;
		if (query_json(987654321, unknown, sizeof unknown) != 0) return 1;
		snprintf(body, sizeof body, "{\"self\":%s,\"unknown\":%s}", self, unknown);
		return send_response(id, "application/json", body) == 0 ? 0 : 1;
	}
	if (strcmp(path, "/info-after-end") == 0) {
		char scratch[8192];
		int before = query_json(id, scratch, sizeof scratch) == 0 && strcmp(scratch, "null") != 0;
		char resp[128];
		/* No Content-Length: the body is delimited by the end
		 * of the client itself, so the reader is still waiting
		 * when the empty send below retires the id, and the
		 * after query runs against a certainly-ended client. */
		int n = snprintf(resp, sizeof resp,
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nended");
		report_state = 1;
		if (fw->client_send(id, resp, (size_t)n) != 0) return 1;
		if (fw->client_send(id, NULL, 0) != 0) return 1;
		int after = query_json(id, scratch, sizeof scratch) == 0 && strcmp(scratch, "null") != 0;
		snprintf(saved_report, sizeof saved_report, "before=%d after=%d", before, after);
		report_state = 2;
		return 0;
	}
	if (strcmp(path, "/probe-report") == 0) {
		int waited = 0;
		while (report_state == 1 && waited < 5000) {
			usleep(1000);
			waited++;
		}
		return send_response(id, "text/plain", saved_report) == 0 ? 0 : 1;
	}
	return send_response(id, "text/plain", "unknown path") == 0 ? 0 : 1;
}

static RatlsPluginEvents events = {2, ev_open, ev_data, ev_close};

int RatlsPluginStart(const RatlsFrameworkAPI *api, const RatlsPluginEvents **events_out) {
	fw = api;
	*events_out = &events;
	return 0;
}
`

type infoReport struct {
	Self    *pluginapi.ClientInfo `json:"self"`
	Unknown *pluginapi.ClientInfo `json:"unknown"`
}

// The client information query end to end, through the C
// framework API: a real gateway over the real plugin transport
// with the fixture business library behind it. Both login
// methods are exercised; for each, the plugin's answer for the
// requesting client's id must be the information that login
// verified, item for item, and the negative cases (unknown id,
// a client with no session behind it, a query after the client
// has ended) must answer "no information", never an error and
// never another client's facts.
func TestPluginClientInfoEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not available")
	}
	dir := t.TempDir()
	pluginapiDir, err := filepath.Abs("../../pluginapi")
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "infoplugin.c")
	if err := os.WriteFile(src, []byte(infoFixturePluginC), 0o644); err != nil {
		t.Fatal(err)
	}
	pluginPath := filepath.Join(dir, "business-info.so")
	cmd := exec.Command("gcc", "-shared", "-fPIC", "-I"+pluginapiDir, "-o", pluginPath, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gcc: %v\n%s", err, out)
	}

	repo := newInfoSessions()
	frameworkServices.sessions = repo
	defer func() { frameworkServices.sessions = nil }()

	transport, err := loadAndStartPlugin(pluginPath, nil)
	if err != nil {
		t.Fatalf("load fixture plugin: %v", err)
	}

	jwks := newInfoJWKS(t)
	verifier := appgw.NewOAuthVerifier([]string{"info-client"}, nil)
	verifier.GoogleJWKSURL = jwks.srv.URL
	loginKeys := &infoLoginKeys{}
	gw := appgw.NewServer(verifier, repo, transport)
	gw.Signer = newInfoSigner(t)
	gw.LoginKeys = loginKeys
	ts := httptest.NewServer(gw.Handler())
	defer ts.Close()

	// OAuth login: the token carries claims beyond the
	// verifier's own working set (email, name) to prove the
	// retained set is the whole verified token.
	oauthClaims := map[string]any{
		"iss":   "https://accounts.google.com",
		"aud":   "info-client",
		"sub":   "info-user",
		"exp":   time.Now().Add(time.Hour).Unix(),
		"email": "info-user@example.com",
		"name":  "Info User",
	}
	oauthSession, oauthKey := infoOAuthLogin(t, ts.URL, jwks, oauthClaims)

	plain := infoDataRequest(t, ts.URL, oauthSession, oauthKey, 1, "/info")
	var rep infoReport
	if err := json.Unmarshal(plain, &rep); err != nil {
		t.Fatalf("plugin report is not the expected JSON: %v (%s)", err, plain)
	}
	if rep.Unknown != nil {
		t.Fatalf("unknown client id yielded information: %+v", rep.Unknown)
	}
	if rep.Self == nil {
		t.Fatal("the OAuth client's own id yielded no information")
	}
	if rep.Self.UserID != "info-user" || rep.Self.Provider != "google" {
		t.Fatalf("OAuth client info identity = (%q, %q), want (info-user, google)", rep.Self.UserID, rep.Self.Provider)
	}
	if rep.Self.Pubkey != nil {
		t.Fatalf("OAuth client info carries public-key details: %+v", rep.Self.Pubkey)
	}
	if rep.Self.OAuth == nil {
		t.Fatal("OAuth client info carries no OAuth details")
	}
	for name, want := range map[string]any{
		"sub":   "info-user",
		"iss":   "https://accounts.google.com",
		"aud":   "info-client",
		"email": "info-user@example.com",
		"name":  "Info User",
	} {
		if got := rep.Self.OAuth.Claims[name]; got != want {
			t.Fatalf("OAuth claim %q = %v, want %v", name, got, want)
		}
	}
	if _, ok := rep.Self.OAuth.Claims["nonce"]; !ok {
		t.Fatal("OAuth claim set lost the nonce claim the token carried")
	}

	// Public-key login: an ed25519 key registered for the one
	// hybrid negotiation type.
	_, pubPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubKey := pubPriv.Public().(ed25519.PublicKey)
	loginKeys.register(appgw.LoginKeyTypeEd25519, pubKey, []string{appgw.KemTypeX25519MLKEM768})
	wantPubUser := appgw.LoginUserID(pubKey)
	pubSession, pubSessKey := infoPubkeyLogin(t, ts.URL, pubPriv)

	plain = infoDataRequest(t, ts.URL, pubSession, pubSessKey, 1, "/info")
	rep = infoReport{}
	if err := json.Unmarshal(plain, &rep); err != nil {
		t.Fatalf("plugin report is not the expected JSON: %v (%s)", err, plain)
	}
	if rep.Unknown != nil {
		t.Fatalf("unknown client id yielded information: %+v", rep.Unknown)
	}
	if rep.Self == nil {
		t.Fatal("the public-key client's own id yielded no information")
	}
	if rep.Self.UserID != wantPubUser || rep.Self.Provider != "pubkey" {
		t.Fatalf("public-key client info identity = (%q, %q), want (%q, pubkey)", rep.Self.UserID, rep.Self.Provider, wantPubUser)
	}
	if rep.Self.OAuth != nil {
		t.Fatalf("public-key client info carries OAuth details: %+v", rep.Self.OAuth)
	}
	if rep.Self.Pubkey == nil {
		t.Fatal("public-key client info carries no public-key details")
	}
	if rep.Self.Pubkey.KeyHash != wantPubUser ||
		rep.Self.Pubkey.KeyType != appgw.LoginKeyTypeEd25519 ||
		len(rep.Self.Pubkey.KemTypes) != 1 ||
		rep.Self.Pubkey.KemTypes[0] != appgw.KemTypeX25519MLKEM768 {
		t.Fatalf("public-key details = %+v, want hash %q, type %q, kemTypes [%q]",
			rep.Self.Pubkey, wantPubUser, appgw.LoginKeyTypeEd25519, appgw.KemTypeX25519MLKEM768)
	}

	// A client with no session behind it (the transport driven
	// directly, no gateway, no session header) has no verified
	// information: the plugin's own-id query answers null.
	direct := &http.Client{Timeout: 10 * time.Second, Transport: transport}
	resp, err := direct.Post("http://business/info", "text/plain", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	directBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var directRep infoReport
	if err := json.Unmarshal(directBody, &directRep); err != nil {
		t.Fatalf("sessionless report is not the expected JSON: %v (%s)", err, directBody)
	}
	if directRep.Self != nil || directRep.Unknown != nil {
		t.Fatalf("sessionless client yielded information: %s", directBody)
	}

	// After the client ends (the plugin's own empty send), its
	// information is no longer queryable, while it was
	// queryable the moment before.
	plain = infoDataRequest(t, ts.URL, oauthSession, oauthKey, 2, "/info-after-end")
	if string(plain) != "ended" {
		t.Fatalf("/info-after-end answered %q, want %q", plain, "ended")
	}
	resp, err = direct.Get("http://business/probe-report")
	if err != nil {
		t.Fatal(err)
	}
	reportBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(reportBody) != "before=1 after=0" {
		t.Fatalf("after-end probe report = %q, want %q", reportBody, "before=1 after=0")
	}

	// The other session's client, asked for its own id after
	// all this, still gets exactly its own information.
	plain = infoDataRequest(t, ts.URL, pubSession, pubSessKey, 2, "/info")
	rep = infoReport{}
	if err := json.Unmarshal(plain, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Self == nil || rep.Self.UserID != wantPubUser {
		t.Fatalf("public-key client re-query = %+v, want its own %q", rep.Self, wantPubUser)
	}
}
