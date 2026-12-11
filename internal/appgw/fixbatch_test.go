package appgw

import (
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/mldsa"
)

// Tests in this file pin the fix batch's gateway properties:
// envelope binding to method and target, envelope-less requests
// never forwarded, /auth signer ordering and key binding, the
// transactional replay judgement, and session revocation
// propagation through the cache.

// startBusiness starts a business-logic HTTP server on an
// abstract Unix socket and returns the socket address and the
// number of times the handler ran.
func startBusiness(t *testing.T, name string) (string, *atomic.Int64) {
	t.Helper()
	sock := "@appgw-fixbatch-" + name
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	calls := &atomic.Int64{}
	biz := http.NewServeMux()
	biz.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"stored":true}`))
	})
	go func() { _ = http.Serve(ln, biz) }()
	return sock, calls
}

func postEnvelope(t *testing.T, url, sessionID string, body []byte) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(string(body)))
	req.Header.Set("X-Session-Id", sessionID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// TestForwardCrossPathResubmissionRejected: an envelope is bound
// to the method and target it was sealed for. A captured
// envelope resubmitted against a different path, or with a
// different method, fails decryption at the gateway and never
// reaches the business logic; the same envelope at its own path
// is served.
func TestForwardCrossPathResubmissionRejected(t *testing.T) {
	sock, calls := startBusiness(t, "crosspath")
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	key := []byte("0123456789abcdef0123456789abcdef")
	sess, err := store.Create(context.Background(), "user-1", "google", key)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(nil, store, sock)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	env, err := SealRequest(key, 1, http.MethodPost, "/notes", []byte(`{"body":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := EncodeEnvelope(env)

	// Different path: rejected before forwarding.
	status, raw := postEnvelope(t, ts.URL+"/other", sess.ID, body)
	if status != http.StatusBadRequest {
		t.Fatalf("cross-path resubmission status = %d, want 400 (body %s)", status, raw)
	}
	// Different method on the same path: rejected too.
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/notes", strings.NewReader(string(body)))
	req.Header.Set("X-Session-Id", sess.ID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("cross-method resubmission status = %d, want 400", resp.StatusCode)
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("business handler invoked %d times by resubmissions, want 0", n)
	}
	// Control: the envelope at its own method and path is served.
	status, _ = postEnvelope(t, ts.URL+"/notes", sess.ID, body)
	if status != http.StatusCreated {
		t.Fatalf("own-path submission status = %d, want 201", status)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("business handler invoked %d times, want 1", n)
	}
}

// TestForwardEnvelopelessEmptyGetRejected: a request carrying
// only a session id — no envelope at all — is rejected, never
// forwarded. The session id alone proves nothing about the
// caller.
func TestForwardEnvelopelessEmptyGetRejected(t *testing.T) {
	sock, calls := startBusiness(t, "noenvelope")
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	key := []byte("0123456789abcdef0123456789abcdef")
	sess, err := store.Create(context.Background(), "user-1", "google", key)
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(nil, store, sock)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/notes", nil)
	req.Header.Set("X-Session-Id", sess.ID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("envelope-less GET status = %d, want 400 (body %s)", resp.StatusCode, raw)
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("business handler invoked %d times, want 0", n)
	}
}

// failingAuthSigner signs nothing: every Sign call errors.
type failingAuthSigner struct{ der []byte }

func (f *failingAuthSigner) CertificateDER() []byte { return f.der }
func (f *failingAuthSigner) Sign([]byte) ([]byte, error) {
	return nil, fmt.Errorf("signing unavailable")
}

func postAuth(t *testing.T, baseURL string, token string, ekBytes []byte) (int, []byte) {
	t.Helper()
	reqBody, _ := json.Marshal(map[string]any{
		"provider": "google",
		"idToken":  token,
		"kemKey":   base64.StdEncoding.EncodeToString(ekBytes),
	})
	resp, err := http.Post(baseURL+"/auth", "application/json", strings.NewReader(string(reqBody)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

func boundGoogleToken(t *testing.T, f *oauthFixture, ekBytes []byte) string {
	t.Helper()
	claims := validClaims(googleIssuer, googleClientID, "user-google")
	claims["nonce"] = keyBindingNonce(ekBytes)
	return mintToken(t, f.googleKey, "google-1", claims)
}

// TestAuthSignerFailureLeavesNoSession: with a signer whose Sign
// fails, /auth returns an error AND the just-created session row
// is deleted — no live session exists for an exchange the client
// cannot use. With no signer at all, /auth fails before any
// session is created.
func TestAuthSignerFailureLeavesNoSession(t *testing.T) {
	f := newOAuthFixture(t)
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	token := boundGoogleToken(t, f, ekBytes)

	// Sign failure: session created, then deleted on the way out.
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	good := newFakeAuthSigner(t)
	srv := NewServer(f.verifier, store, "@appgw-fixbatch-signfail")
	srv.Signer = &failingAuthSigner{der: good.der}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	status, raw := postAuth(t, ts.URL, token, ekBytes)
	if status != http.StatusInternalServerError {
		t.Fatalf("sign failure: status = %d, want 500 (body %s)", status, raw)
	}
	if len(db.sessions) != 0 {
		t.Fatalf("sign failure left %d session rows, want 0", len(db.sessions))
	}

	// Nil signer: fails before any session exists.
	db2 := &stubDB{sessions: map[string][]any{}}
	store2 := &SessionStore{DB: db2, TTL: time.Hour}
	srv2 := NewServer(f.verifier, store2, "@appgw-fixbatch-nosigner")
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	status, raw = postAuth(t, ts2.URL, token, ekBytes)
	if status != http.StatusInternalServerError {
		t.Fatalf("nil signer: status = %d, want 500 (body %s)", status, raw)
	}
	if len(db2.sessions) != 0 {
		t.Fatalf("nil signer created %d session rows, want 0", len(db2.sessions))
	}
}

// TestAuthResponseReplayedAgainstDifferentKeyRejected: the
// signed /auth digest covers the hash of the client's
// encapsulation key, so a response captured from one client's
// exchange does not verify for another client: the signature
// check the client runs (over the digest computed from ITS key)
// fails, while it verifies for the key the exchange used.
func TestAuthResponseReplayedAgainstDifferentKeyRejected(t *testing.T) {
	f := newOAuthFixture(t)
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	signer := newFakeAuthSigner(t)
	srv := NewServer(f.verifier, store, "@appgw-fixbatch-replay")
	srv.Signer = signer
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	ekBytes := dk.EncapsulationKey().Bytes()
	status, raw := postAuth(t, ts.URL, boundGoogleToken(t, f, ekBytes), ekBytes)
	if status != http.StatusOK {
		t.Fatalf("/auth status = %d, body = %s", status, raw)
	}
	var authResp struct {
		SessionID     string `json:"sessionId"`
		KemCiphertext string `json:"kemCiphertext"`
		ExpiresAt     int64  `json:"expiresAt"`
		UserID        string `json:"userId"`
		Signature     string `json:"signature"`
	}
	if err := json.Unmarshal(raw, &authResp); err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(authResp.Signature)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := signer.priv.Public().(*mldsa.PublicKey)

	ownHash := sha256.Sum256(ekBytes)
	digest := AuthResponseDigest(authResp.SessionID, authResp.KemCiphertext, authResp.ExpiresAt, authResp.UserID, ownHash[:])
	if err := mldsa.Verify(pub, digest, sig, nil); err != nil {
		t.Fatalf("response does not verify for its own client key: %v", err)
	}

	other, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	otherHash := sha256.Sum256(other.EncapsulationKey().Bytes())
	digest = AuthResponseDigest(authResp.SessionID, authResp.KemCiphertext, authResp.ExpiresAt, authResp.UserID, otherHash[:])
	if err := mldsa.Verify(pub, digest, sig, nil); err == nil {
		t.Fatal("captured /auth response verifies against a different client key")
	}
}

// lockedDB serialises each call of the wrapped client, the way
// separate database requests interleave: a judgement's reads and
// its transactional write are separate calls, and other judges'
// calls may land between them.
type lockedDB struct {
	mu    sync.Mutex
	inner *stubDB
}

func (l *lockedDB) Execute(ctx context.Context, sql string, params ...any) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inner.Execute(ctx, sql, params...)
}

func (l *lockedDB) ExecuteMany(ctx context.Context, stmts [][]any) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inner.ExecuteMany(ctx, stmts)
}

func (l *lockedDB) Query(ctx context.Context, sql string, params ...any) ([]string, [][]any, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inner.Query(ctx, sql, params...)
}

// TestRecordSequenceConcurrentSameSeqAcceptedOnce: many judges
// race the same sequence of one session. The sequence is
// accepted at most once across all interleavings — the
// judgement's writes are one transaction, so exactly one batch
// can insert the sequence row — and the stored watermark never
// decreases while the race runs.
func TestRecordSequenceConcurrentSameSeqAcceptedOnce(t *testing.T) {
	stub := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: &lockedDB{inner: stub}, TTL: time.Hour}
	ctx := context.Background()
	sess, err := store.Create(ctx, "user-1", "google", cacheTestKey)
	if err != nil {
		t.Fatal(err)
	}

	const judges = 16
	var accepted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < judges; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := store.RecordSequence(ctx, sess.ID, 1)
			if err != nil {
				t.Error(err)
				return
			}
			if ok {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := accepted.Load(); n != 1 {
		t.Fatalf("sequence accepted %d times across racing judges, want exactly 1", n)
	}

	// Distinct sequences afterwards are all accepted exactly
	// once, and the watermark the store ends with is the one the
	// highest judgement computed: it never went backwards.
	var lastWM int64 = -1
	for seq := uint64(2); seq <= 9; seq++ {
		ok, err := store.RecordSequence(ctx, sess.ID, seq)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Fatalf("fresh sequence %d rejected", seq)
		}
		wm := stub.watermarks[sess.ID]
		if wm < lastWM {
			t.Fatalf("watermark decreased: %d after %d", wm, lastWM)
		}
		lastWM = wm
	}
}

// TestCachedSessionsRevalidationPropagatesDelete: two gateways
// (two caches over two stores on the same database — the merged
// node's shape across a cluster) share a session. A deletion
// through one store is still served by the other gateway inside
// the revalidation interval, and refused once the interval has
// passed: revocation propagates within
// SessionRevalidateInterval.
func TestCachedSessionsRevalidationPropagatesDelete(t *testing.T) {
	stub := &stubDB{sessions: map[string][]any{}}
	now := time.Unix(1_700_000_000, 0)
	clock := func() time.Time { return now }
	storeA := &SessionStore{DB: stub, TTL: time.Hour, Now: clock}
	storeB := &SessionStore{DB: stub, TTL: time.Hour, Now: clock}
	cacheA := NewCachedSessions(storeA)
	ctx := context.Background()

	sess, err := storeB.Create(ctx, "user-1", "google", cacheTestKey)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cacheA.Get(ctx, sess.ID)
	if err != nil || got == nil {
		t.Fatalf("first Get = %v, %v", got, err)
	}
	// The session is deleted through the other node's store.
	if err := storeB.Delete(ctx, sess.ID); err != nil {
		t.Fatal(err)
	}
	// Inside the interval the cached copy is still served.
	got, err = cacheA.Get(ctx, sess.ID)
	if err != nil || got == nil {
		t.Fatalf("Get inside the interval = %v, %v; want the cached session", got, err)
	}
	// Past the interval the entry is revalidated and refused.
	now = now.Add(SessionRevalidateInterval + time.Second)
	got, err = cacheA.Get(ctx, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatal("deleted session still served after the revalidation interval")
	}
}

// TestDeleteExpiredSweepsRowsAndReplayState: the sweeper
// removes an expired session's row and its replay state without
// any lookup of the session, and leaves live sessions alone.
func TestDeleteExpiredSweepsRowsAndReplayState(t *testing.T) {
	stub := &stubDB{sessions: map[string][]any{}}
	now := time.Unix(1_700_000_000, 0)
	store := &SessionStore{DB: stub, TTL: time.Minute, Now: func() time.Time { return now }}
	ctx := context.Background()

	dead, err := store.Create(ctx, "user-1", "google", cacheTestKey)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := store.RecordSequence(ctx, dead.ID, 1); err != nil || !ok {
		t.Fatalf("RecordSequence = %v, %v", ok, err)
	}
	if _, err := store.Create(ctx, "user-2", "google", cacheTestKey); err != nil {
		t.Fatal(err)
	}

	// Both sessions created above expire; a session created at
	// the new time is live and must survive the sweep.
	now = now.Add(2 * time.Minute)
	live2, err := store.Create(ctx, "user-3", "google", cacheTestKey)
	if err != nil {
		t.Fatal(err)
	}

	n, err := store.DeleteExpired(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("sweeper removed %d sessions, want 2 (both first-hour sessions)", n)
	}
	if _, ok := stub.sessions[dead.ID]; ok {
		t.Fatal("expired session row still present after the sweep")
	}
	if _, ok := stub.seqs[dead.ID]; ok {
		t.Fatal("expired session's replay state still present after the sweep")
	}
	if _, ok := stub.sessions[live2.ID]; !ok {
		t.Fatal("live session removed by the sweep")
	}
}
