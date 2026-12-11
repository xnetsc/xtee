package appgw

import (
	"context"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/clock"
)

// TestClockGateRefusesUntilInitialised: with a coordinated clock
// that has not adopted an anchor (servers configured, no
// successful sync yet), the gateway refuses every app request
// with 503: /auth even with an otherwise valid bound token, and a
// forward request even with an existing session. Once the clock
// reports initialised, the same requests are served.
func TestClockGateRefusesUntilInitialised(t *testing.T) {
	f := newOAuthFixture(t)

	// Business logic on a Unix socket.
	sock := "@appgw-test-" + t.Name()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	biz := http.NewServeMux()
	biz.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("user=" + r.Header.Get("X-User-Id")))
	})
	go func() { _ = http.Serve(ln, biz) }()

	db := &stubDB{sessions: map[string][]any{}}
	// current is the clock the gateway's time is wired to; the
	// test swaps it from an uninitialised clock (servers
	// configured, never synced) to an initialised one (no
	// servers, anchor adopted at construction).
	current := clock.New([]string{"127.0.0.1:1"}, nil)
	if current.Initialized() {
		t.Fatal("servers-configured clock must start uninitialised")
	}
	nowFn := func() time.Time { return current.Now() }
	store := &SessionStore{DB: db, TTL: time.Hour, Now: nowFn}
	f.verifier.Now = nowFn
	srv := NewServer(f.verifier, store, sock)
	srv.Signer = newFakeAuthSigner(t)
	srv.ClockReady = func() bool { return current.Initialized() }
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	postAuth := func() int {
		t.Helper()
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatal(err)
		}
		ekBytes := dk.EncapsulationKey().Bytes()
		claims := validClaims(googleIssuer, googleClientID, "user-gate")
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
		_, _ = io.ReadAll(resp.Body)
		return resp.StatusCode
	}

	// An existing session, created directly in the store.
	key := []byte("0123456789abcdef0123456789abcdef")
	sess, err := store.Create(context.Background(), "user-gate", "google", key)
	if err != nil {
		t.Fatal(err)
	}
	postForward := func() int {
		t.Helper()
		env, err := SealRequest(key, 1, http.MethodPost, "/whoami", []byte("ping"))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := EncodeEnvelope(env)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/whoami", strings.NewReader(string(body)))
		req.Header.Set("X-Session-Id", sess.ID)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.ReadAll(resp.Body)
		return resp.StatusCode
	}

	if got := postAuth(); got != http.StatusServiceUnavailable {
		t.Fatalf("/auth with uninitialised clock = %d, want 503", got)
	}
	if got := postForward(); got != http.StatusServiceUnavailable {
		t.Fatalf("forward with uninitialised clock = %d, want 503", got)
	}
	if n := len(db.sessions); n != 1 {
		t.Fatalf("sessions in store = %d, want only the pre-created one (the gated /auth created none)", n)
	}

	// Initialise the clock: the same requests are now served.
	current = clock.New(nil, nil)
	if !current.Initialized() {
		t.Fatal("no-servers clock must be initialised from construction")
	}
	if got := postAuth(); got != http.StatusOK {
		t.Fatalf("/auth with initialised clock = %d, want 200", got)
	}
	if got := postForward(); got != http.StatusOK {
		t.Fatalf("forward with initialised clock = %d, want 200", got)
	}
}
