package appclient_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appclient"
	"github.com/rqlite/rqlite/v10/internal/appgw"
)

// Tests in this file pin the client side of the streaming
// envelope mode and, through a gateway wired to a plugin-like
// streaming transport, the end-to-end timing property that
// makes the mode a stream at all: the business logic receives
// and processes the first frame while the sender still holds
// the request open, and the client opens the first response
// frame while the business logic is still producing the tail.
// Everything runs in-process (the direct test form); no SGX
// hardware is involved.

var streamClientKey = []byte("0123456789abcdef0123456789abcdef")

// fakeSessions is an in-memory appgw.SessionRepository with
// accept-each-sequence-once replay judgement.
type fakeSessions struct {
	mu   sync.Mutex
	byID map[string]*appgw.Session
	seen map[string]map[uint64]bool
}

func newFakeSessions() *fakeSessions {
	return &fakeSessions{byID: map[string]*appgw.Session{}, seen: map[string]map[uint64]bool{}}
}

func (f *fakeSessions) Create(_ context.Context, userID, provider string, key []byte) (*appgw.Session, error) {
	return f.CreateWithID(context.Background(), "session-1", userID, provider, key, nil)
}

func (f *fakeSessions) CreateWithID(_ context.Context, id, userID, provider string, key []byte, details *appgw.SessionDetails) (*appgw.Session, error) {
	s := &appgw.Session{ID: id, UserID: userID, Provider: provider, Key: key, ExpiresAt: time.Now().Add(time.Hour).Unix(), Details: details}
	f.mu.Lock()
	f.byID[id] = s
	f.mu.Unlock()
	return s, nil
}

func (f *fakeSessions) Get(_ context.Context, id string) (*appgw.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.byID[id], nil
}

func (f *fakeSessions) Delete(_ context.Context, id string) error {
	f.mu.Lock()
	delete(f.byID, id)
	f.mu.Unlock()
	return nil
}

func (f *fakeSessions) UpdateKey(_ context.Context, id string, key []byte) error {
	f.mu.Lock()
	if s := f.byID[id]; s != nil {
		s.Key = key
	}
	f.mu.Unlock()
	return nil
}

func (f *fakeSessions) RecordSequence(_ context.Context, sessionID string, seq uint64) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.seen[sessionID]
	if m == nil {
		m = map[uint64]bool{}
		f.seen[sessionID] = m
	}
	if m[seq] {
		return false, nil
	}
	m[seq] = true
	return true, nil
}

// pluginLikeTransport stands in for the host's plugin
// transport with the property the timing test turns on: the
// business handler receives the forwarded request as a live
// stream (it can read the head of the body while the tail is
// still being produced), and RoundTrip returns the response
// head as soon as the handler first writes, the response body
// streaming behind it through a pipe.
type pluginLikeTransport struct{ h http.Handler }

type pluginResponseWriter struct {
	header http.Header
	pipe   *io.PipeWriter
	status int
	ready  chan struct{}
	once   sync.Once
}

func (w *pluginResponseWriter) Header() http.Header { return w.header }

func (w *pluginResponseWriter) WriteHeader(code int) {
	w.status = code
	w.once.Do(func() { close(w.ready) })
}

func (w *pluginResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.pipe.Write(p)
}

func (t pluginLikeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	pr, pw := io.Pipe()
	rw := &pluginResponseWriter{header: make(http.Header), pipe: pw, ready: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer pw.Close()
		breq := req.Clone(req.Context())
		breq.RequestURI = ""
		t.h.ServeHTTP(rw, breq)
		rw.once.Do(func() { close(rw.ready) })
	}()
	select {
	case <-rw.ready:
	case <-done:
	}
	status := rw.status
	if status == 0 {
		status = http.StatusOK
	}
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     rw.header,
		Body:       pr,
		Request:    req,
	}, nil
}

func waitChan[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(20 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

func TestStreamEndToEndTiming(t *testing.T) {
	const (
		chunk1 = `{"body":"first part`
		chunk2 = `, second part"}`
		respA  = `{"stored":`
		respB  = `true}`
	)
	bizGotFirst := make(chan string, 1)
	bizGotRest := make(chan string, 1)
	bizWroteB := make(chan struct{})
	bizErr := make(chan error, 1)
	releaseResp := make(chan struct{})

	biz := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, len(chunk1))
		if _, err := io.ReadFull(r.Body, buf); err != nil {
			bizErr <- fmt.Errorf("business read of the first chunk: %w", err)
			return
		}
		bizGotFirst <- string(buf)
		rest, err := io.ReadAll(r.Body)
		if err != nil {
			bizErr <- fmt.Errorf("business read of the rest: %w", err)
			return
		}
		bizGotRest <- string(rest)
		w.WriteHeader(http.StatusCreated)
		if _, err := w.Write([]byte(respA)); err != nil {
			bizErr <- fmt.Errorf("business first write: %w", err)
			return
		}
		<-releaseResp
		if _, err := w.Write([]byte(respB)); err != nil {
			bizErr <- fmt.Errorf("business second write: %w", err)
			return
		}
		close(bizWroteB)
	})

	sessions := newFakeSessions()
	sess, err := sessions.Create(context.Background(), "user-1", "google", streamClientKey)
	if err != nil {
		t.Fatal(err)
	}
	srv := appgw.NewServer(nil, sessions, pluginLikeTransport{biz})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	pipeR, pipeW := io.Pipe()
	sealed, err := appclient.SealRequestStream(streamClientKey, 1, http.MethodPost, "/notes", pipeR)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/notes", sealed)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Session-Id", sess.ID)
	req.Header.Set(appgw.StreamHeader, "1")
	type doResult struct {
		resp *http.Response
		err  error
	}
	doCh := make(chan doResult, 1)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		doCh <- doResult{resp, err}
	}()

	// The sender produces the first piece and nothing more:
	// the pipe stays open and the second piece unwritten.
	if _, err := pipeW.Write([]byte(chunk1)); err != nil {
		t.Fatal(err)
	}
	// The business logic must receive that piece while the
	// request is still open in exactly that state.
	select {
	case got := <-bizGotFirst:
		if got != chunk1 {
			t.Fatalf("business logic received %q as the first piece, want %q", got, chunk1)
		}
	case err := <-bizErr:
		t.Fatal(err)
	case <-time.After(20 * time.Second):
		t.Fatal("business logic did not receive the first frame while the sender was still holding the request open")
	}

	// Only now does the sender produce the rest and close.
	if _, err := pipeW.Write([]byte(chunk2)); err != nil {
		t.Fatal(err)
	}
	if err := pipeW.Close(); err != nil {
		t.Fatal(err)
	}
	if got := waitChan(t, bizGotRest, "the business logic to receive the request tail"); got != chunk2 {
		t.Fatalf("business logic received %q as the request tail, want %q", got, chunk2)
	}

	resp := waitChan(t, doCh, "the gateway response").resp
	if resp == nil {
		t.Fatal("gateway response is nil")
	}
	defer resp.Body.Close()
	if resp.Header.Get(appgw.StreamHeader) != "1" {
		t.Fatalf("response carries no stream declaration, headers = %v", resp.Header)
	}
	status, body, err := appclient.OpenResponseStream(streamClientKey, 1, resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusCreated {
		t.Fatalf("streamed response status = %d, want %d", status, http.StatusCreated)
	}
	// The first response frame's plaintext opens now, while
	// the business logic is still holding back the tail: it
	// has written respA only and is parked on releaseResp.
	head := make([]byte, len(respA))
	if _, err := io.ReadFull(body, head); err != nil {
		t.Fatalf("reading the first response frame: %v", err)
	}
	if string(head) != respA {
		t.Fatalf("first response frame plaintext = %q, want %q", head, respA)
	}
	select {
	case <-bizWroteB:
		t.Fatal("business logic finished the response before the client opened its first frame; the timing assertion is void")
	default:
	}
	close(releaseResp)
	tail, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	if string(tail) != respB {
		t.Fatalf("response tail = %q, want %q", tail, respB)
	}
	waitChan(t, bizWroteB, "the business logic to finish the response")
	select {
	case err := <-bizErr:
		t.Fatal(err)
	default:
	}
}

func TestOpenResponseStreamSeqMismatch(t *testing.T) {
	var buf bytes.Buffer
	sw, err := appgw.SealResponseStream(&buf, streamClientKey, 7)
	if err != nil {
		t.Fatal(err)
	}
	payload := append([]byte{0, 201}, []byte("created")...)
	if _, err := sw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := sw.Close(); err != nil {
		t.Fatal(err)
	}
	wire := buf.Bytes()

	if _, _, err := appclient.OpenResponseStream(streamClientKey, 9, bytes.NewReader(wire)); err == nil ||
		!strings.Contains(err.Error(), "does not match") {
		t.Fatalf("stream answering another sequence: error = %v, want a sequence mismatch", err)
	}
	status, body, err := appclient.OpenResponseStream(streamClientKey, 7, bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	if status != 201 {
		t.Fatalf("status = %d, want 201", status)
	}
	plain, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != "created" {
		t.Fatalf("body = %q", plain)
	}
}

func TestOpenResponseStreamTruncated(t *testing.T) {
	var buf bytes.Buffer
	sw, err := appgw.SealResponseStream(&buf, streamClientKey, 3)
	if err != nil {
		t.Fatal(err)
	}
	payload := append([]byte{0, 200}, []byte("partial")...)
	if _, err := sw.Write(payload); err != nil {
		t.Fatal(err)
	}
	// No Close: the stream has no final frame.
	status, body, err := appclient.OpenResponseStream(streamClientKey, 3, bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if status != 200 {
		t.Fatalf("status = %d, want 200", status)
	}
	plain, err := io.ReadAll(body)
	if string(plain) != "partial" {
		t.Fatalf("verified plaintext before the break = %q", plain)
	}
	if !errors.Is(err, appgw.ErrStreamTruncated) {
		t.Fatalf("read error = %v, want ErrStreamTruncated", err)
	}
}

func TestSealRequestStreamEmptyPayload(t *testing.T) {
	r, err := appclient.SealRequestStream(streamClientKey, 4, http.MethodPost, "/notes", strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	seq, sr, err := appgw.OpenRequestStream(bytes.NewReader(wire), streamClientKey, http.MethodPost, "/notes")
	if err != nil {
		t.Fatal(err)
	}
	if seq != 4 {
		t.Fatalf("stream sequence = %d, want 4", seq)
	}
	plain, err := io.ReadAll(sr)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) != 0 {
		t.Fatalf("empty stream carried %q", plain)
	}
}
