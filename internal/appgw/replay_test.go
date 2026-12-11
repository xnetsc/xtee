package appgw

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// replayClock is a manually advanced clock for the replay tests:
// the store's Now is bound to it, so window movement is exact.
type replayClock struct{ now int64 }

func (c *replayClock) Now() time.Time { return time.Unix(c.now, 0) }

func newReplayStore(clk *replayClock) (*SessionStore, *stubDB) {
	db := &stubDB{sessions: map[string][]any{}}
	return &SessionStore{DB: db, TTL: 24 * time.Hour, Now: clk.Now}, db
}

func mustRecord(t *testing.T, s *SessionStore, id string, seq uint64, want bool) {
	t.Helper()
	got, err := s.RecordSequence(context.Background(), id, seq)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("RecordSequence(seq=%d) = %v, want %v", seq, got, want)
	}
}

// TestRecordSequenceSlidingWindow walks the sliding-window rule
// through the exact scenario the rule defines, on an injected
// clock: in-window duplicates are caught by the recorded set,
// slid-out sequences are caught by the watermark, and an unseen
// sequence at or below the watermark is rejected while one above
// it is accepted.
func TestRecordSequenceSlidingWindow(t *testing.T) {
	ctx := context.Background()
	clk := &replayClock{now: 1_000_000}
	store, db := newReplayStore(clk)
	key := []byte("0123456789abcdef0123456789abcdef")
	sess, err := store.Create(ctx, "user-1", "google", key)
	if err != nil {
		t.Fatal(err)
	}
	rec := func(seq uint64, want bool) {
		t.Helper()
		mustRecord(t, store, sess.ID, seq, want)
	}

	// t=0: seq 10 accepted.
	rec(10, true)
	// t=30: the duplicate of 10 is still in the window and is
	// rejected; unseen seq 5 is above the watermark (0) and is
	// accepted. No ordering is required.
	clk.now += 30
	rec(10, false)
	rec(5, true)
	// t=61: seq 10 (arrival t=0) has slid out; the watermark is
	// now 10. Never-seen seq 7 is at or below it and is rejected;
	// seq 11 is above it and accepted. Seq 5 (arrival t=30) is
	// still in the window, so its duplicate is rejected by the
	// recorded set.
	clk.now += 31
	rec(7, false)
	rec(11, true)
	rec(5, false)
	// t=91: seq 5 (arrival t=30) has slid out too; its repeat is
	// rejected by the watermark, which stays at 10.
	clk.now += 30
	rec(5, false)

	// After the evictions the database holds only the in-window
	// rows and the persisted watermark.
	if got := db.seqs[sess.ID]; len(got) != 1 || got[11] != 1_000_061 {
		t.Fatalf("stored sequence rows = %v, want only seq 11 at t=61", got)
	}
	if wm := db.watermarks[sess.ID]; wm != 10 {
		t.Fatalf("stored watermark = %d, want 10", wm)
	}

	// A long idle gap evicts everything on the next arrival; the
	// watermark rises to the largest slid-out sequence (11), so
	// seq 3 is rejected and seq 12 is accepted.
	clk.now += 10000
	rec(3, false)
	rec(12, true)
	if wm := db.watermarks[sess.ID]; wm != 11 {
		t.Fatalf("stored watermark after idle gap = %d, want 11", wm)
	}
}

// TestRecordSequenceOutOfOrder: distinct sequences in arbitrary
// order are all accepted; each repeat is rejected.
func TestRecordSequenceOutOfOrder(t *testing.T) {
	clk := &replayClock{now: 2_000_000}
	store, _ := newReplayStore(clk)
	ctx := context.Background()
	sess, err := store.Create(ctx, "user-1", "google", cacheTestKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, seq := range []uint64{5, 3, 9, 1, 7} {
		mustRecord(t, store, sess.ID, seq, true)
	}
	for _, seq := range []uint64{5, 3, 9, 1, 7} {
		mustRecord(t, store, sess.ID, seq, false)
	}
}

// TestRecordSequenceExpiryDeletesReplayState: when a session
// expires, its sequence rows and watermark row are deleted with
// it.
func TestRecordSequenceExpiryDeletesReplayState(t *testing.T) {
	ctx := context.Background()
	clk := &replayClock{now: 3_000_000}
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour, Now: clk.Now}
	sess, err := store.Create(ctx, "user-1", "google", cacheTestKey)
	if err != nil {
		t.Fatal(err)
	}
	mustRecord(t, store, sess.ID, 1, true)
	mustRecord(t, store, sess.ID, 2, true)
	// Push a sequence out of the window so a watermark row exists.
	clk.now += 3600
	mustRecord(t, store, sess.ID, 3, true)
	if _, ok := db.watermarks[sess.ID]; !ok {
		t.Fatal("expected a watermark row before expiry")
	}
	// The session itself has now expired (TTL is one hour): Get
	// reports it missing and deletes everything.
	clk.now += 1
	got, err := store.Get(ctx, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("expired session returned: %+v", got)
	}
	if _, ok := db.sessions[sess.ID]; ok {
		t.Fatal("session row still present after expiry")
	}
	if n := len(db.seqs[sess.ID]); n != 0 {
		t.Fatalf("%d sequence rows remain after expiry", n)
	}
	if _, ok := db.watermarks[sess.ID]; ok {
		t.Fatal("watermark row still present after expiry")
	}
}

// TestCachedRecordSequenceTwoInstances: two caches over the same
// store do not share their mirrors, so a duplicate submitted to
// the second instance is decided (and rejected) by the database.
func TestCachedRecordSequenceTwoInstances(t *testing.T) {
	ctx := context.Background()
	clk := &replayClock{now: 4_000_000}
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour, Now: clk.Now}
	sess, err := store.Create(ctx, "user-1", "google", cacheTestKey)
	if err != nil {
		t.Fatal(err)
	}
	c1 := NewCachedSessions(store)
	c2 := NewCachedSessions(store)
	accept := func(c *CachedSessions, seq uint64, want bool) {
		t.Helper()
		got, err := c.RecordSequence(ctx, sess.ID, seq)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("RecordSequence(seq=%d) = %v, want %v", seq, got, want)
		}
	}
	accept(c1, 7, true)
	accept(c2, 7, false) // the database has the record, c2's mirror does not
	accept(c1, 7, false) // c1's mirror has it
	accept(c2, 8, true)  // a fresh sequence is fine on either instance
	accept(c1, 8, false)
}

// TestCachedRecordSequenceFastPathSkipsDatabase: a duplicate the
// cache mirror already condemns is rejected without any database
// statement.
func TestCachedRecordSequenceFastPathSkipsDatabase(t *testing.T) {
	cached, store, counting, _ := newCachedSessions(time.Hour)
	ctx := context.Background()
	sess, err := store.Create(ctx, "user-1", "google", cacheTestKey)
	if err != nil {
		t.Fatal(err)
	}
	got, err := cached.RecordSequence(ctx, sess.ID, 7)
	if err != nil {
		t.Fatal(err)
	}
	if !got {
		t.Fatal("first RecordSequence rejected, want accepted")
	}
	counting.queries, counting.executes = 0, 0
	got, err = cached.RecordSequence(ctx, sess.ID, 7)
	if err != nil {
		t.Fatal(err)
	}
	if got {
		t.Fatal("duplicate RecordSequence accepted, want rejected")
	}
	if counting.queries != 0 || counting.executes != 0 {
		t.Fatalf("fast-path rejection touched the database: %d queries, %d executes",
			counting.queries, counting.executes)
	}
}

// TestForwardRejectsReplayedSequence drives the gateway: the same
// sealed request submitted twice reaches the business logic once;
// the second submission is refused with 409. Distinct sequences
// in arbitrary order are all forwarded, and the response envelope
// carries the request's sequence.
func TestForwardRejectsReplayedSequence(t *testing.T) {
	sock := "@appgw-test-" + t.Name()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var calls atomic.Int64
	biz := http.NewServeMux()
	biz.HandleFunc("/notes", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"stored":true}`))
	})
	go func() { _ = http.Serve(ln, biz) }()

	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	key := []byte("0123456789abcdef0123456789abcdef")
	ctx := context.Background()
	sess, err := store.Create(ctx, "user-1", "google", key)
	if err != nil {
		t.Fatal(err)
	}
	sess2, err := store.Create(ctx, "user-1", "google", key)
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(nil, store, sock)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	post := func(sessionID string, seq uint64) (int, []byte) {
		t.Helper()
		env, err := SealRequest(key, seq, http.MethodPost, "/notes", []byte(`{"body":"x"}`))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := EncodeEnvelope(env)
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/notes", strings.NewReader(string(body)))
		req.Header.Set("X-Session-Id", sessionID)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	status, raw := post(sess.ID, 1)
	if status != http.StatusCreated {
		t.Fatalf("first submission status = %d, body = %s", status, raw)
	}
	respEnv, err := DecodeEnvelope(raw)
	if err != nil {
		t.Fatalf("response not an envelope: %v", err)
	}
	if respEnv.Seq != 1 {
		t.Fatalf("response sequence = %d, want the request's 1", respEnv.Seq)
	}
	sealedStatus, sealedBody, err := OpenResponse(key, respEnv)
	if err != nil {
		t.Fatalf("response envelope does not open: %v", err)
	}
	if sealedStatus != http.StatusCreated || string(sealedBody) != `{"stored":true}` {
		t.Fatalf("sealed response = (%d, %s), want (201, stored)", sealedStatus, sealedBody)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("business handler invoked %d times, want 1", n)
	}

	status, _ = post(sess.ID, 1)
	if status != http.StatusConflict {
		t.Fatalf("replayed submission status = %d, want 409", status)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("business handler invoked %d times after replay, want 1", n)
	}

	status, _ = post(sess.ID, 2)
	if status != http.StatusCreated {
		t.Fatalf("fresh sequence status = %d, want 201", status)
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("business handler invoked %d times, want 2", n)
	}

	// Out-of-order sequences on another session are all served.
	for _, seq := range []uint64{5, 3, 9} {
		status, _ := post(sess2.ID, seq)
		if status != http.StatusCreated {
			t.Fatalf("out-of-order seq %d status = %d, want 201", seq, status)
		}
	}
	if n := calls.Load(); n != 5 {
		t.Fatalf("business handler invoked %d times, want 5", n)
	}
}

// TestEnvelopeTamperedSequenceFailsOpen: the sequence is GCM
// additional data, so editing it on a captured envelope makes the
// envelope undecryptable.
func TestEnvelopeTamperedSequenceFailsOpen(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	env, err := Seal(key, 7, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(key, env); err != nil {
		t.Fatalf("untampered envelope does not open: %v", err)
	}
	tampered := *env
	tampered.Seq = 8
	if _, err := Open(key, &tampered); err == nil {
		t.Fatal("envelope with an altered sequence opened, want failure")
	}
}
