package appgw

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

// countingDB wraps the stub DB and counts the statements the
// session store issues, so tests can prove whether the database
// was touched.
type countingDB struct {
	inner    *stubDB
	queries  int
	deletes  int
	executes int
}

func (c *countingDB) Execute(ctx context.Context, sql string, params ...any) error {
	c.executes++
	if strings.HasPrefix(sql, "DELETE FROM app_sessions") {
		c.deletes++
	}
	return c.inner.Execute(ctx, sql, params...)
}

func (c *countingDB) Query(ctx context.Context, sql string, params ...any) ([]string, [][]any, error) {
	c.queries++
	return c.inner.Query(ctx, sql, params...)
}

func (c *countingDB) ExecuteMany(ctx context.Context, stmts [][]any) error {
	c.executes++
	return c.inner.ExecuteMany(ctx, stmts)
}

func newCachedSessions(ttl time.Duration) (*CachedSessions, *SessionStore, *countingDB, *stubDB) {
	stub := &stubDB{sessions: map[string][]any{}}
	counting := &countingDB{inner: stub}
	store := &SessionStore{DB: counting, TTL: ttl}
	return NewCachedSessions(store), store, counting, stub
}

var cacheTestKey = []byte("0123456789abcdef0123456789abcdef")

// TestCachedSessionsRepeatGetsHitCache: the first Get loads from
// the database; every later Get is served from memory with no
// further database query.
func TestCachedSessionsRepeatGetsHitCache(t *testing.T) {
	cached, store, counting, _ := newCachedSessions(time.Hour)
	ctx := context.Background()
	sess, err := store.Create(ctx, "user-1", "google", cacheTestKey)
	if err != nil {
		t.Fatal(err)
	}
	counting.queries = 0
	first, err := cached.Get(ctx, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if first == nil || first.UserID != "user-1" || !bytes.Equal(first.Key, cacheTestKey) {
		t.Fatalf("first Get = %+v", first)
	}
	if counting.queries != 1 {
		t.Fatalf("first Get issued %d queries, want 1", counting.queries)
	}
	for i := 0; i < 5; i++ {
		got, err := cached.Get(ctx, sess.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got == nil || got.UserID != "user-1" || !bytes.Equal(got.Key, cacheTestKey) {
			t.Fatalf("cached Get %d = %+v", i, got)
		}
	}
	if counting.queries != 1 {
		t.Fatalf("after cached Gets, queries = %d, want still 1", counting.queries)
	}
}

// TestCachedSessionsExpiredEntryDeletedEverywhere: a cached entry
// whose expiry has passed is dropped from the cache and its row is
// deleted from the database; the store itself then reports the
// session missing.
func TestCachedSessionsExpiredEntryDeletedEverywhere(t *testing.T) {
	cached, store, counting, stub := newCachedSessions(time.Hour)
	ctx := context.Background()
	sess, err := cached.Create(ctx, "user-1", "google", cacheTestKey)
	if err != nil {
		t.Fatal(err)
	}
	// Age the cached copy past its expiry. The database row still
	// carries the original expiry; the cache hit path must judge
	// expiry itself and clean up both copies.
	cached.mu.Lock()
	cached.cache[sess.ID].ExpiresAt = time.Now().Add(-time.Minute).Unix()
	cached.mu.Unlock()

	got, err := cached.Get(ctx, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("expired cached session returned: %+v", got)
	}
	if counting.deletes != 1 {
		t.Fatalf("database deletes = %d, want 1", counting.deletes)
	}
	if _, ok := stub.sessions[sess.ID]; ok {
		t.Fatal("session row still present in the database")
	}
	cached.mu.Lock()
	_, stillCached := cached.cache[sess.ID]
	cached.mu.Unlock()
	if stillCached {
		t.Fatal("expired session still in the cache")
	}
	direct, err := store.Get(ctx, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if direct != nil {
		t.Fatalf("store Get after deletion = %+v, want missing", direct)
	}
}

// TestCachedSessionsUpdateKeyReflected: after UpdateKey, cached
// Gets serve the new key, without further database queries.
func TestCachedSessionsUpdateKeyReflected(t *testing.T) {
	cached, _, counting, _ := newCachedSessions(time.Hour)
	ctx := context.Background()
	sess, err := cached.Create(ctx, "user-1", "google", cacheTestKey)
	if err != nil {
		t.Fatal(err)
	}
	newKey := []byte("fedcba9876543210fedcba9876543210")
	if err := cached.UpdateKey(ctx, sess.ID, newKey); err != nil {
		t.Fatal(err)
	}
	counting.queries = 0
	got, err := cached.Get(ctx, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || !bytes.Equal(got.Key, newKey) {
		t.Fatalf("Get after UpdateKey key = %q, want the new key", got.Key)
	}
	if counting.queries != 0 {
		t.Fatalf("Get after UpdateKey issued %d queries, want 0 (cache hit)", counting.queries)
	}
	// The database holds the new key too: a fresh wrapper over the
	// same store loads it through the miss path.
	fresh := NewCachedSessions(cached.Store)
	loaded, err := fresh.Get(ctx, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded == nil || !bytes.Equal(loaded.Key, newKey) {
		t.Fatalf("fresh load after UpdateKey = %+v", loaded)
	}
}

// TestCachedSessionsCreateServedFromCache: a session created
// through the wrapper is in the cache immediately; the first Get
// needs no database query.
func TestCachedSessionsCreateServedFromCache(t *testing.T) {
	cached, _, counting, _ := newCachedSessions(time.Hour)
	ctx := context.Background()
	sess, err := cached.CreateWithID(ctx, "sess-fixed", "user-9", "apple", cacheTestKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	counting.queries = 0
	got, err := cached.Get(ctx, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.UserID != "user-9" || got.Provider != "apple" || !bytes.Equal(got.Key, cacheTestKey) {
		t.Fatalf("Get after Create = %+v", got)
	}
	if counting.queries != 0 {
		t.Fatalf("Get after Create issued %d queries, want 0", counting.queries)
	}
}
