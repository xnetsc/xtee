package appgw

import (
	"context"
	"sync"
	"time"
)

// SessionRepository is the session storage the gateway depends on:
// the database-backed SessionStore, or a caching wrapper around it
// (CachedSessions). The database is the system of record either
// way.
type SessionRepository interface {
	Create(ctx context.Context, userID, provider string, key []byte) (*Session, error)
	CreateWithID(ctx context.Context, id, userID, provider string, key []byte, details *SessionDetails) (*Session, error)
	Get(ctx context.Context, id string) (*Session, error)
	Delete(ctx context.Context, id string) error
	UpdateKey(ctx context.Context, id string, key []byte) error
	// RecordSequence judges and records one request sequence
	// number of a session under the sliding-window replay rule
	// (SessionStore.RecordSequence); it reports acceptance.
	RecordSequence(ctx context.Context, sessionID string, seq uint64) (bool, error)
}

// SessionRevalidateInterval bounds how long a cached session may
// be served without revalidating it against the database. Past
// the interval, a cache hit is revalidated (existence and expiry
// judged in the database) before it is served, so a session
// deleted through any node of the cluster — every node is a
// gateway since the merge — stops being served by every other
// node's gateway within this interval. Inside the interval the
// cached expiry is still judged on every request.
const SessionRevalidateInterval = 30 * time.Second

// replayState is the cache's mirror of one session's replay state:
// the watermark and the in-window records (sequence to arrival
// time, in Unix seconds). The mirror is a first-line check only:
// every entry in it was accepted through the database, and its
// watermark never exceeds the database's, so a rejection from the
// mirror is always sound, while an acceptance is always confirmed
// by the store.
type replayState struct {
	watermark uint64
	seen      map[uint64]int64
}

// CachedSessions wraps a SessionStore with an in-memory cache of
// session records, so the gateway does not query the database on
// every request. The database remains the system of record: every
// write goes to the database first and is then reflected in the
// cache, and a cache miss loads through the store.
//
// Expiry is judged on every request, with no exceptions: on a
// cache hit it is judged against the cached expires_at, on a miss
// the store judges it in the database. An expired cached entry is
// deleted from the cache and its row is deleted from the database,
// then reported missing.
//
// A cache is per process: another node serving the same session
// holds its own cache, populated through the same miss path. A
// cached entry is served without a database check only within
// SessionRevalidateInterval of its last validation; past that it
// is revalidated against the database before serving, so
// deletions and key updates made elsewhere take effect on this
// node within the interval rather than at the cached expiry.
type CachedSessions struct {
	Store *SessionStore

	mu        sync.Mutex
	cache     map[string]*Session
	replay    map[string]*replayState
	validated map[string]int64 // session id -> Unix seconds of its last database validation
}

// NewCachedSessions creates a caching wrapper around store.
func NewCachedSessions(store *SessionStore) *CachedSessions {
	return &CachedSessions{
		Store:     store,
		cache:     make(map[string]*Session),
		replay:    make(map[string]*replayState),
		validated: make(map[string]int64),
	}
}

func (c *CachedSessions) put(sess *Session) {
	cp := *sess
	c.mu.Lock()
	c.cache[sess.ID] = &cp
	c.validated[sess.ID] = c.Store.now().Unix()
	c.mu.Unlock()
}

// evict drops a session's cached state (record, replay mirror,
// validation stamp).
func (c *CachedSessions) evict(id string) {
	c.mu.Lock()
	delete(c.cache, id)
	delete(c.replay, id)
	delete(c.validated, id)
	c.mu.Unlock()
}

// Get returns the session with the given id, or nil when it does
// not exist or has expired.
func (c *CachedSessions) Get(ctx context.Context, id string) (*Session, error) {
	now := c.Store.now().Unix()
	// The cached record is copied while holding the lock: reading
	// it after release raced with UpdateKey writing the cached
	// key under the same lock.
	c.mu.Lock()
	cached, ok := c.cache[id]
	var cp Session
	var validatedAt int64
	if ok {
		cp = *cached
		validatedAt = c.validated[id]
	}
	c.mu.Unlock()
	if ok {
		if cp.ExpiresAt <= now {
			// Expired: drop the local copy and delete the
			// database row, then report missing. The expiry
			// judgement happens here, on this request, against
			// the cached expires_at. The session's replay state
			// goes with it, in the cache and (through the
			// store's Delete) in the database.
			c.evict(id)
			if err := c.Store.Delete(ctx, id); err != nil {
				return nil, err
			}
			return nil, nil
		}
		if now-validatedAt < int64(SessionRevalidateInterval/time.Second) {
			return &cp, nil
		}
		// Past the revalidation interval: fall through to the
		// store, which judges existence and expiry in the
		// database. A session deleted elsewhere is refused
		// from here on.
	}
	sess, err := c.Store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if sess == nil {
		// The store reports the session gone (expired or deleted
		// elsewhere); its local replay mirror is of no use either.
		c.evict(id)
		return nil, nil
	}
	c.put(sess)
	return sess, nil
}

// Delete removes a session from the database and from the cache.
func (c *CachedSessions) Delete(ctx context.Context, id string) error {
	if err := c.Store.Delete(ctx, id); err != nil {
		return err
	}
	c.evict(id)
	return nil
}

// RecordSequence judges one request sequence of a session. The
// cache's mirror of the session's replay state is consulted
// first: a sequence the mirror already condemns (at or below its
// watermark, or still in its window) is rejected without touching
// the database. Anything else is decided by the store, whose
// state covers every host instance serving the session; an
// acceptance there is added to the mirror. When the store rejects
// a sequence the mirror would have accepted, the mirror is
// missing state another instance recorded, so it is dropped and
// rebuilt by later calls.
func (c *CachedSessions) RecordSequence(ctx context.Context, sessionID string, seq uint64) (bool, error) {
	now := c.Store.now().Unix()
	cutoff := now - replayWindowSeconds
	c.mu.Lock()
	st := c.replay[sessionID]
	if st == nil {
		st = &replayState{seen: make(map[uint64]int64)}
		c.replay[sessionID] = st
	}
	for seen, arrived := range st.seen {
		if arrived <= cutoff {
			if seen > st.watermark {
				st.watermark = seen
			}
			delete(st.seen, seen)
		}
	}
	if seq <= st.watermark {
		c.mu.Unlock()
		return false, nil
	}
	if _, dup := st.seen[seq]; dup {
		c.mu.Unlock()
		return false, nil
	}
	c.mu.Unlock()

	accepted, err := c.Store.RecordSequence(ctx, sessionID, seq)
	if err != nil {
		return false, err
	}
	if !accepted {
		c.mu.Lock()
		delete(c.replay, sessionID)
		c.mu.Unlock()
		return false, nil
	}
	c.mu.Lock()
	st = c.replay[sessionID]
	if st == nil {
		st = &replayState{seen: make(map[uint64]int64)}
		c.replay[sessionID] = st
	}
	st.seen[seq] = now
	c.mu.Unlock()
	return true, nil
}

// Create stores a new session in the database and caches it.
func (c *CachedSessions) Create(ctx context.Context, userID, provider string, key []byte) (*Session, error) {
	sess, err := c.Store.Create(ctx, userID, provider, key)
	if err != nil {
		return nil, err
	}
	c.put(sess)
	return sess, nil
}

// CreateWithID stores a new session under the given id in the
// database and caches it.
func (c *CachedSessions) CreateWithID(ctx context.Context, id, userID, provider string, key []byte, details *SessionDetails) (*Session, error) {
	sess, err := c.Store.CreateWithID(ctx, id, userID, provider, key, details)
	if err != nil {
		return nil, err
	}
	c.put(sess)
	return sess, nil
}

// UpdateKey replaces the session's key in the database and in the
// cached copy, so a stale key is never served afterwards.
func (c *CachedSessions) UpdateKey(ctx context.Context, id string, key []byte) error {
	if err := c.Store.UpdateKey(ctx, id, key); err != nil {
		return err
	}
	c.mu.Lock()
	if cached, ok := c.cache[id]; ok {
		cached.Key = key
	}
	c.mu.Unlock()
	return nil
}
