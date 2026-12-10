package appgw

import (
	"context"
	"sync"
)

// SessionRepository is the session storage the gateway depends on:
// the database-backed SessionStore, or a caching wrapper around it
// (CachedSessions). The database is the system of record either
// way.
type SessionRepository interface {
	Create(ctx context.Context, userID, provider string, key []byte) (*Session, error)
	CreateWithID(ctx context.Context, id, userID, provider string, key []byte) (*Session, error)
	Get(ctx context.Context, id string) (*Session, error)
	UpdateKey(ctx context.Context, id string, key []byte) error
}

// CachedSessions wraps a SessionStore with an in-memory cache of
// session records, so the gateway does not query the database on
// every request. The database remains the system of record: every
// write goes to the database first and is then reflected in the
// cache, and a cache miss loads through the store.
//
// Expiry is judged on every request, with no exceptions and no
// background sweeper: on a cache hit it is judged against the
// cached expires_at, on a miss the store judges it in the
// database. An expired cached entry is deleted from the cache and
// its row is deleted from the database, then reported missing.
//
// A cache is per process: another host instance serving the same
// session holds its own cache, populated through the same miss
// path, and sees database state (including deletions and key
// updates made elsewhere) at the latest when its cached copy
// expires.
type CachedSessions struct {
	Store *SessionStore

	mu    sync.Mutex
	cache map[string]*Session
}

// NewCachedSessions creates a caching wrapper around store.
func NewCachedSessions(store *SessionStore) *CachedSessions {
	return &CachedSessions{Store: store, cache: make(map[string]*Session)}
}

func (c *CachedSessions) put(sess *Session) {
	cp := *sess
	c.mu.Lock()
	c.cache[sess.ID] = &cp
	c.mu.Unlock()
}

// Get returns the session with the given id, or nil when it does
// not exist or has expired.
func (c *CachedSessions) Get(ctx context.Context, id string) (*Session, error) {
	c.mu.Lock()
	cached, ok := c.cache[id]
	c.mu.Unlock()
	if ok {
		if cached.ExpiresAt > c.Store.now().Unix() {
			cp := *cached
			return &cp, nil
		}
		// Expired: drop the local copy and delete the database
		// row, then report missing. The expiry judgement happens
		// here, on this request, against the cached expires_at.
		c.mu.Lock()
		delete(c.cache, id)
		c.mu.Unlock()
		if err := c.Store.Delete(ctx, id); err != nil {
			return nil, err
		}
		return nil, nil
	}
	sess, err := c.Store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if sess == nil {
		return nil, nil
	}
	c.put(sess)
	return sess, nil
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
func (c *CachedSessions) CreateWithID(ctx context.Context, id, userID, provider string, key []byte) (*Session, error) {
	sess, err := c.Store.CreateWithID(ctx, id, userID, provider, key)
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
