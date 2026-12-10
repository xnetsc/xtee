package appgw

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// Session is one authenticated app session. Its key, user id, and
// expiry are stored in the database, so every framework host serving
// the same database sees the same sessions.
type Session struct {
	ID        string
	UserID    string
	Provider  string
	Key       []byte
	ExpiresAt int64 // Unix seconds
}

// SessionStore persists sessions in the database.
type SessionStore struct {
	DB  DBClient
	TTL time.Duration
	// Now supplies the current time for session expiry: the host
	// wires it to the coordinated clock, so session lifetimes are
	// judged on coordinated time. When nil, time.Now is used.
	Now func() time.Time
}

// now returns the store's current time: Now when set, the system
// wall clock otherwise.
func (s *SessionStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

const sessionSchema = `CREATE TABLE IF NOT EXISTS app_sessions (
	session_id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL,
	provider TEXT NOT NULL,
	session_key TEXT NOT NULL,
	expires_at INTEGER NOT NULL
)`

// EnsureSchema creates the session table if needed.
func (s *SessionStore) EnsureSchema(ctx context.Context) error {
	return s.DB.Execute(ctx, sessionSchema)
}

// NewSessionID generates a random session id.
func NewSessionID() (string, error) {
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(idBytes), nil
}

// Create stores a new session with a fresh id and returns it.
func (s *SessionStore) Create(ctx context.Context, userID, provider string, key []byte) (*Session, error) {
	id, err := NewSessionID()
	if err != nil {
		return nil, err
	}
	return s.CreateWithID(ctx, id, userID, provider, key)
}

// CreateWithID stores a new session under the given id.
func (s *SessionStore) CreateWithID(ctx context.Context, id, userID, provider string, key []byte) (*Session, error) {
	sess := &Session{
		ID:        id,
		UserID:    userID,
		Provider:  provider,
		Key:       key,
		ExpiresAt: s.now().Add(s.TTL).Unix(),
	}
	err := s.DB.Execute(ctx,
		`INSERT INTO app_sessions (session_id, user_id, provider, session_key, expires_at) VALUES (?, ?, ?, ?, ?)`,
		sess.ID, sess.UserID, sess.Provider, base64.StdEncoding.EncodeToString(sess.Key), sess.ExpiresAt)
	if err != nil {
		return nil, err
	}
	return sess, nil
}

// Get loads a session by id. Expired sessions are deleted and
// reported as missing.
func (s *SessionStore) Get(ctx context.Context, id string) (*Session, error) {
	_, rows, err := s.DB.Query(ctx,
		`SELECT user_id, provider, session_key, expires_at FROM app_sessions WHERE session_id = ?`, id)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	r := rows[0]
	sess := &Session{ID: id}
	sess.UserID, _ = r[0].(string)
	sess.Provider, _ = r[1].(string)
	keyStr, _ := r[2].(string)
	sess.Key, err = base64.StdEncoding.DecodeString(keyStr)
	if err != nil {
		return nil, fmt.Errorf("decode stored session key: %w", err)
	}
	switch e := r[3].(type) {
	case float64:
		sess.ExpiresAt = int64(e)
	case int64:
		sess.ExpiresAt = e
	default:
		return nil, fmt.Errorf("unexpected expiry type %T", r[3])
	}
	if sess.ExpiresAt <= s.now().Unix() {
		_ = s.Delete(ctx, id)
		return nil, nil
	}
	return sess, nil
}

// Delete removes a session from the database.
func (s *SessionStore) Delete(ctx context.Context, id string) error {
	return s.DB.Execute(ctx, `DELETE FROM app_sessions WHERE session_id = ?`, id)
}

// DeriveSessionKey derives the session encryption key from the
// ML-KEM shared secret and the session id.
func DeriveSessionKey(sharedSecret []byte, sessionID string) ([]byte, error) {
	return hkdf.Key(sha256.New, sharedSecret, []byte(sessionID), "rqlite-ratls app session v1", 32)
}

// Envelope is the encrypted channel message format between the app
// client and the gateway: AES-256-GCM under the session key.
type Envelope struct {
	Nonce string `json:"nonce"`
	Data  string `json:"data"`
}

// Seal encrypts plaintext into an Envelope.
func Seal(key, plaintext []byte) (*Envelope, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, nil)
	return &Envelope{
		Nonce: base64.StdEncoding.EncodeToString(nonce),
		Data:  base64.StdEncoding.EncodeToString(ct),
	}, nil
}

// Open decrypts an Envelope.
func Open(key []byte, env *Envelope) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, err
	}
	ct, err := base64.StdEncoding.DecodeString(env.Data)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, nil)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// EncodeEnvelope serialises an envelope as JSON.
func EncodeEnvelope(e *Envelope) ([]byte, error) { return json.Marshal(e) }

// DecodeEnvelope parses an envelope from JSON.
func DecodeEnvelope(b []byte) (*Envelope, error) {
	var e Envelope
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, err
	}
	return &e, nil
}

// UpdateKey replaces the stored key of a session.
func (s *SessionStore) UpdateKey(ctx context.Context, id string, key []byte) error {
	return s.DB.Execute(ctx,
		`UPDATE app_sessions SET session_key = ? WHERE session_id = ?`,
		base64.StdEncoding.EncodeToString(key), id)
}
