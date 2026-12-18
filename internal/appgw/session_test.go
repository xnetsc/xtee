package appgw

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"
	"time"
)

func newSessionStore(ttl time.Duration) (*SessionStore, *stubDB) {
	db := &stubDB{sessions: map[string][]any{}}
	return &SessionStore{DB: db, TTL: ttl}, db
}

func TestSessionCreateGetRoundTrip(t *testing.T) {
	ctx := context.Background()
	store, _ := newSessionStore(time.Hour)
	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	created, err := store.Create(ctx, "user-1", "google", key)
	if err != nil {
		t.Fatal(err)
	}
	if created.ID == "" {
		t.Fatal("Create returned an empty session id")
	}
	got, err := store.Get(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("Get returned no session")
	}
	if got.ID != created.ID {
		t.Errorf("ID = %q, want %q", got.ID, created.ID)
	}
	if got.UserID != "user-1" {
		t.Errorf("UserID = %q, want %q", got.UserID, "user-1")
	}
	if got.Provider != "google" {
		t.Errorf("Provider = %q, want %q", got.Provider, "google")
	}
	if !bytes.Equal(got.Key, key) {
		t.Errorf("Key = %x, want %x", got.Key, key)
	}
	if got.ExpiresAt != created.ExpiresAt {
		t.Errorf("ExpiresAt = %d, want %d", got.ExpiresAt, created.ExpiresAt)
	}
	if got.ExpiresAt <= time.Now().Unix() {
		t.Errorf("ExpiresAt = %d is not in the future", got.ExpiresAt)
	}
}

func TestSessionGetExpiredIsMissingAndDeleted(t *testing.T) {
	ctx := context.Background()
	store, db := newSessionStore(-time.Hour) // sessions are born expired
	key := []byte("0123456789abcdef0123456789abcdef")
	created, err := store.Create(ctx, "user-1", "apple", key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("Get of expired session = %+v, want nil", got)
	}
	if _, ok := db.sessions[created.ID]; ok {
		t.Fatal("expired session row was not deleted")
	}
}

func TestSessionUpdateKey(t *testing.T) {
	ctx := context.Background()
	store, _ := newSessionStore(time.Hour)
	oldKey := []byte("0123456789abcdef0123456789abcdef")
	newKey := []byte("fedcba9876543210fedcba9876543210")
	created, err := store.Create(ctx, "user-1", "google", oldKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateKey(ctx, created.ID, newKey); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("Get returned no session")
	}
	if !bytes.Equal(got.Key, newKey) {
		t.Fatalf("Key after UpdateKey = %x, want %x", got.Key, newKey)
	}
}

func TestSessionGetUnknownID(t *testing.T) {
	ctx := context.Background()
	store, _ := newSessionStore(time.Hour)
	got, err := store.Get(ctx, "no-such-session")
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("Get of unknown id = %+v, want nil", got)
	}
}

// TestDeriveSessionKeyPBKDF2Vector pins the session key
// derivation to its known PBKDF2-HMAC-SHA256 answer: password
// the shared secret, salt the session id, SessionKeyIterations
// iterations (the deliberately slow count of the 2026-12-18
// ruling), 32 bytes out. The vector was computed independently
// of this implementation (Python hashlib.pbkdf2_hmac).
func TestDeriveSessionKeyPBKDF2Vector(t *testing.T) {
	key, err := DeriveSessionKey([]byte("shared-secret-for-vector"), "session-vector")
	if err != nil {
		t.Fatal(err)
	}
	want := "662676925ad83e73b313690ab02c917f54788c037e5d49c21f84a76b48ab7c53"
	if hex.EncodeToString(key) != want {
		t.Fatalf("DeriveSessionKey = %x, want the PBKDF2 vector %s", key, want)
	}
	secret := make([]byte, 64)
	for i := range secret {
		secret[i] = byte(i)
	}
	key, err = DeriveSessionKey(secret, "0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	want = "99b7a4fb48759b36c4444b5d3d39bc3612ed038e9c61ee60a3a2243e84fe7c44"
	if hex.EncodeToString(key) != want {
		t.Fatalf("DeriveSessionKey = %x, want the PBKDF2 vector %s", key, want)
	}
}

// TestEnvelopeBoundToSessionID checks the full derivation chain:
// a key derived from the shared secret and one session id opens
// envelopes sealed under it, and a key derived for a different
// session id (or from a different secret) does not.
func TestEnvelopeBoundToSessionID(t *testing.T) {
	secret := []byte("ml-kem shared secret bytes for the test")
	keyA, err := DeriveSessionKey(secret, "session-a")
	if err != nil {
		t.Fatal(err)
	}
	keyB, err := DeriveSessionKey(secret, "session-b")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(keyA, keyB) {
		t.Fatal("keys derived for different session ids are equal")
	}
	env, err := Seal(keyA, 1, []byte("hello session"))
	if err != nil {
		t.Fatal(err)
	}
	// Round trip through the JSON encoding used on the wire.
	wire, err := EncodeEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeEnvelope(wire)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := Open(keyA, decoded)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != "hello session" {
		t.Fatalf("Open = %q, want %q", plain, "hello session")
	}
	if _, err := Open(keyB, decoded); err == nil {
		t.Fatal("Open with another session's key succeeded, want error")
	}
	otherSecretKey, err := DeriveSessionKey([]byte("a different shared secret"), "session-a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(otherSecretKey, decoded); err == nil {
		t.Fatal("Open with a key from another secret succeeded, want error")
	}
}
