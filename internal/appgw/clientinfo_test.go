package appgw

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
)

// The session record carries the login's detailed verified
// identity information (SessionDetails) from the insert that
// creates the session, and the details are gone when the
// session is: stored with it, deleted with it, never held
// apart from it.
func TestSessionDetailsStoredWithSession(t *testing.T) {
	ctx := context.Background()
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	details := &SessionDetails{OAuth: &OAuthDetails{Claims: map[string]any{
		"sub":   "user-1",
		"iss":   "https://accounts.google.com",
		"email": "user-1@example.com",
	}}}
	sess, err := store.CreateWithID(ctx, "sess-details", "user-1", "google", []byte("key"), details)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sess.Details, details) {
		t.Fatalf("created session details = %+v, want %+v", sess.Details, details)
	}
	got, err := store.Get(ctx, "sess-details")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("stored session not found")
	}
	if !reflect.DeepEqual(got.Details, details) {
		t.Fatalf("read-back details = %+v, want %+v", got.Details, details)
	}

	// A session created without details reads back with none.
	created, err := store.Create(ctx, "user-2", "google", []byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := store.Get(ctx, created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if plain == nil || plain.Details != nil {
		t.Fatalf("session without details read back as %+v", plain)
	}

	// Deleting the session deletes its details with it: the
	// record is one row, and the row is gone.
	if err := store.Delete(ctx, "sess-details"); err != nil {
		t.Fatal(err)
	}
	gone, err := store.Get(ctx, "sess-details")
	if err != nil {
		t.Fatal(err)
	}
	if gone != nil {
		t.Fatalf("deleted session still readable: %+v", gone)
	}
}

// A session table created before the details column existed
// gains the column from EnsureSchema, rows the old shape wrote
// read back with no details recorded (their logins recorded
// none), and new sessions store details in the migrated table.
func TestSessionDetailsColumnMigration(t *testing.T) {
	ctx := context.Background()
	db := &stubDB{sessions: map[string][]any{}, noDetailsColumn: true}
	store := &SessionStore{DB: db, TTL: time.Hour}

	// Before the schema step, the old table refuses the new
	// shape's insert, exactly as the database would.
	if _, err := store.CreateWithID(ctx, "too-early", "u", "google", []byte("k"),
		&SessionDetails{OAuth: &OAuthDetails{Claims: map[string]any{"sub": "u"}}}); err == nil {
		t.Fatal("insert into a details-less table succeeded")
	}
	// A row the old shape wrote: four fields, no details.
	db.sessions["old-session"] = []any{
		"user-old", "google",
		base64.StdEncoding.EncodeToString([]byte("oldkey")),
		time.Now().Add(time.Hour).Unix(),
	}

	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}
	if db.noDetailsColumn {
		t.Fatal("EnsureSchema did not add the details column")
	}
	// Idempotent: the column now stands in the table, so a
	// second EnsureSchema adds nothing (the stub refuses a
	// duplicate add, as the database does).
	if err := store.EnsureSchema(ctx); err != nil {
		t.Fatal(err)
	}

	old, err := store.Get(ctx, "old-session")
	if err != nil {
		t.Fatal(err)
	}
	if old == nil || old.UserID != "user-old" {
		t.Fatalf("old row read back as %+v", old)
	}
	if old.Details != nil {
		t.Fatalf("old row gained details it never recorded: %+v", old.Details)
	}

	details := &SessionDetails{Pubkey: &PubkeyDetails{
		KeyHash:  "0xabc",
		KeyType:  LoginKeyTypeEd25519,
		KemTypes: []string{KemTypeX25519MLKEM768},
	}}
	if _, err := store.CreateWithID(ctx, "new-session", "0xabc", "pubkey", []byte("k"), details); err != nil {
		t.Fatal(err)
	}
	got, err := store.Get(ctx, "new-session")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || !reflect.DeepEqual(got.Details, details) {
		t.Fatalf("migrated table read back %+v, want details %+v", got, details)
	}
}

// An OAuth login stores the verified claim set of its ID token
// in the session record: every claim the token carried, as it
// carried it, and nothing else. The token here carries claims
// beyond the ones the verifier itself consumes (email, name,
// email_verified) to prove the retention is the whole verified
// set, not the verifier's working subset.
func TestOAuthLoginStoresVerifiedClaimSet(t *testing.T) {
	f := newOAuthFixture(t)
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	srv := NewServer(f.verifier, store, businessTransport(http.NewServeMux()))
	srv.QuoteSource = newFakeQuoteSource()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	var minted map[string]any
	sessionID, _ := doAuth(t, ts.URL, "google", func(nonce string) string {
		claims := validClaims(googleIssuer, googleClientID, "user-detailed")
		claims["nonce"] = nonce
		claims["email"] = "user-detailed@example.com"
		claims["name"] = "Detailed User"
		claims["email_verified"] = true
		minted = claims
		return mintToken(t, f.googleKey, "google-1", claims)
	})

	sess, err := store.Get(context.Background(), sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if sess == nil {
		t.Fatal("login session not stored")
	}
	if sess.Details == nil || sess.Details.OAuth == nil {
		t.Fatalf("session details = %+v, want the OAuth claim set", sess.Details)
	}
	if sess.Details.Pubkey != nil {
		t.Fatalf("OAuth session carries public-key details: %+v", sess.Details.Pubkey)
	}
	got := sess.Details.OAuth.Claims
	if len(got) != len(minted) {
		t.Fatalf("stored claim set has %d claims, the token carried %d: %v", len(got), len(minted), got)
	}
	for name, want := range minted {
		var wantVal any
		switch v := want.(type) {
		case int64: // JSON numbers return as float64.
			wantVal = float64(v)
		default:
			wantVal = v
		}
		if !reflect.DeepEqual(got[name], wantVal) {
			t.Fatalf("stored claim %q = %#v, want %#v", name, got[name], wantVal)
		}
	}
}

// A public-key login stores the registration facts it was
// verified against in the session record: the key's identity
// handle, its registered type, and the negotiation types its
// registration records.
func TestPubkeyLoginStoresRegistrationDetails(t *testing.T) {
	f := newPubkeyFixture(t)
	key := ed25519LoginKey(t)
	kemTypes := []string{KemTypeX25519MLKEM768}
	f.keys.register(key.keyType, key.pubKey, kemTypes)
	wantUser := LoginUserID(key.pubKey)

	fields, _ := loginFields(t, key, f.challenge(t), KemTypeX25519MLKEM768)
	status, raw := f.attempt(t, fields)
	if status != http.StatusOK {
		t.Fatalf("/auth status = %d, body = %s", status, raw)
	}
	var authResp struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(raw, &authResp); err != nil {
		t.Fatal(err)
	}

	store, ok := f.srv.Sessions.(*SessionStore)
	if !ok {
		t.Fatalf("fixture sessions are %T, want the session store", f.srv.Sessions)
	}
	sess, err := store.Get(context.Background(), authResp.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if sess == nil {
		t.Fatal("login session not stored")
	}
	if sess.UserID != wantUser || sess.Provider != pubkeyProvider {
		t.Fatalf("session identity = (%q, %q), want (%q, %q)", sess.UserID, sess.Provider, wantUser, pubkeyProvider)
	}
	if sess.Details == nil || sess.Details.Pubkey == nil {
		t.Fatalf("session details = %+v, want the public-key registration facts", sess.Details)
	}
	if sess.Details.OAuth != nil {
		t.Fatalf("public-key session carries OAuth details: %+v", sess.Details.OAuth)
	}
	want := &PubkeyDetails{KeyHash: wantUser, KeyType: key.keyType, KemTypes: kemTypes}
	if !reflect.DeepEqual(sess.Details.Pubkey, want) {
		t.Fatalf("stored public-key details = %+v, want %+v", sess.Details.Pubkey, want)
	}
}
