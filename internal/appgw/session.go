package appgw

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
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
	// Details is the detailed verified identity information of
	// the login that established the session, stored in the
	// session's record at creation and deleted with it: the
	// facts the host verified (or read from the contract
	// registration) at login, in the shape SessionDetails
	// defines. It is nil for a session created without details
	// (no production login creates one: both login methods
	// pass theirs).
	Details *SessionDetails
}

// SessionDetails is the detailed verified identity information
// stored in a session's record: what the framework's client
// information query (see the plugin contract) reads back. It
// holds exactly the facts the host established at login and
// nothing else: nothing a client merely presented, nothing
// derived at query time. Exactly one of its two method parts
// is set, the one matching the session's login method.
type SessionDetails struct {
	// OAuth is set for a session an OAuth login established:
	// the verified claim set of the ID token.
	OAuth *OAuthDetails `json:"oauth,omitempty"`
	// Pubkey is set for a session a public-key login
	// established: the login key's registration facts.
	Pubkey *PubkeyDetails `json:"pubkey,omitempty"`
}

// OAuthDetails is the OAuth part of SessionDetails: the claim
// set of the ID token the host verified at login, carried as
// the token carried it (subject, issuer, and whatever further
// claims the token held). The verifier produced it only after
// the token's signature, issuer, audience and expiry all
// checked out, so every claim in it is one the provider
// attested and the host verified the attestation of.
type OAuthDetails struct {
	Claims map[string]any `json:"claims"`
}

// PubkeyDetails is the public-key part of SessionDetails: the
// facts of the login key's contract registration, read under
// the key's hash at login. KeyHash is the SHA-256 hash of the
// login public key in the 0x-prefixed hex form that is also
// the session's user id (LoginUserID), KeyType the key's
// registered type, and KemTypes the session key-negotiation
// types the registration records for the key.
type PubkeyDetails struct {
	KeyHash  string   `json:"keyHash"`
	KeyType  string   `json:"keyType"`
	KemTypes []string `json:"kemTypes"`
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
	expires_at INTEGER NOT NULL,
	details TEXT NOT NULL DEFAULT ''
)`

// sequenceSchema holds the in-window replay records of a session:
// one row per accepted request sequence, with the coordinated time
// at which it arrived. Rows leave the table as they slide out of
// the replay window, so the table holds at most one window of
// traffic per session.
const sequenceSchema = `CREATE TABLE IF NOT EXISTS app_session_sequences (
	session_id TEXT NOT NULL,
	seq INTEGER NOT NULL,
	arrived_at INTEGER NOT NULL,
	PRIMARY KEY (session_id, seq)
)`

// replaySchema holds the per-session replay watermark: the maximum
// sequence number that has slid out of the replay window. A
// sequence at or below the watermark is rejected even though its
// record is gone.
const replaySchema = `CREATE TABLE IF NOT EXISTS app_session_replay (
	session_id TEXT PRIMARY KEY,
	watermark INTEGER NOT NULL
)`

// EnsureSchema creates the session and replay tables if needed.
func (s *SessionStore) EnsureSchema(ctx context.Context) error {
	for _, stmt := range []string{sessionSchema, sequenceSchema, replaySchema} {
		if err := s.DB.Execute(ctx, stmt); err != nil {
			return err
		}
	}
	return s.ensureDetailsColumn(ctx)
}

// ensureDetailsColumn adds the details column to a session
// table created before the column existed: CREATE TABLE IF
// NOT EXISTS leaves an existing table's shape alone, so a
// database from an earlier deployment has no details column
// until this adds it. The table's own column list is the
// judge: when details already stands in it, nothing happens.
// Rows the earlier shape wrote read back with no details,
// which is the truth about them: their logins recorded none.
func (s *SessionStore) ensureDetailsColumn(ctx context.Context) error {
	_, rows, err := s.DB.Query(ctx, `PRAGMA table_info(app_sessions)`)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if name, _ := r[1].(string); name == "details" {
			return nil
		}
	}
	if err := s.DB.Execute(ctx, `ALTER TABLE app_sessions ADD COLUMN details TEXT NOT NULL DEFAULT ''`); err != nil {
		// Two hosts starting against the same database can
		// both judge the column missing and both add it; the
		// loser's add names the column a duplicate, which is
		// the state it wanted anyway.
		if strings.Contains(err.Error(), "duplicate column name") {
			return nil
		}
		return err
	}
	return nil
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
	return s.CreateWithID(ctx, id, userID, provider, key, nil)
}

// CreateWithID stores a new session under the given id. The
// details are the login's verified identity information (see
// SessionDetails): they are marshalled into the session's own
// record in the same insert that creates the session, so the
// record holds them from the session's first moment and they
// are deleted with it, never stored apart from it and never
// added to it later. A nil details stores the empty form: the
// session has no detailed information recorded.
func (s *SessionStore) CreateWithID(ctx context.Context, id, userID, provider string, key []byte, details *SessionDetails) (*Session, error) {
	sess := &Session{
		ID:        id,
		UserID:    userID,
		Provider:  provider,
		Key:       key,
		ExpiresAt: s.now().Add(s.TTL).Unix(),
		Details:   details,
	}
	detailsJSON := ""
	if details != nil {
		raw, err := json.Marshal(details)
		if err != nil {
			return nil, fmt.Errorf("encode session details: %w", err)
		}
		detailsJSON = string(raw)
	}
	err := s.DB.Execute(ctx,
		`INSERT INTO app_sessions (session_id, user_id, provider, session_key, expires_at, details) VALUES (?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.UserID, sess.Provider, base64.StdEncoding.EncodeToString(sess.Key), sess.ExpiresAt, detailsJSON)
	if err != nil {
		return nil, err
	}
	return sess, nil
}

// Get loads a session by id. Expired sessions are deleted and
// reported as missing.
func (s *SessionStore) Get(ctx context.Context, id string) (*Session, error) {
	_, rows, err := s.DB.Query(ctx,
		`SELECT user_id, provider, session_key, expires_at, details FROM app_sessions WHERE session_id = ?`, id)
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
	if detailsStr, _ := r[4].(string); detailsStr != "" {
		var details SessionDetails
		if err := json.Unmarshal([]byte(detailsStr), &details); err != nil {
			return nil, fmt.Errorf("decode stored session details: %w", err)
		}
		sess.Details = &details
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

// Delete removes a session from the database, together with all
// of its replay state (the in-window sequence records and the
// watermark row).
func (s *SessionStore) Delete(ctx context.Context, id string) error {
	for _, stmt := range []string{
		`DELETE FROM app_session_sequences WHERE session_id = ?`,
		`DELETE FROM app_session_replay WHERE session_id = ?`,
		`DELETE FROM app_sessions WHERE session_id = ?`,
	} {
		if err := s.DB.Execute(ctx, stmt, id); err != nil {
			return err
		}
	}
	return nil
}

// replayWindowSeconds is the width of the sliding replay window:
// the trailing sixty seconds of coordinated time.
const replayWindowSeconds = 60

// RecordSequence judges one request sequence number of a session
// under the sliding-window replay rule and, when it accepts,
// records it. It reports whether the sequence was accepted.
//
// The window is the trailing replayWindowSeconds of coordinated
// time, judged at the request's arrival. Judgement first evicts
// every recorded sequence whose arrival time has slid out of the
// window; the session watermark rises to the largest evicted
// sequence and never decreases. A sequence at or below the
// watermark is rejected, as is a sequence still recorded inside
// the window. Any other sequence is accepted, in any order: there
// is no ordering requirement beyond the watermark rule. Eviction
// is driven by request arrivals, so the state the database holds
// per session is the watermark plus one window of records.
//
// One judgement's writes are ONE transaction (the eviction, the
// watermark raise, and — on acceptance — the sequence insert):
// they commit together or not at all, so two gateways judging
// concurrently against the same replicated database cannot
// interleave them into a state neither judge saw. The watermark
// upsert itself is monotonic (MAX), so it never writes a lower
// value than the stored one, whatever the judges read. An insert
// conflict on the sequence record means a concurrent request
// recorded the same sequence first; that is a replay, not an
// error.
func (s *SessionStore) RecordSequence(ctx context.Context, sessionID string, seq uint64) (bool, error) {
	now := s.now().Unix()
	cutoff := now - replayWindowSeconds

	watermark, err := s.sequenceWatermark(ctx, sessionID)
	if err != nil {
		return false, err
	}
	_, recs, err := s.DB.Query(ctx,
		`SELECT seq, arrived_at FROM app_session_sequences WHERE session_id = ?`, sessionID)
	if err != nil {
		return false, err
	}
	inWindow := make(map[uint64]struct{}, len(recs))
	evicted := false
	for _, r := range recs {
		rseq, ok1 := rowInt64(r[0])
		arrived, ok2 := rowInt64(r[1])
		if !ok1 || !ok2 {
			return false, fmt.Errorf("unexpected replay record types %T, %T", r[0], r[1])
		}
		if arrived <= cutoff {
			evicted = true
			if rseq >= 0 && uint64(rseq) > watermark {
				watermark = uint64(rseq)
			}
			continue
		}
		if rseq >= 0 {
			inWindow[uint64(rseq)] = struct{}{}
		}
	}
	var writes [][]any
	if evicted {
		writes = append(writes,
			[]any{`INSERT INTO app_session_replay (session_id, watermark) VALUES (?, ?)
			 ON CONFLICT(session_id) DO UPDATE SET watermark = MAX(watermark, excluded.watermark)`,
				sessionID, int64(watermark)},
			[]any{`DELETE FROM app_session_sequences WHERE session_id = ? AND arrived_at <= ?`,
				sessionID, cutoff})
	}
	_, dup := inWindow[seq]
	if seq <= watermark || dup {
		// Rejected. The eviction writes still commit, so the
		// watermark and the window state stay current.
		if len(writes) > 0 {
			if err := s.DB.ExecuteMany(ctx, writes); err != nil {
				return false, err
			}
		}
		return false, nil
	}
	writes = append(writes,
		[]any{`INSERT INTO app_session_sequences (session_id, seq, arrived_at) VALUES (?, ?, ?)`,
			sessionID, int64(seq), now})
	if err := s.DB.ExecuteMany(ctx, writes); err != nil {
		if strings.Contains(err.Error(), "constraint") {
			// A concurrent judge recorded this sequence first;
			// the whole judgement rolled back, watermark
			// included.
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// DeleteExpired deletes every session whose expiry has passed,
// together with its replay state, and returns how many sessions
// were removed. The gateway runs it periodically (see
// SessionSweepInterval): expiry is otherwise judged lazily on
// lookups, so sessions nobody ever looks up again — abandoned
// sessions — would otherwise accumulate forever.
func (s *SessionStore) DeleteExpired(ctx context.Context) (int, error) {
	_, rows, err := s.DB.Query(ctx,
		`SELECT session_id FROM app_sessions WHERE expires_at <= ?`, s.now().Unix())
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, r := range rows {
		id, _ := r[0].(string)
		if id == "" {
			continue
		}
		if err := s.Delete(ctx, id); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

// SessionSweepInterval is how often the gateway sweeps expired
// sessions out of the database.
const SessionSweepInterval = time.Minute

// sequenceWatermark loads a session's replay watermark, or zero
// when the session has no replay row yet.
func (s *SessionStore) sequenceWatermark(ctx context.Context, sessionID string) (uint64, error) {
	_, rows, err := s.DB.Query(ctx,
		`SELECT watermark FROM app_session_replay WHERE session_id = ?`, sessionID)
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}
	w, ok := rowInt64(rows[0][0])
	if !ok {
		return 0, fmt.Errorf("unexpected watermark type %T", rows[0][0])
	}
	if w < 0 {
		return 0, nil
	}
	return uint64(w), nil
}

// rowInt64 reads an integer column value across the forms the
// database layer returns (int64 from SQLite, float64 after a JSON
// round trip).
func rowInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case float64:
		return int64(n), true
	case int:
		return int64(n), true
	}
	return 0, false
}

// SessionKeyIterations is the PBKDF2 iteration count of the
// session key derivation: the derivation is deliberately slow,
// one derivation taking on the order of 500 milliseconds, so
// that a negotiated secret captured off the wire cannot be
// ground against at speed. The count is calibrated to that
// level: measured on this tree's build machine at about
// 0.317 ms per thousand iterations of PBKDF2-HMAC-SHA256 with
// a 32-byte output, 1,600,000 iterations take about 507 ms;
// other machines land in the same order, which is what the
// level asks for.
const SessionKeyIterations = 1_600_000

// DeriveSessionKey derives the session encryption key from the
// shared secret the session key negotiation produced and the
// session id: PBKDF2-HMAC-SHA256, the shared secret as the
// password, the session id as the salt, SessionKeyIterations
// iterations, 32 bytes out. The negotiated secret is never
// itself the session key; the derivation is what makes it one,
// bound to this session alone.
func DeriveSessionKey(sharedSecret []byte, sessionID string) ([]byte, error) {
	return pbkdf2.Key(sha256.New, string(sharedSecret), []byte(sessionID), SessionKeyIterations, 32)
}

// Envelope is the encrypted channel message format between the app
// client and the gateway: AES-256-GCM under the session key. Seq
// is the message's per-session sequence number; it is carried in
// the clear but authenticated, because it is passed to GCM as
// additional data: changing it makes decryption fail. The gateway
// rejects a sequence it has already accepted in the session (see
// SessionStore.RecordSequence), and seals its response with the
// request's sequence, so the client can match the response to the
// request it answers.
type Envelope struct {
	Seq   uint64 `json:"seq"`
	Nonce string `json:"nonce"`
	Data  string `json:"data"`
}

// sequenceAD is the GCM additional data authenticating a sequence
// number: its fixed-width big-endian encoding.
func sequenceAD(seq uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], seq)
	return b[:]
}

// Seal encrypts plaintext into an Envelope under the given
// sequence number.
func Seal(key []byte, seq uint64, plaintext []byte) (*Envelope, error) {
	return sealWithAD(key, seq, plaintext, sequenceAD(seq))
}

// Open decrypts an Envelope. The sequence number carried in the
// envelope is part of the authentication: an envelope whose
// sequence field was altered after sealing does not open.
func Open(key []byte, env *Envelope) ([]byte, error) {
	return openWithAD(key, env, sequenceAD(env.Seq))
}

// requestAD is the GCM additional data for a REQUEST envelope:
// the sequence number and the request's method and target (path
// plus query, exactly as they appear in the request line). The
// binding is the point: an envelope proves possession of the
// session key FOR THIS REQUEST, so a captured envelope
// resubmitted against a different path or method — under the
// victim's session identity, which the envelope alone used to
// authorise — does not open.
func requestAD(seq uint64, method, target string) []byte {
	ad := sequenceAD(seq)
	ad = append(ad, 0)
	ad = append(ad, method...)
	ad = append(ad, 0)
	ad = append(ad, target...)
	return ad
}

// SealRequest seals one request payload into an Envelope bound
// to the request's sequence, method, and target.
func SealRequest(key []byte, seq uint64, method, target string, plaintext []byte) (*Envelope, error) {
	return sealWithAD(key, seq, plaintext, requestAD(seq, method, target))
}

// OpenRequest opens a request Envelope, requiring the method and
// target it was sealed for.
func OpenRequest(key []byte, env *Envelope, method, target string) ([]byte, error) {
	return openWithAD(key, env, requestAD(env.Seq, method, target))
}

func sealWithAD(key []byte, seq uint64, plaintext, ad []byte) (*Envelope, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, ad)
	return &Envelope{
		Seq:   seq,
		Nonce: base64.StdEncoding.EncodeToString(nonce),
		Data:  base64.StdEncoding.EncodeToString(ct),
	}, nil
}

func openWithAD(key []byte, env *Envelope, ad []byte) ([]byte, error) {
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
	return gcm.Open(nil, nonce, ct, ad)
}

// SealResponse seals a business response into an Envelope under
// the request's sequence. The authenticated payload is the
// plugin's status code (two bytes, big-endian) followed by the
// response body: the status travels INSIDE the authenticated
// payload, so it cannot be rewritten in transit without failing
// decryption — previously the status was written in the clear
// next to the envelope and only the body was authenticated.
func SealResponse(key []byte, seq uint64, status int, body []byte) (*Envelope, error) {
	payload := make([]byte, 2, len(body)+2)
	binary.BigEndian.PutUint16(payload, uint16(status))
	payload = append(payload, body...)
	return Seal(key, seq, payload)
}

// OpenResponse opens a response Envelope sealed by SealResponse
// and returns the authenticated status code and body.
func OpenResponse(key []byte, env *Envelope) (int, []byte, error) {
	plain, err := Open(key, env)
	if err != nil {
		return 0, nil, err
	}
	if len(plain) < 2 {
		return 0, nil, fmt.Errorf("appgw: response payload of %d bytes carries no status code", len(plain))
	}
	return int(binary.BigEndian.Uint16(plain[:2])), plain[2:], nil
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
