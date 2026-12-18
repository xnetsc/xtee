package appgw

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// stubDB is an in-memory DBClient that understands only the session
// store's statements, including the replay tables: sequence inserts
// enforce the (session_id, seq) primary key with a constraint
// error, exactly as the database does. A session row is
// {user_id, provider, session_key, expires_at, details}.
// noDetailsColumn models a session table created before the
// details column existed: PRAGMA reports the column missing,
// inserts naming it fail, and the store's ALTER adds it.
type stubDB struct {
	sessions        map[string][]any
	seqs            map[string]map[int64]int64 // session id -> seq -> arrived_at
	watermarks      map[string]int64
	noDetailsColumn bool
}

func (s *stubDB) seqMap(id string) map[int64]int64 {
	if s.seqs == nil {
		s.seqs = map[string]map[int64]int64{}
	}
	m, ok := s.seqs[id]
	if !ok {
		m = map[int64]int64{}
		s.seqs[id] = m
	}
	return m
}

func (s *stubDB) Execute(_ context.Context, sql string, params ...any) error {
	switch {
	case strings.HasPrefix(sql, "CREATE TABLE"):
		return nil
	case strings.HasPrefix(sql, "INSERT INTO app_session_sequences"):
		id, seq, arrived := params[0].(string), params[1].(int64), params[2].(int64)
		m := s.seqMap(id)
		if _, dup := m[seq]; dup {
			return fmt.Errorf("UNIQUE constraint failed: app_session_sequences.session_id, app_session_sequences.seq")
		}
		m[seq] = arrived
		return nil
	case strings.HasPrefix(sql, "INSERT INTO app_session_replay"):
		if s.watermarks == nil {
			s.watermarks = map[string]int64{}
		}
		id, wm := params[0].(string), params[1].(int64)
		if strings.Contains(sql, "MAX(") {
			// The monotonic upsert: never lower the stored value.
			if cur, ok := s.watermarks[id]; !ok || wm > cur {
				s.watermarks[id] = wm
			}
			return nil
		}
		s.watermarks[id] = wm
		return nil
	case strings.HasPrefix(sql, "DELETE FROM app_session_sequences"):
		id := params[0].(string)
		if strings.Contains(sql, "arrived_at") {
			cutoff := params[1].(int64)
			for seq, arrived := range s.seqMap(id) {
				if arrived <= cutoff {
					delete(s.seqs[id], seq)
				}
			}
			return nil
		}
		delete(s.seqs, id)
		return nil
	case strings.HasPrefix(sql, "DELETE FROM app_session_replay"):
		delete(s.watermarks, params[0].(string))
		return nil
	case strings.HasPrefix(sql, "ALTER TABLE app_sessions ADD COLUMN"):
		if !s.noDetailsColumn {
			return fmt.Errorf("duplicate column name: details")
		}
		s.noDetailsColumn = false
		return nil
	case strings.HasPrefix(sql, "INSERT INTO app_sessions"):
		if s.noDetailsColumn {
			return fmt.Errorf("table app_sessions has no column named details")
		}
		id := params[0].(string)
		s.sessions[id] = []any{params[1], params[2], params[3], params[4], params[5]}
		return nil
	case strings.HasPrefix(sql, "UPDATE app_sessions"):
		row := s.sessions[params[1].(string)]
		row[2] = params[0]
		return nil
	case strings.HasPrefix(sql, "DELETE FROM app_sessions"):
		delete(s.sessions, params[0].(string))
		return nil
	}
	return nil
}

// ExecuteMany applies the statements in order and rolls the
// whole batch back when one fails, mirroring the transactional
// client.
func (s *stubDB) ExecuteMany(_ context.Context, stmts [][]any) error {
	sessionsBak := s.sessions
	seqsBak := s.seqs
	wmBak := s.watermarks
	s.sessions = make(map[string][]any, len(sessionsBak))
	for k, v := range sessionsBak {
		s.sessions[k] = v
	}
	s.seqs = make(map[string]map[int64]int64, len(seqsBak))
	for k, v := range seqsBak {
		m := make(map[int64]int64, len(v))
		for sk, sv := range v {
			m[sk] = sv
		}
		s.seqs[k] = m
	}
	s.watermarks = make(map[string]int64, len(wmBak))
	for k, v := range wmBak {
		s.watermarks[k] = v
	}
	for _, stmt := range stmts {
		sql, _ := stmt[0].(string)
		if err := s.Execute(context.Background(), sql, stmt[1:]...); err != nil {
			s.sessions, s.seqs, s.watermarks = sessionsBak, seqsBak, wmBak
			return err
		}
	}
	return nil
}

func (s *stubDB) Query(_ context.Context, sql string, params ...any) ([]string, [][]any, error) {
	switch {
	case strings.HasPrefix(sql, "SELECT session_id FROM app_sessions"):
		cutoff, _ := params[0].(int64)
		var rows [][]any
		for id, row := range s.sessions {
			if exp, _ := row[3].(int64); exp <= cutoff {
				rows = append(rows, []any{id})
			}
		}
		return nil, rows, nil
	case strings.HasPrefix(sql, "SELECT user_id, provider, session_key, expires_at, details FROM app_sessions"):
		if s.noDetailsColumn {
			return nil, nil, fmt.Errorf("no such column: details")
		}
		row, ok := s.sessions[params[0].(string)]
		if !ok {
			return nil, nil, nil
		}
		// A row written before the details column existed has
		// no fifth element; the database answers the column's
		// default for it.
		if len(row) < 5 {
			padded := make([]any, 5)
			copy(padded, row)
			padded[4] = ""
			row = padded
		}
		return nil, [][]any{row}, nil
	case strings.HasPrefix(sql, "PRAGMA table_info(app_sessions)"):
		cols := []string{"session_id", "user_id", "provider", "session_key", "expires_at"}
		if !s.noDetailsColumn {
			cols = append(cols, "details")
		}
		var rows [][]any
		for i, name := range cols {
			rows = append(rows, []any{float64(i), name, "TEXT", float64(0), nil, float64(0)})
		}
		return []string{"cid", "name", "type", "notnull", "dflt_value", "pk"}, rows, nil
	case strings.HasPrefix(sql, "SELECT watermark FROM app_session_replay"):
		wm, ok := s.watermarks[params[0].(string)]
		if !ok {
			return nil, nil, nil
		}
		return nil, [][]any{{wm}}, nil
	case strings.HasPrefix(sql, "SELECT seq, arrived_at FROM app_session_sequences"):
		var rows [][]any
		for seq, arrived := range s.seqs[params[0].(string)] {
			rows = append(rows, []any{seq, arrived})
		}
		return nil, rows, nil
	}
	return nil, nil, nil
}

// handlerTransport is the test stand-in for the host's plugin
// transport: it carries a forwarded request straight to the
// business handler, in process, the way the event-driven plugin
// hop does.
type handlerTransport struct{ h http.Handler }

func (t handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	r := httptest.NewRequest(req.Method, req.URL.String(), strings.NewReader(string(body)))
	r.Header = req.Header.Clone()
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, r)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

func businessTransport(h http.Handler) http.RoundTripper { return handlerTransport{h} }

func TestForwardRoundTrip(t *testing.T) {
	biz := http.NewServeMux()
	biz.HandleFunc("/notes", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-User-Id") != "user-1" {
			http.Error(w, "no user", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"stored":true}`))
	})
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	key := []byte("0123456789abcdef0123456789abcdef")
	sess, err := store.Create(context.Background(), "user-1", "google", key)
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(nil, store, businessTransport(biz))
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	env, err := SealRequest(key, 1, http.MethodPost, "/notes", []byte(`{"body":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := EncodeEnvelope(env)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/notes", strings.NewReader(string(body)))
	req.Header.Set("X-Session-Id", sess.ID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, raw)
	}
	respEnv, err := DecodeEnvelope(raw)
	if err != nil {
		t.Fatalf("response not an envelope: %v (%s)", err, raw)
	}
	sealedStatus, plain, err := OpenResponse(key, respEnv)
	if err != nil {
		t.Fatal(err)
	}
	if sealedStatus != http.StatusCreated {
		t.Fatalf("sealed status = %d, want the plugin's 201", sealedStatus)
	}
	if string(plain) != `{"stored":true}` {
		t.Fatalf("plaintext = %q", plain)
	}
	_ = base64.StdEncoding
	_ = json.Marshal
}

// TestForwardHeaderEnvelope pins the header carrier: a GET whose
// envelope travels in the X-Envelope header, with an empty body —
// the only form a browser can send — is decrypted, forwarded and
// answered exactly as a body-carried request is, and the protocol
// header itself is not forwarded to the business logic.
func TestForwardHeaderEnvelope(t *testing.T) {
	biz := http.NewServeMux()
	biz.HandleFunc("/notes", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-User-Id") != "user-1" {
			http.Error(w, "no user", http.StatusUnauthorized)
			return
		}
		if r.Header.Get(EnvelopeHeader) != "" {
			http.Error(w, "envelope header leaked", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"notes":[]}`))
	})
	db := &stubDB{sessions: map[string][]any{}}
	store := &SessionStore{DB: db, TTL: time.Hour}
	key := []byte("0123456789abcdef0123456789abcdef")
	sess, err := store.Create(context.Background(), "user-1", "google", key)
	if err != nil {
		t.Fatal(err)
	}

	srv := NewServer(nil, store, businessTransport(biz))
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	env, err := SealRequest(key, 1, http.MethodGet, "/notes", nil)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := EncodeEnvelope(env)
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/notes", nil)
	req.Header.Set("X-Session-Id", sess.ID)
	req.Header.Set(EnvelopeHeader, base64.StdEncoding.EncodeToString(wire))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, raw)
	}
	respEnv, err := DecodeEnvelope(raw)
	if err != nil {
		t.Fatalf("response not an envelope: %v (%s)", err, raw)
	}
	sealedStatus, plain, err := OpenResponse(key, respEnv)
	if err != nil {
		t.Fatal(err)
	}
	if sealedStatus != http.StatusOK {
		t.Fatalf("sealed status = %d, want 200", sealedStatus)
	}
	if string(plain) != `{"notes":[]}` {
		t.Fatalf("plaintext = %q", plain)
	}

	// A malformed header value is refused, not ignored.
	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/notes", nil)
	req2.Header.Set("X-Session-Id", sess.ID)
	req2.Header.Set(EnvelopeHeader, "not base64!")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed header: status = %d, want 400", resp2.StatusCode)
	}
}

// TestCORS pins the gateway's CORS behaviour: a preflight is
// answered ahead of the routes with the requested headers
// allowed, an actual cross-origin response repeats the request's
// origin, and a request without an Origin header is untouched.
func TestCORS(t *testing.T) {
	srv := NewServer(nil, &SessionStore{DB: &stubDB{sessions: map[string][]any{}}, TTL: time.Hour}, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	pre, _ := http.NewRequest(http.MethodOptions, ts.URL+"/notes", nil)
	pre.Header.Set("Origin", "http://demo.example:8080")
	pre.Header.Set("Access-Control-Request-Method", "GET")
	pre.Header.Set("Access-Control-Request-Headers", "X-Session-Id, X-Envelope, Content-Type")
	resp, err := http.DefaultClient.Do(pre)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want 204", resp.StatusCode)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "http://demo.example:8080" {
		t.Fatalf("preflight allow-origin = %q", got)
	}
	if got := resp.Header.Get("Access-Control-Allow-Headers"); !strings.Contains(got, "X-Envelope") {
		t.Fatalf("preflight allow-headers = %q, want the requested headers incl. X-Envelope", got)
	}
	if got := resp.Header.Get("Access-Control-Allow-Methods"); !strings.Contains(got, "GET") {
		t.Fatalf("preflight allow-methods = %q", got)
	}

	// An actual cross-origin request is served by the routes (this
	// one fails there: no session) and still carries the origin.
	act, _ := http.NewRequest(http.MethodGet, ts.URL+"/notes", nil)
	act.Header.Set("Origin", "http://demo.example:8080")
	resp2, err := http.DefaultClient.Do(act)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("actual request status = %d, want 401 (no session)", resp2.StatusCode)
	}
	if got := resp2.Header.Get("Access-Control-Allow-Origin"); got != "http://demo.example:8080" {
		t.Fatalf("actual response allow-origin = %q", got)
	}

	// No Origin header: no CORS headers at all.
	plain, _ := http.NewRequest(http.MethodGet, ts.URL+"/notes", nil)
	resp3, err := http.DefaultClient.Do(plain)
	if err != nil {
		t.Fatal(err)
	}
	defer resp3.Body.Close()
	if got := resp3.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("origin-less response allow-origin = %q, want empty", got)
	}
}
