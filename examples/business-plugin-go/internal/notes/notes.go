// Package notes is the example business logic: per-user notes
// stored in the database through the framework's SQL interface.
//
//	POST /notes  {"body": "text"}   create a note for the caller
//	GET  /notes                     list the caller's notes
//	GET  /healthz                   {"ok": true}
//
// The logic is written once, against the Go contract in the
// pluginapi module, and is shared by both loading mechanisms:
// this project's root package returns it from the Go plugin
// entry point, and the C API shim under cmd/capi adapts the
// same Start to the C ABI of pluginapi/ratls_plugin.h. There
// is no socket between the framework and the logic in either
// form: app requests arrive as connection-style events (open,
// then the raw HTTP request byte stream over data calls, an
// empty data call marking the request body complete, close
// when the client goes away), and the logic answers through
// the framework's ClientSend, where an empty send ends the
// client.
package notes

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/rqlite/rqlite/v10/pluginapi"
)

// Start is the plugin's start function for both mechanisms. It
// runs once, at load time: it prepares storage through the
// framework API and returns the logic's event callbacks. A
// non-nil error aborts the host's startup.
func Start(api pluginapi.Framework) (pluginapi.Events, error) {
	// The cluster may still be forming when the library is
	// loaded, and a leader that was present can be lost again
	// mid-startup (a two-voter cluster loses quorum whenever
	// one node is briefly unreachable): for all of that time
	// the store is not ready, and a momentary stall can also
	// make the in-process hop to it fail or time out. None of
	// that is a failure of this library, so the schema
	// creation is retried until the store is usable, however
	// long the window lasts; when formation truly fails the
	// database half of the node exits fatally and ends the
	// process, so this wait cannot outlive it. The host
	// classifies its own session-schema creation exactly the
	// same way. Any other error is a genuine failure and
	// aborts the start at once.
	waitingForLeader := false
	for {
		err := dbExecute(api, `CREATE TABLE IF NOT EXISTS app_notes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id TEXT NOT NULL,
			body TEXT NOT NULL,
			created_at INTEGER NOT NULL
		)`, nil)
		if err == nil {
			break
		}
		if !storeNotReady(err) {
			fmt.Println("business-plugin: create table:", err)
			return nil, err
		}
		if !waitingForLeader {
			waitingForLeader = true
			fmt.Println("business-plugin: the database has no leader yet (cluster still forming), waiting to create the notes table")
		}
		time.Sleep(2 * time.Second)
	}
	if waitingForLeader {
		fmt.Println("business-plugin: the database has a leader, notes table created")
	}
	return &events{api: api}, nil
}

// dbExecute runs one write statement through the framework.
// params are bound to the statement's ? placeholders; nil sends
// no parameters.
func dbExecute(api pluginapi.Framework, sql string, params []any) error {
	if err := api.DBExecute(sql, params); err != nil {
		return fmt.Errorf("db_execute: %w", err)
	}
	return nil
}

// dbQuery runs one read statement through the framework, with
// the same parameter binding as dbExecute.
func dbQuery(api pluginapi.Framework, sql string, params []any) (*pluginapi.QueryResult, error) {
	res, err := api.DBQuery(sql, params)
	if err != nil {
		return nil, fmt.Errorf("db_query: %w", err)
	}
	return res, nil
}

// storeNotReady reports whether a framework database error
// means the store cannot serve the operation right now, in a
// way that resolves by itself once cluster formation settles,
// leadership stabilises, or a momentary stall passes, as
// opposed to a genuine failure of the operation itself. The
// class is defined by the error's semantics, in three groups:
//
//   - Leadership is absent or in transition: the store
//     answered that there is no leader ("leader not found",
//     the HTTP layer's form), that this node is not the leader
//     ("not leader", the execute path's form), or that
//     leadership it held was lost while the operation was
//     being committed ("leadership lost while committing
//     log": the commit raced a step-down).
//   - Formation has not settled: the database half's write
//     gate refuses every write until formation settles
//     ("cluster formation has not settled", the gate's
//     refusal text).
//   - The request never reached the store: the framework's
//     database client is HTTP over the in-process unix
//     socket, and the hop itself failed ("dial unix ...:
//     connect: ...", the connect failure presented in the
//     LibOS's own form) or the store did not answer within
//     the client timeout ("context deadline exceeded")
//     because the database half is still forming or is
//     momentarily stalled.
//
// A genuine failure (a syntax error, a constraint violation,
// a statement the store executed and rejected) matches none
// of these and aborts the start at once. The host classifies
// its own schema creation by the same family (schemaNotReady
// in the framework host).
func storeNotReady(err error) bool {
	s := err.Error()
	return strings.Contains(s, "leader not found") ||
		strings.Contains(s, "not leader") ||
		strings.Contains(s, "leadership lost") ||
		strings.Contains(s, "cluster formation has not settled") ||
		strings.Contains(s, "dial unix") ||
		strings.Contains(s, "context deadline exceeded")
}

// events is the logic's pluginapi.Events. Each client gets a
// pipe and a goroutine: the data events write the raw request
// stream into the pipe, and the goroutine parses it with
// http.ReadRequest and answers through ClientSend.
type events struct {
	api pluginapi.Framework

	mu      sync.Mutex
	clients map[uint64]*client
}

// client is one in-flight app request.
type client struct {
	pw *io.PipeWriter
}

func (e *events) OnClientOpen(clientID uint64) error {
	pr, pw := io.Pipe()
	c := &client{pw: pw}
	e.mu.Lock()
	if e.clients == nil {
		e.clients = make(map[uint64]*client)
	}
	e.clients[clientID] = c
	e.mu.Unlock()
	go e.serveClient(clientID, pr)
	return nil
}

func (e *events) OnClientData(clientID uint64, data []byte) error {
	e.mu.Lock()
	c := e.clients[clientID]
	e.mu.Unlock()
	if c == nil {
		return fmt.Errorf("data event for unknown client %d", clientID)
	}
	if len(data) == 0 {
		// Empty data ends the request stream; the client id
		// stays usable and the answer goes out through
		// ClientSend as usual.
		_ = c.pw.Close()
		return nil
	}
	if _, err := c.pw.Write(data); err != nil {
		return err
	}
	return nil
}

func (e *events) OnClientClose(clientID uint64) {
	e.mu.Lock()
	c := e.clients[clientID]
	delete(e.clients, clientID)
	e.mu.Unlock()
	if c != nil {
		_ = c.pw.CloseWithError(io.ErrClosedPipe)
	}
}

// sendWriter pushes response bytes for one client through the
// framework's ClientSend entry.
type sendWriter struct {
	api pluginapi.Framework
	id  uint64
}

func (w sendWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := w.api.ClientSend(w.id, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// endClient ends a client with the empty send.
func (e *events) endClient(id uint64) {
	_ = e.api.ClientSend(id, nil)
	e.mu.Lock()
	delete(e.clients, id)
	e.mu.Unlock()
}

// serveClient parses one client's raw request stream and
// writes the raw response stream back.
func (e *events) serveClient(id uint64, pr *io.PipeReader) {
	defer e.endClient(id)
	req, err := http.ReadRequest(bufio.NewReader(pr))
	if err != nil {
		return
	}
	status, body := e.route(req)
	var buf bytes.Buffer
	resp := &http.Response{
		StatusCode:    status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}
	if err := resp.Write(&buf); err == nil {
		_, _ = sendWriter{e.api, id}.Write(buf.Bytes())
	}
}

// route handles one parsed request and returns the status and
// JSON body of the response.
func (e *events) route(req *http.Request) (int, []byte) {
	switch req.URL.Path {
	case "/healthz":
		return http.StatusOK, []byte(`{"ok":true}`)
	case "/notes":
		return e.handleNotes(req)
	default:
		b, _ := json.Marshal(map[string]any{"error": "not found"})
		return http.StatusNotFound, b
	}
}

func (e *events) handleNotes(req *http.Request) (int, []byte) {
	userID := req.Header.Get("X-User-Id")
	if userID == "" {
		b, _ := json.Marshal(map[string]any{"error": "no user"})
		return http.StatusUnauthorized, b
	}
	switch req.Method {
	case http.MethodPost:
		var in struct {
			Body string `json:"body"`
		}
		if err := json.NewDecoder(req.Body).Decode(&in); err != nil || in.Body == "" {
			b, _ := json.Marshal(map[string]any{"error": "bad note"})
			return http.StatusBadRequest, b
		}
		if err := dbExecute(e.api,
			`INSERT INTO app_notes (user_id, body, created_at) VALUES (?, ?, ?)`,
			[]any{userID, in.Body, time.Now().Unix()}); err != nil {
			b, _ := json.Marshal(map[string]any{"error": err.Error()})
			return http.StatusInternalServerError, b
		}
		return http.StatusCreated, []byte(`{"stored":true}`)
	case http.MethodGet:
		res, err := dbQuery(e.api,
			`SELECT id, body, created_at FROM app_notes WHERE user_id = ? ORDER BY id`,
			[]any{userID})
		if err != nil {
			b, _ := json.Marshal(map[string]any{"error": err.Error()})
			return http.StatusInternalServerError, b
		}
		notes := make([]map[string]any, 0, len(res.Rows))
		for _, row := range res.Rows {
			notes = append(notes, map[string]any{
				"id": row[0], "body": row[1], "created_at": row[2],
			})
		}
		b, _ := json.Marshal(map[string]any{"notes": notes})
		return http.StatusOK, b
	default:
		b, _ := json.Marshal(map[string]any{"error": "method"})
		return http.StatusMethodNotAllowed, b
	}
}
