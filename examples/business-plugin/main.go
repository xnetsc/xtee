// Example business-logic library for the trusted framework host.
//
// This is an example only, standing in for a real business service
// (such as a key service). It is the reference for authors of
// business libraries; the interface contract is defined in
// pluginapi/ratls_plugin.h and summarised here:
//
//   - The framework loads the library with dlopen and calls the
//     exported entry point once:
//     int RatlsPluginStart(const RatlsFrameworkAPI *api,
//     const RatlsPluginEvents **events_out). The library stores
//     the framework API and returns its event callbacks.
//     Returning non-zero aborts the host's startup.
//   - There is no socket between the framework and the library.
//     App requests arrive as events: open(client_id) when a
//     client arrives, data(client_id, bytes) carrying the raw
//     HTTP request byte stream (head and body concatenated, in
//     arrival order; a zero-length call ends the request stream),
//     and close(client_id) when the client disconnects. The
//     library parses the request stream itself (here with
//     http.ReadRequest over a per-client pipe).
//   - The library answers through the framework API's client_send
//     entry, the same stream shape in the other direction: raw
//     HTTP response bytes per client id, as many calls as it
//     takes, and a zero-length send ends the client.
//   - api stays valid for the lifetime of the process. Through it
//     the framework provides trusted services: database storage
//     through SQL (db_execute, db_query) and outbound HTTP
//     (http_request, not used by this example). SQL parameters are
//     passed as a JSON array of values bound to ? placeholders.
//     Every string the framework returns through an out parameter
//     is owned by the caller and must be released with the API's
//     free_string.
//
// The example implements per-user notes stored in the database
// through the framework's SQL interface:
//
//	POST /notes  {"body": "text"}   create a note for the caller
//	GET  /notes                     list the caller's notes
//	GET  /healthz                   {"ok": true}
//
// Build:
//
//	go build -buildmode=c-shared -o business.so .
package main

/*
#cgo CFLAGS: -I${SRCDIR}/../../pluginapi

#include <stdlib.h>
#include "ratls_plugin.h"

extern int goOnClientOpen(uint64_t client_id);
extern int goOnClientData(uint64_t client_id, void *data, size_t len);
extern int goOnClientClose(uint64_t client_id);

static int callDBExecute(const RatlsFrameworkAPI *api, const char *sql, const char *params, char **err) {
	return api->db_execute(sql, params, err);
}
static int callDBQuery(const RatlsFrameworkAPI *api, const char *sql, const char *params, char **out, char **err) {
	return api->db_query(sql, params, out, err);
}
static void callFree(const RatlsFrameworkAPI *api, char *s) {
	api->free_string(s);
}
static int callClientSend(const RatlsFrameworkAPI *api, uint64_t client_id, const void *data, size_t len) {
	return api->client_send(client_id, data, len);
}

static const RatlsPluginEvents *ratlsMakeEvents(void) {
	static RatlsPluginEvents ev;
	ev.version = 2;
	ev.onClientOpen = goOnClientOpen;
	ev.onClientData = (RatlsStreamFunc)goOnClientData;
	ev.onClientClose = goOnClientClose;
	return &ev;
}
*/
import "C"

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
	"unsafe"
)

var (
	apiMu sync.Mutex
	api   *C.RatlsFrameworkAPI
)

// dbExecute runs one write statement through the framework.
// params are marshalled to a JSON array and bound to the
// statement's ? placeholders; nil sends no parameters. A non-zero
// return code from the framework becomes an error here, and the
// framework's error string is freed with free_string as the
// interface requires.
func dbExecute(sql string, params []any) error {
	apiMu.Lock()
	defer apiMu.Unlock()
	cSQL := C.CString(sql)
	defer C.free(unsafe.Pointer(cSQL))
	var cParams *C.char
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return err
		}
		cParams = C.CString(string(b))
		defer C.free(unsafe.Pointer(cParams))
	}
	var cErr *C.char
	if rc := C.callDBExecute(api, cSQL, cParams, &cErr); rc != 0 {
		msg := C.GoString(cErr)
		C.callFree(api, cErr)
		return fmt.Errorf("db_execute: %s", msg)
	}
	return nil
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
//     FormationPendingText, which the host checks through
//     ratlsboot.IsFormationPending).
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
// of these and aborts the start at once. The host's
// schemaNotReady classifies the host's own schema creation
// by the same family.
func storeNotReady(err error) bool {
	s := err.Error()
	return strings.Contains(s, "leader not found") ||
		strings.Contains(s, "not leader") ||
		strings.Contains(s, "leadership lost") ||
		strings.Contains(s, "cluster formation has not settled") ||
		strings.Contains(s, "dial unix") ||
		strings.Contains(s, "context deadline exceeded")
}

// queryResult is the JSON shape db_query returns on success:
// {"columns":["id",...],"rows":[[1,...],...]}. Values arrive as
// generic JSON values (numbers as float64, NULL as nil).
type queryResult struct {
	Columns []string `json:"columns"`
	Rows    [][]any  `json:"rows"`
}

// dbQuery runs one read statement through the framework, with the
// same parameter encoding as dbExecute.
func dbQuery(sql string, params []any) (*queryResult, error) {
	apiMu.Lock()
	defer apiMu.Unlock()
	cSQL := C.CString(sql)
	defer C.free(unsafe.Pointer(cSQL))
	var cParams *C.char
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		cParams = C.CString(string(b))
		defer C.free(unsafe.Pointer(cParams))
	}
	var cOut, cErr *C.char
	if rc := C.callDBQuery(api, cSQL, cParams, &cOut, &cErr); rc != 0 {
		msg := C.GoString(cErr)
		C.callFree(api, cErr)
		return nil, fmt.Errorf("db_query: %s", msg)
	}
	out := C.GoString(cOut)
	C.callFree(api, cOut)
	var res queryResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// client is one in-flight app request. The host's data events
// write the raw request stream into the pipe; the client's own
// goroutine parses it with http.ReadRequest and answers through
// client_send.
type client struct {
	pw *io.PipeWriter
}

var clients = struct {
	sync.Mutex
	m map[uint64]*client
}{m: make(map[uint64]*client)}

//export goOnClientOpen
func goOnClientOpen(clientID C.uint64_t) C.int {
	pr, pw := io.Pipe()
	c := &client{pw: pw}
	clients.Lock()
	clients.m[uint64(clientID)] = c
	clients.Unlock()
	go serveClient(uint64(clientID), pr)
	return 0
}

//export goOnClientData
func goOnClientData(clientID C.uint64_t, data unsafe.Pointer, length C.size_t) C.int {
	clients.Lock()
	c := clients.m[uint64(clientID)]
	clients.Unlock()
	if c == nil {
		return 1
	}
	if length == 0 {
		// Zero length ends the request stream.
		_ = c.pw.Close()
		return 0
	}
	if _, err := c.pw.Write(C.GoBytes(data, C.int(length))); err != nil {
		return 1
	}
	return 0
}

//export goOnClientClose
func goOnClientClose(clientID C.uint64_t) C.int {
	clients.Lock()
	c := clients.m[uint64(clientID)]
	delete(clients.m, uint64(clientID))
	clients.Unlock()
	if c != nil {
		_ = c.pw.CloseWithError(io.ErrClosedPipe)
	}
	return 0
}

// sendWriter pushes response bytes for one client through the
// framework's client_send entry.
type sendWriter struct{ id uint64 }

func (w sendWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if rc := C.callClientSend(api, C.uint64_t(w.id), unsafe.Pointer(&p[0]), C.size_t(len(p))); rc != 0 {
		return 0, fmt.Errorf("client_send for client %d returned %d", w.id, int(rc))
	}
	return len(p), nil
}

// endClient ends a client with the zero-length send.
func endClient(id uint64) {
	_ = C.callClientSend(api, C.uint64_t(id), nil, 0)
	clients.Lock()
	delete(clients.m, id)
	clients.Unlock()
}

// serveClient parses one client's raw request stream and writes
// the raw response stream back.
func serveClient(id uint64, pr *io.PipeReader) {
	defer endClient(id)
	req, err := http.ReadRequest(bufio.NewReader(pr))
	if err != nil {
		return
	}
	status, body := route(req)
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
		_, _ = sendWriter{id}.Write(buf.Bytes())
	}
}

// route handles one parsed request and returns the status and
// JSON body of the response.
func route(req *http.Request) (int, []byte) {
	switch req.URL.Path {
	case "/healthz":
		return http.StatusOK, []byte(`{"ok":true}`)
	case "/notes":
		return handleNotes(req)
	default:
		b, _ := json.Marshal(map[string]any{"error": "not found"})
		return http.StatusNotFound, b
	}
}

func handleNotes(req *http.Request) (int, []byte) {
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
		if err := dbExecute(
			`INSERT INTO app_notes (user_id, body, created_at) VALUES (?, ?, ?)`,
			[]any{userID, in.Body, time.Now().Unix()}); err != nil {
			b, _ := json.Marshal(map[string]any{"error": err.Error()})
			return http.StatusInternalServerError, b
		}
		return http.StatusCreated, []byte(`{"stored":true}`)
	case http.MethodGet:
		res, err := dbQuery(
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

// RatlsPluginStart is the entry point named by
// RATLS_PLUGIN_START_NAME in pluginapi/ratls_plugin.h. It runs
// once, at load time: it prepares storage through the framework
// API, returns the library's event callbacks, and returns 0. Any
// failure returns non-zero, which aborts the host's startup.
//
//export RatlsPluginStart
func RatlsPluginStart(frameworkAPI *C.RatlsFrameworkAPI, eventsOut **C.RatlsPluginEvents) C.int {
	apiMu.Lock()
	api = frameworkAPI
	apiMu.Unlock()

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
		err := dbExecute(`CREATE TABLE IF NOT EXISTS app_notes (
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
			return 1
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

	*eventsOut = C.ratlsMakeEvents()
	return 0
}

func main() {}
