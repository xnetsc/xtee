// Example business-logic library for the trusted framework host.
//
// This is an example only, standing in for a real business service
// (such as a key service). It is the reference for authors of
// business libraries; the interface contract is defined in
// pluginapi/ratls_plugin.h and summarised here:
//
//   - The framework loads the library with dlopen and calls the
//     exported entry point once:
//     int RatlsPluginStart(const char *socket_addr,
//     const RatlsFrameworkAPI *api). Returning non-zero aborts the
//     host's startup, so start the library's own serving goroutine
//     and return promptly; do not block in the entry point.
//   - socket_addr is the Unix socket address the library must
//     listen on as an HTTP server; a leading @ denotes an abstract
//     socket. The framework forwards decrypted app requests there
//     in plaintext HTTP, with the authenticated user id in the
//     X-User-Id header and the session id in X-Session-Id.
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

static int callDBExecute(const RatlsFrameworkAPI *api, const char *sql, const char *params, char **err) {
	return api->db_execute(sql, params, err);
}
static int callDBQuery(const RatlsFrameworkAPI *api, const char *sql, const char *params, char **out, char **err) {
	return api->db_query(sql, params, out, err);
}
static void callFree(const RatlsFrameworkAPI *api, char *s) {
	api->free_string(s);
}
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"net"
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

// leaderAbsence reports whether a framework database error
// is the store not being usable yet because the cluster has
// no leader (it is still forming, or this node is a follower
// whose write cannot be forwarded yet), as opposed to a
// genuine failure. The store surfaces leader absence in
// exactly these two forms: the HTTP layer's "leader not
// found" response and the execute path's "not leader"
// result error. The host's schemaNotReady classifies the
// host's own schema creation by the same two forms.
func leaderAbsence(err error) bool {
	return strings.Contains(err.Error(), "leader not found") ||
		strings.Contains(err.Error(), "not leader")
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

// RatlsPluginStart is the entry point named by
// RATLS_PLUGIN_START_NAME in pluginapi/ratls_plugin.h. It runs
// once, at load time: it prepares storage through the framework
// API, starts the HTTP server on the given socket in a goroutine,
// and returns 0. Any failure returns non-zero, which aborts the
// host's startup.
//
//export RatlsPluginStart
func RatlsPluginStart(socketAddr *C.char, frameworkAPI *C.RatlsFrameworkAPI) C.int {
	apiMu.Lock()
	api = frameworkAPI
	apiMu.Unlock()

	// The cluster may still be forming when the library is
	// loaded, and a leader that was present can be lost again
	// mid-startup (a two-voter cluster loses quorum whenever
	// one node is briefly unreachable): for all of that time
	// the store answers writes with a leader-absence error.
	// That state is not a failure, so the schema creation is
	// retried until the store is usable, however long the
	// window lasts; when formation truly fails the database
	// half of the node exits fatally and ends the process,
	// so this wait cannot outlive it. The host classifies
	// its own session-schema creation exactly the same way.
	// Any other error is a genuine failure and aborts the
	// start at once.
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
		if !leaderAbsence(err) {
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

	// The address is passed to net.Listen unchanged: a leading @
	// in the name selects an abstract socket, anything else is a
	// filesystem path.
	addr := C.GoString(socketAddr)
	ln, err := net.Listen("unix", addr)
	if err != nil {
		fmt.Println("business-plugin: listen:", err)
		return 1
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("/notes", handleNotes)
	go func() {
		_ = http.Serve(ln, mux)
	}()
	return 0
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func handleNotes(w http.ResponseWriter, r *http.Request) {
	userID := r.Header.Get("X-User-Id")
	if userID == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "no user"})
		return
	}
	switch r.Method {
	case http.MethodPost:
		var in struct {
			Body string `json:"body"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Body == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad note"})
			return
		}
		if err := dbExecute(
			`INSERT INTO app_notes (user_id, body, created_at) VALUES (?, ?, ?)`,
			[]any{userID, in.Body, time.Now().Unix()}); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"stored": true})
	case http.MethodGet:
		res, err := dbQuery(
			`SELECT id, body, created_at FROM app_notes WHERE user_id = ? ORDER BY id`,
			[]any{userID})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		notes := make([]map[string]any, 0, len(res.Rows))
		for _, row := range res.Rows {
			notes = append(notes, map[string]any{
				"id": row[0], "body": row[1], "created_at": row[2],
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"notes": notes})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method"})
	}
}

func main() {}
