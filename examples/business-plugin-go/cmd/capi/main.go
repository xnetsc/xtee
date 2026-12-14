// Command capi is the example business plugin in its C API
// form: the -buildmode=c-shared build of this project.
//
//	go build -buildmode=c-shared -o business.so ./cmd/capi
//
// The framework host loads the result with dlopen when the
// deployment's configuration names the capi mechanism, and
// calls the exported RatlsPluginStart with the C framework API
// of pluginapi/ratls_plugin.h. This shim adapts that C API to
// the pluginapi Go contract and hands it to the project's one
// business logic implementation in internal/notes, whose event
// callbacks it in turn exposes through the C event table. The
// C header is part of the contract module; the include path
// below names that module's directory next to this repository's
// root, which is where this project's go.mod replace points
// for the Go form of the same contract.
package main

/*
#cgo CFLAGS: -I${SRCDIR}/../../../../pluginapi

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
static int callHTTPRequest(const RatlsFrameworkAPI *api, const char *method, const char *url, const char *headers, const char *body, char **out, char **err) {
	return api->http_request(method, url, headers, body, out, err);
}
static void callFree(const RatlsFrameworkAPI *api, char *s) {
	api->free_string(s);
}
static int64_t callNowUnixNano(const RatlsFrameworkAPI *api) {
	return api->now_unix_nano();
}
static int callClientSend(const RatlsFrameworkAPI *api, uint64_t client_id, const void *data, size_t len) {
	return api->client_send(client_id, data, len);
}
static int callFrameworkReady(const RatlsFrameworkAPI *api) {
	// framework_ready was appended in API version 3; a host
	// reporting an older version does not provide it, and the
	// framework is then not initialised for this purpose.
	if (api->version < 3) return 0;
	return api->framework_ready();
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
	"encoding/json"
	"errors"
	"fmt"
	"unsafe"

	"github.com/rqlite/rqlite/v10/pluginapi"

	"example.com/business-plugin/internal/notes"
)

// capiFramework adapts the C RatlsFrameworkAPI to the
// pluginapi.Framework interface the business logic is written
// against: parameters and results cross as the JSON encodings
// the C interface defines, and every string the framework
// returns is released with free_string as the interface
// requires.
type capiFramework struct {
	api *C.RatlsFrameworkAPI
}

func marshalParams(params []any) (*C.char, error) {
	if params == nil {
		return nil, nil
	}
	b, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	return C.CString(string(b)), nil
}

// takeString converts a framework-owned C string to a Go
// string and frees it with the framework's free_string. A nil
// string (the framework reports failures without one) becomes
// the empty string.
func (f capiFramework) takeString(s *C.char) string {
	if s == nil {
		return ""
	}
	out := C.GoString(s)
	C.callFree(f.api, s)
	return out
}

func (f capiFramework) DBExecute(sql string, params []any) error {
	cSQL := C.CString(sql)
	defer C.free(unsafe.Pointer(cSQL))
	cParams, err := marshalParams(params)
	if err != nil {
		return err
	}
	if cParams != nil {
		defer C.free(unsafe.Pointer(cParams))
	}
	var cErr *C.char
	if rc := C.callDBExecute(f.api, cSQL, cParams, &cErr); rc != 0 {
		return errors.New(f.takeString(cErr))
	}
	return nil
}

func (f capiFramework) DBQuery(sql string, params []any) (*pluginapi.QueryResult, error) {
	cSQL := C.CString(sql)
	defer C.free(unsafe.Pointer(cSQL))
	cParams, err := marshalParams(params)
	if err != nil {
		return nil, err
	}
	if cParams != nil {
		defer C.free(unsafe.Pointer(cParams))
	}
	var cOut, cErr *C.char
	if rc := C.callDBQuery(f.api, cSQL, cParams, &cOut, &cErr); rc != 0 {
		return nil, errors.New(f.takeString(cErr))
	}
	out := f.takeString(cOut)
	var res pluginapi.QueryResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (f capiFramework) HTTPRequest(method, url string, headers map[string]string, body []byte) (*pluginapi.HTTPResult, error) {
	cMethod := C.CString(method)
	defer C.free(unsafe.Pointer(cMethod))
	cURL := C.CString(url)
	defer C.free(unsafe.Pointer(cURL))
	var cHeaders *C.char
	if headers != nil {
		b, err := json.Marshal(headers)
		if err != nil {
			return nil, err
		}
		cHeaders = C.CString(string(b))
		defer C.free(unsafe.Pointer(cHeaders))
	}
	var cBody *C.char
	if body != nil {
		cBody = C.CString(string(body))
		defer C.free(unsafe.Pointer(cBody))
	}
	var cOut, cErr *C.char
	if rc := C.callHTTPRequest(f.api, cMethod, cURL, cHeaders, cBody, &cOut, &cErr); rc != 0 {
		return nil, errors.New(f.takeString(cErr))
	}
	out := f.takeString(cOut)
	// The C interface carries the response body as a JSON
	// string; the Go contract carries it as bytes.
	var wire struct {
		Status  int               `json:"status"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
	}
	if err := json.Unmarshal([]byte(out), &wire); err != nil {
		return nil, err
	}
	return &pluginapi.HTTPResult{
		Status:  wire.Status,
		Headers: wire.Headers,
		Body:    []byte(wire.Body),
	}, nil
}

func (f capiFramework) NowUnixNano() int64 {
	return int64(C.callNowUnixNano(f.api))
}

func (f capiFramework) FrameworkReady() bool {
	return C.callFrameworkReady(f.api) != 0
}

func (f capiFramework) ClientSend(clientID uint64, data []byte) error {
	var p unsafe.Pointer
	if len(data) > 0 {
		p = unsafe.Pointer(&data[0])
	}
	if rc := C.callClientSend(f.api, C.uint64_t(clientID), p, C.size_t(len(data))); rc != 0 {
		return fmt.Errorf("client_send for client %d returned %d", clientID, int(rc))
	}
	return nil
}

// started holds the event callbacks the business logic
// returned from its start function, for the C event table to
// delegate to.
var started pluginapi.Events

//export goOnClientOpen
func goOnClientOpen(clientID C.uint64_t) C.int {
	if err := started.OnClientOpen(uint64(clientID)); err != nil {
		return 1
	}
	return 0
}

//export goOnClientData
func goOnClientData(clientID C.uint64_t, data unsafe.Pointer, length C.size_t) C.int {
	var b []byte
	if length > 0 {
		b = C.GoBytes(data, C.int(length))
	}
	if err := started.OnClientData(uint64(clientID), b); err != nil {
		return 1
	}
	return 0
}

//export goOnClientClose
func goOnClientClose(clientID C.uint64_t) C.int {
	started.OnClientClose(uint64(clientID))
	return 0
}

// RatlsPluginStart is the entry point named by
// RATLS_PLUGIN_START_NAME in pluginapi/ratls_plugin.h. It runs
// once, at load time: it starts the business logic against the
// C framework API and returns its event callbacks through the
// C event table. Any failure returns non-zero, which aborts
// the host's startup.
//
//export RatlsPluginStart
func RatlsPluginStart(frameworkAPI *C.RatlsFrameworkAPI, eventsOut **C.RatlsPluginEvents) C.int {
	events, err := notes.Start(capiFramework{api: frameworkAPI})
	if err != nil {
		return 1
	}
	started = events
	*eventsOut = C.ratlsMakeEvents()
	return 0
}

func main() {}
