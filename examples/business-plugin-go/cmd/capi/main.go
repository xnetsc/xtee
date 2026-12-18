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
static int callClientInfo(const RatlsFrameworkAPI *api, uint64_t client_id, char **out, char **err) {
	// client_info was appended in API version 4; a host
	// reporting an older version does not provide it, and
	// every client then has no queryable information, which
	// is this adapter's no-information answer below.
	if (api->version < 4) { *out = NULL; return 0; }
	return api->client_info(client_id, out, err);
}

// The entries appended after client_info have no neutral
// answer to fall back to, so their shims return -2 when the
// host's API version predates the entry: the adapter turns
// that into an error naming the missing entry, and never
// dereferences a field the host did not provide.
static int callJWTStatus(const RatlsFrameworkAPI *api, char **out, char **err) {
	// jwt_status was appended in API version 5.
	if (api->version < 5) return -2;
	return api->jwt_status(out, err);
}
static int callJWTIssue(const RatlsFrameworkAPI *api, const char *cloud, const char *audience, char **out, char **err) {
	// jwt_issue was appended in API version 5.
	if (api->version < 5) return -2;
	return api->jwt_issue(cloud, audience, out, err);
}
static int callJWTIssuerInfo(const RatlsFrameworkAPI *api, char **out, char **err) {
	// jwt_issuer_info was appended in API version 5.
	if (api->version < 5) return -2;
	return api->jwt_issuer_info(out, err);
}
static int callHTTPRequestFull(const RatlsFrameworkAPI *api, const char *method, const char *url, const char *headers, const void *body, size_t body_len, const char *ca_pem, const char *client_cert_pem, const char *client_key_pem, char **out, char **err) {
	// http_request_full was appended in API version 6.
	if (api->version < 6) return -2;
	return api->http_request_full(method, url, headers, body, body_len, ca_pem, client_cert_pem, client_key_pem, out, err);
}
static int64_t callFileOpen(const RatlsFrameworkAPI *api, const char *name, int flags, char **err) {
	// file_open was appended in API version 9.
	if (api->version < 9) return -2;
	return api->file_open(name, flags, err);
}
static ssize_t callFileRead(const RatlsFrameworkAPI *api, uint64_t handle, void *buf, size_t count, char **err) {
	// file_read was appended in API version 9.
	if (api->version < 9) return -2;
	return api->file_read(handle, buf, count, err);
}
static ssize_t callFileWrite(const RatlsFrameworkAPI *api, uint64_t handle, const void *buf, size_t count, char **err) {
	// file_write was appended in API version 9.
	if (api->version < 9) return -2;
	return api->file_write(handle, buf, count, err);
}
static int callFileClose(const RatlsFrameworkAPI *api, uint64_t handle, char **err) {
	// file_close was appended in API version 9.
	if (api->version < 9) return -2;
	return api->file_close(handle, err);
}
static int callFileDelete(const RatlsFrameworkAPI *api, const char *name, char **err) {
	// file_delete was appended in API version 9.
	if (api->version < 9) return -2;
	return api->file_delete(name, err);
}
static int callFileList(const RatlsFrameworkAPI *api, char **out, char **err) {
	// file_list was appended in API version 9.
	if (api->version < 9) return -2;
	return api->file_list(out, err);
}
static int64_t callFileSeek(const RatlsFrameworkAPI *api, uint64_t handle, int64_t offset, int whence, char **err) {
	// file_seek was appended in API version 9.
	if (api->version < 9) return -2;
	return api->file_seek(handle, offset, whence, err);
}
static int64_t callFileSize(const RatlsFrameworkAPI *api, uint64_t handle, char **err) {
	// file_size was appended in API version 9.
	if (api->version < 9) return -2;
	return api->file_size(handle, err);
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
	"encoding/base64"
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

func (f capiFramework) ClientInfo(clientID uint64) (*pluginapi.ClientInfo, error) {
	var cOut, cErr *C.char
	if rc := C.callClientInfo(f.api, C.uint64_t(clientID), &cOut, &cErr); rc != 0 {
		return nil, errors.New(f.takeString(cErr))
	}
	if cOut == nil {
		// No verified information for this client: the
		// interface's normal no-information answer.
		return nil, nil
	}
	out := f.takeString(cOut)
	var info pluginapi.ClientInfo
	if err := json.Unmarshal([]byte(out), &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// errNotProvided is the adapter's answer for an entry the
// host's API version predates (the shim returned -2): the
// entry is not dereferenced, and the caller is told by name.
func errNotProvided(entry string) error {
	return fmt.Errorf("the framework host does not provide %s at its API version", entry)
}

func (f capiFramework) JWTStatus() (*pluginapi.JWTStatus, error) {
	var cOut, cErr *C.char
	if rc := C.callJWTStatus(f.api, &cOut, &cErr); rc != 0 {
		if rc == -2 {
			return nil, errNotProvided("jwt_status")
		}
		return nil, errors.New(f.takeString(cErr))
	}
	out := f.takeString(cOut)
	var st pluginapi.JWTStatus
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (f capiFramework) JWTIssue(cloud, audience string) (string, error) {
	var cCloud, cAudience *C.char
	if cloud != "" {
		cCloud = C.CString(cloud)
		defer C.free(unsafe.Pointer(cCloud))
	}
	if audience != "" {
		cAudience = C.CString(audience)
		defer C.free(unsafe.Pointer(cAudience))
	}
	var cOut, cErr *C.char
	if rc := C.callJWTIssue(f.api, cCloud, cAudience, &cOut, &cErr); rc != 0 {
		if rc == -2 {
			return "", errNotProvided("jwt_issue")
		}
		return "", errors.New(f.takeString(cErr))
	}
	return f.takeString(cOut), nil
}

func (f capiFramework) JWTIssuerInfo() ([]byte, error) {
	var cOut, cErr *C.char
	if rc := C.callJWTIssuerInfo(f.api, &cOut, &cErr); rc != 0 {
		if rc == -2 {
			return nil, errNotProvided("jwt_issuer_info")
		}
		return nil, errors.New(f.takeString(cErr))
	}
	return []byte(f.takeString(cOut)), nil
}

func (f capiFramework) HTTPRequestFull(method, url string, headers map[string]string, body []byte, caPEM []byte, clientCertPEM []byte, clientKeyPEM []byte) (*pluginapi.HTTPResult, error) {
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
	var bodyPtr unsafe.Pointer
	if len(body) > 0 {
		bodyPtr = unsafe.Pointer(&body[0])
	}
	var cCAPEM, cCertPEM, cKeyPEM *C.char
	if len(caPEM) > 0 {
		cCAPEM = C.CString(string(caPEM))
		defer C.free(unsafe.Pointer(cCAPEM))
	}
	if len(clientCertPEM) > 0 {
		cCertPEM = C.CString(string(clientCertPEM))
		defer C.free(unsafe.Pointer(cCertPEM))
	}
	if len(clientKeyPEM) > 0 {
		cKeyPEM = C.CString(string(clientKeyPEM))
		defer C.free(unsafe.Pointer(cKeyPEM))
	}
	var cOut, cErr *C.char
	if rc := C.callHTTPRequestFull(f.api, cMethod, cURL, cHeaders, bodyPtr, C.size_t(len(body)), cCAPEM, cCertPEM, cKeyPEM, &cOut, &cErr); rc != 0 {
		if rc == -2 {
			return nil, errNotProvided("http_request_full")
		}
		return nil, errors.New(f.takeString(cErr))
	}
	out := f.takeString(cOut)
	// The C interface carries the response body base64'd, as
	// arbitrary bytes require; the Go contract carries bytes.
	var wire struct {
		Status     int               `json:"status"`
		Headers    map[string]string `json:"headers"`
		BodyBase64 string            `json:"body_base64"`
	}
	if err := json.Unmarshal([]byte(out), &wire); err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(wire.BodyBase64)
	if err != nil {
		return nil, err
	}
	return &pluginapi.HTTPResult{
		Status:  wire.Status,
		Headers: wire.Headers,
		Body:    raw,
	}, nil
}

func (f capiFramework) FileOpen(name string, flags int) (uint64, error) {
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))
	var cErr *C.char
	h := C.callFileOpen(f.api, cName, C.int(flags), &cErr)
	if h == -2 {
		return 0, errNotProvided("file_open")
	}
	if h < 0 {
		return 0, errors.New(f.takeString(cErr))
	}
	return uint64(h), nil
}

func (f capiFramework) FileRead(handle uint64, buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	var cErr *C.char
	n := C.callFileRead(f.api, C.uint64_t(handle), unsafe.Pointer(&buf[0]), C.size_t(len(buf)), &cErr)
	if n == -2 {
		return 0, errNotProvided("file_read")
	}
	if n < 0 {
		return 0, errors.New(f.takeString(cErr))
	}
	return int(n), nil
}

func (f capiFramework) FileWrite(handle uint64, data []byte) (int, error) {
	var p unsafe.Pointer
	if len(data) > 0 {
		p = unsafe.Pointer(&data[0])
	}
	var cErr *C.char
	n := C.callFileWrite(f.api, C.uint64_t(handle), p, C.size_t(len(data)), &cErr)
	if n == -2 {
		return 0, errNotProvided("file_write")
	}
	if n < 0 {
		return 0, errors.New(f.takeString(cErr))
	}
	return int(n), nil
}

func (f capiFramework) FileClose(handle uint64) error {
	var cErr *C.char
	if rc := C.callFileClose(f.api, C.uint64_t(handle), &cErr); rc != 0 {
		if rc == -2 {
			return errNotProvided("file_close")
		}
		return errors.New(f.takeString(cErr))
	}
	return nil
}

func (f capiFramework) FileDelete(name string) error {
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))
	var cErr *C.char
	if rc := C.callFileDelete(f.api, cName, &cErr); rc != 0 {
		if rc == -2 {
			return errNotProvided("file_delete")
		}
		return errors.New(f.takeString(cErr))
	}
	return nil
}

func (f capiFramework) FileList() ([]string, error) {
	var cOut, cErr *C.char
	if rc := C.callFileList(f.api, &cOut, &cErr); rc != 0 {
		if rc == -2 {
			return nil, errNotProvided("file_list")
		}
		return nil, errors.New(f.takeString(cErr))
	}
	out := f.takeString(cOut)
	var names []string
	if err := json.Unmarshal([]byte(out), &names); err != nil {
		return nil, err
	}
	return names, nil
}

func (f capiFramework) FileSeek(handle uint64, offset int64, whence int) (int64, error) {
	var cErr *C.char
	pos := C.callFileSeek(f.api, C.uint64_t(handle), C.int64_t(offset), C.int(whence), &cErr)
	if pos == -2 {
		return 0, errNotProvided("file_seek")
	}
	if pos < 0 {
		return 0, errors.New(f.takeString(cErr))
	}
	return int64(pos), nil
}

func (f capiFramework) FileSize(handle uint64) (int64, error) {
	var cErr *C.char
	size := C.callFileSize(f.api, C.uint64_t(handle), &cErr)
	if size == -2 {
		return 0, errNotProvided("file_size")
	}
	if size < 0 {
		return 0, errors.New(f.takeString(cErr))
	}
	return int64(size), nil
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
