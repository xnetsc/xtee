// Command embed-host-capi is the embedded-form host example
// for the C build route: it loads the framework library built
// with -buildmode=c-shared through dlopen, resolves its one
// bootstrap symbol (RatlsInit), and runs the shared
// scenario (examples/embed-host/driver) against the node the
// bootstrap returns, through the returned C table alone.
//
// The host's handlers cross the C boundary as function
// pointers whose context is a token into this program's own
// registry: each OnClientData or SendData call registers its Go
// handler and the host's context object under a fresh token,
// passes the token as the C context, and the trampoline
// callbacks hand the token back, so the framework returns the
// context to the very handler the host supplied, untouched —
// the same round trip the Go contract promises, carried over
// the C ABI.
//
// Usage: embed-host-capi <path to ratls-embed.so>
package main

/*
#cgo LDFLAGS: -ldl
#cgo CFLAGS: -I${SRCDIR}/../../../initapi

#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include "ratls_init.h"

extern void goOnClientData(void *context, char *method, char *target, char *headers, void *body, size_t body_len, int final);
extern void goSendData(void *context, void *data, size_t len);

static void onClientDataTrampoline(void *context, const char *method, const char *target, const char *headers, const void *body, size_t body_len, int final) {
	goOnClientData(context, (char *)method, (char *)target, (char *)headers, (void *)body, body_len, final);
}
static void sendDataTrampoline(void *context, const void *data, size_t len) {
	goSendData(context, (void *)data, len);
}

// The call context the host passes is a token into the Go
// side's registry, boxed in C memory for the duration of one
// call: the framework hands the box back to the trampolines
// untouched, and the Go callbacks read the token out of it.
static void *newCallCtx(uintptr_t token) {
	uintptr_t *box = (uintptr_t *)malloc(sizeof(uintptr_t));
	*box = token;
	return box;
}
static uintptr_t callCtxToken(void *box) { return *(uintptr_t *)box; }
static void freeCallCtx(void *box) { free(box); }

static void *loadLibrary(const char *path) { return dlopen(path, RTLD_NOW | RTLD_LOCAL); }
static void *loadSymbol(void *handle, const char *name) { return dlsym(handle, name); }
static const char *loadError(void) { return dlerror(); }

static int callInit(RatlsInitFunc fn, const RatlsAPI **api_out, char **err_out) {
	return fn(api_out, err_out);
}
static int callAuth(int (*fn)(const void *, size_t, char **, char **), const void *req, size_t len, char **resp, char **err) {
	return fn(req, len, resp, err);
}
static uint64_t callOnClientConnect(uint64_t (*fn)(const char *), const char *session_id) {
	return fn(session_id);
}
static int callOnClientData(int (*fn)(uint64_t, const void *, size_t, RatlsOnClientDataHandler, void *, const char **), uint64_t id, const void *data, size_t len, void *context, const char **refusal_out) {
	return fn(id, data, len, onClientDataTrampoline, context, refusal_out);
}
static int callSendData(int (*fn)(uint64_t, const void *, size_t, RatlsSendDataHandler, void *), uint64_t id, const void *data, size_t len, void *context) {
	return fn(id, data, len, sendDataTrampoline, context);
}
static int callOnClientClose(int (*fn)(uint64_t), uint64_t id) { return fn(id); }
static int callFinit(int (*fn)(void)) { return fn(); }
static int callJWTStatus(int (*fn)(char **, char **), char **result, char **err) { return fn(result, err); }
static int callJWTIssue(int (*fn)(const char *, const char *, char **, char **), const char *cloud, const char *audience, char **token, char **err) { return fn(cloud, audience, token, err); }
static int callJWTIssuerInfo(int (*fn)(char **, char **), char **result, char **err) { return fn(result, err); }
static int callClientInfo(int (*fn)(uint64_t, char **, char **), uint64_t id, char **info, char **err) { return fn(id, info, err); }
static int64_t callFileOpen(int64_t (*fn)(const char *, int, char **), const char *name, int flags, char **err) { return fn(name, flags, err); }
static ssize_t callFileRead(ssize_t (*fn)(uint64_t, void *, size_t, char **), uint64_t handle, void *buf, size_t count, char **err) { return fn(handle, buf, count, err); }
static ssize_t callFileWrite(ssize_t (*fn)(uint64_t, const void *, size_t, char **), uint64_t handle, const void *buf, size_t count, char **err) { return fn(handle, buf, count, err); }
static int callFileClose(int (*fn)(uint64_t, char **), uint64_t handle, char **err) { return fn(handle, err); }
static int callFileDelete(int (*fn)(const char *, char **), const char *name, char **err) { return fn(name, err); }
static int callFileList(int (*fn)(char **, char **), char **result, char **err) { return fn(result, err); }
static int64_t callFileSeek(int64_t (*fn)(uint64_t, int64_t, int, char **), uint64_t handle, int64_t offset, int whence, char **err) { return fn(handle, offset, whence, err); }
static int64_t callFileSize(int64_t (*fn)(uint64_t, char **), uint64_t handle, char **err) { return fn(handle, err); }
*/
import "C"

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"net/textproto"
	"os"
	"strings"
	"sync"
	"unsafe"

	"github.com/rqlite/rqlite/v10/examples/embed-host/driver"
	"github.com/rqlite/rqlite/v10/initapi"
)

// pending is one in-flight call's handler and context, held
// under a token for the duration of the call.
type pending struct {
	onClientData initapi.OnClientDataHandler
	sendData     initapi.SendDataHandler
	ctx          any
}

var (
	pendingMu  sync.Mutex
	pendingMap = make(map[uint64]*pending)
	pendingSeq uint64
)

func registerPending(p *pending) uint64 {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	pendingSeq++
	pendingMap[pendingSeq] = p
	return pendingSeq
}

func takePending(token uint64) *pending {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	return pendingMap[token]
}

func dropPending(token uint64) {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	delete(pendingMap, token)
}

//export goOnClientData
func goOnClientData(context unsafe.Pointer, method, target, headers *C.char, body unsafe.Pointer, bodyLen C.size_t, final C.int) {
	p := takePending(uint64(C.callCtxToken(context)))
	if p == nil || p.onClientData == nil {
		return
	}
	var hdr http.Header
	if headers != nil {
		hdr = parseHeaderBlock(C.GoString(headers))
	}
	var b []byte
	if bodyLen > 0 {
		b = C.GoBytes(body, C.int(bodyLen))
	}
	p.onClientData(p.ctx, C.GoString(method), C.GoString(target), hdr, b, final != 0)
}

//export goSendData
func goSendData(context unsafe.Pointer, data unsafe.Pointer, length C.size_t) {
	p := takePending(uint64(C.callCtxToken(context)))
	if p == nil || p.sendData == nil {
		return
	}
	var b []byte
	if length > 0 {
		b = C.GoBytes(data, C.int(length))
	}
	p.sendData(p.ctx, b)
}

// parseHeaderBlock parses a serialised header block (header
// lines, CRLF-separated) back into an http.Header.
func parseHeaderBlock(block string) http.Header {
	if block == "" {
		return http.Header{}
	}
	tp := textproto.NewReader(bufio.NewReader(strings.NewReader(block + "\r\n")))
	mime, err := tp.ReadMIMEHeader()
	if err != nil {
		return http.Header{}
	}
	return http.Header(mime)
}

// capiNode is the driver's view of the node: the returned C
// table, spoken to through the shims above.
type capiNode struct {
	api *C.RatlsAPI
}

func (n *capiNode) callAuth(which int, body []byte) ([]byte, error) {
	var resp, errOut *C.char
	var rc C.int
	var dataPtr unsafe.Pointer
	if len(body) > 0 {
		dataPtr = unsafe.Pointer(&body[0])
	}
	if which == 0 {
		rc = C.callAuth(n.api.on_client_challenge, dataPtr, C.size_t(len(body)), &resp, &errOut)
	} else {
		rc = C.callAuth(n.api.on_client_auth, dataPtr, C.size_t(len(body)), &resp, &errOut)
	}
	if rc != 0 {
		msg := "the entry refused"
		if errOut != nil {
			msg = C.GoString(errOut)
			C.free(unsafe.Pointer(errOut))
		}
		return nil, fmt.Errorf("embedded form (C route): %s", msg)
	}
	out := C.GoString(resp)
	C.free(unsafe.Pointer(resp))
	return []byte(out), nil
}

func (n *capiNode) OnClientChallenge(request []byte) ([]byte, error) { return n.callAuth(0, request) }
func (n *capiNode) OnClientAuth(request []byte) ([]byte, error)      { return n.callAuth(1, request) }

func (n *capiNode) OnClientConnect(sessionID string) (uint64, error) {
	cSession := C.CString(sessionID)
	defer C.free(unsafe.Pointer(cSession))
	id := C.callOnClientConnect(n.api.on_client_connect, cSession)
	if id == 0 {
		return 0, fmt.Errorf("embedded form (C route): OnClientConnect refused the session (unknown or expired, or the node is closed)")
	}
	return uint64(id), nil
}

func (n *capiNode) OnClientData(clientID uint64, data []byte, handler initapi.OnClientDataHandler, ctx any) error {
	token := registerPending(&pending{onClientData: handler, ctx: ctx})
	defer dropPending(token)
	var dataPtr unsafe.Pointer
	if len(data) > 0 {
		dataPtr = unsafe.Pointer(&data[0])
	}
	box := C.newCallCtx(C.uintptr_t(token))
	defer C.freeCallCtx(box)
	var refusal *C.char
	rc := C.callOnClientData(n.api.on_client_data, C.uint64_t(clientID), dataPtr, C.size_t(len(data)), box, &refusal)
	switch {
	case rc == 0:
		return nil
	case rc > 0:
		body := ""
		if refusal != nil {
			body = C.GoString(refusal)
		}
		return &initapi.Refusal{Status: int(rc), Body: body}
	default:
		return fmt.Errorf("embedded form (C route): OnClientData for client %d failed at the edge (unknown client or closed node)", clientID)
	}
}

func (n *capiNode) SendData(clientID uint64, data []byte, handler initapi.SendDataHandler, ctx any) error {
	token := registerPending(&pending{sendData: handler, ctx: ctx})
	defer dropPending(token)
	var dataPtr unsafe.Pointer
	if len(data) > 0 {
		dataPtr = unsafe.Pointer(&data[0])
	}
	box := C.newCallCtx(C.uintptr_t(token))
	defer C.freeCallCtx(box)
	rc := C.callSendData(n.api.send_data, C.uint64_t(clientID), dataPtr, C.size_t(len(data)), box)
	if rc != 0 {
		return fmt.Errorf("embedded form (C route): SendData for client %d failed at the edge (unknown client, unaccepted request, or closed node)", clientID)
	}
	return nil
}

func (n *capiNode) OnClientClose(clientID uint64) {
	_ = C.callOnClientClose(n.api.on_client_close, C.uint64_t(clientID))
}

func (n *capiNode) Finit() error {
	if rc := C.callFinit(n.api.finit); rc != 0 {
		return fmt.Errorf("embedded form (C route): Finit failed (already finished)")
	}
	return nil
}

// cErr turns a failed capability call's error output into a
// Go error, freeing the buffer.
func cErr(errOut *C.char) error {
	msg := "the entry refused"
	if errOut != nil {
		msg = C.GoString(errOut)
		C.free(unsafe.Pointer(errOut))
	}
	return fmt.Errorf("embedded form (C route): %s", msg)
}

// cString takes ownership of a C string result and frees it.
func cString(s *C.char) string {
	if s == nil {
		return ""
	}
	out := C.GoString(s)
	C.free(unsafe.Pointer(s))
	return out
}

func (n *capiNode) JWTStatus() (*initapi.JWTStatus, error) {
	var result, errOut *C.char
	if rc := C.callJWTStatus(n.api.jwt_status, &result, &errOut); rc != 0 {
		return nil, cErr(errOut)
	}
	var st initapi.JWTStatus
	if err := json.Unmarshal([]byte(cString(result)), &st); err != nil {
		return nil, fmt.Errorf("embedded form (C route): the JWT status document does not parse: %w", err)
	}
	return &st, nil
}

func (n *capiNode) JWTIssue(cloud, audience string) (string, error) {
	cCloud := C.CString(cloud)
	defer C.free(unsafe.Pointer(cCloud))
	cAudience := C.CString(audience)
	defer C.free(unsafe.Pointer(cAudience))
	var token, errOut *C.char
	if rc := C.callJWTIssue(n.api.jwt_issue, cCloud, cAudience, &token, &errOut); rc != 0 {
		return "", cErr(errOut)
	}
	return cString(token), nil
}

func (n *capiNode) JWTIssuerInfo() ([]byte, error) {
	var result, errOut *C.char
	if rc := C.callJWTIssuerInfo(n.api.jwt_issuer_info, &result, &errOut); rc != 0 {
		return nil, cErr(errOut)
	}
	return []byte(cString(result)), nil
}

func (n *capiNode) FileOpen(name string, flags int) (uint64, error) {
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))
	var errOut *C.char
	h := C.callFileOpen(n.api.file_open, cName, C.int(flags), &errOut)
	if h < 0 {
		return 0, cErr(errOut)
	}
	return uint64(h), nil
}

func (n *capiNode) FileRead(handle uint64, buf []byte) (int, error) {
	var bufPtr unsafe.Pointer
	if len(buf) > 0 {
		bufPtr = unsafe.Pointer(&buf[0])
	}
	var errOut *C.char
	nr := C.callFileRead(n.api.file_read, C.uint64_t(handle), bufPtr, C.size_t(len(buf)), &errOut)
	if nr < 0 {
		return 0, cErr(errOut)
	}
	return int(nr), nil
}

func (n *capiNode) FileWrite(handle uint64, data []byte) (int, error) {
	var dataPtr unsafe.Pointer
	if len(data) > 0 {
		dataPtr = unsafe.Pointer(&data[0])
	}
	var errOut *C.char
	nw := C.callFileWrite(n.api.file_write, C.uint64_t(handle), dataPtr, C.size_t(len(data)), &errOut)
	if nw < 0 {
		return 0, cErr(errOut)
	}
	return int(nw), nil
}

func (n *capiNode) FileClose(handle uint64) error {
	var errOut *C.char
	if rc := C.callFileClose(n.api.file_close, C.uint64_t(handle), &errOut); rc != 0 {
		return cErr(errOut)
	}
	return nil
}

func (n *capiNode) FileDelete(name string) error {
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))
	var errOut *C.char
	if rc := C.callFileDelete(n.api.file_delete, cName, &errOut); rc != 0 {
		return cErr(errOut)
	}
	return nil
}

func (n *capiNode) FileList() ([]string, error) {
	var result, errOut *C.char
	if rc := C.callFileList(n.api.file_list, &result, &errOut); rc != 0 {
		return nil, cErr(errOut)
	}
	var names []string
	if err := json.Unmarshal([]byte(cString(result)), &names); err != nil {
		return nil, fmt.Errorf("embedded form (C route): the file listing document does not parse: %w", err)
	}
	return names, nil
}

func (n *capiNode) FileSeek(handle uint64, offset int64, whence int) (int64, error) {
	var errOut *C.char
	pos := C.callFileSeek(n.api.file_seek, C.uint64_t(handle), C.int64_t(offset), C.int(whence), &errOut)
	if pos < 0 {
		return 0, cErr(errOut)
	}
	return int64(pos), nil
}

func (n *capiNode) FileSize(handle uint64) (int64, error) {
	var errOut *C.char
	size := C.callFileSize(n.api.file_size, C.uint64_t(handle), &errOut)
	if size < 0 {
		return 0, cErr(errOut)
	}
	return int64(size), nil
}

func (n *capiNode) ClientInfo(clientID uint64) (*initapi.ClientInfo, error) {
	var info, errOut *C.char
	if rc := C.callClientInfo(n.api.client_info, C.uint64_t(clientID), &info, &errOut); rc != 0 {
		return nil, cErr(errOut)
	}
	if info == nil {
		return nil, nil
	}
	var ci initapi.ClientInfo
	if err := json.Unmarshal([]byte(cString(info)), &ci); err != nil {
		return nil, fmt.Errorf("embedded form (C route): the client information document does not parse: %w", err)
	}
	return &ci, nil
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: embed-host-capi <path to ratls-embed.so>")
		os.Exit(2)
	}
	// driver.Main runs the scenario in a process that starts
	// with the deployment's values in its environment, as a
	// real deployment's manifest environment stands from the
	// process's start; the load below happens in that process,
	// so the library reads the environment as it should.
	os.Exit(driver.Main(func() (driver.Starter, error) {
		cPath := C.CString(os.Args[1])
		defer C.free(unsafe.Pointer(cPath))
		handle := C.loadLibrary(cPath)
		if handle == nil {
			return nil, fmt.Errorf("loading the library: %s", C.GoString(C.loadError()))
		}
		cName := C.CString(initapi.InitSymbol)
		defer C.free(unsafe.Pointer(cName))
		sym := C.loadSymbol(handle, cName)
		if sym == nil {
			return nil, fmt.Errorf("resolving the bootstrap symbol: %s", C.GoString(C.loadError()))
		}
		initFn := C.RatlsInitFunc(sym)

		starter := func() (initapi.API, error) {
			var api *C.RatlsAPI
			var errOut *C.char
			if rc := C.callInit(initFn, &api, &errOut); rc != 0 {
				msg := "the bootstrap refused"
				if errOut != nil {
					msg = C.GoString(errOut)
					C.free(unsafe.Pointer(errOut))
				}
				return nil, fmt.Errorf("embedded form (C route): %s", msg)
			}
			return &capiNode{api: api}, nil
		}
		return starter, nil
	}))
}
