//go:build ratls_embed && ratls_embed_capi && !ratls_embed_goplugin

// Command ratls, built with the ratls_embed and
// ratls_embed_capi build tags, is the framework in its
// embedded form (the plugin interface's second form) in
// its C ABI route:
//
//	go build -tags "ratls_embed ratls_embed_capi" -buildmode=c-shared -o ratls-embed.so ./cmd/ratls
//
// An embedding main program (the host) loads the result with
// dlopen, resolves the one symbol the initapi contract's C
// form names (RatlsInit), and calls it once: the call
// returns the complete host-callable interface set as a
// RatlsAPI table, and everything the host may ever call
// is in that table — the host fetches nothing else from the
// library. The framework in this form is the plugin: it opens
// no client-facing listener, loads no business library and
// calls no start entry point. The business logic is the
// host's own code, reached through the on_client_data entry's
// handler parameter; nothing of it is compiled in here.
//
// The C table's entries are plain functions with no instance
// handle, in the shape of the first form's C callbacks: the
// framework services are process-wide, so a process holds at
// most one live embedded node, and the entries serve it.
package main

/*
#cgo CFLAGS: -I${SRCDIR}/../../initapi

#include <stdlib.h>
#include <string.h>
#include "ratls_init.h"

// The refusal bodies are the gateway's fixed answer texts, so
// each has a constant string the host sends verbatim and does
// not free.
static const char *refusalTextBadEnvelope(void) { return "bad envelope\n"; }
static const char *refusalTextDecryptFailed(void) { return "decrypt failed\n"; }
static const char *refusalTextBadEnvelopeHeader(void) { return "bad envelope header\n"; }
static const char *refusalTextBadStreamDeclaration(void) { return "bad stream declaration\n"; }
static const char *refusalTextBadEnvelopeStream(void) { return "bad envelope stream\n"; }
static const char *refusalTextSequenceCheckFailed(void) { return "sequence check failed\n"; }
static const char *refusalTextSequenceUsed(void) { return "request sequence already used in this session\n"; }

static void callOnClientDataHandler(RatlsOnClientDataHandler fn, void *context, const char *method, const char *target, const char *headers, const void *body, size_t body_len, int final) {
	fn(context, method, target, headers, body, body_len, final);
}
static void callSendDataHandler(RatlsSendDataHandler fn, void *context, const void *data, size_t len) {
	fn(context, data, len);
}

static int shimOnClientChallenge(const void *req, size_t len, char **resp, char **err) {
	extern int ratlsOnClientChallenge(void *, size_t, char **, char **);
	return ratlsOnClientChallenge((void *)req, len, resp, err);
}
static int shimOnClientAuth(const void *req, size_t len, char **resp, char **err) {
	extern int ratlsOnClientAuth(void *, size_t, char **, char **);
	return ratlsOnClientAuth((void *)req, len, resp, err);
}
static uint64_t shimOnClientConnect(const char *session_id) {
	extern uint64_t ratlsOnClientConnect(char *);
	return ratlsOnClientConnect((char *)session_id);
}
static int shimOnClientData(uint64_t client_id, const void *data, size_t len, RatlsOnClientDataHandler handler, void *context, const char **refusal_out) {
	extern int ratlsOnClientData(uint64_t, void *, size_t, RatlsOnClientDataHandler, void *, char **);
	return ratlsOnClientData(client_id, (void *)data, len, handler, context, (char **)refusal_out);
}
static int shimSendData(uint64_t client_id, const void *data, size_t len, RatlsSendDataHandler handler, void *context) {
	extern int ratlsSendData(uint64_t, void *, size_t, RatlsSendDataHandler, void *);
	return ratlsSendData(client_id, (void *)data, len, handler, context);
}
static int shimOnClientClose(uint64_t client_id) {
	extern int ratlsOnClientClose(uint64_t);
	return ratlsOnClientClose(client_id);
}
static int shimFinit(void) {
	extern int ratlsFinit(void);
	return ratlsFinit();
}
static int shimJWTStatus(char **result_json, char **err) {
	extern int ratlsJWTStatus(char **, char **);
	return ratlsJWTStatus(result_json, err);
}
static int shimJWTIssue(const char *cloud, const char *audience, char **token, char **err) {
	extern int ratlsJWTIssue(char *, char *, char **, char **);
	return ratlsJWTIssue((char *)cloud, (char *)audience, token, err);
}
static int shimJWTIssuerInfo(char **result_json, char **err) {
	extern int ratlsJWTIssuerInfo(char **, char **);
	return ratlsJWTIssuerInfo(result_json, err);
}
static int shimClientInfo(uint64_t client_id, char **info_json, char **err) {
	extern int ratlsClientInfo(uint64_t, char **, char **);
	return ratlsClientInfo(client_id, info_json, err);
}
static int64_t shimFileOpen(const char *name, int flags, char **err) {
	extern int64_t ratlsFileOpen(char *, int, char **);
	return ratlsFileOpen((char *)name, flags, err);
}
static ssize_t shimFileRead(uint64_t handle, void *buf, size_t count, char **err) {
	extern ssize_t ratlsFileRead(uint64_t, void *, size_t, char **);
	return ratlsFileRead(handle, buf, count, err);
}
static ssize_t shimFileWrite(uint64_t handle, const void *buf, size_t count, char **err) {
	extern ssize_t ratlsFileWrite(uint64_t, void *, size_t, char **);
	return ratlsFileWrite(handle, (void *)buf, count, err);
}
static int shimFileClose(uint64_t handle, char **err) {
	extern int ratlsFileClose(uint64_t, char **);
	return ratlsFileClose(handle, err);
}
static int shimFileDelete(const char *name, char **err) {
	extern int ratlsFileDelete(char *, char **);
	return ratlsFileDelete((char *)name, err);
}
static int shimFileList(char **result_json, char **err) {
	extern int ratlsFileList(char **, char **);
	return ratlsFileList(result_json, err);
}
static int64_t shimFileSeek(uint64_t handle, int64_t offset, int whence, char **err) {
	extern int64_t ratlsFileSeek(uint64_t, int64_t, int, char **);
	return ratlsFileSeek(handle, offset, whence, err);
}
static int64_t shimFileSize(uint64_t handle, char **err) {
	extern int64_t ratlsFileSize(uint64_t, char **);
	return ratlsFileSize(handle, err);
}

static const RatlsAPI *ratlsMakeAPI(void) {
	static RatlsAPI api;
	api.version = 3;
	api.on_client_challenge = shimOnClientChallenge;
	api.on_client_auth = shimOnClientAuth;
	api.on_client_connect = shimOnClientConnect;
	api.on_client_data = shimOnClientData;
	api.send_data = shimSendData;
	api.on_client_close = shimOnClientClose;
	api.finit = shimFinit;
	api.jwt_status = shimJWTStatus;
	api.jwt_issue = shimJWTIssue;
	api.jwt_issuer_info = shimJWTIssuerInfo;
	api.client_info = shimClientInfo;
	api.file_open = shimFileOpen;
	api.file_read = shimFileRead;
	api.file_write = shimFileWrite;
	api.file_close = shimFileClose;
	api.file_delete = shimFileDelete;
	api.file_list = shimFileList;
	api.file_seek = shimFileSeek;
	api.file_size = shimFileSize;
	return &api;
}
*/
import "C"

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unsafe"

	"github.com/rqlite/rqlite/v10/initapi"
	"github.com/rqlite/rqlite/v10/internal/libnode"
)

// initState is the one live embedded node of this process.
var initState struct {
	api initapi.API
}

func setErr(errOut **C.char, err error) {
	if errOut != nil {
		*errOut = C.CString(err.Error())
	}
}

//export RatlsInit
func RatlsInit(apiOut **C.RatlsAPI, errOut **C.char) C.int {
	api, err := libnode.Init()
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	initState.api = api
	if apiOut != nil {
		*apiOut = C.ratlsMakeAPI()
	}
	return 0
}

// authResult carries one auth exchange's raw response stream
// back across the C boundary: the bytes as a C string (the
// stream is text throughout: a status line, headers and a
// JSON body, with no NUL bytes), which the host frees with
// free().
func authResult(resp []byte, respOut **C.char, errOut **C.char, err error) C.int {
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	if respOut != nil {
		*respOut = C.CString(string(resp))
	}
	return 0
}

//export ratlsOnClientChallenge
func ratlsOnClientChallenge(data unsafe.Pointer, length C.size_t, respOut **C.char, errOut **C.char) C.int {
	if initState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return 1
	}
	resp, err := initState.api.OnClientChallenge(goBytes(data, length))
	return authResult(resp, respOut, errOut, err)
}

//export ratlsOnClientAuth
func ratlsOnClientAuth(data unsafe.Pointer, length C.size_t, respOut **C.char, errOut **C.char) C.int {
	if initState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return 1
	}
	resp, err := initState.api.OnClientAuth(goBytes(data, length))
	return authResult(resp, respOut, errOut, err)
}

//export ratlsOnClientConnect
func ratlsOnClientConnect(sessionID *C.char) C.uint64_t {
	if initState.api == nil || sessionID == nil {
		return 0
	}
	id, err := initState.api.OnClientConnect(C.GoString(sessionID))
	if err != nil {
		return 0
	}
	return C.uint64_t(id)
}

//export ratlsOnClientData
func ratlsOnClientData(clientID C.uint64_t, data unsafe.Pointer, length C.size_t, handler C.RatlsOnClientDataHandler, context unsafe.Pointer, refusalOut **C.char) C.int {
	if initState.api == nil {
		return -1
	}
	h := func(ctxAny any, method, target string, header http.Header, body []byte, final bool) {
		callOnClientDataHandler(handler, context, method, target, header, body, final)
	}
	err := initState.api.OnClientData(uint64(clientID), goBytes(data, length), h, nil)
	if err != nil {
		var refusal *initapi.Refusal
		if errors.As(err, &refusal) {
			if refusalOut != nil {
				*refusalOut = refusalText(refusal.Body)
			}
			return C.int(refusal.Status)
		}
		return -1
	}
	return 0
}

//export ratlsSendData
func ratlsSendData(clientID C.uint64_t, data unsafe.Pointer, length C.size_t, handler C.RatlsSendDataHandler, context unsafe.Pointer) C.int {
	if initState.api == nil {
		return -1
	}
	h := func(ctxAny any, sealed []byte) {
		callSendDataHandler(handler, context, sealed)
	}
	if err := initState.api.SendData(uint64(clientID), goBytes(data, length), h, nil); err != nil {
		return -1
	}
	return 0
}

//export ratlsOnClientClose
func ratlsOnClientClose(clientID C.uint64_t) C.int {
	if initState.api == nil {
		return 1
	}
	initState.api.OnClientClose(uint64(clientID))
	return 0
}

//export ratlsJWTStatus
func ratlsJWTStatus(resultJSON **C.char, errOut **C.char) C.int {
	if initState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return 1
	}
	st, err := initState.api.JWTStatus()
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	raw, err := json.Marshal(st)
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	if resultJSON != nil {
		*resultJSON = C.CString(string(raw))
	}
	return 0
}

//export ratlsJWTIssue
func ratlsJWTIssue(cloud, audience *C.char, tokenOut **C.char, errOut **C.char) C.int {
	if initState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return 1
	}
	token, err := initState.api.JWTIssue(cStr(cloud), cStr(audience))
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	if tokenOut != nil {
		*tokenOut = C.CString(token)
	}
	return 0
}

//export ratlsJWTIssuerInfo
func ratlsJWTIssuerInfo(resultJSON **C.char, errOut **C.char) C.int {
	if initState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return 1
	}
	raw, err := initState.api.JWTIssuerInfo()
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	if resultJSON != nil {
		*resultJSON = C.CString(string(raw))
	}
	return 0
}

//export ratlsClientInfo
func ratlsClientInfo(clientID C.uint64_t, infoJSON **C.char, errOut **C.char) C.int {
	if initState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return 1
	}
	info, err := initState.api.ClientInfo(uint64(clientID))
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	if infoJSON != nil {
		*infoJSON = nil
		if info != nil {
			raw, err := json.Marshal(info)
			if err != nil {
				setErr(errOut, err)
				return 1
			}
			*infoJSON = C.CString(string(raw))
		}
	}
	return 0
}

// The file entries, in the first form's C shapes: a failed
// call returns -1 and sets *errOut, as the first form's C
// file entries answer.

//export ratlsFileOpen
func ratlsFileOpen(name *C.char, flags C.int, errOut **C.char) C.int64_t {
	if initState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return -1
	}
	h, err := initState.api.FileOpen(cStr(name), int(flags))
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	return C.int64_t(h)
}

//export ratlsFileRead
func ratlsFileRead(handle C.uint64_t, buf unsafe.Pointer, count C.size_t, errOut **C.char) C.ssize_t {
	if initState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return -1
	}
	gobuf := make([]byte, int(count))
	n, err := initState.api.FileRead(uint64(handle), gobuf)
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	if n > 0 && buf != nil {
		copy(unsafe.Slice((*byte)(buf), int(count)), gobuf[:n])
	}
	return C.ssize_t(n)
}

//export ratlsFileWrite
func ratlsFileWrite(handle C.uint64_t, data unsafe.Pointer, count C.size_t, errOut **C.char) C.ssize_t {
	if initState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return -1
	}
	n, err := initState.api.FileWrite(uint64(handle), goBytes(data, count))
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	return C.ssize_t(n)
}

//export ratlsFileClose
func ratlsFileClose(handle C.uint64_t, errOut **C.char) C.int {
	if initState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return -1
	}
	if err := initState.api.FileClose(uint64(handle)); err != nil {
		setErr(errOut, err)
		return -1
	}
	return 0
}

//export ratlsFileDelete
func ratlsFileDelete(name *C.char, errOut **C.char) C.int {
	if initState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return -1
	}
	if err := initState.api.FileDelete(cStr(name)); err != nil {
		setErr(errOut, err)
		return -1
	}
	return 0
}

//export ratlsFileList
func ratlsFileList(resultJSON **C.char, errOut **C.char) C.int {
	if initState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return -1
	}
	names, err := initState.api.FileList()
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	raw, err := json.Marshal(names)
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	if resultJSON != nil {
		*resultJSON = C.CString(string(raw))
	}
	return 0
}

//export ratlsFileSeek
func ratlsFileSeek(handle C.uint64_t, offset C.int64_t, whence C.int, errOut **C.char) C.int64_t {
	if initState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return -1
	}
	pos, err := initState.api.FileSeek(uint64(handle), int64(offset), int(whence))
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	return C.int64_t(pos)
}

//export ratlsFileSize
func ratlsFileSize(handle C.uint64_t, errOut **C.char) C.int64_t {
	if initState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return -1
	}
	size, err := initState.api.FileSize(uint64(handle))
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	return C.int64_t(size)
}

// cStr reads a possibly-NULL C string argument.
func cStr(s *C.char) string {
	if s == nil {
		return ""
	}
	return C.GoString(s)
}

//export ratlsFinit
func ratlsFinit() C.int {
	if initState.api == nil {
		return 1
	}
	if err := initState.api.Finit(); err != nil {
		return 1
	}
	initState.api = nil
	return 0
}

func goBytes(data unsafe.Pointer, length C.size_t) []byte {
	if length == 0 {
		return nil
	}
	return C.GoBytes(data, C.int(length))
}

// refusalText maps a refusal body to its constant C string.
func refusalText(body string) *C.char {
	switch body {
	case "bad envelope\n":
		return C.refusalTextBadEnvelope()
	case "decrypt failed\n":
		return C.refusalTextDecryptFailed()
	case "bad envelope header\n":
		return C.refusalTextBadEnvelopeHeader()
	case "bad stream declaration\n":
		return C.refusalTextBadStreamDeclaration()
	case "bad envelope stream\n":
		return C.refusalTextBadEnvelopeStream()
	case "sequence check failed\n":
		return C.refusalTextSequenceCheckFailed()
	case "request sequence already used in this session\n":
		return C.refusalTextSequenceUsed()
	}
	return C.refusalTextBadEnvelope()
}

// callOnClientDataHandler invokes the host's C on-data handler with
// the delivery the framework produced: the host's own context
// pointer, the method and target as C strings, the header as
// a serialised block (or NULL after the first delivery), the
// body bytes, and the final flag.
func callOnClientDataHandler(handler C.RatlsOnClientDataHandler, context unsafe.Pointer, method, target string, header http.Header, body []byte, final bool) {
	if handler == nil {
		return
	}
	cMethod := C.CString(method)
	defer C.free(unsafe.Pointer(cMethod))
	cTarget := C.CString(target)
	defer C.free(unsafe.Pointer(cTarget))
	var cHeaders *C.char
	if header != nil {
		var sb strings.Builder
		for k, vs := range header {
			for _, v := range vs {
				fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
			}
		}
		cHeaders = C.CString(sb.String())
		defer C.free(unsafe.Pointer(cHeaders))
	}
	var bodyPtr unsafe.Pointer
	if len(body) > 0 {
		bodyPtr = unsafe.Pointer(&body[0])
	}
	finalInt := C.int(0)
	if final {
		finalInt = 1
	}
	C.callOnClientDataHandler(handler, context, cMethod, cTarget, cHeaders, bodyPtr, C.size_t(len(body)), finalInt)
}

// callSendDataHandler invokes the host's C send-data handler
// with the sealed bytes the framework produced and the host's
// own context pointer.
func callSendDataHandler(handler C.RatlsSendDataHandler, context unsafe.Pointer, sealed []byte) {
	if handler == nil {
		return
	}
	var p unsafe.Pointer
	if len(sealed) > 0 {
		p = unsafe.Pointer(&sealed[0])
	}
	C.callSendDataHandler(handler, context, p, C.size_t(len(sealed)))
}

func main() {}
