//go:build ratls_embed && ratls_embed_capi && !ratls_embed_goplugin

// Command ratls, built with the ratls_embed and
// ratls_embed_capi build tags, is the framework in its
// embedded form (the plugin interface's second form) in
// its C ABI routes. The one file serves both routes; only
// the build mode differs:
//
//	go build -tags "ratls_embed ratls_embed_capi" -buildmode=c-shared -o ratls-embed.so ./cmd/ratls
//	go build -tags "ratls_embed ratls_embed_capi" -buildmode=c-archive -o libratls-embed.a ./cmd/ratls
//
// The c-shared route's library is loaded by the host at
// run time (dlopen); the c-archive route's library is
// linked into the host program when the host itself is
// built, and no library file exists at run time.
//
// An embedding main program (the host) loads the result with
// dlopen, resolves the one symbol the embedapi contract's C
// form names (RatlsEmbedNew), and calls it once: the call
// returns the complete host-callable interface set as a
// RatlsEmbedAPI table, and everything the host may ever call
// is in that table — the host fetches nothing else from the
// library. The framework in this form is the plugin: it opens
// no client-facing listener, loads no business library and
// calls no start entry point. The business logic is the
// host's own code, reached through the on_data entry's
// handler parameter; nothing of it is compiled in here.
//
// The C table's entries are plain functions with no instance
// handle, in the shape of the first form's C callbacks: the
// framework services are process-wide, so a process holds at
// most one live embedded node, and the entries serve it.
package main

/*
#cgo CFLAGS: -I${SRCDIR}/../../embedapi

#include <stdlib.h>
#include <string.h>
#include "ratls_embed.h"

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

static void callOnDataHandler(RatlsEmbedOnDataHandler fn, void *context, const char *method, const char *target, const char *headers, const void *body, size_t body_len, int final) {
	fn(context, method, target, headers, body, body_len, final);
}
static void callSendDataHandler(RatlsEmbedSendDataHandler fn, void *context, const void *data, size_t len) {
	fn(context, data, len);
}

static int shimChallenge(const void *req, size_t len, char **resp, char **err) {
	extern int ratlsEmbedChallenge(void *, size_t, char **, char **);
	return ratlsEmbedChallenge((void *)req, len, resp, err);
}
static int shimAuth(const void *req, size_t len, char **resp, char **err) {
	extern int ratlsEmbedAuth(void *, size_t, char **, char **);
	return ratlsEmbedAuth((void *)req, len, resp, err);
}
static uint64_t shimOnConnect(const char *session_id) {
	extern uint64_t ratlsEmbedOnConnect(char *);
	return ratlsEmbedOnConnect((char *)session_id);
}
static int shimOnData(uint64_t client_id, const void *data, size_t len, RatlsEmbedOnDataHandler handler, void *context, const char **refusal_out) {
	extern int ratlsEmbedOnData(uint64_t, void *, size_t, RatlsEmbedOnDataHandler, void *, char **);
	return ratlsEmbedOnData(client_id, (void *)data, len, handler, context, (char **)refusal_out);
}
static int shimSendData(uint64_t client_id, const void *data, size_t len, RatlsEmbedSendDataHandler handler, void *context) {
	extern int ratlsEmbedSendData(uint64_t, void *, size_t, RatlsEmbedSendDataHandler, void *);
	return ratlsEmbedSendData(client_id, (void *)data, len, handler, context);
}
static int shimOnClose(uint64_t client_id) {
	extern int ratlsEmbedOnClose(uint64_t);
	return ratlsEmbedOnClose(client_id);
}
static int shimClose(void) {
	extern int ratlsEmbedClose(void);
	return ratlsEmbedClose();
}

static const RatlsEmbedAPI *ratlsEmbedMakeAPI(void) {
	static RatlsEmbedAPI api;
	api.version = 1;
	api.client_challenge = shimChallenge;
	api.client_auth = shimAuth;
	api.on_connect = shimOnConnect;
	api.on_data = shimOnData;
	api.send_data = shimSendData;
	api.on_close = shimOnClose;
	api.close = shimClose;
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

	"github.com/rqlite/rqlite/v10/embedapi"
	"github.com/rqlite/rqlite/v10/internal/hostembed"
)

// embedState is the one live embedded node of this process.
var embedState struct {
	api embedapi.API
}

func setErr(errOut **C.char, err error) {
	if errOut != nil {
		*errOut = C.CString(err.Error())
	}
}

//export RatlsEmbedNew
func RatlsEmbedNew(configJSON *C.char, apiOut **C.RatlsEmbedAPI, errOut **C.char) C.int {
	if configJSON == nil {
		setErr(errOut, fmt.Errorf("embedded form: no configuration was given"))
		return 1
	}
	var cfg embedapi.Config
	if err := json.Unmarshal([]byte(C.GoString(configJSON)), &cfg); err != nil {
		setErr(errOut, fmt.Errorf("embedded form: the configuration is not the contract's JSON object: %w", err))
		return 1
	}
	api, err := hostembed.EmbedNew(cfg)
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	embedState.api = api
	if apiOut != nil {
		*apiOut = C.ratlsEmbedMakeAPI()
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

//export ratlsEmbedChallenge
func ratlsEmbedChallenge(data unsafe.Pointer, length C.size_t, respOut **C.char, errOut **C.char) C.int {
	if embedState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return 1
	}
	resp, err := embedState.api.ClientChallenge(goBytes(data, length))
	return authResult(resp, respOut, errOut, err)
}

//export ratlsEmbedAuth
func ratlsEmbedAuth(data unsafe.Pointer, length C.size_t, respOut **C.char, errOut **C.char) C.int {
	if embedState.api == nil {
		setErr(errOut, fmt.Errorf("embedded form: the node is not running"))
		return 1
	}
	resp, err := embedState.api.ClientAuth(goBytes(data, length))
	return authResult(resp, respOut, errOut, err)
}

//export ratlsEmbedOnConnect
func ratlsEmbedOnConnect(sessionID *C.char) C.uint64_t {
	if embedState.api == nil || sessionID == nil {
		return 0
	}
	id, err := embedState.api.OnConnect(C.GoString(sessionID))
	if err != nil {
		return 0
	}
	return C.uint64_t(id)
}

//export ratlsEmbedOnData
func ratlsEmbedOnData(clientID C.uint64_t, data unsafe.Pointer, length C.size_t, handler C.RatlsEmbedOnDataHandler, context unsafe.Pointer, refusalOut **C.char) C.int {
	if embedState.api == nil {
		return -1
	}
	h := func(ctxAny any, method, target string, header http.Header, body []byte, final bool) {
		callOnDataHandler(handler, context, method, target, header, body, final)
	}
	err := embedState.api.OnData(uint64(clientID), goBytes(data, length), h, nil)
	if err != nil {
		var refusal *embedapi.Refusal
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

//export ratlsEmbedSendData
func ratlsEmbedSendData(clientID C.uint64_t, data unsafe.Pointer, length C.size_t, handler C.RatlsEmbedSendDataHandler, context unsafe.Pointer) C.int {
	if embedState.api == nil {
		return -1
	}
	h := func(ctxAny any, sealed []byte) {
		callSendDataHandler(handler, context, sealed)
	}
	if err := embedState.api.SendData(uint64(clientID), goBytes(data, length), h, nil); err != nil {
		return -1
	}
	return 0
}

//export ratlsEmbedOnClose
func ratlsEmbedOnClose(clientID C.uint64_t) C.int {
	if embedState.api == nil {
		return 1
	}
	embedState.api.OnClose(uint64(clientID))
	return 0
}

//export ratlsEmbedClose
func ratlsEmbedClose() C.int {
	if embedState.api == nil {
		return 1
	}
	if err := embedState.api.Close(); err != nil {
		return 1
	}
	embedState.api = nil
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

// callOnDataHandler invokes the host's C on-data handler with
// the delivery the framework produced: the host's own context
// pointer, the method and target as C strings, the header as
// a serialised block (or NULL after the first delivery), the
// body bytes, and the final flag.
func callOnDataHandler(handler C.RatlsEmbedOnDataHandler, context unsafe.Pointer, method, target string, header http.Header, body []byte, final bool) {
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
	C.callOnDataHandler(handler, context, cMethod, cTarget, cHeaders, bodyPtr, C.size_t(len(body)), finalInt)
}

// callSendDataHandler invokes the host's C send-data handler
// with the sealed bytes the framework produced and the host's
// own context pointer.
func callSendDataHandler(handler C.RatlsEmbedSendDataHandler, context unsafe.Pointer, sealed []byte) {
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
