package host

/*
#cgo CFLAGS: -I${SRCDIR}/../../pluginapi
#cgo LDFLAGS: -ldl

#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include "ratls_plugin.h"

extern int hostDBExecute(char *sql, char *params_json, char **err_out);
extern int hostDBQuery(char *sql, char *params_json, char **result_json_out, char **err_out);
extern int hostHTTPRequest(char *method, char *url, char *headers_json, char *body, char **result_json_out, char **err_out);
extern void hostFreeString(char *s);
extern int64_t hostNowUnixNano(void);
extern int hostClientSend(uint64_t client_id, void *data, size_t len);
extern int hostFrameworkReady(void);
extern int hostClientInfo(uint64_t client_id, char **info_json_out, char **err_out);
extern int hostJWTStatus(char **result_json_out, char **err_out);
extern int hostJWTIssue(char *cloud, char *audience, char **token_out, char **err_out);
extern int hostJWTIssuerInfo(char **result_json_out, char **err_out);
extern int hostHTTPRequestFull(char *method, char *url, char *headers_json, void *body, size_t body_len, char *ca_pem, char *client_cert_pem, char *client_key_pem, char **result_json_out, char **err_out);
extern int64_t hostFileOpen(char *name, int flags, char **err_out);
extern ssize_t hostFileRead(uint64_t handle, void *buf, size_t count, char **err_out);
extern ssize_t hostFileWrite(uint64_t handle, void *data, size_t count, char **err_out);
extern int hostFileClose(uint64_t handle, char **err_out);
extern int hostFileDelete(char *name, char **err_out);
extern int hostFileList(char **result_json_out, char **err_out);
extern int64_t hostFileSeek(uint64_t handle, int64_t offset, int whence, char **err_out);
extern int64_t hostFileSize(uint64_t handle, char **err_out);

static const RatlsFrameworkAPI *ratlsMakeAPI(void) {
	static RatlsFrameworkAPI api;
	api.version = 9;
	api.db_execute = (int (*)(const char *, const char *, char **))hostDBExecute;
	api.db_query = (int (*)(const char *, const char *, char **, char **))hostDBQuery;
	api.http_request = (int (*)(const char *, const char *, const char *, const char *, char **, char **))hostHTTPRequest;
	api.free_string = hostFreeString;
	api.now_unix_nano = hostNowUnixNano;
	api.client_send = (RatlsStreamFunc)hostClientSend;
	api.framework_ready = hostFrameworkReady;
	api.client_info = hostClientInfo;
	api.jwt_status = hostJWTStatus;
	api.jwt_issue = (int (*)(const char *, const char *, char **, char **))hostJWTIssue;
	api.jwt_issuer_info = hostJWTIssuerInfo;
	api.http_request_full = (int (*)(const char *, const char *, const char *, const void *, size_t, const char *, const char *, const char *, char **, char **))hostHTTPRequestFull;
	api.file_open = (int64_t (*)(const char *, int, char **))hostFileOpen;
	api.file_read = (ssize_t (*)(uint64_t, void *, size_t, char **))hostFileRead;
	api.file_write = (ssize_t (*)(uint64_t, const void *, size_t, char **))hostFileWrite;
	api.file_close = (int (*)(uint64_t, char **))hostFileClose;
	api.file_delete = (int (*)(const char *, char **))hostFileDelete;
	api.file_list = hostFileList;
	api.file_seek = (int64_t (*)(uint64_t, int64_t, int, char **))hostFileSeek;
	api.file_size = (int64_t (*)(uint64_t, char **))hostFileSize;
	return &api;
}

static int ratlsCallStart(void *fn, const RatlsFrameworkAPI *api, const RatlsPluginEvents **events_out) {
	return ((RatlsPluginStartFunc)fn)(api, events_out);
}

static int ratlsEventOpen(const RatlsPluginEvents *ev, uint64_t client_id) {
	return ev->onClientOpen(client_id);
}
static int ratlsEventData(const RatlsPluginEvents *ev, uint64_t client_id, const void *data, size_t len) {
	return ev->onClientData(client_id, data, len);
}
static int ratlsEventClose(const RatlsPluginEvents *ev, uint64_t client_id) {
	return ev->onClientClose(client_id);
}

static const char *ratlsDLError(void) { return dlerror(); }
*/
import "C"

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/internal/oidckms"
	"github.com/rqlite/rqlite/v10/internal/plugindata"
	"github.com/rqlite/rqlite/v10/pluginapi"
)

// frameworkServices backs the C callbacks handed to the business
// library. It is set once before the library is started.
var frameworkServices struct {
	db  appgw.DBClient
	net *http.Client
	// jwt is the JWT interface suite's service, installed by
	// Run only when the OIDC issuer feature is configured;
	// nil is the unconfigured state the suite's entries
	// answer from (see jwtapi.go).
	jwt *oidckms.Service
	// data is the plugin file capability's store, installed
	// by Run only when the deployment designated a plugin
	// data directory; nil is the unconfigured state the file
	// entries refuse from (see plugindata.go).
	data *plugindata.Store
	// now supplies the coordinated time for the now_unix_nano
	// framework callback: the host's coordinated clock.
	now func() time.Time
	// ready is what the framework_ready query reports. Run
	// sets it once the SQL channel has accepted a business
	// call (the session schema creation landed), which is
	// the moment the framework is initialised for the
	// business library; before that it reads false.
	ready atomic.Bool
	// sessions is the session repository the client_info
	// query reads: the same repository the gateway serves
	// from, wired by Run. A client id resolves through the
	// binding recorded in the client registry to its
	// session, and the answer is read out of that session's
	// stored record.
	sessions appgw.SessionRepository
}

func setErr(errOut **C.char, err error) {
	if errOut != nil {
		*errOut = C.CString(err.Error())
	}
}

func parseParams(paramsJSON *C.char) ([]any, error) {
	if paramsJSON == nil {
		return nil, nil
	}
	s := C.GoString(paramsJSON)
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var params []any
	if err := json.Unmarshal([]byte(s), &params); err != nil {
		return nil, fmt.Errorf("bad params JSON: %w", err)
	}
	return params, nil
}

//export hostDBExecute
func hostDBExecute(sql *C.char, paramsJSON *C.char, errOut **C.char) C.int {
	params, err := parseParams(paramsJSON)
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := frameworkServices.db.Execute(ctx, C.GoString(sql), params...); err != nil {
		setErr(errOut, err)
		return 1
	}
	return 0
}

//export hostDBQuery
func hostDBQuery(sql *C.char, paramsJSON *C.char, resultJSONOut **C.char, errOut **C.char) C.int {
	params, err := parseParams(paramsJSON)
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cols, rows, err := frameworkServices.db.Query(ctx, C.GoString(sql), params...)
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	out, err := json.Marshal(map[string]any{"columns": cols, "rows": rows})
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	*resultJSONOut = C.CString(string(out))
	return 0
}

//export hostHTTPRequest
func hostHTTPRequest(method, url, headersJSON, body *C.char, resultJSONOut **C.char, errOut **C.char) C.int {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var bodyReader io.Reader
	if body != nil {
		bodyReader = strings.NewReader(C.GoString(body))
	}
	req, err := http.NewRequestWithContext(ctx, C.GoString(method), C.GoString(url), bodyReader)
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	if headersJSON != nil {
		var headers map[string]string
		if err := json.Unmarshal([]byte(C.GoString(headersJSON)), &headers); err != nil {
			setErr(errOut, fmt.Errorf("bad headers JSON: %w", err))
			return 1
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
	}
	resp, err := frameworkServices.net.Do(req)
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	respHeaders := make(map[string]string, len(resp.Header))
	for k := range resp.Header {
		respHeaders[k] = resp.Header.Get(k)
	}
	out, err := json.Marshal(map[string]any{
		"status":  resp.StatusCode,
		"headers": respHeaders,
		"body":    string(b),
	})
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	*resultJSONOut = C.CString(string(out))
	return 0
}

//export hostJWTStatus
func hostJWTStatus(resultJSONOut **C.char, errOut **C.char) C.int {
	out, err := jwtStatusJSON()
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	*resultJSONOut = C.CString(out)
	return 0
}

//export hostJWTIssue
func hostJWTIssue(cloud, audience *C.char, tokenOut **C.char, errOut **C.char) C.int {
	var cloudStr, audienceStr string
	if cloud != nil {
		cloudStr = C.GoString(cloud)
	}
	if audience != nil {
		audienceStr = C.GoString(audience)
	}
	token, err := jwtIssue(cloudStr, audienceStr)
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	*tokenOut = C.CString(token)
	return 0
}

//export hostJWTIssuerInfo
func hostJWTIssuerInfo(resultJSONOut **C.char, errOut **C.char) C.int {
	out, err := jwtIssuerInfo()
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	*resultJSONOut = C.CString(string(out))
	return 0
}

//export hostHTTPRequestFull
func hostHTTPRequestFull(method, url, headersJSON *C.char, body unsafe.Pointer, bodyLen C.size_t, caPEM, clientCertPEM, clientKeyPEM *C.char, resultJSONOut **C.char, errOut **C.char) C.int {
	var headers map[string]string
	if headersJSON != nil {
		if err := json.Unmarshal([]byte(C.GoString(headersJSON)), &headers); err != nil {
			setErr(errOut, fmt.Errorf("bad headers JSON: %w", err))
			return 1
		}
	}
	var bodyBytes []byte
	if bodyLen > 0 {
		bodyBytes = C.GoBytes(body, C.int(bodyLen))
	}
	var caBytes, certBytes, keyBytes []byte
	if caPEM != nil {
		caBytes = []byte(C.GoString(caPEM))
	}
	if clientCertPEM != nil {
		certBytes = []byte(C.GoString(clientCertPEM))
	}
	if clientKeyPEM != nil {
		keyBytes = []byte(C.GoString(clientKeyPEM))
	}
	status, respHeaders, respBody, err := httpRequestFull(C.GoString(method), C.GoString(url), headers, bodyBytes, caBytes, certBytes, keyBytes)
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	out, err := json.Marshal(map[string]any{
		"status":      status,
		"headers":     respHeaders,
		"body_base64": base64.StdEncoding.EncodeToString(respBody),
	})
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	*resultJSONOut = C.CString(string(out))
	return 0
}

//export hostFreeString
func hostFreeString(s *C.char) {
	C.free(unsafe.Pointer(s))
}

//export hostNowUnixNano
func hostNowUnixNano() C.int64_t {
	if frameworkServices.now == nil {
		return C.int64_t(time.Now().UnixNano())
	}
	return C.int64_t(frameworkServices.now().UnixNano())
}

//export hostFrameworkReady
func hostFrameworkReady() C.int {
	if frameworkReady() {
		return 1
	}
	return 0
}

// clientInfo answers the framework's client information query
// for one client id: the verified identity information of the
// session that client's forwarded request belongs to, read out
// of the session's stored record. The correspondence runs
// through the binding the transport recorded when it assigned
// the id (see pluginClient.sessionID): the id resolves to its
// session, and the answer is the identity handle, the login
// method and the detailed information the login stored in that
// session's record. Nothing is assembled or derived at query
// time beyond shaping the stored record into the answer: the
// facts are exactly what was stored when the session was
// created.
//
// A nil result with a nil error is the answer "no verified
// information", and it is the answer in each of these cases:
// the id is not in the client registry (unknown, or the client
// already ended: the binding dies with the registration, so a
// closed client is unqueryable exactly as onClientClose says
// it is gone), the client's request carried no session, the
// session repository is not wired, or the session itself is
// gone. An id can only ever resolve through its own binding,
// so one client's information is never another's answer.
func clientInfo(clientID uint64) (*pluginapi.ClientInfo, error) {
	pluginClients.Lock()
	c := pluginClients.m[clientID]
	pluginClients.Unlock()
	if c == nil || c.sessionID == "" || frameworkServices.sessions == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sess, err := frameworkServices.sessions.Get(ctx, c.sessionID)
	if err != nil {
		return nil, err
	}
	if sess == nil {
		return nil, nil
	}
	info := &pluginapi.ClientInfo{UserID: sess.UserID, Provider: sess.Provider}
	if sess.Details != nil {
		// The stored details and the answer's method parts
		// share one JSON shape by contract: the transfer
		// carries the stored facts into the answer unchanged,
		// it derives nothing.
		raw, err := json.Marshal(sess.Details)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, info); err != nil {
			return nil, err
		}
	}
	return info, nil
}

//export hostClientInfo
func hostClientInfo(clientID C.uint64_t, infoJSONOut **C.char, errOut **C.char) C.int {
	info, err := clientInfo(uint64(clientID))
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	if info == nil {
		*infoJSONOut = nil
		return 0
	}
	out, err := json.Marshal(info)
	if err != nil {
		setErr(errOut, err)
		return 1
	}
	*infoJSONOut = C.CString(string(out))
	return 0
}

// frameworkReady reports whether the framework is initialised
// for the business library: the database is started and the
// framework's SQL channel can accept business calls. Run sets
// the ready flag at the one point that proves the channel
// accepts such a call (the session schema creation landed);
// before that point, and in any partially assembled state, the
// answer is false. It backs both mechanisms' readiness query:
// the hostFrameworkReady callback above and the Framework
// object's FrameworkReady method in goplugin.go.
func frameworkReady() bool {
	return frameworkServices.db != nil && frameworkServices.ready.Load()
}

// pluginClient is one in-flight forwarded request on the plugin
// event hop. The plugin pushes the raw response byte stream with
// client_send, which the transport reads as the response; the
// plugin's client_end notification closes the stream, which is
// what ends the client connection on this side.
type pluginClient struct {
	pw   *io.PipeWriter
	once sync.Once
	// ended is set when the business library ends the client with
	// an empty client_send: from that moment the id is retired,
	// the host delivers no further events for it (not even the
	// close event), and further sends for it fail.
	ended atomic.Bool
	// sessionID is the session the forwarded request belongs
	// to, taken from the request the gateway handed the
	// transport (the gateway sets the session id header from
	// its session record on every request it forwards). It is
	// recorded at the moment the client id is assigned, in the
	// same registration that makes the id live, and it dies
	// with that registration: it is the binding the client
	// information query resolves through. A client whose
	// request carried no session id (the transport driven
	// without the gateway) has none, and queries for it find
	// no verified information.
	sessionID string
}

var pluginClients = struct {
	sync.Mutex
	m map[uint64]*pluginClient
}{m: make(map[uint64]*pluginClient)}

//export hostClientSend
func hostClientSend(clientID C.uint64_t, data unsafe.Pointer, length C.size_t) C.int {
	if length == 0 {
		return C.int(clientSendBytes(uint64(clientID), nil))
	}
	return C.int(clientSendBytes(uint64(clientID), C.GoBytes(data, C.int(length))))
}

// clientSendBytes is the framework's client_send entry in Go
// form: it pushes response bytes for a client, or ends the
// client when data is empty. It backs both the C callback the
// C API mechanism's library receives and the ClientSend method
// of the Framework object the Go plugin mechanism's library
// receives, so both mechanisms' sends land in the same client
// registry. It returns 0 on success and 1 when the client is
// unknown or already ended.
func clientSendBytes(clientID uint64, data []byte) int {
	if len(data) == 0 {
		// An empty send is the end of the client: the host ends
		// the client connection on receiving it. Closing the pipe
		// gives the response reader its end of stream, and the
		// transport retires the client id with it.
		pluginClients.Lock()
		c := pluginClients.m[clientID]
		delete(pluginClients.m, clientID)
		pluginClients.Unlock()
		if c == nil {
			return 1
		}
		c.ended.Store(true)
		_ = c.pw.Close()
		return 0
	}
	pluginClients.Lock()
	c := pluginClients.m[clientID]
	pluginClients.Unlock()
	if c == nil {
		return 1
	}
	if _, err := c.pw.Write(data); err != nil {
		return 1
	}
	return 0
}

// pluginEvents is the host-side view of the business library's
// event callbacks, in the return-code shape of the C interface
// in pluginapi/ratls_plugin.h: 0 on success, non-zero to refuse
// (open) or kill (data) the client; close's return is ignored.
// Each loading mechanism adapts its library's callbacks to this
// interface, and the transport below drives only this form, so
// nothing downstream of the loaders knows which mechanism
// loaded the library.
type pluginEvents interface {
	open(clientID uint64) int
	data(clientID uint64, data []byte) int
	close(clientID uint64) int
}

// capiEvents adapts a C API library's RatlsPluginEvents table.
type capiEvents struct {
	ev *C.RatlsPluginEvents
}

func (e capiEvents) open(clientID uint64) int {
	return int(C.ratlsEventOpen(e.ev, C.uint64_t(clientID)))
}

func (e capiEvents) data(clientID uint64, data []byte) int {
	var p unsafe.Pointer
	if len(data) > 0 {
		p = unsafe.Pointer(&data[0])
	}
	return int(C.ratlsEventData(e.ev, C.uint64_t(clientID), p, C.size_t(len(data))))
}

func (e capiEvents) close(clientID uint64) int {
	return int(C.ratlsEventClose(e.ev, C.uint64_t(clientID)))
}

// pluginTransport is the gateway's transport to the business
// logic: an http.RoundTripper over the plugin's event callbacks.
// One forwarded request maps to one client id: open on arrival,
// the raw HTTP request byte stream (head and body concatenated,
// exactly as http.Request.Write serialises it) delivered through
// data events, close when the client goes away. The response is
// the raw byte stream the plugin pushes back, parsed by
// http.ReadResponse.
type pluginTransport struct {
	events pluginEvents
	nextID atomic.Uint64
}

type eventWriter struct {
	t  *pluginTransport
	id uint64
	c  *pluginClient
}

func (w *eventWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if w.c.ended.Load() {
		return 0, fmt.Errorf("client %d already ended by the business library", w.id)
	}
	rc := w.t.events.data(w.id, p)
	if rc != 0 {
		return 0, fmt.Errorf("business library killed client %d (data event returned %d)", w.id, rc)
	}
	return len(p), nil
}

// disconnect ends a client from the host side: the plugin gets
// its close event and the response stream is closed with err.
// A client the plugin already ended with an empty send gets no
// close event: its id is retired and no event may follow.
func (t *pluginTransport) disconnect(id uint64, c *pluginClient, err error) {
	c.once.Do(func() {
		pluginClients.Lock()
		delete(pluginClients.m, id)
		pluginClients.Unlock()
		if !c.ended.Load() {
			_ = t.events.close(id)
			reason := "the response completed"
			if err != nil {
				reason = err.Error()
			}
			log.Printf("framework host: client %d disconnected (%s); the business library's close event was delivered", id, reason)
		}
		if err != nil {
			_ = c.pw.CloseWithError(err)
		} else {
			_ = c.pw.Close()
		}
	})
}

type clientBody struct {
	io.ReadCloser
	onClose func()
	once    sync.Once
}

func (b *clientBody) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.onClose)
	return err
}

func (t *pluginTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	id := t.nextID.Add(1)
	pr, pw := io.Pipe()
	// The id is bound to its session at the moment it is
	// assigned, from the session context the gateway stamped
	// on the request it is forwarding: the binding is part of
	// the client registration below, born and retired with it.
	c := &pluginClient{pw: pw, sessionID: req.Header.Get("X-Session-Id")}
	pluginClients.Lock()
	pluginClients.m[id] = c
	pluginClients.Unlock()

	ctx := req.Context()
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			t.disconnect(id, c, ctx.Err())
		case <-done:
		}
	}()

	go func() {
		if rc := t.events.open(id); rc != 0 {
			_ = pw.CloseWithError(fmt.Errorf("business library refused client %d (open returned %d)", id, rc))
			return
		}
		// http.Request.Write serialises the request head and then
		// streams the body: exactly the concatenated raw stream
		// the data events carry.
		if err := req.Write(&eventWriter{t: t, id: id, c: c}); err != nil {
			t.disconnect(id, c, err)
			return
		}
		// An empty data call ends this direction's stream: the
		// request is fully delivered. A client the plugin has
		// already ended gets no further events at all.
		if c.ended.Load() {
			return
		}
		if rc := t.events.data(id, nil); rc != 0 {
			t.disconnect(id, c, fmt.Errorf("business library killed client %d at end of request stream (data event returned %d)", id, rc))
		}
	}()

	resp, err := http.ReadResponse(bufio.NewReader(pr), req)
	if err != nil {
		t.disconnect(id, c, err)
		return nil, fmt.Errorf("business library response: %w", err)
	}
	resp.Body = &clientBody{ReadCloser: resp.Body, onClose: func() { t.disconnect(id, c, nil) }}
	return resp, nil
}

// LoadedPlugin is a business library that has been loaded into
// this process: its code (and, for the C API mechanism, the
// dependency libraries it was packaged with) is mapped and its
// start entry point is resolved, but the entry point has not
// been called. Loading is the host's first startup step and
// depends on nothing but the mechanism declaration and the
// library path, so a library that cannot be loaded is refused
// before any other part of the node starts. Starting the
// library happens later, once the framework services it uses
// are ready (see Run in host.go).
type LoadedPlugin struct {
	startFn func() (*pluginTransport, error)
}

// start calls the library's start entry point with the
// framework services. The library returns its event callbacks,
// which the returned transport drives.
func (l *LoadedPlugin) start() (*pluginTransport, error) {
	return l.startFn()
}

// loadCAPIPlugin loads the C API business library at path with
// dlopen and resolves its RatlsPluginStart entry point with
// dlsym, without calling it.
//
// Dependency resolution: the dependency libraries named in deps
// are the ones the enclave's loader cannot reach by its own
// search. An entry that is a file name names a library packaged
// next to the business library and is taken from that directory;
// an entry that is a full path is taken as it stands (placement
// inside the enclave is identity, so the path is the library's
// own, in the system location the render resolved it to). They
// are loaded by full path before the business library itself, so
// they take priority: when the business library is then loaded,
// its dependencies that are already loaded are used as-is, and
// any dependency not in the list resolves through the normal
// enclave library paths. (Setting LD_LIBRARY_PATH at load time
// would not do this: the dynamic loader fixes its search path at
// process start and ignores later changes, which the dependency
// test in this package demonstrates the need to avoid.) Preloaded
// dependencies are matched by their SONAME, which dependency
// libraries carry in practice.
func loadCAPIPlugin(path string, deps []string) (*LoadedPlugin, error) {
	dir := filepath.Dir(path)
	for _, dep := range deps {
		depPath := dep
		if !filepath.IsAbs(depPath) {
			depPath = filepath.Join(dir, dep)
		}
		cDep := C.CString(depPath)
		h := C.dlopen(cDep, C.RTLD_NOW|C.RTLD_GLOBAL)
		err := ""
		if h == nil {
			err = C.GoString(C.ratlsDLError())
		}
		C.free(unsafe.Pointer(cDep))
		if h == nil {
			return nil, fmt.Errorf("loading dependency %s of business library %s: %s", depPath, path, err)
		}
	}

	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))
	handle := C.dlopen(cPath, C.RTLD_NOW|C.RTLD_GLOBAL)
	if handle == nil {
		return nil, fmt.Errorf("dlopen %s: %s", path, C.GoString(C.ratlsDLError()))
	}
	cName := C.CString(C.RATLS_PLUGIN_START_NAME)
	defer C.free(unsafe.Pointer(cName))
	fn := C.dlsym(handle, cName)
	if fn == nil {
		return nil, fmt.Errorf("library %s does not export %s", path, C.RATLS_PLUGIN_START_NAME)
	}
	return &LoadedPlugin{startFn: func() (*pluginTransport, error) {
		var events *C.RatlsPluginEvents
		if rc := C.ratlsCallStart(fn, C.ratlsMakeAPI(), &events); rc != 0 {
			return nil, fmt.Errorf("%s in %s returned %d", C.RATLS_PLUGIN_START_NAME, path, int(rc))
		}
		if events == nil || events.onClientOpen == nil || events.onClientData == nil || events.onClientClose == nil {
			return nil, fmt.Errorf("%s in %s returned no usable event callbacks", C.RATLS_PLUGIN_START_NAME, path)
		}
		return &pluginTransport{events: capiEvents{ev: events}}, nil
	}}, nil
}

// loadAndStartPlugin loads the C API business library at path
// and calls its start entry point: the load and the start as
// one step, for callers that run the library in place.
func loadAndStartPlugin(path string, deps []string) (*pluginTransport, error) {
	lib, err := loadCAPIPlugin(path, deps)
	if err != nil {
		return nil, err
	}
	return lib.start()
}

// loadPlugin loads the business library at path by the loading
// mechanism the configuration names and resolves its start
// entry point, without calling it. The two mechanisms load
// differently; what a loaded library is, and how it is later
// started, is the same for both, and which mechanism loaded
// the library is invisible to everything downstream.
func loadPlugin(path, mechanism string, deps []string) (*LoadedPlugin, error) {
	switch mechanism {
	case PluginMechanismCAPI:
		return loadCAPIPlugin(path, deps)
	case PluginMechanismGoPlugin:
		return loadGoPlugin(path)
	default:
		return nil, fmt.Errorf("unknown plugin mechanism %q (accepted values: %s, %s)",
			mechanism, PluginMechanismCAPI, PluginMechanismGoPlugin)
	}
}

//export hostFileOpen
func hostFileOpen(name *C.char, flags C.int, errOut **C.char) C.int64_t {
	h, err := pluginFileOpen(C.GoString(name), int(flags))
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	return C.int64_t(h)
}

//export hostFileRead
func hostFileRead(handle C.uint64_t, buf unsafe.Pointer, count C.size_t, errOut **C.char) C.ssize_t {
	gobuf := make([]byte, int(count))
	n, err := pluginFileRead(uint64(handle), gobuf)
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	if n > 0 {
		C.memcpy(buf, unsafe.Pointer(&gobuf[0]), C.size_t(n))
	}
	return C.ssize_t(n)
}

//export hostFileWrite
func hostFileWrite(handle C.uint64_t, data unsafe.Pointer, count C.size_t, errOut **C.char) C.ssize_t {
	var gobuf []byte
	if count > 0 {
		gobuf = C.GoBytes(data, C.int(count))
	}
	n, err := pluginFileWrite(uint64(handle), gobuf)
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	return C.ssize_t(n)
}

//export hostFileClose
func hostFileClose(handle C.uint64_t, errOut **C.char) C.int {
	if err := pluginFileClose(uint64(handle)); err != nil {
		setErr(errOut, err)
		return -1
	}
	return 0
}

//export hostFileDelete
func hostFileDelete(name *C.char, errOut **C.char) C.int {
	if err := pluginFileDelete(C.GoString(name)); err != nil {
		setErr(errOut, err)
		return -1
	}
	return 0
}

//export hostFileList
func hostFileList(resultJSONOut **C.char, errOut **C.char) C.int {
	names, err := pluginFileList()
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	out, err := json.Marshal(names)
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	*resultJSONOut = C.CString(string(out))
	return 0
}

//export hostFileSeek
func hostFileSeek(handle C.uint64_t, offset C.int64_t, whence C.int, errOut **C.char) C.int64_t {
	pos, err := pluginFileSeek(uint64(handle), int64(offset), int(whence))
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	return C.int64_t(pos)
}

//export hostFileSize
func hostFileSize(handle C.uint64_t, errOut **C.char) C.int64_t {
	size, err := pluginFileSize(uint64(handle))
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	return C.int64_t(size)
}
