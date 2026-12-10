package host

/*
#cgo CFLAGS: -I${SRCDIR}/../../pluginapi
#cgo LDFLAGS: -ldl

#include <stdlib.h>
#include <dlfcn.h>
#include "ratls_plugin.h"

extern int hostDBExecute(char *sql, char *params_json, char **err_out);
extern int hostDBQuery(char *sql, char *params_json, char **result_json_out, char **err_out);
extern int hostHTTPRequest(char *method, char *url, char *headers_json, char *body, char **result_json_out, char **err_out);
extern void hostFreeString(char *s);
extern int64_t hostNowUnixNano(void);

static const RatlsFrameworkAPI *ratlsMakeAPI(void) {
	static RatlsFrameworkAPI api;
	api.version = 1;
	api.db_execute = (int (*)(const char *, const char *, char **))hostDBExecute;
	api.db_query = (int (*)(const char *, const char *, char **, char **))hostDBQuery;
	api.http_request = (int (*)(const char *, const char *, const char *, const char *, char **, char **))hostHTTPRequest;
	api.free_string = hostFreeString;
	api.now_unix_nano = hostNowUnixNano;
	return &api;
}

static int ratlsCallStart(void *fn, const char *socket_addr, const RatlsFrameworkAPI *api) {
	return ((RatlsPluginStartFunc)fn)(socket_addr, api);
}

static const char *ratlsDLError(void) { return dlerror(); }
*/
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"github.com/rqlite/rqlite/v10/internal/appgw"
)

// frameworkServices backs the C callbacks handed to the business
// library. It is set once before the library is loaded.
var frameworkServices struct {
	db  appgw.DBClient
	net *http.Client
	// now supplies the coordinated time for the now_unix_nano
	// framework callback: the host's coordinated clock.
	now func() time.Time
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

// loadAndStartPlugin loads the business library at path and calls its
// RatlsPluginStart entry point with the socket address and the
// framework API.
//
// Dependency resolution: the dependency libraries named in deps are
// packaged next to the business library. They are loaded by full
// path before the business library itself, so they take priority:
// when the business library is then loaded, its dependencies that
// are already loaded are used as-is, and any dependency not in the
// list resolves through the normal enclave library paths. (Setting
// LD_LIBRARY_PATH at load time would not do this: the dynamic
// loader fixes its search path at process start and ignores later
// changes, which the dependency test in this package demonstrates
// the need to avoid.) Preloaded dependencies are matched by their
// SONAME, which dependency libraries carry in practice.
func loadAndStartPlugin(path, socketAddr string, deps []string) error {
	dir := filepath.Dir(path)
	for _, dep := range deps {
		depPath := filepath.Join(dir, dep)
		cDep := C.CString(depPath)
		h := C.dlopen(cDep, C.RTLD_NOW|C.RTLD_GLOBAL)
		err := ""
		if h == nil {
			err = C.GoString(C.ratlsDLError())
		}
		C.free(unsafe.Pointer(cDep))
		if h == nil {
			return fmt.Errorf("loading dependency %s of business library %s: %s", depPath, path, err)
		}
	}

	cPath := C.CString(path)
	defer C.free(unsafe.Pointer(cPath))
	handle := C.dlopen(cPath, C.RTLD_NOW|C.RTLD_GLOBAL)
	if handle == nil {
		return fmt.Errorf("dlopen %s: %s", path, C.GoString(C.ratlsDLError()))
	}
	cName := C.CString(C.RATLS_PLUGIN_START_NAME)
	defer C.free(unsafe.Pointer(cName))
	fn := C.dlsym(handle, cName)
	if fn == nil {
		return fmt.Errorf("library %s does not export %s", path, C.RATLS_PLUGIN_START_NAME)
	}
	cSock := C.CString(socketAddr)
	defer C.free(unsafe.Pointer(cSock))
	if rc := C.ratlsCallStart(fn, cSock, C.ratlsMakeAPI()); rc != 0 {
		return fmt.Errorf("%s in %s returned %d", C.RATLS_PLUGIN_START_NAME, path, int(rc))
	}
	return nil
}
