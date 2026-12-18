package host

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"plugin"
	"time"

	"github.com/rqlite/rqlite/v10/pluginapi"
)

// The Go plugin loading mechanism: the business library is an
// independent Go project built with -buildmode=plugin, loaded
// here with plugin.Open, and runs in this process's own Go
// runtime. The plugin's contract with the host is the Go form
// in the pluginapi module, semantically identical to the C
// interface the C API mechanism speaks. plugin.Open verifies
// that the packages the host and the plugin share (in practice
// only pluginapi) were built from the same source with the
// same toolchain; when they were not, Open fails with an error
// naming the differing package, and that error is surfaced
// as-is: a mismatched plugin is a clean startup refusal, never
// a crash.

// goFramework implements pluginapi.Framework over the same
// framework services the C callbacks in plugin.go serve, so a
// business library sees the same database, the same outbound
// HTTP client, the same coordinated clock and the same client
// registry whichever mechanism loaded it.
type goFramework struct{}

func (goFramework) DBExecute(sql string, params []any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return frameworkServices.db.Execute(ctx, sql, params...)
}

func (goFramework) DBQuery(sql string, params []any) (*pluginapi.QueryResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cols, rows, err := frameworkServices.db.Query(ctx, sql, params...)
	if err != nil {
		return nil, err
	}
	return &pluginapi.QueryResult{Columns: cols, Rows: rows}, nil
}

func (goFramework) HTTPRequest(method, url string, headers map[string]string, body []byte) (*pluginapi.HTTPResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bodyReader)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := frameworkServices.net.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	respHeaders := make(map[string]string, len(resp.Header))
	for k := range resp.Header {
		respHeaders[k] = resp.Header.Get(k)
	}
	return &pluginapi.HTTPResult{Status: resp.StatusCode, Headers: respHeaders, Body: b}, nil
}

func (goFramework) NowUnixNano() int64 {
	if frameworkServices.now == nil {
		return time.Now().UnixNano()
	}
	return frameworkServices.now().UnixNano()
}

func (goFramework) ClientSend(clientID uint64, data []byte) error {
	if rc := clientSendBytes(clientID, data); rc != 0 {
		return fmt.Errorf("client_send for client %d returned %d", clientID, rc)
	}
	return nil
}

func (goFramework) FrameworkReady() bool {
	return frameworkReady()
}

// ClientInfo is the Go form of the client information query:
// the same clientInfo resolution the C form's client_info
// callback runs, over the same client registry binding and
// the same session records.
func (goFramework) ClientInfo(clientID uint64) (*pluginapi.ClientInfo, error) {
	return clientInfo(clientID)
}

func (goFramework) JWTStatus() (*pluginapi.JWTStatus, error) {
	return jwtStatusTyped()
}

func (goFramework) JWTIssue(cloud, audience string) (string, error) {
	return jwtIssue(cloud, audience)
}

func (goFramework) JWTIssuerInfo() ([]byte, error) {
	return jwtIssuerInfo()
}

func (goFramework) HTTPRequestFull(method, url string, headers map[string]string, body []byte, caPEM []byte, clientCertPEM []byte, clientKeyPEM []byte) (*pluginapi.HTTPResult, error) {
	status, respHeaders, respBody, err := httpRequestFull(method, url, headers, body, caPEM, clientCertPEM, clientKeyPEM)
	if err != nil {
		return nil, err
	}
	return &pluginapi.HTTPResult{Status: status, Headers: respHeaders, Body: respBody}, nil
}

func (goFramework) FileOpen(name string, flags int) (uint64, error) {
	return pluginFileOpen(name, flags)
}

func (goFramework) FileRead(handle uint64, buf []byte) (int, error) {
	return pluginFileRead(handle, buf)
}

func (goFramework) FileWrite(handle uint64, data []byte) (int, error) {
	return pluginFileWrite(handle, data)
}

func (goFramework) FileClose(handle uint64) error {
	return pluginFileClose(handle)
}

func (goFramework) FileDelete(name string) error {
	return pluginFileDelete(name)
}

func (goFramework) FileList() ([]string, error) {
	return pluginFileList()
}

func (goFramework) FileSeek(handle uint64, offset int64, whence int) (int64, error) {
	return pluginFileSeek(handle, offset, whence)
}

func (goFramework) FileSize(handle uint64) (int64, error) {
	return pluginFileSize(handle)
}

// goEvents adapts a Go plugin's pluginapi.Events to the
// transport's return-code form: a non-nil error from open or
// data becomes the non-zero code that refuses or kills the
// client, exactly as in the C interface.
type goEvents struct {
	ev pluginapi.Events
}

func (e goEvents) open(clientID uint64) int {
	if err := e.ev.OnClientOpen(clientID); err != nil {
		return 1
	}
	return 0
}

func (e goEvents) data(clientID uint64, data []byte) int {
	if err := e.ev.OnClientData(clientID, data); err != nil {
		return 1
	}
	return 0
}

func (e goEvents) close(clientID uint64) int {
	e.ev.OnClientClose(clientID)
	return 0
}

// loadGoPlugin loads the Go plugin at path with plugin.Open
// and resolves its RatlsPluginStart symbol, without calling
// it. The symbol may be an exported function of type
// pluginapi.StartFunc or an exported variable of that type;
// anything else is refused with an error naming what was
// found. Dependency libraries (RATLS_HOST_PLUGIN_DEPS) do not
// apply to this mechanism: a Go plugin's dependencies are part
// of its own module build, resolved when the plugin was built,
// not loaded by the host.
func loadGoPlugin(path string) (*LoadedPlugin, error) {
	p, err := plugin.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open Go plugin %s: %w", path, err)
	}
	sym, err := p.Lookup(pluginapi.StartSymbol)
	if err != nil {
		return nil, fmt.Errorf("Go plugin %s does not export %s: %w", path, pluginapi.StartSymbol, err)
	}
	var start pluginapi.StartFunc
	switch s := sym.(type) {
	case pluginapi.StartFunc:
		start = s
	case *pluginapi.StartFunc:
		start = *s
	default:
		return nil, fmt.Errorf("Go plugin %s: %s has type %T, want pluginapi.StartFunc",
			path, pluginapi.StartSymbol, sym)
	}
	return &LoadedPlugin{startFn: func() (*pluginTransport, error) {
		events, err := start(goFramework{})
		if err != nil {
			return nil, fmt.Errorf("%s in %s: %w", pluginapi.StartSymbol, path, err)
		}
		if events == nil {
			return nil, fmt.Errorf("%s in %s returned no event callbacks", pluginapi.StartSymbol, path)
		}
		return &pluginTransport{events: goEvents{ev: events}}, nil
	}}, nil
}

// loadAndStartGoPlugin loads the Go plugin at path and calls
// its start entry point: the load and the start as one step,
// for callers that run the library in place.
func loadAndStartGoPlugin(path string) (*pluginTransport, error) {
	lib, err := loadGoPlugin(path)
	if err != nil {
		return nil, err
	}
	return lib.start()
}
