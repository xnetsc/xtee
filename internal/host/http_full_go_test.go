//go:build !race

package host

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// The Go-form half of the http_request_full coverage (the
// shared TLS echo server and the assertions' meaning are in
// http_full_test.go): the fixture walks the same two calls
// through HTTPRequestFull, without and with the trust root.
func TestHTTPRequestFullGoFixture(t *testing.T) {
	srv, caPEM := newTLSEchoServer(t)
	frameworkServices.net = &http.Client{Timeout: 10 * time.Second}
	frameworkServices.db = nil
	t.Setenv("RATLS_TEST_MODE", "tlsfull")
	t.Setenv("RATLS_TEST_TLS_URL", srv.URL)
	t.Setenv("RATLS_TEST_CA_PEM", caPEM)
	path := buildPluginProject(t, contractDir(t), jwtFixtureMain)
	transport, err := loadAndStartGoPlugin(path)
	if err != nil {
		t.Fatalf("load plugin: %v", err)
	}
	body := driveFixture(t, transport)
	if !strings.Contains(body, "noca_failed=true") {
		t.Fatalf("body = %q, want the no-trust-root call to fail", body)
	}
	if !strings.Contains(body, "status=200") || !strings.Contains(body, "echo_ok=true") || !strings.Contains(body, "hdr=from-server") {
		t.Fatalf("body = %q, want status=200, echo_ok=true, hdr=from-server", body)
	}
}
