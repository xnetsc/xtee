//go:build !race

package host

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// The Go-form half of the per-request client certificate
// coverage (the mTLS server and the assertions' meaning are
// in http_mtls_test.go).
func TestHTTPRequestFullMTLSGoFixture(t *testing.T) {
	ms := newMTLSServer(t)
	frameworkServices.net = &http.Client{Timeout: 10 * time.Second}
	frameworkServices.db = nil
	t.Setenv("RATLS_TEST_MODE", "mtls")
	t.Setenv("RATLS_TEST_MTLS_URL", ms.url)
	t.Setenv("RATLS_TEST_CA_PEM", ms.caPEM)
	t.Setenv("RATLS_TEST_CLIENT_CERT_PEM", ms.clientCertPEM)
	t.Setenv("RATLS_TEST_CLIENT_KEY_PEM", ms.clientKeyPEM)
	path := buildPluginProject(t, contractDir(t), jwtFixtureMain)
	transport, err := loadAndStartGoPlugin(path)
	if err != nil {
		t.Fatalf("load plugin: %v", err)
	}
	body := driveFixture(t, transport)
	if !strings.Contains(body, "nocert_failed=true") {
		t.Fatalf("body = %q, want the no-client-certificate call to be refused", body)
	}
	if !strings.Contains(body, "status=200") || !strings.Contains(body, "body=mtls-ok") {
		t.Fatalf("body = %q, want status=200 and body=mtls-ok", body)
	}
}
