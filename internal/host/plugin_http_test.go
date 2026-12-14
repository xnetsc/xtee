package host

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// newProbeServer is the outbound-HTTP target the fixture library
// calls through the framework: it checks the plugin's probe
// header and answers with the given status and body.
func newProbeServer(t *testing.T, wantBody string, wantStatus int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-Probe"); got != "from-plugin" {
			t.Errorf("test server saw X-Probe = %q, want from-plugin", got)
		}
		w.Header().Set("X-Probe-Reply", "from-server")
		w.WriteHeader(wantStatus)
		_, _ = io.WriteString(w, wantBody)
	}))
}

// The framework API's http_request callback is how a business
// library makes outbound HTTP calls through the framework. The
// example business library does not use it, so this test's own
// fixture library is the coverage: on the request stream's end
// it calls api->http_request against a local test server, then
// pushes the framework's result JSON back as the raw HTTP
// response through client_send, where the test reads it through
// the plugin transport and checks status, headers, and body.
func TestPluginHTTPRequestCallback(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not available")
	}

	const wantBody = "framework-http-request-body"
	const wantStatus = 418
	srv := newProbeServer(t, wantBody, wantStatus)
	defer srv.Close()
	t.Setenv("RATLS_TEST_HTTP_URL", srv.URL)

	dir := t.TempDir()
	src := filepath.Join(dir, "httpplugin.c")
	if err := os.WriteFile(src, []byte(`
#include "ratls_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const RatlsFrameworkAPI *fw;
static char req_buf[65536];
static size_t req_len;
static int answered;

static int ev_open(uint64_t client_id) {
	(void)client_id;
	req_len = 0;
	answered = 0;
	return 0;
}

static int ev_data(uint64_t client_id, const void *data, size_t len) {
	if (len == 0) {
		/* End of the request stream: run the framework call and
		 * answer with its result JSON as the response body. */
		if (answered) return 0;
		answered = 1;
		const char *url = getenv("RATLS_TEST_HTTP_URL");
		if (url == NULL) return 1;
		char *result = NULL, *err = NULL;
		int rc = fw->http_request("GET", url, "{\"X-Probe\":\"from-plugin\"}", NULL, &result, &err);
		if (rc != 0) {
			if (err != NULL) fw->free_string(err);
			return 1;
		}
		char resp[66000];
		int n = snprintf(resp, sizeof resp,
			"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
			strlen(result), result);
		fw->free_string(result);
		if (fw->client_send(client_id, resp, (size_t)n) != 0) return 1;
		if (fw->client_send(client_id, NULL, 0) != 0) return 1;
		return 0;
	}
	if (req_len + len > sizeof req_buf) return 1;
	memcpy(req_buf + req_len, data, len);
	req_len += len;
	return 0;
}

static int ev_close(uint64_t client_id) {
	(void)client_id;
	return 0;
}

static RatlsPluginEvents events = {2, ev_open, ev_data, ev_close};

int RatlsPluginStart(const RatlsFrameworkAPI *api, const RatlsPluginEvents **events_out) {
	fw = api;
	*events_out = &events;
	return 0;
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	pluginPath := filepath.Join(dir, "business-http.so")
	pluginapiDir, err := filepath.Abs("../../pluginapi")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("gcc", "-shared", "-fPIC", "-I"+pluginapiDir, "-o", pluginPath, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gcc: %v\n%s", err, out)
	}

	// The callback runs against the framework's plain HTTP client;
	// no database is involved in this test.
	frameworkServices.net = &http.Client{Timeout: 10 * time.Second}
	frameworkServices.db = nil

	transport, err := loadAndStartPlugin(pluginPath, nil)
	if err != nil {
		t.Fatalf("load plugin: %v", err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
	resp, err := client.Get("http://business/result")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Status  int               `json:"status"`
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("framework result is not the expected JSON: %v (%s)", err, body)
	}
	if result.Status != wantStatus {
		t.Fatalf("status = %d, want %d", result.Status, wantStatus)
	}
	if result.Body != wantBody {
		t.Fatalf("body = %q, want %q", result.Body, wantBody)
	}
	if result.Headers["X-Probe-Reply"] != "from-server" {
		t.Fatalf("headers = %v, want X-Probe-Reply: from-server", result.Headers)
	}
}
