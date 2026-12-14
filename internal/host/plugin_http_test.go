package host

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The framework API's http_request callback is how a business
// library makes outbound HTTP calls through the framework. The
// example business library does not use it, so this test's own
// fixture library is the coverage: on start it calls
// api->http_request against a local test server, then serves the
// framework's result JSON on its Unix socket, where the test reads
// it back and checks status, headers, and body.
func TestPluginHTTPRequestCallback(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not available")
	}

	const wantBody = "framework-http-request-body"
	const wantStatus = 418
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-Probe"); got != "from-plugin" {
			t.Errorf("test server saw X-Probe = %q, want from-plugin", got)
		}
		w.Header().Set("X-Probe-Reply", "from-server")
		w.WriteHeader(wantStatus)
		_, _ = io.WriteString(w, wantBody)
	}))
	defer srv.Close()
	t.Setenv("RATLS_TEST_HTTP_URL", srv.URL)

	dir := t.TempDir()
	src := filepath.Join(dir, "httpplugin.c")
	if err := os.WriteFile(src, []byte(`
#include "ratls_plugin.h"
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static char result_buf[65536];
static const RatlsFrameworkAPI *fw;

static void *serve(void *arg) {
	int fd = (int)(intptr_t)arg;
	for (;;) {
		int c = accept(fd, NULL, NULL);
		if (c < 0) continue;
		char req[4096];
		if (read(c, req, sizeof req - 1) <= 0) {
			/* Connections that close at once land here. */
			close(c);
			continue;
		}
		char resp[66000];
		int n = snprintf(resp, sizeof resp,
			"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
			strlen(result_buf), result_buf);
		(void)write(c, resp, (size_t)n);
		close(c);
	}
	return NULL;
}

int RatlsPluginStart(const char *socket_addr, const RatlsFrameworkAPI *api) {
	/* A client that disconnects early must not kill the host
	 * process with SIGPIPE when the reply is written. */
	signal(SIGPIPE, SIG_IGN);
	fw = api;
	const char *url = getenv("RATLS_TEST_HTTP_URL");
	if (url == NULL) return 1;
	char *result = NULL, *err = NULL;
	int rc = fw->http_request("GET", url, "{\"X-Probe\":\"from-plugin\"}", NULL, &result, &err);
	if (rc != 0) {
		if (err != NULL) fw->free_string(err);
		return 2;
	}
	snprintf(result_buf, sizeof result_buf, "%s", result);
	fw->free_string(result);
	/* The plugin contract requires a successful return to mean
	 * the socket is already listening and accepting, so bind and
	 * listen here, before returning; only the accept loop runs
	 * on the thread. */
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) return 3;
	struct sockaddr_un un;
	memset(&un, 0, sizeof un);
	un.sun_family = AF_UNIX;
	snprintf(un.sun_path, sizeof un.sun_path, "%s", socket_addr);
	unlink(socket_addr);
	if (bind(fd, (struct sockaddr *)&un, sizeof un) < 0) return 3;
	if (listen(fd, 4) < 0) return 3;
	pthread_t th;
	if (pthread_create(&th, NULL, serve, (void *)(intptr_t)fd) != 0) return 3;
	pthread_detach(th);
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
	cmd := exec.Command("gcc", "-shared", "-fPIC", "-pthread", "-I"+pluginapiDir, "-o", pluginPath, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gcc: %v\n%s", err, out)
	}

	// The callback runs against the framework's plain HTTP client;
	// no database is involved in this test.
	frameworkServices.net = &http.Client{Timeout: 10 * time.Second}
	frameworkServices.db = nil

	socketPath := filepath.Join(dir, "biz.sock")
	if err := loadAndStartPlugin(pluginPath, socketPath, nil); err != nil {
		t.Fatalf("load plugin: %v", err)
	}
	// No readiness wait: a successful RatlsPluginStart return
	// means the plugin is already listening (see the contract in
	// pluginapi/ratls_plugin.h), so the client below can connect
	// at once.

	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
	}
	resp, err := client.Get("http://unix/result")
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
