package host

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/clock"
)

// The business library reads the coordinated time through the
// framework API's now_unix_nano callback. This fixture library
// reports the value through its Unix socket endpoint, and the test
// compares it against the test's own coordinated clock.
func TestPluginNowUnixNano(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not available")
	}
	dir := t.TempDir()
	pluginapiDir, err := filepath.Abs("../../pluginapi")
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "clockplugin.c")
	code := `
#include "ratls_plugin.h"
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>

static const RatlsFrameworkAPI *g_api;
static char g_addr[sizeof(((struct sockaddr_un *)0)->sun_path)];

static void *serve(void *arg) {
	(void)arg;
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) return NULL;
	struct sockaddr_un un;
	memset(&un, 0, sizeof(un));
	un.sun_family = AF_UNIX;
	strncpy(un.sun_path, g_addr, sizeof(un.sun_path) - 1);
	unlink(g_addr);
	if (bind(fd, (struct sockaddr *)&un, sizeof(un)) != 0) return NULL;
	if (listen(fd, 4) != 0) return NULL;
	for (;;) {
		int c = accept(fd, NULL, NULL);
		if (c < 0) continue;
		char buf[1024];
		(void)read(c, buf, sizeof(buf));
		int64_t v = g_api->now_unix_nano();
		char body[32];
		int blen = snprintf(body, sizeof(body), "%lld", (long long)v);
		char resp[256];
		int rlen = snprintf(resp, sizeof(resp),
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			blen, body);
		(void)write(c, resp, rlen);
		close(c);
	}
	return NULL;
}

int RatlsPluginStart(const char *socket_addr, const RatlsFrameworkAPI *api) {
	g_api = api;
	strncpy(g_addr, socket_addr, sizeof(g_addr) - 1);
	pthread_t th;
	if (pthread_create(&th, NULL, serve, NULL) != 0) return 1;
	pthread_detach(th);
	return 0;
}
`
	if err := os.WriteFile(src, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}
	pluginPath := filepath.Join(dir, "business.so")
	cmd := exec.Command("gcc", "-shared", "-fPIC", "-I"+pluginapiDir, "-o", pluginPath, src, "-lpthread")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gcc: %v\n%s", err, out)
	}

	clk := clock.New(nil, nil)
	frameworkServices.now = clk.Now
	defer func() { frameworkServices.now = nil }()

	sock := filepath.Join(dir, "biz.sock")
	if err := loadAndStartPlugin(pluginPath, sock, nil); err != nil {
		t.Fatalf("load fixture plugin: %v", err)
	}

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
	var body []byte
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := client.Get("http://unix/now")
		if err == nil {
			body, err = io.ReadAll(resp.Body)
			resp.Body.Close()
			if err == nil && resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("fixture plugin endpoint did not answer: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	reported, err := strconv.ParseInt(strings.TrimSpace(string(body)), 10, 64)
	if err != nil {
		t.Fatalf("parse reported time %q: %v", body, err)
	}
	diff := reported - clk.Now().UnixNano()
	if diff < 0 {
		diff = -diff
	}
	if diff > int64(5*time.Second) {
		t.Fatalf("plugin-reported time differs from the coordinated clock by %dns", diff)
	}
}
