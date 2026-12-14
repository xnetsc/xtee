package host

import (
	"io"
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
// reports the value as its response on the plugin event hop, and
// the test compares it against the test's own coordinated clock.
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
#include <stdio.h>
#include <string.h>

static const RatlsFrameworkAPI *g_api;

static int ev_open(uint64_t id) { (void)id; return 0; }
static int ev_close(uint64_t id) { (void)id; return 0; }
static int ev_data(uint64_t id, const void *data, size_t len) {
	(void)data;
	if (len != 0) return 0;
	/* End of the request stream: answer with the coordinated
	 * time as the response body. */
	int64_t v = g_api->now_unix_nano();
	char body[32];
	int blen = snprintf(body, sizeof(body), "%lld", (long long)v);
	char resp[256];
	int rlen = snprintf(resp, sizeof(resp),
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s",
		blen, body);
	if (g_api->client_send(id, resp, (size_t)rlen) != 0) return 1;
	if (g_api->client_send(id, NULL, 0) != 0) return 1;
	return 0;
}

static RatlsPluginEvents ev = {2, ev_open, ev_data, ev_close};

int RatlsPluginStart(const RatlsFrameworkAPI *api, const RatlsPluginEvents **events_out) {
	g_api = api;
	*events_out = &ev;
	return 0;
}
`
	if err := os.WriteFile(src, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}
	pluginPath := filepath.Join(dir, "business.so")
	cmd := exec.Command("gcc", "-shared", "-fPIC", "-I"+pluginapiDir, "-o", pluginPath, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gcc: %v\n%s", err, out)
	}

	clk := clock.New(nil, nil)
	frameworkServices.now = clk.Now
	defer func() { frameworkServices.now = nil }()

	transport, err := loadAndStartPlugin(pluginPath, nil)
	if err != nil {
		t.Fatalf("load fixture plugin: %v", err)
	}

	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	var body []byte
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := client.Get("http://business/now")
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
