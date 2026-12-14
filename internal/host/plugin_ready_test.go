package host

import (
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appgw"
)

// The business library asks the framework whether it is
// initialised through the framework API's framework_ready
// callback. This fixture library reports the answer as its
// response on the plugin event hop, and the test walks the
// host through the states Run passes through: no SQL channel
// at all, then a channel that has not yet accepted a business
// call, then the channel proven by the session schema
// creation. The answer must be 0, 0, then 1: readiness is the
// proven state, not the presence of the channel.
func TestPluginFrameworkReady(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not available")
	}
	dir := t.TempDir()
	pluginapiDir, err := filepath.Abs("../../pluginapi")
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "readyplugin.c")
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
	/* End of the request stream: answer with the framework's
	 * readiness as the response body. */
	int v = g_api->framework_ready();
	char body[32];
	int blen = snprintf(body, sizeof(body), "ready=%d", v);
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

	frameworkServices.db = nil
	frameworkServices.ready.Store(false)
	defer func() {
		frameworkServices.db = nil
		frameworkServices.ready.Store(false)
	}()

	transport, err := loadAndStartPlugin(pluginPath, nil)
	if err != nil {
		t.Fatalf("load fixture plugin: %v", err)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: transport}
	report := func() string {
		deadline := time.Now().Add(10 * time.Second)
		for {
			resp, err := client.Get("http://business/ready")
			if err == nil {
				body, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err == nil && resp.StatusCode == http.StatusOK {
					return strings.TrimSpace(string(body))
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("fixture plugin endpoint did not answer: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	if got := report(); got != "ready=0" {
		t.Fatalf("with no SQL channel the library was told %q, want ready=0", got)
	}
	frameworkServices.db = appgw.NewUnixDBClient(filepath.Join(dir, "db.sock"))
	if got := report(); got != "ready=0" {
		t.Fatalf("with an unproven SQL channel the library was told %q, want ready=0", got)
	}
	frameworkServices.ready.Store(true)
	if got := report(); got != "ready=1" {
		t.Fatalf("once the schema creation has landed the library was told %q, want ready=1", got)
	}
}
