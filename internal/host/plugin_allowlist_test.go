package host

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The plugin allowlist is enforced when the host configuration is
// read (ConfigFromEnv): a business library that is not on
// RATLS_HOST_PLUGINS_ALLOWED is refused with an error naming the
// refusal, before anything is loaded. The same library loads when
// it is on the list, and also when no list is configured.
func TestPluginAllowlist(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not available")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "plugin.c")
	if err := os.WriteFile(src, []byte(`
#include "ratls_plugin.h"
static int ev_noop_open(uint64_t id) { (void)id; return 0; }
static int ev_noop_data(uint64_t id, const void *d, size_t n) { (void)id; (void)d; (void)n; return 0; }
static int ev_noop_close(uint64_t id) { (void)id; return 0; }
static RatlsPluginEvents ev = {2, ev_noop_open, ev_noop_data, ev_noop_close};
int RatlsPluginStart(const RatlsFrameworkAPI *api, const RatlsPluginEvents **events_out) {
	(void)api;
	*events_out = &ev;
	return 0;
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	pluginPath := filepath.Join(dir, "business.so")
	pluginapiDir, err := filepath.Abs("../../pluginapi")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("gcc", "-shared", "-fPIC", "-I"+pluginapiDir, "-o", pluginPath, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gcc: %v\n%s", err, out)
	}

	// Pin every environment input ConfigFromEnv looks at, so the
	// outcome depends only on the allowlist cases below.
	t.Setenv("RATLS_HOST_PLUGIN", pluginPath)
	t.Setenv("RATLS_HOST_DB_SOCKET", "/tmp/ratls-test-db.sock")
	t.Setenv("RATLS_HOST_PORT", "")
	t.Setenv("RATLS_CHAIN_ID", "")
	t.Setenv("RATLS_SESSION_TTL_SECONDS", "")

	// Not on the list: refused, and the error names the refusal.
	t.Setenv("RATLS_HOST_PLUGINS_ALLOWED", filepath.Join(dir, "other.so"))
	if _, err := ConfigFromEnv(); err == nil {
		t.Fatal("plugin not on the allowlist was accepted")
	} else if !strings.Contains(err.Error(), "is not on the allowlist") {
		t.Fatalf("refusal error does not name the allowlist: %v", err)
	}

	// On the list: configuration is accepted and the same library
	// loads and starts.
	t.Setenv("RATLS_HOST_PLUGINS_ALLOWED", pluginPath)
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatalf("plugin on the allowlist was refused: %v", err)
	}
	if cfg.Plugin != pluginPath {
		t.Fatalf("config plugin = %q, want %q", cfg.Plugin, pluginPath)
	}
	if _, err := loadAndStartPlugin(pluginPath, nil); err != nil {
		t.Fatalf("plugin on the allowlist did not load: %v", err)
	}

	// No list configured: the library is accepted as well.
	t.Setenv("RATLS_HOST_PLUGINS_ALLOWED", "")
	if _, err := ConfigFromEnv(); err != nil {
		t.Fatalf("plugin refused with no allowlist configured: %v", err)
	}
}
