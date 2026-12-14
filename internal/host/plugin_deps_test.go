package host

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The business library may depend on other shared libraries. The
// ones named in the dependency list are packaged next to it and
// loaded by full path first, so the business library resolves them
// from that location; without the listed dependency in place the
// load must fail.
func TestLoadPluginWithDependency(t *testing.T) {
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not available")
	}
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	run := func(args ...string) {
		cmd := exec.Command("gcc", args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("gcc %v: %v\n%s", args, err, out)
		}
	}

	aSrc := write("a.c", "int a_value(void) { return 0; }\n")
	run("-shared", "-fPIC", "-Wl,-soname,liba.so", "-o", filepath.Join(dir, "liba.so"), aSrc)

	pluginSrc := write("plugin.c", `
#include "ratls_plugin.h"
extern int a_value(void);
static int ev_noop_open(uint64_t id) { (void)id; return 0; }
static int ev_noop_data(uint64_t id, const void *d, size_t n) { (void)id; (void)d; (void)n; return 0; }
static int ev_noop_close(uint64_t id) { (void)id; return 0; }
static RatlsPluginEvents ev = {2, ev_noop_open, ev_noop_data, ev_noop_close};
int RatlsPluginStart(const RatlsFrameworkAPI *api, const RatlsPluginEvents **events_out) {
	(void)api;
	if (a_value() != 0) return 1;
	*events_out = &ev;
	return 0;
}
`)
	pluginPath := filepath.Join(dir, "business.so")
	pluginapiDir, err := filepath.Abs("../../pluginapi")
	if err != nil {
		t.Fatal(err)
	}
	run("-shared", "-fPIC", "-I"+pluginapiDir, "-o", pluginPath, pluginSrc,
		"-L"+dir, "-la", "-Wl,-rpath,/nonexistent")

	// Dependency listed and present next to the business library:
	// the load succeeds.
	if _, err := loadAndStartPlugin(pluginPath, []string{"liba.so"}); err != nil {
		t.Fatalf("load with listed dependency present failed: %v", err)
	}

	// A second pair, in a fresh directory whose dependency is
	// removed before any load: the load must fail, proving the
	// listed dependency is resolved from the library's own
	// directory. (A separate pair is needed because a library
	// loaded once stays loaded in this process.)
	dir2 := t.TempDir()
	write2 := func(name, content string) string {
		p := filepath.Join(dir2, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	bSrc := write2("b.c", "int b_value(void) { return 0; }\n")
	run("-shared", "-fPIC", "-Wl,-soname,libb.so", "-o", filepath.Join(dir2, "libb.so"), bSrc)
	plugin2Src := write2("plugin2.c", `
#include "ratls_plugin.h"
extern int b_value(void);
static int ev_noop_open(uint64_t id) { (void)id; return 0; }
static int ev_noop_data(uint64_t id, const void *d, size_t n) { (void)id; (void)d; (void)n; return 0; }
static int ev_noop_close(uint64_t id) { (void)id; return 0; }
static RatlsPluginEvents ev = {2, ev_noop_open, ev_noop_data, ev_noop_close};
int RatlsPluginStart(const RatlsFrameworkAPI *api, const RatlsPluginEvents **events_out) {
	(void)api;
	if (b_value() != 0) return 1;
	*events_out = &ev;
	return 0;
}
`)
	plugin2Path := filepath.Join(dir2, "business2.so")
	run("-shared", "-fPIC", "-I"+pluginapiDir, "-o", plugin2Path, plugin2Src,
		"-L"+dir2, "-lb", "-Wl,-rpath,/nonexistent")
	if err := os.Rename(filepath.Join(dir2, "libb.so"), filepath.Join(dir2, "libb.so.hidden")); err != nil {
		t.Fatal(err)
	}
	if _, err := loadAndStartPlugin(plugin2Path, []string{"libb.so"}); err == nil {
		t.Fatal("load with the listed dependency missing succeeded, want failure")
	}
}
