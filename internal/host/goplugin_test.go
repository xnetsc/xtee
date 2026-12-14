//go:build !race

package host

import (
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appgw"
)

// The Go plugin mechanism's tests build real plugin projects
// with the toolchain that built this test binary: plugin.Open
// admits only a plugin whose shared packages were built from
// the same source with the same toolchain, so the fixtures are
// independent modules that reference the contract module by a
// replace to its source directory, exactly as an external
// business author's project does. (The race build is excluded
// above: a race-instrumented host cannot open a plugin built
// without the instrument, which is the version check working
// as designed, not a defect.)

// fixtureMain is a minimal plugin project: its start function
// answers every request with the framework's coordinated time,
// through ClientSend, and can be made to fail at start through
// an environment variable.
const fixtureMain = `
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/rqlite/rqlite/v10/pluginapi"
)

type fixtureEvents struct{ api pluginapi.Framework }

func (e fixtureEvents) OnClientOpen(clientID uint64) error { return nil }

func (e fixtureEvents) OnClientData(clientID uint64, data []byte) error {
	if len(data) != 0 {
		return nil
	}
	body := fmt.Sprintf("now=%d", e.api.NowUnixNano())
	resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	if err := e.api.ClientSend(clientID, []byte(resp)); err != nil {
		return err
	}
	return e.api.ClientSend(clientID, nil)
}

func (e fixtureEvents) OnClientClose(clientID uint64) {}

func start(api pluginapi.Framework) (pluginapi.Events, error) {
	if os.Getenv("RATLS_TEST_PLUGIN_START_ERROR") != "" {
		return nil, errors.New("fixture start failure")
	}
	return fixtureEvents{api: api}, nil
}

var RatlsPluginStart pluginapi.StartFunc = start

func main() {}
`

// buildPluginProject writes an independent plugin project
// (go.mod with the contract module replaced by contractDir,
// plus the given package main source) into a scratch directory
// and builds it with -buildmode=plugin, using the toolchain
// that built this test binary. It returns the .so path. Each
// fixture gets its own module path: a process can open only
// one plugin per module identity, so fixtures that shared a
// module path would be refused as already loaded.
func buildPluginProject(t *testing.T, contractDir, mainSrc string) string {
	t.Helper()
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(goBin); err != nil {
		t.Skipf("go toolchain not found at %s", goBin)
	}
	dir := t.TempDir()
	modulePath := "example.com/fixture-" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "-"))
	goMod := "module " + modulePath + "\n\ngo 1.27.0\n\n" +
		"require github.com/rqlite/rqlite/v10/pluginapi v0.0.0\n\n" +
		"replace github.com/rqlite/rqlite/v10/pluginapi => " + contractDir + "\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(mainSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "fixture.so")
	cmd := exec.Command(goBin, "build", "-buildmode=plugin", "-o", out, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOPROXY=off", "GOFLAGS=-mod=mod")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture plugin: %v\n%s", err, b)
	}
	return out
}

func contractDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs("../../pluginapi")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// A Go plugin loads through the mechanism dispatch and serves
// requests over the same transport the C API mechanism uses:
// the request arrives as events, the answer comes back through
// ClientSend, here carrying the framework's coordinated time
// from the fixture's NowUnixNano call.
func TestGoPluginLoadAndServe(t *testing.T) {
	path := buildPluginProject(t, contractDir(t), fixtureMain)

	frameworkServices.db = nil
	frameworkServices.net = &http.Client{Timeout: 10 * time.Second}
	frameworkServices.now = func() time.Time { return time.Unix(0, 424242) }

	loaded, err := loadPlugin(path, PluginMechanismGoPlugin, nil)
	if err != nil {
		t.Fatalf("load Go plugin: %v", err)
	}
	transport, err := loaded.start()
	if err != nil {
		t.Fatalf("start Go plugin: %v", err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
	resp, err := client.Get("http://business/time")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "now=424242" {
		t.Fatalf("body = %q, want the framework time the fixture read", body)
	}
}

// A plugin whose start function fails is refused with the
// plugin's own error, named, not with a crash.
func TestGoPluginStartError(t *testing.T) {
	path := buildPluginProject(t, contractDir(t), fixtureMain)
	t.Setenv("RATLS_TEST_PLUGIN_START_ERROR", "1")
	_, err := loadAndStartGoPlugin(path)
	if err == nil {
		t.Fatal("a plugin whose start fails was accepted")
	}
	if !strings.Contains(err.Error(), "fixture start failure") {
		t.Fatalf("start refusal does not name the plugin's error: %v", err)
	}
}

// A plugin that does not export the start symbol is refused
// with an error naming the missing symbol.
func TestGoPluginMissingSymbol(t *testing.T) {
	path := buildPluginProject(t, contractDir(t), "package main\n\nfunc main() {}\n")
	_, err := loadAndStartGoPlugin(path)
	if err == nil {
		t.Fatal("a plugin without RatlsPluginStart was accepted")
	}
	if !strings.Contains(err.Error(), "does not export RatlsPluginStart") {
		t.Fatalf("refusal does not name the missing symbol: %v", err)
	}
}

// fakePluginDB is the database the example project's start and
// notes routes run against in TestGoPluginExampleProject: it
// accepts every write and serves the inserted notes back.
type fakePluginDB struct {
	mu    sync.Mutex
	notes []string
}

var _ appgw.DBClient = (*fakePluginDB)(nil)

func (f *fakePluginDB) Execute(_ context.Context, sql string, params ...any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.HasPrefix(sql, "INSERT INTO app_notes") && len(params) >= 2 {
		if body, ok := params[1].(string); ok {
			f.notes = append(f.notes, body)
		}
	}
	return nil
}

func (f *fakePluginDB) ExecuteMany(_ context.Context, _ [][]any) error { return nil }

func (f *fakePluginDB) Query(_ context.Context, _ string, _ ...any) ([]string, [][]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rows := make([][]any, 0, len(f.notes))
	for i, body := range f.notes {
		rows = append(rows, []any{float64(i + 1), body, float64(1700000000)})
	}
	return []string{"id", "body", "created_at"}, rows, nil
}

// The repository's example plugin project, built in its Go
// plugin form with this toolchain, loads into the host and runs
// its notes flow end to end over the plugin transport: the
// same business logic the C API form serves, through the other
// loading mechanism.
func TestGoPluginExampleProject(t *testing.T) {
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(goBin); err != nil {
		t.Skipf("go toolchain not found at %s", goBin)
	}
	projectDir, err := filepath.Abs("../../examples/business-plugin-go")
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "business.so")
	cmd := exec.Command(goBin, "build", "-buildmode=plugin", "-o", out, ".")
	cmd.Dir = projectDir
	cmd.Env = append(os.Environ(), "GOPROXY=off", "GOFLAGS=-mod=mod")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build example plugin: %v\n%s", err, b)
	}

	db := &fakePluginDB{}
	frameworkServices.db = db
	frameworkServices.net = &http.Client{Timeout: 10 * time.Second}
	frameworkServices.now = time.Now

	loaded, err := loadPlugin(out, PluginMechanismGoPlugin, nil)
	if err != nil {
		t.Fatalf("load example Go plugin: %v", err)
	}
	transport, err := loaded.start()
	if err != nil {
		t.Fatalf("start example Go plugin: %v", err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport}

	post, err := http.NewRequest(http.MethodPost, "http://business/notes",
		strings.NewReader(`{"body":"hello-go-plugin"}`))
	if err != nil {
		t.Fatal(err)
	}
	post.Header.Set("X-User-Id", "user-123")
	resp, err := client.Do(post)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusCreated || string(body) != `{"stored":true}` {
		t.Fatalf("POST /notes = %d %s, want 201 stored", resp.StatusCode, body)
	}

	get, err := http.NewRequest(http.MethodGet, "http://business/notes", nil)
	if err != nil {
		t.Fatal(err)
	}
	get.Header.Set("X-User-Id", "user-123")
	resp, err = client.Do(get)
	if err != nil {
		t.Fatal(err)
	}
	body, err = io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "hello-go-plugin") {
		t.Fatalf("GET /notes = %d %s, want 200 with the stored note", resp.StatusCode, body)
	}
}

// The version check, proven against a deliberately mis-built
// plugin: the same fixture project, but its contract replace
// points at a forked copy of the contract module whose source
// differs by one added symbol. plugin.Open must refuse it with
// a clean error naming the package whose build differs; the
// host must not crash, and the refusal is the error this test
// asserts on.
func TestGoPluginVersionMismatch(t *testing.T) {
	// Fork the contract module: same module path, source
	// differing from the one this host was built against.
	repoContract := contractDir(t)
	forkDir := t.TempDir()
	src, err := os.ReadFile(filepath.Join(repoContract, "contract.go"))
	if err != nil {
		t.Fatal(err)
	}
	forked := append(src, []byte("\n// ForkMark is an added symbol: this copy of the\n// contract is not the source the host was built against.\nvar ForkMark = 1\n")...)
	if err := os.WriteFile(filepath.Join(forkDir, "contract.go"), forked, 0o644); err != nil {
		t.Fatal(err)
	}
	goMod, err := os.ReadFile(filepath.Join(repoContract, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(forkDir, "go.mod"), goMod, 0o644); err != nil {
		t.Fatal(err)
	}

	path := buildPluginProject(t, forkDir, fixtureMain)
	_, err = loadAndStartGoPlugin(path)
	if err == nil {
		t.Fatal("a plugin built against a differing contract source was accepted")
	}
	t.Logf("version mismatch refusal: %v", err)
	if !strings.Contains(err.Error(), "different version of package") ||
		!strings.Contains(err.Error(), "pluginapi") {
		t.Fatalf("mismatch refusal does not name the differing package: %v", err)
	}
}

// readyFixtureMain is a plugin project whose start function
// answers every request with the framework's readiness, read
// through FrameworkReady at request time.
const readyFixtureMain = `
package main

import (
	"fmt"

	"github.com/rqlite/rqlite/v10/pluginapi"
)

type readyFixtureEvents struct{ api pluginapi.Framework }

func (e readyFixtureEvents) OnClientOpen(clientID uint64) error { return nil }

func (e readyFixtureEvents) OnClientData(clientID uint64, data []byte) error {
	if len(data) != 0 {
		return nil
	}
	body := fmt.Sprintf("ready=%v", e.api.FrameworkReady())
	resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	if err := e.api.ClientSend(clientID, []byte(resp)); err != nil {
		return err
	}
	return e.api.ClientSend(clientID, nil)
}

func (e readyFixtureEvents) OnClientClose(clientID uint64) {}

func start(api pluginapi.Framework) (pluginapi.Events, error) {
	return readyFixtureEvents{api: api}, nil
}

var RatlsPluginStart pluginapi.StartFunc = start

func main() {}
`

// The Go form of the readiness query: the plugin reads
// FrameworkReady at request time while the test walks the
// host through the states Run passes through (no SQL channel,
// an unproven channel, the channel proven by the session
// schema creation). The answers must be false, false, then
// true, as in the C form's test.
func TestGoPluginFrameworkReady(t *testing.T) {
	path := buildPluginProject(t, contractDir(t), readyFixtureMain)

	frameworkServices.db = nil
	frameworkServices.ready.Store(false)
	defer func() {
		frameworkServices.db = nil
		frameworkServices.ready.Store(false)
	}()

	loaded, err := loadPlugin(path, PluginMechanismGoPlugin, nil)
	if err != nil {
		t.Fatalf("load Go plugin: %v", err)
	}
	transport, err := loaded.start()
	if err != nil {
		t.Fatalf("start Go plugin: %v", err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
	report := func() string {
		resp, err := client.Get("http://business/ready")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(body))
	}

	if got := report(); got != "ready=false" {
		t.Fatalf("with no SQL channel the library was told %q, want ready=false", got)
	}
	frameworkServices.db = appgw.NewUnixDBClient(filepath.Join(t.TempDir(), "db.sock"))
	if got := report(); got != "ready=false" {
		t.Fatalf("with an unproven SQL channel the library was told %q, want ready=false", got)
	}
	frameworkServices.ready.Store(true)
	if got := report(); got != "ready=true" {
		t.Fatalf("once the schema creation has landed the library was told %q, want ready=true", got)
	}
}
