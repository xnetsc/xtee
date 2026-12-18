//go:build !race

package host

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/plugindata"
)

// The Go-form fixture plugin for the plugin file capability:
// it drives the six handle-style operations through the
// Framework (open, write, close, open, read, close, list,
// delete), tries the fence's named bad names, and reports the
// outcome as JSON. In probe mode it only tries to open, which
// is the unconfigured node's explicit refusal surface.
const fileFixtureMain = `
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/rqlite/rqlite/v10/pluginapi"
)

type fixtureEvents struct{ api pluginapi.Framework }

func (e fixtureEvents) OnClientOpen(clientID uint64) error { return nil }
func (e fixtureEvents) OnClientClose(clientID uint64)      {}

func (e fixtureEvents) OnClientData(clientID uint64, data []byte) error {
	if len(data) != 0 {
		return nil
	}
	var body string
	var err error
	if os.Getenv("RATLS_TEST_MODE") == "probe" {
		body, err = probe(e.api)
	} else {
		body, err = ops(e.api)
	}
	if err != nil {
		body = "ERROR: " + err.Error()
	}
	resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	if err := e.api.ClientSend(clientID, []byte(resp)); err != nil {
		return err
	}
	return e.api.ClientSend(clientID, nil)
}

func ops(api pluginapi.Framework) (string, error) {
	h, err := api.FileOpen("note.txt", pluginapi.O_WRONLY|pluginapi.O_CREAT|pluginapi.O_TRUNC)
	if err != nil {
		return "", fmt.Errorf("open for write: %w", err)
	}
	if _, err := api.FileWrite(h, []byte("hello-file")); err != nil {
		return "", fmt.Errorf("write: %w", err)
	}
	if err := api.FileClose(h); err != nil {
		return "", fmt.Errorf("close: %w", err)
	}
	h, err = api.FileOpen("note.txt", pluginapi.O_RDONLY)
	if err != nil {
		return "", fmt.Errorf("open for read: %w", err)
	}
	size, err := api.FileSize(h)
	if err != nil {
		return "", fmt.Errorf("size: %w", err)
	}
	var back []byte
	buf := make([]byte, 8)
	for {
		n, err := api.FileRead(h, buf)
		if err != nil {
			return "", fmt.Errorf("read: %w", err)
		}
		if n == 0 {
			break
		}
		back = append(back, buf[:n]...)
	}
	pos, err := api.FileSeek(h, 6, pluginapi.SeekStart)
	if err != nil || pos != 6 {
		return "", fmt.Errorf("seek: %d, %v", pos, err)
	}
	var tail []byte
	for {
		n, err := api.FileRead(h, buf)
		if err != nil {
			return "", fmt.Errorf("read after seek: %w", err)
		}
		if n == 0 {
			break
		}
		tail = append(tail, buf[:n]...)
	}
	if err := api.FileClose(h); err != nil {
		return "", fmt.Errorf("close after read: %w", err)
	}
	names, err := api.FileList()
	if err != nil {
		return "", fmt.Errorf("list: %w", err)
	}
	refused := 0
	for _, bad := range []string{"..", ".", "a/b", "a\\b", "", "a\x00b"} {
		if _, err := api.FileOpen(bad, pluginapi.O_RDONLY); err != nil {
			refused++
		}
		if err := api.FileDelete(bad); err != nil {
			refused++
		}
	}
	if err := api.FileDelete("note.txt"); err != nil {
		return "", fmt.Errorf("delete: %w", err)
	}
	after, err := api.FileList()
	if err != nil {
		return "", fmt.Errorf("list after delete: %w", err)
	}
	out, _ := json.Marshal(map[string]any{
		"readback": string(back),
		"seekread": string(tail),
		"size":     size,
		"listed":   strings.Join(names, ","),
		"refused":  refused,
		"after":    len(after),
	})
	return string(out), nil
}

func probe(api pluginapi.Framework) (string, error) {
	_, err := api.FileOpen("note.txt", pluginapi.O_RDONLY)
	if err == nil {
		return "", fmt.Errorf("open succeeded on an unconfigured node")
	}
	return "probe: " + err.Error(), nil
}

func start(api pluginapi.Framework) (pluginapi.Events, error) {
	return fixtureEvents{api: api}, nil
}

var RatlsPluginStart pluginapi.StartFunc = start
`

func installPluginData(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	s, err := plugindata.NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	saved := frameworkServices.data
	frameworkServices.data = s
	t.Cleanup(func() { frameworkServices.data = saved })
	return dir
}

func TestPluginFileGoFixture(t *testing.T) {
	dir := installPluginData(t)
	frameworkServices.net = &http.Client{Timeout: 10 * time.Second}
	t.Setenv("RATLS_TEST_MODE", "ops")
	path := buildPluginProject(t, contractDir(t), fileFixtureMain)
	transport, err := loadAndStartGoPlugin(path)
	if err != nil {
		t.Fatalf("load plugin: %v", err)
	}
	body := driveFixture(t, transport)
	var summary struct {
		Readback string `json:"readback"`
		Seekread string `json:"seekread"`
		Size     int64  `json:"size"`
		Listed   string `json:"listed"`
		Refused  int    `json:"refused"`
		After    int    `json:"after"`
	}
	if err := json.Unmarshal([]byte(body), &summary); err != nil {
		t.Fatalf("fixture summary is not the expected JSON: %v (%s)", err, body)
	}
	if summary.Readback != "hello-file" || summary.Seekread != "file" || summary.Size != 10 || summary.Listed != "note.txt" || summary.Refused != 12 || summary.After != 0 {
		t.Fatalf("summary = %+v", summary)
	}
	// The file the plugin deleted is gone, and nothing was
	// ever written outside the plugin data directory.
	if _, err := os.Stat(filepath.Join(dir, "note.txt")); !os.IsNotExist(err) {
		t.Fatalf("note.txt remains after the plugin deleted it: %v", err)
	}
}

func TestPluginFileGoFixtureUnconfigured(t *testing.T) {
	saved := frameworkServices.data
	frameworkServices.data = nil
	t.Cleanup(func() { frameworkServices.data = saved })
	frameworkServices.net = &http.Client{Timeout: 10 * time.Second}
	t.Setenv("RATLS_TEST_MODE", "probe")
	path := buildPluginProject(t, contractDir(t), fileFixtureMain)
	transport, err := loadAndStartGoPlugin(path)
	if err != nil {
		t.Fatalf("load plugin: %v", err)
	}
	body := driveFixture(t, transport)
	if !strings.Contains(body, "not configured") && !strings.Contains(body, "RATLS_HOST_PLUGIN_DATA_DIR") {
		t.Fatalf("probe body = %q, want the explicit not-configured refusal", body)
	}
}
