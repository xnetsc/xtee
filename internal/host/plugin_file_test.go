package host

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The C-form fixture plugin for the plugin file capability:
// the same drive as the Go fixture, through the C ABI —
// open, write, close, open, read, close, list, delete, and
// the fence's named bad names — reporting the outcome as
// JSON. In probe mode (RATLS_TEST_MODE=probe) it only tries
// to open, which is the unconfigured node's explicit refusal
// surface.
const fileFixtureC = `
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ratls_plugin.h"

static const RatlsFrameworkAPI *api;

static int send_text(uint64_t client_id, const char *body) {
  char head[256];
  int n = snprintf(head, sizeof(head),
      "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n",
      strlen(body));
  if (api->client_send(client_id, head, (size_t)n) != 0) return 1;
  if (api->client_send(client_id, body, strlen(body)) != 0) return 1;
  return api->client_send(client_id, NULL, 0);
}

static int try_bad(const char *name) {
  char *err = NULL;
  int refused = 0;
  int64_t h = api->file_open(name, RATLS_O_RDONLY, &err);
  if (h < 0) {
    refused++;
    if (err) api->free_string(err);
  } else {
    api->file_close((uint64_t)h, NULL);
  }
  err = NULL;
  if (api->file_delete(name, &err) != 0) {
    refused++;
    if (err) api->free_string(err);
  }
  return refused;
}

static int on_open(uint64_t client_id) { (void)client_id; return 0; }
static int on_close(uint64_t client_id) { (void)client_id; return 0; }

static int on_data(uint64_t client_id, const void *data, size_t len) {
  (void)data;
  if (len != 0) return 0;
  const char *mode = getenv("RATLS_TEST_MODE");
  char out[1024];
  if (mode && strcmp(mode, "probe") == 0) {
    char *err = NULL;
    int64_t h = api->file_open("note.txt", RATLS_O_RDONLY, &err);
    if (h >= 0) {
      api->file_close((uint64_t)h, NULL);
      return send_text(client_id, "probe: open succeeded on an unconfigured node");
    }
    snprintf(out, sizeof(out), "probe: %s", err ? err : "refused");
    if (err) api->free_string(err);
    return send_text(client_id, out);
  }
  char *err = NULL;
  int64_t hh = api->file_open("note.txt", RATLS_O_WRONLY | RATLS_O_CREAT | RATLS_O_TRUNC, &err);
  if (hh < 0) {
    snprintf(out, sizeof(out), "ERROR open for write: %s", err ? err : "?");
    if (err) api->free_string(err);
    return send_text(client_id, out);
  }
  uint64_t h = (uint64_t)hh;
  const char *payload = "hello-file";
  ssize_t wn = api->file_write(h, payload, strlen(payload), &err);
  if (wn < 0 || (size_t)wn != strlen(payload)) {
    return send_text(client_id, "ERROR write");
  }
  if (api->file_close(h, &err) != 0) return send_text(client_id, "ERROR close");
  hh = api->file_open("note.txt", RATLS_O_RDONLY, &err);
  if (hh < 0) return send_text(client_id, "ERROR open for read");
  h = (uint64_t)hh;
  int64_t fsize = api->file_size(h, &err);
  if (fsize < 0) return send_text(client_id, "ERROR size");
  char buf[64];
  size_t total = 0;
  for (;;) {
    ssize_t rn = api->file_read(h, buf + total, sizeof(buf) - total, &err);
    if (rn < 0) return send_text(client_id, "ERROR read");
    if (rn == 0) break;
    total += (size_t)rn;
  }
  buf[total] = '\0';
  int64_t pos = api->file_seek(h, 6, RATLS_SEEK_SET, &err);
  if (pos != 6) return send_text(client_id, "ERROR seek");
  char tail[32];
  size_t ttotal = 0;
  for (;;) {
    ssize_t rn = api->file_read(h, tail + ttotal, sizeof(tail) - ttotal, &err);
    if (rn < 0) return send_text(client_id, "ERROR read after seek");
    if (rn == 0) break;
    ttotal += (size_t)rn;
  }
  tail[ttotal] = '\0';
  if (api->file_close(h, &err) != 0) return send_text(client_id, "ERROR close 2");
  char *list = NULL;
  if (api->file_list(&list, &err) != 0) return send_text(client_id, "ERROR list");
  int refused = 0;
  refused += try_bad("..");
  refused += try_bad(".");
  refused += try_bad("a/b");
  refused += try_bad("a\\b");
  refused += try_bad("");
  if (api->file_delete("note.txt", &err) != 0) {
    return send_text(client_id, "ERROR delete");
  }
  char *after = NULL;
  if (api->file_list(&after, &err) != 0) return send_text(client_id, "ERROR list 2");
  snprintf(out, sizeof(out),
      "{\"readback\":\"%s\",\"seekread\":\"%s\",\"size\":%lld,\"listed\":%s,\"refused\":%d,\"after\":%s}",
      buf, tail, (long long)fsize, list, refused, after);
  api->free_string(list);
  api->free_string(after);
  return send_text(client_id, out);
}

static RatlsPluginEvents events = {2, on_open, on_data, on_close};

int RatlsPluginStart(const RatlsFrameworkAPI *a, const RatlsPluginEvents **events_out) {
  api = a;
  *events_out = &events;
  return 0;
}
`

func TestPluginFileCFixture(t *testing.T) {
	installPluginData(t)
	frameworkServices.net = &http.Client{Timeout: 10 * time.Second}
	t.Setenv("RATLS_TEST_MODE", "ops")
	pluginPath := buildCFixture(t, fileFixtureC, "filefixture")
	transport, err := loadAndStartPlugin(pluginPath, nil)
	if err != nil {
		t.Fatalf("load plugin: %v", err)
	}
	body := driveFixture(t, transport)
	var summary struct {
		Readback string          `json:"readback"`
		Seekread string          `json:"seekread"`
		Size     int64           `json:"size"`
		Listed   json.RawMessage `json:"listed"`
		Refused  int             `json:"refused"`
		After    json.RawMessage `json:"after"`
	}
	if err := json.Unmarshal([]byte(body), &summary); err != nil {
		t.Fatalf("fixture summary is not the expected JSON: %v (%s)", err, body)
	}
	if summary.Readback != "hello-file" || summary.Seekread != "file" || summary.Size != 10 || string(summary.Listed) != `["note.txt"]` || summary.Refused != 10 || string(summary.After) != `[]` {
		t.Fatalf("summary = %s", body)
	}
}

func TestPluginFileCFixtureUnconfigured(t *testing.T) {
	saved := frameworkServices.data
	frameworkServices.data = nil
	t.Cleanup(func() { frameworkServices.data = saved })
	frameworkServices.net = &http.Client{Timeout: 10 * time.Second}
	t.Setenv("RATLS_TEST_MODE", "probe")
	pluginPath := buildCFixture(t, fileFixtureC, "filefixture")
	transport, err := loadAndStartPlugin(pluginPath, nil)
	if err != nil {
		t.Fatalf("load plugin: %v", err)
	}
	body := driveFixture(t, transport)
	if !strings.Contains(body, "RATLS_HOST_PLUGIN_DATA_DIR") {
		t.Fatalf("probe body = %q, want the explicit not-configured refusal", body)
	}
}
