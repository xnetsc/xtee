package host

import (
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The generic HTTP callback's complete form, covered for its
// two shape requirements: arbitrary bytes and headers pass
// through unchanged in both directions, and a request may
// carry its own TLS trust roots, which is what makes an
// endpoint served by a private CA (a dedicated KMS instance
// endpoint) reachable at all. Without the root the same
// request fails at certificate verification, as it must.
//
// The Go-form half of this coverage lives in
// http_full_go_test.go; this file carries the shared TLS echo
// server and the C-form fixture.

// newTLSEchoServer is an HTTPS echo endpoint with a
// self-signed certificate: it returns the request body
// byte-for-byte and marks the response with a header.
func newTLSEchoServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-Fixture"); got != "full" {
			t.Errorf("echo server saw X-Fixture = %q, want full", got)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("echo server read body: %v", err)
		}
		w.Header().Set("X-Echo", "from-server")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	return srv, string(caPEM)
}

const httpFullFixtureC = `
#include "ratls_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const RatlsFrameworkAPI *fw;
static int answered;

static int b64val(int ch) {
	if (ch >= 'A' && ch <= 'Z') return ch - 'A';
	if (ch >= 'a' && ch <= 'z') return ch - 'a' + 26;
	if (ch >= '0' && ch <= '9') return ch - '0' + 52;
	if (ch == '+') return 62;
	if (ch == '/') return 63;
	return -1;
}
static unsigned char *b64_decode(const char *in, size_t *outlen) {
	size_t len = strlen(in);
	unsigned char *out = malloc(len * 3 / 4 + 3);
	size_t o = 0;
	for (size_t i = 0; i + 4 <= len; i += 4) {
		int v0 = b64val(in[i]), v1 = b64val(in[i+1]);
		int v2 = in[i+2] == '=' ? 0 : b64val(in[i+2]);
		int v3 = in[i+3] == '=' ? 0 : b64val(in[i+3]);
		if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) { free(out); return NULL; }
		out[o++] = (unsigned char)((v0 << 2) | (v1 >> 4));
		if (in[i+2] != '=') out[o++] = (unsigned char)(((v1 & 15) << 4) | (v2 >> 2));
		if (in[i+3] != '=') out[o++] = (unsigned char)(((v2 & 3) << 6) | v3);
	}
	*outlen = o;
	return out;
}

static char *json_get(const char *json, const char *key) {
	char pat[128];
	snprintf(pat, sizeof pat, "\"%s\"", key);
	const char *p = strstr(json, pat);
	if (!p) return NULL;
	p += strlen(pat);
	while (*p == ' ' || *p == ':') p++;
	if (*p != '"') return NULL;
	p++;
	size_t cap = 256, n = 0;
	char *out = malloc(cap);
	while (*p && *p != '"') {
		char ch = *p++;
		if (ch == '\\' && *p) {
			char e = *p++;
			switch (e) {
			case 'n': ch = '\n'; break;
			case 't': ch = '\t'; break;
			case 'r': ch = '\r'; break;
			default: ch = e; break;
			}
		}
		if (n + 1 >= cap) { cap *= 2; out = realloc(out, cap); }
		out[n++] = ch;
	}
	out[n] = 0;
	return out;
}

static void respond(uint64_t client_id, const char *body) {
	char resp[65536];
	int n = snprintf(resp, sizeof resp,
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\n\r\n%s",
		strlen(body), body);
	fw->client_send(client_id, resp, (size_t)n);
	fw->client_send(client_id, NULL, 0);
}

static int ev_open(uint64_t client_id) { (void)client_id; answered = 0; return 0; }

static int ev_data(uint64_t client_id, const void *data, size_t len) {
	(void)data;
	if (len != 0) return 0;
	if (answered) return 0;
	answered = 1;
	const char *url = getenv("RATLS_TEST_TLS_URL");
	const char *ca = getenv("RATLS_TEST_CA_PEM");
	unsigned char payload[4] = {0, 'x', 0, 'y'};
	char *result = NULL, *err = NULL;
	int rc1 = fw->http_request_full("POST", url, "{\"X-Fixture\":\"full\"}", payload, 4, NULL, NULL, NULL, &result, &err);
	if (result) fw->free_string(result);
	if (err) fw->free_string(err);
	result = NULL; err = NULL;
	int rc2 = fw->http_request_full("POST", url, "{\"X-Fixture\":\"full\"}", payload, 4, ca, NULL, NULL, &result, &err);
	if (rc2 != 0) {
		char body[1024];
		snprintf(body, sizeof body, "noca_rc=%d withca failed: %s", rc1, err ? err : "?");
		if (err) fw->free_string(err);
		respond(client_id, body);
		return 0;
	}
	const char *sp = strstr(result, "\"status\":");
	int status = sp ? atoi(sp + 9) : 0;
	char *b64 = json_get(result, "body_base64");
	char *echo = json_get(result, "X-Echo");
	fw->free_string(result);
	size_t dlen = 0;
	unsigned char *dec = b64 ? b64_decode(b64, &dlen) : NULL;
	int echo_ok = dec && dlen == 4 && memcmp(dec, payload, 4) == 0;
	char body[1024];
	snprintf(body, sizeof body, "noca_rc=%d status=%d echo_ok=%d hdr=%s",
		rc1, status, echo_ok, echo ? echo : "");
	free(b64); free(echo); free(dec);
	respond(client_id, body);
	return 0;
}

static int ev_close(uint64_t client_id) { (void)client_id; return 0; }

static RatlsPluginEvents events = {2, ev_open, ev_data, ev_close};

int RatlsPluginStart(const RatlsFrameworkAPI *api, const RatlsPluginEvents **events_out) {
	fw = api;
	*events_out = &events;
	return 0;
}
`

func TestHTTPRequestFullCFixture(t *testing.T) {
	srv, caPEM := newTLSEchoServer(t)
	frameworkServices.net = &http.Client{Timeout: 10 * time.Second}
	frameworkServices.db = nil
	t.Setenv("RATLS_TEST_TLS_URL", srv.URL)
	t.Setenv("RATLS_TEST_CA_PEM", caPEM)
	pluginPath := buildCFixture(t, httpFullFixtureC, "httpfullfixture")
	transport, err := loadAndStartPlugin(pluginPath, nil)
	if err != nil {
		t.Fatalf("load plugin: %v", err)
	}
	body := driveFixture(t, transport)
	if !strings.Contains(body, "noca_rc=1") {
		t.Fatalf("body = %q, want the no-trust-root call to fail (noca_rc=1)", body)
	}
	if !strings.Contains(body, "status=200") || !strings.Contains(body, "echo_ok=1") || !strings.Contains(body, "hdr=from-server") {
		t.Fatalf("body = %q, want status=200, echo_ok=1, hdr=from-server", body)
	}
}
