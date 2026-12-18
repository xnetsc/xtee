package host

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The C-form fixture library for the JWT interface suite: the
// same business logic as the Go-form fixture (see
// jwt_suite_go_test.go), written against the C ABI. In chain
// mode it walks the whole plugin-side chain against the fake
// cloud — status, issue, issuer info from the suite; the STS
// exchange and the KMS calls through http_request, signed by
// the library itself with the credentials the exchange handed
// it (HMAC-SHA1 implemented in the fixture, as a real business
// library would with its own crypto). In probe mode it only
// asks the suite's status and tries to issue: the
// unconfigured node's refusal surface.
const jwtFixtureC = `
#include "ratls_plugin.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---- small SHA-1 / HMAC-SHA1 (the fixture's own crypto) ---- */
typedef struct { uint32_t h[5]; uint64_t len; unsigned char buf[64]; size_t n; } sha1_ctx;
static uint32_t rol32(uint32_t x, int b) { return (x << b) | (x >> (32 - b)); }
static void sha1_block(sha1_ctx *c, const unsigned char *p) {
	uint32_t w[80];
	for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4*i] << 24 | (uint32_t)p[4*i+1] << 16 | (uint32_t)p[4*i+2] << 8 | p[4*i+3];
	for (int i = 16; i < 80; i++) w[i] = rol32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
	uint32_t a = c->h[0], b = c->h[1], d = c->h[3], e = c->h[4], f, k, t;
	uint32_t cc = c->h[2];
	for (int i = 0; i < 80; i++) {
		if (i < 20) { f = (b & cc) | (~b & d); k = 0x5A827999; }
		else if (i < 40) { f = b ^ cc ^ d; k = 0x6ED9EBA1; }
		else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8F1BBCDC; }
		else { f = b ^ cc ^ d; k = 0xCA62C1D6; }
		t = rol32(a, 5) + f + e + k + w[i];
		e = d; d = cc; cc = rol32(b, 30); b = a; a = t;
	}
	c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e;
}
static void sha1_init(sha1_ctx *c) {
	c->h[0] = 0x67452301; c->h[1] = 0xEFCDAB89; c->h[2] = 0x98BADCFE; c->h[3] = 0x10325476; c->h[4] = 0xC3D2E1F0;
	c->len = 0; c->n = 0;
}
static void sha1_update(sha1_ctx *c, const unsigned char *p, size_t len) {
	c->len += len;
	while (len) {
		size_t take = 64 - c->n; if (take > len) take = len;
		memcpy(c->buf + c->n, p, take); c->n += take; p += take; len -= take;
		if (c->n == 64) { sha1_block(c, c->buf); c->n = 0; }
	}
}
static void sha1_final(sha1_ctx *c, unsigned char out[20]) {
	uint64_t bits = c->len * 8;
	unsigned char pad = 0x80;
	sha1_update(c, &pad, 1);
	pad = 0;
	while (c->n != 56) sha1_update(c, &pad, 1);
	unsigned char lb[8];
	for (int i = 0; i < 8; i++) lb[i] = (unsigned char)(bits >> (56 - 8*i));
	/* the length block goes through the block function directly:
	 * feed via a raw copy of the buffer state */
	memcpy(c->buf + 56, lb, 8);
	sha1_block(c, c->buf);
	for (int i = 0; i < 5; i++) {
		out[4*i] = (unsigned char)(c->h[i] >> 24); out[4*i+1] = (unsigned char)(c->h[i] >> 16);
		out[4*i+2] = (unsigned char)(c->h[i] >> 8); out[4*i+3] = (unsigned char)c->h[i];
	}
}
static void hmac_sha1(const unsigned char *key, size_t klen, const unsigned char *msg, size_t mlen, unsigned char out[20]) {
	unsigned char kopad[64], kipad[64], khash[20];
	if (klen > 64) { sha1_ctx c; sha1_init(&c); sha1_update(&c, key, klen); sha1_final(&c, khash); key = khash; klen = 20; }
	memset(kopad, 0x5c, 64); memset(kipad, 0x36, 64);
	for (size_t i = 0; i < klen; i++) { kopad[i] ^= key[i]; kipad[i] ^= key[i]; }
	sha1_ctx c; sha1_init(&c); sha1_update(&c, kipad, 64); sha1_update(&c, msg, mlen); sha1_final(&c, out);
	sha1_init(&c); sha1_update(&c, kopad, 64); sha1_update(&c, out, 20); sha1_final(&c, out);
}

/* ---- base64 ---- */
static const char b64tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static char *b64_encode(const unsigned char *in, size_t len) {
	char *out = malloc((len + 2) / 3 * 4 + 1);
	size_t o = 0;
	for (size_t i = 0; i < len; i += 3) {
		uint32_t v = (uint32_t)in[i] << 16;
		int rem = (int)(len - i);
		if (rem > 1) v |= (uint32_t)in[i+1] << 8;
		if (rem > 2) v |= in[i+2];
		out[o++] = b64tab[(v >> 18) & 63];
		out[o++] = b64tab[(v >> 12) & 63];
		out[o++] = rem > 1 ? b64tab[(v >> 6) & 63] : '=';
		out[o++] = rem > 2 ? b64tab[v & 63] : '=';
	}
	out[o] = 0;
	return out;
}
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
	for (size_t i = 0; i + 3 < len + 1 && i + 4 <= len; i += 4) {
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

/* ---- helpers ---- */
static char *xstrdup(const char *s) { size_t n = strlen(s); char *p = malloc(n + 1); memcpy(p, s, n + 1); return p; }

/* Extract a string field from a JSON object, unescaping the
 * common escapes. Returns a malloc'd string or NULL. */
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
			case 'u': ch = '?'; if (p[0] && p[1] && p[2] && p[3]) p += 4; break;
			default: ch = e; break;
			}
		}
		if (n + 1 >= cap) { cap *= 2; out = realloc(out, cap); }
		out[n++] = ch;
	}
	out[n] = 0;
	return out;
}

static char *percent_encode(const char *s) {
	static const char hexd[] = "0123456789ABCDEF";
	size_t len = strlen(s);
	char *out = malloc(len * 3 + 1);
	size_t o = 0;
	for (size_t i = 0; i < len; i++) {
		unsigned char ch = (unsigned char)s[i];
		if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
		    ch == '-' || ch == '_' || ch == '.' || ch == '~') {
			out[o++] = (char)ch;
		} else {
			out[o++] = '%'; out[o++] = hexd[ch >> 4]; out[o++] = hexd[ch & 15];
		}
	}
	out[o] = 0;
	return out;
}

static const RatlsFrameworkAPI *fw;
static int answered;

/* POST a form body through the framework's generic HTTP
 * callback; returns the cloud's response body (malloc'd) or
 * NULL on failure. */
static char *http_post_form(const char *url, const char *body) {
	char *result = NULL, *err = NULL;
	int rc = fw->http_request("POST", url, "{\"Content-Type\":\"application/x-www-form-urlencoded\"}", body, &result, &err);
	if (rc != 0) {
		if (err) fw->free_string(err);
		return NULL;
	}
	const char *sp = strstr(result, "\"status\":");
	int status = sp ? atoi(sp + 9) : 0;
	char *respbody = json_get(result, "body");
	fw->free_string(result);
	if (status != 200) {
		free(respbody);
		return NULL;
	}
	return respbody;
}

static int cmp_pair(const void *a, const void *b) {
	return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* One signed KMS call: builds the RPC form, signs it with the
 * STS secret (the fixture's own HMAC-SHA1), posts it, returns
 * the response body. extra holds action-specific key=value
 * pairs, already percent-encoded, NUL-separated with a double
 * NUL at the end ("" for none). */
static char *kms_call(const char *cloud, const char *ak, const char *sk, const char *stok,
                      const char *action, const char *extra) {
	char nonce[64], ts[32];
	snprintf(nonce, sizeof nonce, "fixture-%lld", (long long)fw->now_unix_nano());
	time_t secs = (time_t)(fw->now_unix_nano() / 1000000000LL);
	struct tm tmv;
	gmtime_r(&secs, &tmv);
	strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ", &tmv);

	const char *keys[16]; const char *vals[16]; int n = 0;
	keys[n] = "Action"; vals[n++] = action;
	keys[n] = "Version"; vals[n++] = "2016-01-20";
	keys[n] = "Format"; vals[n++] = "JSON";
	keys[n] = "AccessKeyId"; vals[n++] = ak;
	keys[n] = "SecurityToken"; vals[n++] = stok;
	keys[n] = "SignatureMethod"; vals[n++] = "HMAC-SHA1";
	keys[n] = "SignatureVersion"; vals[n++] = "1.0";
	keys[n] = "SignatureNonce"; vals[n++] = nonce;
	keys[n] = "Timestamp"; vals[n++] = ts;
	/* split extra pairs (key=value, NUL separated) */
	static char extrabuf[4096];
	snprintf(extrabuf, sizeof extrabuf, "%s", extra);
	char *save = NULL;
	for (char *tok = strtok_r(extrabuf, "\n", &save); tok && n < 16; tok = strtok_r(NULL, "\n", &save)) {
		char *eq = strchr(tok, '=');
		if (!eq) continue;
		*eq = 0;
		keys[n] = tok; vals[n++] = eq + 1;
	}
	char pairs[16][1024];
	const char *pairptrs[16];
	for (int i = 0; i < n; i++) {
		char *ek = percent_encode(keys[i]);
		char *ev = percent_encode(vals[i]);
		snprintf(pairs[i], sizeof pairs[i], "%s=%s", ek, ev);
		free(ek); free(ev);
		pairptrs[i] = pairs[i];
	}
	qsort(pairptrs, (size_t)n, sizeof(char *), cmp_pair);
	char canonical[8192]; canonical[0] = 0;
	for (int i = 0; i < n; i++) {
		if (i) strcat(canonical, "&");
		strcat(canonical, pairptrs[i]);
	}
	char *ec = percent_encode(canonical);
	char sts[16384];
	snprintf(sts, sizeof sts, "POST&%%2F&%s", ec);
	free(ec);
	unsigned char mac[20];
	char keybuf[256];
	snprintf(keybuf, sizeof keybuf, "%s&", sk);
	hmac_sha1((const unsigned char *)keybuf, strlen(keybuf), (const unsigned char *)sts, strlen(sts), mac);
	char *sig = b64_encode(mac, 20);
	char *esig = percent_encode(sig);
	char body[16384];
	snprintf(body, sizeof body, "%s&Signature=%s", canonical, esig);
	free(sig); free(esig);
	return http_post_form(cloud, body);
}

static void respond(uint64_t client_id, const char *body) {
	char resp[131072];
	int n = snprintf(resp, sizeof resp,
		"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %zu\r\n\r\n%s",
		strlen(body), body);
	fw->client_send(client_id, resp, (size_t)n);
	fw->client_send(client_id, NULL, 0);
}

static void run_probe(uint64_t client_id) {
	char *status = NULL, *err = NULL;
	if (fw->jwt_status(&status, &err) != 0) {
		respond(client_id, "ERROR: jwt_status failed");
		if (err) fw->free_string(err);
		return;
	}
	char *tok = NULL;
	char *ierr = NULL;
	int irc = fw->jwt_issue(NULL, NULL, &tok, &ierr);
	char body[8192];
	snprintf(body, sizeof body, "status=%s issue_rc=%d issue_err=%s",
		status, irc, ierr ? ierr : "");
	fw->free_string(status);
	if (tok) fw->free_string(tok);
	if (ierr) fw->free_string(ierr);
	respond(client_id, body);
}

static void run_chain(uint64_t client_id) {
	const char *cloud = getenv("RATLS_TEST_CLOUD_URL");
	const char *aap = getenv("RATLS_TEST_AAP");
	char *status = NULL, *err = NULL;
	if (fw->jwt_status(&status, &err) != 0) { respond(client_id, "ERROR: jwt_status"); return; }
	char *kid = json_get(status, "kid");
	char *issuer = json_get(status, "issuer");
	fw->free_string(status);
	if (!kid) { respond(client_id, "ERROR: status lacks fields"); return; }
	/* The handed-back ARNs are the fixture's own
	 * configuration, as they are any plugin's: the host
	 * never carries them. */
	const char *parn = getenv("RATLS_TEST_PROVIDER_ARN");
	const char *rarn = getenv("RATLS_TEST_ROLE_ARN");
	if (!parn || !rarn) { respond(client_id, "ERROR: fixture ARNs unconfigured"); return; }

	char *token = NULL;
	if (fw->jwt_issue("aliyun", NULL, &token, &err) != 0) { respond(client_id, "ERROR: jwt_issue"); return; }

	char *info = NULL;
	if (fw->jwt_issuer_info(&info, &err) != 0) { respond(client_id, "ERROR: jwt_issuer_info"); return; }
	if (!strstr(info, issuer)) { respond(client_id, "ERROR: issuer info mismatch"); return; }
	fw->free_string(info);

	/* STS exchange, the fixture's own form post. */
	char *ep = percent_encode(parn), *er = percent_encode(rarn);
	char form[8192];
	snprintf(form, sizeof form,
		"Action=AssumeRoleWithOIDC&Version=2015-04-01&Format=JSON&OIDCProviderArn=%s&RoleArn=%s&RoleSessionName=ratls-node&DurationSeconds=3600&OIDCToken=%s",
		ep, er, token);
	free(ep); free(er); fw->free_string(token);
	char *stsresp = http_post_form(cloud, form);
	if (!stsresp) { respond(client_id, "ERROR: STS exchange"); return; }
	char *ak = json_get(stsresp, "AccessKeyId");
	char *sk = json_get(stsresp, "AccessKeySecret");
	char *stok = json_get(stsresp, "SecurityToken");
	free(stsresp);
	if (!ak || !sk || !stok) { respond(client_id, "ERROR: STS creds"); return; }

	char *keyresp = kms_call(cloud, ak, sk, stok, "CreateKey", "");
	if (!keyresp) { respond(client_id, "ERROR: CreateKey"); return; }
	char *keyid = json_get(keyresp, "KeyId");
	free(keyresp);
	if (!keyid) { respond(client_id, "ERROR: KeyId"); return; }

	char extra[1024];
	snprintf(extra, sizeof extra, "AapName=%s\nPassword=Fixture-pass-123", aap);
	char *ckresp = kms_call(cloud, ak, sk, stok, "CreateClientKey", extra);
	if (!ckresp) { respond(client_id, "ERROR: CreateClientKey"); return; }
	char *ckid = json_get(ckresp, "ClientKeyId");
	free(ckresp);
	if (!ckid) { respond(client_id, "ERROR: ClientKeyId"); return; }

	const char *plain = "hello-fixture";
	char *b64plain = b64_encode((const unsigned char *)plain, strlen(plain));
	snprintf(extra, sizeof extra, "KeyId=%s\nPlaintext=%s", keyid, b64plain);
	free(b64plain);
	char *encresp = kms_call(cloud, ak, sk, stok, "Encrypt", extra);
	if (!encresp) { respond(client_id, "ERROR: Encrypt"); return; }
	char *blob = json_get(encresp, "CiphertextBlob");
	free(encresp);
	if (!blob) { respond(client_id, "ERROR: CiphertextBlob"); return; }

	snprintf(extra, sizeof extra, "CiphertextBlob=%s", blob);
	free(blob);
	char *decresp = kms_call(cloud, ak, sk, stok, "Decrypt", extra);
	if (!decresp) { respond(client_id, "ERROR: Decrypt"); return; }
	char *b64back = json_get(decresp, "Plaintext");
	free(decresp);
	if (!b64back) { respond(client_id, "ERROR: Plaintext"); return; }
	size_t backlen = 0;
	unsigned char *back = b64_decode(b64back, &backlen);
	free(b64back);
	if (!back || backlen != strlen(plain) || memcmp(back, plain, backlen) != 0) {
		respond(client_id, "ERROR: round trip mismatch");
		return;
	}
	char body[8192];
	snprintf(body, sizeof body, "{\"kid\":\"%s\",\"key_id\":\"%s\",\"client_key_id\":\"%s\",\"roundtrip\":\"ok\"}", kid, keyid, ckid);
	respond(client_id, body);
}

static int ev_open(uint64_t client_id) {
	(void)client_id;
	answered = 0;
	return 0;
}

static int ev_data(uint64_t client_id, const void *data, size_t len) {
	(void)data;
	if (len != 0) return 0;
	if (answered) return 0;
	answered = 1;
	const char *mode = getenv("RATLS_TEST_MODE");
	if (mode && strcmp(mode, "probe") == 0) run_probe(client_id);
	else run_chain(client_id);
	return 0;
}

static int ev_close(uint64_t client_id) {
	(void)client_id;
	return 0;
}

static RatlsPluginEvents events = {2, ev_open, ev_data, ev_close};

int RatlsPluginStart(const RatlsFrameworkAPI *api, const RatlsPluginEvents **events_out) {
	fw = api;
	*events_out = &events;
	return 0;
}
`

func buildCFixture(t *testing.T, srcText, name string) string {
	t.Helper()
	if _, err := exec.LookPath("gcc"); err != nil {
		t.Skip("gcc not available")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, name+".c")
	if err := os.WriteFile(src, []byte(srcText), 0o644); err != nil {
		t.Fatal(err)
	}
	pluginPath := filepath.Join(dir, name+".so")
	pluginapiDir, err := filepath.Abs("../../pluginapi")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("gcc", "-shared", "-fPIC", "-I"+pluginapiDir, "-o", pluginPath, src)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gcc: %v\n%s", err, out)
	}
	return pluginPath
}

func TestJWTSuiteCFixtureChain(t *testing.T) {
	setup := setupJWT(t)
	t.Setenv("RATLS_TEST_MODE", "chain")
	pluginPath := buildCFixture(t, jwtFixtureC, "jwtfixture")
	transport, err := loadAndStartPlugin(pluginPath, nil)
	if err != nil {
		t.Fatalf("load plugin: %v", err)
	}
	body := driveFixture(t, transport)
	var summary struct {
		KID         string `json:"kid"`
		KeyID       string `json:"key_id"`
		ClientKeyID string `json:"client_key_id"`
		Roundtrip   string `json:"roundtrip"`
	}
	if err := json.Unmarshal([]byte(body), &summary); err != nil {
		t.Fatalf("fixture summary is not the expected JSON: %v (%s)", err, body)
	}
	if summary.Roundtrip != "ok" || summary.KeyID != "key-fixture-1" || summary.ClientKeyID != "ck-fixture-1" || summary.KID == "" {
		t.Fatalf("summary = %+v", summary)
	}
	ex, ck, cc, enc, dec := setup.cloud.counts()
	if ex != 1 || ck != 1 || cc != 1 || enc != 1 || dec != 1 {
		t.Fatalf("cloud counts = %d/%d/%d/%d/%d, want 1 each", ex, ck, cc, enc, dec)
	}
}

func TestJWTSuiteCFixtureUnconfigured(t *testing.T) {
	frameworkServices.jwt = nil
	t.Setenv("RATLS_TEST_MODE", "probe")
	pluginPath := buildCFixture(t, jwtFixtureC, "jwtfixture")
	transport, err := loadAndStartPlugin(pluginPath, nil)
	if err != nil {
		t.Fatalf("load plugin: %v", err)
	}
	body := driveFixture(t, transport)
	if !strings.Contains(body, `"configured":false`) {
		t.Fatalf("probe body = %q, want configured:false in the status JSON", body)
	}
	if !strings.Contains(body, "issue_rc=1") || !strings.Contains(body, "not configured") {
		t.Fatalf("probe body = %q, want the explicit not-configured refusal", body)
	}
}
