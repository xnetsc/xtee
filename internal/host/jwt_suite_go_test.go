//go:build !race

package host

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The Go-form fixture plugin for the JWT interface suite: a
// business library that does its own cloud work with the two
// capabilities the framework gives it — tokens from the JWT
// suite, and the generic HTTP callback for the cloud calls
// themselves. It walks the whole plugin-side chain against
// the fake cloud: status, issue, issuer info, the STS
// exchange, CreateKey, CreateClientKey, and an encrypt /
// decrypt round trip, signing the KMS calls itself with the
// credentials the exchange handed it. The host signs; the
// plugin does everything else. In probe mode it only asks the
// suite's status and tries to issue, which is the
// unconfigured node's explicit refusal surface.
const jwtFixtureMain = `
package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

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
	switch os.Getenv("RATLS_TEST_MODE") {
	case "probe":
		body, err = probe(e.api)
	case "tlsfull":
		body, err = tlsFull(e.api)
	case "mtls":
		body, err = mtlsFull(e.api)
	default:
		body, err = chain(e.api)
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

// tlsFull exercises the generic HTTP callback's complete
// form against an endpoint served by a private (self-signed)
// CA: without the trust root the request must fail at
// certificate verification; with the CA's PEM carried on the
// request it must succeed, with arbitrary bytes and headers
// passing through unchanged.
func tlsFull(api pluginapi.Framework) (string, error) {
	url := os.Getenv("RATLS_TEST_TLS_URL")
	ca := os.Getenv("RATLS_TEST_CA_PEM")
	payload := []byte{0, 'x', 0, 'y'}
	_, nocaErr := api.HTTPRequestFull("POST", url, map[string]string{"X-Fixture": "full"}, payload, nil, nil, nil)
	res, err := api.HTTPRequestFull("POST", url, map[string]string{"X-Fixture": "full"}, payload, []byte(ca), nil, nil)
	if err != nil {
		return "", fmt.Errorf("with trust root: %w", err)
	}
	echoOK := len(res.Body) == len(payload)
	for i := range payload {
		if echoOK && res.Body[i] != payload[i] {
			echoOK = false
		}
	}
	return fmt.Sprintf("noca_failed=%v status=%d echo_ok=%v hdr=%s", nocaErr != nil, res.Status, echoOK, res.Headers["X-Echo"]), nil
}

// mtlsFull exercises the per-request client certificate
// against an endpoint that requires one: with only the trust
// root the handshake is refused; with the client certificate
// and key carried on the request it succeeds.
func mtlsFull(api pluginapi.Framework) (string, error) {
	url := os.Getenv("RATLS_TEST_MTLS_URL")
	ca := os.Getenv("RATLS_TEST_CA_PEM")
	cert := os.Getenv("RATLS_TEST_CLIENT_CERT_PEM")
	key := os.Getenv("RATLS_TEST_CLIENT_KEY_PEM")
	_, nocertErr := api.HTTPRequestFull("GET", url, nil, nil, []byte(ca), nil, nil)
	res, err := api.HTTPRequestFull("GET", url, nil, nil, []byte(ca), []byte(cert), []byte(key))
	if err != nil {
		return "", fmt.Errorf("with client certificate: %w", err)
	}
	return fmt.Sprintf("nocert_failed=%v status=%d body=%s", nocertErr != nil, res.Status, res.Body), nil
}

func probe(api pluginapi.Framework) (string, error) {
	st, err := api.JWTStatus()
	if err != nil {
		return "", err
	}
	_, issueErr := api.JWTIssue("", "")
	return fmt.Sprintf("configured=%v ready=%v issue_err=%v", st.Configured, st.Ready, issueErr), nil
}

func percentEncode(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func chain(api pluginapi.Framework) (string, error) {
	st, err := api.JWTStatus()
	if err != nil {
		return "", err
	}
	if !st.Configured || !st.Ready {
		return "", fmt.Errorf("suite not ready: %+v", st)
	}
	token, err := api.JWTIssue("aliyun", "")
	if err != nil {
		return "", err
	}
	info, err := api.JWTIssuerInfo()
	if err != nil {
		return "", err
	}
	if !strings.Contains(string(info), st.Issuer) {
		return "", fmt.Errorf("issuer info does not name the issuer")
	}
	cloud := os.Getenv("RATLS_TEST_CLOUD_URL")

	post := func(form url.Values) (map[string]any, error) {
		res, err := api.HTTPRequest("POST", cloud, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(form.Encode()))
		if err != nil {
			return nil, err
		}
		if res.Status != 200 {
			return nil, fmt.Errorf("cloud answered %d: %s", res.Status, res.Body)
		}
		var out map[string]any
		if err := json.Unmarshal(res.Body, &out); err != nil {
			return nil, err
		}
		return out, nil
	}

	stsForm := url.Values{
		"Action":          {"AssumeRoleWithOIDC"},
		"Version":         {"2015-04-01"},
		"Format":          {"JSON"},
		"OIDCProviderArn": {os.Getenv("RATLS_TEST_PROVIDER_ARN")},
		"RoleArn":         {os.Getenv("RATLS_TEST_ROLE_ARN")},
		"RoleSessionName": {"ratls-node"},
		"DurationSeconds": {"3600"},
		"OIDCToken":       {token},
	}
	stsResp, err := post(stsForm)
	if err != nil {
		return "", fmt.Errorf("STS exchange: %w", err)
	}
	creds := stsResp["Credentials"].(map[string]any)
	ak, sk, stok := creds["AccessKeyId"].(string), creds["AccessKeySecret"].(string), creds["SecurityToken"].(string)

	nonceSeq := 0
	kms := func(action string, params map[string]string) (map[string]any, error) {
		nonceSeq++
		form := url.Values{
			"Action":           {action},
			"Version":          {"2016-01-20"},
			"Format":           {"JSON"},
			"AccessKeyId":      {ak},
			"SecurityToken":    {stok},
			"SignatureMethod":  {"HMAC-SHA1"},
			"SignatureVersion": {"1.0"},
			"SignatureNonce":   {fmt.Sprintf("fixture-%d-%d", api.NowUnixNano(), nonceSeq)},
			"Timestamp":        {time.Unix(0, api.NowUnixNano()).UTC().Format("2006-01-02T15:04:05Z")},
		}
		for k, v := range params {
			form.Set(k, v)
		}
		keys := make([]string, 0, len(form))
		for k := range form {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var pairs []string
		for _, k := range keys {
			pairs = append(pairs, percentEncode(k)+"="+percentEncode(form.Get(k)))
		}
		canonical := strings.Join(pairs, "&")
		stringToSign := "POST&" + percentEncode("/") + "&" + percentEncode(canonical)
		mac := hmac.New(sha1.New, []byte(sk+"&"))
		mac.Write([]byte(stringToSign))
		form.Set("Signature", base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		return post(form)
	}

	keyResp, err := kms("CreateKey", nil)
	if err != nil {
		return "", fmt.Errorf("CreateKey: %w", err)
	}
	keyID := keyResp["KeyMetadata"].(map[string]any)["KeyId"].(string)
	ckResp, err := kms("CreateClientKey", map[string]string{"AapName": os.Getenv("RATLS_TEST_AAP"), "Password": "Fixture-pass-123"})
	if err != nil {
		return "", fmt.Errorf("CreateClientKey: %w", err)
	}
	plain := "hello-fixture"
	encResp, err := kms("Encrypt", map[string]string{"KeyId": keyID, "Plaintext": base64.StdEncoding.EncodeToString([]byte(plain))})
	if err != nil {
		return "", fmt.Errorf("Encrypt: %w", err)
	}
	decResp, err := kms("Decrypt", map[string]string{"CiphertextBlob": encResp["CiphertextBlob"].(string)})
	if err != nil {
		return "", fmt.Errorf("Decrypt: %w", err)
	}
	back, err := base64.StdEncoding.DecodeString(decResp["Plaintext"].(string))
	if err != nil {
		return "", err
	}
	if string(back) != plain {
		return "", fmt.Errorf("round trip mismatch: %q", back)
	}
	out, _ := json.Marshal(map[string]string{
		"kid": st.KID, "key_id": keyID, "client_key_id": ckResp["ClientKeyId"].(string), "roundtrip": "ok",
	})
	return string(out), nil
}

func start(api pluginapi.Framework) (pluginapi.Events, error) {
	return fixtureEvents{api: api}, nil
}

var RatlsPluginStart pluginapi.StartFunc = start

func main() {}
`

func driveFixture(t *testing.T, transport http.RoundTripper) string {
	t.Helper()
	client := &http.Client{Timeout: 15 * time.Second, Transport: transport}
	resp, err := client.Get("http://business/run")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestJWTSuiteGoFixtureChain(t *testing.T) {
	setup := setupJWT(t)
	t.Setenv("RATLS_TEST_MODE", "chain")
	path := buildPluginProject(t, contractDir(t), jwtFixtureMain)
	transport, err := loadAndStartGoPlugin(path)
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

func TestJWTSuiteGoFixtureUnconfigured(t *testing.T) {
	frameworkServices.jwt = nil
	frameworkServices.net = &http.Client{Timeout: 10 * time.Second}
	t.Setenv("RATLS_TEST_MODE", "probe")
	path := buildPluginProject(t, contractDir(t), jwtFixtureMain)
	transport, err := loadAndStartGoPlugin(path)
	if err != nil {
		t.Fatalf("load plugin: %v", err)
	}
	body := driveFixture(t, transport)
	if !strings.Contains(body, "configured=false") {
		t.Fatalf("probe body = %q, want configured=false", body)
	}
	if !strings.Contains(body, "not configured") {
		t.Fatalf("probe body = %q, want the explicit not-configured refusal", body)
	}
}
