// Command oidc-fixture-plugin is the real-cloud variant of the
// JWT interface suite's fixture business library (the fake-cloud
// originals live in internal/host's jwt_suite tests). It is a
// test tool for the Segment 27 real-cloud closing run, not a
// product plugin: it walks the whole plugin-side chain against
// the real Alibaba Cloud endpoints, doing its own cloud work
// with the two capabilities the framework gives it — tokens
// from the JWT interface suite, and the generic HTTP callback
// for the cloud calls themselves. The host signs; the plugin
// does everything else.
//
// Differences from the fake-cloud fixture, each forced by the
// real run's shape:
//
//   - STS and KMS are two different real endpoints, so the
//     plugin reads them from two variables (RATLS_TEST_STS_URL,
//     RATLS_TEST_KMS_URL) instead of one fake-cloud base URL.
//   - The CreateClientKey step is not walked: it exists only
//     on a dedicated KMS instance, and this run's scope (user
//     ruling, 2026-12-17) keeps that leg at the fake-cloud
//     verification level. CreateKey, Encrypt and Decrypt run
//     against the default (non-instance) KMS.
//   - The STS form carries the RPC common parameter
//     Timestamp: the real STS endpoint refuses the exchange
//     without it (MissingTimestamp, measured in this run on
//     2026-12-17); the fake cloud did not require it.
//
// The walk answers the first completed client request with a
// JSON summary carrying the cloud-assigned evidence of each
// step (request ids, credential expiration, the created key's
// id and ARN); a failure answers with the step's name and the
// cloud's own error body.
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
	body, err := chain(e.api)
	if err != nil {
		body = "ERROR: " + err.Error()
	}
	resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	if err := e.api.ClientSend(clientID, []byte(resp)); err != nil {
		return err
	}
	return e.api.ClientSend(clientID, nil)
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
	stsURL := os.Getenv("RATLS_TEST_STS_URL")
	kmsURL := os.Getenv("RATLS_TEST_KMS_URL")
	if stsURL == "" || kmsURL == "" {
		return "", fmt.Errorf("RATLS_TEST_STS_URL / RATLS_TEST_KMS_URL not set")
	}
	// The registration's handed-back ARNs are this plugin's
	// own configuration (the host never carries them: it only
	// signs). The harness supplies them as the operator
	// supplies them to any plugin: in its environment.
	providerARN := os.Getenv("RATLS_TEST_PROVIDER_ARN")
	roleARN := os.Getenv("RATLS_TEST_ROLE_ARN")
	if providerARN == "" || roleARN == "" {
		return "", fmt.Errorf("RATLS_TEST_PROVIDER_ARN / RATLS_TEST_ROLE_ARN not set: the provider and role ARNs from the RAM registration are the plugin's own configuration")
	}

	post := func(base string, form url.Values) (map[string]any, error) {
		res, err := api.HTTPRequest("POST", base, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(form.Encode()))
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
		"Timestamp":       {time.Unix(0, api.NowUnixNano()).UTC().Format("2006-01-02T15:04:05Z")},
		"OIDCProviderArn": {providerARN},
		"RoleArn":         {roleARN},
		"RoleSessionName": {"ratls-node"},
		"DurationSeconds": {"3600"},
		"OIDCToken":       {token},
	}
	stsResp, err := post(stsURL, stsForm)
	if err != nil {
		return "", fmt.Errorf("STS exchange: %w", err)
	}
	creds, ok := stsResp["Credentials"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("STS exchange: response carries no Credentials: %s", stsResp)
	}
	ak, _ := creds["AccessKeyId"].(string)
	sk, _ := creds["AccessKeySecret"].(string)
	stok, _ := creds["SecurityToken"].(string)
	if ak == "" || sk == "" || stok == "" {
		return "", fmt.Errorf("STS exchange: incomplete credentials: %s", creds)
	}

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
		return post(kmsURL, form)
	}

	keyResp, err := kms("CreateKey", nil)
	if err != nil {
		return "", fmt.Errorf("CreateKey: %w", err)
	}
	md, ok := keyResp["KeyMetadata"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("CreateKey: response carries no KeyMetadata: %v", keyResp)
	}
	keyID, _ := md["KeyId"].(string)
	keyARN, _ := md["Arn"].(string)
	if keyID == "" {
		return "", fmt.Errorf("CreateKey: KeyMetadata carries no KeyId: %v", md)
	}
	plain := "hello-fixture"
	encResp, err := kms("Encrypt", map[string]string{"KeyId": keyID, "Plaintext": base64.StdEncoding.EncodeToString([]byte(plain))})
	if err != nil {
		return "", fmt.Errorf("Encrypt: %w", err)
	}
	blob, _ := encResp["CiphertextBlob"].(string)
	if blob == "" {
		return "", fmt.Errorf("Encrypt: response carries no CiphertextBlob: %v", encResp)
	}
	decResp, err := kms("Decrypt", map[string]string{"CiphertextBlob": blob})
	if err != nil {
		return "", fmt.Errorf("Decrypt: %w", err)
	}
	back, err := base64.StdEncoding.DecodeString(fmt.Sprint(decResp["Plaintext"]))
	if err != nil {
		return "", err
	}
	if string(back) != plain {
		return "", fmt.Errorf("round trip mismatch: %q", back)
	}
	out, _ := json.Marshal(map[string]string{
		"kid":                  st.KID,
		"issuer":               st.Issuer,
		"sts_request_id":       fmt.Sprint(stsResp["RequestId"]),
		"credentials_expire":   fmt.Sprint(creds["Expiration"]),
		"key_id":               keyID,
		"key_arn":              keyARN,
		"createkey_request_id": fmt.Sprint(keyResp["RequestId"]),
		"encrypt_request_id":   fmt.Sprint(encResp["RequestId"]),
		"decrypt_request_id":   fmt.Sprint(decResp["RequestId"]),
		"roundtrip":            "ok",
	})
	return string(out), nil
}

func start(api pluginapi.Framework) (pluginapi.Events, error) {
	return fixtureEvents{api: api}, nil
}

var RatlsPluginStart pluginapi.StartFunc = start

func main() {}
