package host

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/oidckms"
)

// This file is the fake cloud and fake state the JWT suite's
// fixture tests run against: a one-column model of the
// oidc_kms_state table behind the appgw.DBClient interface, a
// static hosting for the issuer documents, and a fake Alibaba
// Cloud whose STS verifies tokens against the published JWKS
// (as RAM does) and whose KMS verifies the RPC signature of
// every call (as KMS does). The fixture plugins walk the whole
// plugin-side chain against it: token from the suite, exchange
// and KMS calls through the generic HTTP callback.

type jwtFakeDB struct {
	mu        sync.Mutex
	hasRow    bool
	issuerKey string
}

func (f *jwtFakeDB) Execute(_ context.Context, sql string, params ...any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case strings.HasPrefix(sql, "CREATE TABLE"):
		return nil
	case strings.HasPrefix(sql, "INSERT OR IGNORE"):
		f.hasRow = true
		return nil
	case strings.Contains(sql, "SET issuer_key = ?") && strings.Contains(sql, "issuer_key = ''"):
		if f.issuerKey == "" {
			f.issuerKey = params[0].(string)
		}
		return nil
	case strings.Contains(sql, "SET issuer_key = ?"):
		f.issuerKey = params[0].(string)
		return nil
	default:
		return fmt.Errorf("jwtFakeDB: unexpected SQL: %s", sql)
	}
}

func (f *jwtFakeDB) ExecuteMany(_ context.Context, _ [][]any) error {
	return fmt.Errorf("jwtFakeDB: unexpected ExecuteMany")
}

func (f *jwtFakeDB) Query(_ context.Context, sql string, _ ...any) ([]string, [][]any, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.HasPrefix(sql, "SELECT issuer_key FROM") {
		return nil, nil, fmt.Errorf("jwtFakeDB: unexpected SQL: %s", sql)
	}
	if !f.hasRow {
		return []string{"issuer_key"}, nil, nil
	}
	return []string{"issuer_key"}, [][]any{{f.issuerKey}}, nil
}

// jwtHosting is the static hosting at the issuer address.
type jwtHosting struct {
	mu    sync.Mutex
	files map[string][]byte
	srv   *httptest.Server
}

func newJWTHosting(t *testing.T) *jwtHosting {
	h := &jwtHosting{files: map[string][]byte{}}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		body, ok := h.files[r.URL.Path]
		h.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *jwtHosting) publish(t *testing.T, dir string) {
	t.Helper()
	for name, path := range map[string]string{
		oidckms.AliyunDiscoveryFile: "/oidc/.well-known/openid-configuration",
		oidckms.AliyunJWKSFile:      "/oidc/.well-known/jwks.json",
	} {
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		h.mu.Lock()
		h.files[path] = body
		h.mu.Unlock()
	}
}

func (h *jwtHosting) get(path string) ([]byte, error) {
	resp, err := http.Get(h.srv.URL + path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", path, resp.Status)
	}
	var buf bytes.Buffer
	_, err = buf.ReadFrom(resp.Body)
	return buf.Bytes(), err
}

// jwtFakeCloud is the fake Alibaba Cloud: STS + KMS on one
// server, routed by the Action form field.
type jwtFakeCloud struct {
	hosting   *jwtHosting
	issuerURL string
	clientID  string
	subject   string

	mu           sync.Mutex
	exchanges    int
	createKey    int
	createClient int
	encrypts     int
	decrypts     int
	creds        map[string]string
	seq          int

	srv *httptest.Server
}

func newJWTFakeCloud(t *testing.T, hosting *jwtHosting, cfg *oidckms.Config) *jwtFakeCloud {
	c := &jwtFakeCloud{hosting: hosting, issuerURL: cfg.IssuerURL, clientID: cfg.ClientID, subject: cfg.Subject, creds: map[string]string{}}
	c.srv = httptest.NewServer(http.HandlerFunc(c.handle))
	t.Cleanup(c.srv.Close)
	return c
}

func (c *jwtFakeCloud) counts() (exchanges, createKey, createClient, encrypts, decrypts int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.exchanges, c.createKey, c.createClient, c.encrypts, c.decrypts
}

func jwtCloudFail(w http.ResponseWriter, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"Code": code, "Message": msg})
}

func (c *jwtFakeCloud) handle(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		jwtCloudFail(w, "BadRequest", err.Error())
		return
	}
	switch r.Form.Get("Action") {
	case "AssumeRoleWithOIDC":
		c.handleSTS(w, r)
	case "CreateKey", "CreateClientKey", "Encrypt", "Decrypt":
		c.handleKMS(w, r)
	default:
		jwtCloudFail(w, "InvalidAction", "unknown action "+r.Form.Get("Action"))
	}
}

func (c *jwtFakeCloud) verifyToken(token string) error {
	discBody, err := c.hosting.get("/oidc/.well-known/openid-configuration")
	if err != nil {
		return err
	}
	var disc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(discBody, &disc); err != nil {
		return err
	}
	if disc.Issuer != c.issuerURL {
		return fmt.Errorf("discovery issuer %q is not the registered %q", disc.Issuer, c.issuerURL)
	}
	jwksURL, err := url.Parse(disc.JWKSURI)
	if err != nil {
		return err
	}
	jwksBody, err := c.hosting.get(jwksURL.Path)
	if err != nil {
		return err
	}
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwksBody, &jwks); err != nil {
		return err
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return fmt.Errorf("malformed token")
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return err
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return err
	}
	var nB, eB []byte
	for _, k := range jwks.Keys {
		if k.Kid == header.Kid {
			nB, _ = base64.RawURLEncoding.DecodeString(k.N)
			eB, _ = base64.RawURLEncoding.DecodeString(k.E)
		}
	}
	if nB == nil {
		return fmt.Errorf("kid %q not in the published JWKS", header.Kid)
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nB), E: int(new(big.Int).SetBytes(eB).Int64())}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return fmt.Errorf("signature does not verify: %w", err)
	}
	claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return err
	}
	var claims struct {
		Iss string `json:"iss"`
		Aud string `json:"aud"`
		Sub string `json:"sub"`
		Exp int64  `json:"exp"`
	}
	if err := json.Unmarshal(claimsRaw, &claims); err != nil {
		return err
	}
	if claims.Iss != c.issuerURL || claims.Aud != c.clientID || claims.Sub != c.subject {
		return fmt.Errorf("claims %+v do not match the registration", claims)
	}
	if claims.Exp <= time.Now().Unix() {
		return fmt.Errorf("token expired")
	}
	return nil
}

func (c *jwtFakeCloud) handleSTS(w http.ResponseWriter, r *http.Request) {
	if err := c.verifyToken(r.Form.Get("OIDCToken")); err != nil {
		jwtCloudFail(w, "InvalidOIDCToken", err.Error())
		return
	}
	c.mu.Lock()
	c.exchanges++
	c.seq++
	ak := fmt.Sprintf("STS.fake-%d", c.seq)
	sk := fmt.Sprintf("fake-secret-%d", c.seq)
	c.creds[ak] = sk
	c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"Credentials": map[string]string{
			"AccessKeyId":     ak,
			"AccessKeySecret": sk,
			"SecurityToken":   "fake-token-" + ak,
			"Expiration":      time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		},
	})
}

// rpcSignature recomputes the Alibaba RPC v1 signature, the
// same computation the fixture plugins perform.
func rpcSignature(form url.Values, secret string) string {
	keys := make([]string, 0, len(form))
	for k := range form {
		if k != "Signature" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var pairs []string
	for _, k := range keys {
		pairs = append(pairs, percentEncode(k)+"="+percentEncode(form.Get(k)))
	}
	canonical := strings.Join(pairs, "&")
	stringToSign := "POST&" + percentEncode("/") + "&" + percentEncode(canonical)
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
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

func (c *jwtFakeCloud) handleKMS(w http.ResponseWriter, r *http.Request) {
	ak := r.Form.Get("AccessKeyId")
	c.mu.Lock()
	sk, ok := c.creds[ak]
	c.mu.Unlock()
	if !ok {
		jwtCloudFail(w, "InvalidAccessKeyId", "unknown access key")
		return
	}
	if r.Form.Get("Signature") != rpcSignature(r.Form, sk) {
		jwtCloudFail(w, "SignatureDoesNotMatch", "the request signature does not match")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.Form.Get("Action") {
	case "CreateKey":
		c.mu.Lock()
		c.createKey++
		c.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"KeyMetadata": map[string]string{"KeyId": "key-fixture-1", "Arn": "acs:kms:cn-hangzhou:123456789012:key/key-fixture-1"},
		})
	case "CreateClientKey":
		if r.Form.Get("AapName") == "" || r.Form.Get("Password") == "" {
			jwtCloudFail(w, "InvalidParameter", "AapName and Password are required")
			return
		}
		c.mu.Lock()
		c.createClient++
		c.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ClientKeyId":    "ck-fixture-1",
			"PrivateKeyData": "fixture-private-key-data",
		})
	case "Encrypt":
		plain, err := base64.StdEncoding.DecodeString(r.Form.Get("Plaintext"))
		if err != nil || r.Form.Get("KeyId") == "" {
			jwtCloudFail(w, "InvalidParameter", "KeyId and base64 Plaintext are required")
			return
		}
		c.mu.Lock()
		c.encrypts++
		c.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"CiphertextBlob": base64.StdEncoding.EncodeToString(fakeSeal(r.Form.Get("KeyId"), plain)),
		})
	case "Decrypt":
		blob, err := base64.StdEncoding.DecodeString(r.Form.Get("CiphertextBlob"))
		if err != nil {
			jwtCloudFail(w, "InvalidParameter", "base64 CiphertextBlob is required")
			return
		}
		keyID, plain, err := fakeUnseal(blob)
		if err != nil {
			jwtCloudFail(w, "InvalidCiphertext", err.Error())
			return
		}
		c.mu.Lock()
		c.decrypts++
		c.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"KeyId":     keyID,
			"Plaintext": base64.StdEncoding.EncodeToString(plain),
		})
	}
}

func fakeSeal(keyID string, plain []byte) []byte {
	out := append([]byte(keyID+":"), xorWithKeystream(keyID, plain)...)
	return out
}

func fakeUnseal(blob []byte) (string, []byte, error) {
	i := bytes.IndexByte(blob, ':')
	if i < 0 {
		return "", nil, fmt.Errorf("the blob does not name a key")
	}
	keyID := string(blob[:i])
	return keyID, xorWithKeystream(keyID, blob[i+1:]), nil
}

func xorWithKeystream(keyID string, data []byte) []byte {
	out := make([]byte, len(data))
	for off := 0; off < len(data); off += 32 {
		block := sha256.Sum256([]byte(fmt.Sprintf("%s/%d", keyID, off/32)))
		for j := 0; j < 32 && off+j < len(data); j++ {
			out[off+j] = data[off+j] ^ block[j]
		}
	}
	return out
}

// jwtTestSetup assembles the host side of the feature for the
// fixture tests: configuration, TLS chain (one self-signed
// certificate), store over the fake DB, issuer with its key
// created (the leader's act, done directly), artifacts
// published to the fake hosting, and the suite installed in
// the framework services.
type jwtTestSetup struct {
	cfg     *oidckms.Config
	issuer  *oidckms.Issuer
	hosting *jwtHosting
	cloud   *jwtFakeCloud
}

func setupJWT(t *testing.T) *jwtTestSetup {
	t.Helper()
	dir := t.TempDir()
	hosting := newJWTHosting(t)
	cfg := &oidckms.Config{
		IssuerURL:    hosting.srv.URL + "/oidc",
		ClientID:     "ratls-node-client",
		Subject:      "ratls-node-cluster",
		ProviderARN:  "acs:ram::123456789012:oidc-provider/ratls-node",
		RoleARN:      "acs:ram::123456789012:role/ratls-node-kms",
		TLSChainFile: writeSelfSignedChain(t, dir),
		PublishDir:   filepath.Join(dir, "publish"),
	}
	store := &oidckms.Store{DB: &jwtFakeDB{}}
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	chain, err := oidckms.LoadTLSChain(cfg.TLSChainFile)
	if err != nil {
		t.Fatal(err)
	}
	issuer := oidckms.NewIssuer(cfg, store, chain)
	if _, err := issuer.CreateInitialKey(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := issuer.PublishArtifacts(context.Background()); err != nil {
		t.Fatal(err)
	}
	hosting.publish(t, cfg.PublishDir)
	cloud := newJWTFakeCloud(t, hosting, cfg)
	frameworkServices.jwt = oidckms.NewService(cfg, issuer)
	frameworkServices.net = &http.Client{Timeout: 10 * time.Second}
	frameworkServices.db = nil
	t.Cleanup(func() { frameworkServices.jwt = nil })
	t.Setenv("RATLS_TEST_CLOUD_URL", cloud.srv.URL)
	t.Setenv("RATLS_TEST_AAP", "fixture-aap")
	return &jwtTestSetup{cfg: cfg, issuer: issuer, hosting: hosting, cloud: cloud}
}

func writeSelfSignedChain(t *testing.T, dir string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "issuer.example.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "chain.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}
