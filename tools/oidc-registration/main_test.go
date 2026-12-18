package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The tool renders the same document the node renders, from
// the same environment configuration, before any node boots:
// both clouds' sections present, the key reported as not
// created, the documents pending.
func TestRender(t *testing.T) {
	dir := t.TempDir()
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
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	chainPath := filepath.Join(dir, "chain.pem")
	if err := os.WriteFile(chainPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RATLS_OIDC_KMS", "1")
	t.Setenv("RATLS_OIDC_ISSUER_URL", "https://issuer.example.test/oidc")
	t.Setenv("RATLS_OIDC_CLIENT_ID", "ratls-node-client")
	t.Setenv("RATLS_OIDC_SUBJECT", "ratls-node-cluster")
	t.Setenv("RATLS_OIDC_TLS_CHAIN", chainPath)
	t.Setenv("RATLS_OIDC_PUBLISH_DIR", filepath.Join(dir, "publish"))

	doc, err := render()
	if err != nil {
		t.Fatal(err)
	}
	var top map[string]any
	if err := json.Unmarshal(doc, &top); err != nil {
		t.Fatal(err)
	}
	if top["aliyun"] == nil || top["aws"] == nil {
		t.Fatal("the rendered document lacks a per-cloud section")
	}
	text := string(doc)
	for _, want := range []string{"not created yet", "pending", "aliyun-openid-configuration.json", "aws-jwks.json"} {
		if !strings.Contains(text, want) {
			t.Fatalf("the rendered document is missing %q", want)
		}
	}
}

func TestRenderSwitchOff(t *testing.T) {
	t.Setenv("RATLS_OIDC_KMS", "0")
	if _, err := render(); err == nil {
		t.Fatal("render with the switch off was not refused")
	}
}
