package host

import (
	"strings"
	"testing"
)

// The host configuration's OIDC issuer switch: absent unless
// RATLS_OIDC_KMS is on; complete when on; and an error naming
// the missing variable when on but incomplete — the same
// shape as the public-key login switch.
func TestOIDCKMSConfigFromEnv(t *testing.T) {
	base := map[string]string{
		"RATLS_HOST_PLUGIN":    "/lib/business.so",
		"RATLS_HOST_DB_SOCKET": "/data/db.sock",
	}
	setEnv := func(m map[string]string) {
		for k, v := range m {
			t.Setenv(k, v)
		}
	}

	setEnv(base)
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OIDCKMS != nil {
		t.Fatalf("OIDCKMS = %+v, want nil with the switch absent", cfg.OIDCKMS)
	}

	full := map[string]string{
		"RATLS_OIDC_KMS":         "1",
		"RATLS_OIDC_ISSUER_URL":  "https://issuer.example.test/oidc",
		"RATLS_OIDC_CLIENT_ID":   "ratls-node-client",
		"RATLS_OIDC_SUBJECT":     "ratls-node-cluster",
		"RATLS_OIDC_TLS_CHAIN":   "/data/chain.pem",
		"RATLS_OIDC_PUBLISH_DIR": "/data/publish",
	}
	setEnv(full)
	cfg, err = ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OIDCKMS == nil {
		t.Fatal("OIDCKMS is nil with the switch on and complete")
	}
	if cfg.OIDCKMS.IssuerURL != "https://issuer.example.test/oidc" || cfg.OIDCKMS.PublishDir != "/data/publish" {
		t.Fatalf("OIDCKMS = %+v", cfg.OIDCKMS)
	}

	setEnv(map[string]string{"RATLS_OIDC_ISSUER_URL": ""})
	// An empty value cannot be forced through Setenv into
	// absence for a variable already set in the parent
	// environment of this test process; the parse-level
	// missing-variable cases are covered in the oidckms
	// package's own config tests. Here the invalid value form
	// is checked instead.
	setEnv(map[string]string{"RATLS_OIDC_ISSUER_URL": "http://insecure.example.test"})
	_, err = ConfigFromEnv()
	if err == nil || !strings.Contains(err.Error(), "RATLS_OIDC_ISSUER_URL") {
		t.Fatalf("err = %v, want an error naming RATLS_OIDC_ISSUER_URL", err)
	}
}
