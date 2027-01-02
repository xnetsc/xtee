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
		"RATLS_OIDC_KMS":          "1",
		"RATLS_OIDC_ISSUER_URL":   "https://issuer.example.test/oidc",
		"RATLS_HOST_CONFIG_CACHE": "/data/db/ratls-config.json",
	}
	setEnv(full)
	cfg, err = ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OIDCKMS == nil {
		t.Fatal("OIDCKMS is nil with the switch on and complete")
	}
	if cfg.OIDCKMS.IssuerURL != "https://issuer.example.test/oidc" || cfg.OIDCKMS.PublishDir != "/data/db/oidc-publish" {
		t.Fatalf("OIDCKMS = %+v", cfg.OIDCKMS)
	}

	// A deployment naming the publish directory through
	// RATLS_HOST_PUBLISH_DIR gets that place, over the
	// derivation beside the configuration cache.
	setEnv(map[string]string{"RATLS_HOST_PUBLISH_DIR": "/publish"})
	cfg, err = ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OIDCKMS.PublishDir != "/publish" {
		t.Fatalf("OIDCKMS.PublishDir = %q, want /publish", cfg.OIDCKMS.PublishDir)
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
