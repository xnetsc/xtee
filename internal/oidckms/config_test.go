package oidckms

import (
	"strings"
	"testing"
)

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func fullEnv() map[string]string {
	return map[string]string{
		"RATLS_OIDC_KMS":         "1",
		"RATLS_OIDC_ISSUER_URL":  "https://issuer.example.test/oidc",
		"RATLS_OIDC_CLIENT_ID":   "ratls-node-client",
		"RATLS_OIDC_SUBJECT":     "ratls-node-cluster",
		"RATLS_OIDC_TLS_CHAIN":   "/data/chain.pem",
		"RATLS_OIDC_PUBLISH_DIR": "/data/publish",
	}
}

func TestConfigSwitchOff(t *testing.T) {
	for _, env := range []map[string]string{
		{},
		{"RATLS_OIDC_KMS": "0"},
		{"RATLS_OIDC_KMS": "false"},
	} {
		cfg, err := parseConfig(envOf(env))
		if err != nil || cfg != nil {
			t.Fatalf("env %v: cfg=%v err=%v, want absent feature", env, cfg, err)
		}
	}
}

func TestConfigComplete(t *testing.T) {
	cfg, err := parseConfig(envOf(fullEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IssuerURL != "https://issuer.example.test/oidc" || cfg.ClientID != "ratls-node-client" ||
		cfg.Subject != "ratls-node-cluster" || cfg.PublishDir != "/data/publish" {
		t.Fatalf("cfg = %+v", cfg)
	}
	// The feedback ARNs are optional: the node runs without
	// them and surfaces them once configured.
	if cfg.ProviderARN != "" || cfg.RoleARN != "" {
		t.Fatalf("feedback ARNs should default empty: %+v", cfg)
	}
}

func TestConfigMissingRequired(t *testing.T) {
	for _, drop := range []string{
		"RATLS_OIDC_ISSUER_URL", "RATLS_OIDC_CLIENT_ID", "RATLS_OIDC_SUBJECT",
		"RATLS_OIDC_TLS_CHAIN", "RATLS_OIDC_PUBLISH_DIR",
	} {
		env := fullEnv()
		delete(env, drop)
		_, err := parseConfig(envOf(env))
		if err == nil || !strings.Contains(err.Error(), drop) {
			t.Fatalf("dropping %s: err = %v, want an error naming the variable", drop, err)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(map[string]string)
	}{
		{"http issuer", func(m map[string]string) { m["RATLS_OIDC_ISSUER_URL"] = "http://issuer.example.test/oidc" }},
		{"issuer with port", func(m map[string]string) { m["RATLS_OIDC_ISSUER_URL"] = "https://issuer.example.test:8443/oidc" }},
		{"issuer with query", func(m map[string]string) { m["RATLS_OIDC_ISSUER_URL"] = "https://issuer.example.test/oidc?x=1" }},
		{"client id leading special", func(m map[string]string) { m["RATLS_OIDC_CLIENT_ID"] = "-lead" }},
		{"client id bad char", func(m map[string]string) { m["RATLS_OIDC_CLIENT_ID"] = "has space" }},
		{"subject with space", func(m map[string]string) { m["RATLS_OIDC_SUBJECT"] = "two words" }},
		{"bad switch value", func(m map[string]string) { m["RATLS_OIDC_KMS"] = "yes" }},
	}
	for _, tc := range cases {
		env := fullEnv()
		tc.mutate(env)
		if _, err := parseConfig(envOf(env)); err == nil {
			t.Fatalf("%s: no error", tc.name)
		}
	}
}
