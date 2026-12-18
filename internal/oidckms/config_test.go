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
		"RATLS_OIDC_KMS":        "1",
		"RATLS_OIDC_ISSUER_URL": "https://issuer.example.test/oidc",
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
	if cfg.IssuerURL != "https://issuer.example.test/oidc" {
		t.Fatalf("cfg = %+v", cfg)
	}
	// The client ID and subject are the node's fixed values,
	// not configuration.
	if ClientID != "ratls-node-client" || Subject != "ratls-node-cluster" {
		t.Fatalf("fixed values = %q / %q", ClientID, Subject)
	}
}

func TestConfigMissingRequired(t *testing.T) {
	for _, drop := range []string{
		"RATLS_OIDC_ISSUER_URL",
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
