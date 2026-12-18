package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// The tool renders the same document the node renders, from
// the same environment configuration, before any node boots:
// both clouds' sections present, the key reported as not
// created, the documents pending.
func TestRender(t *testing.T) {
	t.Setenv("RATLS_OIDC_KMS", "1")
	t.Setenv("RATLS_OIDC_ISSUER_URL", "https://issuer.example.test/oidc")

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
