package oidckms

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// The JWT interface suite, exercised as a plugin exercises it:
// status, issuance, issuer information. Verification is not
// part of the suite (the host has no verify entry; holders of
// the JWKS verify themselves), so the token's soundness is
// judged here by decoding it and by the holder-side verifier
// in oidckms_test.go.
func TestServiceSuite(t *testing.T) {
	rig := newTestRig(t)
	rig.createKey(t)
	ctx := context.Background()
	svc := NewService(rig.cfg, rig.issuer)

	st, err := svc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Configured || !st.Ready || st.Cloud != "aliyun" || st.KID != mustKID(t, rig) {
		t.Fatalf("status = %+v", st)
	}
	if st.ProviderARN != rig.cfg.ProviderARN || st.RoleARN != rig.cfg.RoleARN {
		t.Fatalf("status does not surface the registered ARNs: %+v", st)
	}

	// Issue for both clouds and the default audience; the
	// token decodes to the registered claims and verifies
	// under the published JWKS (holder-side).
	for _, cloud := range []string{"", "aliyun", "aws"} {
		tok, err := svc.Issue(ctx, cloud, "")
		if err != nil {
			t.Fatalf("issue(%q): %v", cloud, err)
		}
		parts := strings.Split(tok, ".")
		if len(parts) != 3 {
			t.Fatalf("token has %d parts", len(parts))
		}
		claimsRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		var claims struct {
			Iss string `json:"iss"`
			Aud string `json:"aud"`
			Sub string `json:"sub"`
		}
		if err := json.Unmarshal(claimsRaw, &claims); err != nil {
			t.Fatal(err)
		}
		if claims.Iss != rig.cfg.IssuerURL || claims.Aud != rig.cfg.ClientID || claims.Sub != rig.cfg.Subject {
			t.Fatalf("claims = %+v", claims)
		}
		if err := rig.verifier.verify(tok); err != nil {
			t.Fatalf("issued token does not verify holder-side: %v", err)
		}
	}
	// Refusals: an unknown cloud, an unregistered audience.
	if _, err := svc.Issue(ctx, "gcp", ""); err == nil {
		t.Fatal("issue for an unknown cloud was not refused")
	}
	if _, err := svc.Issue(ctx, "", "someone-else"); err == nil || !strings.Contains(err.Error(), "registered") {
		t.Fatalf("issue for an unregistered audience: %v", err)
	}

	// Issuer info is the registration render itself.
	info, err := svc.IssuerInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	full, err := rig.issuer.Registration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(info, full) {
		t.Fatal("issuer info differs from the registration render")
	}
}

func TestServiceBeforeKeyExists(t *testing.T) {
	rig := newTestRig(t)
	ctx := context.Background()
	svc := NewService(rig.cfg, rig.issuer)
	st, err := svc.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Ready {
		t.Fatalf("status before the key exists = %+v", st)
	}
	if _, err := svc.Issue(ctx, "", ""); err == nil {
		t.Fatal("issue before the key exists was not refused")
	}
	// Issuer information already renders: registration starts
	// before the first key, with the key reported as pending.
	if _, err := svc.IssuerInfo(ctx); err != nil {
		t.Fatal(err)
	}
}
