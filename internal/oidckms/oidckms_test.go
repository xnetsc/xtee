package oidckms

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testRig wires the host's side of the feature over a fake
// database: an issuer, its key manager, the fake hosting at
// the issuer address, and a cloud-side token verifier.
type testRig struct {
	cfg      *Config
	db       *fakeDB
	store    *Store
	issuer   *Issuer
	km       *KeyManager
	hosting  *fakeHosting
	verifier *tokenVerifier
	leader   bool
	now      time.Time
}

func newTestRig(t *testing.T) *testRig {
	t.Helper()
	dir := t.TempDir()
	rig := &testRig{now: time.Now(), leader: true}
	rig.hosting = newFakeHosting(t)
	cfg := testConfig(filepath.Join(dir, "publish"))
	cfg.IssuerURL = rig.hosting.srv.URL + "/oidc"
	rig.cfg = cfg
	rig.db = &fakeDB{}
	rig.store = testStore(rig.db)
	rig.issuer = NewIssuer(cfg, rig.store)
	rig.issuer.Now = func() time.Time { return rig.now }
	rig.km = NewKeyManager(cfg, rig.issuer)
	rig.km.IsLeader = func(context.Context) (bool, error) { return rig.leader, nil }
	rig.km.Logf = func(string, ...any) {}
	rig.verifier = &tokenVerifier{hosting: rig.hosting, issuerURL: cfg.IssuerURL, clientID: cfg.ClientID, subject: cfg.Subject}
	return rig
}

// createKey runs key-manager passes until the signing key
// stands, then publishes the artifacts to the fake hosting as
// the deployment would.
func (r *testRig) createKey(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if err := r.km.Step(ctx); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		ks, err := r.issuer.KeyState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if ks.Exists {
			if _, err := r.issuer.PublishArtifacts(ctx); err != nil {
				t.Fatal(err)
			}
			r.hosting.publishFromDir(t, r.cfg.PublishDir)
			return
		}
	}
	t.Fatal("the signing key was not created")
}

func mustKID(t *testing.T, rig *testRig) string {
	t.Helper()
	ks, err := rig.issuer.KeyState(context.Background())
	if err != nil || !ks.Exists {
		t.Fatalf("key state: %+v, %v", ks, err)
	}
	return ks.KID
}

func TestLeaderCreatesKeyFollowerDoesNot(t *testing.T) {
	rig := newTestRig(t)
	ctx := context.Background()
	rig.leader = false
	for i := 0; i < 3; i++ {
		if err := rig.km.Step(ctx); err != nil {
			t.Fatal(err)
		}
	}
	ks, err := rig.issuer.KeyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ks.Exists {
		t.Fatal("a follower created the issuer key")
	}
	rig.leader = true
	rig.createKey(t)
	kid := mustKID(t, rig)
	// A restart (a fresh manager over the same state) creates
	// nothing new: the key stands and is adopted as-is.
	rig.km = NewKeyManager(rig.cfg, rig.issuer)
	rig.km.IsLeader = func(context.Context) (bool, error) { return true, nil }
	rig.km.Logf = func(string, ...any) {}
	if err := rig.km.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if got := mustKID(t, rig); got != kid {
		t.Fatalf("after restart the key changed: %s -> %s", kid, got)
	}
}

func TestCrossNodeVerification(t *testing.T) {
	rig := newTestRig(t)
	ctx := context.Background()
	rig.createKey(t)

	// Node B: a separate issuer over the same cluster state.
	issuerB := NewIssuer(rig.cfg, rig.store)
	issuerB.Now = rig.issuer.Now
	discA, jwksA, err := rig.issuer.Documents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	discB, jwksB, err := issuerB.Documents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(discA, discB) || !bytes.Equal(jwksA, jwksB) {
		t.Fatal("two nodes render different issuer documents from the same state")
	}
	// Tokens minted on either node verify against the
	// published JWKS, judged by the holder-side verifier.
	for name, iss := range map[string]*Issuer{"A": rig.issuer, "B": issuerB} {
		tok, err := iss.Mint(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := rig.verifier.verify(tok); err != nil {
			t.Fatalf("token minted on node %s does not verify against the published JWKS: %v", name, err)
		}
	}
}

func TestTokenNegativeCases(t *testing.T) {
	rig := newTestRig(t)
	rig.createKey(t)
	ctx := context.Background()

	// Expired: mint with the issuer clock an hour back.
	rig.now = rig.now.Add(-time.Hour)
	expired, err := rig.issuer.Mint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rig.now = rig.now.Add(time.Hour)
	if err := rig.verifier.verify(expired); err == nil {
		t.Fatal("an expired token verified")
	}

	// Wrong audience: same key, a configuration naming another
	// client ID.
	other := *rig.cfg
	other.ClientID = "someone-else"
	issOther := NewIssuer(&other, rig.store)
	issOther.Now = rig.issuer.Now
	tokOtherAud, err := issOther.Mint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.verifier.verify(tokOtherAud); err == nil {
		t.Fatal("a token for another audience verified")
	}

	// Wrong key: a second cluster with its own key mints a
	// token the first cluster's JWKS does not carry.
	db2 := &fakeDB{}
	store2 := testStore(db2)
	iss2 := NewIssuer(rig.cfg, store2)
	iss2.Now = rig.issuer.Now
	if _, err := iss2.CreateInitialKey(ctx); err != nil {
		t.Fatal(err)
	}
	tokWrongKey, err := iss2.Mint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.verifier.verify(tokWrongKey); err == nil {
		t.Fatal("a token signed by an unpublished key verified")
	}
}

func TestRotationSequence(t *testing.T) {
	rig := newTestRig(t)
	rig.createKey(t)
	ctx := context.Background()
	oldKID := mustKID(t, rig)
	rig.cfg.RotateKey = true

	// Begin: the new key joins the JWKS; signing stays old.
	if err := rig.km.Step(ctx); err != nil {
		t.Fatal(err)
	}
	pending, err := rig.issuer.PendingKID(ctx)
	if err != nil || pending == "" {
		t.Fatalf("pending = %q, %v", pending, err)
	}
	if got := mustKID(t, rig); got != oldKID {
		t.Fatalf("signing switched to %s before publication", got)
	}
	if _, err := rig.issuer.PublishArtifacts(ctx); err != nil {
		t.Fatal(err)
	}
	_, jwks, err := rig.issuer.Documents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(jwks), pending) || !strings.Contains(string(jwks), oldKID) {
		t.Fatal("the enlarged JWKS does not carry both keys")
	}

	// Activation is refused while the published JWKS (still the
	// old one at the hosting) lacks the pending key.
	if err := rig.km.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if got := mustKID(t, rig); got != oldKID {
		t.Fatal("signing switched before the new key was live in the published JWKS")
	}

	// Publish the enlarged JWKS; activation follows, and new
	// tokens verify against the published set.
	rig.hosting.publishFromDir(t, rig.cfg.PublishDir)
	if err := rig.km.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if got := mustKID(t, rig); got != pending {
		t.Fatalf("signing key = %s, want the rotated %s", got, pending)
	}
	tok, err := rig.issuer.Mint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.verifier.verify(tok); err != nil {
		t.Fatalf("post-rotation token does not verify: %v", err)
	}

	// After the overlap, the old key retires and leaves the
	// JWKS. (The rotation directive is cleared first: leaving
	// it set would direct a further rotation, by design.)
	rig.cfg.RotateKey = false
	rig.now = rig.now.Add(tokenLifetime + retireMargin + time.Minute)
	if err := rig.km.Step(ctx); err != nil {
		t.Fatal(err)
	}
	_, jwks, err = rig.issuer.Documents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(jwks), oldKID) {
		t.Fatal("the retired key is still in the JWKS")
	}
	if !strings.Contains(string(jwks), pending) {
		t.Fatal("the current key left the JWKS")
	}
}

func TestRegistrationCompleteness(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(filepath.Join(dir, "publish"))
	doc, err := RenderRegistration(cfg, KeyState{Exists: true, KID: "kid-1"},
		[]byte(`{"issuer":"x"}`), []byte(`{"keys":[]}`), "test render")
	if err != nil {
		t.Fatal(err)
	}
	var top struct {
		Aliyun map[string]any `json:"aliyun"`
		AWS    map[string]any `json:"aws"`
	}
	if err := json.Unmarshal(doc, &top); err != nil {
		t.Fatal(err)
	}
	if top.Aliyun == nil || top.AWS == nil {
		t.Fatal("the registration document lacks a per-cloud section")
	}
	text := string(doc)

	// Fingerprints carry provenance, not values (user ruling,
	// 2026-12-17): the node holds no copy of the hosted
	// endpoint's TLS chain, so each set names the source (the
	// chain the issuer endpoint serves at registration time),
	// the selection method, and the reproduction commands
	// against the live endpoint; no fingerprint values and no
	// chain entries appear anywhere in the render.
	for _, cloud := range []map[string]any{top.Aliyun, top.AWS} {
		fps, _ := cloud["fingerprints"].(map[string]any)
		if fps == nil {
			t.Fatal("a registration set lacks its fingerprints section")
		}
		if _, ok := fps["values"]; ok {
			t.Fatal("the fingerprints section still carries values")
		}
		if _, ok := fps["chain_leaf_first"]; ok {
			t.Fatal("the fingerprints section still carries chain entries")
		}
		src, _ := fps["source"].(string)
		if !strings.Contains(src, "at registration time") || !strings.Contains(src, "holds no copy") {
			t.Fatalf("fingerprints source = %q, want the registration-time endpoint provenance", src)
		}
		repro, _ := fps["reproduce_with"].(string)
		if !strings.Contains(repro, "issuer.example.test") || !strings.Contains(repro, "openssl s_client") {
			t.Fatalf("fingerprints reproduce_with = %q, want openssl commands against the issuer host", repro)
		}
	}
	aliyunMethod, _ := top.Aliyun["fingerprints"].(map[string]any)["method"].(string)
	if !strings.Contains(aliyunMethod, "non-leaf") {
		t.Fatalf("aliyun fingerprints method = %q, want the non-leaf selection", aliyunMethod)
	}
	awsMethod, _ := top.AWS["fingerprints"].(map[string]any)["method"].(string)
	if !strings.Contains(awsMethod, "topmost") {
		t.Fatalf("aws fingerprints method = %q, want the topmost selection", awsMethod)
	}
	// Trust policies pin iss, aud and sub; both clouds' forms
	// and the whole follow-on flow are present.
	for _, want := range []string{
		cfg.IssuerURL, cfg.ClientID, cfg.Subject,
		"sts:AssumeRoleWithOIDC", "oidc:iss", "oidc:aud", "oidc:sub",
		"kms:CreateClientKey", "kms:CreateKey", "kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey",
		"sts:AssumeRoleWithWebIdentity",
		"RATLS_OIDC_PROVIDER_ARN", "RATLS_OIDC_ROLE_ARN",
		AliyunDiscoveryFile, AliyunJWKSFile, AWSDiscoveryFile, AWSJWKSFile,
		cfg.IssuerURL + "/.well-known/openid-configuration",
		cfg.IssuerURL + "/.well-known/jwks.json",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("registration information is missing %q", want)
		}
	}
	// The permission policy holds exactly the five actions of
	// the plugin's KMS work and no more.
	var aliyun struct {
		Role struct {
			PermissionPolicy struct {
				Fields struct {
					PolicyDocument struct {
						Statement []struct {
							Action []string `json:"Action"`
						} `json:"Statement"`
					} `json:"PolicyDocument"`
				} `json:"fields"`
			} `json:"permission_policy"`
		} `json:"role"`
	}
	raw, _ := json.Marshal(top.Aliyun)
	if err := json.Unmarshal(raw, &aliyun); err != nil {
		t.Fatal(err)
	}
	actions := aliyun.Role.PermissionPolicy.Fields.PolicyDocument.Statement[0].Action
	wantActions := []string{"kms:CreateClientKey", "kms:CreateKey", "kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"}
	if len(actions) != len(wantActions) {
		t.Fatalf("permission policy actions = %v, want exactly %v", actions, wantActions)
	}
	for i, a := range actions {
		if a != wantActions[i] {
			t.Fatalf("permission policy actions = %v, want exactly %v", actions, wantActions)
		}
	}
	// No secret material anywhere in the render.
	for _, bad := range []string{`"private_key"`, "AccessKeySecret", "client_key_password"} {
		if strings.Contains(text, bad) {
			t.Fatalf("registration information mentions %q", bad)
		}
	}
	// Deterministic: the same inputs render the same bytes.
	doc2, err := RenderRegistration(cfg, KeyState{Exists: true, KID: "kid-1"},
		[]byte(`{"issuer":"x"}`), []byte(`{"keys":[]}`), "test render")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(doc, doc2) {
		t.Fatal("the registration render is not deterministic")
	}
}

func TestThreeSurfaceByteIdentity(t *testing.T) {
	rig := newTestRig(t)
	ctx := context.Background()
	rig.createKey(t)

	// Surface 1: the endpoint's JSON, split into its sections.
	srv := httptest.NewServer(rig.issuer.Handler(http.NotFoundHandler()))
	defer srv.Close()
	prefix := "/oidc"
	resp, err := http.Get(srv.URL + prefix + registrationSuffix)
	if err != nil {
		t.Fatal(err)
	}
	var full struct {
		Aliyun json.RawMessage `json:"aliyun"`
		AWS    json.RawMessage `json:"aws"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&full); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	remarshal := func(raw json.RawMessage) []byte {
		var v registrationSet
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// Surface 2: the sections as printed (RegistrationSections
	// is what the startup print emits per cloud).
	aSec, wSec, err := rig.issuer.RegistrationSections(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(remarshal(full.Aliyun), aSec) || !bytes.Equal(remarshal(full.AWS), wSec) {
		t.Fatal("the endpoint's sections differ from the printed sections")
	}
	// Surface 3: the allowed files in the publish directory.
	aFile, err := os.ReadFile(filepath.Join(rig.cfg.PublishDir, AliyunRegistrationFile))
	if err != nil {
		t.Fatal(err)
	}
	wFile, err := os.ReadFile(filepath.Join(rig.cfg.PublishDir, AWSRegistrationFile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aFile, aSec) || !bytes.Equal(wFile, wSec) {
		t.Fatal("the registration files differ from the printed sections")
	}
	// The documents: endpoint bytes == file bytes == hosted
	// bytes.
	for _, tc := range []struct {
		endpoint string
		file     string
		hosted   string
	}{
		{prefix + documentsPrefix + AliyunDiscoveryFile, AliyunDiscoveryFile, "/oidc/.well-known/openid-configuration"},
		{prefix + documentsPrefix + AWSJWKSFile, AWSJWKSFile, "/oidc/.well-known/jwks.json"},
	} {
		resp, err := http.Get(srv.URL + tc.endpoint)
		if err != nil {
			t.Fatal(err)
		}
		ep, _ := readAll(resp)
		resp.Body.Close()
		fb, err := os.ReadFile(filepath.Join(rig.cfg.PublishDir, tc.file))
		if err != nil {
			t.Fatal(err)
		}
		hb := rig.hosting.get(t, tc.hosted)
		if !bytes.Equal(ep, fb) || !bytes.Equal(fb, hb) {
			t.Fatalf("%s: endpoint, file and hosted bytes differ", tc.file)
		}
	}
	// The two clouds' document copies are byte-identical to
	// each other (one issuer's documents under two names).
	d1, _ := os.ReadFile(filepath.Join(rig.cfg.PublishDir, AliyunDiscoveryFile))
	d2, _ := os.ReadFile(filepath.Join(rig.cfg.PublishDir, AWSDiscoveryFile))
	if !bytes.Equal(d1, d2) {
		t.Fatal("the per-cloud discovery copies differ")
	}
}

func readAll(resp *http.Response) ([]byte, error) {
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}
