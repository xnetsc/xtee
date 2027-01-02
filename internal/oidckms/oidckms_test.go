package oidckms

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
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
	// algValue and algSet are what the rig's signing algorithm
	// source reports: the contract entry's value and its
	// presence. The rig starts with the entry set to
	// rsa_pkcs1_sha256 — the algorithm Segment 27 shipped
	// fixed, so the pre-Segment-48 tests keep exercising
	// exactly that chain — and the Segment 48 tests move the
	// fields before creating.
	algValue string
	algSet   bool
	algErr   error
	logs     []string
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
	rig.algValue, rig.algSet = "rsa_pkcs1_sha256", true
	rig.km = NewKeyManager(cfg, rig.issuer)
	rig.wireManager(rig.km)
	rig.verifier = &tokenVerifier{hosting: rig.hosting, issuerURL: cfg.IssuerURL, clientID: ClientID, subject: Subject}
	return rig
}

// wireManager sets a key manager's host-side functions from
// the rig: leadership, the signing algorithm source (reading
// the rig's fields, so a test can move the contract value
// between passes), and log capture.
func (r *testRig) wireManager(km *KeyManager) {
	km.IsLeader = func(context.Context) (bool, error) { return r.leader, nil }
	km.SigningAlgSource = func(context.Context) (string, bool, error) {
		return r.algValue, r.algSet, r.algErr
	}
	km.Logf = func(format string, args ...any) {
		r.logs = append(r.logs, fmt.Sprintf(format, args...))
	}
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
	rig.leader = true
	rig.km = NewKeyManager(rig.cfg, rig.issuer)
	rig.wireManager(rig.km)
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

	// Wrong key: a second cluster with its own key mints a
	// token the first cluster's JWKS does not carry.
	db2 := &fakeDB{}
	store2 := testStore(db2)
	iss2 := NewIssuer(rig.cfg, store2)
	iss2.Now = rig.issuer.Now
	if _, err := iss2.CreateKey(ctx, "rsa_pkcs1_sha256", ""); err != nil {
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

func TestRegistrationCompleteness(t *testing.T) {
	dir := t.TempDir()
	cfg := testConfig(filepath.Join(dir, "publish"))
	doc, err := RenderRegistration(cfg, KeyState{Exists: true, KID: "kid-1"},
		[]byte(`{"issuer":"x"}`), []byte(`{"keys":[]}`),
		[]byte("-----BEGIN CERTIFICATE REQUEST-----\nsample\n-----END CERTIFICATE REQUEST-----\n"), "test render")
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
		cfg.IssuerURL, ClientID, Subject,
		"sts:AssumeRole", "oidc:iss", "oidc:aud", "oidc:sub",
		"kms:CreateClientKey", "kms:CreateKey", "kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey",
		"sts:AssumeRoleWithWebIdentity",
		"the business plugin's own configuration",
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
		[]byte(`{"issuer":"x"}`), []byte(`{"keys":[]}`),
		[]byte("-----BEGIN CERTIFICATE REQUEST-----\nsample\n-----END CERTIFICATE REQUEST-----\n"), "test render")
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

// TestMaterialFollowsStateFreshly pins the output rules
// across the Segment 48 change: every read of the
// registration material — the startup print's and the
// registration endpoint's one source — is served from the
// standing state row at that moment, never from a cached
// copy (user ruling, 2026-12-17); what the row carries since
// Segment 48 is the document set generated with the key at
// its creation (user ruling, 2026-12-18), so freshness now
// means the served bytes are the standing row's, and a wipe
// plus a fresh creation replaces the old key's material
// everywhere, exactly as the live render did before.
func TestMaterialFollowsStateFreshly(t *testing.T) {
	dir := t.TempDir()
	publish := filepath.Join(dir, "publish")
	cfg := testConfig(publish)
	ctx := context.Background()
	leader := func(context.Context) (bool, error) { return true, nil }

	newSide := func() (*Issuer, *KeyManager) {
		iss := NewIssuer(cfg, testStore(&fakeDB{}))
		km := NewKeyManager(cfg, iss)
		km.IsLeader = leader
		km.Logf = func(string, ...any) {}
		return iss, km
	}
	kidOf := func(iss *Issuer) string {
		ks, err := iss.KeyState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return ks.KID
	}
	jwksFile := func() string {
		b, err := os.ReadFile(filepath.Join(publish, AliyunJWKSFile))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	iss1, km1 := newSide()
	doc, err := iss1.Registration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), "not created yet") {
		t.Fatal("a render before generation does not report the key as not created")
	}
	if err := km1.Step(ctx); err != nil {
		t.Fatal(err)
	}
	kid1 := kidOf(iss1)
	if kid1 == "" {
		t.Fatal("the leader pass created no key")
	}
	if _, err := iss1.PublishArtifacts(ctx); err != nil {
		t.Fatal(err)
	}
	doc, err = iss1.Registration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), kid1) || !strings.Contains(jwksFile(), kid1) {
		t.Fatal("after generation, the render or the published JWKS lacks the new kid")
	}

	// Wipe the state: a fresh side over an empty store and
	// the same publish directory. The first render reports
	// not created and names no old kid (nothing is cached);
	// generation creates a different key; after publication
	// the render and the files carry the new kid and the old
	// kid is gone from both.
	iss2, km2 := newSide()
	doc, err = iss2.Registration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), "not created yet") || strings.Contains(string(doc), kid1) {
		t.Fatal("after a state wipe, the render is not freshly from the empty state")
	}
	if err := km2.Step(ctx); err != nil {
		t.Fatal(err)
	}
	kid2 := kidOf(iss2)
	if kid2 == "" || kid2 == kid1 {
		t.Fatalf("after a state wipe, kid = %q, want a new key different from %q", kid2, kid1)
	}
	if _, err := iss2.PublishArtifacts(ctx); err != nil {
		t.Fatal(err)
	}
	doc, err = iss2.Registration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), kid2) || strings.Contains(string(doc), kid1) {
		t.Fatal("after regeneration, the render does not carry exactly the new kid")
	}
	if got := jwksFile(); !strings.Contains(got, kid2) || strings.Contains(got, kid1) {
		t.Fatal("after regeneration, the published JWKS does not carry exactly the new kid")
	}
	reg, err := os.ReadFile(filepath.Join(publish, AliyunRegistrationFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(reg), kid2) || strings.Contains(string(reg), kid1) {
		t.Fatal("after regeneration, the published registration file does not carry exactly the new kid")
	}
}
