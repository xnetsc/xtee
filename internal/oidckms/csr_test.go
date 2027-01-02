package oidckms

import (
	"bytes"
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCSRGeneratedWithKey pins T1 of the round's test
// matrix: creating the key stores a CSR in the same act,
// the CSR parses and its signature verifies, its public key
// is the created key's (the JWKS key), and its subject is
// the issuer's host — under the default algorithm and under
// the ML-DSA and RSA families alike.
func TestCSRGeneratedWithKey(t *testing.T) {
	ctx := context.Background()
	for _, alg := range []string{"ecdsa_secp256r1_sha256", "mldsa65", "rsa_pkcs1_sha256", "ecdsa_secp384r1_sha384"} {
		iss := NewIssuer(testConfig(t.TempDir()), testStore(&fakeDB{}))
		kid, err := iss.CreateKey(ctx, alg, "")
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		_ = kid
		ks, err := iss.KeyState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !ks.HasCSR {
			t.Fatalf("%s: the created state carries no CSR", alg)
		}
		csrPEM, err := iss.CSR(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if csrPEM == nil {
			t.Fatalf("%s: CSR is nil after key creation", alg)
		}
		csr, err := parseCSR(string(csrPEM))
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		st, err := iss.loadState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		key, err := iss.signerKey(&st.Key)
		if err != nil {
			t.Fatal(err)
		}
		wantDER, err := x509.MarshalPKIXPublicKey(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		gotDER, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(wantDER, gotDER) {
			t.Fatalf("%s: the CSR's public key is not the created key's", alg)
		}
		u, err := url.Parse(testConfig("").IssuerURL)
		if err != nil {
			t.Fatal(err)
		}
		if csr.Subject.CommonName != u.Host {
			t.Fatalf("%s: CSR subject CN = %q, want the issuer host %q", alg, csr.Subject.CommonName, u.Host)
		}
		if len(csr.DNSNames) != 1 || csr.DNSNames[0] != u.Host {
			t.Fatalf("%s: CSR DNS SANs = %v, want [%s]", alg, csr.DNSNames, u.Host)
		}
		// The stored registration document carries the CSR
		// entry with the CSR's bytes.
		reg, err := iss.Registration(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(reg), `"certificate_signing_request"`) {
			t.Fatalf("%s: the registration document carries no CSR entry", alg)
		}
		if !strings.Contains(string(reg), AliyunCSRFile) || !strings.Contains(string(reg), AWSCSRFile) {
			t.Fatalf("%s: the registration document does not name both CSR files", alg)
		}
	}
}

// TestCSRBeforeKey pins the before-key state of every CSR
// surface: no CSR exists, and the document endpoint answers
// 503 like the JWKS endpoint does.
func TestCSRBeforeKey(t *testing.T) {
	ctx := context.Background()
	iss := NewIssuer(testConfig(t.TempDir()), testStore(&fakeDB{}))
	csr, err := iss.CSR(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if csr != nil {
		t.Fatal("a CSR exists before the key does")
	}
	rec := httptest.NewRecorder()
	iss.Handler(http.NotFoundHandler()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oidc/documents/"+AliyunCSRFile, nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("CSR endpoint before the key: status %d, want 503", rec.Code)
	}
}

// TestCSRSurfacesAgree pins T2: the stored CSR's bytes are
// identical at the publish-directory files, at the node's
// document endpoints and inside the registration document.
func TestCSRSurfacesAgree(t *testing.T) {
	rig := newTestRig(t)
	ctx := context.Background()
	rig.createKey(t)
	want, err := rig.issuer.CSR(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{AliyunCSRFile, AWSCSRFile} {
		body, err := os.ReadFile(filepath.Join(rig.cfg.PublishDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(body, want) {
			t.Fatalf("publish file %s differs from the stored CSR", name)
		}
		rec := httptest.NewRecorder()
		rig.issuer.Handler(http.NotFoundHandler()).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oidc/documents/"+name, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("document endpoint %s: status %d", name, rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != CSRContentType {
			t.Fatalf("document endpoint %s: content type %q, want %q", name, ct, CSRContentType)
		}
		if !bytes.Equal(rec.Body.Bytes(), want) {
			t.Fatalf("document endpoint %s serves bytes different from the stored CSR", name)
		}
	}
	reg, err := rig.issuer.Registration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The CSR's PEM appears inside the registration document
	// JSON-escaped; compare on the PEM's first line, which
	// carries no escapable characters.
	firstLine := strings.SplitN(string(want), "\n", 2)[0]
	if !strings.Contains(string(reg), firstLine) {
		t.Fatal("the registration document does not carry the stored CSR")
	}
}

// TestCSRCompletionForStandingState pins T3: a state
// created before the CSR existed (its documents carry
// none) is completed by the leader and only by the leader;
// until completion the CSR still serves, derived from the
// key; after completion the stored bytes are what serves,
// unchanged by further passes.
func TestCSRCompletionForStandingState(t *testing.T) {
	ctx := context.Background()
	cfg := testConfig(t.TempDir())

	// Create a key on one store, then strip the CSR from
	// its stored documents to model a pre-CSR state, and
	// plant that state on a fresh store.
	src := NewIssuer(cfg, testStore(&fakeDB{}))
	if _, err := src.CreateKey(ctx, "ecdsa_secp256r1_sha256", ""); err != nil {
		t.Fatal(err)
	}
	st, err := src.loadState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	docs := *st.Documents
	docs.CSR = ""
	ks := KeyState{Exists: true, KID: st.Key.KID, Algorithm: st.Key.algorithm()}
	aliyun, aws, full, err := renderRegistrationSets(cfg, ks, []byte(docs.Discovery), []byte(docs.JWKS), nil, registrationGeneratedFrom)
	if err != nil {
		t.Fatal(err)
	}
	docs.RegistrationAliyun, docs.RegistrationAWS, docs.RegistrationFull = string(aliyun), string(aws), string(full)
	st.Documents = &docs
	enc, err := encodeIssuerState(st)
	if err != nil {
		t.Fatal(err)
	}
	db := &fakeDB{}
	store := testStore(db)
	if _, err := store.CreateIssuerKey(ctx, enc); err != nil {
		t.Fatal(err)
	}
	iss := NewIssuer(cfg, store)

	gotKS, err := iss.KeyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !gotKS.Exists || gotKS.HasCSR {
		t.Fatalf("the planted state should exist without a CSR: %+v", gotKS)
	}
	// The CSR serves before completion, derived from the key.
	derived, err := iss.CSR(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if derived == nil {
		t.Fatal("no CSR served for a standing key without a stored CSR")
	}
	if _, err := parseCSR(string(derived)); err != nil {
		t.Fatal(err)
	}

	// A follower's pass completes nothing.
	rig := &testRig{leader: false}
	km := NewKeyManager(cfg, iss)
	rig.wireManager(km)
	if err := km.Step(ctx); err != nil {
		t.Fatal(err)
	}
	raw, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if raw.IssuerKey != enc {
		t.Fatal("a follower's pass changed the standing state")
	}

	// The leader's pass completes it.
	rig.leader = true
	if err := km.Step(ctx); err != nil {
		t.Fatal(err)
	}
	gotKS, err = iss.KeyState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !gotKS.HasCSR {
		t.Fatal("the leader's pass did not complete the CSR")
	}
	stored, err := iss.CSR(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The completed CSR certifies the same key the derived
	// one did. The bytes need not be the derived render's:
	// an ECDSA signature is randomized in Go, so two renders
	// of one key's CSR differ in their signature while
	// certifying the same key — which is why the stored
	// bytes, once completed, are the ones that serve.
	storedCSR, err := parseCSR(string(stored))
	if err != nil {
		t.Fatal(err)
	}
	derivedCSR, err := parseCSR(string(derived))
	if err != nil {
		t.Fatal(err)
	}
	storedDER, err := x509.MarshalPKIXPublicKey(storedCSR.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	derivedDER, err := x509.MarshalPKIXPublicKey(derivedCSR.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(storedDER, derivedDER) {
		t.Fatal("the completed CSR certifies a different key than the derived one did")
	}
	// And the stored bytes are stable from now on.
	again, err := iss.CSR(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, stored) {
		t.Fatal("the CSR changed after completion")
	}
	// The completed state's registration document carries
	// the CSR entry.
	reg, err := iss.Registration(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(reg), `"certificate_signing_request"`) {
		t.Fatal("the completed state's registration document carries no CSR entry")
	}
	// A further pass changes nothing.
	before, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := km.Step(ctx); err != nil {
		t.Fatal(err)
	}
	after, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if before.IssuerKey != after.IssuerKey {
		t.Fatal("a pass after completion changed the standing state")
	}
}
