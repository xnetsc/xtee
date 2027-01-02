package oidckms

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/ratls"
)

// The certificate write-back of the 2027-01-02 rulings: a
// certificate placed on one node is written back into the
// replicated issuer state by the node that finds it, so
// every node serves it from the state; a certificate that
// does not certify the standing key is never written; and
// a new key's creation — the first creation, or the
// re-creation the contract's certificate-version marker
// drives — carries no certificate, the deletion being part
// of the creation act itself.

type certRig struct {
	rootKey  *ecdsa.PrivateKey
	rootCert *x509.Certificate
	rootPEM  []byte
}

func newCertRig(t *testing.T) *certRig {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1001),
		Subject:               pkix.Name{CommonName: "leg rig root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &certRig{rootKey: key, rootCert: cert,
		rootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// sign renders the CA-issued bundle (issued certificate,
// then the root) for a stored CSR.
func (r *certRig) sign(t *testing.T, csrPEM string) []byte {
	return r.signSerial(t, csrPEM, 2002)
}

// signSerial is sign under a caller-chosen serial, so a
// test can render a renewal: the same CSR signed again
// under a different serial, a different certificate for
// the same key from the same root.
func (r *certRig) signSerial(t *testing.T, csrPEM string, serial int64) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		t.Fatal("the stored CSR does not decode")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               csr.Subject,
		DNSNames:              csr.DNSNames,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, r.rootCert, csr.PublicKey, r.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return append(out, r.rootPEM...)
}

func standingState(t *testing.T, db *fakeDB) *issuerState {
	t.Helper()
	raw, err := testStore(db).Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if raw.IssuerKey == "" {
		t.Fatal("no issuer state stands")
	}
	st, err := decodeIssuerState(raw.IssuerKey)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func placeBundle(t *testing.T, dir string, bundle []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, IssuerCertFile), bundle, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPlacedCertificatePropagatesAndSyncs(t *testing.T) {
	ctx := context.Background()
	rig := newCertRig(t)
	db := &fakeDB{}
	dir1, dir2 := t.TempDir(), t.TempDir()
	iss1 := NewIssuer(testConfig(dir1), testStore(db))
	if _, err := iss1.CreateKey(ctx, "ecdsa_secp256r1_sha256", ""); err != nil {
		t.Fatal(err)
	}
	st := standingState(t, db)
	bundle := rig.sign(t, st.Documents.CSR)
	placeBundle(t, dir1, bundle)

	// The discovering node need not lead: the write-back
	// runs on the node that finds the certificate.
	mgr := NewKeyManager(testConfig(dir1), iss1)
	mgr.IsLeader = func(context.Context) (bool, error) { return false, nil }
	if err := mgr.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if got := standingState(t, db).IssuedCert; got != string(bundle) {
		t.Fatalf("the state does not carry the placed bundle after the pass:\n%q", got)
	}

	// A second node over the same store, with no file of
	// its own, serves the bundle from the state: the sync.
	iss2 := NewIssuer(testConfig(dir2), testStore(db))
	chain, ok, err := iss2.IssuedCert(ctx)
	if err != nil || !ok {
		t.Fatalf("the second node serves no certificate: ok=%v err=%v", ok, err)
	}
	placed, err := ratls.ParseCertificateBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if ratls.CertificateFingerprint(chain[0]) != ratls.CertificateFingerprint(placed[0]) {
		t.Fatal("the second node serves a different certificate than the placed one")
	}

	// The first node serves the state's copy even with
	// its local file gone: the placement was the intake,
	// the state is the standing source.
	if err := os.Remove(filepath.Join(dir1, IssuerCertFile)); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := iss1.IssuedCert(ctx); err != nil || !ok {
		t.Fatalf("the first node lost the certificate with its file: ok=%v err=%v", ok, err)
	}
}

func TestForeignPlacedCertificateIsNeverWritten(t *testing.T) {
	ctx := context.Background()
	rig := newCertRig(t)
	db := &fakeDB{}
	dir1, dir2 := t.TempDir(), t.TempDir()
	iss1 := NewIssuer(testConfig(dir1), testStore(db))
	if _, err := iss1.CreateKey(ctx, "ecdsa_secp256r1_sha256", ""); err != nil {
		t.Fatal(err)
	}
	// A bundle certifying a different key.
	otherDB := &fakeDB{}
	other := NewIssuer(testConfig(t.TempDir()), testStore(otherDB))
	if _, err := other.CreateKey(ctx, "ecdsa_secp256r1_sha256", ""); err != nil {
		t.Fatal(err)
	}
	foreign := rig.sign(t, standingState(t, otherDB).Documents.CSR)
	placeBundle(t, dir1, foreign)

	outcome, _, err := iss1.PropagatePlacedCert(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if outcome != PlacedCertForeign {
		t.Fatalf("outcome = %v, want the foreign refusal", outcome)
	}
	if got := standingState(t, db).IssuedCert; got != "" {
		t.Fatalf("a foreign certificate entered the state: %q", got)
	}
	iss2 := NewIssuer(testConfig(dir2), testStore(db))
	if _, ok, err := iss2.IssuedCert(ctx); err != nil || ok {
		t.Fatalf("the second node serves the foreign certificate: ok=%v err=%v", ok, err)
	}
}

// The alternation (rulings of 2027-01-02 19:52 to
// 19:58): a renewal placed while the old certificate
// serves lands in the candidate slot and displaces
// nothing; the serving read is unchanged until the
// switch act moves the candidate in and deletes the old
// bundle from the state in the same act.
func TestCertificateAlternationOverlapAndSwitch(t *testing.T) {
	ctx := context.Background()
	rig := newCertRig(t)
	db := &fakeDB{}
	dir1, dir2 := t.TempDir(), t.TempDir()
	iss1 := NewIssuer(testConfig(dir1), testStore(db))
	if _, err := iss1.CreateKey(ctx, "ecdsa_secp256r1_sha256", ""); err != nil {
		t.Fatal(err)
	}
	st := standingState(t, db)
	bundleA := rig.sign(t, st.Documents.CSR)
	placeBundle(t, dir1, bundleA)
	if outcome, _, err := iss1.PropagatePlacedCert(ctx); err != nil || outcome != PlacedCertWritten {
		t.Fatalf("the first placement: outcome=%v err=%v", outcome, err)
	}

	// The renewal: the same CSR signed again under a
	// different serial — a different certificate for the
	// same key.
	bundleB := rig.signSerial(t, st.Documents.CSR, 3003)
	placeBundle(t, dir1, bundleB)
	outcome, fpB, err := iss1.PropagatePlacedCert(ctx)
	if err != nil || outcome != PlacedCertCandidate {
		t.Fatalf("the renewal placement: outcome=%v err=%v", outcome, err)
	}
	st = standingState(t, db)
	if st.IssuedCert != string(bundleA) {
		t.Fatal("the renewal displaced the serving certificate")
	}
	if st.CandidateCert != string(bundleB) {
		t.Fatal("the renewal does not stand as the candidate")
	}
	// The serving read still returns the old bundle; the
	// candidate read returns the new one, on a node with
	// no file of its own as well.
	iss2 := NewIssuer(testConfig(dir2), testStore(db))
	serving, ok, err := iss2.IssuedCert(ctx)
	if err != nil || !ok {
		t.Fatalf("the serving read: ok=%v err=%v", ok, err)
	}
	if got := string(mustBundlePEM(t, serving)); got != string(bundleA) {
		t.Fatal("the serving read changed under the overlap")
	}
	cand, ok, err := iss2.CandidateCert(ctx)
	if err != nil || !ok {
		t.Fatalf("the candidate read: ok=%v err=%v", ok, err)
	}
	if ratls.CertificateFingerprint(cand[0]) != fpB {
		t.Fatal("the candidate read returns a different certificate than the placed renewal")
	}

	// A repeated pass mid-alternation changes nothing:
	// the states are distinguishable and a check landing
	// during the overlap restarts and duplicates nothing
	// (ruling, 2027-01-02 20:00).
	before, err := testStore(db).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if outcome, _, err := iss1.PropagatePlacedCert(ctx); err != nil || outcome != PlacedCertCarried {
		t.Fatalf("the mid-alternation pass: outcome=%v err=%v", outcome, err)
	}
	after, err := testStore(db).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if before.IssuerKey != after.IssuerKey {
		t.Fatal("the mid-alternation pass rewrote the state")
	}

	// The switch act: the candidate becomes the serving
	// certificate and the old bundle is deleted from the
	// state in the same act.
	switched, err := iss1.SwitchToCandidate(ctx)
	if err != nil || !switched {
		t.Fatalf("the switch: %v %v", switched, err)
	}
	st = standingState(t, db)
	if st.IssuedCert != string(bundleB) || st.CandidateCert != "" {
		t.Fatal("after the switch the state does not hold exactly the new certificate")
	}
}

// The scoping of the version check (ruling, 2027-01-02
// 20:01): only the leader checks creation and version
// state. A follower's pass creates nothing and never
// consults the version source; it takes its outcomes
// from the synced table.
func TestFollowerPassCreatesNothingAndReadsNoVersion(t *testing.T) {
	ctx := context.Background()
	db := &fakeDB{}
	dir := t.TempDir()
	iss := NewIssuer(testConfig(dir), testStore(db))
	mgr := NewKeyManager(testConfig(dir), iss)
	mgr.IsLeader = func(context.Context) (bool, error) { return false, nil }
	versionReads := 0
	mgr.CertVersionSource = func(context.Context) (string, bool, error) {
		versionReads++
		return "v9", true, nil
	}
	if err := mgr.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if versionReads != 0 {
		t.Fatal("a follower's pass read the certificate version")
	}
	raw, err := testStore(db).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if raw.IssuerKey != "" {
		t.Fatal("a follower's pass created a key")
	}
}

func mustBundlePEM(t *testing.T, chain []*x509.Certificate) []byte {
	t.Helper()
	var out []byte
	for _, c := range chain {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

func TestNewKeyCreationDropsTheTableCertificate(t *testing.T) {
	ctx := context.Background()
	rig := newCertRig(t)
	db := &fakeDB{}
	dir1, dir2 := t.TempDir(), t.TempDir()
	iss1 := NewIssuer(testConfig(dir1), testStore(db))
	kid1, err := iss1.CreateKey(ctx, "ecdsa_secp256r1_sha256", "v1")
	if err != nil {
		t.Fatal(err)
	}
	if ks, err := iss1.KeyState(ctx); err != nil || ks.CertVersion != "v1" {
		t.Fatalf("the created key does not carry its version: %+v, %v", ks, err)
	}
	bundle := rig.sign(t, standingState(t, db).Documents.CSR)
	placeBundle(t, dir1, bundle)
	if outcome, _, err := iss1.PropagatePlacedCert(ctx); err != nil || outcome != PlacedCertWritten {
		t.Fatalf("the write-back did not land: outcome=%v err=%v", outcome, err)
	}

	// The state row is cleared — the only route to a new
	// creation, and the one the contract's certificate
	// version rotation takes when it re-runs the creation
	// logic for a new key.
	db.mu.Lock()
	db.issuerKey = ""
	db.mu.Unlock()
	kid2, err := iss1.CreateKey(ctx, "ecdsa_secp256r1_sha256", "v2")
	if err != nil {
		t.Fatal(err)
	}
	if kid2 == kid1 {
		t.Fatal("the creation produced the same key again")
	}
	st := standingState(t, db)
	if st.IssuedCert != "" {
		t.Fatal("the new key's state still carries the old key's certificate")
	}
	if st.Documents == nil || st.Documents.CSR == "" {
		t.Fatal("the new key's state carries no certificate signing request")
	}
	if st.CertVersion != "v2" {
		t.Fatalf("the new key's state carries version %q, want v2", st.CertVersion)
	}
	// The re-creation is a first creation in full on the
	// surfaces (user ruling, 2027-01-02): republishing
	// writes the new key's CSR into the publish directory
	// and the registration render carries the new key and
	// its version, the version coming out together with
	// the creation's outputs.
	if _, err := iss1.PublishArtifacts(ctx); err != nil {
		t.Fatal(err)
	}
	csrRaw, err := os.ReadFile(filepath.Join(dir1, AliyunCSRFile))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(csrRaw)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	signer, _, err := iss1.SigningKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	if string(csrDER) != string(keyDER) {
		t.Fatal("the republished CSR does not certify the new key")
	}
	reg, err := os.ReadFile(filepath.Join(dir1, AliyunRegistrationFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(reg), kid2) || !strings.Contains(string(reg), `"cert_version": "v2"`) {
		t.Fatal("the republished registration does not carry the new key and its version")
	}
	if strings.Contains(string(reg), kid1) {
		t.Fatal("the republished registration still carries the old key")
	}
	// The old placement neither propagates under the new
	// key nor is served to a node with no file of its own:
	// the cluster stands in the un-certified form for the
	// new key until its own certificate is placed and
	// recorded.
	if outcome, _, err := iss1.PropagatePlacedCert(ctx); err != nil || outcome != PlacedCertForeign {
		t.Fatalf("the old placement under the new key: outcome=%v err=%v", outcome, err)
	}
	if got := standingState(t, db).IssuedCert; got != "" {
		t.Fatal("the old certificate re-entered the state under the new key")
	}
	iss2 := NewIssuer(testConfig(dir2), testStore(db))
	if _, ok, err := iss2.IssuedCert(ctx); err != nil || ok {
		t.Fatalf("the second node serves a certificate for the new key: ok=%v err=%v", ok, err)
	}
}
