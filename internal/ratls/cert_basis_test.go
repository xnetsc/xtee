package ratls

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

// This file pins the key-basis identity generation and the
// certificate-expectation verification of round 39:214x
// (test matrix T5 and T6, in the corrected shape of the
// round's Item 9): an identity generated from the
// cluster's signing key is self-signed under it while no
// certificate is in force for it (the un-certified state),
// and is signed under the placed certificate presenting
// the placed bundle once one stands in force against the
// contract's information record (the certified state); a
// verifier holding the contract-side expectation — the
// record set of information pairs keyed by certificate
// fingerprint — accepts exactly the presentations that
// trace to a pair of the set and refuses the rest, with
// the quote checks running in every state and both roles.

var (
	// basisNow is the matrix's standing moment. Every
	// window in the file is stated relative to it, and
	// the software authority's own certificates are
	// minted relative to the real clock, so the moment
	// is taken from the real clock at load: an absolute
	// date would agree with the authority's windows
	// only when the suite happened to run near it.
	basisNow = time.Now().UTC()
	basisMR  = [32]byte{7}
)

func clusterSigner(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func caKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func makeCA(t *testing.T, key crypto.Signer, name string, parent *x509.Certificate, parentKey crypto.Signer, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	if parent == nil {
		parent = tmpl
		parentKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// issueForKey issues the certificate a CA issues for the
// cluster key over a CSR: the certificate whose subject key
// is the cluster key, signed by the CA.
func issueForKey(t *testing.T, ca *x509.Certificate, caKey crypto.Signer, pub crypto.PublicKey, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "cluster issuer"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func basisFromBundle(signer crypto.Signer, bundle []*x509.Certificate) KeyBasis {
	b := KeyBasis{Signer: signer}
	if len(bundle) > 0 {
		b.Recorded = bundle[0]
		b.RecordedDER = bundle[0].Raw
		for _, c := range bundle[1:] {
			b.ChainDER = append(b.ChainDER, c.Raw)
		}
	}
	return b
}

// pairsFromBundle extracts the record set a bundle
// stands for: the one pair its information forms, keyed
// by the issued certificate's fingerprint.
func pairsFromBundle(t *testing.T, bundle []*x509.Certificate) map[[32]byte]IssuerCertPair {
	t.Helper()
	if len(bundle) == 0 {
		return nil
	}
	pair, err := IssuerCertInfoFromBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	return map[[32]byte]IssuerCertPair{pair.Cert.Fingerprint: pair}
}

func expectationFromBundle(t *testing.T, pub crypto.PublicKey, bundle []*x509.Certificate) CertExpectation {
	t.Helper()
	return CertExpectation{PublicKey: pub, Pairs: pairsFromBundle(t, bundle)}
}

func basisIdentity(t *testing.T, auth *SoftAuthority, basis KeyBasis, now time.Time) *Identity {
	t.Helper()
	src, err := auth.IssueNode(basisMR, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	id, err := GenerateIdentityWithBasis(src, [32]byte{}, now, basis)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func expectVerifier(t *testing.T, auth *SoftAuthority, exp CertExpectation, inForce bool, now time.Time) *Verifier {
	t.Helper()
	v := softVerifier(t, auth)
	v.Now = func() time.Time { return now }
	v.CertExpectation = func() (CertExpectation, bool) { return exp, inForce }
	return v
}

func presentedOf(id *Identity) [][]byte { return id.Certificate.Certificate }

// TestBasisGenerationStates pins T5: the un-certified
// state presents the self-signed leaf alone under the
// cluster key; the certified state presents the leaf plus
// the recorded bundle byte-for-byte, the leaf is signed by
// the cluster key under the recorded certificate, and its
// window is clamped to the recorded certificate's.
func TestBasisGenerationStates(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	signer := clusterSigner(t)

	// Un-certified.
	id := basisIdentity(t, auth, KeyBasis{Signer: signer}, basisNow)
	if got := len(id.Certificate.Certificate); got != 1 {
		t.Fatalf("un-certified presentation carries %d certificates, want the leaf alone", got)
	}
	leaf, err := id.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Issuer.String() != leaf.Subject.String() {
		t.Fatal("the un-certified leaf is not self-issued")
	}
	if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
		t.Fatalf("the un-certified leaf is not signed with the cluster key: %v", err)
	}
	thumb, err := KeyThumbprintOf(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	if id.KeyThumbprint != thumb {
		t.Fatal("the basis identity does not carry the basis key's thumbprint")
	}
	if id.AnchorHash != ([32]byte{}) {
		t.Fatal("the un-certified identity carries an anchor hash")
	}

	// Certified, bundle with a root.
	rootKey := caKey(t)
	root := makeCA(t, rootKey, "rig root", nil, nil, basisNow.Add(-time.Hour), basisNow.Add(30*24*time.Hour))
	issued := issueForKey(t, root, rootKey, signer.Public(), basisNow.Add(-time.Hour), basisNow.Add(48*time.Hour))
	bundle := []*x509.Certificate{issued, root}
	id = basisIdentity(t, auth, basisFromBundle(signer, bundle), basisNow)
	presented := presentedOf(id)
	if len(presented) != 3 {
		t.Fatalf("certified presentation carries %d certificates, want leaf + bundle (2)", len(presented))
	}
	if !bytes.Equal(presented[1], issued.Raw) || !bytes.Equal(presented[2], root.Raw) {
		t.Fatal("the presented bundle is not the placed bundle byte-for-byte")
	}
	leaf, err = id.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Issuer.String() != issued.Subject.String() {
		t.Fatal("the certified leaf is not issued under the recorded certificate")
	}
	if leaf.NotAfter.After(issued.NotAfter) {
		t.Fatal("the certified leaf's window is not clamped to the recorded certificate's")
	}
	if id.AnchorHash == ([32]byte{}) {
		t.Fatal("the certified identity carries no anchor hash")
	}
}

// TestExpectationVerificationMatrix pins T6's cases over
// VerifyRawCerts (the client role) and VerifyLeaf (the
// leaf path).
func TestExpectationVerificationMatrix(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	signer := clusterSigner(t)
	rootKey := caKey(t)
	root := makeCA(t, rootKey, "rig root", nil, nil, basisNow.Add(-time.Hour), basisNow.Add(30*24*time.Hour))
	issued := issueForKey(t, root, rootKey, signer.Public(), basisNow.Add(-time.Hour), basisNow.Add(48*time.Hour))
	bundleRoot := []*x509.Certificate{issued, root}
	bundleNoRoot := []*x509.Certificate{issued}

	idCertified := basisIdentity(t, auth, basisFromBundle(signer, bundleRoot), basisNow)
	idUncertified := basisIdentity(t, auth, KeyBasis{Signer: signer}, basisNow)
	foreign := clusterSigner(t)
	idForeign := basisIdentity(t, auth, KeyBasis{Signer: foreign}, basisNow)

	expCertified := expectationFromBundle(t, signer.Public(), bundleRoot)
	expUncertified := expectationFromBundle(t, signer.Public(), nil)

	accept := func(name string, v *Verifier, id *Identity) {
		t.Helper()
		if _, err := v.VerifyRawCerts(presentedOf(id), nil); err != nil {
			t.Fatalf("%s: refused, want accept: %v", name, err)
		}
	}
	refuse := func(name string, v *Verifier, id *Identity) {
		t.Helper()
		if _, err := v.VerifyRawCerts(presentedOf(id), nil); err == nil {
			t.Fatalf("%s: accepted, want refuse", name)
		}
	}

	// Certified state, presentations tracing to a pair.
	v := expectVerifier(t, auth, expCertified, true, basisNow)
	accept("certified + its pair's bundle", v, idCertified)
	refuse("certified expectation + un-certified presentation", v, idUncertified)
	refuse("certified expectation + foreign key", v, idForeign)

	// The presented chain topping out at a different root:
	// same issued certificate, another root behind it.
	otherRoot := makeCA(t, caKey(t), "rig root", nil, nil, basisNow.Add(-time.Hour), basisNow.Add(30*24*time.Hour))
	idWrongRoot := basisIdentity(t, auth, basisFromBundle(signer, []*x509.Certificate{issued, otherRoot}), basisNow)
	refuse("certified + different root presented", v, idWrongRoot)
	// The recorded bundle without its root, presented whole,
	// against a pair that carries the root: refused (the
	// presented chain stops before the pair's root).
	idShort := basisIdentity(t, auth, basisFromBundle(signer, bundleNoRoot), basisNow)
	refuse("certified + root missing from presentation", v, idShort)

	// Record without a root: no root condition.
	vNoRoot := expectVerifier(t, auth, expectationFromBundle(t, signer.Public(), bundleNoRoot), true, basisNow)
	accept("record without root + its presentation", vNoRoot, idShort)

	// Un-certified state.
	vU := expectVerifier(t, auth, expUncertified, true, basisNow)
	accept("un-certified + cluster key", vU, idUncertified)
	refuse("un-certified expectation + certified presentation", vU, idCertified)
	refuse("un-certified + foreign key", vU, idForeign)

	// Expired record: the expectation's record is out of
	// force at the verifier's later clock, so the certified
	// presentation no longer traces (the record dropped to
	// the un-certified state, whose presentation is the leaf
	// alone), while the un-certified presentation is judged
	// as one.
	shortIssued := issueForKey(t, root, rootKey, signer.Public(), basisNow.Add(-time.Hour), basisNow.Add(30*time.Minute))
	idShortLived := basisIdentity(t, auth, basisFromBundle(signer, []*x509.Certificate{shortIssued, root}), basisNow)
	expShort := expectationFromBundle(t, signer.Public(), []*x509.Certificate{shortIssued, root})
	vLater := expectVerifier(t, auth, expShort, true, basisNow.Add(2*time.Hour))
	refuse("expired record + certified presentation", vLater, idShortLived)
	accept("expired record + un-certified presentation", vLater, idUncertified)

	// The leaf path (VerifyLeaf) judges key equality: the
	// certified leaf passes, the foreign leaf fails.
	if _, err := v.VerifyLeaf(mustLeaf(t, idCertified)); err != nil {
		t.Fatalf("leaf path, certified leaf: %v", err)
	}
	if _, err := v.VerifyLeaf(mustLeaf(t, idForeign)); err == nil {
		t.Fatal("leaf path accepted a foreign key")
	}
}

func mustLeaf(t *testing.T, id *Identity) *x509.Certificate {
	t.Helper()
	leaf, err := id.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

// TestExpectationFormationAdmission pins Item 6's role
// split: with an expectation in force, the accepting side
// (VerifyLeaf and the server-role chain path) still admits
// the pre-key form under the quote checks, while the
// dialing side refuses it.
func TestExpectationFormationAdmission(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	signer := clusterSigner(t)
	exp := expectationFromBundle(t, signer.Public(), nil)
	v := expectVerifier(t, auth, exp, true, basisNow)

	preKey := testIdentityAt(t, auth, basisMR, basisNow)
	if _, err := v.VerifyLeaf(mustLeaf(t, preKey)); err != nil {
		t.Fatalf("the accepting side refused the pre-key form: %v", err)
	}
	if _, err := v.VerifyRawCerts(presentedOf(preKey), nil); err == nil {
		t.Fatal("the dialing side accepted the pre-key form under an expectation")
	}
	// The server-role chain path admits it as well.
	if _, err := v.verifyRawCerts(presentedOf(preKey), nil, roleServer); err != nil {
		t.Fatalf("the server-role chain path refused the pre-key form: %v", err)
	}
}

// TestClusterTransportAdmitsPreKeyPeer pins the cluster
// transport's form of the admission (the legs' Item 38
// finding): a verifier marked AdmitPreKeyPeer admits the
// pre-key form on its dialing side as well, because the
// leader's dials are how replication reaches a member
// that has not yet received the key; the quote checks
// and the measurement policy are unchanged, and a
// classical key that is not the cluster key is refused
// on every side.
func TestClusterTransportAdmitsPreKeyPeer(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	signer := clusterSigner(t)
	// The expectation carries a pair in force, so the
	// chain condition is engaged on the dialing side.
	rootKey := caKey(t)
	root := makeCA(t, rootKey, "rig root", nil, nil, basisNow.Add(-time.Hour), basisNow.Add(30*24*time.Hour))
	issued := issueForKey(t, root, rootKey, signer.Public(), basisNow.Add(-time.Hour), basisNow.Add(48*time.Hour))
	exp := expectationFromBundle(t, signer.Public(), []*x509.Certificate{issued, root})
	v := expectVerifier(t, auth, exp, true, basisNow)
	v.AdmitPreKeyPeer = true

	preKey := testIdentityAt(t, auth, basisMR, basisNow)
	if _, err := v.VerifyRawCerts(presentedOf(preKey), nil); err != nil {
		t.Fatalf("the cluster transport's dialing side refused the pre-key form: %v", err)
	}
	// The expected key presenting its leaf alone (its
	// certificate not yet standing) is admitted on the
	// same terms.
	uncertified := basisIdentity(t, auth, KeyBasis{Signer: signer}, basisNow)
	if _, err := v.VerifyRawCerts(presentedOf(uncertified), nil); err != nil {
		t.Fatalf("the cluster transport's dialing side refused the un-certified form: %v", err)
	}
	// A presentation carrying the recorded bundle is
	// traced and admitted.
	certified := basisIdentity(t, auth, basisFromBundle(signer, []*x509.Certificate{issued, root}), basisNow)
	if _, err := v.VerifyRawCerts(presentedOf(certified), nil); err != nil {
		t.Fatalf("the cluster transport's dialing side refused the certified form: %v", err)
	}
	// The admitted form's own checks still bind it: a
	// pre-key identity outside its validity window is
	// refused on the dialing side too. (The measurement
	// policy itself is judged by the transport against
	// the registry, not at this layer.)
	stale := testIdentityAt(t, auth, basisMR, basisNow.Add(-25*time.Hour))
	if _, err := v.VerifyRawCerts(presentedOf(stale), nil); err == nil {
		t.Fatal("the cluster transport's dialing side admitted an expired pre-key form")
	}
	// A classical key that is not the cluster key is no
	// admitted form on any side.
	stranger := basisIdentity(t, auth, KeyBasis{Signer: clusterSigner(t)}, basisNow)
	if _, err := v.VerifyRawCerts(presentedOf(stranger), nil); err == nil {
		t.Fatal("the cluster transport's dialing side admitted a foreign classical key")
	}
	if _, err := v.VerifyLeaf(mustLeaf(t, stranger)); err == nil {
		t.Fatal("the accepting side admitted a foreign classical key")
	}
}

func testIdentityAt(t *testing.T, auth *SoftAuthority, mr [32]byte, now time.Time) *Identity {
	t.Helper()
	src, err := auth.IssueNode(mr, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	id, err := GenerateIdentityAt(src, [32]byte{}, now)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestExpectationBadQuoteRefused pins the attestation
// requirement in both states: a presentation whose
// certificate side satisfies the expectation but whose
// quote anchors at another authority is refused.
func TestExpectationBadQuoteRefused(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	signer := clusterSigner(t)
	exp := expectationFromBundle(t, signer.Public(), nil)
	v := expectVerifier(t, auth, exp, true, basisNow)

	foreignQuote := basisIdentity(t, other, KeyBasis{Signer: signer}, basisNow)
	if _, err := v.VerifyRawCerts(presentedOf(foreignQuote), nil); err == nil {
		t.Fatal("a good certificate with another authority's quote was accepted")
	}
	if _, err := v.VerifyLeaf(mustLeaf(t, foreignQuote)); err == nil {
		t.Fatal("the leaf path accepted another authority's quote")
	}
}

// TestNoExpectationLegacyRules pins the unset-expectation
// state: the legacy rules stand entire — an ML-DSA-65
// identity verifies, and a classical-key identity is
// refused as not an identity of this system, even one
// keyed with the cluster key.
func TestNoExpectationLegacyRules(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	v := softVerifier(t, auth)
	v.Now = func() time.Time { return basisNow }

	preKey := testIdentityAt(t, auth, basisMR, basisNow)
	if _, err := v.VerifyRawCerts(presentedOf(preKey), nil); err != nil {
		t.Fatalf("legacy rules refused the ML-DSA identity: %v", err)
	}
	signer := clusterSigner(t)
	basisID := basisIdentity(t, auth, KeyBasis{Signer: signer}, basisNow)
	if _, err := v.VerifyRawCerts(presentedOf(basisID), nil); err == nil ||
		!strings.Contains(err.Error(), "not ML-DSA-65") {
		t.Fatalf("legacy rules accepted a classical-key identity: %v", err)
	}
	// An ML-DSA-65 cluster key under the expectation is the
	// certified-key form of the post-quantum state: it
	// verifies in the un-certified state.
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	mlID := basisIdentity(t, auth, KeyBasis{Signer: mlKey}, basisNow)
	exp := expectationFromBundle(t, mlKey.Public(), nil)
	vML := expectVerifier(t, auth, exp, true, basisNow)
	if _, err := vML.VerifyRawCerts(presentedOf(mlID), nil); err != nil {
		t.Fatalf("an ML-DSA cluster key identity was refused under its expectation: %v", err)
	}
}

// TestExpectationHandshake runs the role split through real
// TLS: a client holding the certified expectation accepts
// the certified server and refuses the un-certified one.
func TestExpectationHandshake(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	signer := clusterSigner(t)
	rootKey := caKey(t)
	root := makeCA(t, rootKey, "rig root", nil, nil, basisNow.Add(-time.Hour), basisNow.Add(30*24*time.Hour))
	issued := issueForKey(t, root, rootKey, signer.Public(), basisNow.Add(-time.Hour), basisNow.Add(48*time.Hour))
	bundle := []*x509.Certificate{issued, root}
	idCertified := basisIdentity(t, auth, basisFromBundle(signer, bundle), basisNow)
	idUncertified := basisIdentity(t, auth, KeyBasis{Signer: signer}, basisNow)
	exp := expectationFromBundle(t, signer.Public(), bundle)

	serverV := expectVerifier(t, auth, exp, true, basisNow)
	clientV := expectVerifier(t, auth, exp, true, basisNow)
	policy := func([32]byte) error { return nil }

	err = handshake(t, serverV.ServerConfig(idCertified, policy), clientV.ClientConfig(idUncertified, policy))
	if err != nil {
		t.Fatalf("certified server + expectation client handshake failed: %v", err)
	}
	err = handshake(t, serverV.ServerConfig(idUncertified, policy), clientV.ClientConfig(idUncertified, policy))
	if err == nil {
		t.Fatal("the expectation client completed a handshake with an un-certified server")
	}
}

// TestServedEventObservation pins the alternation's
// served event (Item 12): a completed, error-free verified
// handshake under a certificate registers that
// certificate's fingerprint on both sides' verifiers; a
// handshake that errors in its process registers nothing;
// an un-certified handshake registers the zero
// fingerprint.
func TestServedEventObservation(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	signer := clusterSigner(t)
	rootKey := caKey(t)
	root := makeCA(t, rootKey, "rig root", nil, nil, basisNow.Add(-time.Hour), basisNow.Add(30*24*time.Hour))
	issued := issueForKey(t, root, rootKey, signer.Public(), basisNow.Add(-time.Hour), basisNow.Add(48*time.Hour))
	bundle := []*x509.Certificate{issued, root}
	idCertified := basisIdentity(t, auth, basisFromBundle(signer, bundle), basisNow)
	idUncertified := basisIdentity(t, auth, KeyBasis{Signer: signer}, basisNow)
	exp := expectationFromBundle(t, signer.Public(), bundle)
	policy := func([32]byte) error { return nil }
	wantFP := CertificateFingerprint(issued)

	var serverServed, clientServed [][32]byte
	serverV := expectVerifier(t, auth, exp, true, basisNow)
	serverV.OnServed = func(fp [32]byte) { serverServed = append(serverServed, fp) }
	clientV := expectVerifier(t, auth, exp, true, basisNow)
	clientV.OnServed = func(fp [32]byte) { clientServed = append(clientServed, fp) }

	if err := handshake(t, serverV.ServerConfig(idCertified, policy), clientV.ClientConfig(idCertified, policy)); err != nil {
		t.Fatalf("certified handshake failed: %v", err)
	}
	if len(serverServed) != 1 || serverServed[0] != wantFP {
		t.Fatalf("server side served events: %x, want exactly the issued fingerprint %x", serverServed, wantFP)
	}
	if len(clientServed) != 1 || clientServed[0] != wantFP {
		t.Fatalf("client side served events: %x, want exactly the issued fingerprint %x", clientServed, wantFP)
	}

	// A refused handshake registers nothing on either
	// side: the service errored in its process.
	if err := handshake(t, serverV.ServerConfig(idUncertified, policy), clientV.ClientConfig(idCertified, policy)); err == nil {
		t.Fatal("the expectation client completed a handshake with an un-certified server")
	}
	if len(serverServed) != 1 || len(clientServed) != 1 {
		t.Fatalf("the refused handshake registered a served event: server %x, client %x", serverServed, clientServed)
	}

	// An un-certified handshake (the expectation in force
	// on the key, no recorded certificate in force for it)
	// completes and registers the zero fingerprint.
	expU := CertExpectation{PublicKey: signer.Public()}
	plainServer := expectVerifier(t, auth, expU, true, basisNow)
	plainServer.OnServed = func(fp [32]byte) { serverServed = append(serverServed, fp) }
	plainClient := expectVerifier(t, auth, expU, true, basisNow)
	plainClient.OnServed = func(fp [32]byte) { clientServed = append(clientServed, fp) }
	if err := handshake(t, plainServer.ServerConfig(idUncertified, policy), plainClient.ClientConfig(idUncertified, policy)); err != nil {
		t.Fatalf("un-certified handshake failed: %v", err)
	}
	if len(serverServed) != 2 || serverServed[1] != ([32]byte{}) {
		t.Fatalf("server side after the un-certified handshake: %x", serverServed)
	}
	if len(clientServed) != 2 || clientServed[1] != ([32]byte{}) {
		t.Fatalf("client side after the un-certified handshake: %x", clientServed)
	}
}

// TestPairSetDeletion pins the deletion case of the
// round's Item 9 (the user's words: two pairs written,
// one deleted by its fingerprint, the other standing
// untouched, and a presentation whose pair was deleted no
// longer verifying): two pairs for the one cluster key
// stand in the record set and both presentations verify;
// the set without the first pair refuses the first
// presentation and still accepts the second.
func TestPairSetDeletion(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	signer := clusterSigner(t)
	rootAKey, rootBKey := caKey(t), caKey(t)
	rootA := makeCA(t, rootAKey, "rig root a", nil, nil, basisNow.Add(-time.Hour), basisNow.Add(30*24*time.Hour))
	rootB := makeCA(t, rootBKey, "rig root b", nil, nil, basisNow.Add(-time.Hour), basisNow.Add(30*24*time.Hour))
	issuedA := issueForKey(t, rootA, rootAKey, signer.Public(), basisNow.Add(-time.Hour), basisNow.Add(48*time.Hour))
	issuedB := issueForKey(t, rootB, rootBKey, signer.Public(), basisNow.Add(-time.Hour), basisNow.Add(48*time.Hour))
	bundleA := []*x509.Certificate{issuedA, rootA}
	bundleB := []*x509.Certificate{issuedB, rootB}
	idA := basisIdentity(t, auth, basisFromBundle(signer, bundleA), basisNow)
	idB := basisIdentity(t, auth, basisFromBundle(signer, bundleB), basisNow)

	set := pairsFromBundle(t, bundleA)
	for fp, pair := range pairsFromBundle(t, bundleB) {
		set[fp] = pair
	}
	exp := CertExpectation{PublicKey: signer.Public(), Pairs: set}
	v := expectVerifier(t, auth, exp, true, basisNow)
	if _, err := v.VerifyRawCerts(presentedOf(idA), nil); err != nil {
		t.Fatalf("pair A standing: refused: %v", err)
	}
	if _, err := v.VerifyRawCerts(presentedOf(idB), nil); err != nil {
		t.Fatalf("pair B standing: refused: %v", err)
	}

	// Pair A deleted by its fingerprint; pair B untouched.
	delete(set, CertificateFingerprint(issuedA))
	if len(set) != 1 {
		t.Fatalf("after the deletion the set carries %d pairs, want 1", len(set))
	}
	if _, ok := set[CertificateFingerprint(issuedB)]; !ok {
		t.Fatal("the deletion removed the wrong pair")
	}
	v = expectVerifier(t, auth, exp, true, basisNow)
	if _, err := v.VerifyRawCerts(presentedOf(idA), nil); err == nil {
		t.Fatal("a presentation whose pair was deleted verified")
	}
	if _, err := v.VerifyRawCerts(presentedOf(idB), nil); err != nil {
		t.Fatalf("pair B standing after the deletion: refused: %v", err)
	}
}

// TestPlacedCertForceJudgement pins the generation side's
// force judgement of Item 9: a placed certificate is in
// force exactly when the record set carries a pair under
// its fingerprint and that pair is in force for the
// standing key — a placed certificate keying no pair, a
// pair recorded for another key, and a pair whose window
// has closed are each judged not in force.
func TestPlacedCertForceJudgement(t *testing.T) {
	signer := clusterSigner(t)
	rootKey := caKey(t)
	root := makeCA(t, rootKey, "rig root", nil, nil, basisNow.Add(-time.Hour), basisNow.Add(30*24*time.Hour))
	issued := issueForKey(t, root, rootKey, signer.Public(), basisNow.Add(-time.Hour), basisNow.Add(48*time.Hour))
	set := pairsFromBundle(t, []*x509.Certificate{issued, root})

	if !PlacedCertInForce(set, issued, signer.Public(), basisNow) {
		t.Fatal("the placed certificate matching its pair is not in force")
	}
	// A different certificate for the same key, keying no
	// pair of the set.
	unrecorded := issueForKey(t, root, rootKey, signer.Public(), basisNow.Add(-time.Hour), basisNow.Add(72*time.Hour))
	if PlacedCertInForce(set, unrecorded, signer.Public(), basisNow) {
		t.Fatal("a placed certificate keying no pair is in force")
	}
	// The pair recorded for another key.
	foreign := clusterSigner(t)
	if PlacedCertInForce(set, issued, foreign.Public(), basisNow) {
		t.Fatal("a pair recorded for another key is in force")
	}
	// The pair's window closed.
	if PlacedCertInForce(set, issued, signer.Public(), basisNow.Add(72*time.Hour)) {
		t.Fatal("a pair whose window has closed is in force")
	}
	// No set at all.
	if PlacedCertInForce(nil, issued, signer.Public(), basisNow) {
		t.Fatal("a placed certificate is in force with no record set")
	}
}
