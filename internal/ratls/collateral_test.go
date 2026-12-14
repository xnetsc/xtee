package ratls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The tests in this file exercise DCAP collateral verification end
// to end in software: a hardware-shaped software quote (PCK
// certificate with SGX extensions, QE report body with identity
// fields) is verified against TCB Info and QE Identity documents
// signed by a test chain rooted in the same software authority that
// issued the quote.

type stubCollateralProvider struct {
	tcbJSON   []byte
	tcbChain  []byte
	qeJSON    []byte
	qeChain   []byte
	rootCRL   []byte
	pckCRLs   map[string][]byte
	tcbCalls  int
	qeIDCalls int
}

func (f *stubCollateralProvider) TCBInfo(ctx context.Context, fmspc [6]byte) ([]byte, []byte, error) {
	f.tcbCalls++
	return f.tcbJSON, f.tcbChain, nil
}

func (f *stubCollateralProvider) QEIdentity(ctx context.Context) ([]byte, []byte, error) {
	f.qeIDCalls++
	return f.qeJSON, f.qeChain, nil
}

// RootCACRL returns the fixture's root CA CRL, or an error when
// none is set, which fails the verification: an unobtainable
// revocation list is never skipped.
func (f *stubCollateralProvider) RootCACRL(ctx context.Context) ([]byte, error) {
	if f.rootCRL == nil {
		return nil, fmt.Errorf("no root CA CRL in fixture")
	}
	return f.rootCRL, nil
}

// PCKCRL returns the fixture's CRL for one PCK CA, or an error
// when none is set.
func (f *stubCollateralProvider) PCKCRL(ctx context.Context, ca string) ([]byte, error) {
	if f.pckCRLs == nil || f.pckCRLs[ca] == nil {
		return nil, fmt.Errorf("no %s PCK CRL in fixture", ca)
	}
	return f.pckCRLs[ca], nil
}

// softProvider returns the in-process collateral provider
// serving the document set the authority constructed for the
// default software platform, revocation lists included, so every
// verification section runs on the software path.
func softProvider(t *testing.T, auth *SoftAuthority) *stubCollateralProvider {
	t.Helper()
	docs, err := auth.Collateral(defaultSoftSpec, false)
	if err != nil {
		t.Fatal(err)
	}
	return &stubCollateralProvider{
		tcbJSON:  docs.TCBInfoJSON,
		tcbChain: docs.IssuerChainPEM,
		qeJSON:   docs.QEIdentityJSON,
		qeChain:  docs.IssuerChainPEM,
		rootCRL:  docs.RootCACRL,
		pckCRLs:  map[string][]byte{"processor": docs.PCKCRL, "platform": docs.PCKCRL},
	}
}

// fixtureDocSpec returns the platform profile the fixture's
// constructed documents describe: the platform family's current
// TCB level (all sixteen components and the PCESVN at 16), with
// the FMSPC and the QE identity of the spec under test. Quotes
// issued under lower specs land on the document ladder's lower
// levels, or below all of them.
func fixtureDocSpec(spec SoftSpec) SoftSpec {
	doc := spec
	for i := range doc.TCBComponents {
		doc.TCBComponents[i] = 16
	}
	doc.PCESVN = 16
	if len(doc.FMSPC) != 6 {
		doc.FMSPC = defaultSoftSpec.FMSPC
	}
	return doc
}

func hwSpec(svn int) SoftSpec {
	var spec SoftSpec
	spec.FMSPC = []byte{0x00, 0x60, 0x6A, 0x00, 0x00, 0x00}
	for i := range spec.TCBComponents {
		spec.TCBComponents[i] = svn
	}
	spec.PCESVN = svn
	spec.QEMRSigner = [32]byte{0x8c}
	spec.QEISVProdID = 1
	spec.QEISVSVN = 8
	spec.QEAttributes = [16]byte{0x11}
	return spec
}

type collateralFixture struct {
	auth     *SoftAuthority
	provider *stubCollateralProvider
	docs     *SoftCollateral
	spec     SoftSpec
}

func newCollateralFixture(t *testing.T, spec SoftSpec) *collateralFixture {
	t.Helper()
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	docs, err := auth.Collateral(fixtureDocSpec(spec), false)
	if err != nil {
		t.Fatal(err)
	}
	provider := &stubCollateralProvider{
		tcbJSON:  docs.TCBInfoJSON,
		tcbChain: docs.IssuerChainPEM,
		qeJSON:   docs.QEIdentityJSON,
		qeChain:  docs.IssuerChainPEM,
		rootCRL:  docs.RootCACRL,
		pckCRLs:  map[string][]byte{"processor": docs.PCKCRL, "platform": docs.PCKCRL},
	}
	return &collateralFixture{auth: auth, provider: provider, docs: docs, spec: spec}
}

// verifier returns a verifier for the fixture: the anchor hook
// accepts the fixture authority's root as the Intel anchor, and
// the fixture's provider serves the authority's constructed
// documents, so every verification section runs on the software
// chain.
func (f *collateralFixture) verifier() *Verifier {
	return &Verifier{
		AnchorHook: func() *x509.Certificate { return f.auth.RootCert },
		Collateral: f.provider,
	}
}

func (f *collateralFixture) identity(t *testing.T) *Identity {
	t.Helper()
	return f.identityWithSpec(t, f.spec)
}

// identityWithSpec issues an identity under the fixture's
// authority with a quote shaped by spec, so one fixture can
// produce peers with different platform TCB levels.
func (f *collateralFixture) identityWithSpec(t *testing.T, spec SoftSpec) *Identity {
	t.Helper()
	src, err := f.auth.IssueNodeEx([32]byte{1}, [32]byte{9}, spec)
	if err != nil {
		t.Fatal(err)
	}
	id, err := GenerateIdentity(src, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (f *collateralFixture) verify(t *testing.T, v *Verifier) error {
	t.Helper()
	leaf, err := f.identity(t).Leaf()
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.VerifyLeaf(leaf)
	return err
}

func TestCollateralUpToDateAccepted(t *testing.T) {
	fx := newCollateralFixture(t, hwSpec(16))
	v := fx.verifier()
	if err := fx.verify(t, v); err != nil {
		t.Fatalf("up to date platform rejected: %v", err)
	}
	if fx.provider.tcbCalls == 0 || fx.provider.qeIDCalls == 0 {
		t.Fatal("collateral provider was not consulted")
	}
}

func TestCollateralLowerLevelNeedsPolicy(t *testing.T) {
	// Platform components at SVN 8: only the lower TCB level
	// matches, so the platform status is SWHardeningNeeded.
	fx := newCollateralFixture(t, hwSpec(8))

	// Default policy (nothing configured anywhere): strict,
	// UpToDate only, so the platform is rejected.
	v := fx.verifier()
	err := fx.verify(t, v)
	if err == nil || !strings.Contains(err.Error(), "SWHardeningNeeded") {
		t.Fatalf("expected SWHardeningNeeded rejection under the default policy, got %v", err)
	}

	// A configured policy listing the status accepts it.
	v = fx.verifier()
	v.Policy = func() (TCBPolicy, bool) {
		return TCBPolicy{
			AllowedStatuses:   []string{"UpToDate", "SWHardeningNeeded"},
			QEAllowedStatuses: []string{"UpToDate"},
		}, true
	}
	if err := fx.verify(t, v); err != nil {
		t.Fatalf("platform rejected despite policy allowing its status: %v", err)
	}

	// A policy getter that reports no policy falls back to the
	// strict default.
	v = fx.verifier()
	v.Policy = func() (TCBPolicy, bool) { return TCBPolicy{}, false }
	if err := fx.verify(t, v); err == nil {
		t.Fatal("platform accepted with no effective policy")
	}
}

func TestCollateralQEIdentityMismatchRejected(t *testing.T) {
	spec := hwSpec(16)
	fx := newCollateralFixture(t, spec)
	// Rebuild the document set with a different QE MRSIGNER,
	// properly constructed and signed under the same authority:
	// the signature verifies, the identity check must not.
	bad := spec
	bad.QEMRSigner = [32]byte{0x77}
	docs, err := fx.auth.Collateral(fixtureDocSpec(bad), false)
	if err != nil {
		t.Fatal(err)
	}
	fx.provider.qeJSON = docs.QEIdentityJSON
	fx.provider.qeChain = docs.IssuerChainPEM
	v := fx.verifier()
	err = fx.verify(t, v)
	if err == nil || !strings.Contains(err.Error(), "MRSIGNER") {
		t.Fatalf("expected QE MRSIGNER mismatch rejection, got %v", err)
	}
}

func TestCollateralTamperedSignatureRejected(t *testing.T) {
	fx := newCollateralFixture(t, hwSpec(16))
	// Flip the platform status inside the signed region of the TCB
	// info after signing: the signature no longer matches.
	fx.provider.tcbJSON = []byte(strings.Replace(string(fx.provider.tcbJSON), `"UpToDate"`, `"UpToDatX"`, 1))
	v := fx.verifier()
	err := fx.verify(t, v)
	if err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("expected collateral signature rejection, got %v", err)
	}
}

// extensionLessSource builds a quote source whose PCK
// certificate carries no SGX extensions, the one PCK shape the
// software authority itself never issues: every software quote
// carries the full platform description.
func extensionLessSource(t *testing.T, auth *SoftAuthority) *SoftQuoteSource {
	t.Helper()
	pckKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1234),
		Subject:      pkix.Name{CommonName: "Soft SGX PCK"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, auth.interCert, &pckKey.PublicKey, auth.interKey)
	if err != nil {
		t.Fatal(err)
	}
	chain := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: auth.interCert.Raw})...,
	)
	chain = append(chain, auth.RootCertPEM...)
	attKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &SoftQuoteSource{
		mrenclave: [32]byte{1},
		mrsigner:  [32]byte{9},
		pckKey:    pckKey,
		pckChain:  chain,
		attKey:    attKey,
		spec:      defaultSoftSpec,
	}
}

// TestCollateralMissingExtensionsRejected: a PCK certificate
// without SGX extensions cannot be evaluated, and that is a
// verification failure, not a skip. A verifier with no collateral
// provider at all fails even a complete quote the same way:
// collateral evaluation runs on every verification, in every
// configuration.
func TestCollateralMissingExtensionsRejected(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	src := extensionLessSource(t, auth)
	id, err := GenerateIdentity(src, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := id.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	v := softVerifier(t, auth)
	if _, err := v.VerifyLeaf(leaf); err == nil || !strings.Contains(err.Error(), "no SGX extensions") {
		t.Fatalf("expected missing-extensions rejection, got %v", err)
	}

	good := testIdentity(t, auth, [32]byte{1})
	goodLeaf, err := good.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	bare := &Verifier{AnchorHook: func() *x509.Certificate { return auth.RootCert }}
	if _, err := bare.VerifyLeaf(goodLeaf); err == nil || !strings.Contains(err.Error(), "no collateral provider") {
		t.Fatalf("expected no-provider rejection of a complete quote, got %v", err)
	}
}

// TestCollateralRunsForDefaultSoftwareQuote: a software quote
// with the default platform profile carries the full platform
// description, so the collateral evaluation runs on it end to end
// (revocation, TCB info, QE identity) and the up to date platform
// is accepted.
func TestCollateralRunsForDefaultSoftwareQuote(t *testing.T) {
	fx := newCollateralFixture(t, defaultSoftSpec)
	if err := fx.verify(t, fx.verifier()); err != nil {
		t.Fatalf("default software platform rejected: %v", err)
	}
	if fx.provider.tcbCalls == 0 || fx.provider.qeIDCalls == 0 {
		t.Fatal("collateral provider was not consulted for the default software quote")
	}
}

// TestCollateralOutOfDateHandshakeRefused: at handshake level on
// default-profile software quotes, the control handshake passes
// with the fixture's constructed documents, and when the
// constructed TCB info marks the software platform OutOfDate the
// handshake is refused under the default policy. The collateral
// section provably runs on the test path: nothing about the
// software quote exempts it.
func TestCollateralOutOfDateHandshakeRefused(t *testing.T) {
	fx := newCollateralFixture(t, defaultSoftSpec)
	id := fx.identity(t)
	newVerifier := func() *Verifier { return fx.verifier() }

	clientErr, serverErr := handshakeBoth(t,
		newVerifier().ServerConfig(id, nil),
		newVerifier().ClientConfig(id, nil))
	if clientErr != nil || serverErr != nil {
		t.Fatalf("control handshake on the default software platform failed: client %v, server %v", clientErr, serverErr)
	}

	docs, err := fx.auth.Collateral(fixtureDocSpec(fx.spec), true)
	if err != nil {
		t.Fatal(err)
	}
	fx.provider.tcbJSON = docs.TCBInfoJSON
	fx.provider.tcbChain = docs.IssuerChainPEM

	clientErr, _ = handshakeBoth(t,
		newVerifier().ServerConfig(id, nil),
		newVerifier().ClientConfig(id, nil))
	if clientErr == nil || !strings.Contains(clientErr.Error(), "OutOfDate") {
		t.Fatalf("client accepted a server whose platform the collateral marks OutOfDate: %v", clientErr)
	}
}

// TestCollateralTamperedDocumentHandshakeRefused: the
// discriminating pair for the collateral path on the software
// chain. The control handshake passes with the authority's
// constructed documents. A TCB info whose content was altered
// after signing, so its signature no longer matches, refuses the
// handshake, and so does a document set constructed by a
// different authority, whose issuer chain does not lead to the
// software root the anchor hook accepts. The documents are
// verified through the same anchored path as the PCK chain
// before anything in them is acted on; they are never taken on
// trust from where they were fetched.
func TestCollateralTamperedDocumentHandshakeRefused(t *testing.T) {
	fx := newCollateralFixture(t, defaultSoftSpec)
	id := fx.identity(t)
	newVerifier := func() *Verifier { return fx.verifier() }

	clientErr, serverErr := handshakeBoth(t,
		newVerifier().ServerConfig(id, nil),
		newVerifier().ClientConfig(id, nil))
	if clientErr != nil || serverErr != nil {
		t.Fatalf("control handshake with the constructed documents failed: client %v, server %v", clientErr, serverErr)
	}

	orig := fx.provider.tcbJSON
	fx.provider.tcbJSON = []byte(strings.Replace(string(orig), `"UpToDate"`, `"UpToDatX"`, 1))
	clientErr, _ = handshakeBoth(t,
		newVerifier().ServerConfig(id, nil),
		newVerifier().ClientConfig(id, nil))
	if clientErr == nil || !strings.Contains(clientErr.Error(), "signature") {
		t.Fatalf("client accepted a TCB info whose signature does not match its content: %v", clientErr)
	}
	fx.provider.tcbJSON = orig

	other, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	docs, err := other.Collateral(defaultSoftSpec, false)
	if err != nil {
		t.Fatal(err)
	}
	fx.provider.tcbJSON = docs.TCBInfoJSON
	fx.provider.tcbChain = docs.IssuerChainPEM
	clientErr, _ = handshakeBoth(t,
		newVerifier().ServerConfig(id, nil),
		newVerifier().ClientConfig(id, nil))
	if clientErr == nil || !strings.Contains(clientErr.Error(), "does not anchor") {
		t.Fatalf("client accepted collateral documents whose issuer chain does not lead to the software root: %v", clientErr)
	}
}

// handshakeBoth runs one mutually authenticated TLS handshake
// between a server and a client configuration and reports both
// sides' outcomes separately: clientErr from the client's dial and
// echo exchange, serverErr from the server's handshake.
func handshakeBoth(t *testing.T, serverCfg, clientCfg *tls.Config) (clientErr, serverErr error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srvCh <- err
			return
		}
		defer c.Close()
		tc := tls.Server(c, serverCfg)
		if err := tc.Handshake(); err != nil {
			srvCh <- err
			return
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(tc, buf); err != nil {
			srvCh <- err
			return
		}
		_, err = tc.Write([]byte("pong"))
		srvCh <- err
	}()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		return err, <-srvCh
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		return err, <-srvCh
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err, <-srvCh
	}
	if string(buf) != "pong" {
		return fmt.Errorf("bad echo %q", buf), <-srvCh
	}
	return nil, <-srvCh
}

// TestCollateralMutualEnforcement proves the collateral check runs
// in both handshake directions, because both ServerConfig and
// ClientConfig verify through the same Verifier path. The server
// and client identities are hardware-shaped quotes from one
// authority; the platform at SVN 16 has status UpToDate, the one
// at SVN 8 has status SWHardeningNeeded, and both verifiers use
// the strict default policy (UpToDate only).
func TestCollateralMutualEnforcement(t *testing.T) {
	fx := newCollateralFixture(t, hwSpec(16))
	good := fx.identityWithSpec(t, hwSpec(16))
	below := fx.identityWithSpec(t, hwSpec(8))
	newVerifier := func() *Verifier {
		return fx.verifier()
	}

	// Control: both platforms up to date, the handshake succeeds.
	clientErr, serverErr := handshakeBoth(t,
		newVerifier().ServerConfig(good, nil),
		newVerifier().ClientConfig(good, nil))
	if clientErr != nil || serverErr != nil {
		t.Fatalf("mutual handshake between up to date peers failed: client %v, server %v", clientErr, serverErr)
	}

	// The server's platform is below the top TCB level: the
	// client must refuse the server during the handshake.
	clientErr, _ = handshakeBoth(t,
		newVerifier().ServerConfig(below, nil),
		newVerifier().ClientConfig(good, nil))
	if clientErr == nil || !strings.Contains(clientErr.Error(), "SWHardeningNeeded") {
		t.Fatalf("client accepted a server whose TCB status is not in its policy: %v", clientErr)
	}

	// The client's platform is below the top TCB level: the
	// server must refuse the client during the handshake.
	clientErr, serverErr = handshakeBoth(t,
		newVerifier().ServerConfig(good, nil),
		newVerifier().ClientConfig(below, nil))
	if serverErr == nil || !strings.Contains(serverErr.Error(), "SWHardeningNeeded") {
		t.Fatalf("server accepted a client whose TCB status is not in its policy: server %v, client %v", serverErr, clientErr)
	}
}

func TestPCKExtensionsRoundTrip(t *testing.T) {
	spec := hwSpec(12)
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	src, err := auth.IssueNodeEx([32]byte{1}, [32]byte{9}, spec)
	if err != nil {
		t.Fatal(err)
	}
	// Recover the PCK leaf from the issued chain.
	leaf, _, err := parsePCKChain(src.pckChain)
	if err != nil {
		t.Fatal(err)
	}
	ext, ok := ParsePCKExtensions(leaf)
	if !ok {
		t.Fatal("no SGX extensions parsed from the shaped PCK certificate")
	}
	if !strings.EqualFold(hex.EncodeToString(ext.FMSPC[:]), hex.EncodeToString(spec.FMSPC)) {
		t.Fatalf("fmspc = %x", ext.FMSPC)
	}
	for i, c := range ext.TCBComponents {
		if c != spec.TCBComponents[i] {
			t.Fatalf("component %d = %d, want %d", i, c, spec.TCBComponents[i])
		}
	}
	if ext.PCESVN != spec.PCESVN {
		t.Fatalf("pcesvn = %d", ext.PCESVN)
	}
	// The quote's QE report body carries the spec's QE fields.
	var rd [sgxReportDataSize]byte
	quote, err := src.GetQuote(rd)
	if err != nil {
		t.Fatal(err)
	}
	q, err := ParseQuote(quote)
	if err != nil {
		t.Fatal(err)
	}
	if q.QEReport.MRSigner != spec.QEMRSigner || q.QEReport.ISVProdID != spec.QEISVProdID ||
		q.QEReport.ISVSVN != spec.QEISVSVN || q.QEReport.Attributes != spec.QEAttributes ||
		q.QEReport.MiscSelect != spec.QEMiscSelect {
		t.Fatalf("QE report body = %+v", q.QEReport)
	}
	// JSON round trip of the shaped node file keeps the spec.
	nf, err := auth.IssueNodeFileEx([32]byte{5}, spec)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(nf)
	if err != nil {
		t.Fatal(err)
	}
	var back SoftNodeFile
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	got, err := back.Spec()
	if err != nil {
		t.Fatal(err)
	}
	if got.QEISVSVN != spec.QEISVSVN || len(got.FMSPC) != 6 || got.TCBComponents != spec.TCBComponents {
		t.Fatalf("file spec round trip = %+v", got)
	}
}

// TestCollateralNoMatchingTCBLevelRejected: a platform whose TCB
// is below every level in the TCB info matches no level. That is
// a verification failure in its own right, so even a policy that
// allows every published status must reject it.
func TestCollateralNoMatchingTCBLevelRejected(t *testing.T) {
	fx := newCollateralFixture(t, hwSpec(4))
	v := fx.verifier()
	v.Policy = func() (TCBPolicy, bool) {
		return TCBPolicy{
			AllowedStatuses:   []string{"UpToDate", "SWHardeningNeeded", "OutOfDate", "ConfigurationNeeded"},
			QEAllowedStatuses: []string{"UpToDate", "OutOfDate"},
		}, true
	}
	err := fx.verify(t, v)
	if err == nil || !strings.Contains(err.Error(), "no TCB level") {
		t.Fatalf("expected no-matching-TCB-level rejection, got %v", err)
	}
}

// TestCollateralFutureIssueDateRejected: a TCB info whose issue
// date is still in the future is not yet valid, even though its
// signature verifies.
func TestCollateralFutureIssueDateRejected(t *testing.T) {
	spec := hwSpec(16)
	fx := newCollateralFixture(t, spec)
	// A document constructed with an issue date still in the
	// future, properly signed: the signature verifies, the
	// freshness check must not.
	key, chain, err := softCollateralSigner(fx.auth)
	if err != nil {
		t.Fatal(err)
	}
	content := softTCBInfoContent(fixtureDocSpec(spec), false,
		time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC))
	doc, err := signCollateralDoc(key, "tcbInfo", content)
	if err != nil {
		t.Fatal(err)
	}
	fx.provider.tcbJSON = doc
	fx.provider.tcbChain = chain
	v := fx.verifier()
	err = fx.verify(t, v)
	if err == nil || !strings.Contains(err.Error(), "not yet valid") {
		t.Fatalf("expected not-yet-valid rejection, got %v", err)
	}
}

// makeCRL builds a signed revocation list for tests, valid from
// an hour ago until a day from now.
func makeCRL(t *testing.T, issuer *x509.Certificate, key *ecdsa.PrivateKey, revoked ...*big.Int) []byte {
	t.Helper()
	return makeCRLAt(t, issuer, key, time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour), revoked...)
}

// makeCRLAt is makeCRL with the list's validity window given.
func makeCRLAt(t *testing.T, issuer *x509.Certificate, key *ecdsa.PrivateKey, thisUpdate, nextUpdate time.Time, revoked ...*big.Int) []byte {
	t.Helper()
	entries := make([]x509.RevocationListEntry, len(revoked))
	for i, serial := range revoked {
		entries[i] = x509.RevocationListEntry{SerialNumber: serial, RevocationTime: time.Now().Add(-time.Hour)}
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                thisUpdate,
		NextUpdate:                nextUpdate,
		RevokedCertificateEntries: entries,
	}, issuer, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestCollateralRevokedPCKLeafRejected: a PCK CRL issued by the
// chain's PCK CA that lists the PCK leaf's serial rejects the
// quote; the same CRL without the leaf in it accepts it, and a
// CRL whose signature does not verify against the CA rejects it.
// One quote source is used throughout, so the leaf serial the
// CRLs are built against is the verified quote's own.
func TestCollateralRevokedPCKLeafRejected(t *testing.T) {
	fx := newCollateralFixture(t, hwSpec(16))
	src, err := fx.auth.IssueNodeEx([32]byte{1}, [32]byte{9}, fx.spec)
	if err != nil {
		t.Fatal(err)
	}
	pckLeaf, _, err := parsePCKChain(src.pckChain)
	if err != nil {
		t.Fatal(err)
	}
	leafSerial := pckLeaf.SerialNumber
	otherSerial := big.NewInt(424242)
	verify := func() error {
		id, err := GenerateIdentity(src, [32]byte{})
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := id.Leaf()
		if err != nil {
			t.Fatal(err)
		}
		v := fx.verifier()
		_, err = v.VerifyLeaf(leaf)
		return err
	}

	// Control: a valid platform CRL that does not list the leaf.
	fx.provider.pckCRLs = map[string][]byte{
		"platform": makeCRL(t, fx.auth.interCert, fx.auth.interKey, otherSerial),
	}
	if err := verify(); err != nil {
		t.Fatalf("platform rejected with a CRL that does not list its PCK leaf: %v", err)
	}

	// The leaf is listed: rejected.
	fx.provider.pckCRLs["platform"] = makeCRL(t, fx.auth.interCert, fx.auth.interKey, leafSerial)
	if err := verify(); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected PCK revocation rejection, got %v", err)
	}

	// The listing CRL's signature is corrupted: rejected.
	bad := makeCRL(t, fx.auth.interCert, fx.auth.interKey, otherSerial)
	bad[len(bad)-1] ^= 0xff
	fx.provider.pckCRLs["platform"] = bad
	if err := verify(); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("expected PCK CRL signature rejection, got %v", err)
	}
}

// TestCollateralRevokedIntermediateRejected: a root CA CRL that
// lists the chain's intermediate CA rejects the quote.
func TestCollateralRevokedIntermediateRejected(t *testing.T) {
	fx := newCollateralFixture(t, hwSpec(16))
	fx.provider.rootCRL = makeCRL(t, fx.auth.RootCert, fx.auth.rootKey, fx.auth.interCert.SerialNumber)
	v := fx.verifier()
	err := fx.verify(t, v)
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected root CA CRL revocation rejection, got %v", err)
	}
}

// whitespaceTailedCRL generates CRLs until one is produced
// whose DER encoding ends in an ASCII whitespace byte, and
// returns it. x509.CreateRevocationList signs with ECDSA, whose
// signature bytes vary per call, so the loop terminates quickly
// in practice (about one in forty encodings qualifies).
func whitespaceTailedCRL(t *testing.T, issuer *x509.Certificate, key *ecdsa.PrivateKey, revoked ...*big.Int) []byte {
	t.Helper()
	for i := 0; i < 10000; i++ {
		der := makeCRL(t, issuer, key, revoked...)
		switch der[len(der)-1] {
		case '\t', '\n', '\v', '\f', '\r', ' ':
			return der
		}
	}
	t.Fatal("no whitespace-tailed CRL generated")
	return nil
}

// TestParseCollateralCRLForms: the parser accepts a CRL in each
// encoding PCS serves (raw DER, PEM, hex-encoded DER), and a DER
// encoding that ends in a whitespace byte still parses: that
// byte is part of the encoding (the last signature byte), not
// padding, and must not be trimmed away.
func TestParseCollateralCRLForms(t *testing.T) {
	fx := newCollateralFixture(t, hwSpec(16))
	der := makeCRL(t, fx.auth.interCert, fx.auth.interKey, big.NewInt(424242))
	forms := map[string][]byte{
		"DER": der,
		"PEM": pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}),
		"hex": []byte(hex.EncodeToString(der)),
	}
	for name, raw := range forms {
		crl, err := parseCollateralCRL(raw)
		if err != nil {
			t.Fatalf("%s form: %v", name, err)
		}
		if len(crl.RevokedCertificateEntries) != 1 {
			t.Fatalf("%s form: %d revoked entries", name, len(crl.RevokedCertificateEntries))
		}
	}
	tailed := whitespaceTailedCRL(t, fx.auth.interCert, fx.auth.interKey, big.NewInt(424242))
	if _, err := parseCollateralCRL(tailed); err != nil {
		t.Fatalf("whitespace-tailed DER CRL rejected: %v", err)
	}
}

// TestCollateralRevokedPCKLeafWhitespaceTailedCRL is the
// deterministic form of an intermittent failure: a revoking PCK
// CRL whose DER encoding ends in a whitespace byte was silently
// skipped (the encoding was corrupted by whitespace trimming,
// the parse failed, and the parse failure was treated as
// skippable), so the revoked PCK leaf was accepted.
func TestCollateralRevokedPCKLeafWhitespaceTailedCRL(t *testing.T) {
	fx := newCollateralFixture(t, hwSpec(16))
	src, err := fx.auth.IssueNodeEx([32]byte{1}, [32]byte{9}, fx.spec)
	if err != nil {
		t.Fatal(err)
	}
	pckLeaf, _, err := parsePCKChain(src.pckChain)
	if err != nil {
		t.Fatal(err)
	}
	fx.provider.pckCRLs = map[string][]byte{
		"platform": whitespaceTailedCRL(t, fx.auth.interCert, fx.auth.interKey, pckLeaf.SerialNumber),
	}
	id, err := GenerateIdentity(src, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := id.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	v := fx.verifier()
	if _, err := v.VerifyLeaf(leaf); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected PCK revocation rejection, got %v", err)
	}
}

// rewriteQuoteSource wraps a quote source and rewrites each
// quote it issues before returning it.
type rewriteQuoteSource struct {
	inner   QuoteSource
	rewrite func([]byte) []byte
}

func (s rewriteQuoteSource) GetQuote(rd [sgxReportDataSize]byte) ([]byte, error) {
	q, err := s.inner.GetQuote(rd)
	if err != nil {
		return nil, err
	}
	return s.rewrite(q), nil
}

// reorderQuoteCertData returns the quote with its certification
// data's PCK chain presented in the given certificate order
// (indexes into the originally presented chain). The quote
// signature does not cover the certification data, so the
// reordered quote is exactly what a presenter choosing the chain
// order could submit.
func reorderQuoteCertData(t *testing.T, quote []byte, order []int) []byte {
	t.Helper()
	out := append([]byte{}, quote...)
	sigLen := int(binary.LittleEndian.Uint32(out[sigDataLenOff:sigDataOff]))
	sig := out[sigDataOff : sigDataOff+sigLen]
	off := ecdsaSigLen + ecdsaPubKeyLen + reportBodyLen + ecdsaSigLen
	authSize := int(binary.LittleEndian.Uint16(sig[off : off+2]))
	off += 2 + authSize
	certSize := int(binary.LittleEndian.Uint32(sig[off+2 : off+6]))
	certData := sig[off+6 : off+6+certSize]
	var blocks [][]byte
	rest := certData
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		blocks = append(blocks, pem.EncodeToMemory(block))
	}
	if len(blocks) != len(order) {
		t.Fatalf("presented chain has %d certificates, order names %d", len(blocks), len(order))
	}
	var reordered []byte
	for _, i := range order {
		reordered = append(reordered, blocks[i]...)
	}
	if len(reordered) != certSize {
		t.Fatalf("reordered chain is %d bytes, presented chain %d", len(reordered), certSize)
	}
	copy(sig[off+6:off+6+certSize], reordered)
	return out
}

// TestCollateralReorderedChainRevokedLeafRejected is the
// regression test for revocation running against the
// presenter-ordered chain: a quote presenting its PCK chain as
// [leaf, root, CA] with the leaf revoked in the CA's CRL was
// accepted, because the checks took the second presented
// certificate (the root) as the leaf's CA and skipped the CA's
// CRL on the issuer mismatch. Revocation now runs against the
// verified chain, in which the CA is the leaf's actual issuer
// wherever the presenter put it.
func TestCollateralReorderedChainRevokedLeafRejected(t *testing.T) {
	fx := newCollateralFixture(t, hwSpec(16))
	src, err := fx.auth.IssueNodeEx([32]byte{1}, [32]byte{9}, fx.spec)
	if err != nil {
		t.Fatal(err)
	}
	pckLeaf, _, err := parsePCKChain(src.pckChain)
	if err != nil {
		t.Fatal(err)
	}
	reordered := rewriteQuoteSource{inner: src, rewrite: func(q []byte) []byte {
		return reorderQuoteCertData(t, q, []int{0, 2, 1})
	}}
	verify := func() error {
		id, err := GenerateIdentity(reordered, [32]byte{})
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := id.Leaf()
		if err != nil {
			t.Fatal(err)
		}
		v := fx.verifier()
		_, err = v.VerifyLeaf(leaf)
		return err
	}

	// Control: the reordered presentation verifies while the
	// leaf is not revoked.
	if err := verify(); err != nil {
		t.Fatalf("reordered chain rejected without revocation: %v", err)
	}

	// The leaf is revoked by its issuing CA: rejected, wherever
	// the presenter placed the CA in the chain.
	fx.provider.pckCRLs = map[string][]byte{
		"platform": makeCRL(t, fx.auth.interCert, fx.auth.interKey, pckLeaf.SerialNumber),
	}
	if err := verify(); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected PCK revocation rejection for the reordered chain, got %v", err)
	}
}

// TestCollateralStalePCKCRLRejected: a CRL is enforced only
// within the validity window it declares for itself. A list
// whose nextUpdate has passed is stale, and a list whose
// thisUpdate is still in the future is not yet valid; both fail
// the verification.
func TestCollateralStalePCKCRLRejected(t *testing.T) {
	fx := newCollateralFixture(t, hwSpec(16))
	now := time.Now()
	fx.provider.pckCRLs = map[string][]byte{
		"platform": makeCRLAt(t, fx.auth.interCert, fx.auth.interKey,
			now.Add(-2*time.Hour), now.Add(-time.Hour)),
	}
	if err := fx.verify(t, fx.verifier()); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("expected stale PCK CRL rejection, got %v", err)
	}
	fx.provider.pckCRLs = map[string][]byte{
		"platform": makeCRLAt(t, fx.auth.interCert, fx.auth.interKey,
			now.Add(time.Hour), now.Add(25*time.Hour)),
	}
	if err := fx.verify(t, fx.verifier()); err == nil || !strings.Contains(err.Error(), "not yet valid") {
		t.Fatalf("expected not-yet-valid PCK CRL rejection, got %v", err)
	}
}

// TestCollateralMissingCRLFailsVerification: revocation is
// fail-closed. Without the root CA CRL the verification fails,
// and without any PCK CRL issued by the leaf's CA it fails too:
// an unexamined revocation state proves nothing.
func TestCollateralMissingCRLFailsVerification(t *testing.T) {
	fx := newCollateralFixture(t, hwSpec(16))
	fx.provider.rootCRL = nil
	if err := fx.verify(t, fx.verifier()); err == nil || !strings.Contains(err.Error(), "root CA CRL") {
		t.Fatalf("expected missing root CA CRL rejection, got %v", err)
	}

	fx = newCollateralFixture(t, hwSpec(16))
	fx.provider.pckCRLs = map[string][]byte{}
	if err := fx.verify(t, fx.verifier()); err == nil || !strings.Contains(err.Error(), "could not be obtained") {
		t.Fatalf("expected missing PCK CRL rejection, got %v", err)
	}
}

// TestCollateralURLChangeDropsCachedDocuments: the collateral
// base URL source is consulted on every verification, and a URL
// change drops every cached document before further use: after
// the endpoint moves, the old endpoint's (permissive) documents
// are never served again.
func TestCollateralURLChangeDropsCachedDocuments(t *testing.T) {
	fx := newCollateralFixture(t, hwSpec(16))
	src, err := fx.auth.IssueNodeEx([32]byte{1}, [32]byte{9}, fx.spec)
	if err != nil {
		t.Fatal(err)
	}
	pckLeaf, _, err := parsePCKChain(src.pckChain)
	if err != nil {
		t.Fatal(err)
	}
	serve := func(pckCRL []byte) *httptest.Server {
		mux := http.NewServeMux()
		mux.HandleFunc("/sgx/certification/v4/tcb", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("SGX-TCB-Info-Issuer-Chain", url.QueryEscape(string(fx.docs.IssuerChainPEM)))
			_, _ = w.Write(fx.docs.TCBInfoJSON)
		})
		mux.HandleFunc("/sgx/certification/v4/qe/identity", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("SGX-QE-Identity-Issuer-Chain", url.QueryEscape(string(fx.docs.IssuerChainPEM)))
			_, _ = w.Write(fx.docs.QEIdentityJSON)
		})
		mux.HandleFunc("/sgx/certification/v4/rootcacrl", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(fx.docs.RootCACRL)
		})
		mux.HandleFunc("/sgx/certification/v4/pckcrl", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(pckCRL)
		})
		return httptest.NewServer(mux)
	}
	permissive := serve(fx.docs.PCKCRL)
	defer permissive.Close()
	revoking := serve(makeCRL(t, fx.auth.interCert, fx.auth.interKey, pckLeaf.SerialNumber))
	defer revoking.Close()

	current := permissive.URL
	provider := NewHTTPCollateralProvider("")
	provider.BaseURLSource = func() string { return current }
	v := &Verifier{
		AnchorHook: func() *x509.Certificate { return fx.auth.RootCert },
		Collateral: provider,
	}
	verify := func() error {
		id, err := GenerateIdentity(src, [32]byte{})
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := id.Leaf()
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.VerifyLeaf(leaf)
		return err
	}
	if err := verify(); err != nil {
		t.Fatalf("verification through the first endpoint failed: %v", err)
	}
	// The endpoint moves to one whose PCK CRL revokes the leaf.
	// The first endpoint's cached (empty) CRL must not be served:
	// the verification now fails.
	current = revoking.URL
	if err := verify(); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected revocation rejection after the collateral URL change, got %v", err)
	}
}

// TestCollateralProviderStaleDocumentRefetch: a cached TCB info
// document is served only within the lifetime it declares. Once
// its nextUpdate passes, the provider refetches; a failed
// refetch is an error, never the stale document.
func TestCollateralProviderStaleDocumentRefetch(t *testing.T) {
	fx := newCollateralFixture(t, hwSpec(16))
	key, _, err := softCollateralSigner(fx.auth)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	doc, err := signCollateralDoc(key, "tcbInfo",
		softTCBInfoContent(fixtureDocSpec(fx.spec), false, t0.Add(-time.Hour), t0.Add(time.Hour)))
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	fail := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if fail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("SGX-TCB-Info-Issuer-Chain", url.QueryEscape(string(fx.docs.IssuerChainPEM)))
		_, _ = w.Write(doc)
	}))
	defer srv.Close()

	now := t0
	provider := NewHTTPCollateralProvider(srv.URL)
	provider.Now = func() time.Time { return now }
	var fmspc [6]byte
	copy(fmspc[:], fixtureDocSpec(fx.spec).FMSPC)
	if _, _, err := provider.TCBInfo(context.Background(), fmspc); err != nil {
		t.Fatalf("first fetch: %v", err)
	}
	if _, _, err := provider.TCBInfo(context.Background(), fmspc); err != nil {
		t.Fatalf("cached fetch: %v", err)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("cached document refetched early: %d fetches", n)
	}
	// Past the document's nextUpdate, with the endpoint failing:
	// the stale document must not be served.
	now = t0.Add(2 * time.Hour)
	fail = true
	if _, _, err := provider.TCBInfo(context.Background(), fmspc); err == nil {
		t.Fatal("stale TCB info served after its nextUpdate when the refetch failed")
	}
	if n := hits.Load(); n != 2 {
		t.Fatalf("expected exactly one refetch attempt, got %d fetches", n)
	}
}

// TestCollateralUnparseablePCKCRLRejected: a fetched PCK CRL
// that does not parse is a verification failure, not a skip.
func TestCollateralUnparseablePCKCRLRejected(t *testing.T) {
	fx := newCollateralFixture(t, hwSpec(16))
	fx.provider.pckCRLs = map[string][]byte{
		"platform": []byte("this is not a revocation list"),
	}
	v := fx.verifier()
	err := fx.verify(t, v)
	if err == nil || !strings.Contains(err.Error(), "PCK CRL") {
		t.Fatalf("expected unparseable PCK CRL rejection, got %v", err)
	}
}

// TestEnclaveAttributesEnforced: the ISV report body's enclave
// attributes are checked on every quote: a debug enclave, an
// uninitialized enclave, and an enclave without the legacy XFRM
// bits are all rejected; a normal enclave is accepted.
func TestEnclaveAttributesEnforced(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	verify := func(attrs [16]byte) error {
		src, err := auth.IssueNodeEx([32]byte{1}, [32]byte{9}, SoftSpec{ISVAttributes: attrs})
		if err != nil {
			t.Fatal(err)
		}
		id, err := GenerateIdentity(src, [32]byte{})
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := id.Leaf()
		if err != nil {
			t.Fatal(err)
		}
		v := softVerifier(t, auth)
		_, err = v.VerifyLeaf(leaf)
		return err
	}
	if err := verify([16]byte{0: 0x05, 8: 0x03}); err != nil {
		t.Fatalf("normal enclave attributes rejected: %v", err)
	}
	if err := verify([16]byte{0: 0x07, 8: 0x03}); err == nil || !strings.Contains(err.Error(), "debug") {
		t.Fatalf("expected debug enclave rejection, got %v", err)
	}
	if err := verify([16]byte{0: 0x04, 8: 0x03}); err == nil || !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("expected uninitialized enclave rejection, got %v", err)
	}
	if err := verify([16]byte{0: 0x05, 8: 0x00}); err == nil || !strings.Contains(err.Error(), "XFRM") {
		t.Fatalf("expected XFRM rejection, got %v", err)
	}
}

// TestParseQuoteV4: quote version 4 shares the parsed layout with
// version 3; the platform TCB fields come from the report body
// and the header.
func TestParseQuoteV4(t *testing.T) {
	raw := make([]byte, sigDataOff+ecdsaSigLen+ecdsaPubKeyLen+reportBodyLen+ecdsaSigLen+2)
	binary.LittleEndian.PutUint16(raw[0:2], 4)
	binary.LittleEndian.PutUint16(raw[10:12], 0x1234)
	body := raw[quoteHeaderLen:quoteSignedLen]
	for i := range 16 {
		body[i] = byte(20 + i)
	}
	body[attributesOff] = 0x05
	body[attributesOff+8] = 0x03
	q, err := ParseQuote(raw)
	if err != nil {
		t.Fatalf("version 4 quote rejected: %v", err)
	}
	if q.PCESVN != 0x1234 {
		t.Fatalf("pcesvn = %#x", q.PCESVN)
	}
	if q.CPUSVN[0] != 20 || q.CPUSVN[15] != 35 {
		t.Fatalf("cpusvn = %v", q.CPUSVN)
	}
	binary.LittleEndian.PutUint16(raw[0:2], 5)
	if _, err := ParseQuote(raw); err == nil {
		t.Fatal("version 5 quote accepted")
	}
}

// TestCollateralOverHTTP: the HTTP provider serves the fixture's
// documents under the PCS v4 paths, with the issuer chains in the
// alternate header names some PCS generations use, and both CRL
// endpoints (revocation is fail-closed: without them the
// verification cannot succeed). A hardware-shaped quote verifies
// end to end through it.
func TestCollateralOverHTTP(t *testing.T) {
	fx := newCollateralFixture(t, hwSpec(16))
	mux := http.NewServeMux()
	mux.HandleFunc("/sgx/certification/v4/tcb", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("TCB-Info-Issuer-Chain", url.QueryEscape(string(fx.provider.tcbChain)))
		_, _ = w.Write(fx.provider.tcbJSON)
	})
	mux.HandleFunc("/sgx/certification/v4/qe/identity", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("SGX-Enclave-Identity-Issuer-Chain", url.QueryEscape(string(fx.provider.qeChain)))
		_, _ = w.Write(fx.provider.qeJSON)
	})
	mux.HandleFunc("/sgx/certification/v4/rootcacrl", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(fx.provider.rootCRL)
	})
	mux.HandleFunc("/sgx/certification/v4/pckcrl", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(fx.docs.PCKCRL)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	provider := NewHTTPCollateralProvider(srv.URL)
	v := &Verifier{
		AnchorHook: func() *x509.Certificate { return fx.auth.RootCert },
		Collateral: provider,
	}
	if err := fx.verify(t, v); err != nil {
		t.Fatalf("quote rejected through the HTTP collateral provider: %v", err)
	}
}

// The default policy reaches down to the cloud platforms'
// baseline: ConfigurationAndSWHardeningNeeded is the lowest
// TCB state the cloud platforms present, so an unconfigured
// deployment must accept it for the platform and the QE alike,
// or it cannot form at all. Worse states stay rejected.
func TestDefaultTCBPolicyAcceptsCloudBaseline(t *testing.T) {
	p := DefaultTCBPolicy()
	for _, s := range []string{"UpToDate", "ConfigurationAndSWHardeningNeeded"} {
		if !p.Allows(s) {
			t.Fatalf("default policy rejects platform status %q", s)
		}
		if !p.AllowsQE(s) {
			t.Fatalf("default policy rejects QE status %q", s)
		}
	}
	for _, s := range []string{"OutOfDate", "Revoked", "SWHardeningNeeded", "ConfigurationNeeded"} {
		if p.Allows(s) {
			t.Fatalf("default policy accepts platform status %q", s)
		}
		if p.AllowsQE(s) {
			t.Fatalf("default policy accepts QE status %q", s)
		}
	}
	if p.AllowDebug {
		t.Fatal("default policy allows debug enclaves")
	}
}
