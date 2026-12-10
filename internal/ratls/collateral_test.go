package ratls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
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
	"testing"
	"time"
)

// The tests in this file exercise DCAP collateral verification end
// to end in software: a hardware-shaped software quote (PCK
// certificate with SGX extensions, QE report body with identity
// fields) is verified against TCB Info and QE Identity documents
// signed by a test chain rooted in the same software authority that
// issued the quote.

type fakeCollateralProvider struct {
	tcbJSON   []byte
	tcbChain  []byte
	qeJSON    []byte
	qeChain   []byte
	rootCRL   []byte
	pckCRLs   map[string][]byte
	tcbCalls  int
	qeIDCalls int
}

func (f *fakeCollateralProvider) TCBInfo(ctx context.Context, fmspc [6]byte) ([]byte, []byte, error) {
	f.tcbCalls++
	return f.tcbJSON, f.tcbChain, nil
}

func (f *fakeCollateralProvider) QEIdentity(ctx context.Context) ([]byte, []byte, error) {
	f.qeIDCalls++
	return f.qeJSON, f.qeChain, nil
}

// RootCACRL returns the fixture's root CA CRL, or an error when
// none is set, which the revocation checks treat as unavailable
// and skip.
func (f *fakeCollateralProvider) RootCACRL(ctx context.Context) ([]byte, error) {
	if f.rootCRL == nil {
		return nil, fmt.Errorf("no root CA CRL in fixture")
	}
	return f.rootCRL, nil
}

// PCKCRL returns the fixture's CRL for one PCK CA, or an error
// when none is set.
func (f *fakeCollateralProvider) PCKCRL(ctx context.Context, ca string) ([]byte, error) {
	if f.pckCRLs == nil || f.pckCRLs[ca] == nil {
		return nil, fmt.Errorf("no %s PCK CRL in fixture", ca)
	}
	return f.pckCRLs[ca], nil
}

// collateralSigner creates a collateral signing key and certificate
// under the authority's intermediate, plus the PEM issuer chain
// (leaf, then intermediate) a provider would return.
func collateralSigner(t *testing.T, auth *SoftAuthority) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(77),
		Subject:               pkix.Name{CommonName: "SGX TCB Signing"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, auth.interCert, &key.PublicKey, auth.interKey)
	if err != nil {
		t.Fatal(err)
	}
	chain := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: auth.interCert.Raw})...,
	)
	return key, chain
}

// signCollateral signs a collateral document's signed content
// (the inner JSON object) and returns the full document in the
// shape Intel PCS serves: the content under its member name next
// to the signature member, the signature computed over the content
// bytes exactly as they appear.
func signCollateral(t *testing.T, key *ecdsa.PrivateKey, member, content string) []byte {
	t.Helper()
	h := sha256.Sum256([]byte(content))
	sig, err := rawECDSASign(key, h[:])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(content, "{") || !strings.HasSuffix(content, "}") {
		t.Fatal("collateral content must be a JSON object")
	}
	return []byte(`{"` + member + `":` + content + `,"signature":"` + hex.EncodeToString(sig) + `"}`)
}

func repeatSVN(svn, n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf(`{"svn":%d}`, svn)
	}
	return strings.Join(parts, ",")
}

// tcbInfoBody builds the signed content of a TCB Info document
// (the tcbInfo member's value) with two levels: a top level at
// component SVN 16 / PCESVN 16 with status UpToDate, and a lower
// level at SVN 8 with status SWHardeningNeeded.
func tcbInfoBody(fmspc [6]byte) string {
	return fmt.Sprintf(`{"id":"SGX","version":3,"issueDate":"2026-01-01T00:00:00Z","nextUpdate":"2026-02-01T00:00:00Z","fmspc":"%X","pceId":"0000","tcbType":0,"tcbLevels":[`+
		`{"tcb":{"sgxtcbcomponents":[%s],"pcesvn":16},"tcbDate":"2026-01-01T00:00:00Z","tcbStatus":"UpToDate","advisoryIDs":[]},`+
		`{"tcb":{"sgxtcbcomponents":[%s],"pcesvn":8},"tcbDate":"2025-06-01T00:00:00Z","tcbStatus":"SWHardeningNeeded","advisoryIDs":[]}]}`,
		fmspc, repeatSVN(16, 16), repeatSVN(8, 16))
}

// qeIdentityBody builds the signed content of a QE Identity
// document (the enclaveIdentity member's value) for the QE
// described by spec: same MRSIGNER and product id, all attributes
// significant under an all-ones mask, and two TCB levels, the top
// one at the spec's own ISVSVN.
func qeIdentityBody(spec SoftSpec) string {
	attrs := strings.ToUpper(hex.EncodeToString(spec.QEAttributes[:]))
	return fmt.Sprintf(`{"id":"QE","version":2,"issueDate":"2026-01-01T00:00:00Z","nextUpdate":"2026-02-01T00:00:00Z",`+
		`"miscselect":"%08X","miscselectMask":"FFFFFFFF","attributes":"%s","attributesMask":"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",`+
		`"mrsigner":"%X","isvprodid":%d,"tcbLevels":[`+
		`{"tcb":{"isvsvn":%d},"tcbDate":"2026-01-01T00:00:00Z","tcbStatus":"UpToDate"},`+
		`{"tcb":{"isvsvn":1},"tcbDate":"2025-01-01T00:00:00Z","tcbStatus":"OutOfDate"}]}`,
		spec.QEMiscSelect, attrs, spec.QEMRSigner, spec.QEISVProdID, spec.QEISVSVN)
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
	auth        *SoftAuthority
	provider    *fakeCollateralProvider
	spec        SoftSpec
	signerKey   *ecdsa.PrivateKey
	signerChain []byte
}

func newCollateralFixture(t *testing.T, spec SoftSpec) *collateralFixture {
	t.Helper()
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	signerKey, chain := collateralSigner(t, auth)
	var fmspc [6]byte
	copy(fmspc[:], spec.FMSPC)
	provider := &fakeCollateralProvider{
		tcbJSON:  signCollateral(t, signerKey, "tcbInfo", tcbInfoBody(fmspc)),
		tcbChain: chain,
		qeJSON:   signCollateral(t, signerKey, "enclaveIdentity", qeIdentityBody(spec)),
		qeChain:  chain,
	}
	return &collateralFixture{auth: auth, provider: provider, spec: spec, signerKey: signerKey, signerChain: chain}
}

// verifier returns a verifier for the fixture: the anchor hook
// accepts the fixture authority's root as the Intel anchor, and
// the fixture's fake PCS is the collateral provider, so every
// verification section runs on the software chain.
func (f *collateralFixture) verifier() *Verifier {
	v := softVerifier(f.auth)
	v.Collateral = f.provider
	return v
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
	// Rebuild the QE identity with a different MRSIGNER, properly
	// signed: the signature verifies, the identity check must not.
	auth := fx.auth
	signerKey, chain := collateralSigner(t, auth)
	bad := spec
	bad.QEMRSigner = [32]byte{0x77}
	fx.provider.qeJSON = signCollateral(t, signerKey, "enclaveIdentity", qeIdentityBody(bad))
	fx.provider.qeChain = chain
	v := fx.verifier()
	err := fx.verify(t, v)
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

// TestCollateralMissingExtensionsRejected: with a collateral
// provider configured, a PCK certificate without SGX extensions
// cannot be evaluated, and that is a verification failure, not a
// skip. Without a provider the same quote verifies: the gate is
// the provider, and it applies to every quote alike.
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
	v := softVerifier(auth)
	v.Collateral = &fakeCollateralProvider{}
	if _, err := v.VerifyLeaf(leaf); err == nil || !strings.Contains(err.Error(), "no SGX extensions") {
		t.Fatalf("expected missing-extensions rejection with a provider configured, got %v", err)
	}
	if _, err := softVerifier(auth).VerifyLeaf(leaf); err != nil {
		t.Fatalf("extension-less quote rejected without a provider: %v", err)
	}
}

// TestCollateralRunsForDefaultSoftwareQuote: a software quote
// with the default platform profile carries the full platform
// description, so with a provider configured the collateral
// evaluation runs on it end to end (revocation, TCB info, QE
// identity) and the up to date platform is accepted.
func TestCollateralRunsForDefaultSoftwareQuote(t *testing.T) {
	fx := newCollateralFixture(t, defaultSoftSpec)
	if err := fx.verify(t, fx.verifier()); err != nil {
		t.Fatalf("default software platform rejected: %v", err)
	}
	if fx.provider.tcbCalls == 0 || fx.provider.qeIDCalls == 0 {
		t.Fatal("collateral provider was not consulted for the default software quote")
	}
}

// tcbInfoBodyOutOfDate builds the signed content of a TCB Info
// document whose top level sits above the default software
// platform (component SVN 24) and whose level at the platform's
// own SVN (16) is OutOfDate, so the default platform's status
// under it is OutOfDate.
func tcbInfoBodyOutOfDate(fmspc [6]byte) string {
	return fmt.Sprintf(`{"id":"SGX","version":3,"issueDate":"2026-01-01T00:00:00Z","nextUpdate":"2026-02-01T00:00:00Z","fmspc":"%X","pceId":"0000","tcbType":0,"tcbLevels":[`+
		`{"tcb":{"sgxtcbcomponents":[%s],"pcesvn":24},"tcbDate":"2026-01-01T00:00:00Z","tcbStatus":"UpToDate","advisoryIDs":[]},`+
		`{"tcb":{"sgxtcbcomponents":[%s],"pcesvn":16},"tcbDate":"2025-06-01T00:00:00Z","tcbStatus":"OutOfDate","advisoryIDs":[]}]}`,
		fmspc, repeatSVN(24, 16), repeatSVN(16, 16))
}

// TestCollateralOutOfDateHandshakeRefused: at handshake level on
// default-profile software quotes, the control handshake passes
// with the fixture's collateral, and when the fake PCS marks the
// software platform OutOfDate the handshake is refused under the
// default policy. The collateral section provably runs on the
// test path: nothing about the software quote exempts it.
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

	var fmspc [6]byte
	copy(fmspc[:], defaultSoftSpec.FMSPC)
	fx.provider.tcbJSON = signCollateral(t, fx.signerKey, "tcbInfo", tcbInfoBodyOutOfDate(fmspc))
	fx.provider.tcbChain = fx.signerChain

	clientErr, _ = handshakeBoth(t,
		newVerifier().ServerConfig(id, nil),
		newVerifier().ClientConfig(id, nil))
	if clientErr == nil || !strings.Contains(clientErr.Error(), "OutOfDate") {
		t.Fatalf("client accepted a server whose platform the collateral marks OutOfDate: %v", clientErr)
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
	signerKey, chain := collateralSigner(t, fx.auth)
	var fmspc [6]byte
	copy(fmspc[:], spec.FMSPC)
	body := strings.Replace(tcbInfoBody(fmspc), `"issueDate":"2026-01-01T00:00:00Z"`, `"issueDate":"2027-06-01T00:00:00Z"`, 1)
	fx.provider.tcbJSON = signCollateral(t, signerKey, "tcbInfo", body)
	fx.provider.tcbChain = chain
	v := fx.verifier()
	err := fx.verify(t, v)
	if err == nil || !strings.Contains(err.Error(), "not yet valid") {
		t.Fatalf("expected not-yet-valid rejection, got %v", err)
	}
}

// makeCRL builds a signed revocation list for tests.
func makeCRL(t *testing.T, issuer *x509.Certificate, key *ecdsa.PrivateKey, revoked ...*big.Int) []byte {
	t.Helper()
	entries := make([]x509.RevocationListEntry, len(revoked))
	for i, serial := range revoked {
		entries[i] = x509.RevocationListEntry{SerialNumber: serial, RevocationTime: time.Now().Add(-time.Hour)}
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                time.Now().Add(-time.Hour),
		NextUpdate:                time.Now().Add(24 * time.Hour),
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

// TestCollateralUnparseablePCKCRLRejected: only a CRL that
// cannot be fetched may be skipped. A fetched PCK CRL that does
// not parse is a verification failure, not a skip.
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
		v := softVerifier(auth)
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
// alternate header names some PCS generations use, and no CRL
// endpoints at all (the revocation checks skip unavailable
// lists). A hardware-shaped quote verifies end to end through it.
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
	srv := httptest.NewServer(mux)
	defer srv.Close()
	provider := NewHTTPCollateralProvider(srv.URL)
	v := softVerifier(fx.auth)
	v.Collateral = provider
	if err := fx.verify(t, v); err != nil {
		t.Fatalf("quote rejected through the HTTP collateral provider: %v", err)
	}
}
