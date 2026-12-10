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
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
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

// signCollateral signs a collateral document body (a complete JSON
// object without its signature member) and returns the full
// document with the signature member appended, in the shape Intel
// PCS serves.
func signCollateral(t *testing.T, key *ecdsa.PrivateKey, body string) []byte {
	t.Helper()
	h := sha256.Sum256([]byte(body))
	sig, err := rawECDSASign(key, h[:])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(body, "}") {
		t.Fatal("collateral body must be a JSON object")
	}
	return []byte(strings.TrimSuffix(body, "}") + `,"signature":"` + hex.EncodeToString(sig) + `"}`)
}

func repeatSVN(svn, n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = fmt.Sprintf(`{"svn":%d}`, svn)
	}
	return strings.Join(parts, ",")
}

// tcbInfoBody builds a TCB Info document (without signature) with
// two levels: a top level at component SVN 16 / PCESVN 16 with
// status UpToDate, and a lower level at SVN 8 with status
// SWHardeningNeeded.
func tcbInfoBody(fmspc [6]byte) string {
	return fmt.Sprintf(`{"id":"SGX","version":3,"issueDate":"2026-01-01T00:00:00Z","nextUpdate":"2026-02-01T00:00:00Z","fmspc":"%X","pceId":"0000","tcbType":0,"tcbLevels":[`+
		`{"tcb":{"sgxtcbcomponents":[%s],"pcesvn":16},"tcbDate":"2026-01-01T00:00:00Z","tcbStatus":"UpToDate","advisoryIDs":[]},`+
		`{"tcb":{"sgxtcbcomponents":[%s],"pcesvn":8},"tcbDate":"2025-06-01T00:00:00Z","tcbStatus":"SWHardeningNeeded","advisoryIDs":[]}]}`,
		fmspc, repeatSVN(16, 16), repeatSVN(8, 16))
}

// qeIdentityBody builds a QE Identity document (without signature)
// for the QE described by spec: same MRSIGNER and product id, all
// attributes significant under an all-ones mask, and two TCB
// levels, the top one at the spec's own ISVSVN.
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
	auth     *SoftAuthority
	provider *fakeCollateralProvider
	spec     SoftSpec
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
		tcbJSON:  signCollateral(t, signerKey, tcbInfoBody(fmspc)),
		tcbChain: chain,
		qeJSON:   signCollateral(t, signerKey, qeIdentityBody(spec)),
		qeChain:  chain,
	}
	return &collateralFixture{auth: auth, provider: provider, spec: spec}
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
	v := &Verifier{Roots: fx.auth.RootPool(), Collateral: fx.provider}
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
	v := &Verifier{Roots: fx.auth.RootPool(), Collateral: fx.provider}
	err := fx.verify(t, v)
	if err == nil || !strings.Contains(err.Error(), "SWHardeningNeeded") {
		t.Fatalf("expected SWHardeningNeeded rejection under the default policy, got %v", err)
	}

	// A configured policy listing the status accepts it.
	v = &Verifier{
		Roots:      fx.auth.RootPool(),
		Collateral: fx.provider,
		Policy: func() (TCBPolicy, bool) {
			return TCBPolicy{
				AllowedStatuses:   []string{"UpToDate", "SWHardeningNeeded"},
				QEAllowedStatuses: []string{"UpToDate"},
			}, true
		},
	}
	if err := fx.verify(t, v); err != nil {
		t.Fatalf("platform rejected despite policy allowing its status: %v", err)
	}

	// A policy getter that reports no policy falls back to the
	// strict default.
	v = &Verifier{
		Roots:      fx.auth.RootPool(),
		Collateral: fx.provider,
		Policy:     func() (TCBPolicy, bool) { return TCBPolicy{}, false },
	}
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
	fx.provider.qeJSON = signCollateral(t, signerKey, qeIdentityBody(bad))
	fx.provider.qeChain = chain
	v := &Verifier{Roots: auth.RootPool(), Collateral: fx.provider}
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
	v := &Verifier{Roots: fx.auth.RootPool(), Collateral: fx.provider}
	err := fx.verify(t, v)
	if err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("expected collateral signature rejection, got %v", err)
	}
}

func TestCollateralSkippedForSoftwareQuote(t *testing.T) {
	// A plain software quote carries no SGX extensions: collateral
	// is not applicable, the provider is never consulted, and the
	// quote verifies exactly as before.
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	provider := &fakeCollateralProvider{}
	id := testIdentity(t, auth, [32]byte{1})
	leaf, err := id.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	v := &Verifier{Roots: auth.RootPool(), Collateral: provider}
	if _, err := v.VerifyLeaf(leaf); err != nil {
		t.Fatalf("software quote rejected with a collateral provider set: %v", err)
	}
	if provider.tcbCalls != 0 || provider.qeIDCalls != 0 {
		t.Fatal("collateral provider consulted for a software quote")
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
		return &Verifier{Roots: fx.auth.RootPool(), Collateral: fx.provider}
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
