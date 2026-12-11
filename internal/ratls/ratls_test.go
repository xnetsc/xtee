package ratls

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// softVerifier returns a verifier for the software chain: its
// anchor hook accepts the software authority's root as the Intel
// anchor (the one substitution in verification), and its
// collateral provider serves the document set the authority
// constructed for the default software platform, so collateral is
// fetched and evaluated on the software path exactly as on the
// hardware path.
func softVerifier(t *testing.T, auth *SoftAuthority) *Verifier {
	t.Helper()
	return &Verifier{
		AnchorHook: func() *x509.Certificate { return auth.RootCert },
		Collateral: softProvider(t, auth),
	}
}

func testIdentity(t *testing.T, auth *SoftAuthority, mr [32]byte) *Identity {
	t.Helper()
	src, err := auth.IssueNode(mr, [32]byte{9})
	if err != nil {
		t.Fatalf("issue node: %v", err)
	}
	id, err := GenerateIdentity(src, [32]byte{})
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	if id.Measurement != mr {
		t.Fatalf("measurement mismatch: got %x want %x", id.Measurement, mr)
	}
	return id
}

func TestQuoteChainVerifies(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	id := testIdentity(t, auth, [32]byte{1})
	v := softVerifier(t, auth)
	leaf, err := id.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	m, err := v.VerifyLeaf(leaf)
	if err != nil {
		t.Fatalf("verify leaf: %v", err)
	}
	if m != ([32]byte{1}) {
		t.Fatalf("measurement = %x", m)
	}
}

// TestAnchorSeamRequiredForSoftwareChain proves the anchor
// judgement is the one place the software chain is substituted:
// the same software chain is rejected as not Intel-anchored by a
// verifier without the anchor hook, and verifies with it. A hook
// naming a different authority's root does not accept the chain
// either: the hook accepts exactly its own root as the anchor.
func TestAnchorSeamRequiredForSoftwareChain(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	id := testIdentity(t, auth, [32]byte{1})
	leaf, err := id.Leaf()
	if err != nil {
		t.Fatal(err)
	}

	v := &Verifier{}
	if _, err := v.VerifyLeaf(leaf); err == nil || !strings.Contains(err.Error(), "does not anchor at the Intel SGX Root CA") {
		t.Fatalf("software chain accepted without the anchor hook, or rejected for another reason: %v", err)
	}

	if _, err := softVerifier(t, auth).VerifyLeaf(leaf); err != nil {
		t.Fatalf("software chain rejected with its anchor hook installed: %v", err)
	}

	other, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	v = &Verifier{AnchorHook: func() *x509.Certificate { return other.RootCert }}
	if _, err := v.VerifyLeaf(leaf); err == nil || !strings.Contains(err.Error(), "does not anchor at the Intel SGX Root CA") {
		t.Fatalf("software chain accepted under a different authority's anchor: %v", err)
	}
}

func TestTamperedQuoteFails(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	src, err := auth.IssueNode([32]byte{1}, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	var rd [sgxReportDataSize]byte
	rd[0] = 42
	quote, err := src.GetQuote(rd)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyQuoteSignatureChain(quote, softVerifier(t, auth)); err != nil {
		t.Fatalf("untampered quote failed: %v", err)
	}
	quote[100] ^= 0xff // inside the report body, covered by the quote signature
	if err := VerifyQuoteSignatureChain(quote, softVerifier(t, auth)); err == nil {
		t.Fatal("tampered quote verified successfully")
	}
}

func handshake(t *testing.T, serverCfg, clientCfg *tls.Config) error {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", serverCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	errCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err != nil {
			errCh <- err
			return
		}
		_, err = c.Write([]byte("pong"))
		errCh <- err
	}()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", ln.Addr().String(), clientCfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		return err
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return err
	}
	if string(buf) != "pong" {
		return errors.New("bad echo")
	}
	return <-errCh
}

func TestMutualHandshakeSameMeasurement(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	mr := [32]byte{7}
	a := testIdentity(t, auth, mr)
	b := testIdentity(t, auth, mr)
	v := softVerifier(t, auth)
	same := func(m [32]byte) error {
		if m != mr {
			return errors.New("wrong measurement")
		}
		return nil
	}
	if err := handshake(t, v.ServerConfig(a, same), v.ClientConfig(b, same)); err != nil {
		t.Fatalf("handshake: %v", err)
	}
}

func TestMutualHandshakeDifferentMeasurementRejected(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	a := testIdentity(t, auth, [32]byte{1})
	b := testIdentity(t, auth, [32]byte{2})
	v := softVerifier(t, auth)
	onlyOne := func(m [32]byte) error {
		if m != ([32]byte{1}) {
			return errors.New("wrong measurement")
		}
		return nil
	}
	// Server requires measurement 1, client presents 2: server must reject.
	if err := handshake(t, v.ServerConfig(a, onlyOne), v.ClientConfig(b, nil)); err == nil {
		t.Fatal("handshake with wrong client measurement succeeded")
	}
}

func testIdentityWithConfig(t *testing.T, auth *SoftAuthority, mr, cfg [32]byte) *Identity {
	t.Helper()
	src, err := auth.IssueNode(mr, [32]byte{9})
	if err != nil {
		t.Fatalf("issue node: %v", err)
	}
	id, err := GenerateIdentity(src, cfg)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	return id
}

// The configuration identity binds a certificate to the resolved
// configuration: a verifier that has resolved a configuration
// accepts only peers carrying the same identity. A peer carrying a
// different identity is rejected; a peer carrying none is rejected
// too, unless the verifier is the database HTTP listener's
// (AcceptMissingConfigID), which must let a host read the cached
// configuration before it can adopt it.
func TestConfigIdentityEnforcement(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	cfgA := [32]byte{0xA}
	cfgB := [32]byte{0xB}
	expecting := func(cfg [32]byte, acceptMissing bool) *Verifier {
		v := softVerifier(t, auth)
		v.ExpectedConfigID = func() ([32]byte, bool) {
			return cfg, true
		}
		v.AcceptMissingConfigID = acceptMissing
		return v
	}
	verify := func(v *Verifier, id *Identity) error {
		leaf, err := id.Leaf()
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.VerifyLeaf(leaf)
		return err
	}

	same := testIdentityWithConfig(t, auth, [32]byte{1}, cfgA)
	if leaf, err := same.Leaf(); err != nil {
		t.Fatal(err)
	} else if got, present := ExtractConfigID(leaf); !present || got != cfgA {
		t.Fatalf("ExtractConfigID = %x, %v; want %x, true", got, present, cfgA)
	}
	if err := verify(expecting(cfgA, false), same); err != nil {
		t.Fatalf("matching configuration identity rejected: %v", err)
	}

	other := testIdentityWithConfig(t, auth, [32]byte{1}, cfgB)
	if err := verify(expecting(cfgA, false), other); err == nil {
		t.Fatal("different configuration identity accepted")
	}
	if err := verify(expecting(cfgA, true), other); err == nil {
		t.Fatal("different configuration identity accepted by the missing-tolerant verifier")
	}

	none := testIdentityWithConfig(t, auth, [32]byte{1}, [32]byte{})
	if err := verify(expecting(cfgA, false), none); err == nil {
		t.Fatal("missing configuration identity accepted by the strict verifier")
	}
	if err := verify(expecting(cfgA, true), none); err != nil {
		t.Fatalf("missing configuration identity rejected by the missing-tolerant verifier: %v", err)
	}

	// A verifier that has not resolved a configuration yet imposes
	// no configuration identity check.
	unresolved := softVerifier(t, auth)
	unresolved.ExpectedConfigID = func() ([32]byte, bool) {
		return [32]byte{}, false
	}
	if err := verify(unresolved, other); err != nil {
		t.Fatalf("unresolved verifier rejected a peer: %v", err)
	}
}

func TestHardwareFirstFallsBackOnFailure(t *testing.T) {
	auth, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	soft, err := auth.IssueNode([32]byte{3}, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	src := &HardwareFirstSource{
		Hardware: GramineQuoteSource{}, // no SGX in the test environment: this attempt must really be made and really fail
		Software: soft,
	}
	id, err := GenerateIdentity(src, [32]byte{})
	if err != nil {
		t.Fatalf("generate identity via hardware-first source: %v", err)
	}
	used, hwErr := src.UsedSoftware()
	if !used {
		t.Fatal("expected software fallback to be used without hardware")
	}
	if hwErr == nil {
		t.Fatal("expected a recorded hardware error")
	}
	if id.Measurement != ([32]byte{3}) {
		t.Fatalf("measurement = %x", id.Measurement)
	}
}
