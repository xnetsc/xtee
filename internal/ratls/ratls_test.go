package ratls

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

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
	v := &Verifier{Roots: auth.RootPool()}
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
	if err := VerifyQuoteSignatureChain(quote, auth.RootPool()); err != nil {
		t.Fatalf("untampered quote failed: %v", err)
	}
	quote[100] ^= 0xff // inside the report body, covered by the quote signature
	if err := VerifyQuoteSignatureChain(quote, auth.RootPool()); err == nil {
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
	v := &Verifier{Roots: auth.RootPool()}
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
	v := &Verifier{Roots: auth.RootPool()}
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
