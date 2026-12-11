package ratls

import (
	"crypto/x509"
	"errors"
	"strings"
	"sync"
	"testing"
)

// flakySource fails its first failures GetQuote calls, then
// delegates. It stands in for a hardware quote source whose
// attestation service is not ready yet.
type flakySource struct {
	mu       sync.Mutex
	failures int
	inner    QuoteSource
}

func (s *flakySource) GetQuote(rd [sgxReportDataSize]byte) ([]byte, error) {
	s.mu.Lock()
	if s.failures > 0 {
		s.failures--
		s.mu.Unlock()
		return nil, errors.New("attestation service not ready")
	}
	s.mu.Unlock()
	return s.inner.GetQuote(rd)
}

type failSource struct{}

func (failSource) GetQuote([sgxReportDataSize]byte) ([]byte, error) {
	return nil, errors.New("no SGX hardware")
}

// TestHardwareFirstTransientFailure: a hardware failure does not
// latch. The first issuance falls back to the software source
// (and, while software is in effect, the anchor hook pattern the
// boot package installs trusts the software root); the next
// issuance retries hardware, succeeds, and from then the quotes
// are hardware quotes and the software root is NOT trusted.
func TestHardwareFirstTransientFailure(t *testing.T) {
	authHW, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	authSW, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	hwMeas := [32]byte{0xA1}
	swMeas := [32]byte{0xB2}
	hw, err := authHW.IssueNode(hwMeas, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	sw, err := authSW.IssueNode(swMeas, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	src := &HardwareFirstSource{
		Hardware: &flakySource{failures: 1, inner: hw},
		Software: sw,
	}
	// The anchor hook exactly as the boot package installs it:
	// the software root is answered only while the source's most
	// recent quote is a software quote.
	hook := func() *x509.Certificate {
		if src.LastWasSoftware() {
			return authSW.RootCert
		}
		return nil
	}
	v := &Verifier{AnchorHook: hook, Collateral: softProvider(t, authSW)}
	swID := testIdentity(t, authSW, swMeas)
	swLeaf, err := swID.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	rd := [sgxReportDataSize]byte{7}

	// First issuance: hardware not ready, software quote used.
	q1, err := src.GetQuote(rd)
	if err != nil {
		t.Fatal(err)
	}
	p1, err := ParseQuote(q1)
	if err != nil {
		t.Fatal(err)
	}
	if p1.MRENCLAVE != swMeas {
		t.Fatalf("first quote measurement = %x, want the software source's %x", p1.MRENCLAVE, swMeas)
	}
	if !src.LastWasSoftware() {
		t.Fatal("software fallback not recorded after the first issuance")
	}
	// While software is in effect, the software root is trusted.
	if _, err := v.VerifyLeaf(swLeaf); err != nil {
		t.Fatalf("software peer rejected while software quotes are in effect: %v", err)
	}

	// Second issuance: hardware has recovered and is used; the
	// failure did not latch.
	q2, err := src.GetQuote(rd)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := ParseQuote(q2)
	if err != nil {
		t.Fatal(err)
	}
	if p2.MRENCLAVE != hwMeas {
		t.Fatalf("second quote measurement = %x, want the hardware source's %x", p2.MRENCLAVE, hwMeas)
	}
	if src.LastWasSoftware() {
		t.Fatal("software still in effect after a hardware quote succeeded")
	}
	// With hardware quotes in effect, the software root is no
	// longer trusted, even though a software source and its root
	// remain configured.
	if _, err := v.VerifyLeaf(swLeaf); err == nil || !strings.Contains(err.Error(), "anchor") {
		t.Fatalf("expected software chain to lose its anchor after hardware recovery, got %v", err)
	}
}

// TestHardwareFirstSoftwareNode: a node with no hardware at all
// issues software quotes, and the software root is trusted for
// its peers, as before.
func TestHardwareFirstSoftwareNode(t *testing.T) {
	authSW, err := NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	swMeas := [32]byte{0xB2}
	sw, err := authSW.IssueNode(swMeas, [32]byte{9})
	if err != nil {
		t.Fatal(err)
	}
	src := &HardwareFirstSource{Hardware: failSource{}, Software: sw}
	if _, err := src.GetQuote([sgxReportDataSize]byte{7}); err != nil {
		t.Fatal(err)
	}
	if !src.LastWasSoftware() {
		t.Fatal("software issuance not recorded")
	}
	if used, hwErr := src.UsedSoftware(); !used || hwErr == nil {
		t.Fatalf("UsedSoftware = (%v, %v), want (true, the hardware error)", used, hwErr)
	}
	hook := func() *x509.Certificate {
		if src.LastWasSoftware() {
			return authSW.RootCert
		}
		return nil
	}
	v := &Verifier{AnchorHook: hook, Collateral: softProvider(t, authSW)}
	id := testIdentity(t, authSW, swMeas)
	leaf, err := id.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyLeaf(leaf); err != nil {
		t.Fatalf("software peer rejected on a software node: %v", err)
	}
}

// TestHardwareFirstNoSoftwareFailsClosed: with no software
// source configured, a hardware failure is an error, never a
// silent degradation.
func TestHardwareFirstNoSoftwareFailsClosed(t *testing.T) {
	src := &HardwareFirstSource{Hardware: failSource{}}
	if _, err := src.GetQuote([sgxReportDataSize]byte{7}); err == nil {
		t.Fatal("hardware failure without a software source was accepted")
	}
}
