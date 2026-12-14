package ratls

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"testing"
)

// TestParsePCKExtensionsRealCertificate pins the parser to the
// encoding Intel actually issues: the certificate in testdata is
// a real PCK leaf fetched from Intel PCS for a production SGX
// platform (Xeon Platinum 8369B, Azure-hosted PCK service). Its
// TCB entry is a sequence of (OID, integer) component entries,
// not a flat integer sequence: components 1..16 are the SGX TCB
// component SVNs, entry 17 is the PCESVN, and entry 18 (the
// combined TCB SVN string) must be ignored.
func TestParsePCKExtensionsRealCertificate(t *testing.T) {
	raw, err := os.ReadFile("testdata/real-pck-leaf.pem")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		t.Fatal("no PEM block in testdata/real-pck-leaf.pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ext, ok := ParsePCKExtensions(cert)
	if !ok {
		t.Fatal("ParsePCKExtensions rejected a real Intel PCK certificate")
	}
	if got := hex.EncodeToString(ext.FMSPC[:]); got != "00606a000000" {
		t.Fatalf("FMSPC = %s, want 00606a000000", got)
	}
	want := [16]int{15, 16, 3, 3, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	if ext.TCBComponents != want {
		t.Fatalf("TCBComponents = %v, want %v", ext.TCBComponents, want)
	}
	if ext.PCESVN != 13 {
		t.Fatalf("PCESVN = %d, want 13", ext.PCESVN)
	}
}
