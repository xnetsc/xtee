package wire

import (
	"crypto/sha256"
	"testing"
)

func TestReportData(t *testing.T) {
	p, r := PinHash("pins"), sha256.Sum256([]byte("fresh request"))
	key := []byte("public key")
	want := ReportData(p, r, key, "ab", "c", 100)
	for _, other := range [][64]byte{
		ReportData(PinHash("other pins"), r, key, "ab", "c", 100),
		ReportData(p, sha256.Sum256([]byte("other request")), key, "ab", "c", 100),
		ReportData(p, r, []byte("other key"), "ab", "c", 100),
		ReportData(p, r, key, "a", "bc", 100),
		ReportData(p, r, key, "ab", "c", 101),
	} {
		if other == want {
			t.Fatal("changed transcript accepted")
		}
	}
}
