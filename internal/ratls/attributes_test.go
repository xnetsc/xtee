package ratls

import (
	"encoding/binary"
	"testing"
)

// TestCheckEnclaveAttributesDebugPolicy pins the debug-enclave
// rule: a quote from a debug enclave is rejected under the
// default policy and accepted only when the policy in force
// opts in with AllowDebug (a test-deployment relaxation; see
// TCBPolicy.AllowDebug). All other attribute rules apply
// identically in both modes.
func TestCheckEnclaveAttributesDebugPolicy(t *testing.T) {
	attrs := func(flags uint64) [16]byte {
		var a [16]byte
		binary.LittleEndian.PutUint64(a[0:8], flags)
		binary.LittleEndian.PutUint64(a[8:16], attrXFRMLegacy)
		return a
	}
	const base = attrFlagInitted | attrFlagMode64Bit

	if err := checkEnclaveAttributes(attrs(base), false); err != nil {
		t.Fatalf("production enclave rejected under default policy: %v", err)
	}
	if err := checkEnclaveAttributes(attrs(base), true); err != nil {
		t.Fatalf("production enclave rejected under debug-allowing policy: %v", err)
	}
	if err := checkEnclaveAttributes(attrs(base|attrFlagDebug), false); err == nil {
		t.Fatal("debug enclave accepted under default policy")
	}
	if err := checkEnclaveAttributes(attrs(base|attrFlagDebug), true); err != nil {
		t.Fatalf("debug enclave rejected under debug-allowing policy: %v", err)
	}
	// The relaxation lifts only the DEBUG rule: an uninitialized
	// debug enclave is still rejected.
	if err := checkEnclaveAttributes(attrs(attrFlagMode64Bit|attrFlagDebug), true); err == nil {
		t.Fatal("uninitialized debug enclave accepted under debug-allowing policy")
	}
}
