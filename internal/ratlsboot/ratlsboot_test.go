package ratlsboot

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestSetupContractGateRetriesWithoutExit: with the chain
// endpoint unreachable, Setup's contract gate must not give up:
// there is no attempt budget after which Setup fails (the old
// behaviour failed Setup after 3 attempts and the process
// exited). The gate keeps retrying at its fixed cadence until
// the first resolution succeeds, so the only way Setup returns
// here is the caller's context ending, well past the point where
// the old budget ran out.
func TestSetupContractGateRetriesWithoutExit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	start := time.Now()
	_, err := Setup(ctx, Params{
		RegistryRPC:  "http://127.0.0.1:1",
		ContractAddr: "0x1111111111111111111111111111111111111111",
		ChainID:      31337,
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Setup with an unreachable chain returned %v, want the gate still holding until the context ended (context.DeadlineExceeded)", err)
	}
	if elapsed := time.Since(start); elapsed < 8*time.Second {
		t.Fatalf("Setup returned after %s; the contract gate gave up instead of retrying until the context ended", elapsed)
	}
}
