package releaseclient

import (
	"strings"
	"testing"
)

func TestNoUnpinnedClient(t *testing.T) {
	cfg := Config{
		RPC:       "https://example.invalid",
		ChainID:   1,
		Contract:  "0x" + strings.Repeat("01", 20),
		Baseline:  "0x" + strings.Repeat("02", 32),
		TrustJSON: "null",
	}
	if _, err := New(cfg); err == nil {
		t.Fatal("accepted an unpinned app")
	}
}
