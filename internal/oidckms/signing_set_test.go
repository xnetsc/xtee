package oidckms

import (
	"slices"
	"testing"

	"github.com/rqlite/rqlite/v10/internal/registry"
)

// TestSigningSetMatchesRegistry pins the issuer's algorithm
// list to the registry package's contract-entry value set:
// the issuer carries its own copy (see signingAlgorithmNames
// for why), and the two must never drift apart.
func TestSigningSetMatchesRegistry(t *testing.T) {
	if !slices.Equal(signingAlgorithmNames, registry.OIDCSigningAlgorithms) {
		t.Fatalf("the issuer's signing set %v differs from the registry's contract value set %v",
			signingAlgorithmNames, registry.OIDCSigningAlgorithms)
	}
	if len(signingSpecs) != len(signingAlgorithmNames) {
		t.Fatalf("the spec table carries %d algorithms, the name list %d",
			len(signingSpecs), len(signingAlgorithmNames))
	}
	for _, name := range signingAlgorithmNames {
		if _, ok := signingSpecs[name]; !ok {
			t.Fatalf("the name list carries %q but the spec table does not", name)
		}
	}
}
