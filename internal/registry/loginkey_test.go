package registry

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// The login key registration is read through the same contract
// channel as every other contract fact: the follower resolves
// its active contract and the read returns the record the
// contract holds under the public key's hash — the key type and
// the full session key-negotiation type list — while a hash
// without a registration reports not found.
func TestFollowingRegistryLoginKey(t *testing.T) {
	ctx := context.Background()
	hash := meas(0x42)
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 1,
			db: [][32]byte{meas(0xa1)},
			loginKeys: map[[32]byte]fakeLoginKey{
				hash: {keyType: "ed25519", kemTypes: []string{"X25519MLKEM768"}},
			}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()
	f := NewFollowingRegistry(srv.URL, 31337, addrA)

	keyType, kemTypes, found, err := f.LoginKey(ctx, hash)
	if err != nil {
		t.Fatalf("LoginKey: %v", err)
	}
	if !found {
		t.Fatal("LoginKey(registered hash) found = false, want true")
	}
	if keyType != "ed25519" {
		t.Fatalf("LoginKey keyType = %q, want ed25519", keyType)
	}
	if len(kemTypes) != 1 || kemTypes[0] != "X25519MLKEM768" {
		t.Fatalf("LoginKey kemTypes = %v, want [X25519MLKEM768]", kemTypes)
	}

	if _, _, found, err := f.LoginKey(ctx, meas(0x99)); err != nil || found {
		t.Fatalf("LoginKey(unregistered hash) = found %v, err %v; want false, nil", found, err)
	}
}

// The same read straight against a contract binding: an
// EthRegistry bound to the contract serves the registration
// without the follower around it.
func TestEthRegistryLoginKey(t *testing.T) {
	ctx := context.Background()
	hash := meas(0x07)
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 1,
			db: [][32]byte{meas(0xa1)},
			loginKeys: map[[32]byte]fakeLoginKey{
				hash: {keyType: "mldsa65", kemTypes: []string{"X25519MLKEM768", "SecP256r1MLKEM768"}},
			}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()
	reg, err := NewEthRegistry(srv.URL, addrA)
	if err != nil {
		t.Fatalf("NewEthRegistry: %v", err)
	}
	keyType, kemTypes, found, err := reg.LoginKey(ctx, hash)
	if err != nil {
		t.Fatalf("LoginKey: %v", err)
	}
	if !found || keyType != "mldsa65" {
		t.Fatalf("LoginKey = (%q, %v), want (mldsa65, true)", keyType, found)
	}
	if len(kemTypes) != 2 || kemTypes[0] != "X25519MLKEM768" || kemTypes[1] != "SecP256r1MLKEM768" {
		t.Fatalf("LoginKey kemTypes = %v, want both registered types in order", kemTypes)
	}
}
