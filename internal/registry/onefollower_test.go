package registry

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// TestTwoFollowersShareOneCacheRecord pins the one-follower-per-
// node property at the follower level: two followers constructed
// the way the node's two programs construct them (the database
// program's and the host's), sharing ONE cache file, resolve the
// same configuration and therefore hold the same configuration
// identity — even when their bootstrap pointer is dead and the
// chain at the cache's pointer presents a LOWER version than
// the cache record. The record is the first dial and the
// anti-rollback floor for both; neither half can diverge to the
// bootstrap pointer or to the lower chain state.
func TestTwoFollowersShareOneCacheRecord(t *testing.T) {
	// The chain: predecessor P at version 2 pointing at
	// successor S; S serves version 4. The cache record names S
	// at version 5 (a state S has since been rolled back from,
	// or that a further successor carried forward): the chain
	// presents a lower version than the cache.
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 2,
			db: [][32]byte{meas(0xa1)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 4,
			db: [][32]byte{meas(0xb1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	cachePath := filepath.Join(t.TempDir(), "ratls-config.json")
	record := &ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrB, Version: 5,
		NodeMeasurements: []string{FormatMeasurement(meas(0xb1))},
	}
	sink := NewFileConfigSink(cachePath)
	if err := sink.Save(context.Background(), *record); err != nil {
		t.Fatal(err)
	}

	// Both halves bootstrap from a dead endpoint and the
	// predecessor's address (the manifest pointer); the cache
	// record is the only live pointer either of them has.
	newHalf := func() *FollowingRegistry {
		f := NewFollowingRegistry("http://127.0.0.1:1", 31337, addrA)
		f.SetConfigSink(NewFileConfigSink(cachePath))
		return f
	}
	dbHalf, hostHalf := newHalf(), newHalf()
	ctx := context.Background()
	for name, f := range map[string]*FollowingRegistry{"database": dbHalf, "host": hostHalf} {
		if err := f.Resolve(ctx); err != nil {
			t.Fatalf("%s half Resolve: %v", name, err)
		}
		cfg, ok := f.Resolved()
		if !ok {
			t.Fatalf("%s half resolved nothing", name)
		}
		if cfg.Contract != addrB || cfg.Version != 5 {
			t.Fatalf("%s half resolved %s version %d, want the cache record's successor at version 5",
				name, cfg.Contract, cfg.Version)
		}
	}
	dbID, ok1 := dbHalf.ConfigID()
	hostID, ok2 := hostHalf.ConfigID()
	if !ok1 || !ok2 {
		t.Fatal("a half has no configuration identity")
	}
	if dbID != hostID {
		t.Fatal("the two halves hold different configuration identities over one cache file")
	}
	if want := record.ID(); dbID != want {
		t.Fatalf("identity = %x, want the cache record's identity %x", dbID, want)
	}
}
