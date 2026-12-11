package registry

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

// The cycle tests below bound termination by the number of
// JSON-RPC requests served by the fake endpoints, never by a
// wall-clock timeout. One complete level read costs exactly 8
// requests: the chainId config entry, eth_chainId, the RPC
// config entry, the configuration version, the database list,
// the client list, the upgrade target, and the successor. Each
// test states its bound as a multiple of that.

// cycleEqual reports whether two address slices are identical.
func cycleEqual(a, b []common.Address) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// A <-> B successor cycle in which neither level is adoptable
// beyond the starting state: the persisted record names A at
// version 9, while the chain's A and B both sit at version 5 and
// point at each other. Resolution terminates, the record's state
// stands (the cyclic walk's lower state never takes effect, in
// memory or in the sink), and the detected cycle names A and B.
//
// Request bound: pass 0 reads A and B (2 levels) before the
// cycle closes; the fixpoint then adopts the record and pass 1
// re-reads A once, where the rollback rule stops it. At most 3
// level reads, 24 requests.
func TestFollowCycleNeitherAdoptableSettlesOnRecord(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 5,
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 5,
			db: [][32]byte{meas(0xb1)}, clients: [][32]byte{meas(0xb2)}, successor: addrA},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	saved := &ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrA, Version: 9,
		DBMeasurements:     []string{FormatMeasurement(meas(0x91))},
		ClientMeasurements: []string{FormatMeasurement(meas(0x92))},
	}
	sink := &memSink{saved: saved}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok {
		t.Fatal("no resolved configuration")
	}
	if cfg.Contract != addrA || cfg.Version != 9 {
		t.Fatalf("resolved = %s version %d, want the record's A version 9 (the cyclic levels never take effect)", cfg.Contract, cfg.Version)
	}
	if len(cfg.DBMeasurements) != 1 || cfg.DBMeasurements[0] != FormatMeasurement(meas(0x91)) {
		t.Fatalf("resolved DB list = %v, want the record's list", cfg.DBMeasurements)
	}
	if sink.saved == nil || sink.saved.Contract != addrA || sink.saved.Version != 9 {
		t.Fatalf("sink holds %+v, want the version 9 record untouched", sink.saved)
	}
	if sink.saves != 0 {
		t.Fatalf("sink Save called %d times, want 0 (no cyclic state was persisted)", sink.saves)
	}
	if n := chain.hits.Load(); n > 24 {
		t.Fatalf("endpoint served %d requests, want at most 24 (3 level reads)", n)
	}
	if c := f.DetectedCycle(); !cycleEqual(c, []common.Address{addrA, addrB, addrA}) {
		t.Fatalf("DetectedCycle = %v, want [A B A]", c)
	}
}

// A -> B -> C -> A, where A and B are adoptable in order and C
// is not (its version is below B's): the walk settles on B, the
// last adopted level. C is read but never adopted, so its
// successor is never followed and no cycle is reported: a level
// that is not adopted advances nothing.
//
// Request bound: three complete level reads, 24 requests.
func TestFollowCycleABCSettlesOnLastAdopted(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 2,
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 4,
			db: [][32]byte{meas(0xb1)}, clients: [][32]byte{meas(0xb2)}, successor: addrC},
		addrC: {chainID: 31337, hasChain: true, version: 3,
			db: [][32]byte{meas(0xc1)}, clients: [][32]byte{meas(0xc2)}, successor: addrA},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	sink := &memSink{}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok || cfg.Contract != addrB || cfg.Version != 4 {
		t.Fatalf("resolved = %+v, %v; want B version 4 (the last adopted level)", cfg, ok)
	}
	if sink.saved == nil || sink.saved.Contract != addrB || sink.saved.Version != 4 {
		t.Fatalf("sink holds %+v, want B version 4", sink.saved)
	}
	if n := chain.hits.Load(); n > 24 {
		t.Fatalf("endpoint served %d requests, want at most 24 (3 level reads)", n)
	}
	if c := f.DetectedCycle(); c != nil {
		t.Fatalf("DetectedCycle = %v, want nil (C was never adopted, so its successor was never followed)", c)
	}
}

// A names itself as its successor: the normal end of a chain,
// not a cycle. A is adopted and the walk terminates after one
// level read, 8 requests.
func TestFollowSelfSuccessorIsNormalTermination(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 3,
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}, successor: addrA},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(&memSink{})
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok || cfg.Contract != addrA || cfg.Version != 3 {
		t.Fatalf("resolved = %+v, %v; want A version 3", cfg, ok)
	}
	if n := chain.hits.Load(); n > 8 {
		t.Fatalf("endpoint served %d requests, want at most 8 (1 level read)", n)
	}
	if c := f.DetectedCycle(); c != nil {
		t.Fatalf("DetectedCycle = %v, want nil (a self-successor is not a cycle)", c)
	}
}

// Persisted-record pointer against chain pointer, in one
// resolution: the record names B at version 7; the walk starts
// at B, follows B -> A, and A's successor points back at B,
// closing the loop. Neither side is higher (both are version 7),
// so the walk's last adopted level stands per the higher-wins
// rule: A, adopted from the live chain at equal version. The
// loop is detected by the visited set, not by the hop backstop.
//
// Request bound: two complete level reads, 16 requests.
func TestFollowRecordAndChainPingPongCycle(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 7,
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 7,
			db: [][32]byte{meas(0xb1)}, clients: [][32]byte{meas(0xb2)}, successor: addrA},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	saved := &ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrB, Version: 7,
		DBMeasurements:     []string{FormatMeasurement(meas(0xb1))},
		ClientMeasurements: []string{FormatMeasurement(meas(0xb2))},
	}
	sink := &memSink{saved: saved}
	// The manifest pointer names A; the record names B, so the
	// first dial is B.
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok || cfg.Contract != addrA || cfg.Version != 7 {
		t.Fatalf("resolved = %+v, %v; want A version 7 (the walk's last adopted level at equal version)", cfg, ok)
	}
	if len(cfg.DBMeasurements) != 1 || cfg.DBMeasurements[0] != FormatMeasurement(meas(0xa1)) {
		t.Fatalf("resolved DB list = %v, want A's list", cfg.DBMeasurements)
	}
	if sink.saved == nil || sink.saved.Contract != addrA || sink.saved.Version != 7 {
		t.Fatalf("sink holds %+v, want A's version 7 record", sink.saved)
	}
	if sink.saves != 1 {
		t.Fatalf("sink Save called %d times, want exactly 1 (A written over the record)", sink.saves)
	}
	if n := chain.hits.Load(); n > 16 {
		t.Fatalf("endpoint served %d requests, want at most 16 (2 level reads)", n)
	}
	if c := f.DetectedCycle(); !cycleEqual(c, []common.Address{addrB, addrA, addrB}) {
		t.Fatalf("DetectedCycle = %v, want [B A B]", c)
	}
}

// The persisted-record re-point fixpoint terminates: the record
// is replaced by a higher record naming a different contract,
// and resolution re-points and settles on it in two passes,
// with no oscillation. This pins the fixpoint's termination on
// its observable behaviour: the whole re-resolution costs at
// most two one-level walks.
//
// Request bound: 2 level reads, 16 requests.
func TestFollowRepointFixpointTerminatesBounded(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 5,
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}},
		addrB: {chainID: 31337, hasChain: true, version: 7,
			db: [][32]byte{meas(0xb1)}, clients: [][32]byte{meas(0xb2)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()
	ctx := context.Background()

	sink := &memSink{}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure (initial): %v", err)
	}
	// The record is replaced by a newer one naming B.
	sink.saved = &ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrB, Version: 7,
		DBMeasurements:     []string{FormatMeasurement(meas(0xb1))},
		ClientMeasurements: []string{FormatMeasurement(meas(0xb2))},
	}
	before := chain.hits.Load()
	f.mu.Lock()
	f.resolvedAt = time.Now().Add(-time.Minute)
	f.mu.Unlock()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure (re-point): %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok || cfg.Contract != addrB || cfg.Version != 7 {
		t.Fatalf("resolved = %+v, %v; want B version 7", cfg, ok)
	}
	if n := chain.hits.Load() - before; n > 16 {
		t.Fatalf("re-resolution served %d requests, want at most 16 (2 level reads)", n)
	}
}

// Repeated resolutions over the same cyclic chain (A -> B -> A,
// both levels adoptable): every resolution terminates with a
// bounded request count and leaves the follower in the same
// state as the previous one — settled on B at version 4, never
// rolled back, never regressed, and the sink is not rewritten
// once the winner is stored.
//
// Request bound per resolution: 2 level reads, 16 requests.
func TestFollowRepeatedResolutionsOverCycle(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 2,
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 4,
			db: [][32]byte{meas(0xb1)}, clients: [][32]byte{meas(0xb2)}, successor: addrA},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()
	ctx := context.Background()

	sink := &memSink{}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)

	// First resolution: the walk adopts A, adopts B, and B's
	// successor closes the loop back to A.
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure (first): %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok || cfg.Contract != addrB || cfg.Version != 4 {
		t.Fatalf("resolved = %+v, %v; want B version 4", cfg, ok)
	}
	if n := chain.hits.Load(); n > 16 {
		t.Fatalf("first resolution served %d requests, want at most 16 (2 level reads)", n)
	}
	if c := f.DetectedCycle(); !cycleEqual(c, []common.Address{addrA, addrB, addrA}) {
		t.Fatalf("DetectedCycle = %v, want [A B A]", c)
	}
	savesAfterFirst := sink.saves

	// Later resolutions start from B: B is re-read and stands,
	// A is below the floor and advances nothing. Each costs at
	// most the same bounded number of requests and changes
	// nothing.
	for i := 0; i < 2; i++ {
		before := chain.hits.Load()
		f.mu.Lock()
		f.resolvedAt = time.Now().Add(-time.Minute)
		f.mu.Unlock()
		if _, err := f.ensure(ctx); err != nil {
			t.Fatalf("ensure (repeat %d): %v", i, err)
		}
		if n := chain.hits.Load() - before; n > 16 {
			t.Fatalf("repeat resolution %d served %d requests, want at most 16 (2 level reads)", i, n)
		}
		cfg, ok := f.Resolved()
		if !ok || cfg.Contract != addrB || cfg.Version != 4 {
			t.Fatalf("resolved after repeat %d = %+v, %v; want B version 4 unchanged", i, cfg, ok)
		}
		if f.maxVersion != 4 {
			t.Fatalf("maxVersion after repeat %d = %d, want 4 (no regression, no advance)", i, f.maxVersion)
		}
		if sink.saved == nil || sink.saved.Contract != addrB || sink.saved.Version != 4 {
			t.Fatalf("sink after repeat %d holds %+v, want B version 4", i, sink.saved)
		}
		if sink.saves != savesAfterFirst {
			t.Fatalf("sink Save called %d times after repeat %d, want still %d (no rewrites)", sink.saves, i, savesAfterFirst)
		}
	}
}
