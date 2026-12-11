package registry

import (
	"context"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

// Tests in this file pin the follower's observability records
// and the configuration identity: a detected rollback is
// recorded, a detected cycle survives later failed resolutions
// and is cleared only when a walk follows its chain to the end,
// a hop-budget truncation is recorded, the outage fallback
// serves only complete adopted pairs, and the identity covers
// the node list and upgrade target but not the RPC string.

func backdate(f *FollowingRegistry) {
	f.resolvedAt = time.Now().Add(-time.Minute)
}

// TestDetectedRollbackRecorded: a chain that starts serving a
// lower version than the one already adopted is a rollback. The
// level is not adopted, the adopted state stands, and the
// detection is recorded on the follower — it is not
// indistinguishable from a clean resolution.
func TestDetectedRollbackRecorded(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 5, db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if _, _, ok := f.DetectedRollback(); ok {
		t.Fatal("rollback recorded before any rollback happened")
	}

	chain.contracts[addrA].version = 3
	backdate(f)
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure after rollback: %v", err)
	}
	seen, floor, ok := f.DetectedRollback()
	if !ok || seen != 3 || floor != 5 {
		t.Fatalf("DetectedRollback = (%d, %d, %v), want (3, 5, true)", seen, floor, ok)
	}
	cfg, _ := f.Resolved()
	if cfg.Version != 5 {
		t.Fatalf("resolved version = %d after rollback, want the adopted 5", cfg.Version)
	}
}

// TestDetectedCycleSurvivesFailedResolution: a failed resolution
// must not erase the last detected cycle; only a walk that
// follows its chain to the end clears the record.
func TestDetectedCycleSurvivesFailedResolution(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 1, db: [][32]byte{meas(0xa1)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 1, db: [][32]byte{meas(0xb1)}, successor: addrA},
	})
	srv := httptest.NewServer(chain)
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	want := []common.Address{addrA, addrB, addrA}
	if c := f.DetectedCycle(); !cycleEqual(c, want) {
		t.Fatalf("DetectedCycle = %v, want %v", c, want)
	}

	// A resolution that fails outright (the endpoint is gone)
	// leaves the record standing.
	srv.Close()
	if err := f.Resolve(ctx); err == nil {
		t.Fatal("Resolve against a dead endpoint succeeded, want an error")
	}
	if c := f.DetectedCycle(); !cycleEqual(c, want) {
		t.Fatalf("DetectedCycle after failed resolution = %v, want %v (not erased)", c, want)
	}
}

// TestDetectedCycleClearedByCleanSettle: once the chain is fixed
// and a walk follows it to its end, the cycle record clears.
func TestDetectedCycleClearedByCleanSettle(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 1, db: [][32]byte{meas(0xa1)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 2, db: [][32]byte{meas(0xb1)}, successor: addrA},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if c := f.DetectedCycle(); len(c) == 0 {
		t.Fatal("no cycle recorded for a cyclic chain")
	}
	chain.contracts[addrB].successor = common.Address{}
	backdate(f)
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure after fix: %v", err)
	}
	if c := f.DetectedCycle(); len(c) != 0 {
		t.Fatalf("DetectedCycle = %v after the chain was fixed and followed to its end, want cleared", c)
	}
}

// TestDetectedTruncationRecorded: a chain longer than the hop
// budget, all levels adoptable, settles on the last adopted
// level inside the budget, and the truncation is recorded.
func TestDetectedTruncationRecorded(t *testing.T) {
	contracts := map[common.Address]*fakeContract{}
	addrs := make([]common.Address, 0, 12)
	for i := 0; i < 12; i++ {
		a := common.BytesToAddress([]byte{0xC0, byte(i)})
		addrs = append(addrs, a)
		contracts[a] = &fakeContract{chainID: 31337, hasChain: true, version: uint64(i + 1), db: [][32]byte{meas(0xa1)}}
		if i > 0 {
			contracts[addrs[i-1]].successor = a
		}
	}
	chain := newFakeChain(31337, contracts)
	srv := httptest.NewServer(chain)
	defer srv.Close()
	f := NewFollowingRegistry(srv.URL, 31337, addrs[0])
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, _ := f.Resolved()
	if cfg.Version != maxMigrationHops {
		t.Fatalf("resolved version = %d, want %d (the last level inside the hop budget)", cfg.Version, maxMigrationHops)
	}
	if !f.DetectedTruncation() {
		t.Fatal("hop-budget truncation not recorded")
	}
}

// TestFallbackServesOnlyAdoptedPair: the outage fallback serves
// the last complete adopted {list, target} pair. When the chain
// moves to a new list but the target read fails, the served
// pair is still the adopted one — never a combination assembled
// from different reads.
func TestFallbackServesOnlyAdoptedPair(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 1,
			db: [][32]byte{meas(0xa1)}, upgrade: meas(0x99), hasUp: true},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	ctx := context.Background()
	nodes, up, has, err := f.ReadSnapshot(ctx)
	if err != nil {
		t.Fatalf("ReadSnapshot: %v", err)
	}
	if len(nodes) != 1 || nodes[0] != meas(0xa1) || !has || up != meas(0x99) {
		t.Fatalf("adopted pair = (%v, %x, %v)", nodes, up, has)
	}

	// The list moves on-chain, but the target read now fails:
	// no complete new pair exists, so the adopted pair stands.
	chain.contracts[addrA].db = [][32]byte{meas(0xa2)}
	chain.contracts[addrA].failTarget = true
	backdate(f)
	nodes, err = f.NodeMeasurements(ctx)
	if err != nil {
		t.Fatalf("NodeMeasurements during partial outage: %v", err)
	}
	if len(nodes) != 1 || nodes[0] != meas(0xa1) {
		t.Fatalf("served list = %v, want the adopted pair's list (the new list was never part of a complete pair)", nodes)
	}
	up, has, err = f.UpgradeTarget(ctx)
	if err != nil || !has || up != meas(0x99) {
		t.Fatalf("served target = (%x, %v, %v), want the adopted pair's target", up, has, err)
	}
}

// TestResolvedConfigIDCoverage: the identity covers the node
// list (order-insensitively) and the upgrade target; the same
// state through a different endpoint spelling is the same
// identity.
func TestResolvedConfigIDCoverage(t *testing.T) {
	base := ResolvedConfig{
		RPC: "http://127.0.0.1:8545", ChainID: 31337,
		Contract:         common.HexToAddress("0x1000000000000000000000000000000000000001"),
		Version:          7,
		NodeMeasurements: []string{FormatMeasurement(meas(1)), FormatMeasurement(meas(2))},
	}
	reordered := base
	reordered.NodeMeasurements = []string{FormatMeasurement(meas(2)), FormatMeasurement(meas(1))}
	if reordered.ID() != base.ID() {
		t.Fatal("identity depends on the node list order")
	}
	otherEndpoint := base
	otherEndpoint.RPC = "https://rpc.example.invalid:443/chain"
	if otherEndpoint.ID() != base.ID() {
		t.Fatal("identity depends on the RPC endpoint string")
	}
	withTarget := base
	withTarget.UpgradeTarget = FormatMeasurement(meas(3))
	withTarget.HasUpgradeTarget = true
	if withTarget.ID() == base.ID() {
		t.Fatal("identity does not cover the upgrade target")
	}
	otherList := base
	otherList.NodeMeasurements = []string{FormatMeasurement(meas(1)), FormatMeasurement(meas(4))}
	if otherList.ID() == base.ID() {
		t.Fatal("identity does not cover the node list")
	}
}

// combinedRegistry implements the combined snapshot read and
// counts how it was called.
type combinedRegistry struct {
	snapshotCalls int
	listCalls     int
	targetCalls   int
}

func (c *combinedRegistry) ReadSnapshot(context.Context) ([][32]byte, [32]byte, bool, error) {
	c.snapshotCalls++
	return [][32]byte{meas(1)}, meas(9), true, nil
}

func (c *combinedRegistry) NodeMeasurements(context.Context) ([][32]byte, error) {
	c.listCalls++
	return [][32]byte{meas(1)}, nil
}

func (c *combinedRegistry) UpgradeTarget(context.Context) ([32]byte, bool, error) {
	c.targetCalls++
	return meas(9), true, nil
}

// TestHolderRefreshUsesOneCombinedRead: Holder.Refresh
// assembles its snapshot from ONE combined registry read when
// the registry offers one, not two sequential calls.
func TestHolderRefreshUsesOneCombinedRead(t *testing.T) {
	reg := &combinedRegistry{}
	h := NewHolder(reg)
	if err := h.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if reg.snapshotCalls != 1 || reg.listCalls != 0 || reg.targetCalls != 0 {
		t.Fatalf("Refresh calls = %d combined, %d list, %d target; want 1 combined only",
			reg.snapshotCalls, reg.listCalls, reg.targetCalls)
	}
	s := h.Get()
	if s == nil || !s.HasUpgrade || s.Upgrade != meas(9) || !s.ContainsNode(meas(1)) {
		t.Fatalf("snapshot = %+v", s)
	}
}

// TestNodeClassifierConcurrentOwn: identity rotation (SetOwn)
// races with classification on handshake goroutines; run under
// -race.
func TestNodeClassifierConcurrentOwn(t *testing.T) {
	h := NewHolder(&MemoryRegistry{Nodes: [][32]byte{meas(1)}})
	if err := h.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := NewNodeClassifier(meas(1), h)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				c.SetOwn(meas(byte(1 + (i+j)%3)))
				_ = c.Classify(meas(1))
				_ = c.Own()
				_ = c.Policy()(meas(2))
			}
		}(i)
	}
	wg.Wait()
}
