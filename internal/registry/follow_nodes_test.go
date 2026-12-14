package registry

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

// The node list's precedence, branch by branch (see KeyNodes):
// the locally configured list governs while no contract list
// has been adopted; the first non-empty contract list is
// adopted into the persisted configuration and governs from
// then on, across restarts; only a run from an initial state
// returns to the local list.

var (
	nodesLocalList = []NodeEntry{
		{ID: "db1", Raft: "local-db1:4002"},
		{ID: "db2", Raft: "local-db2:4002"},
	}
	nodesLocalChanged = []NodeEntry{
		{ID: "db1", Raft: "changed-db1:4002"},
		{ID: "db9", Raft: "changed-db9:4002"},
	}
	nodesContractList = []NodeEntry{
		{ID: "db1", Raft: "contract-db1:4002"},
		{ID: "db2", Raft: "contract-db2:4002"},
	}
	nodesContractListV2 = []NodeEntry{
		{ID: "db1", Raft: "v2-db1:4002"},
		{ID: "db3", Raft: "v2-db3:4002"},
	}
)

func nodesListJSON(t *testing.T, nodes []NodeEntry) []byte {
	t.Helper()
	b, err := json.Marshal(nodes)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func nodesChain(t *testing.T, contract *fakeContract) (*fakeChain, *httptest.Server) {
	t.Helper()
	chain := newFakeChain(31337, map[common.Address]*fakeContract{addrA: contract})
	srv := httptest.NewServer(chain)
	t.Cleanup(srv.Close)
	return chain, srv
}

func baseContract() *fakeContract {
	return &fakeContract{chainID: 31337, hasChain: true, version: 1, db: [][32]byte{meas(0xa1)}}
}

// Branches 1 and 2: the contract not yet read, read with no
// nodes entry, and read with an empty nodes entry all leave
// the locally configured list in force.
func TestNodesLocalListGovernsUntilAdoption(t *testing.T) {
	ctx := context.Background()

	// The contract cannot be read at all.
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	f := NewFollowingRegistry(deadURL, 31337, addrA)
	f.SetLocalNodes(nodesLocalList)
	got, err := f.Nodes(ctx)
	if err != nil {
		t.Fatalf("Nodes with the chain down: %v", err)
	}
	if !slices.Equal(got, nodesLocalList) {
		t.Fatalf("Nodes with the chain down = %+v, want the local list %+v", got, nodesLocalList)
	}

	// The contract is read and carries no nodes entry.
	_, srv := nodesChain(t, baseContract())
	f = NewFollowingRegistry(srv.URL, 31337, addrA)
	sink := &memSink{}
	f.SetConfigSink(sink)
	f.SetLocalNodes(nodesLocalList)
	got, err = f.Nodes(ctx)
	if err != nil {
		t.Fatalf("Nodes with no contract entry: %v", err)
	}
	if !slices.Equal(got, nodesLocalList) {
		t.Fatalf("Nodes with no contract entry = %+v, want the local list %+v", got, nodesLocalList)
	}
	if sink.saved != nil && len(sink.saved.Nodes) > 0 {
		t.Fatalf("persisted record adopted a list the contract does not carry: %+v", sink.saved.Nodes)
	}

	// The contract is read and its nodes entry is an empty list.
	c := baseContract()
	c.nodesRaw = []byte("[]")
	_, srv = nodesChain(t, c)
	f = NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(&memSink{})
	f.SetLocalNodes(nodesLocalList)
	got, err = f.Nodes(ctx)
	if err != nil {
		t.Fatalf("Nodes with an empty contract entry: %v", err)
	}
	if !slices.Equal(got, nodesLocalList) {
		t.Fatalf("Nodes with an empty contract entry = %+v, want the local list %+v", got, nodesLocalList)
	}
}

// Branch 3, with its persistence half: a non-empty contract
// list is adopted and written into the configuration cache (the
// encrypted partition's record); a restarted node with the
// partition intact is governed by the persisted copy, not by
// the local configuration, even when the local value has since
// changed and the contract now serves an empty list or cannot
// be read at all. Only a run with no persisted configuration
// returns to the local list.
func TestNodesContractListAdoptedPersistedAndGovernsRestarts(t *testing.T) {
	ctx := context.Background()
	sinkPath := filepath.Join(t.TempDir(), "ratls-config.json")

	c := baseContract()
	c.nodesRaw = nodesListJSON(t, nodesContractList)
	chain := newFakeChain(31337, map[common.Address]*fakeContract{addrA: c})
	srv := httptest.NewServer(chain)

	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(NewFileConfigSink(sinkPath))
	f.SetLocalNodes(nodesLocalList)
	got, err := f.Nodes(ctx)
	if err != nil {
		t.Fatalf("Nodes: %v", err)
	}
	if !slices.Equal(got, nodesContractList) {
		t.Fatalf("Nodes = %+v, want the contract list %+v", got, nodesContractList)
	}

	// The adopted list is in the persisted record on disk.
	rec, err := NewFileConfigSink(sinkPath).Load(ctx)
	if err != nil {
		t.Fatalf("load persisted record: %v", err)
	}
	if rec == nil || !slices.Equal(rec.Nodes, nodesContractList) {
		t.Fatalf("persisted record nodes = %+v, want the adopted contract list %+v", rec, nodesContractList)
	}

	// Restart with the partition intact and the local value
	// changed since: the persisted copy governs. The contract
	// now serves an empty list, which does not displace it
	// either.
	c.nodesRaw = []byte("[]")
	f = NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(NewFileConfigSink(sinkPath))
	f.SetLocalNodes(nodesLocalChanged)
	got, err = f.Nodes(ctx)
	if err != nil {
		t.Fatalf("Nodes after restart: %v", err)
	}
	if !slices.Equal(got, nodesContractList) {
		t.Fatalf("Nodes after restart = %+v, want the persisted contract list %+v (not the changed local list %+v)", got, nodesContractList, nodesLocalChanged)
	}

	// Restart with the partition intact and the contract
	// unreachable: the persisted copy still governs.
	srv.Close()
	f = NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(NewFileConfigSink(sinkPath))
	f.SetLocalNodes(nodesLocalChanged)
	got, err = f.Nodes(ctx)
	if err != nil {
		t.Fatalf("Nodes after restart with the chain down: %v", err)
	}
	if !slices.Equal(got, nodesContractList) {
		t.Fatalf("Nodes after restart with the chain down = %+v, want the persisted contract list %+v", got, nodesContractList)
	}

	// A run from an initial state (no persisted configuration)
	// returns to the locally configured list.
	_, srv2 := nodesChain(t, baseContract())
	f = NewFollowingRegistry(srv2.URL, 31337, addrA)
	f.SetConfigSink(NewFileConfigSink(filepath.Join(t.TempDir(), "ratls-config.json")))
	f.SetLocalNodes(nodesLocalChanged)
	got, err = f.Nodes(ctx)
	if err != nil {
		t.Fatalf("Nodes from an initial state: %v", err)
	}
	if !slices.Equal(got, nodesLocalChanged) {
		t.Fatalf("Nodes from an initial state = %+v, want the local list %+v", got, nodesLocalChanged)
	}
}

// Branch 3, refresh half: a later contract list replaces the
// adopted one, in force and in the persisted record alike.
func TestNodesContractUpdateReplacesAdoptedList(t *testing.T) {
	ctx := context.Background()
	c := baseContract()
	c.nodesRaw = nodesListJSON(t, nodesContractList)
	_, srv := nodesChain(t, c)

	sink := &memSink{}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	f.SetLocalNodes(nodesLocalList)
	got, err := f.Nodes(ctx)
	if err != nil {
		t.Fatalf("Nodes: %v", err)
	}
	if !slices.Equal(got, nodesContractList) {
		t.Fatalf("Nodes = %+v, want the contract list %+v", got, nodesContractList)
	}
	if sink.saved == nil || !slices.Equal(sink.saved.Nodes, nodesContractList) {
		t.Fatalf("persisted record nodes = %+v, want %+v", sink.saved, nodesContractList)
	}

	c.nodesRaw = nodesListJSON(t, nodesContractListV2)
	c.version = 2
	f.mu.Lock()
	f.resolvedAt = time.Now().Add(-time.Minute)
	f.mu.Unlock()
	got, err = f.Nodes(ctx)
	if err != nil {
		t.Fatalf("Nodes after the contract update: %v", err)
	}
	if !slices.Equal(got, nodesContractListV2) {
		t.Fatalf("Nodes after the contract update = %+v, want %+v", got, nodesContractListV2)
	}
	if sink.saved == nil || !slices.Equal(sink.saved.Nodes, nodesContractListV2) {
		t.Fatalf("persisted record nodes after the update = %+v, want %+v", sink.saved, nodesContractListV2)
	}
}
