package rqlitedsvc

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/cluster"
	proto "github.com/rqlite/rqlite/v10/command/proto"
	"github.com/rqlite/rqlite/v10/internal/registry"
	"github.com/rqlite/rqlite/v10/store"
	"github.com/rqlite/rqlite/v10/tcp"
)

// testLayer is a store.Layer over a plain TCP listener, the
// same shape the store package's own tests use.
type testLayer struct {
	ln net.Listener
}

func (l *testLayer) Accept() (net.Conn, error) { return l.ln.Accept() }
func (l *testLayer) Close() error              { return l.ln.Close() }
func (l *testLayer) Addr() net.Addr            { return l.ln.Addr() }
func (l *testLayer) Dial(addr string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("tcp", addr, timeout)
}

// openTestStore opens a store with the given ID in the given
// directory, listening on the given address. Raft timeouts are
// shortened from the production defaults, as the store
// package's tests also do, since these nodes only ever talk
// over loopback.
func openTestStore(t *testing.T, id, dir, addr string) (*store.Store, *testLayer) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("failed to listen on %s: %s", addr, err.Error())
	}
	ly := &testLayer{ln: ln}
	str := store.New(&store.Config{
		DBConf: store.NewDBConfig(),
		Dir:    dir,
		ID:     id,
	}, ly)
	str.HeartbeatTimeout = time.Second
	str.ElectionTimeout = time.Second
	str.LeaderLeaseTimeout = time.Second
	if err := str.Open(); err != nil {
		t.Fatalf("failed to open store: %s", err.Error())
	}
	return str, ly
}

func closeTestStore(t *testing.T, str *store.Store, ly *testLayer) {
	t.Helper()
	if err := str.Close(true); err != nil {
		t.Fatalf("failed to close store: %s", err.Error())
	}
	ly.Close()
}

// reserveAddr returns a loopback address with a currently free
// port. Nothing in these tests listens on a reserved address
// unless a store is opened on it, so a reserved address also
// serves as an address where every connection is refused.
func reserveAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve address: %s", err.Error())
	}
	defer ln.Close()
	return ln.Addr().String()
}

// testClusterClient builds a cluster client the same way the
// production startup does in non-RA-TLS mode. These tests run
// no cluster service anywhere, so every join attempted through
// this client fails; that is the condition under test.
func testClusterClient() *cluster.Client {
	return cluster.NewClient(tcp.NewDialer(cluster.MuxClusterHeader, nil), 2*time.Second)
}

func testClusterConfig(id, raftAdv, joinAddr string) *Config {
	return &Config{
		NodeID:          id,
		RaftAdv:         raftAdv,
		JoinAddrs:       joinAddr,
		JoinAttempts:    2,
		JoinInterval:    50 * time.Millisecond,
		BootstrapExpect: 0,
	}
}

func executeOnStore(t *testing.T, str *store.Store, sqls ...string) {
	t.Helper()
	stmts := make([]*proto.Statement, len(sqls))
	for i := range sqls {
		stmts[i] = &proto.Statement{Sql: sqls[i]}
	}
	_, _, err := str.Execute(context.Background(), &proto.ExecuteRequest{
		Request: &proto.Request{Statements: stmts},
	})
	if err != nil {
		t.Fatalf("failed to execute %v: %s", sqls, err.Error())
	}
}

func countFooRows(str *store.Store) (int64, error) {
	// Level NONE reads the local database directly, which is
	// what a replication poll needs: STRONG queries are
	// leader-only and would fail on every follower.
	rows, _, _, err := str.Query(context.Background(), &proto.QueryRequest{
		Request: &proto.Request{
			Statements: []*proto.Statement{{Sql: "SELECT COUNT(*) FROM foo"}},
		},
		Level: proto.ConsistencyLevel_NONE,
	})
	if err != nil {
		return 0, err
	}
	if len(rows) != 1 || len(rows[0].Values) != 1 || len(rows[0].Values[0].Parameters) != 1 {
		return 0, err
	}
	return rows[0].Values[0].Parameters[0].GetI(), nil
}

func pollFooCount(t *testing.T, str *store.Store, want int64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if n, err := countFooRows(str); err == nil && n == want {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	n, err := countFooRows(str)
	t.Fatalf("timed out waiting for row count %d, last count %d, err %v", want, n, err)
}

// TestCreateCluster_StatefulJoinFailureResumes pins the core
// of defect (b): a node with existing Raft state whose join
// fails must resume from that state (createCluster returns
// nil, which is what keeps the caller's log.Fatalf from
// firing), with its persisted configuration untouched.
func TestCreateCluster_StatefulJoinFailureResumes(t *testing.T) {
	dir := t.TempDir()
	addrA := reserveAddr(t)
	addrGhost := reserveAddr(t)

	// Lay down two-node Raft state for node A. The ghost peer
	// never exists; only the persisted configuration matters.
	str, ly := openTestStore(t, "node-a", dir, addrA)
	if err := str.Bootstrap(
		store.NewServer("node-a", addrA, true),
		store.NewServer("node-ghost", addrGhost, true),
	); err != nil {
		t.Fatalf("failed to bootstrap two-node state: %s", err.Error())
	}
	closeTestStore(t, str, ly)

	// Restart A alone. Its join to the absent peer fails; for
	// a stateful node that failure must not be fatal.
	str, ly = openTestStore(t, "node-a", dir, addrA)
	defer closeTestStore(t, str, ly)
	nodes, err := str.Nodes()
	if err != nil {
		t.Fatalf("failed to read nodes: %s", err.Error())
	}
	if len(nodes) != 2 {
		t.Fatalf("expected 2 nodes in persisted state, got %d", len(nodes))
	}
	cfg := testClusterConfig("node-a", addrA, addrGhost)
	if err := createCluster(context.Background(), cfg, len(nodes) > 0, testClusterClient(), str, nil, nil); err != nil {
		t.Fatalf("stateful node must resume when its join fails, got error: %s", err.Error())
	}
	nodes, err = str.Nodes()
	if err != nil {
		t.Fatalf("failed to read nodes after failed join: %s", err.Error())
	}
	if len(nodes) != 2 {
		t.Fatalf("persisted state changed by failed join, expected 2 nodes, got %d", len(nodes))
	}
}

// TestCreateCluster_JoinFailureClassification pins the other
// side of the classification: without existing state, a failed
// explicit join is still reported as an error (and is therefore
// still fatal at the caller), and the stateful fall-through is
// keyed on the hasPeers report, not on the join itself.
func TestCreateCluster_JoinFailureClassification(t *testing.T) {
	dir := t.TempDir()
	addr := reserveAddr(t)
	addrDead := reserveAddr(t)

	str, ly := openTestStore(t, "node-fresh", dir, addr)
	defer closeTestStore(t, str, ly)
	cfg := testClusterConfig("node-fresh", addr, addrDead)
	err := createCluster(context.Background(), cfg, false, testClusterClient(), str, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "failed to join cluster") {
		t.Fatalf("expected a join failure error for a stateless node, got: %v", err)
	}
}

// TestCreateCluster_StatefulSingletonJoinResumes covers the
// adjacent trap in the same branch: a node whose persisted
// state is a complete single-node cluster, restarted while the
// contract list names other nodes, was killed by the
// single-node check. It must instead resume as the cluster it
// already is. The same call without state keeps the error.
func TestCreateCluster_StatefulSingletonJoinResumes(t *testing.T) {
	dir := t.TempDir()
	addr := reserveAddr(t)
	addrDead := reserveAddr(t)

	str, ly := openTestStore(t, "node-solo", dir, addr)
	if err := str.Bootstrap(store.NewServer("node-solo", addr, true)); err != nil {
		t.Fatalf("failed to bootstrap single-node state: %s", err.Error())
	}
	if _, err := str.WaitForLeader(10 * time.Second); err != nil {
		t.Fatalf("failed waiting for leader: %s", err.Error())
	}
	closeTestStore(t, str, ly)

	str, ly = openTestStore(t, "node-solo", dir, addr)
	defer closeTestStore(t, str, ly)
	cfg := testClusterConfig("node-solo", addr, addrDead)

	err := createCluster(context.Background(), cfg, false, testClusterClient(), str, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "only node in a single-node cluster") {
		t.Fatalf("expected the single-node error without state, got: %v", err)
	}
	if err := createCluster(context.Background(), cfg, true, testClusterClient(), str, nil, nil); err != nil {
		t.Fatalf("stateful singleton must resume when told to join, got error: %s", err.Error())
	}
	if _, err := str.WaitForLeader(10 * time.Second); err != nil {
		t.Fatalf("resumed singleton did not keep leading: %s", err.Error())
	}
}

// TestCreateCluster_BothDownReformFromState is the both-down
// scenario from defect (b) at the layer where the fix lives:
// a real two-node cluster is formed and written to, both
// nodes are closed, and each then restarts with its join
// failing. Neither restart may fail, and with no successful
// join anywhere, Raft alone must re-form the cluster from the
// persisted state, pre-existing data included.
//
// The harness runs no cluster service, so joins fail even
// when the peer is already back; in production a cluster
// service answers a stateful re-join with "already member of
// cluster", and the fatal case is exactly the window this
// test exercises, where the peer is not yet answering.
func TestCreateCluster_BothDownReformFromState(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	addrA := reserveAddr(t)
	addrB := reserveAddr(t)

	// Phase 1: form a real two-node cluster and write to it.
	strA, lyA := openTestStore(t, "node-a", dirA, addrA)
	strB, lyB := openTestStore(t, "node-b", dirB, addrB)
	if err := strA.Bootstrap(store.NewServer("node-a", addrA, true)); err != nil {
		t.Fatalf("failed to bootstrap node A: %s", err.Error())
	}
	if _, err := strA.WaitForLeader(15 * time.Second); err != nil {
		t.Fatalf("failed waiting for leader on A: %s", err.Error())
	}
	if err := strA.Join(&proto.JoinRequest{Id: "node-b", Address: addrB, Voter: true}); err != nil {
		t.Fatalf("failed to join node B: %s", err.Error())
	}
	if _, err := strB.WaitForLeader(15 * time.Second); err != nil {
		t.Fatalf("failed waiting for leader on B: %s", err.Error())
	}
	executeOnStore(t, strA,
		"CREATE TABLE foo (id INTEGER NOT NULL PRIMARY KEY, name TEXT)",
		`INSERT INTO foo(id, name) VALUES(1, "fiona")`)
	pollFooCount(t, strB, 1, 15*time.Second)

	// Both nodes go down.
	closeTestStore(t, strB, lyB)
	closeTestStore(t, strA, lyA)

	// Phase 2: A restarts alone. Its join to the still-down B
	// fails and must not be fatal.
	strA, lyA = openTestStore(t, "node-a", dirA, addrA)
	cfgA := testClusterConfig("node-a", addrA, addrB)
	if err := createCluster(context.Background(), cfgA, true, testClusterClient(), strA, nil, nil); err != nil {
		t.Fatalf("node A must resume from state, got error: %s", err.Error())
	}

	// B restarts. Its join fails as well, and must not be
	// fatal either.
	strB, lyB = openTestStore(t, "node-b", dirB, addrB)
	defer closeTestStore(t, strA, lyA)
	defer closeTestStore(t, strB, lyB)
	cfgB := testClusterConfig("node-b", addrB, addrA)
	if err := createCluster(context.Background(), cfgB, true, testClusterClient(), strB, nil, nil); err != nil {
		t.Fatalf("node B must resume from state, got error: %s", err.Error())
	}

	// Raft alone re-forms the cluster: a leader emerges, a new
	// write commits, and both nodes hold both rows.
	var leader *store.Store
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if strA.State() == store.Leader {
			leader = strA
			break
		}
		if strB.State() == store.Leader {
			leader = strB
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if leader == nil {
		t.Fatalf("no leader emerged after both-down restart")
	}
	executeOnStore(t, leader, `INSERT INTO foo(id, name) VALUES(2, "aoife")`)
	pollFooCount(t, strA, 2, 15*time.Second)
	pollFooCount(t, strB, 2, 15*time.Second)
}

// Self-recognition in the contract node list is by node ID,
// never by address. This node (ID db1) advertises 10.0.0.9:4002
// and is equally reachable under its name; the list names it in
// both address forms, and names another node at an address
// string identical to this node's own advertised address. Only
// the ID decides which entries are this node.
func TestContractListOthersRecognisesSelfByID(t *testing.T) {
	list := []registry.NodeEntry{
		{ID: "db1", Raft: "ratls-db1.example.internal:4002"}, // this node, name form
		{ID: "db1", Raft: "10.0.0.9:4002"},                   // this node, IP form
		{ID: "db2", Raft: "10.0.0.9:4002"},                   // another node, at this node's own address string
		{ID: "db3", Raft: "ratls-db3.example.internal:4002"}, // another node
		{ID: "db4", Raft: ""},                                // no reachable address: takes no part
	}
	others := contractListOthers(list, "db1")
	if len(others) != 2 || others[0].ID != "db2" || others[1].ID != "db3" {
		t.Fatalf("others = %+v", others)
	}
	// The db2 entry's address is this node's own advertised
	// address string, and it is still dialed: it is another
	// node, and only its ID could say so.
	addrs := nodeEntryAddrs(others)
	if len(addrs) != 2 || addrs[0] != "10.0.0.9:4002" || addrs[1] != "ratls-db3.example.internal:4002" {
		t.Fatalf("other addrs = %v", addrs)
	}
	// A list naming only this node, under either address form,
	// leaves no others.
	for _, raw := range []string{
		`[{"id":"db1","raft":"ratls-db1.example.internal:4002"}]`,
		`[{"id":"db1","raft":"10.0.0.9:4002"}]`,
	} {
		l, err := registry.ParseNodeList([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if got := contractListOthers(l, "db1"); len(got) != 0 {
			t.Fatalf("list %s: others = %+v", raw, got)
		}
	}
}
