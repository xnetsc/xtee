package rqlitedsvc

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	proto "github.com/rqlite/rqlite/v10/command/proto"
	"github.com/rqlite/rqlite/v10/internal/ratlsboot"
	"github.com/rqlite/rqlite/v10/store"
	rlog "github.com/rqlite/rqlite/v10/store/log"
)

// The replacement configuration's three branches, plus the
// outsider rule: this node's own address takes the current ID,
// an announced address takes the announced ID, a silent address
// keeps its stored ID, and an announcement from an address the
// stored configuration does not name changes nothing. Order
// and suffrage are the stored configuration's throughout.
func TestBuildRecoveredConfiguration(t *testing.T) {
	stored := raft.Configuration{Servers: []raft.Server{
		{ID: "old-a", Address: "addr-a", Suffrage: raft.Voter},
		{ID: "old-b", Address: "addr-b", Suffrage: raft.Voter},
		{ID: "old-c", Address: "addr-c", Suffrage: raft.Nonvoter},
	}}
	seen := []ratlsboot.Announcement{
		{ID: "new-b", Addr: "addr-b"},
		{ID: "new-x", Addr: "addr-x"}, // not a member: ignored
	}
	got := buildRecoveredConfiguration(stored, "new-a", "addr-a", seen)
	want := []raft.Server{
		{ID: "new-a", Address: "addr-a", Suffrage: raft.Voter},
		{ID: "new-b", Address: "addr-b", Suffrage: raft.Voter},
		{ID: "old-c", Address: "addr-c", Suffrage: raft.Nonvoter},
	}
	if len(got.Servers) != len(want) {
		t.Fatalf("servers = %v, want %v", got.Servers, want)
	}
	for i := range want {
		if got.Servers[i] != want[i] {
			t.Fatalf("server %d = %v, want %v (full configuration %v)", i, got.Servers[i], want[i], got.Servers)
		}
	}
}

// Two nodes applying the construction to the same stored
// configuration, each from its own chair (its own address
// taking its own current ID, the peer's entry taking the ID
// the peer announced to it), arrive at the same replacement
// configuration: that convergence is what lets a
// cold-restarted deployment re-form as one cluster rather
// than two, since each node rewrites its own stored
// configuration to this value.
func TestRecoveredConfigurationsConverge(t *testing.T) {
	stored := raft.Configuration{Servers: []raft.Server{
		{ID: "old-a", Address: "addr-a", Suffrage: raft.Voter},
		{ID: "old-b", Address: "addr-b", Suffrage: raft.Voter},
	}}
	confA := buildRecoveredConfiguration(stored, "new-a", "addr-a",
		[]ratlsboot.Announcement{{ID: "new-b", Addr: "addr-b"}})
	confB := buildRecoveredConfiguration(stored, "new-b", "addr-b",
		[]ratlsboot.Announcement{{ID: "new-a", Addr: "addr-a"}})
	if !reflect.DeepEqual(confA.Servers, confB.Servers) {
		t.Fatalf("replacement configurations differ:\nA: %v\nB: %v", confA.Servers, confB.Servers)
	}
	if len(confA.Servers) != 2 || confA.Servers[0].ID != "new-a" || confA.Servers[1].ID != "new-b" {
		t.Fatalf("replacement configuration = %v", confA.Servers)
	}
}

// The in-place rewrite of the log's configuration entries,
// against a hand-built Raft log holding a configuration entry
// and a command entry (which must come through untouched).
// After the rewrite the stored-configuration reader sees the
// new configuration, and a second rewrite is a no-op. The
// snapshot-metadata branch is covered against a real store in
// TestRewriteStoredConfigurationSnapshot.
func TestRewriteStoredConfiguration(t *testing.T) {
	oldConf := raft.Configuration{Servers: []raft.Server{
		{ID: "old-a", Address: "addr-a", Suffrage: raft.Voter},
	}}
	newConf := raft.Configuration{Servers: []raft.Server{
		{ID: "new-a", Address: "addr-a", Suffrage: raft.Voter},
		{ID: "new-b", Address: "addr-b", Suffrage: raft.Voter},
	}}

	dir := t.TempDir()
	logs, err := rlog.New(filepath.Join(dir, "raft.db"), false)
	if err != nil {
		t.Fatal(err)
	}
	cmdData := []byte("command payload")
	for _, e := range []*raft.Log{
		{Index: 1, Term: 1, Type: raft.LogConfiguration, Data: raft.EncodeConfiguration(oldConf)},
		{Index: 2, Term: 1, Type: raft.LogCommand, Data: cmdData},
	} {
		if err := logs.StoreLog(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := logs.Close(); err != nil {
		t.Fatal(err)
	}

	snapsN, entriesN, err := rewriteStoredConfiguration(dir, newConf)
	if err != nil {
		t.Fatal(err)
	}
	if snapsN != 0 || entriesN != 1 {
		t.Fatalf("rewritten = %d snapshot(s), %d entries, want 0 and 1", snapsN, entriesN)
	}
	conf, ok, err := readStoredConfiguration(dir)
	if err != nil || !ok {
		t.Fatalf("stored configuration after rewrite: ok = %v, err = %v", ok, err)
	}
	if !reflect.DeepEqual(conf.Servers, newConf.Servers) {
		t.Fatalf("stored configuration after rewrite = %v, want %v", conf.Servers, newConf.Servers)
	}

	// The command entry is not a configuration source and
	// must be byte-identical after the rewrite.
	logs2, err := rlog.New(filepath.Join(dir, "raft.db"), false)
	if err != nil {
		t.Fatal(err)
	}
	var cmdEntry raft.Log
	if err := logs2.GetLog(2, &cmdEntry); err != nil {
		t.Fatal(err)
	}
	if err := logs2.Close(); err != nil {
		t.Fatal(err)
	}
	if cmdEntry.Type != raft.LogCommand || !bytes.Equal(cmdEntry.Data, cmdData) {
		t.Fatalf("command entry altered by the rewrite: %v %q", cmdEntry.Type, cmdEntry.Data)
	}

	// Idempotent: everything already carries the new
	// configuration, so nothing is rewritten again.
	snapsN, entriesN, err = rewriteStoredConfiguration(dir, newConf)
	if err != nil {
		t.Fatal(err)
	}
	if snapsN != 0 || entriesN != 0 {
		t.Fatalf("second rewrite rewrote %d snapshot(s), %d entries, want 0 and 0", snapsN, entriesN)
	}
}

// The snapshot-metadata branch of the rewrite, against a real
// store: a single node writes data and takes a snapshot, so
// its stored configuration is carried by the snapshot. The
// rewrite renames the member in the snapshot metadata, and
// the store then reopens under the new ID, elects itself, and
// still holds the data.
func TestRewriteStoredConfigurationSnapshot(t *testing.T) {
	dir := t.TempDir()
	addr := reserveAddr(t)
	str, ly := openTestStore(t, "node-a", dir, addr)
	if err := str.Bootstrap(store.NewServer("node-a", addr, true)); err != nil {
		t.Fatalf("failed to bootstrap: %s", err.Error())
	}
	if _, err := str.WaitForLeader(15 * time.Second); err != nil {
		t.Fatalf("failed waiting for leader: %s", err.Error())
	}
	executeOnStore(t, str,
		"CREATE TABLE foo (id INTEGER NOT NULL PRIMARY KEY, name TEXT)",
		`INSERT INTO foo(id, name) VALUES(1, "fiona")`)
	if err := str.Snapshot(0); err != nil {
		t.Fatalf("failed to snapshot: %s", err.Error())
	}
	closeTestStore(t, str, ly)

	// The stored configuration now comes out of the snapshot.
	stored, ok, err := readStoredConfiguration(dir)
	if err != nil || !ok {
		t.Fatalf("stored configuration: ok = %v, err = %v", ok, err)
	}
	if len(stored.Servers) != 1 || stored.Servers[0].ID != "node-a" {
		t.Fatalf("stored configuration = %v", stored.Servers)
	}

	newConf := buildRecoveredConfiguration(stored, "new-a", addr, nil)
	snapsN, _, err := rewriteStoredConfiguration(dir, newConf)
	if err != nil {
		t.Fatal(err)
	}
	if snapsN != 1 {
		t.Fatalf("snapshot metadata rewritten = %d, want 1", snapsN)
	}
	got, ok, err := readStoredConfiguration(dir)
	if err != nil || !ok {
		t.Fatalf("stored configuration after rewrite: ok = %v, err = %v", ok, err)
	}
	if !reflect.DeepEqual(got.Servers, newConf.Servers) {
		t.Fatalf("stored configuration after rewrite = %v, want %v", got.Servers, newConf.Servers)
	}

	str, ly = openTestStore(t, "new-a", dir, addr)
	defer closeTestStore(t, str, ly)
	if _, err := str.WaitForLeader(15 * time.Second); err != nil {
		t.Fatalf("failed waiting for leader after rewrite: %s", err.Error())
	}
	pollFooCount(t, str, 1, 15*time.Second)
}

// The stored configuration is read back from a real node's
// data directory: the snapshot's configuration advanced by the
// configuration entries in the log. An empty directory reports
// no stored configuration.
func TestReadStoredConfiguration(t *testing.T) {
	if _, ok, err := readStoredConfiguration(t.TempDir()); err != nil || ok {
		t.Fatalf("empty directory: ok = %v, err = %v, want false, nil", ok, err)
	}

	dir := t.TempDir()
	addrA := reserveAddr(t)
	addrB := reserveAddr(t)
	str, ly := openTestStore(t, "node-a", dir, addrA)
	if err := str.Bootstrap(
		store.NewServer("node-a", addrA, true),
		store.NewServer("node-b", addrB, false),
	); err != nil {
		t.Fatalf("failed to bootstrap two-node state: %s", err.Error())
	}
	if _, err := str.WaitForLeader(15 * time.Second); err != nil {
		t.Fatalf("failed waiting for leader: %s", err.Error())
	}
	closeTestStore(t, str, ly)

	conf, ok, err := readStoredConfiguration(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || len(conf.Servers) != 2 {
		t.Fatalf("stored configuration = %v, ok = %v", conf.Servers, ok)
	}
	if conf.Servers[0].ID != "node-a" || conf.Servers[0].Address != raft.ServerAddress(addrA) ||
		conf.Servers[1].ID != "node-b" || conf.Servers[1].Suffrage != raft.Nonvoter {
		t.Fatalf("stored configuration = %v", conf.Servers)
	}
}

// The cold-restart recovery, end to end at the store layer: a
// real two-node cluster is formed and written to, both nodes
// close, each side's replacement configuration is built (the
// two sides' constructions identical) and rewritten into its
// stored configuration in place, and both stores reopen under
// new node IDs. The cluster must re-form with the new IDs, the
// pre-existing data must be there, and a new write must commit
// on both nodes. Without the rewrite this exact restart is the
// bricked case: the stored configuration names only the old
// IDs, so neither node may start an election.
func TestRecoveryReopenWithNewIDs(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	addrA := reserveAddr(t)
	addrB := reserveAddr(t)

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

	closeTestStore(t, strB, lyB)
	closeTestStore(t, strA, lyA)

	// Both nodes come back under new IDs. Each builds the
	// replacement configuration from its own stored
	// configuration plus the announcement it heard from the
	// other (here supplied directly; the announcement exchange
	// itself is covered by the ratlsboot tests).
	storedA, ok, err := readStoredConfiguration(dirA)
	if err != nil || !ok {
		t.Fatalf("node A stored configuration: ok = %v, err = %v", ok, err)
	}
	storedB, ok, err := readStoredConfiguration(dirB)
	if err != nil || !ok {
		t.Fatalf("node B stored configuration: ok = %v, err = %v", ok, err)
	}
	confA := buildRecoveredConfiguration(storedA, "new-a", addrA,
		[]ratlsboot.Announcement{{ID: "new-b", Addr: addrB}})
	confB := buildRecoveredConfiguration(storedB, "new-b", addrB,
		[]ratlsboot.Announcement{{ID: "new-a", Addr: addrA}})
	if !reflect.DeepEqual(confA.Servers, confB.Servers) {
		t.Fatalf("replacement configurations differ:\nA: %v\nB: %v", confA.Servers, confB.Servers)
	}
	if _, _, err := rewriteStoredConfiguration(dirA, confA); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rewriteStoredConfiguration(dirB, confB); err != nil {
		t.Fatal(err)
	}
	// Each side's stored configuration now reads back as the
	// replacement configuration.
	for dir, want := range map[string]raft.Configuration{dirA: confA, dirB: confB} {
		got, ok, err := readStoredConfiguration(dir)
		if err != nil || !ok {
			t.Fatalf("stored configuration in %s after rewrite: ok = %v, err = %v", dir, ok, err)
		}
		if !reflect.DeepEqual(got.Servers, want.Servers) {
			t.Fatalf("stored configuration in %s after rewrite = %v, want %v", dir, got.Servers, want.Servers)
		}
	}

	strA, lyA = openTestStore(t, "new-a", dirA, addrA)
	strB, lyB = openTestStore(t, "new-b", dirB, addrB)
	defer closeTestStore(t, strA, lyA)
	defer closeTestStore(t, strB, lyB)

	if strA.ID() != "new-a" || strB.ID() != "new-b" {
		t.Fatalf("reopened IDs = %s, %s", strA.ID(), strB.ID())
	}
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
		t.Fatalf("no leader emerged after recovery reopen")
	}
	pollFooCount(t, strA, 1, 15*time.Second)
	pollFooCount(t, strB, 1, 15*time.Second)
	executeOnStore(t, leader, `INSERT INTO foo(id, name) VALUES(2, "aoife")`)
	pollFooCount(t, strA, 2, 15*time.Second)
	pollFooCount(t, strB, 2, 15*time.Second)

	// The recovery used no peers file: none was written by
	// the rewrite, and Open consumed none.
	for _, dir := range []string{dirA, dirB} {
		if _, err := os.Stat(peersJSONPath(dir)); !os.IsNotExist(err) {
			t.Fatalf("peers.json present in %s after recovery reopen", dir)
		}
		if _, err := os.Stat(filepath.Join(dir, "raft", "peers.info")); !os.IsNotExist(err) {
			t.Fatalf("peers.info present in %s after recovery reopen", dir)
		}
	}
}

// The node ID resolution: generated once into the data
// directory and loaded from then on; an explicitly flagged ID
// and non-RA-TLS mode are never touched, and no file appears
// for either.
func TestResolveNodeID(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{RATLSEnable: true, DataPath: dir}
	if err := resolveNodeID(cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.NodeID) != 32 || strings.Trim(cfg.NodeID, "0123456789abcdef") != "" {
		t.Fatalf("generated node ID %q, want 32 hex characters", cfg.NodeID)
	}
	b, err := os.ReadFile(filepath.Join(dir, nodeIDFileName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(b)) != cfg.NodeID {
		t.Fatalf("persisted ID %q != resolved ID %q", strings.TrimSpace(string(b)), cfg.NodeID)
	}

	cfg2 := &Config{RATLSEnable: true, DataPath: dir}
	if err := resolveNodeID(cfg2); err != nil {
		t.Fatal(err)
	}
	if cfg2.NodeID != cfg.NodeID {
		t.Fatalf("second start resolved %q, want the persisted %q", cfg2.NodeID, cfg.NodeID)
	}

	dirX := t.TempDir()
	cfgX := &Config{RATLSEnable: true, DataPath: dirX, NodeID: "flagged", NodeIDExplicit: true}
	if err := resolveNodeID(cfgX); err != nil {
		t.Fatal(err)
	}
	if cfgX.NodeID != "flagged" {
		t.Fatalf("explicit ID changed to %q", cfgX.NodeID)
	}
	if _, err := os.Stat(filepath.Join(dirX, nodeIDFileName)); !os.IsNotExist(err) {
		t.Fatalf("ID file created despite an explicit -node-id flag")
	}

	dirY := t.TempDir()
	cfgY := &Config{RATLSEnable: false, DataPath: dirY}
	if err := resolveNodeID(cfgY); err != nil {
		t.Fatal(err)
	}
	if cfgY.NodeID != "" {
		t.Fatalf("non-RA-TLS ID changed to %q", cfgY.NodeID)
	}
	if _, err := os.Stat(filepath.Join(dirY, nodeIDFileName)); !os.IsNotExist(err) {
		t.Fatalf("ID file created in non-RA-TLS mode")
	}
}

// TestResolveNodeIDLogLines pins the log contract of the three
// node ID resolution branches: each branch reports itself in
// exactly one line carrying the specifics an operator needs —
// the value loaded, or the exceptional not-found event with
// the new value generated and saved, or the error hit and the
// disposition taken. A read failure is never folded into the
// not-found branch.
func TestResolveNodeIDLogLines(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	// Branch: a saved ID is loaded and used.
	dir := t.TempDir()
	path := filepath.Join(dir, nodeIDFileName)
	if err := os.WriteFile(path, []byte("aaaabbbbccccdddd0000111122223333\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{DataPath: dir, RATLSEnable: true}
	if err := resolveNodeID(cfg); err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(buf.String())
	if n := strings.Count(line, "\n"); n != 0 {
		t.Fatalf("loaded branch logged %d lines, want exactly 1: %q", n+1, line)
	}
	for _, want := range []string{"loaded from", path, "aaaabbbbccccdddd0000111122223333", "in use"} {
		if !strings.Contains(line, want) {
			t.Fatalf("loaded-branch log line %q does not contain %q", line, want)
		}
	}
	t.Logf("loaded branch: %s", line)
	buf.Reset()

	// Branch: nothing saved. One line: not found, exceptional,
	// the new value, and that it was saved.
	dir2 := t.TempDir()
	path2 := filepath.Join(dir2, nodeIDFileName)
	cfg2 := &Config{DataPath: dir2, RATLSEnable: true}
	if err := resolveNodeID(cfg2); err != nil {
		t.Fatal(err)
	}
	line = strings.TrimSpace(buf.String())
	if n := strings.Count(line, "\n"); n != 0 {
		t.Fatalf("not-found branch logged %d lines, want exactly 1: %q", n+1, line)
	}
	for _, want := range []string{"no saved node ID found", path2, "exceptional event", cfg2.NodeID, "saved it to"} {
		if !strings.Contains(line, want) {
			t.Fatalf("not-found log line %q does not contain %q", line, want)
		}
	}
	t.Logf("not-found branch: %s", line)
	buf.Reset()

	// Branch: the saved ID cannot be read (here the path is a
	// directory). One line naming the error and the
	// disposition; no ID is invented over it.
	dir3 := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir3, nodeIDFileName), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg3 := &Config{DataPath: dir3, RATLSEnable: true}
	if err := resolveNodeID(cfg3); err == nil {
		t.Fatal("read failure was silently treated as not-found")
	}
	if cfg3.NodeID != "" {
		t.Fatalf("read failure produced an ID anyway: %q", cfg3.NodeID)
	}
	line = strings.TrimSpace(buf.String())
	if n := strings.Count(line, "\n"); n != 0 {
		t.Fatalf("read-error branch logged %d lines, want exactly 1: %q", n+1, line)
	}
	for _, want := range []string{"reading the saved node ID", "failed", "is a directory", "startup fails"} {
		if !strings.Contains(line, want) {
			t.Fatalf("read-error log line %q does not contain %q", line, want)
		}
	}
	t.Logf("read-error branch: %s", line)
	buf.Reset()

	// Branch: a generated ID cannot be saved. The ID path is
	// a dangling symlink: reading it reports not-exist (so the
	// not-found branch generates an ID), and writing through
	// it fails because its target's directory does not exist.
	// One line naming the value, the error, and the
	// disposition.
	dir4 := t.TempDir()
	if err := os.Symlink(filepath.Join(dir4, "missing-dir", "id"), filepath.Join(dir4, nodeIDFileName)); err != nil {
		t.Fatal(err)
	}
	cfg4 := &Config{DataPath: dir4, RATLSEnable: true}
	if err := resolveNodeID(cfg4); err == nil {
		t.Fatal("save failure was silently swallowed")
	}
	line = strings.TrimSpace(buf.String())
	if n := strings.Count(line, "\n"); n != 0 {
		t.Fatalf("save-error branch logged %d lines, want exactly 1: %q", n+1, line)
	}
	for _, want := range []string{"saving the generated node ID", "failed", "startup fails"} {
		if !strings.Contains(line, want) {
			t.Fatalf("save-error log line %q does not contain %q", line, want)
		}
	}
	t.Logf("save-error branch: %s", line)
}
