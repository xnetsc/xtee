package registry

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func m(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b
	}
	return out
}

func TestMemoryRegistryAndClassifier(t *testing.T) {
	reg := &MemoryRegistry{}
	reg.Set([][32]byte{m(1)}, map[[32]byte][32]byte{m(1): m(3)})
	h := NewHolder(reg)
	if err := h.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := NewNodeClassifier(m(1), h)
	if got := c.Classify(m(1)); got != RolePeer {
		t.Fatalf("own measurement role = %v", got)
	}
	if got := c.Classify(m(3)); got != RoleUpgradeSync {
		t.Fatalf("upgrade target role = %v", got)
	}
	if got := c.Classify(m(9)); got != RoleRejected {
		t.Fatalf("unknown measurement role = %v", got)
	}
	pol := c.Policy()
	if err := pol(m(1)); err != nil {
		t.Fatal("peer rejected by node policy")
	}
	if err := pol(m(3)); err != nil {
		t.Fatal("upgrade target rejected by node policy")
	}
	if err := pol(m(9)); err == nil {
		t.Fatal("unknown measurement accepted by node policy")
	}
	// The one list is also what a client verifies a node against.
	if err := h.NodePolicy()(m(1)); err != nil {
		t.Fatal("node measurement rejected by the node-list policy")
	}
	if err := h.NodePolicy()(m(2)); err == nil {
		t.Fatal("unlisted measurement accepted by the node-list policy")
	}
}

func TestFileRegistry(t *testing.T) {
	p := filepath.Join(t.TempDir(), "registry.json")
	content := `{"nodeMeasurements": ["0x0101010101010101010101010101010101010101010101010101010101010101"], "upgradePairs": {"0x0101010101010101010101010101010101010101010101010101010101010101": "0x0303030303030303030303030303030303030303030303030303030303030303"}}`
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	reg := &FileRegistry{Path: p}
	nodes, err := reg.NodeMeasurements(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || nodes[0] != m(1) {
		t.Fatalf("node measurements = %v", nodes)
	}
	pairs, err := reg.UpgradePairs(context.Background())
	if err != nil || len(pairs) != 1 || pairs[m(1)] != m(3) {
		t.Fatalf("upgrade pairs = %v, %v", pairs, err)
	}
}

func TestResolvedConfigIDBindsVersion(t *testing.T) {
	base := ResolvedConfig{RPC: "http://127.0.0.1:8545", ChainID: 1, Contract: common.HexToAddress("0x1000000000000000000000000000000000000001"), Version: 1}
	other := base
	other.Version = 2
	if base.ID() == other.ID() {
		t.Fatal("configuration ID does not bind the version")
	}
	again := base
	if base.ID() != again.ID() {
		t.Fatal("configuration ID is not stable")
	}
}

func TestParseTCBPolicy(t *testing.T) {
	// The contract value is the ratls.TCBPolicy JSON shape, written
	// by setConfig under KeyTCBPolicy like every other entry.
	raw := []byte(`{"allowedStatuses": ["UpToDate", "SWHardeningNeeded"], "qeAllowedStatuses": ["UpToDate", "ConfigurationNeeded"]}`)
	p, err := ParseTCBPolicy(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Allows("UpToDate") || !p.Allows("SWHardeningNeeded") || p.Allows("OutOfDate") {
		t.Fatalf("platform statuses = %+v", p)
	}
	if !p.AllowsQE("ConfigurationNeeded") || p.AllowsQE("OutOfDate") {
		t.Fatalf("QE statuses = %+v", p)
	}
	// allowDebug is opt-in: absent means debug enclaves stay
	// rejected (the production default); only an explicit true
	// in the deployment's policy lifts the rejection.
	if p.AllowDebug {
		t.Fatal("policy without allowDebug must not allow debug enclaves")
	}
	p, err = ParseTCBPolicy([]byte(`{"allowDebug": true}`))
	if err != nil {
		t.Fatal(err)
	}
	if !p.AllowDebug {
		t.Fatal("allowDebug true was not parsed")
	}
	// An empty policy object is valid JSON and allows nothing.
	p, err = ParseTCBPolicy([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if p.Allows("UpToDate") || p.AllowsQE("UpToDate") {
		t.Fatal("empty policy allows a status")
	}
	// Malformed values are rejected, never silently defaulted.
	for _, bad := range []string{
		`{"allowedStatuses": "UpToDate"}`,
		`{"allowedStatuses": [}`,
		`not json`,
		`{"qeAllowedStatuses": [1, 2]}`,
	} {
		if _, err := ParseTCBPolicy([]byte(bad)); err == nil {
			t.Fatalf("malformed policy accepted: %s", bad)
		}
	}
}

func TestResolvedConfigListsRoundTrip(t *testing.T) {
	// The persisted fallback state carries the measurement list.
	base := ResolvedConfig{RPC: "http://127.0.0.1:8545", ChainID: 31337, Contract: common.HexToAddress("0x1000000000000000000000000000000000000001"), Version: 3}
	withLists := base
	withLists.NodeMeasurements = []string{FormatMeasurement(m(1))}
	withLists.UpgradePairs = map[string]string{FormatMeasurement(m(1)): FormatMeasurement(m(3))}
	// The configuration identity covers the node list and the
	// upgrade pairs: the same chain, contract and version with
	// different lists is a different configuration.
	if base.ID() == withLists.ID() {
		t.Fatal("configuration ID does not depend on the list and target")
	}
	// The identity does not depend on the RPC endpoint string:
	// the same contract state read through a different endpoint
	// spelling is the same configuration.
	otherRPC := withLists
	otherRPC.RPC = "http://localhost:8545/"
	if otherRPC.ID() != withLists.ID() {
		t.Fatal("configuration ID depends on the RPC endpoint string")
	}
	text, err := MarshalResolved(withLists)
	if err != nil {
		t.Fatal(err)
	}
	back, err := UnmarshalResolved(text)
	if err != nil {
		t.Fatal(err)
	}
	c, err := listCacheFrom(back)
	if err != nil {
		t.Fatal(err)
	}
	if c == nil || len(c.nodes) != 1 || c.nodes[0] != m(1) || len(c.pairs) != 1 || c.pairs[m(1)] != m(3) {
		t.Fatalf("list cache from persisted config = %+v", c)
	}
}

func TestParseNodeListDomainNames(t *testing.T) {
	// Node list entries carry domain names, not IPs: the names are
	// pinned in the manifest and the contract, and only DNS answers
	// change at deployment time. Parsing must pass them through
	// unchanged.
	raw := []byte(`[
		"ratls-db1.example.internal:4002",
		"ratls-db2.example.internal:4002",
		"10.0.0.9:4002"
	]`)
	nodes, err := ParseNodeList(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 3 {
		t.Fatalf("nodes = %v", nodes)
	}
	if nodes[0] != "ratls-db1.example.internal:4002" {
		t.Fatalf("domain entry altered: %q", nodes[0])
	}
	if nodes[2] != "10.0.0.9:4002" {
		t.Fatalf("IP entry altered: %q", nodes[2])
	}
	if _, err := ParseNodeList([]byte(`{"raft": 1}`)); err == nil {
		t.Fatal("malformed node list accepted")
	}
}

// The list's entries are address strings and nothing else: an
// entry that is empty or not a host:port is malformed
// configuration, and so is any other shape — including the old
// object entries. The rejection names the defect.
func TestParseNodeListRequiresAddresses(t *testing.T) {
	for _, raw := range []string{
		`[""]`,
		`["ratls-db1.example.internal"]`,
		`["a:4002", "b"]`,
		`[{"id": "db1", "raft": "a:4002"}]`,
		`[{}]`,
	} {
		if _, err := ParseNodeList([]byte(raw)); err == nil {
			t.Fatalf("malformed node list accepted: %s", raw)
		} else if !strings.Contains(err.Error(), "malformed configuration") && !strings.Contains(err.Error(), "parse contract node list") {
			t.Fatalf("rejection does not name the defect: %v", err)
		}
	}
	// The empty-entry and bad-address rejections name their
	// specific defect.
	if _, err := ParseNodeList([]byte(`[""]`)); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("empty entry rejection = %v", err)
	}
	if _, err := ParseNodeList([]byte(`["n2"]`)); err == nil || !strings.Contains(err.Error(), "not a host:port") {
		t.Fatalf("bad address rejection = %v", err)
	}
}

// The upgrade pairing must be accepted from the target's side as
// well: a node whose own measurement is an upgrade pair's target
// accepts the current measurement it is paired with for data
// synchronisation, and nothing else beyond the usual roles.
func TestClassifierUpgradeTargetSide(t *testing.T) {
	reg := &MemoryRegistry{}
	reg.Set([][32]byte{m(1)}, map[[32]byte][32]byte{m(1): m(3)})
	h := NewHolder(reg)
	if err := h.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	c := NewNodeClassifier(m(3), h)
	if got := c.Classify(m(3)); got != RolePeer {
		t.Fatalf("own measurement role = %v", got)
	}
	if got := c.Classify(m(1)); got != RoleUpgradeSync {
		t.Fatalf("running cluster measurement from target side role = %v, want RoleUpgradeSync", got)
	}
	if got := c.Classify(m(2)); got != RoleRejected {
		t.Fatalf("unlisted measurement from target side role = %v, want RoleRejected", got)
	}
	if got := c.Classify(m(9)); got != RoleRejected {
		t.Fatalf("unknown measurement from target side role = %v, want RoleRejected", got)
	}
	pol := c.Policy()
	if err := pol(m(1)); err != nil {
		t.Fatal("running cluster measurement rejected by target-side policy")
	}
	if err := pol(m(9)); err == nil {
		t.Fatal("unknown measurement accepted by target-side policy")
	}

	// With no upgrade in progress, the node list alone does not
	// admit a different measurement.
	reg.Set([][32]byte{m(1)}, nil)
	if err := h.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	c2 := NewNodeClassifier(m(3), h)
	if got := c2.Classify(m(1)); got != RoleRejected {
		t.Fatalf("node measurement with no upgrade in progress role = %v, want RoleRejected", got)
	}
}

// With two upgrade pairs in force at once, classification is by
// pair, not by set: cluster A's current node recognises only
// A's successor, and cluster B's successor node recognises only
// B's current measurement. A set-based reading (any listed
// measurement that is not the target is old, any target is a
// successor) would admit the cross pairs this test rejects.
func TestClassifierPairsArePerCluster(t *testing.T) {
	reg := &MemoryRegistry{}
	reg.Set([][32]byte{m(1), m(2)}, map[[32]byte][32]byte{m(1): m(3), m(2): m(4)})
	h := NewHolder(reg)
	if err := h.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Cluster A's current node: only A's successor syncs.
	aOld := NewNodeClassifier(m(1), h)
	if got := aOld.Classify(m(3)); got != RoleUpgradeSync {
		t.Fatalf("own successor role = %v, want RoleUpgradeSync", got)
	}
	if got := aOld.Classify(m(4)); got != RoleRejected {
		t.Fatalf("other cluster's successor role = %v, want RoleRejected", got)
	}
	if got := aOld.Classify(m(2)); got != RoleRejected {
		t.Fatalf("other cluster's current measurement role = %v, want RoleRejected", got)
	}
	// Cluster B's successor node: only B's current measurement
	// syncs with it.
	bNew := NewNodeClassifier(m(4), h)
	if got := bNew.Classify(m(2)); got != RoleUpgradeSync {
		t.Fatalf("own paired current measurement role = %v, want RoleUpgradeSync", got)
	}
	if got := bNew.Classify(m(1)); got != RoleRejected {
		t.Fatalf("other cluster's current measurement from successor side role = %v, want RoleRejected", got)
	}
	if got := bNew.Classify(m(3)); got != RoleRejected {
		t.Fatalf("other cluster's successor from successor side role = %v, want RoleRejected", got)
	}
	// Cluster A's successor node likewise recognises only A's
	// current measurement.
	aNew := NewNodeClassifier(m(3), h)
	if got := aNew.Classify(m(1)); got != RoleUpgradeSync {
		t.Fatalf("own paired current measurement role = %v, want RoleUpgradeSync", got)
	}
	if got := aNew.Classify(m(2)); got != RoleRejected {
		t.Fatalf("other cluster's current measurement role = %v, want RoleRejected", got)
	}
}
