package ratlsboot

import (
	"context"
	"strings"
	"testing"
	"time"

	commandproto "github.com/rqlite/rqlite/v10/command/proto"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
	"github.com/rqlite/rqlite/v10/store"
)

type fakeUpgradeRegistry struct {
	db    [][32]byte
	pairs map[[32]byte][32]byte
}

func (f *fakeUpgradeRegistry) NodeMeasurements(context.Context) ([][32]byte, error) {
	return f.db, nil
}
func (f *fakeUpgradeRegistry) UpgradePairs(context.Context) (map[[32]byte][32]byte, error) {
	return f.pairs, nil
}

type fakeUpgradeStore struct {
	id        string
	leader    bool
	nodes     []*store.Server
	progress  map[string]uint64
	progressT map[string]time.Time
	applied   uint64
	lastIndex uint64
	commit    uint64

	stepdownID string
	stepdowns  int
	promoted   []string
	removed    []string
	executes   int
	markerIdx  uint64
	lastExec   *commandproto.ExecuteRequest
}

func newFakeUpgradeStore(id string) *fakeUpgradeStore {
	return &fakeUpgradeStore{
		id:        id,
		progress:  make(map[string]uint64),
		progressT: make(map[string]time.Time),
	}
}

func (f *fakeUpgradeStore) ID() string     { return f.id }
func (f *fakeUpgradeStore) IsLeader() bool { return f.leader }
func (f *fakeUpgradeStore) Nodes() ([]*store.Server, error) {
	return f.nodes, nil
}
func (f *fakeUpgradeStore) Execute(_ context.Context, req *commandproto.ExecuteRequest) ([]*commandproto.ExecuteQueryResponse, uint64, error) {
	f.executes++
	f.lastExec = req
	return nil, f.markerIdx, nil
}
func (f *fakeUpgradeStore) Query(context.Context, *commandproto.QueryRequest) ([]*commandproto.QueryRows, commandproto.ConsistencyLevel, uint64, error) {
	return nil, commandproto.ConsistencyLevel_NONE, 0, nil
}
func (f *fakeUpgradeStore) Promote(_ context.Context, pn *commandproto.PromoteNodeRequest) error {
	f.promoted = append(f.promoted, pn.Id)
	for _, n := range f.nodes {
		if n.ID == pn.Id {
			n.Suffrage = commandproto.Suffrage_VOTER
		}
	}
	return nil
}
func (f *fakeUpgradeStore) Remove(_ context.Context, rn *commandproto.RemoveNodeRequest) error {
	f.removed = append(f.removed, rn.Id)
	var kept []*store.Server
	for _, n := range f.nodes {
		if n.ID != rn.Id {
			kept = append(kept, n)
		}
	}
	f.nodes = kept
	return nil
}
func (f *fakeUpgradeStore) Stepdown(_ bool, id string) error {
	f.stepdowns++
	f.stepdownID = id
	return nil
}
func (f *fakeUpgradeStore) CommitIndex() (uint64, error) { return f.commit, nil }
func (f *fakeUpgradeStore) AppliedIndex() uint64         { return f.applied }
func (f *fakeUpgradeStore) LastIndex() uint64            { return f.lastIndex }
func (f *fakeUpgradeStore) PeerProgress(id string) (uint64, bool) {
	p, ok := f.progress[id]
	return p, ok
}
func (f *fakeUpgradeStore) PeerProgressAt(id string) (uint64, time.Time, bool) {
	p, ok := f.progress[id]
	return p, f.progressT[id], ok
}
func (f *fakeUpgradeStore) SetVotePolicy(func(string) bool) {}

// syncPeer records a peer as live and replicated through idx.
func (f *fakeUpgradeStore) syncPeer(id string, idx uint64) {
	f.progress[id] = idx
	f.progressT[id] = time.Now()
}

func voter(id string) *store.Server {
	return &store.Server{ID: id, Suffrage: commandproto.Suffrage_VOTER}
}
func nonVoter(id string) *store.Server {
	return &store.Server{ID: id, Suffrage: commandproto.Suffrage_NON_VOTER}
}

func meas32(b byte) [32]byte {
	var m [32]byte
	for i := range m {
		m[i] = b
	}
	return m
}

func newTestDriver(own [32]byte, target [32]byte) *UpgradeDriver {
	return newTestDriverPeers(own, target, nil)
}

func newTestDriverPeers(own [32]byte, target [32]byte, peers *ratls.PeerTable) *UpgradeDriver {
	h := registry.NewHolder(&fakeUpgradeRegistry{
		db: [][32]byte{meas32(0x11)}, pairs: map[[32]byte][32]byte{meas32(0x11): target},
	})
	if err := h.Refresh(context.Background()); err != nil {
		panic(err)
	}
	return NewUpgradeDriver(h, func() [32]byte { return own }, peers)
}

func bindAll(d *UpgradeDriver, ids ...string) {
	target, _ := d.targetMeasurement()
	d.boundMu.Lock()
	defer d.boundMu.Unlock()
	for _, id := range ids {
		d.bound[id] = boundPeer{measurement: target}
	}
}

// The marker precondition: with three old-generation voters the
// marker is appended only once three successor-generation
// voters are fully synced. One promotion short, nothing is
// appended; once the third successor is promoted and synced,
// the next steps promote it and then append the marker.
func TestUpgradeMarkerPreconditionCount(t *testing.T) {
	old := meas32(0x11)
	upg := meas32(0x33)
	d := newTestDriver(old, upg)
	st := newFakeUpgradeStore("old1")
	st.leader = true
	st.commit = 10
	st.markerIdx = 20
	st.nodes = []*store.Server{
		voter("old1"), voter("old2"), voter("old3"),
		voter("new1"), voter("new2"), nonVoter("new3"),
	}
	for _, id := range []string{"new1", "new2", "new3"} {
		st.syncPeer(id, 10)
	}
	d.st = st
	bindAll(d, "new1", "new2", "new3")

	// new3 is not a voter yet: the synced successor voters (2)
	// are below the old generation's voter count (3). The step
	// promotes new3 but must not append the marker.
	d.leaderStep(context.Background(), upg)
	if len(st.promoted) != 1 || st.promoted[0] != "new3" {
		t.Fatalf("promoted = %v, want [new3]", st.promoted)
	}
	if st.executes != 0 {
		t.Fatalf("marker appended with only 2 of 3 successor voters synced (executes = %d)", st.executes)
	}

	// Now all three successor voters are synced: the marker is
	// appended, naming the whole set.
	d.leaderStep(context.Background(), upg)
	if st.executes != 1 {
		t.Fatalf("executes = %d, want the marker append", st.executes)
	}
	if got := d.markerIndex.Load(); got != 20 {
		t.Fatalf("markerIndex = %d, want 20", got)
	}
}

// With fewer synced successor voters than the old generation's
// voter count and nothing left to promote, the marker is never
// appended: the transition stays in the sync phase.
func TestUpgradeMarkerPreconditionUnmet(t *testing.T) {
	old := meas32(0x11)
	upg := meas32(0x33)
	d := newTestDriver(old, upg)
	st := newFakeUpgradeStore("old1")
	st.leader = true
	st.commit = 10
	st.nodes = []*store.Server{
		voter("old1"), voter("old2"), voter("old3"),
		voter("new1"), nonVoter("new2"),
	}
	st.syncPeer("new1", 10)
	st.syncPeer("new2", 10)
	d.st = st
	bindAll(d, "new1", "new2")

	d.leaderStep(context.Background(), upg)
	if len(st.promoted) != 1 {
		t.Fatalf("promoted = %v, want [new2]", st.promoted)
	}
	// new2 is now a voter and synced, but the successor voters
	// (2) are still below the requirement (3).
	d.leaderStep(context.Background(), upg)
	if st.executes != 0 {
		t.Fatalf("marker appended below the successor count precondition (executes = %d)", st.executes)
	}
}

// A successor-generation node that wins an election before the
// marker yields leadership while an old-generation voter
// remains, and keeps it when none does.
func TestUpgradeSuccessorLeaderYields(t *testing.T) {
	upg := meas32(0x33)
	d := newTestDriver(upg, upg)
	st := newFakeUpgradeStore("new1")
	st.leader = true
	st.nodes = []*store.Server{
		voter("new1"), voter("old1"), voter("old2"), nonVoter("new2"),
	}
	d.st = st
	bindAll(d, "new1", "new2")

	d.yieldStep()
	if st.stepdowns != 1 || st.stepdownID != "" {
		t.Fatalf("stepdowns = %d (target %q), want one untargeted yield", st.stepdowns, st.stepdownID)
	}

	// No old-generation voter remains: no yield.
	st2 := newFakeUpgradeStore("new1")
	st2.leader = true
	st2.nodes = []*store.Server{voter("new1"), voter("new2")}
	d2 := newTestDriver(upg, upg)
	d2.st = st2
	bindAll(d2, "new1", "new2")
	d2.yieldStep()
	if st2.stepdowns != 0 {
		t.Fatalf("stepdowns = %d with no old-generation voter, want 0", st2.stepdowns)
	}
}

// The completion judgement, as a negative control: with one
// successor-set member exactly one entry short of the marker
// there is no step-down; once every member reaches the marker
// index the step-down happens, to a set member.
func TestUpgradeJudgementNegativeControl(t *testing.T) {
	old := meas32(0x11)
	upg := meas32(0x33)
	d := newTestDriver(old, upg)
	st := newFakeUpgradeStore("old1")
	st.leader = true
	d.st = st

	set := []string{"new1", "new2"}
	d.successorSet.Store(&set)
	d.markerIndex.Store(10)
	d.flipped.Store(true)

	st.syncPeer("new1", 10)
	st.syncPeer("new2", 9) // one entry short of the marker
	d.stepdownStep()
	if st.stepdowns != 0 {
		t.Fatalf("stepdown happened with a successor one entry short of the marker")
	}
	st.syncPeer("new2", 10) // the marker entry applied by every member
	d.stepdownStep()
	if st.stepdowns != 1 {
		t.Fatalf("stepdowns = %d, want 1", st.stepdowns)
	}
	if st.stepdownID != "new1" && st.stepdownID != "new2" {
		t.Fatalf("stepdown target %q is not a successor-set member", st.stepdownID)
	}
}

// The write gate and the vote policy follow the marker: before
// it, writes pass and every candidate may be voted for; after
// it, writes are refused on old-generation nodes and only
// successor-set members can be voted for, on both generations.
func TestUpgradeGateAndVotePolicy(t *testing.T) {
	old := meas32(0x11)
	upg := meas32(0x33)
	d := newTestDriver(old, upg)

	if err := d.Gate(); err != nil {
		t.Fatalf("Gate before the marker: %v", err)
	}
	if !d.votePolicy("old2") {
		t.Fatal("vote policy refused an old candidate before the marker")
	}
	set := []string{"new1", "new2"}
	d.successorSet.Store(&set)
	d.markerKnown.Store(true)
	d.flipped.Store(true)
	if err := d.Gate(); err == nil {
		t.Fatal("Gate after the marker returned nil, want refusal")
	}
	if d.votePolicy("old2") {
		t.Fatal("vote policy granted an old-generation candidate after the marker")
	}
	if !d.votePolicy("new1") || !d.votePolicy("new2") {
		t.Fatal("vote policy refused a successor-set member after the marker")
	}
	if d.votePolicy("stranger") {
		t.Fatal("vote policy granted a non-member after the marker")
	}

	// The successor side: after the marker, it grants votes
	// only to successor-set members too, so an old candidate
	// cannot assemble a majority from it either.
	d2 := newTestDriver(upg, upg)
	d2.st = newFakeUpgradeStore("new1")
	d2.successorSet.Store(&set)
	d2.markerTarget.Store(&upg)
	d2.markerKnown.Store(true)
	if d2.votePolicy("old1") {
		t.Fatal("successor granted an old-generation candidate after the marker")
	}
	if !d2.votePolicy("new2") {
		t.Fatal("successor refused a fellow successor-set member after the marker")
	}
	if err := d2.Gate(); err != nil {
		t.Fatalf("successor gate after the marker: %v", err)
	}
}

// The retirement count check: before every removal the new
// leader re-confirms that the live, fully-synced
// successor-generation voters still number at least the old
// generation's starting voter count. When one successor dies
// (its acknowledgements age out), removals stop with the old
// nodes still in the configuration; when it returns, removals
// resume.
func TestUpgradeRemovalCountCheck(t *testing.T) {
	upg := meas32(0x33)
	d := newTestDriver(upg, upg)
	st := newFakeUpgradeStore("new1")
	st.leader = true
	st.nodes = []*store.Server{
		voter("new1"), voter("new2"), voter("new3"),
		voter("old1"), voter("old2"),
	}
	st.commit = 10
	st.applied = 10
	st.lastIndex = 10
	for _, id := range []string{"new2", "new3", "old1", "old2"} {
		st.syncPeer(id, 10)
	}
	d.st = st
	set := []string{"new1", "new2", "new3"}
	d.successorSet.Store(&set)
	d.markerTarget.Store(&upg)
	d.markerKnown.Store(true)
	d.requiredVotes.Store(3)

	// All three successor voters live and synced: a removal
	// proceeds.
	d.removalStep(context.Background())
	if len(st.removed) != 1 {
		t.Fatalf("removed = %v, want exactly one removal", st.removed)
	}

	// new3 dies: its acknowledgements age out of the liveness
	// window. The live successor voters (2) are now below the
	// required 3, so no further removal may happen.
	st.progressT["new3"] = time.Now().Add(-time.Minute)
	d.removalStep(context.Background())
	if len(st.removed) != 1 {
		t.Fatalf("removal proceeded with the live successor count below the requirement: %v", st.removed)
	}

	// The failure persists past the halt-report timeout: the
	// halt is latched and reported, and removals still do not
	// proceed.
	past := time.Now().Add(-2 * upgradeCheckTimeout)
	d.removeWaitFrom.Store(&past)
	d.removalStep(context.Background())
	if !d.removeHalted.Load() {
		t.Fatal("halt was not latched after the check timeout")
	}
	if len(st.removed) != 1 {
		t.Fatalf("removal proceeded while halted: %v", st.removed)
	}

	// new3 returns and resyncs: despite the latched halt report,
	// the checks pass again and removals resume.
	st.syncPeer("new3", 10)
	d.removalStep(context.Background())
	if len(st.removed) != 2 {
		t.Fatalf("removed = %v, want removals to resume once the count is restored", st.removed)
	}
}

// The committability invariant: even when the successor count
// check passes, a removal that would leave a configuration
// whose living members cannot form a majority does not proceed.
func TestUpgradeRemovalCommittability(t *testing.T) {
	upg := meas32(0x33)
	d := newTestDriver(upg, upg)
	st := newFakeUpgradeStore("new1")
	st.leader = true
	st.nodes = []*store.Server{
		voter("new1"), voter("new2"), voter("old1"),
	}
	st.commit = 10
	st.applied = 10
	st.lastIndex = 10
	st.syncPeer("new2", 10)
	st.syncPeer("old1", 10)
	d.st = st
	set := []string{"new1", "new2"}
	d.successorSet.Store(&set)
	d.markerTarget.Store(&upg)
	d.markerKnown.Store(true)
	d.requiredVotes.Store(1)

	// new2 goes silent. The count check still passes (this
	// leader alone meets the required 1), but removing old1
	// would leave {new1, new2} — a two-voter configuration
	// whose majority (2) the one living member cannot reach.
	st.progressT["new2"] = time.Now().Add(-time.Minute)
	d.removalStep(context.Background())
	if len(st.removed) != 0 {
		t.Fatalf("removal left an uncommittable configuration: %v", st.removed)
	}

	// new2 is live again: the remaining configuration {new1,
	// new2} is committable by both living members, and the
	// removal proceeds.
	st.syncPeer("new2", 10)
	d.removalStep(context.Background())
	if len(st.removed) != 1 || st.removed[0] != "old1" {
		t.Fatalf("removed = %v, want [old1]", st.removed)
	}
}

// The new leader's applied-through-last verification: while the
// leader has not applied through the last log index, no removal
// is attempted; once it has, the old node is removed.
func TestUpgradeRemovalVerification(t *testing.T) {
	upg := meas32(0x33)
	d := newTestDriver(upg, upg)
	st := newFakeUpgradeStore("new1")
	st.leader = true
	st.nodes = []*store.Server{voter("new1"), voter("old1")}
	st.commit = 5
	st.applied = 5
	st.lastIndex = 8
	d.st = st
	set := []string{"new1"}
	d.successorSet.Store(&set)
	d.markerTarget.Store(&upg)
	d.markerKnown.Store(true)
	d.requiredVotes.Store(1)

	d.removalStep(context.Background())
	if len(st.removed) != 0 {
		t.Fatalf("removal attempted before the leader applied through the last log index: %v", st.removed)
	}
	st.applied = 8
	st.commit = 8
	d.removalStep(context.Background())
	if len(st.removed) != 1 || st.removed[0] != "old1" {
		t.Fatalf("removed = %v, want [old1]", st.removed)
	}
}

// TestUpgradeBoundIDReusedByOldGenerationNotCounted: a binding
// records the measurement a node was bound with, and counting a
// bound voter toward the successor set requires its CURRENT
// dial-verified measurement to equal the bound measurement and
// the target. A successor is retired; an old-generation node
// rejoins reusing its Raft ID. The stale binding must not make
// it a successor: with it excluded, the successor count falls
// short and no marker is appended. The control — the same
// binding with the target measurement currently verified at the
// address — counts, and the marker names the full set.
func TestUpgradeBoundIDReusedByOldGenerationNotCounted(t *testing.T) {
	old := meas32(0x11)
	upg := meas32(0x33)
	peers := ratls.NewPeerTable()
	d := newTestDriverPeers(old, upg, peers)
	st := newFakeUpgradeStore("old1")
	st.leader = true
	st.commit = 10
	st.nodes = []*store.Server{
		voter("old1"), voter("old2"), voter("old3"),
		{ID: "db4", Addr: "n4:9001", Suffrage: commandproto.Suffrage_VOTER},
		{ID: "db5", Addr: "n5:9001", Suffrage: commandproto.Suffrage_VOTER},
		{ID: "db6", Addr: "n6:9001", Suffrage: commandproto.Suffrage_VOTER},
	}
	for _, id := range []string{"db4", "db5", "db6"} {
		st.syncPeer(id, 10)
	}
	d.st = st
	// All three successors were bound while running the target
	// measurement.
	d.boundMu.Lock()
	for _, id := range []string{"db4", "db5", "db6"} {
		d.bound[id] = boundPeer{addr: "n" + id[2:] + ":9001", measurement: upg}
	}
	d.boundMu.Unlock()
	peers.Set("n5:9001", upg)
	peers.Set("n6:9001", upg)

	// db4's ID is now reused by an old-generation node: its
	// current verified measurement is the old one.
	peers.Set("n4:9001", old)
	d.leaderStep(context.Background(), upg)
	if st.executes != 0 {
		t.Fatalf("marker appended (executes = %d) counting a reused ID whose current measurement is the old generation", st.executes)
	}

	// Control: the target measurement currently verified at
	// db4's address makes the same bound voter count.
	peers.Set("n4:9001", upg)
	d.leaderStep(context.Background(), upg)
	if st.executes == 0 || st.lastExec == nil {
		t.Fatal("marker not appended with all bound voters currently verified as the target")
	}
	var setJSON string
	for _, stmt := range st.lastExec.Request.Statements {
		for _, p := range stmt.Parameters {
			if s := p.GetS(); strings.Contains(s, "db4") {
				setJSON = s
			}
		}
	}
	for _, id := range []string{"db4", "db5", "db6"} {
		if !strings.Contains(setJSON, `"`+id+`"`) {
			t.Fatalf("marker successor set %s does not name %s", setJSON, id)
		}
	}
}
