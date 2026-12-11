package ratlsboot

import (
	"context"
	"testing"

	commandproto "github.com/rqlite/rqlite/v10/command/proto"
	"github.com/rqlite/rqlite/v10/internal/registry"
	"github.com/rqlite/rqlite/v10/store"
)

type fakeUpgradeRegistry struct {
	db      [][32]byte
	clients [][32]byte
	upgrade [32]byte
	hasUp   bool
}

func (f *fakeUpgradeRegistry) DBMeasurements(context.Context) ([][32]byte, error) {
	return f.db, nil
}
func (f *fakeUpgradeRegistry) ClientMeasurements(context.Context) ([][32]byte, error) {
	return f.clients, nil
}
func (f *fakeUpgradeRegistry) UpgradeTarget(context.Context) ([32]byte, bool, error) {
	return f.upgrade, f.hasUp, nil
}

type fakeUpgradeStore struct {
	id        string
	leader    bool
	nodes     []*store.Server
	progress  uint64
	applied   uint64
	lastIndex uint64
	commit    uint64

	stepdownID string
	stepdowns  int
	removed    []string
	executes   int
	markerIdx  uint64
}

func (f *fakeUpgradeStore) ID() string     { return f.id }
func (f *fakeUpgradeStore) IsLeader() bool { return f.leader }
func (f *fakeUpgradeStore) Nodes() ([]*store.Server, error) {
	return f.nodes, nil
}
func (f *fakeUpgradeStore) Execute(context.Context, *commandproto.ExecuteRequest) ([]*commandproto.ExecuteQueryResponse, uint64, error) {
	f.executes++
	return nil, f.markerIdx, nil
}
func (f *fakeUpgradeStore) Query(context.Context, *commandproto.QueryRequest) ([]*commandproto.QueryRows, commandproto.ConsistencyLevel, uint64, error) {
	return nil, commandproto.ConsistencyLevel_NONE, 0, nil
}
func (f *fakeUpgradeStore) Promote(context.Context, *commandproto.PromoteNodeRequest) error {
	return nil
}
func (f *fakeUpgradeStore) Remove(_ context.Context, rn *commandproto.RemoveNodeRequest) error {
	f.removed = append(f.removed, rn.Id)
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
func (f *fakeUpgradeStore) PeerProgress(string) (uint64, bool) {
	return f.progress, true
}
func (f *fakeUpgradeStore) SetVotePolicy(func(string) bool) {}

func meas32(b byte) [32]byte {
	var m [32]byte
	for i := range m {
		m[i] = b
	}
	return m
}

func newTestDriver(own [32]byte, target [32]byte) *UpgradeDriver {
	h := registry.NewHolder(&fakeUpgradeRegistry{
		db: [][32]byte{meas32(0x11)}, upgrade: target, hasUp: true,
	})
	if err := h.Refresh(context.Background()); err != nil {
		panic(err)
	}
	return NewUpgradeDriver(h, func() [32]byte { return own })
}

// The completion judgement, as a negative control: the successor
// exactly one entry short of the marker produces no step-down;
// at the marker index the step-down to the successor happens.
func TestUpgradeJudgementNegativeControl(t *testing.T) {
	old := meas32(0x11)
	upg := meas32(0x33)
	d := newTestDriver(old, upg)
	st := &fakeUpgradeStore{id: "old1", leader: true}
	d.st = st

	sid := "new1"
	d.successorID.Store(&sid)
	d.markerIndex.Store(10)
	d.flipped.Store(true)

	st.progress = 9 // one entry short of the marker
	d.stepdownStep()
	if st.stepdowns != 0 {
		t.Fatalf("stepdown happened with the successor one entry short of the marker")
	}
	st.progress = 10 // the marker entry applied
	d.stepdownStep()
	if st.stepdowns != 1 || st.stepdownID != "new1" {
		t.Fatalf("stepdowns = %d to %q, want 1 to new1", st.stepdowns, st.stepdownID)
	}
}

// The write gate and the vote policy follow the marker: before
// it, writes pass and every candidate may be voted for; after
// it, writes are refused and only the successor can be voted
// for.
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
	sid := "new1"
	d.successorID.Store(&sid)
	d.flipped.Store(true)
	if err := d.Gate(); err == nil {
		t.Fatal("Gate after the marker returned nil, want refusal")
	}
	if d.votePolicy("old2") {
		t.Fatal("vote policy granted an old-generation candidate after the marker")
	}
	if !d.votePolicy("new1") {
		t.Fatal("vote policy refused the successor after the marker")
	}

	// The successor side: after the marker, it grants votes only
	// to itself, so an old candidate cannot assemble a majority
	// from it either.
	d2 := newTestDriver(upg, upg)
	d2.st = &fakeUpgradeStore{id: "new1"}
	d2.markerKnown.Store(true)
	d2.markerTarget.Store(&upg)
	if d2.votePolicy("old1") {
		t.Fatal("successor granted an old-generation candidate after the marker")
	}
	if !d2.votePolicy("new1") {
		t.Fatal("successor refused itself after the marker")
	}
}

// The new leader's removal verification: while the leader has
// not applied through the last log index, no removal is
// attempted; once it has, the old node is removed.
func TestUpgradeRemovalVerification(t *testing.T) {
	upg := meas32(0x33)
	d := newTestDriver(upg, upg)
	st := &fakeUpgradeStore{
		id: "new1", leader: true,
		nodes: []*store.Server{
			{ID: "new1", Suffrage: commandproto.Suffrage_VOTER},
			{ID: "old1", Suffrage: commandproto.Suffrage_VOTER},
		},
		applied: 5, lastIndex: 8,
	}
	d.st = st
	d.markerKnown.Store(true)
	d.markerTarget.Store(&upg)

	d.removalStep(context.Background())
	if len(st.removed) != 0 {
		t.Fatalf("removal attempted before the leader applied through the last log index: %v", st.removed)
	}
	st.applied = 8
	d.removalStep(context.Background())
	if len(st.removed) != 1 || st.removed[0] != "old1" {
		t.Fatalf("removed = %v, want [old1]", st.removed)
	}
}
