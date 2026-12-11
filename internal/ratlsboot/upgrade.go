package ratlsboot

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync/atomic"
	"time"

	commandproto "github.com/rqlite/rqlite/v10/command/proto"
	"github.com/rqlite/rqlite/v10/internal/registry"
	"github.com/rqlite/rqlite/v10/store"
)

// This file implements the database old/new transition (upgrade)
// flow, driven by the contract's upgrade target:
//
//  1. Sync: the new node joins as a non-voter and syncs. The old
//     leader keeps accepting writes; nothing is refused.
//  2. Promotion: once the new node's replication progress reaches
//     the leader's commit index, the old leader promotes it to
//     voter, while the old leader still writes.
//  3. Judgement: the current old leader appends one framework
//     marker entry to the Raft log. Completion is exactly "the
//     new node has applied the marker entry" — by log-prefix
//     construction it has then applied the leader's entire
//     history through the marker, including queued writes. The
//     leader learns it first-hand from the new node's replication
//     progress (recorded by the node transport from AppendEntries
//     and InstallSnapshot responses) reaching the marker's index.
//     Only the current leader generates the marker, once; after
//     it commits, every future leader sees it in its log, so the
//     judgement happens exactly once across old-leader changes.
//  4. From the marker, as each old node applies it: the node
//     permanently refuses writes (its store write gate closes)
//     and never votes for an old-generation candidate again (its
//     transport vote policy grants votes only to the successor).
//     Clearing the contract upgrade target afterwards does not
//     re-enable either: both follow the applied marker row, not
//     the contract state.
//  5. The old leader gives up leadership at the moment the
//     judgement is confirmed: under its already-closed write gate
//     it initiates leadership transfer to the new node. The write
//     stop and the election are the same window — the only
//     write-unavailable window in the transition.
//  6. The new leader removes the old nodes from the Raft
//     configuration one at a time, re-verifying before each
//     removal that it has applied through the then-current last
//     log index. A failed check halts the sequence with a report;
//     it never proceeds past a failed check.

// upgradeStore is the store surface the driver runs against.
type upgradeStore interface {
	ID() string
	IsLeader() bool
	Nodes() ([]*store.Server, error)
	Execute(ctx context.Context, ex *commandproto.ExecuteRequest) ([]*commandproto.ExecuteQueryResponse, uint64, error)
	Query(ctx context.Context, qr *commandproto.QueryRequest) ([]*commandproto.QueryRows, commandproto.ConsistencyLevel, uint64, error)
	Promote(ctx context.Context, pn *commandproto.PromoteNodeRequest) error
	Remove(ctx context.Context, rn *commandproto.RemoveNodeRequest) error
	Stepdown(wait bool, id string) error
	CommitIndex() (uint64, error)
	AppliedIndex() uint64
	LastIndex() uint64
	PeerProgress(id string) (uint64, bool)
	SetVotePolicy(policy func(candidateID string) bool)
}

const (
	upgradeTickInterval = 250 * time.Millisecond
	// upgradeCheckTimeout bounds how long a confirmation check
	// (successor progress for the step-down, applied-through-last
	// for a removal) may stay unsatisfied before the driver logs
	// a halt report. Halting never proceeds past the check and
	// never re-opens the write gate.
	upgradeCheckTimeout = 60 * time.Second

	upgradeMarkerTable  = "ratls_upgrade_marker"
	upgradeBindingTable = "ratls_upgrade_binding"
)

// ErrWritesRefusedByUpgrade is returned by the write gate of an
// old-generation node that has applied the transition marker.
var ErrWritesRefusedByUpgrade = errors.New("writes refused: this node is an old-generation node and the upgrade transition marker has been applied")

// UpgradeDriver drives the transition on one database node. It
// runs in every RA-TLS database process; which role it plays
// (old leader, old follower, successor) follows from the local
// state it observes.
type UpgradeDriver struct {
	holder *registry.Holder
	own    func() [32]byte

	st upgradeStore

	// notedPeer is the Raft ID of the node that joined as the
	// upgrade target, recorded by the join decider.
	notedPeer atomic.Pointer[string]

	// boundID is the successor's Raft ID as bound in the
	// replicated binding record (see successorBinding). Once the
	// binding is in the log, every old node — including a leader
	// that took over mid-transition, after the successor was
	// already promoted and is indistinguishable from any other
	// voter by configuration alone — knows the successor.
	boundID atomic.Pointer[string]

	// Marker state, refreshed from the local database. Once
	// flipped is set it is never cleared: the refusal is
	// permanent for this process and survives in the database
	// across restarts.
	flipped      atomic.Bool
	markerKnown  atomic.Bool
	markerTarget atomic.Pointer[[32]byte]
	successorID  atomic.Pointer[string]
	markerIndex  atomic.Uint64
	flipApplied  atomic.Uint64
	flipTime     atomic.Pointer[time.Time]

	stepdownDone   atomic.Bool
	stepdownHalted atomic.Bool
	removeHalted   atomic.Bool
	removeWaitFrom atomic.Pointer[time.Time]
	completeLogged atomic.Bool
}

// NewUpgradeDriver creates a driver reading the contract state
// from holder and its own measurement from own.
func NewUpgradeDriver(holder *registry.Holder, own func() [32]byte) *UpgradeDriver {
	return &UpgradeDriver{holder: holder, own: own}
}

// NotePeer records the Raft identity of a node that joined as
// the contract's upgrade target.
func (d *UpgradeDriver) NotePeer(id, _ string) {
	if id != "" {
		d.notedPeer.Store(&id)
	}
}

// Gate is the store write gate: it refuses every write once this
// node has applied the transition marker.
func (d *UpgradeDriver) Gate() error {
	if d.flipped.Load() {
		return ErrWritesRefusedByUpgrade
	}
	return nil
}

// votePolicy is installed on the node transport. Before the
// marker it grants every vote (nil behaviour). After the marker
// an old node grants votes only to the successor named in the
// marker, and the successor grants votes only to itself: no
// old-generation candidate can assemble a majority from any
// post-marker node, so the successor is the only possible
// election winner.
func (d *UpgradeDriver) votePolicy(candidateID string) bool {
	if d.flipped.Load() {
		sid := d.successorID.Load()
		return sid != nil && candidateID == *sid
	}
	if d.markerKnown.Load() && d.st != nil {
		if t := d.markerTarget.Load(); t != nil && *t == d.own() {
			return candidateID == d.st.ID()
		}
	}
	return true
}

// Start installs the vote policy, refreshes the marker state
// synchronously (so a restarted post-marker node is gated before
// it can serve), and runs the driver loop until ctx is done.
func (d *UpgradeDriver) Start(ctx context.Context, st upgradeStore) {
	d.st = st
	st.SetVotePolicy(d.votePolicy)
	d.refreshMarker(ctx)
	d.refreshBinding(ctx)
	go func() {
		t := time.NewTicker(upgradeTickInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				d.refreshMarker(ctx)
				d.refreshBinding(ctx)
				d.tick(ctx)
			}
		}
	}()
}

// refreshBinding reads the successor binding record from the
// local database, if a leader has written one.
func (d *UpgradeDriver) refreshBinding(ctx context.Context) {
	if d.st == nil || d.boundID.Load() != nil {
		return
	}
	rows, _, _, err := d.st.Query(ctx, &commandproto.QueryRequest{
		Request: upgradeStmt(fmt.Sprintf("SELECT successor_id FROM %s WHERE id = 1", upgradeBindingTable)),
		Level:   commandproto.ConsistencyLevel_NONE,
	})
	if err != nil || len(rows) == 0 || len(rows[0].Values) == 0 || len(rows[0].Values[0].Parameters) < 1 {
		return
	}
	if id := rows[0].Values[0].Parameters[0].GetS(); id != "" {
		d.boundID.Store(&id)
	}
}

func upgradeStmt(sql string, params ...string) *commandproto.Request {
	ps := make([]*commandproto.Parameter, 0, len(params))
	for _, p := range params {
		ps = append(ps, &commandproto.Parameter{Value: &commandproto.Parameter_S{S: p}})
	}
	return &commandproto.Request{Statements: []*commandproto.Statement{{Sql: sql, Parameters: ps}}}
}

// refreshMarker reads the marker row from the local database and
// updates the driver's marker state. A missing table or row
// means no marker has been applied here yet.
func (d *UpgradeDriver) refreshMarker(ctx context.Context) {
	if d.st == nil {
		return
	}
	rows, _, _, err := d.st.Query(ctx, &commandproto.QueryRequest{
		Request: upgradeStmt(fmt.Sprintf("SELECT target, successor_id FROM %s WHERE id = 1", upgradeMarkerTable)),
		Level:   commandproto.ConsistencyLevel_NONE,
	})
	if err != nil || len(rows) == 0 || len(rows[0].Values) == 0 || len(rows[0].Values[0].Parameters) < 2 {
		return
	}
	params := rows[0].Values[0].Parameters
	target, err := registry.ParseMeasurement(params[0].GetS())
	if err != nil {
		log.Printf("upgrade: ignoring unparsable marker target: %v", err)
		return
	}
	successor := params[1].GetS()
	d.markerKnown.Store(true)
	d.markerTarget.Store(&target)
	if target == d.own() {
		// This node is the successor generation: the marker does
		// not gate it.
		return
	}
	if d.successorID.Load() == nil && successor != "" {
		d.successorID.Store(&successor)
	}
	if d.flipped.CompareAndSwap(false, true) {
		now := time.Now()
		d.flipTime.Store(&now)
		d.flipApplied.Store(d.st.AppliedIndex())
		log.Printf("upgrade: transition marker applied on this old-generation node; writes are now refused and votes are granted only to successor %s", successor)
	}
}

// tick performs one driver step. It is a single non-blocking
// pass; the loop in Start calls it on the tick interval.
func (d *UpgradeDriver) tick(ctx context.Context) {
	if d.st == nil {
		return
	}
	own := d.own()

	// Successor role: this node is the marker's target. Once it
	// leads, it drives the removal of the old nodes.
	if d.markerKnown.Load() {
		if t := d.markerTarget.Load(); t != nil && *t == own {
			if d.st.IsLeader() {
				d.removalStep(ctx)
			}
			return
		}
	}

	snap := d.holder.Get()
	if snap == nil || !snap.HasUpgrade {
		return
	}
	target := snap.Upgrade
	if target == own {
		// This node is the contract's upgrade target but has not
		// applied a marker yet: it only syncs.
		return
	}

	// Old-generation role.
	if d.flipped.Load() {
		if d.st.IsLeader() {
			d.stepdownStep()
		}
		return
	}
	if !d.st.IsLeader() {
		return
	}
	d.leaderStep(ctx, target)
}

// leaderStep runs the old leader's pre-marker duties: bind the
// successor in the log, promote it once it has caught up, then
// append the marker once the promoted successor has caught up
// again.
func (d *UpgradeDriver) leaderStep(ctx context.Context, target [32]byte) {
	successorID := d.successorBinding(ctx)
	if successorID == "" {
		return
	}
	nodes, err := d.st.Nodes()
	if err != nil {
		return
	}
	var successor *store.Server
	for _, n := range nodes {
		if n.ID == successorID {
			successor = n
			break
		}
	}
	if successor == nil {
		return
	}
	progress, ok := d.st.PeerProgress(successorID)
	if !ok {
		return
	}
	commit, err := d.st.CommitIndex()
	if err != nil {
		return
	}
	if successor.Suffrage != commandproto.Suffrage_VOTER {
		// Promotion gate: the successor is promoted only once it
		// has replicated through the leader's current commit
		// index, so promoting it cannot stall commits.
		if progress >= commit {
			if err := d.st.Promote(ctx, &commandproto.PromoteNodeRequest{Id: successorID}); err != nil {
				log.Printf("upgrade: promote successor %s: %v", successorID, err)
				return
			}
			log.Printf("upgrade: promoted successor %s to voter", successorID)
		}
		return
	}
	if progress < commit {
		return
	}
	// Judgement entry: append the marker once. The Execute goes
	// through the write gate, which is still open (the marker has
	// not been applied anywhere yet).
	idx, err := d.appendMarker(ctx, target, successorID)
	if err != nil {
		log.Printf("upgrade: append transition marker: %v", err)
		return
	}
	d.markerIndex.Store(idx)
	log.Printf("upgrade: transition marker appended at log index %d for successor %s", idx, successorID)
}

// appendMarker writes the marker row as a single Raft log entry
// and returns the entry's log index.
func (d *UpgradeDriver) appendMarker(ctx context.Context, target [32]byte, successorID string) (uint64, error) {
	req := &commandproto.Request{Statements: []*commandproto.Statement{
		{Sql: fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			target TEXT NOT NULL,
			successor_id TEXT NOT NULL,
			leader_id TEXT NOT NULL
		)`, upgradeMarkerTable)},
	}}
	params := []*commandproto.Parameter{
		{Value: &commandproto.Parameter_S{S: registry.FormatMeasurement(target)}},
		{Value: &commandproto.Parameter_S{S: successorID}},
		{Value: &commandproto.Parameter_S{S: d.st.ID()}},
	}
	req.Statements = append(req.Statements, &commandproto.Statement{
		Sql:        fmt.Sprintf("INSERT OR REPLACE INTO %s (id, target, successor_id, leader_id) VALUES (1, ?, ?, ?)", upgradeMarkerTable),
		Parameters: params,
	})
	_, idx, err := d.st.Execute(ctx, &commandproto.ExecuteRequest{Request: req})
	return idx, err
}

// stepdownStep runs the old leader's post-marker duty: once the
// successor's replication progress reaches the marker index (the
// completion judgement), transfer leadership to the successor.
// The write gate is already closed on this node, so the write
// stop and the election are the same window.
func (d *UpgradeDriver) stepdownStep() {
	if d.stepdownDone.Load() {
		return
	}
	sid := d.successorID.Load()
	if sid == nil {
		return
	}
	threshold := d.markerIndex.Load()
	if threshold == 0 {
		// This leader did not append the marker itself (it took
		// over after the marker): the marker is in its applied
		// prefix, so its own applied index at flip time is a
		// conservative threshold — the successor must have
		// replicated at least that far, which includes the
		// marker.
		threshold = d.flipApplied.Load()
	}
	progress, ok := d.st.PeerProgress(*sid)
	if !ok || progress < threshold {
		if ft := d.flipTime.Load(); ft != nil && time.Since(*ft) > upgradeCheckTimeout && d.stepdownHalted.CompareAndSwap(false, true) {
			log.Printf("upgrade: HALT REPORT: successor %s has not reached the transition marker (progress %d, marker threshold %d) within %s; this leader keeps the write gate closed and does not proceed", *sid, progress, threshold, upgradeCheckTimeout)
		}
		return
	}
	// Judgement confirmed.
	if err := d.st.Stepdown(true, *sid); err != nil {
		log.Printf("upgrade: leadership transfer to successor %s: %v", *sid, err)
		return
	}
	d.stepdownDone.Store(true)
	log.Printf("upgrade: completion judgement confirmed (successor %s applied through the marker at index %d); leadership transferred", *sid, threshold)
}

// removalStep runs the new leader's post-transition duty: remove
// the old nodes one at a time, verifying before each removal
// that this node has applied through the then-current last log
// index.
func (d *UpgradeDriver) removalStep(ctx context.Context) {
	if d.removeHalted.Load() {
		return
	}
	nodes, err := d.st.Nodes()
	if err != nil {
		return
	}
	var victim *store.Server
	for _, n := range nodes {
		if n.ID != d.st.ID() {
			victim = n
			break
		}
	}
	if victim == nil {
		if d.completeLogged.CompareAndSwap(false, true) {
			log.Printf("upgrade: transition complete; this node is the only remaining configuration member")
		}
		return
	}
	last := d.st.LastIndex()
	if applied := d.st.AppliedIndex(); last > 0 && applied < last {
		now := time.Now()
		if d.removeWaitFrom.Load() == nil {
			d.removeWaitFrom.Store(&now)
		} else if time.Since(*d.removeWaitFrom.Load()) > upgradeCheckTimeout && d.removeHalted.CompareAndSwap(false, true) {
			log.Printf("upgrade: HALT REPORT: removal of node %s not attempted: this leader has applied %d of last log index %d after %s; the removal sequence is halted and does not proceed", victim.ID, applied, last, upgradeCheckTimeout)
		}
		return
	}
	d.removeWaitFrom.Store(nil)
	if err := d.st.Remove(ctx, &commandproto.RemoveNodeRequest{Id: victim.ID}); err != nil {
		log.Printf("upgrade: remove old node %s: %v", victim.ID, err)
		return
	}
	log.Printf("upgrade: removed old node %s from the configuration (verified applied through log index %d)", victim.ID, last)
}

// successorBinding returns the successor's Raft ID, establishing
// the binding in the log first when this leader is the first to
// identify the successor. The candidate comes from the join
// decider's record, or from the configuration's sole non-voter.
// The binding is written before any promotion: after promotion
// the successor is a voter like any other, and only the binding
// in the replicated log tells a later leader which voter is the
// successor generation.
func (d *UpgradeDriver) successorBinding(ctx context.Context) string {
	if bound := d.boundID.Load(); bound != nil {
		return *bound
	}
	nodes, err := d.st.Nodes()
	if err != nil {
		return ""
	}
	id := ""
	if noted := d.notedPeer.Load(); noted != nil {
		for _, n := range nodes {
			if n.ID == *noted {
				id = *noted
				break
			}
		}
	}
	if id == "" {
		var nonVoters []string
		for _, n := range nodes {
			if n.ID != d.st.ID() && n.Suffrage == commandproto.Suffrage_NON_VOTER {
				nonVoters = append(nonVoters, n.ID)
			}
		}
		if len(nonVoters) == 1 {
			id = nonVoters[0]
		}
	}
	if id == "" {
		return ""
	}
	req := &commandproto.Request{Statements: []*commandproto.Statement{
		{Sql: fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			successor_id TEXT NOT NULL
		)`, upgradeBindingTable)},
		{Sql: fmt.Sprintf("INSERT OR IGNORE INTO %s (id, successor_id) VALUES (1, ?)", upgradeBindingTable),
			Parameters: []*commandproto.Parameter{{Value: &commandproto.Parameter_S{S: id}}}},
	}}
	if _, _, err := d.st.Execute(ctx, &commandproto.ExecuteRequest{Request: req}); err != nil {
		log.Printf("upgrade: write successor binding: %v", err)
		return ""
	}
	d.boundID.Store(&id)
	log.Printf("upgrade: successor bound in the log: %s", id)
	return id
}
