package ratlsboot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	commandproto "github.com/rqlite/rqlite/v10/command/proto"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
	"github.com/rqlite/rqlite/v10/store"
)

// This file implements the database old/new transition (upgrade)
// flow, driven by the contract's upgrade correspondence. The
// contract pairs this cluster's measurement with one target
// measurement; any number of nodes may run the target, and the
// transition hands the cluster over to that successor
// GENERATION, not to a single node:
//
//  1. Sync: new-generation nodes join as non-voters and sync.
//     The old leader keeps accepting writes; nothing is refused.
//     If a promoted successor nevertheless wins an election
//     before the marker (an old leader died), it yields
//     leadership back to the old generation: only an
//     old-generation leader can drive the transition, and a
//     successor leader would strand it in the sync phase.
//  2. Binding and promotion: the old leader records every
//     new-generation node it identifies (through the join
//     decider's classification, or through the verified
//     measurement of a configuration member it dials) in a
//     replicated binding table — Raft ID, address, and the
//     measurement it was verified with — and promotes each
//     bound node to voter once it has replicated through the
//     leader's commit index, while the old leader still
//     writes. Counting or promoting a bound node later
//     requires its CURRENT dial-verified measurement to still
//     equal the bound measurement and the target: a Raft ID
//     reused by a node of another generation is neither
//     counted nor promoted.
//  3. Marker precondition: the leader appends the transition
//     marker only once the successor generation holds at least
//     as many fully-synced voters as the old generation has
//     voters. Until then the transition stays in the sync phase:
//     no marker, no write refusal, nothing is retired, and the
//     old cluster remains fully writable.
//  4. Judgement: the marker entry names the successor set (the
//     fully-synced successor voters) and the required voter
//     count. Completion is exactly "every member of the
//     successor set has applied the marker entry" — by
//     log-prefix construction each has then applied the leader's
//     entire history through the marker, including queued
//     writes. The leader learns it first-hand from each member's
//     replication progress (recorded by the node transport from
//     AppendEntries and InstallSnapshot responses) reaching the
//     marker's index. Only the current leader generates the
//     marker, once; after it commits, every future leader sees
//     it in its log, so the judgement happens exactly once across
//     old-leader changes.
//  5. From the marker, as each node applies it: old-generation
//     nodes permanently refuse writes (their store write gate
//     closes), and every node grants votes only to members of
//     the successor set, so no old-generation candidate can ever
//     assemble a majority again. Clearing the contract upgrade
//     target afterwards re-enables neither: both follow the
//     applied marker row, not the contract state.
//  6. The old leader gives up leadership at the moment the
//     judgement is confirmed: under its already-closed write
//     gate it transfers leadership to a successor-set member.
//     The write stop and the election are the same window — the
//     only write-unavailable window in the transition.
//  7. Retirement: the new leader removes the old nodes from the
//     Raft configuration one at a time. Before EVERY removal it
//     re-verifies three things: it has applied through the
//     then-current last log index; the number of LIVE,
//     fully-synced successor-generation voters (nodes running
//     the target measurement, judged from this leader's own
//     replication records) is still at least the old
//     generation's starting voter count carried in the marker;
//     and the configuration remaining after the removal is
//     still committable by its living members. A failed check
//     does not proceed: the removal is not attempted, the old
//     node stays in the configuration, and a persistent failure
//     is reported as a halt. Because successor voters are added
//     before any old node is removed, the voter count never
//     dips below the old generation's starting count.
//
// The transition leaves a printed account in the leaders' logs:
// the old leader logs the transition's start when it writes the
// marker and its end when it steps down; the new leader logs
// the start when it first leads with the transition in
// progress and the end when the last old node has been removed.
// Each line names the old and new measurements (public: they
// are in the contract). The old generation's measurement set is
// recorded in the marker row at append time, and all four lines
// name that recorded set, so the account does not depend on
// what any later leader's contract snapshot happens to hold.
// A node that never leads logs neither.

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
	PeerProgressAt(id string) (uint64, time.Time, bool)
	SetVotePolicy(policy func(candidateID string) bool)
}

const (
	upgradeTickInterval = 250 * time.Millisecond
	// upgradeCheckTimeout bounds how long a confirmation check
	// (successor progress for the step-down, the retirement
	// preconditions for a removal) may stay unsatisfied before
	// the driver logs a halt report. Halting never proceeds past
	// the check and never re-opens the write gate.
	upgradeCheckTimeout = 60 * time.Second
	// peerLiveWindow bounds how old a peer's last replication
	// acknowledgement may be before the peer stops counting as
	// live. The Raft heartbeat timeout is one second, so a live
	// peer acknowledges several times inside this window; a peer
	// that has died or fallen silent ages out of it.
	peerLiveWindow = 3 * time.Second
	// probeThrottle bounds how often the driver asks for a fresh
	// probe dial of one address when a bound voter's current
	// measurement must be re-verified (see verifiedTarget).
	probeThrottle = 5 * time.Second

	upgradeMarkerTable  = "ratls_upgrade_marker"
	upgradeBindingTable = "ratls_upgrade_binding"
)

// ErrWritesRefusedByUpgrade is returned by the write gate of an
// old-generation node that has applied the transition marker.
var ErrWritesRefusedByUpgrade = errors.New("writes refused: this node is an old-generation node and the upgrade transition marker has been applied")

// UpgradeDriver drives the transition on one database node. It
// runs in every RA-TLS database process; which role it plays
// (old leader, old follower, successor generation) follows from
// the local state it observes.
type UpgradeDriver struct {
	holder *registry.Holder
	own    func() [32]byte
	peers  *ratls.PeerTable

	st upgradeStore

	// noted records the Raft identities the join decider
	// classified as the contract's upgrade target on this node,
	// with the address and the measurement the decider verified.
	notedMu sync.Mutex
	noted   map[string]notedPeer

	// bound is the successor binding set as read from the
	// replicated binding table (Raft ID -> address and the
	// measurement the node was bound with). The binding is
	// written before any promotion: after promotion a successor
	// is a voter like any other, and only the binding in the
	// replicated log tells a later leader which voters are the
	// successor generation.
	boundMu sync.Mutex
	bound   map[string]boundPeer

	// probePeer, when set, dials one peer address once so the
	// peer table gains a fresh verified measurement for it (the
	// boot layer wires it to a one-shot RA-TLS dial). Probes run
	// off the driver loop (see verifiedTarget): probeLast
	// throttles them per address and probing marks the ones in
	// flight.
	probePeer func(addr string)
	probeMu   sync.Mutex
	probeLast map[string]time.Time
	probing   map[string]bool

	// Marker state, refreshed from the local database. Once
	// flipped is set it is never cleared: the refusal is
	// permanent for this process and survives in the database
	// across restarts.
	flipped       atomic.Bool
	markerKnown   atomic.Bool
	markerTarget  atomic.Pointer[[32]byte]
	successorSet  atomic.Pointer[[]string]
	requiredVotes atomic.Uint64
	markerIndex   atomic.Uint64
	flipApplied   atomic.Uint64
	flipTime      atomic.Pointer[time.Time]
	// markerOldSet is the retiring generation's measurement set
	// as recorded in the marker row at append time (formatted,
	// sorted); the transition account lines name it.
	markerOldSet atomic.Pointer[[]string]

	stepdownDone   atomic.Bool
	stepdownHalted atomic.Bool
	// newLeaderStartLogged records that this node, as a
	// successor-generation leader, has logged the start of the
	// transition from its side.
	newLeaderStartLogged atomic.Bool
	removeHalted         atomic.Bool
	removeWaitFrom       atomic.Pointer[time.Time]
	completeLogged       atomic.Bool
	precondLog           atomic.Pointer[string]
}

// notedPeer is one join-decider classification: the address the
// node joined from and the measurement the decider verified for
// it.
type notedPeer struct {
	addr        string
	measurement [32]byte
}

// boundPeer is one binding-table row: the address the node was
// bound at and the measurement it was bound with.
type boundPeer struct {
	addr        string
	measurement [32]byte
}

// NewUpgradeDriver creates a driver reading the contract state
// from holder, its own measurement from own, and verified peer
// measurements from peers (which may be nil, in which case
// classification rests on the binding alone).
func NewUpgradeDriver(holder *registry.Holder, own func() [32]byte, peers *ratls.PeerTable) *UpgradeDriver {
	return &UpgradeDriver{
		holder: holder,
		own:    own,
		peers:  peers,
		noted:  make(map[string]notedPeer),
		bound:  make(map[string]boundPeer),
	}
}

// ownText renders this node's identity fields for the driver's
// log lines: its node ID from the store and its own measurement,
// the same field set the node's other peer-related lines carry.
func (d *UpgradeDriver) ownText() string {
	id := ""
	if d.st != nil {
		id = d.st.ID()
	}
	return fmt.Sprintf("own node ID %s, own measurement %s", id, registry.FormatMeasurement(d.own()))
}

// NotePeer records the Raft identity of a node that joined as
// the contract's upgrade target, with the measurement the join
// decider verified for it.
func (d *UpgradeDriver) NotePeer(id, addr string, measurement [32]byte) {
	if id == "" {
		return
	}
	d.notedMu.Lock()
	defer d.notedMu.Unlock()
	d.noted[id] = notedPeer{addr: addr, measurement: measurement}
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
// marker it grants every vote (nil behaviour). Once this node
// has applied the marker it grants votes only to members of the
// successor set the marker names — on old-generation and
// successor-generation nodes alike — so no old-generation
// candidate can assemble a majority from any post-marker node,
// and the next leader is necessarily a successor.
func (d *UpgradeDriver) votePolicy(candidateID string) bool {
	if d.markerKnown.Load() {
		if set := d.successorSet.Load(); set != nil {
			return slices.Contains(*set, candidateID)
		}
	}
	return true
}

// Start installs the vote policy, refreshes the marker and
// binding state synchronously (so a restarted post-marker node
// is gated before it can serve), and runs the driver loop until
// ctx is done.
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

func (d *UpgradeDriver) boundSnapshot() map[string]boundPeer {
	d.boundMu.Lock()
	defer d.boundMu.Unlock()
	out := make(map[string]boundPeer, len(d.bound))
	for id, bp := range d.bound {
		out[id] = bp
	}
	return out
}

// refreshBinding reads the successor binding set from the local
// database, if a leader has written any of it.
func (d *UpgradeDriver) refreshBinding(ctx context.Context) {
	if d.st == nil {
		return
	}
	rows, _, _, err := d.st.Query(ctx, &commandproto.QueryRequest{
		Request: upgradeStmt(fmt.Sprintf("SELECT node_id, addr, measurement FROM %s", upgradeBindingTable)),
		Level:   commandproto.ConsistencyLevel_NONE,
	})
	if err != nil || len(rows) == 0 {
		return
	}
	m := make(map[string]boundPeer)
	for _, v := range rows[0].Values {
		if len(v.Parameters) < 3 {
			continue
		}
		id := v.Parameters[0].GetS()
		if id == "" {
			continue
		}
		meas, err := registry.ParseMeasurement(v.Parameters[2].GetS())
		if err != nil {
			continue
		}
		m[id] = boundPeer{addr: v.Parameters[1].GetS(), measurement: meas}
	}
	d.boundMu.Lock()
	d.bound = m
	d.boundMu.Unlock()
}

func upgradeStmt(sql string, params ...string) *commandproto.Request {
	ps := make([]*commandproto.Parameter, 0, len(params))
	for _, p := range params {
		ps = append(ps, &commandproto.Parameter{Value: &commandproto.Parameter_S{S: p}})
	}
	return &commandproto.Request{Statements: []*commandproto.Statement{{Sql: sql, Parameters: ps}}}
}

func strParam(s string) *commandproto.Parameter {
	return &commandproto.Parameter{Value: &commandproto.Parameter_S{S: s}}
}

// refreshMarker reads the marker row from the local database and
// updates the driver's marker state. A missing table or row
// means no marker has been applied here yet.
func (d *UpgradeDriver) refreshMarker(ctx context.Context) {
	if d.st == nil {
		return
	}
	rows, _, _, err := d.st.Query(ctx, &commandproto.QueryRequest{
		Request: upgradeStmt(fmt.Sprintf("SELECT target, successor_ids, required_voters, old_measurements FROM %s WHERE id = 1", upgradeMarkerTable)),
		Level:   commandproto.ConsistencyLevel_NONE,
	})
	if err != nil || len(rows) == 0 || len(rows[0].Values) == 0 || len(rows[0].Values[0].Parameters) < 3 {
		return
	}
	params := rows[0].Values[0].Parameters
	target, err := registry.ParseMeasurement(params[0].GetS())
	if err != nil {
		log.Printf("upgrade: ignoring unparsable marker target: %v", err)
		return
	}
	var set []string
	if err := json.Unmarshal([]byte(params[1].GetS()), &set); err != nil || len(set) == 0 {
		log.Printf("upgrade: ignoring marker with an unparsable successor set: %v", err)
		return
	}
	sort.Strings(set)
	if len(params) >= 4 {
		var olds []string
		if err := json.Unmarshal([]byte(params[3].GetS()), &olds); err == nil && len(olds) > 0 {
			sort.Strings(olds)
			d.markerOldSet.Store(&olds)
		}
	}
	d.successorSet.Store(&set)
	d.requiredVotes.Store(uint64(params[2].GetI()))
	d.markerTarget.Store(&target)
	d.markerKnown.Store(true)
	if target == d.own() {
		// This node is the successor generation: the marker does
		// not gate it.
		return
	}
	if d.flipped.CompareAndSwap(false, true) {
		now := time.Now()
		d.flipTime.Store(&now)
		d.flipApplied.Store(d.st.AppliedIndex())
		log.Printf("upgrade: transition marker applied on this old-generation node; writes are now refused and votes are granted only to the %d successor-generation voters (successor set %v, target measurement %s, %s)", len(set), set, registry.FormatMeasurement(target), d.ownText())
	}
}

// peerMeasurementIs reports whether the peer table holds a
// verified measurement for the given advertised address and it
// is the target measurement. The leader dials every
// configuration member it replicates to, so its table is a
// first-hand record for the members that matter here; a member
// it has never dialed simply has no entry and reports false.
func (d *UpgradeDriver) peerMeasurementIs(addr string, target [32]byte) bool {
	if d.peers == nil {
		return false
	}
	m, ok := d.peers.Get(addr)
	return ok && m == target
}

// verifiedTarget reports whether the peer table currently holds
// a verified measurement equal to target for addr. On a miss it
// launches one probe dial of the address (throttled per address,
// at most one in flight) and reports the current miss: Raft
// pools stream connections per peer, so a member this node has
// not dialed recently may have no usable record even though it
// is a live successor, and the binding count must not rest on
// that accident — nor may it rest on a stale record for a node
// that has since been replaced. The probe runs in its own
// goroutine: a dial takes network time, and the driver loop
// must never wait on it, because the same loop refreshes the
// marker state the write gate and the vote policy read — a
// blocked loop would delay an old node's write refusal after
// it applies the marker. A later pass sees the record the
// probe leaves in the peer table.
func (d *UpgradeDriver) verifiedTarget(addr string, target [32]byte) bool {
	if d.peerMeasurementIs(addr, target) {
		return true
	}
	if d.probePeer != nil {
		d.probeMu.Lock()
		if d.probeLast == nil {
			d.probeLast = make(map[string]time.Time)
			d.probing = make(map[string]bool)
		}
		due := time.Since(d.probeLast[addr]) >= probeThrottle && !d.probing[addr]
		if due {
			d.probeLast[addr] = time.Now()
			d.probing[addr] = true
		}
		d.probeMu.Unlock()
		if due {
			go func() {
				defer func() {
					d.probeMu.Lock()
					delete(d.probing, addr)
					d.probeMu.Unlock()
				}()
				d.probePeer(addr)
			}()
		}
	}
	return false
}

// boundSuccessorVerified reports whether a bound node may be
// counted or promoted as a successor: the measurement it was
// bound with is the target AND its current dial-verified
// measurement is the target. A Raft ID reused by a node of
// another generation fails the current check: it is neither
// counted into the successor set nor promoted on the strength
// of the stale binding. With no peer table installed there is
// nothing to verify against and classification rests on the
// binding alone (see NewUpgradeDriver); production always
// installs the table.
func (d *UpgradeDriver) boundSuccessorVerified(n *store.Server, bp boundPeer, target [32]byte) bool {
	if bp.measurement != target {
		return false
	}
	if d.peers == nil {
		return true
	}
	return d.verifiedTarget(n.Addr, target)
}

// tick performs one driver step. It is a single non-blocking
// pass; the loop in Start calls it on the tick interval.
func (d *UpgradeDriver) tick(ctx context.Context) {
	if d.st == nil {
		return
	}
	own := d.own()

	// Successor role: this node is the marker's target
	// generation. Once it leads, it drives the retirement of
	// the old nodes.
	if d.markerKnown.Load() {
		if t := d.markerTarget.Load(); t != nil && *t == own {
			if d.st.IsLeader() {
				d.removalStep(ctx)
			}
			return
		}
	}

	target, ok := d.snapshotTarget()
	if !ok {
		return
	}
	if target == own {
		// This node is the contract's upgrade target but has not
		// applied a marker yet: it only syncs. If it nevertheless
		// holds leadership — it was promoted, and then won an
		// election after an old leader died — it yields (see
		// yieldStep): only an old-generation leader can drive
		// the transition, and a successor leader would strand
		// it in the sync phase.
		if d.st.IsLeader() {
			d.yieldStep()
		}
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

// yieldStep runs on a successor-generation node that holds
// leadership before the marker: it transfers leadership away
// so an old-generation node can lead and drive the transition.
// It does nothing when no old-generation voter remains (there
// is nobody to hand leadership to).
func (d *UpgradeDriver) yieldStep() {
	nodes, err := d.st.Nodes()
	if err != nil {
		return
	}
	bound := d.boundSnapshot()
	oldVoters := 0
	for _, n := range nodes {
		if n.Suffrage != commandproto.Suffrage_VOTER || n.ID == d.st.ID() {
			continue
		}
		if _, ok := bound[n.ID]; ok {
			continue
		}
		if d.peerMeasurementIs(n.Addr, d.own()) {
			continue
		}
		oldVoters++
	}
	if oldVoters == 0 {
		return
	}
	if err := d.st.Stepdown(true, ""); err != nil {
		log.Printf("upgrade: successor-generation leader yielding leadership to the old generation: %v", err)
		return
	}
	log.Printf("upgrade: successor-generation node held leadership before the transition marker; yielded leadership so an old-generation leader can drive the transition")
}

// leaderStep runs the old leader's pre-marker duties: bind every
// identified successor-generation node in the log, promote each
// bound node once it has caught up, and append the marker once
// the successor generation holds at least as many fully-synced
// voters as the old generation has voters.
func (d *UpgradeDriver) leaderStep(ctx context.Context, target [32]byte) {
	nodes, err := d.st.Nodes()
	if err != nil {
		return
	}
	d.maintainBindings(ctx, nodes, target)
	commit, err := d.st.CommitIndex()
	if err != nil {
		return
	}
	bound := d.boundSnapshot()

	// Promotion: every bound non-voter whose bound measurement
	// and current dial-verified measurement are both the target
	// and that has replicated through the leader's commit index
	// is promoted, so promoting it cannot stall commits. If any
	// promotion is issued the marker waits for a later tick,
	// when the new voters are observed in the configuration.
	promoted := false
	for _, n := range nodes {
		bp, ok := bound[n.ID]
		if !ok || n.Suffrage == commandproto.Suffrage_VOTER {
			continue
		}
		if !d.boundSuccessorVerified(n, bp, target) {
			continue
		}
		if prog, ok := d.st.PeerProgress(n.ID); ok && prog >= commit {
			if err := d.st.Promote(ctx, &commandproto.PromoteNodeRequest{Id: n.ID}); err != nil {
				log.Printf("upgrade: promote successor %s at %s: %v (%s)", n.ID, n.Addr, err, d.ownText())
				continue
			}
			log.Printf("upgrade: promoted successor %s at %s to voter (%s)", n.ID, n.Addr, d.ownText())
			promoted = true
		}
	}
	if promoted {
		return
	}

	// The count: the old generation's voters set the requirement;
	// the successor set is the bound voters that have replicated
	// through the commit index AND whose current dial-verified
	// measurement still equals the bound measurement and the
	// target. A bound voter still behind is not in the set (it
	// remains a voter; it simply is not one of the successors
	// the judgement will cover). A bound voter whose current
	// measurement is no longer the target — its Raft ID was
	// reused by another generation — is in neither count: it is
	// not a successor, and it is not evidence about the old
	// generation's size either.
	var set []string
	required := 0
	for _, n := range nodes {
		if n.Suffrage != commandproto.Suffrage_VOTER {
			continue
		}
		if bp, ok := bound[n.ID]; ok {
			if d.boundSuccessorVerified(n, bp, target) {
				if prog, ok := d.st.PeerProgress(n.ID); ok && prog >= commit {
					set = append(set, n.ID)
				}
			}
			continue
		}
		if d.peerMeasurementIs(n.Addr, target) {
			// A successor-generation voter that is not bound:
			// the binding precedes promotion in this flow, so
			// this should not occur. It is neither counted as an
			// old-generation voter nor admitted to the set.
			continue
		}
		required++
	}
	sort.Strings(set)
	if required == 0 || len(set) < required {
		d.logPrecondition(len(set), required)
		return
	}

	// Judgement entry: append the marker once. The Execute goes
	// through the write gate, which is still open (the marker
	// has not been applied anywhere yet). The marker records the
	// retiring generation's measurement set as observed now, so
	// every account line can name it from the record itself.
	oldSet := d.retiringMeasurements(nodes, target)
	idx, err := d.appendMarker(ctx, target, set, required, oldSet)
	if err != nil {
		log.Printf("upgrade: append transition marker: %v", err)
		return
	}
	d.markerIndex.Store(idx)
	d.markerOldSet.Store(&oldSet)
	log.Printf("upgrade: transition marker appended at log index %d; transition started on the old leader: old measurement %s, new measurement %s (successor set %v, required voters %d, %s)", idx, strings.Join(oldSet, ", "), registry.FormatMeasurement(target), set, required, d.ownText())
}

// retiringMeasurements computes the retiring generation's
// measurement set at marker-append time: this node's own
// measurement, every non-target measurement in the contract
// snapshot's node list, and every non-target measurement the
// peer table holds for a configuration member. Formatted and
// sorted, so the recorded set is deterministic.
func (d *UpgradeDriver) retiringMeasurements(nodes []*store.Server, target [32]byte) []string {
	set := map[string]bool{}
	add := func(m [32]byte) {
		if m != target {
			set[registry.FormatMeasurement(m)] = true
		}
	}
	add(d.own())
	if snap := d.holder.Get(); snap != nil {
		for m := range snap.Nodes {
			add(m)
		}
	}
	if d.peers != nil {
		for _, n := range nodes {
			if m, ok := d.peers.Get(n.Addr); ok {
				add(m)
			}
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// oldSetText names the retiring generation for an account line:
// the set recorded in the marker row when this node has read
// one, otherwise the snapshot-derived single measurement.
func (d *UpgradeDriver) oldSetText(target [32]byte) (string, bool) {
	if s := d.markerOldSet.Load(); s != nil && len(*s) > 0 {
		return strings.Join(*s, ", "), true
	}
	if old, ok := d.oldMeasurement(target); ok {
		return registry.FormatMeasurement(old), true
	}
	return "", false
}

// targetMeasurement returns the transition's target measurement
// as this node knows it: from the applied marker when there is
// one, otherwise from the contract snapshot.
func (d *UpgradeDriver) targetMeasurement() ([32]byte, bool) {
	if t := d.markerTarget.Load(); t != nil {
		return *t, true
	}
	return d.snapshotTarget()
}

// snapshotTarget returns the target measurement of this node's
// own transition from the contract snapshot's upgrade
// correspondence, judged against this node's own measurement:
// a node running the current measurement is paired to the
// measurement that succeeds it, and a node running a successor
// measurement is its own transition's target. A node that
// appears in no pair has no transition in progress.
func (d *UpgradeDriver) snapshotTarget() ([32]byte, bool) {
	snap := d.holder.Get()
	if snap == nil {
		return [32]byte{}, false
	}
	own := d.own()
	if t, ok := snap.UpgradeTargetOf(own); ok {
		return t, true
	}
	if _, ok := snap.UpgradeSourceOf(own); ok {
		return own, true
	}
	return [32]byte{}, false
}

// oldMeasurement names the old generation's measurement for the
// transition account lines: the current measurement the given
// target is paired with in the contract snapshot. The pairing
// is the only basis; there is no derivation from the node list.
func (d *UpgradeDriver) oldMeasurement(target [32]byte) ([32]byte, bool) {
	snap := d.holder.Get()
	if snap == nil {
		return [32]byte{}, false
	}
	return snap.UpgradeSourceOf(target)
}

// logPrecondition reports the unmet marker precondition, once
// per change of the (synced, required) pair.
func (d *UpgradeDriver) logPrecondition(have, required int) {
	key := fmt.Sprintf("%d/%d", have, required)
	if prev := d.precondLog.Load(); prev != nil && *prev == key {
		return
	}
	d.precondLog.Store(&key)
	log.Printf("upgrade: successor precondition unmet: %d of %d required successor-generation voters are fully synced; staying in the sync phase (no marker, no write refusal, nothing retired)", have, required)
}

// appendMarker writes the marker row as a single Raft log entry
// and returns the entry's log index. The row names the successor
// set, the required voter count (the old generation's voter
// count at judgement time), which the retirement phase
// re-confirms against before every removal, and the retiring
// generation's measurement set, which the account lines name.
func (d *UpgradeDriver) appendMarker(ctx context.Context, target [32]byte, set []string, required int, oldSet []string) (uint64, error) {
	setJSON, err := json.Marshal(set)
	if err != nil {
		return 0, err
	}
	oldJSON, err := json.Marshal(oldSet)
	if err != nil {
		return 0, err
	}
	req := &commandproto.Request{Statements: []*commandproto.Statement{
		{Sql: fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			target TEXT NOT NULL,
			successor_ids TEXT NOT NULL,
			required_voters INTEGER NOT NULL,
			leader_id TEXT NOT NULL,
			old_measurements TEXT NOT NULL
		)`, upgradeMarkerTable)},
		{
			Sql: fmt.Sprintf("INSERT OR REPLACE INTO %s (id, target, successor_ids, required_voters, leader_id, old_measurements) VALUES (1, ?, ?, ?, ?, ?)", upgradeMarkerTable),
			Parameters: []*commandproto.Parameter{
				strParam(registry.FormatMeasurement(target)),
				strParam(string(setJSON)),
				{Value: &commandproto.Parameter_I{I: int64(required)}},
				strParam(d.st.ID()),
				strParam(string(oldJSON)),
			},
		},
	}}
	_, idx, err := d.st.Execute(ctx, &commandproto.ExecuteRequest{Request: req})
	return idx, err
}

// stepdownStep runs the old leader's post-marker duty: once
// every successor-set member's replication progress reaches the
// marker index (the completion judgement), transfer leadership
// to the most-synced member. The write gate is already closed
// on this node, so the write stop and the election are the same
// window.
func (d *UpgradeDriver) stepdownStep() {
	if d.stepdownDone.Load() {
		return
	}
	set := d.successorSet.Load()
	if set == nil || len(*set) == 0 {
		return
	}
	threshold := d.markerIndex.Load()
	if threshold == 0 {
		// This leader did not append the marker itself (it took
		// over after the marker): the marker is in its applied
		// prefix, so its own applied index at flip time is a
		// conservative threshold — every successor must have
		// replicated at least that far, which includes the
		// marker.
		threshold = d.flipApplied.Load()
	}
	lagging := 0
	best := ""
	var bestProg uint64
	for _, id := range *set {
		prog, ok := d.st.PeerProgress(id)
		if !ok || prog < threshold {
			lagging++
			continue
		}
		if best == "" || prog > bestProg {
			best, bestProg = id, prog
		}
	}
	if lagging > 0 {
		if ft := d.flipTime.Load(); ft != nil && time.Since(*ft) > upgradeCheckTimeout && d.stepdownHalted.CompareAndSwap(false, true) {
			log.Printf("upgrade: HALT REPORT: %d of %d successor-generation voters have not reached the transition marker (threshold index %d) within %s; this leader keeps the write gate closed and does not proceed", lagging, len(*set), threshold, upgradeCheckTimeout)
		}
		return
	}
	// Judgement confirmed.
	if err := d.st.Stepdown(true, best); err != nil {
		log.Printf("upgrade: leadership transfer to successor %s: %v (%s)", best, err, d.ownText())
		return
	}
	d.stepdownDone.Store(true)
	if target, ok := d.targetMeasurement(); ok {
		olds, okOlds := d.oldSetText(target)
		if !okOlds {
			olds = registry.FormatMeasurement(d.own())
		}
		log.Printf("upgrade: completion judgement confirmed (all %d successor-generation voters applied through the marker at index %d); transition ended on the old leader: old measurement %s, new measurement %s; leadership transferred to %s (%s)", len(*set), threshold, olds, registry.FormatMeasurement(target), best, d.ownText())
	} else {
		log.Printf("upgrade: completion judgement confirmed (all %d successor-generation voters applied through the marker at index %d); leadership transferred to %s (%s)", len(*set), threshold, best, d.ownText())
	}
}

// removalStep runs the new leader's retirement duty: remove the
// old nodes one at a time, re-verifying the retirement
// preconditions before each removal (see the file comment,
// step 7). A failed check does not proceed.
func (d *UpgradeDriver) removalStep(ctx context.Context) {
	set := d.successorSet.Load()
	target := d.markerTarget.Load()
	if set == nil || target == nil {
		return
	}
	nodes, err := d.st.Nodes()
	if err != nil {
		return
	}
	self := d.st.ID()

	// The new leader's start line is emitted the first time it
	// leads with the transition in progress, whether or not a
	// removal victim exists at that moment: the account of the
	// transition does not depend on there being work left.
	if d.newLeaderStartLogged.CompareAndSwap(false, true) {
		if olds, ok := d.oldSetText(*target); ok {
			log.Printf("upgrade: transition started on the new leader: old measurement %s, new measurement %s; retirement of the old generation is in progress (%s)", olds, registry.FormatMeasurement(*target), d.ownText())
		}
	}

	// The victim is the first old-generation member in ID
	// order. A member is successor generation when the marker
	// names it, or when this leader's verified peer record
	// shows it running the target measurement.
	sorted := slices.Clone(nodes)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	var victim *store.Server
	voters := 0
	for _, n := range sorted {
		if n.Suffrage == commandproto.Suffrage_VOTER {
			voters++
		}
		if victim == nil && n.ID != self && !d.isSuccessorMember(n, *set, *target) {
			v := n
			victim = v
		}
	}
	if victim == nil {
		if d.completeLogged.CompareAndSwap(false, true) {
			if olds, ok := d.oldSetText(*target); ok {
				log.Printf("upgrade: transition complete on the new leader: old measurement %s, new measurement %s; the configuration is entirely the successor generation (%d voters, %s)", olds, registry.FormatMeasurement(*target), voters, d.ownText())
			} else {
				log.Printf("upgrade: transition complete; the configuration is entirely the successor generation (%d voters, %s)", voters, d.ownText())
			}
		}
		return
	}

	required := d.requiredVotes.Load()
	commit, err := d.st.CommitIndex()
	if err != nil {
		return
	}
	last := d.st.LastIndex()
	applied := d.st.AppliedIndex()

	fail := ""
	switch {
	case required == 0:
		fail = "the transition marker carries no required voter count"
	case last > 0 && applied < last:
		fail = fmt.Sprintf("this leader has applied %d of last log index %d", applied, last)
	default:
		if liveSynced := d.liveSyncedSuccessorVoters(nodes, *set, *target, commit, applied); uint64(liveSynced) < required {
			fail = fmt.Sprintf("live fully-synced successor-generation voters %d, required %d", liveSynced, required)
		} else if victim.Suffrage == commandproto.Suffrage_VOTER && !d.committableAfterRemoval(nodes, victim.ID) {
			fail = "the configuration remaining after this removal would not be committable by its living members"
		}
	}
	if fail != "" {
		now := time.Now()
		if d.removeWaitFrom.Load() == nil {
			d.removeWaitFrom.Store(&now)
		} else if time.Since(*d.removeWaitFrom.Load()) > upgradeCheckTimeout && d.removeHalted.CompareAndSwap(false, true) {
			log.Printf("upgrade: HALT REPORT: removal of node %s at %s not attempted: %s; the removal sequence is halted and the old node stays in the configuration (%s)", victim.ID, victim.Addr, fail, d.ownText())
		}
		return
	}
	d.removeWaitFrom.Store(nil)
	d.removeHalted.Store(false)
	if err := d.st.Remove(ctx, &commandproto.RemoveNodeRequest{Id: victim.ID}); err != nil {
		log.Printf("upgrade: remove old node %s at %s: %v (%s)", victim.ID, victim.Addr, err, d.ownText())
		return
	}
	log.Printf("upgrade: removed old node %s at %s from the configuration (verified applied through log index %d; live fully-synced successor voters meet the required %d, %s)", victim.ID, victim.Addr, last, required, d.ownText())
}

// isSuccessorMember reports whether a configuration member is
// successor generation for retirement purposes: named in the
// marker's successor set, or recorded by this leader's verified
// peer record as running the target measurement.
func (d *UpgradeDriver) isSuccessorMember(n *store.Server, set []string, target [32]byte) bool {
	if slices.Contains(set, n.ID) {
		return true
	}
	return d.peerMeasurementIs(n.Addr, target)
}

// peerLive reports whether a peer has acknowledged replication
// recently enough to count as live.
func (d *UpgradeDriver) peerLive(id string) bool {
	_, at, ok := d.st.PeerProgressAt(id)
	return ok && time.Since(at) <= peerLiveWindow
}

// liveSyncedSuccessorVoters counts the successor-generation
// voters that are live and fully synced: for a follower, its
// recorded replication progress (first-hand from this leader's
// transport) reaches the commit index and its last
// acknowledgement is inside the liveness window; for this
// leader itself, its applied index reaches the commit index.
func (d *UpgradeDriver) liveSyncedSuccessorVoters(nodes []*store.Server, set []string, target [32]byte, commit, selfApplied uint64) int {
	count := 0
	for _, n := range nodes {
		if n.Suffrage != commandproto.Suffrage_VOTER || !d.isSuccessorMember(n, set, target) {
			continue
		}
		if n.ID == d.st.ID() {
			if selfApplied >= commit {
				count++
			}
			continue
		}
		prog, at, ok := d.st.PeerProgressAt(n.ID)
		if ok && time.Since(at) <= peerLiveWindow && prog >= commit {
			count++
		}
	}
	return count
}

// committableAfterRemoval reports whether the voter set that
// remains after removing victimID is committable by its living
// members: a majority of the remaining voters must be live.
func (d *UpgradeDriver) committableAfterRemoval(nodes []*store.Server, victimID string) bool {
	total, living := 0, 0
	for _, n := range nodes {
		if n.Suffrage != commandproto.Suffrage_VOTER || n.ID == victimID {
			continue
		}
		total++
		if n.ID == d.st.ID() || d.peerLive(n.ID) {
			living++
		}
	}
	return living >= total/2+1
}

// maintainBindings writes binding rows for every
// successor-generation node this leader has identified — noted
// by the join decider, or classified from the verified
// measurement of a configuration member it dials — that is not
// bound yet. The binding is written before any promotion: after
// promotion the successor is a voter like any other, and only
// the binding in the replicated log tells a later leader which
// voters are the successor generation.
func (d *UpgradeDriver) maintainBindings(ctx context.Context, nodes []*store.Server, target [32]byte) {
	bound := d.boundSnapshot()
	type candidate struct {
		id, addr    string
		measurement [32]byte
	}
	var missing []candidate
	seen := make(map[string]bool)
	add := func(id, addr string, measurement [32]byte) {
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		if _, ok := bound[id]; !ok {
			missing = append(missing, candidate{id, addr, measurement})
		}
	}
	d.notedMu.Lock()
	for id, np := range d.noted {
		add(id, np.addr, np.measurement)
	}
	d.notedMu.Unlock()
	for _, n := range nodes {
		if d.peerMeasurementIs(n.Addr, target) {
			add(n.ID, n.Addr, target)
		}
	}
	if len(missing) == 0 {
		return
	}
	stmts := []*commandproto.Statement{
		{Sql: fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
			node_id TEXT PRIMARY KEY,
			addr TEXT NOT NULL,
			measurement TEXT NOT NULL
		)`, upgradeBindingTable)},
	}
	for _, c := range missing {
		stmts = append(stmts, &commandproto.Statement{
			Sql:        fmt.Sprintf("INSERT OR IGNORE INTO %s (node_id, addr, measurement) VALUES (?, ?, ?)", upgradeBindingTable),
			Parameters: []*commandproto.Parameter{strParam(c.id), strParam(c.addr), strParam(registry.FormatMeasurement(c.measurement))},
		})
	}
	if _, _, err := d.st.Execute(ctx, &commandproto.ExecuteRequest{Request: &commandproto.Request{Statements: stmts}}); err != nil {
		log.Printf("upgrade: write successor bindings: %v", err)
		return
	}
	d.boundMu.Lock()
	for _, c := range missing {
		d.bound[c.id] = boundPeer{addr: c.addr, measurement: c.measurement}
	}
	d.boundMu.Unlock()
	for _, c := range missing {
		log.Printf("upgrade: successor bound in the log: %s at %s, measurement %s (%s)", c.id, c.addr, registry.FormatMeasurement(c.measurement), d.ownText())
	}
}
