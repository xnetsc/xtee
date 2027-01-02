package ratlsboot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rqlite/rqlite/v10/internal/wstransport"
)

// Cluster formation for a deployment of fresh nodes started
// together against the same multi-node contract list. No node
// is designated in advance: writing one list position down as
// the bootstrapper would make formation depend on that one
// node being present, so the bootstrapper is determined by
// logic, from the nodes that are actually alive, identically
// on every node:
//
//   - Every fresh node first follows: for one 60-second
//     wall-clock window it tries to join the other list
//     entries. A cluster that already exists (or forms in the
//     meantime) answers, and formation is done.
//   - During the follow phase the node also exchanges
//     announcements, one round after each follow round, and
//     judges them at once (DecideFormationEarly): a
//     bootstrapped announcement preempts, and when the
//     announcers present form a majority of the adopted
//     list the node settles immediately on the same verdict
//     the announce phase computes. A minority never settles
//     early; the follow deadline remains the fallback for
//     when even a majority cannot assemble.
//   - If no join succeeded in the window, the node enters the
//     announce phase: over a short window it exchanges
//     formation announcements with the other entries over the
//     RA-TLS node channel. At the close of the window every
//     node that took part holds (a subset of) the same
//     announcements and computes the same verdict: the
//     smallest node ID among the announcers bootstraps, the
//     rest join it. A node that hears a bootstrapped
//     announcement learns an existing cluster instead and
//     joins that.
//   - From the start of the announce phase until formation
//     settles, the node's writes are closed (see
//     FormationGate), so a node that turns out to have to
//     yield has committed nothing.
//   - Yield net: a node that bootstrapped through this flow
//     and is still alone in its configuration keeps
//     announcing itself as bootstrapped. Meeting a
//     smaller-ID node that also bootstrapped, it yields if
//     its log holds nothing beyond the bootstrap
//     configuration entry: it abandons its cluster state and
//     joins the other. If it has committed anything, it
//     never yields and never merges silently; that decision
//     is the caller's, driven by DecideYield.
//
// A node with pre-existing Raft state takes no part in any of
// this: state wins and it follows the state's own path. Once
// a configuration holds more than one server, formation is
// over and elections and leader conflicts belong to Raft.

// FormationPendingText is the distinctive substring of the
// error the formation write gate refuses writes with while
// formation has not settled. The refusal crosses the database
// HTTP layer as text before it reaches in-process callers
// such as the framework host's schema creation, so those
// callers recognise it by this substring, the same way they
// recognise the leader-absence forms.
const FormationPendingText = "cluster formation has not settled"

// ErrFormationPending refuses a write while this node's
// cluster formation has not settled.
var ErrFormationPending = errors.New(FormationPendingText +
	": writes are refused until this node has formed or joined its cluster")

// IsFormationPending reports whether an error text (possibly
// flattened by the database HTTP layer) carries the formation
// gate's refusal.
func IsFormationPending(err error) bool {
	return err != nil && strings.Contains(err.Error(), FormationPendingText)
}

// FormationGate is the formation write gate. It starts
// closed: in RA-TLS mode a node's store consults it (composed
// with the upgrade write gate) before any write is applied,
// and it is opened exactly when formation settles: the node
// has joined a cluster, bootstrapped as the determined
// winner, or fallen back to its pre-existing state. The yield
// path closes it again while the node abandons its cluster.
type FormationGate struct {
	settled atomic.Bool
}

// NewFormationGate returns a closed formation gate.
func NewFormationGate() *FormationGate { return &FormationGate{} }

// Check is the store write gate hook: a non-nil error refuses
// the write.
func (g *FormationGate) Check() error {
	if !g.settled.Load() {
		return ErrFormationPending
	}
	return nil
}

// Settle opens the gate: formation has settled.
func (g *FormationGate) Settle() { g.settled.Store(true) }

// Unsettle closes the gate again (the yield path).
func (g *FormationGate) Unsettle() { g.settled.Store(false) }

// Settled reports whether the gate is open.
func (g *FormationGate) Settled() bool { return g.settled.Load() }

// Announcement is one node's formation announcement, exchanged
// over the RA-TLS node channel during the announce phase and,
// with Bootstrapped set, by a formed singleton announcing
// itself to later arrivals. Addr is the sender's advertised
// Raft address; ID is its Raft node ID, the value the verdict
// orders by.
type Announcement struct {
	ID           string `json:"id"`
	Addr         string `json:"addr"`
	Bootstrapped bool   `json:"bootstrapped"`
}

// announceTable is the set of announcements a node has
// received first-hand from same-measurement peers, keyed by
// node ID. It is the announce phase's only input besides the
// node's own announcement.
type announceTable struct {
	mu   sync.Mutex
	seen map[string]Announcement
}

func newAnnounceTable() *announceTable {
	return &announceTable{seen: make(map[string]Announcement)}
}

// record stores an announcement. A bootstrapped record is
// never downgraded by a later non-bootstrapped one from the
// same node: once a node has bootstrapped, that is the fact
// that matters.
func (t *announceTable) record(a Announcement) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if old, ok := t.seen[a.ID]; ok && old.Bootstrapped && !a.Bootstrapped {
		return
	}
	t.seen[a.ID] = a
}

func (t *announceTable) clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.seen = make(map[string]Announcement)
}

// snapshot returns the recorded announcements, sorted by node
// ID for deterministic handling.
func (t *announceTable) snapshot() []Announcement {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Announcement, 0, len(t.seen))
	for _, a := range t.seen {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// FormationAction is what the announce phase's verdict tells
// a node to do next.
type FormationAction int

const (
	// ActionBootstrap: no existing cluster announced itself
	// and this node is the smallest ID of the candidate set:
	// it creates the cluster.
	ActionBootstrap FormationAction = iota

	// ActionJoinWinner: no existing cluster announced itself
	// and another announcer is the smallest ID: join it.
	ActionJoinWinner

	// ActionJoinExisting: a bootstrapped node announced
	// itself, so a cluster already exists: join the
	// smallest-ID such node.
	ActionJoinExisting
)

// FormationDecision is the announce phase's verdict: the
// action, and the winning announcement (the node to join, or
// this node itself when the action is ActionBootstrap).
type FormationDecision struct {
	Action FormationAction
	Winner Announcement
}

// DecideFormation computes the formation verdict from the
// node's own announcement and the announcements it received
// first-hand during its announce window. Every participant
// runs the same function over the same inputs and reaches the
// same winner; the inputs are announcements, not list
// positions, so a list entry that never started takes no
// part. An existing cluster always wins over forming a new
// one: any bootstrapped announcement outranks every
// candidacy.
func DecideFormation(self Announcement, seen []Announcement) FormationDecision {
	var existing *Announcement
	for _, a := range seen {
		if a.Bootstrapped && a.ID != self.ID && (existing == nil || a.ID < existing.ID) {
			b := a
			existing = &b
		}
	}
	if existing != nil {
		return FormationDecision{Action: ActionJoinExisting, Winner: *existing}
	}
	winner := self
	for _, a := range seen {
		if a.ID != self.ID && a.ID < winner.ID {
			winner = a
		}
	}
	if winner.ID == self.ID {
		return FormationDecision{Action: ActionBootstrap, Winner: self}
	}
	return FormationDecision{Action: ActionJoinWinner, Winner: winner}
}

// MajorityThreshold returns how many of the configured
// list's entries must be present (this node included) for
// the present set to form a majority of the list:
// listSize/2 + 1. For an even count that is half plus one;
// for an odd count it is the natural majority (user
// definition, 2027-01-02).
func MajorityThreshold(listSize int) int {
	return listSize/2 + 1
}

// DecideFormationEarly is the follow phase's early
// settlement judgement: it reports whether formation may
// settle now, before the follow deadline, and if so the
// verdict, computed by DecideFormation over the same
// inputs the announce phase uses. Two grounds settle
// early:
//
//   - An existing cluster announced itself: a
//     bootstrapped announcement is in seen. That preempts
//     at any presence, majority or not, exactly as it
//     outranks every candidacy inside DecideFormation.
//   - The announcers present form a majority of the
//     adopted list: presence is counted by advertised
//     address against the list, the distinct list
//     addresses covered by this node's own address and
//     the seen announcements' addresses, and the count
//     reaches MajorityThreshold(len(list)). An
//     announcement whose address is not in the list adds
//     nothing to the count (the majority is of the list)
//     but still feeds the verdict, whose inputs remain
//     announcements, not list positions. A list that does
//     not name this node's own address gives it no
//     presence credit.
//
// Below a majority, with no bootstrapped announcement,
// the judgement is not-ok and nothing settles: a minority
// never settles before the deadline. The safety basis is
// majority intersection: two majorities of one list share
// at least one entry, so two nodes cannot settle early on
// disjoint present sets, and every early settler computes
// the same verdict over announcements that include the
// shared entries.
func DecideFormationEarly(self Announcement, seen []Announcement, list []string) (FormationDecision, bool) {
	for _, a := range seen {
		if a.Bootstrapped && a.ID != self.ID {
			return DecideFormation(self, seen), true
		}
	}
	inList := make(map[string]bool, len(list))
	for _, addr := range list {
		inList[addr] = true
	}
	present := make(map[string]bool, len(list))
	if inList[self.Addr] {
		present[self.Addr] = true
	}
	for _, a := range seen {
		if inList[a.Addr] {
			present[a.Addr] = true
		}
	}
	if len(present) < MajorityThreshold(len(list)) {
		return FormationDecision{}, false
	}
	return DecideFormation(self, seen), true
}

// YieldDecision is the verdict when a node that bootstrapped
// through the formation flow meets another bootstrapped node.
type YieldDecision int

const (
	// YieldIgnore: no yield question arises (the peer is not
	// a bootstrapper, or it does not outrank this node, or
	// this node is not a lone bootstrapper).
	YieldIgnore YieldDecision = iota

	// YieldAbandonAndJoin: this node is a lone bootstrapper
	// outranked by the peer and has committed nothing beyond
	// its bootstrap configuration entry: it abandons its
	// cluster state and joins the peer.
	YieldAbandonAndJoin

	// YieldHaltCommitted: this node is a lone bootstrapper
	// outranked by the peer but has committed data: it must
	// not yield and the two clusters must not be merged
	// silently. The caller stops with an explicit error.
	YieldHaltCommitted
)

// DecideYield decides the meeting of two bootstrapped nodes.
// selfBootstrappedSingleton reports whether this node
// bootstrapped through the formation flow in this process and
// is still the only server of its configuration;
// selfHasCommittedData reports whether its log holds anything
// beyond the bootstrap configuration entry. The smaller node
// ID wins, the same order the announce verdict uses, so two
// nodes meeting always agree on which of them yields.
func DecideYield(selfID string, selfBootstrappedSingleton, selfHasCommittedData bool, peer Announcement) YieldDecision {
	if !peer.Bootstrapped || peer.ID == selfID || !selfBootstrappedSingleton {
		return YieldIgnore
	}
	if peer.ID > selfID {
		return YieldIgnore
	}
	if selfHasCommittedData {
		return YieldHaltCommitted
	}
	return YieldAbandonAndJoin
}

// Announcer exchanges formation announcements with the other
// nodes of the deployment over one endpoint of the node's WSS
// server. A connection to that endpoint exists only if the
// RA-TLS handshake verified the peer, and an announcement is
// counted only when the verified measurement recorded for the
// connection equals this node's own measurement: announcements
// from a different measurement (an upgrade target, say) are
// neither counted nor answered.
type Announcer struct {
	boot  *Boot
	layer *wstransport.Layer
	id    string
	addr  string

	mu           sync.Mutex
	bootstrapped bool
	table        *announceTable

	cbMu                 sync.Mutex
	onPeerBootstrappedFn func(Announcement)
}

// NewAnnouncer returns an Announcer speaking for the node
// (id, addr) over the given WSS layer. Serve must be running
// for peers to reach this node; AnnounceOnce and
// AnnounceWindow dial out.
func NewAnnouncer(b *Boot, layer *wstransport.Layer, id, addr string) *Announcer {
	return &Announcer{
		boot:  b,
		layer: layer,
		id:    id,
		addr:  addr,
		table: newAnnounceTable(),
	}
}

// Own returns this node's current announcement.
func (a *Announcer) Own() Announcement {
	a.mu.Lock()
	defer a.mu.Unlock()
	return Announcement{ID: a.id, Addr: a.addr, Bootstrapped: a.bootstrapped}
}

// SetBootstrapped marks this node as bootstrapped: its
// announcements carry the fact from now on. ClearBootstrapped
// reverses it (the node yielded and joined another cluster,
// so it must stop announcing itself as a cluster).
func (a *Announcer) SetBootstrapped() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.bootstrapped = true
}

// ClearBootstrapped marks this node as not a bootstrapper.
func (a *Announcer) ClearBootstrapped() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.bootstrapped = false
}

// Bootstrapped reports whether this node currently announces
// itself as bootstrapped.
func (a *Announcer) Bootstrapped() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.bootstrapped
}

// OnPeerBootstrapped installs the callback invoked whenever a
// bootstrapped announcement from a same-measurement peer is
// learned, on either the accept or the dial side. It runs on
// its own goroutine; the announcer never blocks on it.
func (a *Announcer) OnPeerBootstrapped(fn func(Announcement)) {
	a.cbMu.Lock()
	defer a.cbMu.Unlock()
	a.onPeerBootstrappedFn = fn
}

func (a *Announcer) noteBootstrapped(ann Announcement) {
	a.cbMu.Lock()
	fn := a.onPeerBootstrappedFn
	a.cbMu.Unlock()
	if fn != nil {
		go fn(ann)
	}
}

// peerIsOwnMeasurement reports whether the verified
// measurement recorded for key (a dialed advertised address,
// or an accepted connection's remote address) equals this
// node's own measurement.
func (a *Announcer) peerIsOwnMeasurement(key string) bool {
	m, ok := a.boot.Peers.Get(key)
	return ok && m == a.boot.Identity().Measurement
}

// Serve accepts announcement connections until ctx is done or
// the layer closes. Each connection carries one announcement
// in and this node's announcement back out.
func (a *Announcer) Serve(ctx context.Context) {
	for {
		conn, err := a.layer.Accept()
		if err != nil {
			return
		}
		go a.handleConn(ctx, conn)
	}
}

// ownMeasurementText renders this node's measurement for log
// lines, or "unknown" when no identity is established (unit
// tests construct announcers over a bare Boot).
func (a *Announcer) ownMeasurementText() string {
	if a.boot == nil {
		return "unknown"
	}
	if id := a.boot.Identity(); id != nil {
		return fmt.Sprintf("%x", id.Measurement)
	}
	return "unknown"
}

// peerMeasurementText renders the verified measurement
// recorded for a peer connection key (a dialed advertised
// address, or an accepted connection's remote address), or
// "unknown" when the peer table holds none.
func (a *Announcer) peerMeasurementText(key string) string {
	if a.boot == nil || a.boot.Peers == nil {
		return "unknown"
	}
	if m, ok := a.boot.Peers.Get(key); ok {
		return fmt.Sprintf("%x", m)
	}
	return "unknown"
}

func (a *Announcer) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	remote := conn.RemoteAddr().String()
	// Announcements count only from same-measurement peers,
	// and only those peers are answered.
	if !a.peerIsOwnMeasurement(remote) {
		log.Printf("RA-TLS formation: announcement connection from %s refused: its verified measurement %s is not this node's own measurement %s (own node ID %s)", remote, a.peerMeasurementText(remote), a.ownMeasurementText(), a.id)
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(announceIOTimeout))
	var ann Announcement
	if err := json.NewDecoder(io.LimitReader(conn, announceMaxBytes)).Decode(&ann); err != nil {
		log.Printf("RA-TLS formation: announcement connection from %s failed while reading its announcement: %v (peer measurement %s, own node ID %s, own measurement %s)", remote, err, a.peerMeasurementText(remote), a.id, a.ownMeasurementText())
		return
	}
	if ann.ID == "" || ann.ID == a.id || ann.Addr == "" {
		log.Printf("RA-TLS formation: announcement from %s not counted: it names node ID %q at address %q, which is empty or this node's own (peer measurement %s, own node ID %s, own measurement %s)", remote, ann.ID, ann.Addr, a.peerMeasurementText(remote), a.id, a.ownMeasurementText())
		return
	}
	a.table.record(ann)
	log.Printf("RA-TLS formation: announcement recorded: peer address %s, peer node ID %s, peer measurement %s, bootstrapped %v (own node ID %s, own measurement %s)", ann.Addr, ann.ID, a.peerMeasurementText(remote), ann.Bootstrapped, a.id, a.ownMeasurementText())
	if ann.Bootstrapped {
		a.noteBootstrapped(ann)
	}
	_ = conn.SetWriteDeadline(time.Now().Add(announceIOTimeout))
	_ = json.NewEncoder(conn).Encode(a.Own())
}

// AnnounceOnce makes one round of announcements: it dials
// every given address, sends this node's announcement, and
// records the announcement each peer answers with. The node
// list carries addresses only, so this node's own address is
// dialed like any other: the answer to that dial is this
// node's own announcement, recognised by its node ID (the
// reply names this node's ID, or the connection reaches this
// node's own Serve, which does not answer itself), and never
// counted. Self-recognition lives here, at the announcement
// layer, and nowhere else: no list entry is ever skipped by
// address. A peer is spoken to only when the connection's
// verified measurement equals this node's own, and a reply is
// counted only when it names the address that was dialed.
// Every dial's outcome is logged (see announceTo): a peer
// that is not up yet simply takes no part in this round.
// AnnounceOnce makes one announcement round: every
// configured peer address is dialed concurrently, never
// one by one (user ruling, 2027-01-02), so one slow or
// dead peer's dial timeout cannot queue in front of the
// others and stretch the round past its window. The
// round ends when every dial has completed.
func (a *Announcer) AnnounceOnce(ctx context.Context, addrs []string, timeout time.Duration) {
	var wg sync.WaitGroup
	for _, addr := range addrs {
		if ctx.Err() != nil {
			break
		}
		if addr == "" {
			continue
		}
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			a.announceTo(ctx, addr, timeout)
		}(addr)
	}
	wg.Wait()
}

func (a *Announcer) announceTo(ctx context.Context, addr string, timeout time.Duration) {
	conn, err := a.layer.Dial(addr, timeout)
	if err != nil {
		log.Printf("RA-TLS formation: announcement dial to peer address %s failed: %v (peer measurement %s, own node ID %s, own measurement %s)", addr, err, a.peerMeasurementText(addr), a.id, a.ownMeasurementText())
		return
	}
	defer conn.Close()
	if !a.peerIsOwnMeasurement(addr) {
		log.Printf("RA-TLS formation: announcement connection to peer address %s refused: its verified measurement %s is not this node's own measurement %s (own node ID %s)", addr, a.peerMeasurementText(addr), a.ownMeasurementText(), a.id)
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(announceIOTimeout))
	if err := json.NewEncoder(conn).Encode(a.Own()); err != nil {
		log.Printf("RA-TLS formation: announcement send to peer address %s failed: %v (peer measurement %s, own node ID %s, own measurement %s)", addr, err, a.peerMeasurementText(addr), a.id, a.ownMeasurementText())
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(announceIOTimeout))
	var ann Announcement
	if err := json.NewDecoder(io.LimitReader(conn, announceMaxBytes)).Decode(&ann); err != nil {
		log.Printf("RA-TLS formation: announcement reply from peer address %s failed: %v (peer measurement %s, own node ID %s, own measurement %s)", addr, err, a.peerMeasurementText(addr), a.id, a.ownMeasurementText())
		return
	}
	if ann.ID == "" || ann.ID == a.id || ann.Addr != addr {
		log.Printf("RA-TLS formation: announcement from peer address %s not counted: it names node ID %q at address %q, which is empty, this node's own, or not the dialed address (peer measurement %s, own node ID %s, own measurement %s)", addr, ann.ID, ann.Addr, a.peerMeasurementText(addr), a.id, a.ownMeasurementText())
		return
	}
	a.table.record(ann)
	log.Printf("RA-TLS formation: announcement recorded: peer address %s, peer node ID %s, peer measurement %s, bootstrapped %v (own node ID %s, own measurement %s)", ann.Addr, ann.ID, a.peerMeasurementText(addr), ann.Bootstrapped, a.id, a.ownMeasurementText())
	if ann.Bootstrapped {
		a.noteBootstrapped(ann)
	}
}

// AnnounceWindow runs announcement rounds for the window and
// returns the announcements recorded during it. The table is
// cleared first, so the verdict is computed from this
// window's first-hand announcements only; a formed singleton
// re-announces itself periodically and answers every dial, so
// it is heard inside any window that overlaps its lifetime.
func (a *Announcer) AnnounceWindow(ctx context.Context, addrs []string, window, roundInterval time.Duration) []Announcement {
	a.table.clear()
	deadline := time.Now().Add(window)
	for {
		a.AnnounceOnce(ctx, addrs, announceDialTimeout)
		if time.Now().After(deadline) || ctx.Err() != nil {
			return a.table.snapshot()
		}
		select {
		case <-ctx.Done():
			return a.table.snapshot()
		case <-time.After(roundInterval):
		}
		if time.Now().After(deadline) {
			return a.table.snapshot()
		}
	}
}

// AnnounceNow makes one announcement round carrying this
// node's current announcement. A formed singleton uses it to
// keep announcing itself as bootstrapped, so a node that
// starts later (or was unreachable during this node's own
// formation) learns of the existing cluster.
func (a *Announcer) AnnounceNow(ctx context.Context, addrs []string) {
	a.AnnounceOnce(ctx, addrs, announceDialTimeout)
}

// Seen returns the announcements currently recorded.
func (a *Announcer) Seen() []Announcement { return a.table.snapshot() }

const (
	// announceDialTimeout bounds one announcement dial. The
	// dial runs a full RA-TLS handshake; the timeout only
	// sizes a single round inside the window.
	announceDialTimeout = 60 * time.Second
	announceIOTimeout   = 60 * time.Second
	announceMaxBytes    = 64 << 10
)
