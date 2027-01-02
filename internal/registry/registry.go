// Package registry provides the measurement list that RA-TLS peer
// policies are decided against. There is one list: the combined
// node's measurement list. Nodes check each other against it, and
// app clients check the node they establish a session with against
// the same list. The production source is the MeasurementRegistry
// smart contract; file and memory sources exist for direct-mode
// runs and tests.
package registry

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rqlite/rqlite/v10/internal/ratls"
)

// Registry is a source of the node measurement list.
type Registry interface {
	// NodeMeasurements returns the measurements of the combined
	// nodes (database and HTTP service in one enclave).
	NodeMeasurements(ctx context.Context) ([][32]byte, error)
	// UpgradePairs returns the upgrade correspondence: a map
	// from each cluster's current measurement to the measurement
	// that succeeds it. The pairing is one-to-one in both
	// directions. An empty map means no upgrade is in progress.
	UpgradePairs(ctx context.Context) (map[[32]byte][32]byte, error)
}

// TCBPolicySource is a source of the deployment's TCB policy:
// the registry contract's ratls.config.tcbPolicy entry, the
// same configuration entry the deployment's nodes follow. A
// registry that can read the contract's configuration
// implements it. The boolean result reports whether the source
// carries a policy entry at all: an entry the contract does
// not carry is absent, and the consumer then keeps its
// bootstrap or default policy, exactly as a node does while no
// contract policy has been adopted. The FollowingRegistry (the
// node's configuration follower) satisfies this interface with
// the adopted configuration's policy.
type TCBPolicySource interface {
	TCBPolicy(ctx context.Context) (ratls.TCBPolicy, bool, error)
}

// OIDCIssuerCertSource is a source of the contract's OIDC
// issuer certificate information set: the
// ratls.config.oidcIssuerCert entry, the certificate
// information pairs of the cluster's signing key keyed by
// certificate fingerprint (see KeyOIDCIssuerCert). A
// registry that can read the contract's configuration
// implements it. The boolean result reports whether the
// source carries the entry at all: an entry the contract
// does not carry is absent, and the consumer then judges
// in the un-certified state, exactly as a node does while
// no certificate has been recorded. The FollowingRegistry
// satisfies this interface with the adopted configuration's
// set.
type OIDCIssuerCertSource interface {
	OIDCIssuerCert(ctx context.Context) (map[[32]byte]ratls.IssuerCertPair, bool, error)
}

// Snapshot is one consistent read of the list.
type Snapshot struct {
	Nodes map[[32]byte]bool
	// Pairs is the upgrade correspondence from the same read:
	// current measurement -> succeeding measurement.
	Pairs map[[32]byte][32]byte
	At    time.Time
}

// ContainsNode reports whether m is a known node measurement.
func (s *Snapshot) ContainsNode(m [32]byte) bool { return s != nil && s.Nodes[m] }

// UpgradeTargetOf returns the measurement that succeeds old in
// the snapshot's upgrade correspondence.
func (s *Snapshot) UpgradeTargetOf(old [32]byte) ([32]byte, bool) {
	if s == nil {
		return [32]byte{}, false
	}
	t, ok := s.Pairs[old]
	return t, ok
}

// UpgradeSourceOf returns the current measurement that the
// succeeding measurement newM belongs to in the snapshot's
// upgrade correspondence. The correspondence is one-to-one, so
// the answer is unique when it exists.
func (s *Snapshot) UpgradeSourceOf(newM [32]byte) ([32]byte, bool) {
	if s == nil {
		return [32]byte{}, false
	}
	for old, t := range s.Pairs {
		if t == newM {
			return old, true
		}
	}
	return [32]byte{}, false
}

// Holder keeps the latest snapshot and refreshes it from a Registry.
type Holder struct {
	reg  Registry
	snap atomic.Pointer[Snapshot]
}

// NewHolder creates a Holder backed by reg.
func NewHolder(reg Registry) *Holder { return &Holder{reg: reg} }

// snapshotReader is implemented by registries that can produce
// the node list and the upgrade pairs from one combined read,
// so the two in a Snapshot always coexisted at its source.
type snapshotReader interface {
	ReadSnapshot(ctx context.Context) (nodes [][32]byte, pairs map[[32]byte][32]byte, err error)
}

// Refresh reads the list once and atomically replaces the snapshot.
// When the registry offers a combined read it is used, so the
// snapshot's list and pairs come from a single resolution; a
// snapshot assembled from two sequential reads could name a
// combination that never coexisted.
func (h *Holder) Refresh(ctx context.Context) error {
	var nodes [][32]byte
	var pairs map[[32]byte][32]byte
	var err error
	if sr, ok := h.reg.(snapshotReader); ok {
		nodes, pairs, err = sr.ReadSnapshot(ctx)
	} else {
		nodes, err = h.reg.NodeMeasurements(ctx)
		if err == nil {
			pairs, err = h.reg.UpgradePairs(ctx)
		}
	}
	if err != nil {
		return err
	}
	s := &Snapshot{
		Nodes: make(map[[32]byte]bool, len(nodes)),
		Pairs: pairs,
		At:    time.Now(),
	}
	for _, m := range nodes {
		s.Nodes[m] = true
	}
	h.snap.Store(s)
	return nil
}

// Get returns the current snapshot, or nil before the first Refresh.
func (h *Holder) Get() *Snapshot { return h.snap.Load() }

// NodePolicy returns a peer policy accepting only measurements in
// the node list. It is the one list every check is decided
// against: a client verifying a node's attestation uses it, and
// the upgrade pairing in NodeClassifier reads the same snapshot.
func (h *Holder) NodePolicy() ratls.PeerPolicy {
	return func(m [32]byte) error {
		if h.Get().ContainsNode(m) {
			return nil
		}
		return fmt.Errorf("ratls: peer measurement %x not in contract node list", m)
	}
}

// NodeRole is the outcome of classifying a node peer.
type NodeRole int

const (
	// RoleRejected: the peer may not connect at all.
	RoleRejected NodeRole = iota
	// RolePeer: identical measurement, a full cluster peer.
	RolePeer
	// RoleUpgradeSync: the measurement paired with this node's
	// measurement in the contract's upgrade correspondence; the
	// connection is for full data synchronisation only.
	RoleUpgradeSync
)

// NodeClassifier classifies a node peer by measurement. The
// node's own measurement is held atomically: identity
// re-issuance replaces it (SetOwn) while handshakes on other
// goroutines read it (Own, Classify), and the two must not race.
type NodeClassifier struct {
	own    atomic.Value // [32]byte
	Holder *Holder
}

// NewNodeClassifier creates a classifier for a node whose own
// measurement is own, reading contract state from holder.
func NewNodeClassifier(own [32]byte, holder *Holder) *NodeClassifier {
	c := &NodeClassifier{Holder: holder}
	c.own.Store(own)
	return c
}

// Own returns the node's own measurement.
func (c *NodeClassifier) Own() [32]byte {
	if v := c.own.Load(); v != nil {
		return v.([32]byte)
	}
	return [32]byte{}
}

// SetOwn replaces the node's own measurement, atomically with
// respect to concurrent classification.
func (c *NodeClassifier) SetOwn(m [32]byte) { c.own.Store(m) }

// Classify returns the role for a verified peer measurement.
//
// The upgrade pairing is accepted from both sides, and the
// pairing is the only basis: a running node accepts the
// measurement paired with its own in the contract's upgrade
// correspondence, so the successor can join it for full data
// synchronisation; and a successor node accepts exactly the
// current measurement it is paired with, for the same
// synchronisation, because the same policy guards both dialing
// and listening. A measurement that stands in the node list or
// in some other cluster's pair is not thereby this node's
// counterpart: with several pairs in force, each node recognises
// only its own pair.
func (c *NodeClassifier) Classify(m [32]byte) NodeRole {
	own := c.Own()
	if m == own {
		return RolePeer
	}
	s := c.Holder.Get()
	if s == nil {
		return RoleRejected
	}
	if t, ok := s.Pairs[own]; ok && t == m {
		return RoleUpgradeSync
	}
	if t, ok := s.Pairs[m]; ok && t == own {
		return RoleUpgradeSync
	}
	return RoleRejected
}

// Policy returns a peer policy accepting full peers and the
// measurement paired with this node for an upgrade, and
// rejecting everything else.
func (c *NodeClassifier) Policy() ratls.PeerPolicy {
	return func(m [32]byte) error {
		if c.Classify(m) == RoleRejected {
			return fmt.Errorf("ratls: peer measurement %x is neither this node's measurement nor the measurement paired with it in the contract upgrade correspondence", m)
		}
		return nil
	}
}

// ParseMeasurement parses a 0x-prefixed or plain hex measurement.
func ParseMeasurement(s string) ([32]byte, error) {
	var m [32]byte
	s = strings.TrimPrefix(s, "0x")
	b, err := hex.DecodeString(s)
	if err != nil {
		return m, err
	}
	if len(b) != 32 {
		return m, fmt.Errorf("measurement must be 32 bytes, got %d", len(b))
	}
	copy(m[:], b)
	return m, nil
}

// FormatMeasurement formats a measurement as 0x-prefixed hex.
func FormatMeasurement(m [32]byte) string { return "0x" + hex.EncodeToString(m[:]) }
