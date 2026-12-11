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
	// UpgradeTarget returns the single node measurement allowed
	// to connect for full data synchronisation during an upgrade.
	// hasTarget is false when no upgrade is in progress.
	UpgradeTarget(ctx context.Context) (target [32]byte, hasTarget bool, err error)
}

// Snapshot is one consistent read of the list.
type Snapshot struct {
	Nodes      map[[32]byte]bool
	Upgrade    [32]byte
	HasUpgrade bool
	At         time.Time
}

// ContainsNode reports whether m is a known node measurement.
func (s *Snapshot) ContainsNode(m [32]byte) bool { return s != nil && s.Nodes[m] }

// Holder keeps the latest snapshot and refreshes it from a Registry.
type Holder struct {
	reg  Registry
	snap atomic.Pointer[Snapshot]
}

// NewHolder creates a Holder backed by reg.
func NewHolder(reg Registry) *Holder { return &Holder{reg: reg} }

// snapshotReader is implemented by registries that can produce
// the node list and the upgrade target from one combined read,
// so the pair in a Snapshot always coexisted at its source.
type snapshotReader interface {
	ReadSnapshot(ctx context.Context) (nodes [][32]byte, up [32]byte, has bool, err error)
}

// Refresh reads the list once and atomically replaces the snapshot.
// When the registry offers a combined read it is used, so the
// snapshot's list and target come from a single resolution; a
// pair assembled from two sequential reads could name a
// combination that never coexisted.
func (h *Holder) Refresh(ctx context.Context) error {
	var nodes [][32]byte
	var up [32]byte
	var has bool
	var err error
	if sr, ok := h.reg.(snapshotReader); ok {
		nodes, up, has, err = sr.ReadSnapshot(ctx)
	} else {
		nodes, err = h.reg.NodeMeasurements(ctx)
		if err == nil {
			up, has, err = h.reg.UpgradeTarget(ctx)
		}
	}
	if err != nil {
		return err
	}
	s := &Snapshot{
		Nodes:      make(map[[32]byte]bool, len(nodes)),
		Upgrade:    up,
		HasUpgrade: has,
		At:         time.Now(),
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
	// RoleUpgradeSync: the contract's upgrade target; the connection
	// is for full data synchronisation only.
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
// The upgrade pairing is accepted from both sides. A running node
// accepts the contract's upgrade target so the target can join it
// for full data synchronisation. The upgrade target itself accepts
// the running cluster's measurements (the node list) for the
// same synchronisation: without that direction the target could not
// even dial the cluster to join, nor accept the leader's
// replication connections, because the same policy guards both
// dialing and listening.
func (c *NodeClassifier) Classify(m [32]byte) NodeRole {
	own := c.Own()
	if m == own {
		return RolePeer
	}
	s := c.Holder.Get()
	if s == nil || !s.HasUpgrade {
		return RoleRejected
	}
	if s.Upgrade == m {
		return RoleUpgradeSync
	}
	if s.Upgrade == own && s.ContainsNode(m) {
		return RoleUpgradeSync
	}
	return RoleRejected
}

// Policy returns a peer policy accepting full peers and the upgrade
// target, and rejecting everything else.
func (c *NodeClassifier) Policy() ratls.PeerPolicy {
	return func(m [32]byte) error {
		if c.Classify(m) == RoleRejected {
			return fmt.Errorf("ratls: peer measurement %x is neither this node's measurement nor the contract upgrade target", m)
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
