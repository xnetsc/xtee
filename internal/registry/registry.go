// Package registry provides the measurement lists that RA-TLS peer
// policies are decided against. The production source is the
// MeasurementRegistry smart contract; file and memory sources exist
// for direct-mode runs and tests.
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

// Registry is a source of measurement lists.
type Registry interface {
	// DBMeasurements returns the measurements of database enclaves
	// that clients may connect to.
	DBMeasurements(ctx context.Context) ([][32]byte, error)
	// ClientMeasurements returns the measurements of client enclaves
	// that database nodes accept.
	ClientMeasurements(ctx context.Context) ([][32]byte, error)
	// UpgradeTarget returns the single database measurement allowed
	// to connect for full data synchronisation during an upgrade.
	// hasTarget is false when no upgrade is in progress.
	UpgradeTarget(ctx context.Context) (target [32]byte, hasTarget bool, err error)
}

// Snapshot is one consistent read of all lists.
type Snapshot struct {
	DB         map[[32]byte]bool
	Clients    map[[32]byte]bool
	Upgrade    [32]byte
	HasUpgrade bool
	At         time.Time
}

// ContainsDB reports whether m is a known database measurement.
func (s *Snapshot) ContainsDB(m [32]byte) bool { return s != nil && s.DB[m] }

// ContainsClient reports whether m is a known client measurement.
func (s *Snapshot) ContainsClient(m [32]byte) bool { return s != nil && s.Clients[m] }

// Holder keeps the latest snapshot and refreshes it from a Registry.
type Holder struct {
	reg  Registry
	snap atomic.Pointer[Snapshot]
}

// NewHolder creates a Holder backed by reg.
func NewHolder(reg Registry) *Holder { return &Holder{reg: reg} }

// Refresh reads all lists once and atomically replaces the snapshot.
func (h *Holder) Refresh(ctx context.Context) error {
	db, err := h.reg.DBMeasurements(ctx)
	if err != nil {
		return err
	}
	cl, err := h.reg.ClientMeasurements(ctx)
	if err != nil {
		return err
	}
	up, has, err := h.reg.UpgradeTarget(ctx)
	if err != nil {
		return err
	}
	s := &Snapshot{
		DB:         make(map[[32]byte]bool, len(db)),
		Clients:    make(map[[32]byte]bool, len(cl)),
		Upgrade:    up,
		HasUpgrade: has,
		At:         time.Now(),
	}
	for _, m := range db {
		s.DB[m] = true
	}
	for _, m := range cl {
		s.Clients[m] = true
	}
	h.snap.Store(s)
	return nil
}

// Get returns the current snapshot, or nil before the first Refresh.
func (h *Holder) Get() *Snapshot { return h.snap.Load() }

// DBPolicy returns a peer policy accepting only measurements in the
// database list. Used by clients connecting to a database node.
func (h *Holder) DBPolicy() ratls.PeerPolicy {
	return func(m [32]byte) error {
		if h.Get().ContainsDB(m) {
			return nil
		}
		return fmt.Errorf("ratls: peer measurement %x not in contract database list", m)
	}
}

// ClientPolicy returns a peer policy accepting only measurements in
// the client whitelist. Used by database nodes for HTTP clients.
func (h *Holder) ClientPolicy() ratls.PeerPolicy {
	return func(m [32]byte) error {
		if h.Get().ContainsClient(m) {
			return nil
		}
		return fmt.Errorf("ratls: peer measurement %x not in contract client whitelist", m)
	}
}

// NodeRole is the outcome of classifying a database peer.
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

// NodeClassifier classifies a database peer by measurement.
type NodeClassifier struct {
	Own    [32]byte
	Holder *Holder
}

// Classify returns the role for a verified peer measurement.
//
// The upgrade pairing is accepted from both sides. A running node
// accepts the contract's upgrade target so the target can join it
// for full data synchronisation. The upgrade target itself accepts
// the running cluster's measurements (the database list) for the
// same synchronisation: without that direction the target could not
// even dial the cluster to join, nor accept the leader's
// replication connections, because the same policy guards both
// dialing and listening.
func (c *NodeClassifier) Classify(m [32]byte) NodeRole {
	if m == c.Own {
		return RolePeer
	}
	s := c.Holder.Get()
	if s == nil || !s.HasUpgrade {
		return RoleRejected
	}
	if s.Upgrade == m {
		return RoleUpgradeSync
	}
	if s.Upgrade == c.Own && s.ContainsDB(m) {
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
