package oidckms

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"
)

// KeyManager drives the signing key's one lifecycle event:
// its creation. The key's life is creation only (user
// ruling, 2026-12-17): the leader generates it once, it is
// stored as the cluster's replicated state, and every node
// signs with it from then on; there is no rotation. Creation
// is leader-initiated, exactly as Raft writes are, and
// signing itself is a local read of that state on every
// node. Nothing here touches a cloud: what a token is spent
// on is the business plugin's own work.
type KeyManager struct {
	cfg    *Config
	issuer *Issuer

	// IsLeader reports whether this node currently leads. An
	// error means leadership is unknown, which the manager
	// treats as not leading: creation on unknown leadership is
	// exactly what the leader rule forbids.
	IsLeader func(ctx context.Context) (bool, error)

	Now func() time.Time

	// OnStateChange, when set, is called after a transition
	// changes the issuer state, so the host can re-publish the
	// artifacts and re-print the registration information.
	OnStateChange func()

	// Logf receives the manager's log lines; nil takes the
	// standard logger.
	Logf func(format string, args ...any)

	mu         sync.Mutex
	lastStatus string
}

func NewKeyManager(cfg *Config, issuer *Issuer) *KeyManager {
	return &KeyManager{cfg: cfg, issuer: issuer}
}

func (m *KeyManager) logf(format string, args ...any) {
	if m.Logf != nil {
		m.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

// status logs a waiting state once per distinct state, so a
// node waiting on publication reports what it waits for
// without repeating the line on every pass.
func (m *KeyManager) status(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	m.mu.Lock()
	changed := msg != m.lastStatus
	m.lastStatus = msg
	m.mu.Unlock()
	if changed {
		m.logf("oidc-kms: %s", msg)
	}
}

func (m *KeyManager) leader(ctx context.Context) bool {
	if m.IsLeader == nil {
		m.status("leadership probe is not wired; no key is created")
		return false
	}
	leader, err := m.IsLeader(ctx)
	if err != nil {
		m.status("leadership unknown (%v); no key is created", err)
		return false
	}
	return leader
}

// Step runs one key-lifecycle pass. Waiting states are not
// errors; they are reported through status and the pass
// returns nil.
func (m *KeyManager) Step(ctx context.Context) error {
	ks, err := m.issuer.KeyState(ctx)
	if err != nil {
		return err
	}
	if !ks.Exists {
		if !m.leader(ctx) {
			m.status("waiting: the leader creates the issuer signing key")
			return nil
		}
		kid, err := m.issuer.CreateKey(ctx)
		if err != nil {
			return err
		}
		m.logf("oidc-kms: issuer signing key created by the leader, kid %s; publish the JWKS and discovery document from the publish directory, then register the issuer (see the registration information)", kid)
		m.changed()
		return nil
	}

	return nil
}

func (m *KeyManager) changed() {
	if m.OnStateChange != nil {
		m.OnStateChange()
	}
}

// Run drives Step on a ticker until the context ends.
func (m *KeyManager) Run(ctx context.Context) {
	m.runStep(ctx)
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.runStep(ctx)
		}
	}
}

func (m *KeyManager) runStep(ctx context.Context) {
	if err := m.Step(ctx); err != nil {
		m.status("key lifecycle step failed, will retry: %v", err)
	}
}
