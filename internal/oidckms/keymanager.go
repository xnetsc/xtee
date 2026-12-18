package oidckms

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// KeyManager drives the signing key's lifecycle: its first
// creation and its rotations. This is the host's whole ongoing
// part in the feature, because the key is the host's to keep:
// creations are leader-initiated (user ruling, 2026-12-17),
// the state is the cluster's replicated state, and signing
// itself is a local read of that state on every node. Nothing
// here touches a cloud: what a token is spent on is the
// business plugin's own work.
type KeyManager struct {
	cfg    *Config
	issuer *Issuer

	// IsLeader reports whether this node currently leads. An
	// error means leadership is unknown, which the manager
	// treats as not leading: creation on unknown leadership is
	// exactly what the leader rule forbids.
	IsLeader func(ctx context.Context) (bool, error)

	// HTTP is used for the outbound publication check (fetching
	// the JWKS from the issuer address, where the deployment
	// published it). Nil takes a default.
	HTTP *http.Client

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
		kid, err := m.issuer.CreateInitialKey(ctx)
		if err != nil {
			return err
		}
		m.logf("oidc-kms: issuer signing key created by the leader, kid %s; publish the JWKS and discovery document from the publish directory, then register the issuer (see the registration information)", kid)
		m.changed()
		return nil
	}

	// Rotation: begin, when directed and none is in flight.
	pending, err := m.issuer.PendingKID(ctx)
	if err != nil {
		return err
	}
	if pending == "" && m.cfg.RotateKey {
		if !m.leader(ctx) {
			m.status("waiting: the leader begins the directed key rotation")
			return nil
		}
		kid, err := m.issuer.BeginRotation(ctx)
		if err != nil {
			return err
		}
		pending = kid
		m.logf("oidc-kms: key rotation begun by the leader: new key %s is published in the JWKS but does not sign yet; re-place the JWKS document at the issuer address so the node can verify it live", kid)
		m.changed()
	}

	// Rotation: activate only once the pending key is verified
	// live in the JWKS the issuer address serves.
	if pending != "" {
		if !m.leader(ctx) {
			m.status("waiting: the leader activates the rotated key once it is live in the published JWKS")
			return nil
		}
		live, err := m.publishedKIDs(ctx)
		if err != nil {
			m.status("waiting: the published JWKS cannot be fetched from the issuer address yet (%v); the rotated key does not sign until it is live there", err)
			return nil
		}
		if !live[pending] {
			m.status("waiting: key %s is not in the JWKS served at the issuer address yet; re-place the JWKS document from the publish directory, unchanged", pending)
			return nil
		}
		kid, err := m.issuer.ActivatePending(ctx)
		if err != nil {
			return err
		}
		m.logf("oidc-kms: key rotation activated: the node now signs with key %s; the previous key stays in the JWKS until its tokens have expired", kid)
		m.changed()
		return nil
	}

	// Rotation: retire keys whose tokens have all expired.
	if m.leader(ctx) {
		retired, err := m.issuer.RetireDueKeys(ctx)
		if err != nil {
			return err
		}
		if len(retired) > 0 {
			m.logf("oidc-kms: retired signing key(s) %s; re-place the JWKS document at the issuer address", strings.Join(retired, ", "))
			m.changed()
		}
	}
	return nil
}

func (m *KeyManager) changed() {
	if m.OnStateChange != nil {
		m.OnStateChange()
	}
}

// publishedKIDs fetches the discovery document and the JWKS
// from the issuer address — from the static hosting the
// deployment published them to, never from a node — and
// returns the set of kids the JWKS carries. It also checks the
// discovery document names this issuer and points at that
// JWKS: activation keys on the publication being the node's
// own documents, whole.
func (m *KeyManager) publishedKIDs(ctx context.Context) (map[string]bool, error) {
	httpc := m.HTTP
	if httpc == nil {
		httpc = &http.Client{Timeout: 15 * time.Second}
	}
	get := func(url string) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		resp, err := httpc.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
		}
		return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	}
	discBody, err := get(m.cfg.IssuerURL + discoverySuffix)
	if err != nil {
		return nil, err
	}
	var disc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(discBody, &disc); err != nil {
		return nil, fmt.Errorf("decode the published discovery document: %w", err)
	}
	if disc.Issuer != m.cfg.IssuerURL {
		return nil, fmt.Errorf("the published discovery document names issuer %q, not %q; what is published at the issuer address is not this node's document", disc.Issuer, m.cfg.IssuerURL)
	}
	if disc.JWKSURI != m.cfg.IssuerURL+jwksSuffix {
		return nil, fmt.Errorf("the published discovery document points at JWKS %q, not %q", disc.JWKSURI, m.cfg.IssuerURL+jwksSuffix)
	}
	jwksBody, err := get(disc.JWKSURI)
	if err != nil {
		return nil, err
	}
	var jwks struct {
		Keys []struct {
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(jwksBody, &jwks); err != nil {
		return nil, fmt.Errorf("decode the published JWKS: %w", err)
	}
	out := map[string]bool{}
	for _, k := range jwks.Keys {
		out[k.Kid] = true
	}
	return out, nil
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
