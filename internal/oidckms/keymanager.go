package oidckms

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"
)

// SigningAlgSource returns the signing algorithm the
// contract's configuration names in the adopted state: the
// value and whether an entry is present. It is the key
// manager's one read of the contract's signing algorithm
// entry (ratls.config.oidcSigningAlg), wired by the host to
// the contract follower's adopted-configuration read.
type SigningAlgSource func(ctx context.Context) (string, bool, error)

// CertVersionSource returns the certificate version the
// contract's certificate-version marker currently carries:
// the value and whether a marker is present. It is read at
// a key's creation only, when the created state binds the
// version beside the key (the rotation ruling, 2027-01-02:
// the leader saves the version marker synchronously at
// every private-key creation). The marker itself, its
// contract entry and the rotation trigger that replaces a
// key on a version mismatch belong to the marker's own
// line; this source is the creation's one read of its
// value, shaped exactly like SigningAlgSource.
type CertVersionSource func(ctx context.Context) (string, bool, error)

// KeyManager drives the signing key's one lifecycle event:
// its creation. The key's life is creation only (user
// ruling, 2026-12-17): the leader generates it once, it is
// stored as the cluster's replicated state, and every node
// signs with it from then on; there is no rotation. Creation
// is leader-initiated, exactly as Raft writes are, and
// signing itself is a local read of that state on every
// node. Nothing here touches a cloud: what a token is spent
// on is the business plugin's own work.
//
// The creation fixes the signing algorithm with the key
// (user rulings, 2026-12-18): the leader creating the key
// reads the algorithm from SigningAlgSource — the contract's
// ratls.config.oidcSigningAlg entry, through the node's
// contract-following channel — or DefaultSigningAlgorithm
// when the contract carries no entry, and the created state
// carries that algorithm from then on. The source is read
// only at that moment: afterwards its value has no effect on
// the standing key, and a difference is logged, not acted on.
type KeyManager struct {
	cfg    *Config
	issuer *Issuer

	// IsLeader reports whether this node currently leads. An
	// error means leadership is unknown, which the manager
	// treats as not leading: creation on unknown leadership is
	// exactly what the leader rule forbids.
	IsLeader func(ctx context.Context) (bool, error)

	// SigningAlgSource is the manager's read of the contract's
	// signing algorithm entry. It is consulted at the key's
	// creation only (and, once a key stands, to log a
	// divergence from the standing key's algorithm). A nil
	// source means no contract channel is wired, and creation
	// uses the default.
	SigningAlgSource SigningAlgSource

	// CertVersionSource is the manager's read of the
	// contract's certificate-version marker. It is consulted
	// at the key's creation only: the value it names is
	// bound into the created state beside the key, and a
	// standing key's version never changes. A nil source, or
	// a marker the source does not name, means the creation
	// binds no version.
	CertVersionSource CertVersionSource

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

// creationAlgorithm resolves the algorithm a creation now
// would use: the contract entry's value when the source
// names one, the default when it does not. A source error is
// the caller's to refuse on: creating under a guessed
// algorithm while the contract's value is unreadable would
// fix the wrong algorithm into the key for its whole life.
func (m *KeyManager) creationAlgorithm(ctx context.Context) (string, error) {
	if m.SigningAlgSource == nil {
		return DefaultSigningAlgorithm, nil
	}
	alg, ok, err := m.SigningAlgSource(ctx)
	if err != nil {
		return "", err
	}
	if !ok {
		return DefaultSigningAlgorithm, nil
	}
	return alg, nil
}

// creationVersion resolves the certificate version a
// creation now would bind: the contract marker's value
// when the source names one, and no version when it does
// not. A source error is the caller's to refuse on, for
// the same reason as the algorithm: a key bound to a
// guessed version while the contract's marker is
// unreadable would misstate what the key was created
// under for the key's whole life.
func (m *KeyManager) creationVersion(ctx context.Context) (string, error) {
	if m.CertVersionSource == nil {
		return "", nil
	}
	v, ok, err := m.CertVersionSource(ctx)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", nil
	}
	return v, nil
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
		alg, err := m.creationAlgorithm(ctx)
		if err != nil {
			return fmt.Errorf("read the contract's signing algorithm entry for the creation: %w", err)
		}
		version, err := m.creationVersion(ctx)
		if err != nil {
			return fmt.Errorf("read the contract's certificate version marker for the creation: %w", err)
		}
		kid, err := m.issuer.CreateKey(ctx, alg, version)
		if err != nil {
			return err
		}
		if version != "" {
			m.logf("oidc-kms: issuer signing key created by the leader under %s, kid %s, certificate version %s; publish the JWKS and discovery document from the publish directory, then register the issuer (see the registration information); the key's certificate signing request stands in the publish directory with them, for the CA that is to certify the key", alg, kid, version)
		} else {
			m.logf("oidc-kms: issuer signing key created by the leader under %s, kid %s; publish the JWKS and discovery document from the publish directory, then register the issuer (see the registration information); the key's certificate signing request stands in the publish directory with them, for the CA that is to certify the key", alg, kid)
		}
		m.changed()
		return nil
	}

	// The key stands. A state created before the
	// certificate signing request existed carries none in
	// its documents; completing it is a creation-class act
	// like the key's own, so it is leader-gated the same
	// way, and once stored the request serves from every
	// surface like a created state's does.
	if !ks.HasCSR {
		if !m.leader(ctx) {
			m.status("waiting: the leader completes the issuer state's certificate signing request")
			return nil
		}
		done, err := m.issuer.CompleteCSR(ctx)
		if err != nil {
			return err
		}
		if done {
			m.logf("oidc-kms: certificate signing request for the standing issuer key (kid %s) completed into the state; it serves from the publish directory and the registration information like the JWKS does", ks.KID)
			m.changed()
		}
		return nil
	}

	// The placed certificate's write-back (user ruling,
	// 2027-01-02): a certificate placed in this node's
	// publish directory stands only locally until it is in
	// the replicated state, and the other nodes would never
	// obtain it, so the node that finds it writes it back
	// into the state through the store's normal write path.
	// The pass is not gated on this node leading: creation's
	// leader gate protects the singularity of the key's
	// creation, while the write-back is one value adopted
	// identically by every writer, and the ruling names the
	// discovering node as the writer. A placed certificate
	// that does not certify the standing key is never
	// written, and the refusal is reported like every
	// waiting state.
	outcome, fp, err := m.issuer.PropagatePlacedCert(ctx)
	if err != nil {
		return err
	}
	switch outcome {
	case PlacedCertWritten:
		m.logf("oidc-kms: the placed issuer certificate (fingerprint %x) is written back into the issuer state; every node serves it from the state from here, and the contract carries its information only", fp)
		m.changed()
	case PlacedCertCandidate:
		m.logf("oidc-kms: the placed issuer certificate (fingerprint %x) is written back into the issuer state as the candidate; the serving certificate stands until the switch", fp)
		m.changed()
	case PlacedCertForeign:
		m.status("the placed issuer certificate (fingerprint %x) does not certify the standing issuer key; it is not written back into the state", fp)
	}

	// The key stands, and its state row's algorithm governs.
	// A contract value that now differs is recorded once per
	// distinct divergence and changes nothing: the algorithm
	// is re-read only when the state row has been cleared and
	// the leader creates a fresh key.
	if m.SigningAlgSource != nil {
		if alg, ok, err := m.SigningAlgSource(ctx); err == nil && ok && alg != ks.Algorithm {
			m.status("the contract's signing algorithm entry now names %s, but the standing issuer key was created under %s and the state row governs; the contract value takes effect only when the state row is cleared and the leader creates a fresh key", alg, ks.Algorithm)
		}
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
