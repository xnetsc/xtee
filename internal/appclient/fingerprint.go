package appclient

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

// DefaultFingerprintCacheTTL is the lifetime of a cached code
// fingerprint set when FingerprintCache.TTL is not set: a set
// fetched from the registry is used for this long before the
// next verification fetches it again.
const DefaultFingerprintCacheTTL = 24 * time.Hour

// fingerprintMismatchError is the failure AuthResponse.Verify
// reports when the attested quote's measurement is not in the
// expected set. FingerprintCache matches on it to decide that a
// verification is retried against a freshly fetched set.
type fingerprintMismatchError struct {
	m [32]byte
}

func (e *fingerprintMismatchError) Error() string {
	return fmt.Sprintf("host measurement %s is not in the expected set", registry.FormatMeasurement(e.m))
}

// FingerprintCache is a client-side cache of the expected code
// fingerprint set: the registry contract's node measurement
// list, read through a registry.Registry and held in a
// registry.Holder. Verification through the cache runs against
// the cached set. The set is fetched again when it expires, and
// once more when a verification fails against it.
//
// The same fetch also reads the deployment's TCB policy when
// the registry is a registry.TCBPolicySource (the production
// contract registry is): the contract's
// ratls.config.tcbPolicy entry, the same policy source the
// deployment's nodes follow. A verification through the cache
// is judged against that policy once one has been fetched; see
// Verify for the resolution order.
type FingerprintCache struct {
	// TTL is how long a fetched set stays in use before the
	// next verification fetches it again. Zero selects
	// DefaultFingerprintCacheTTL.
	TTL time.Duration
	// Now supplies the current time for cache expiry. When
	// nil, time.Now is used.
	Now func() time.Time

	reg    registry.Registry
	holder *registry.Holder
	mu     sync.Mutex
	loaded bool
	at     time.Time
	// policy is the TCB policy the latest fetch read from the
	// registry, or nil when the registry is not a policy
	// source or its source carries no policy entry.
	policy *ratls.TCBPolicy
}

// NewFingerprintCache creates a cache reading the fingerprint
// set from reg, the registry channel to the contract.
func NewFingerprintCache(reg registry.Registry) *FingerprintCache {
	return &FingerprintCache{reg: reg, holder: registry.NewHolder(reg)}
}

func (c *FingerprintCache) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *FingerprintCache) ttl() time.Duration {
	if c.TTL > 0 {
		return c.TTL
	}
	return DefaultFingerprintCacheTTL
}

// current returns the cached set and the TCB policy in force,
// fetching both from the registry first when nothing is cached
// or the cached state has expired.
func (c *FingerprintCache) current(ctx context.Context) ([]string, *ratls.TCBPolicy, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loaded || c.now().Sub(c.at) >= c.ttl() {
		if err := c.fetchLocked(ctx); err != nil {
			return nil, nil, err
		}
	}
	return c.setLocked(), c.policy, nil
}

// refresh fetches the set and the policy from the registry
// unconditionally and replaces the cached state with them.
func (c *FingerprintCache) refresh(ctx context.Context) ([]string, *ratls.TCBPolicy, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.fetchLocked(ctx); err != nil {
		return nil, nil, err
	}
	return c.setLocked(), c.policy, nil
}

func (c *FingerprintCache) fetchLocked(ctx context.Context) error {
	if err := c.holder.Refresh(ctx); err != nil {
		return fmt.Errorf("fetch expected measurements from the registry: %w", err)
	}
	c.policy = nil
	if src, ok := c.reg.(registry.TCBPolicySource); ok {
		p, present, err := src.TCBPolicy(ctx)
		if err != nil {
			return fmt.Errorf("fetch TCB policy from the registry: %w", err)
		}
		if present {
			c.policy = &p
		}
	}
	c.at = c.now()
	c.loaded = true
	return nil
}

// effectivePolicy resolves the TCB policy a verification is
// judged against, in the same order the deployment's nodes
// resolve theirs: the contract's policy entry, once fetched,
// governs; the caller-supplied policy is the client's
// bootstrap value and governs only while the contract carries
// no entry; with neither, the result is nil and the verifier's
// own default applies.
func effectivePolicy(contract, bootstrap *ratls.TCBPolicy) *ratls.TCBPolicy {
	if contract != nil {
		return contract
	}
	return bootstrap
}

func (c *FingerprintCache) setLocked() []string {
	snap := c.holder.Get()
	out := make([]string, 0, len(snap.Nodes))
	for m := range snap.Nodes {
		out = append(out, registry.FormatMeasurement(m))
	}
	return out
}

// Verify verifies an /auth response like AuthResponse.Verify,
// taking the expected fingerprint set from the cache. When the
// response's fingerprint is not in the cached set, the set is
// fetched from the registry once and the verification is tried
// once more against the fetched set; the result of that second
// verification is the result. Any other verification failure is
// returned as it stands.
//
// The policy argument is the client's bootstrap TCB policy
// (the client's own configured value, for example from its
// environment). The policy in force is resolved by
// effectivePolicy: a policy fetched from the contract governs
// over the bootstrap value, so the client is judged against
// the deployment's policy exactly as the deployment's nodes
// are.
func (c *FingerprintCache) Verify(ctx context.Context, r *AuthResponse, extraRootPEM []byte, collateralURL, wantUserID string, policy *ratls.TCBPolicy) error {
	expected, contractPolicy, err := c.current(ctx)
	if err != nil {
		return err
	}
	err = r.Verify(extraRootPEM, collateralURL, expected, wantUserID, effectivePolicy(contractPolicy, policy))
	var mismatch *fingerprintMismatchError
	if err == nil || !errors.As(err, &mismatch) {
		return err
	}
	expected, contractPolicy, err = c.refresh(ctx)
	if err != nil {
		return err
	}
	return r.Verify(extraRootPEM, collateralURL, expected, wantUserID, effectivePolicy(contractPolicy, policy))
}
