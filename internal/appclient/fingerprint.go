package appclient

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
	"github.com/rqlite/rqlite/v10/releaseproof"
	"github.com/rqlite/rqlite/v10/releaseproof/wire"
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
type FingerprintCache struct {
	// TTL is how long a fetched set stays in use before the
	// next verification fetches it again. Zero selects
	// DefaultFingerprintCacheTTL.
	TTL time.Duration
	// Now supplies the current time for cache expiry. When
	// nil, time.Now is used.
	Now func() time.Time

	// Baseline is the app's independent measurement pin for strict
	// builds. Only this measurement and its direct target are eligible.
	Baseline [32]byte

	snapshot func(context.Context) (*registry.Snapshot, error)
	gate     *releaseproof.Gate
	gateErr  error

	holder *registry.Holder
	mu     sync.Mutex
	loaded bool
	at     time.Time
}

// NewFingerprintCache creates a cache reading the fingerprint
// set from reg, the registry channel to the contract.
func NewFingerprintCache(reg registry.Registry) *FingerprintCache {
	c := &FingerprintCache{holder: registry.NewHolder(reg)}
	if wire.Required() {
		src, ok := reg.(interface {
			releaseproof.Source
			ReleaseSnapshot(context.Context) (*registry.Snapshot, error)
		})
		if !ok {
			c.gateErr = fmt.Errorf("release proofs require a live contract registry")
			return c
		}
		c.snapshot = src.ReleaseSnapshot
		c.gate, c.gateErr = releaseproof.NewGate(wire.Pins(), src)
	}
	return c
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

// current returns the cached set, fetching it from the registry
// first when nothing is cached or the cached set has expired.
func (c *FingerprintCache) current(ctx context.Context) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loaded || c.now().Sub(c.at) >= c.ttl() {
		if err := c.fetchLocked(ctx); err != nil {
			return nil, err
		}
	}
	return c.setLocked(), nil
}

// refresh fetches the set from the registry unconditionally and
// replaces the cached set with it.
func (c *FingerprintCache) refresh(ctx context.Context) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.fetchLocked(ctx); err != nil {
		return nil, err
	}
	return c.setLocked(), nil
}

func (c *FingerprintCache) fetchLocked(ctx context.Context) error {
	if err := c.holder.Refresh(ctx); err != nil {
		return fmt.Errorf("fetch expected measurements from the registry: %w", err)
	}
	c.at = c.now()
	c.loaded = true
	return nil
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
func (c *FingerprintCache) Verify(ctx context.Context, r *AuthResponse, extraRootPEM []byte, collateralURL, wantUserID string, policy *ratls.TCBPolicy) error {
	if c.gateErr != nil {
		return c.gateErr
	}
	if wire.Required() {
		if len(extraRootPEM) != 0 {
			return fmt.Errorf("release verification does not permit additional quote roots")
		}
		// Only the immutable certificate is reusable. Check the live
		// measurement list on every strict login, including removals.
		s, err := c.snapshot(ctx)
		if err != nil {
			return err
		}
		expected, err := s.LoginMeasurements(c.Baseline)
		if err != nil {
			return err
		}
		return r.VerifyRelease(ctx, c.gate, collateralURL, expected, wantUserID, policy)
	}
	expected, err := c.current(ctx)
	if err != nil {
		return err
	}
	err = r.Verify(extraRootPEM, collateralURL, expected, wantUserID, policy)
	var mismatch *fingerprintMismatchError
	if err == nil || !errors.As(err, &mismatch) {
		return err
	}
	expected, err = c.refresh(ctx)
	if err != nil {
		return err
	}
	return r.Verify(extraRootPEM, collateralURL, expected, wantUserID, policy)
}
