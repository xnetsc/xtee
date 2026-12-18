package appclient_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appclient"
	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

// fpPolicy accepts the software platform's TCB status, so the
// fingerprint tests turn on the fingerprint set alone.
var fpPolicy = &ratls.TCBPolicy{
	AllowedStatuses:   []string{"UpToDate", "SWHardeningNeeded"},
	QEAllowedStatuses: []string{"UpToDate"},
}

// fpFixture is a software attestation authority, its collateral
// endpoint, and the client key material the /auth responses
// issued under it are bound to.
type fpFixture struct {
	auth    *ratls.SoftAuthority
	rootPEM []byte
	collat  string
	kemKey  []byte
}

func newFPFixture(t *testing.T) *fpFixture {
	t.Helper()
	auth, err := ratls.NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	docs, err := auth.Collateral(platformSpec(16), false)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/sgx/certification/v4/tcb", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("SGX-TCB-Info-Issuer-Chain", url.QueryEscape(string(docs.IssuerChainPEM)))
		_, _ = w.Write(docs.TCBInfoJSON)
	})
	mux.HandleFunc("/sgx/certification/v4/qe/identity", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("SGX-QE-Identity-Issuer-Chain", url.QueryEscape(string(docs.IssuerChainPEM)))
		_, _ = w.Write(docs.QEIdentityJSON)
	})
	mux.HandleFunc("/sgx/certification/v4/rootcacrl", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(docs.RootCACRL)
	})
	mux.HandleFunc("/sgx/certification/v4/pckcrl", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(docs.PCKCRL)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &fpFixture{
		auth:    auth,
		rootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: auth.RootCert.Raw}),
		collat:  srv.URL,
		kemKey:  []byte("client encapsulation key for the fingerprint cache tests"),
	}
}

// response issues a host identity whose measurement is set by
// seed and returns its signed /auth response and the
// measurement the response is verified against.
func (f *fpFixture) response(t *testing.T, seed byte) (*appclient.AuthResponse, [32]byte) {
	t.Helper()
	src, err := f.auth.IssueNodeEx([32]byte{seed}, [32]byte{9}, platformSpec(16))
	if err != nil {
		t.Fatal(err)
	}
	id, err := ratls.GenerateIdentity(src, [32]byte{})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := id.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	kemHash := sha256.Sum256(f.kemKey)
	resp := &appclient.AuthResponse{
		SessionID:       "session-1",
		KemCiphertext:   base64.StdEncoding.EncodeToString([]byte("kem ciphertext")),
		ExpiresAt:       4102444800,
		UserID:          "user-1",
		HostCertificate: base64.StdEncoding.EncodeToString(leaf.Raw),
	}
	digest := appgw.AuthResponseDigest(resp.SessionID, resp.KemCiphertext, resp.ExpiresAt, resp.UserID, kemHash[:])
	sig, err := id.PrivateKey.Sign(rand.Reader, digest, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Signature = base64.StdEncoding.EncodeToString(sig)
	return resp, id.Measurement
}

func (f *fpFixture) verify(cache *appclient.FingerprintCache, resp *appclient.AuthResponse) error {
	return cache.Verify(context.Background(), resp, f.rootPEM, f.collat, "user-1", f.kemKey, fpPolicy)
}

// countingRegistry counts the measurement-list reads made
// through it, over a MemoryRegistry the test sets directly.
type countingRegistry struct {
	inner *registry.MemoryRegistry
	reads atomic.Int64
}

func (c *countingRegistry) NodeMeasurements(ctx context.Context) ([][32]byte, error) {
	c.reads.Add(1)
	return c.inner.NodeMeasurements(ctx)
}

func (c *countingRegistry) UpgradeTarget(ctx context.Context) ([32]byte, bool, error) {
	return c.inner.UpgradeTarget(ctx)
}

// fpClock is a manual clock for the cache's expiry decisions.
type fpClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fpClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fpClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newFPSet(m [32]byte) [][32]byte { return [][32]byte{m} }

// TestFingerprintCacheHitSkipsRegistry: verifications inside
// the cache lifetime run against the cached set; the registry
// is read once, for the first verification.
func TestFingerprintCacheHitSkipsRegistry(t *testing.T) {
	fx := newFPFixture(t)
	resp, m := fx.response(t, 1)
	mem := &registry.MemoryRegistry{}
	mem.Set(newFPSet(m), [32]byte{}, false)
	reg := &countingRegistry{inner: mem}
	cache := appclient.NewFingerprintCache(reg)
	cache.TTL = time.Hour

	for i := 0; i < 2; i++ {
		if err := fx.verify(cache, resp); err != nil {
			t.Fatalf("verification %d: %v", i, err)
		}
	}
	if got := reg.reads.Load(); got != 1 {
		t.Fatalf("registry reads = %d, want 1", got)
	}
}

// TestFingerprintCacheExpiryRefetches: once the cached set
// expires, the next verification fetches the set from the
// registry again and runs against the fetched set.
func TestFingerprintCacheExpiryRefetches(t *testing.T) {
	fx := newFPFixture(t)
	resp1, m1 := fx.response(t, 1)
	resp2, m2 := fx.response(t, 2)
	mem := &registry.MemoryRegistry{}
	mem.Set(newFPSet(m1), [32]byte{}, false)
	reg := &countingRegistry{inner: mem}
	clock := &fpClock{t: time.Unix(1700000000, 0)}
	cache := appclient.NewFingerprintCache(reg)
	cache.TTL = time.Minute
	cache.Now = clock.now

	if err := fx.verify(cache, resp1); err != nil {
		t.Fatalf("first verification: %v", err)
	}
	if err := fx.verify(cache, resp1); err != nil {
		t.Fatalf("verification inside the cache lifetime: %v", err)
	}
	if got := reg.reads.Load(); got != 1 {
		t.Fatalf("registry reads before expiry = %d, want 1", got)
	}

	clock.advance(2 * time.Minute)
	mem.Set(newFPSet(m2), [32]byte{}, false)
	if err := fx.verify(cache, resp2); err != nil {
		t.Fatalf("verification after expiry against the updated set: %v", err)
	}
	if got := reg.reads.Load(); got != 2 {
		t.Fatalf("registry reads after expiry = %d, want 2", got)
	}
}

// TestFingerprintCacheMismatchRefreshesAndRetries: the cached
// set is inside its lifetime when the registry's set changes.
// The first verification fails against the cached set, the set
// is fetched, and the retry against the fetched set succeeds.
func TestFingerprintCacheMismatchRefreshesAndRetries(t *testing.T) {
	fx := newFPFixture(t)
	resp1, m1 := fx.response(t, 1)
	resp2, m2 := fx.response(t, 2)
	mem := &registry.MemoryRegistry{}
	mem.Set(newFPSet(m1), [32]byte{}, false)
	reg := &countingRegistry{inner: mem}
	clock := &fpClock{t: time.Unix(1700000000, 0)}
	cache := appclient.NewFingerprintCache(reg)
	cache.TTL = time.Hour
	cache.Now = clock.now

	if err := fx.verify(cache, resp1); err != nil {
		t.Fatalf("first verification: %v", err)
	}
	if got := reg.reads.Load(); got != 1 {
		t.Fatalf("registry reads = %d, want 1", got)
	}

	mem.Set(newFPSet(m2), [32]byte{}, false)
	if err := fx.verify(cache, resp2); err != nil {
		t.Fatalf("verification after refresh and retry: %v", err)
	}
	if got := reg.reads.Load(); got != 2 {
		t.Fatalf("registry reads = %d, want 2", got)
	}

	// The fetched set is the cached set now: the same
	// verification runs without another read.
	if err := fx.verify(cache, resp2); err != nil {
		t.Fatalf("verification against the refreshed cache: %v", err)
	}
	if got := reg.reads.Load(); got != 2 {
		t.Fatalf("registry reads after the retry = %d, want 2", got)
	}
}

// TestFingerprintCacheMismatchRetryStillFails: the presented
// fingerprint is in neither the cached set nor the set the
// refresh fetches. The verification fails after exactly one
// refresh and one retry.
func TestFingerprintCacheMismatchRetryStillFails(t *testing.T) {
	fx := newFPFixture(t)
	resp1, m1 := fx.response(t, 1)
	_, m2 := fx.response(t, 2)
	resp3, _ := fx.response(t, 3)
	mem := &registry.MemoryRegistry{}
	mem.Set(newFPSet(m1), [32]byte{}, false)
	reg := &countingRegistry{inner: mem}
	clock := &fpClock{t: time.Unix(1700000000, 0)}
	cache := appclient.NewFingerprintCache(reg)
	cache.TTL = time.Hour
	cache.Now = clock.now

	if err := fx.verify(cache, resp1); err != nil {
		t.Fatalf("first verification: %v", err)
	}
	mem.Set(newFPSet(m2), [32]byte{}, false)
	err := fx.verify(cache, resp3)
	if err == nil {
		t.Fatal("verification of a fingerprint in no set succeeded")
	}
	if !strings.Contains(err.Error(), "is not in the expected set") {
		t.Fatalf("failure = %v, want the fingerprint mismatch", err)
	}
	if got := reg.reads.Load(); got != 2 {
		t.Fatalf("registry reads = %d, want 2: one refresh, one retry, no more", got)
	}
}
