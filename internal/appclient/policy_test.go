package appclient_test

import (
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appclient"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

// The policies the sourcing tests run with. baselinePolicy is
// the cloud baseline the standing rule names: UpToDate and
// ConfigurationAndSWHardeningNeeded acceptable, everything
// worse rejected. swPolicy is a deployment policy that also
// accepts the software platform's SWHardeningNeeded status.
// strictPolicy accepts UpToDate only.
var (
	baselinePolicy = ratls.TCBPolicy{
		AllowedStatuses:   []string{"UpToDate", "ConfigurationAndSWHardeningNeeded"},
		QEAllowedStatuses: []string{"UpToDate", "ConfigurationAndSWHardeningNeeded"},
	}
	swPolicy = ratls.TCBPolicy{
		AllowedStatuses:   []string{"UpToDate", "SWHardeningNeeded"},
		QEAllowedStatuses: []string{"UpToDate"},
	}
	strictPolicy = ratls.TCBPolicy{
		AllowedStatuses:   []string{"UpToDate"},
		QEAllowedStatuses: []string{"UpToDate"},
	}
)

// policyFixture is a software attestation authority and its
// collateral endpoint, with the collateral documents built
// from docSpec (and the outOfDate level shape when set), so a
// response issued at a chosen quote spec lands at a chosen TCB
// status.
type policyFixture struct {
	auth    *ratls.SoftAuthority
	rootPEM []byte
	collat  string
	negKey  []byte
}

func newPolicyFixture(t *testing.T, docSpec ratls.SoftSpec, outOfDate bool) *policyFixture {
	t.Helper()
	auth, err := ratls.NewSoftAuthority()
	if err != nil {
		t.Fatal(err)
	}
	docs, err := auth.Collateral(docSpec, outOfDate)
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
	return &policyFixture{
		auth:    auth,
		rootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: auth.RootCert.Raw}),
		collat:  srv.URL,
		negKey:  []byte("negotiation key for the policy source tests"),
	}
}

// response issues an /auth response whose quote is built at
// quoteSpec, and returns it with the measurement it attests.
func (f *policyFixture) response(t *testing.T, quoteSpec ratls.SoftSpec, seed byte) (*appclient.AuthResponse, [32]byte) {
	t.Helper()
	src, err := f.auth.IssueNodeEx([32]byte{seed}, [32]byte{9}, quoteSpec)
	if err != nil {
		t.Fatal(err)
	}
	quote, err := src.GetQuote(sha512.Sum512(f.negKey))
	if err != nil {
		t.Fatal(err)
	}
	resp := &appclient.AuthResponse{
		SessionID:      "session-1",
		NegotiationKey: base64.StdEncoding.EncodeToString(f.negKey),
		ExpiresAt:      4102444800,
		UserID:         "user-1",
		Attestation:    base64.StdEncoding.EncodeToString(quote),
	}
	return resp, [32]byte{seed}
}

func (f *policyFixture) cacheFor(mem *registry.MemoryRegistry) *appclient.FingerprintCache {
	return appclient.NewFingerprintCache(mem)
}

func (f *policyFixture) verify(t *testing.T, cache *appclient.FingerprintCache, resp *appclient.AuthResponse, bootstrap *ratls.TCBPolicy) error {
	t.Helper()
	return cache.Verify(context.Background(), resp, f.rootPEM, f.collat, "user-1", bootstrap)
}

// TestTCBPolicySourceDecisionMatrix runs every DCAP TCB
// status against the policies a deployment sources from the
// contract, fetched through the registry's policy source: a
// status is allowed exactly when the sourced policy lists it,
// for the platform list and the QE list alike. The baseline
// row is the standing rule: the baseline policy (and the
// verifier's own default, which must agree with it) accepts
// UpToDate and ConfigurationAndSWHardeningNeeded and rejects
// everything worse, OutOfDate and Revoked included.
func TestTCBPolicySourceDecisionMatrix(t *testing.T) {
	statuses := []string{
		"UpToDate",
		"ConfigurationNeeded",
		"ConfigurationAndSWHardeningNeeded",
		"SWHardeningNeeded",
		"ConfigurationAndOutOfDate",
		"OutOfDate",
		"Revoked",
	}
	rows := []struct {
		name   string
		policy ratls.TCBPolicy
	}{
		{"baseline", baselinePolicy},
		{"strict", strictPolicy},
		{"deployment listing SWHardeningNeeded and OutOfDate", ratls.TCBPolicy{
			AllowedStatuses:   []string{"UpToDate", "SWHardeningNeeded", "OutOfDate"},
			QEAllowedStatuses: []string{"UpToDate", "OutOfDate"},
		}},
	}
	ctx := context.Background()
	for _, row := range rows {
		mem := &registry.MemoryRegistry{}
		p := row.policy
		mem.SetTCBPolicy(&p)
		var src registry.TCBPolicySource = mem
		got, present, err := src.TCBPolicy(ctx)
		if err != nil || !present {
			t.Fatalf("%s: sourced policy present = %v, err = %v", row.name, present, err)
		}
		for _, s := range statuses {
			if want := contains(row.policy.AllowedStatuses, s); got.Allows(s) != want {
				t.Errorf("%s: Allows(%q) = %v, want %v", row.name, s, got.Allows(s), want)
			}
			if want := contains(row.policy.QEAllowedStatuses, s); got.AllowsQE(s) != want {
				t.Errorf("%s: AllowsQE(%q) = %v, want %v", row.name, s, got.AllowsQE(s), want)
			}
		}
	}

	// The verifier default is the baseline row: the same two
	// statuses, no more.
	def := ratls.DefaultTCBPolicy()
	for _, s := range statuses {
		want := s == "UpToDate" || s == "ConfigurationAndSWHardeningNeeded"
		if def.Allows(s) != want || def.AllowsQE(s) != want {
			t.Errorf("default policy: status %q allowed = %v/%v, want %v", s, def.Allows(s), def.AllowsQE(s), want)
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// TestFingerprintCacheContractPolicyGoverns verifies a host
// whose platform sits at SWHardeningNeeded, a status the
// verifier default rejects, through the fingerprint cache
// under every combination of contract policy and client
// bootstrap policy. The contract policy, once the registry
// carries one, governs: it accepts the host with no bootstrap
// supplied (the sourcing this test adds: before it, no
// appclient path could take the policy from the contract at
// all), and it rejects the same host against a permissive
// bootstrap, so a client-side value cannot drift away from
// the deployment's. With no contract entry, the bootstrap
// governs, and with neither, the default rejects.
func TestFingerprintCacheContractPolicyGoverns(t *testing.T) {
	fx := newPolicyFixture(t, platformSpec(16), false)
	resp, m := fx.response(t, platformSpec(8), 1)
	mem := &registry.MemoryRegistry{}
	mem.Set(newFPSet(m), nil)

	mem.SetTCBPolicy(&swPolicy)
	if err := fx.verify(t, fx.cacheFor(mem), resp, nil); err != nil {
		t.Fatalf("contract policy listing the status, no bootstrap: %v", err)
	}

	mem.SetTCBPolicy(&strictPolicy)
	err := fx.verify(t, fx.cacheFor(mem), resp, &swPolicy)
	if err == nil || !strings.Contains(err.Error(), "SWHardeningNeeded") {
		t.Fatalf("strict contract policy against a permissive bootstrap: got %v, want the SWHardeningNeeded rejection", err)
	}

	mem.SetTCBPolicy(nil)
	if err := fx.verify(t, fx.cacheFor(mem), resp, &swPolicy); err != nil {
		t.Fatalf("no contract entry, permissive bootstrap: %v", err)
	}

	err = fx.verify(t, fx.cacheFor(mem), resp, nil)
	if err == nil || !strings.Contains(err.Error(), "SWHardeningNeeded") {
		t.Fatalf("no contract entry, no bootstrap: got %v, want the SWHardeningNeeded rejection", err)
	}
}

// TestFingerprintCachePolicyRefreshFollowsContract: a policy
// change in the contract takes over the client's judgements
// when the cache next fetches, on the same expiry cadence as
// the fingerprint set.
func TestFingerprintCachePolicyRefreshFollowsContract(t *testing.T) {
	fx := newPolicyFixture(t, platformSpec(16), false)
	resp, m := fx.response(t, platformSpec(8), 1)
	mem := &registry.MemoryRegistry{}
	mem.Set(newFPSet(m), nil)
	mem.SetTCBPolicy(&swPolicy)
	clock := &fpClock{t: time.Unix(1700000000, 0)}
	cache := fx.cacheFor(mem)
	cache.TTL = time.Minute
	cache.Now = clock.now

	if err := fx.verify(t, cache, resp, nil); err != nil {
		t.Fatalf("first verification under the permissive contract policy: %v", err)
	}
	mem.SetTCBPolicy(&strictPolicy)
	if err := fx.verify(t, cache, resp, nil); err != nil {
		t.Fatalf("verification inside the cache lifetime still runs under the fetched policy: %v", err)
	}
	clock.advance(2 * time.Minute)
	err := fx.verify(t, cache, resp, nil)
	if err == nil || !strings.Contains(err.Error(), "SWHardeningNeeded") {
		t.Fatalf("verification after expiry under the changed contract policy: got %v, want the SWHardeningNeeded rejection", err)
	}
}

// TestFingerprintCacheBaselinePolicyStatuses: under the
// baseline contract policy, an up-to-date host verifies and an
// out-of-date host is rejected: the baseline accepts the
// cloud floor and nothing worse.
func TestFingerprintCacheBaselinePolicyStatuses(t *testing.T) {
	mem := &registry.MemoryRegistry{}
	mem.SetTCBPolicy(&baselinePolicy)

	up := newPolicyFixture(t, platformSpec(16), false)
	respUp, mUp := up.response(t, platformSpec(16), 1)
	mem.Set(newFPSet(mUp), nil)
	if err := up.verify(t, up.cacheFor(mem), respUp, nil); err != nil {
		t.Fatalf("up-to-date host under the baseline policy: %v", err)
	}

	ood := newPolicyFixture(t, platformSpec(16), true)
	respOOD, mOOD := ood.response(t, platformSpec(16), 2)
	mem.Set(newFPSet(mOOD), nil)
	err := ood.verify(t, ood.cacheFor(mem), respOOD, nil)
	if err == nil || !strings.Contains(err.Error(), "OutOfDate") {
		t.Fatalf("out-of-date host under the baseline policy: got %v, want the OutOfDate rejection", err)
	}
}

// brokenPolicyRegistry is a registry whose policy source
// fails, as a contract read of a malformed policy entry does.
type brokenPolicyRegistry struct {
	inner *registry.MemoryRegistry
}

func (b *brokenPolicyRegistry) NodeMeasurements(ctx context.Context) ([][32]byte, error) {
	return b.inner.NodeMeasurements(ctx)
}

func (b *brokenPolicyRegistry) UpgradePairs(ctx context.Context) (map[[32]byte][32]byte, error) {
	return b.inner.UpgradePairs(ctx)
}

func (b *brokenPolicyRegistry) TCBPolicy(context.Context) (ratls.TCBPolicy, bool, error) {
	return ratls.TCBPolicy{}, false, errors.New("contract policy entry is malformed")
}

// TestFingerprintCachePolicySourceErrorFailsClosed: when the
// contract's policy cannot be read, verification through the
// cache fails with that error. It never falls back to the
// bootstrap or the default: a deployment whose policy is
// unreadable is a deployment whose policy is unknown.
func TestFingerprintCachePolicySourceErrorFailsClosed(t *testing.T) {
	fx := newPolicyFixture(t, platformSpec(16), false)
	resp, m := fx.response(t, platformSpec(16), 1)
	mem := &registry.MemoryRegistry{}
	mem.Set(newFPSet(m), nil)
	cache := appclient.NewFingerprintCache(&brokenPolicyRegistry{inner: mem})
	err := fx.verify(t, cache, resp, &swPolicy)
	if err == nil || !strings.Contains(err.Error(), "fetch TCB policy") {
		t.Fatalf("got %v, want the policy fetch failure", err)
	}
}
