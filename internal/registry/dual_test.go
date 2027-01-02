package registry

import (
	"context"
	"errors"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

// Tests for the multi-endpoint contract read rule (see
// dual.go): the ruled cases at the follower level (an agreeing
// pair reads and stands; a disagreeing pair fails the read
// with an error; one unreachable endpoint of two fails the
// read with an error, no survivor is adopted; two unreachable
// endpoints fail the read), the funnel's own cases (no
// rotation after a disagreement, redraw while a pair can
// still be assembled), the same rule on the serving reads,
// and the endpoint value parsing it stands on.

var dualAddr = common.HexToAddress("0x00000000000000000000000000000000000000d0")

func dualContract() *fakeContract {
	return &fakeContract{chainID: 31337, hasChain: true, version: 1,
		db: [][32]byte{meas(0xd1), meas(0xd2)}}
}

func dualServer(t *testing.T, c *fakeContract) (string, *fakeChain) {
	t.Helper()
	chain := newFakeChain(31337, map[common.Address]*fakeContract{dualAddr: c})
	srv := httptest.NewServer(chain)
	t.Cleanup(srv.Close)
	return srv.URL, chain
}

const deadEndpoint = "http://127.0.0.1:1"

func TestDualAgreeingPairReads(t *testing.T) {
	u1, ch1 := dualServer(t, dualContract())
	u2, ch2 := dualServer(t, dualContract())
	f := NewFollowingRegistry(encodeEndpoints([]string{u1, u2}), 31337, dualAddr)
	ctx := context.Background()
	reg, err := f.ensure(ctx)
	if err != nil {
		t.Fatalf("ensure with an agreeing pair: %v", err)
	}
	if reg == nil {
		t.Fatal("ensure returned no binding")
	}
	cfg, ok := f.Resolved()
	if !ok || cfg.Version != 1 {
		t.Fatalf("resolved = %+v (ok %v), want version 1", cfg, ok)
	}
	nodes, err := f.NodeMeasurements(ctx)
	if err != nil {
		t.Fatalf("NodeMeasurements: %v", err)
	}
	if !slices.Equal(nodes, [][32]byte{meas(0xd1), meas(0xd2)}) {
		t.Fatalf("NodeMeasurements = %x, want the contract list", nodes)
	}
	if ch1.hits.Load() == 0 || ch2.hits.Load() == 0 {
		t.Fatalf("endpoint hits = %d, %d; both endpoints must be read", ch1.hits.Load(), ch2.hits.Load())
	}
}

func TestDualDisagreeingPairErrors(t *testing.T) {
	u1, _ := dualServer(t, dualContract())
	other := dualContract()
	other.db = [][32]byte{meas(0xd3)}
	u2, _ := dualServer(t, other)
	f := NewFollowingRegistry(encodeEndpoints([]string{u1, u2}), 31337, dualAddr)
	_, err := f.ensure(context.Background())
	if err == nil {
		t.Fatal("ensure with a disagreeing pair succeeded; the read must fail")
	}
	if !isDualDisagreement(err) {
		t.Fatalf("ensure error = %v; want the disagreement error", err)
	}
	if _, ok := f.Resolved(); ok {
		t.Fatal("a configuration was adopted from a disagreeing pair")
	}
	if f.LiveResolved() {
		t.Fatal("LiveResolved is set after a disagreeing pair")
	}
}

func TestDualOneUnreachableErrors(t *testing.T) {
	u1, _ := dualServer(t, dualContract())
	f := NewFollowingRegistry(encodeEndpoints([]string{u1, deadEndpoint}), 31337, dualAddr)
	_, err := f.ensure(context.Background())
	if err == nil {
		t.Fatal("ensure with one unreachable endpoint of two succeeded; no survivor may be adopted")
	}
	var ie *dualInsufficientError
	if !errors.As(err, &ie) {
		t.Fatalf("ensure error = %v; want the insufficient-reachable error", err)
	}
	if _, ok := f.Resolved(); ok {
		t.Fatal("a configuration was adopted from a single reachable endpoint of two")
	}
	if f.LiveResolved() {
		t.Fatal("LiveResolved is set after an insufficient-reachable read")
	}
}

func TestDualBothUnreachableErrors(t *testing.T) {
	f := NewFollowingRegistry(encodeEndpoints([]string{deadEndpoint, "http://127.0.0.1:2"}), 31337, dualAddr)
	_, err := f.ensure(context.Background())
	if err == nil {
		t.Fatal("ensure with no reachable endpoint succeeded")
	}
	var ie *dualInsufficientError
	if !errors.As(err, &ie) {
		t.Fatalf("ensure error = %v; want the insufficient-reachable error", err)
	}
	if _, ok := f.Resolved(); ok {
		t.Fatal("a configuration was adopted with no reachable endpoint")
	}
}

func TestDualThreeEndpointsOneDead(t *testing.T) {
	u1, _ := dualServer(t, dualContract())
	u2, _ := dualServer(t, dualContract())
	f := NewFollowingRegistry(encodeEndpoints([]string{u1, deadEndpoint, u2}), 31337, dualAddr)
	if _, err := f.ensure(context.Background()); err != nil {
		t.Fatalf("ensure with three endpoints, one dead: %v", err)
	}
	if cfg, ok := f.Resolved(); !ok || cfg.Version != 1 {
		t.Fatalf("resolved = %+v (ok %v), want version 1", cfg, ok)
	}
}

func TestDualServingReads(t *testing.T) {
	c1, c2 := dualContract(), dualContract()
	hash := [32]byte{0x42}
	key := fakeLoginKey{keyType: "ed25519", kemTypes: []string{"X25519"}}
	c1.loginKeys = map[[32]byte]fakeLoginKey{hash: key}
	c2.loginKeys = map[[32]byte]fakeLoginKey{hash: key}
	u1, _ := dualServer(t, c1)
	u2, _ := dualServer(t, c2)
	f := NewFollowingRegistry(encodeEndpoints([]string{u1, u2}), 31337, dualAddr)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	// The login key read agrees: it answers.
	keyType, _, found, err := f.LoginKey(ctx, hash)
	if err != nil || !found || keyType != "ed25519" {
		t.Fatalf("LoginKey = %q, %v, %v; want ed25519, true, nil", keyType, found, err)
	}
	// One endpoint's login key registration disappears: the
	// pair now disagrees, so the lookup fails with the
	// disagreement error rather than answering from either
	// side.
	delete(c2.loginKeys, hash)
	if _, _, _, err := f.LoginKey(ctx, hash); !isDualDisagreement(err) {
		t.Fatalf("LoginKey error = %v; want the disagreement error", err)
	}
	// The measurement lists diverge after adoption: the paired
	// serving read fails with the disagreement error rather
	// than being answered from the last adopted pair.
	c2.db = [][32]byte{meas(0xd9)}
	if _, _, err := f.ReadSnapshot(ctx); !isDualDisagreement(err) {
		t.Fatalf("ReadSnapshot error = %v; want the disagreement error", err)
	}
}

func TestDualCandidateGate(t *testing.T) {
	c1, c2 := dualContract(), dualContract()
	u1, _ := dualServer(t, c1)
	u2, _ := dualServer(t, c2)
	f := NewFollowingRegistry(encodeEndpoints([]string{u1, u2}), 31337, dualAddr)
	benignProbes(f)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("adopt v1: %v", err)
	}
	for _, c := range []*fakeContract{c1, c2} {
		c.version = 2
	}
	f.mu.Lock()
	f.resolvedAt = time.Time{}
	f.mu.Unlock()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("gated adoption over a pair: %v", err)
	}
	if cfg, ok := f.Resolved(); !ok || cfg.Version != 2 {
		t.Fatalf("resolved = %+v (ok %v), want version 2", cfg, ok)
	}
}

// stubEndpoints are endpoint values for direct dualRead
// tests: dialling them performs no I/O, and the stub read
// functions below never touch a chain.
var stubEndpoints = []string{"http://e0", "http://e1", "http://e2"}

func stubEqual(a, b string) bool { return a == b }

func TestDualReadDisagreementNoRotation(t *testing.T) {
	var calls atomic.Int32
	_, err := dualRead[string](context.Background(), "stub", stubEndpoints, dualAddr,
		func(ctx context.Context, reg *EthRegistry, endpoint string) (string, error) {
			calls.Add(1)
			return endpoint, nil
		},
		dualOptions[string]{equal: stubEqual})
	if !isDualDisagreement(err) {
		t.Fatalf("dualRead error = %v; want the disagreement error", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("read calls = %d; want exactly one pair (2), no rotation after a disagreement", got)
	}
}

func TestDualReadAllSilentInsufficient(t *testing.T) {
	var calls atomic.Int32
	_, err := dualRead[string](context.Background(), "stub", stubEndpoints, dualAddr,
		func(ctx context.Context, reg *EthRegistry, endpoint string) (string, error) {
			calls.Add(1)
			return "", errors.New("connection refused")
		},
		dualOptions[string]{equal: stubEqual})
	var ie *dualInsufficientError
	if !errors.As(err, &ie) {
		t.Fatalf("dualRead error = %v; want the insufficient-reachable error", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("read calls = %d; want 2 (one pair, both dropped, no pair left to draw)", got)
	}
}

func TestDualReadOneSilentOfTwoInsufficient(t *testing.T) {
	var calls atomic.Int32
	_, err := dualRead[string](context.Background(), "stub", stubEndpoints[:2], dualAddr,
		func(ctx context.Context, reg *EthRegistry, endpoint string) (string, error) {
			calls.Add(1)
			if endpoint == stubEndpoints[1] {
				return "", errors.New("connection refused")
			}
			return "state", nil
		},
		dualOptions[string]{equal: stubEqual})
	var ie *dualInsufficientError
	if !errors.As(err, &ie) {
		t.Fatalf("dualRead error = %v; want the insufficient-reachable error", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("read calls = %d; want 2", got)
	}
}

func TestDualReadRedrawAssemblesPair(t *testing.T) {
	res, err := dualRead[string](context.Background(), "stub", stubEndpoints, dualAddr,
		func(ctx context.Context, reg *EthRegistry, endpoint string) (string, error) {
			if endpoint == stubEndpoints[1] {
				return "", errors.New("connection refused")
			}
			return "state", nil
		},
		dualOptions[string]{equal: stubEqual})
	if err != nil {
		t.Fatalf("dualRead: %v", err)
	}
	if res != "state" {
		t.Fatalf("dualRead = %q; want the agreeing pair's result", res)
	}
}

func TestParseEndpoints(t *testing.T) {
	cases := []struct {
		raw  string
		want []string
	}{
		{"", nil},
		{"http://a:8545", []string{"http://a:8545"}},
		{"http://a:8545,http://b:8545", []string{"http://a:8545", "http://b:8545"}},
		{"http://a:8545, http://b:8545", []string{"http://a:8545", "http://b:8545"}},
		{`["http://a:8545","http://b:8545"]`, []string{"http://a:8545", "http://b:8545"}},
		{`[ "http://a:8545" , "http://a:8545" ]`, []string{"http://a:8545"}},
		{`[]`, nil},
	}
	for _, tc := range cases {
		got, err := parseEndpoints(tc.raw)
		if err != nil {
			t.Fatalf("parseEndpoints(%q): %v", tc.raw, err)
		}
		if !slices.Equal(got, tc.want) {
			t.Fatalf("parseEndpoints(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
	if _, err := parseEndpoints(`["http://a"`); err == nil {
		t.Fatal("parseEndpoints accepted a malformed list")
	}
	if got := encodeEndpoints([]string{"http://a:8545"}); got != "http://a:8545" {
		t.Fatalf("encodeEndpoints(single) = %q, want the bare URL", got)
	}
	set := []string{"http://a:8545", "http://b:8545"}
	back, err := parseEndpoints(encodeEndpoints(set))
	if err != nil || !slices.Equal(back, set) {
		t.Fatalf("endpoint set round trip = %v, %v; want %v", back, err, set)
	}
}
