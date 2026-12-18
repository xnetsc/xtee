package registry

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// Tests for the validate-before-overwrite gate: once a
// configuration has been adopted from a live read, a newer
// version is adopted only after validateCandidate proves every
// entry it carries usable. A candidate that fails any check is
// not adopted — the evidence in every case is the configuration
// actually in force afterwards (Resolved and the entry
// getters), not the log. The first live adoption is not gated.

var gateAddr = common.HexToAddress("0x00000000000000000000000000000000000000a0")

func gateFollower(t *testing.T, contract *fakeContract) (*FollowingRegistry, *memSink, *httptest.Server) {
	t.Helper()
	chain := newFakeChain(31337, map[common.Address]*fakeContract{gateAddr: contract})
	srv := httptest.NewServer(chain)
	t.Cleanup(srv.Close)
	sink := &memSink{}
	f := NewFollowingRegistry(srv.URL, 31337, gateAddr)
	f.SetConfigSink(sink)
	return f, sink, srv
}

func benignProbes(f *FollowingRegistry) {
	f.probeNTP = func([]string) error { return nil }
	f.probeCollateral = func(context.Context, string) error { return nil }
	f.probePCCS = func(context.Context, string) error { return nil }
}

func mustAdoptV1(t *testing.T, f *FollowingRegistry) {
	t.Helper()
	if _, err := f.ensure(context.Background()); err != nil {
		t.Fatalf("adopt v1: %v", err)
	}
	if cfg, ok := f.Resolved(); !ok || cfg.Version != 1 {
		t.Fatalf("resolved after first ensure = %+v (ok %v), want version 1", cfg, ok)
	}
}

func TestGateRejectsCandidateWithDeadNTPServers(t *testing.T) {
	contract := &fakeContract{chainID: 31337, hasChain: true, version: 1,
		db:     [][32]byte{meas(0xa1)},
		ntpRaw: []byte(`["ntp-good:123"]`)}
	f, sink, _ := gateFollower(t, contract)
	ntpUp := false
	f.probeNTP = func(servers []string) error {
		if ntpUp || slices.Contains(servers, "ntp-good:123") {
			return nil
		}
		return fmt.Errorf("no server answered")
	}
	f.probeCollateral = func(context.Context, string) error { return nil }
	ctx := context.Background()
	mustAdoptV1(t, f)
	// The adopted list is read while the contract stands at v1
	// (the production sequence: the getters run right after the
	// adoption), so it is the configuration in force.
	list, ok, err := f.NTPServers(ctx)
	if err != nil || !ok || !slices.Equal(list, []string{"ntp-good:123"}) {
		t.Fatalf("NTPServers at v1 = %v, %v, %v; want [ntp-good:123], true, nil", list, ok, err)
	}

	var logBuf bytes.Buffer
	oldLogWriter := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(oldLogWriter)

	// v2 names an NTP set in which every server is dead.
	contract.ntpRaw = []byte(`["ntp-dead:123"]`)
	contract.version = 2
	backdate(f)
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure with a rejected candidate: %v", err)
	}
	if cfg, _ := f.Resolved(); cfg.Version != 1 {
		t.Fatalf("resolved version = %d, want 1: the dead-NTP candidate must not be adopted", cfg.Version)
	}
	// The configuration actually in force is still the v1 list.
	list, ok, err = f.NTPServers(ctx)
	if err != nil || !ok || !slices.Equal(list, []string{"ntp-good:123"}) {
		t.Fatalf("NTPServers after rejection = %v, %v, %v; want the v1 list still serving", list, ok, err)
	}
	if sink.saved == nil || sink.saved.Version != 1 {
		t.Fatalf("persisted record = %+v, want version 1", sink.saved)
	}
	out := logBuf.String()
	if !strings.Contains(out, "configuration candidate rejected") || !strings.Contains(out, "NTP server list") ||
		!strings.Contains(out, "stays in force") {
		t.Fatalf("rejection log line missing or does not name the entry: %q", out)
	}

	// The target recovers: the next round meets the same
	// candidate, validates it again under the same rule, and
	// adopts it.
	ntpUp = true
	backdate(f)
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure after recovery: %v", err)
	}
	if cfg, _ := f.Resolved(); cfg.Version != 2 {
		t.Fatalf("resolved version = %d, want 2 after the candidate recovers", cfg.Version)
	}
	list, ok, err = f.NTPServers(ctx)
	if err != nil || !ok || !slices.Equal(list, []string{"ntp-dead:123"}) {
		t.Fatalf("NTPServers after adoption = %v, %v, %v; want the v2 list in force", list, ok, err)
	}
	if sink.saved == nil || sink.saved.Version != 2 {
		t.Fatalf("persisted record = %+v, want version 2", sink.saved)
	}
	// The adoption is logged too, one line, like the rejection.
	if !strings.Contains(logBuf.String(), "configuration candidate adopted") {
		t.Fatalf("adoption log line missing: %q", logBuf.String())
	}
}

func TestGateRejectsCandidateWithDeadDeclaredRPC(t *testing.T) {
	contract := &fakeContract{chainID: 31337, hasChain: true, version: 1,
		db: [][32]byte{meas(0xa1)}}
	f, _, srv := gateFollower(t, contract)
	benignProbes(f)
	mustAdoptV1(t, f)

	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close() // nothing listens there any more

	contract.rpc = deadURL
	contract.version = 2
	backdate(f)
	if _, err := f.ensure(context.Background()); err != nil {
		t.Fatalf("ensure with a dead-RPC candidate: %v", err)
	}
	cfg, _ := f.Resolved()
	if cfg.Version != 1 {
		t.Fatalf("resolved version = %d, want 1: the dead-RPC candidate must not be adopted", cfg.Version)
	}
	if cfg.RPC != srv.URL {
		t.Fatalf("resolved RPC = %q, want the serving endpoint %q still in force", cfg.RPC, srv.URL)
	}
}

func TestGateRejectsCandidateWithNoCodeAtAddress(t *testing.T) {
	contract := &fakeContract{chainID: 31337, hasChain: true, version: 1,
		db: [][32]byte{meas(0xa1)}}
	f, _, _ := gateFollower(t, contract)
	benignProbes(f)
	mustAdoptV1(t, f)

	// The endpoint still answers calls for the candidate, but
	// reports no code at its address: not a contract there.
	contract.noCodeAt = true
	contract.version = 2
	backdate(f)
	if _, err := f.ensure(context.Background()); err != nil {
		t.Fatalf("ensure with a codeless candidate: %v", err)
	}
	if cfg, _ := f.Resolved(); cfg.Version != 1 {
		t.Fatalf("resolved version = %d, want 1: the codeless candidate must not be adopted", cfg.Version)
	}
}

func TestGateRejectsCandidateAbsentOnDeclaredRPC(t *testing.T) {
	contract := &fakeContract{chainID: 31337, hasChain: true, version: 1,
		db: [][32]byte{meas(0xa1)}}
	f, _, _ := gateFollower(t, contract)
	benignProbes(f)
	mustAdoptV1(t, f)

	// A second, live endpoint on the same chain that does not
	// serve the candidate contract at all.
	other := httptest.NewServer(newFakeChain(31337, map[common.Address]*fakeContract{}))
	t.Cleanup(other.Close)
	contract.rpc = other.URL
	contract.version = 2
	backdate(f)
	if _, err := f.ensure(context.Background()); err != nil {
		t.Fatalf("ensure with an absent-contract candidate: %v", err)
	}
	if cfg, _ := f.Resolved(); cfg.Version != 1 {
		t.Fatalf("resolved version = %d, want 1: a candidate whose contract does not answer on its declared endpoint must not be adopted", cfg.Version)
	}
}

func TestGateAdoptsUsableCandidate(t *testing.T) {
	l1 := [][32]byte{meas(0xa1)}
	l2 := [][32]byte{meas(0xa2)}
	contract := &fakeContract{chainID: 31337, hasChain: true, version: 1,
		db:       l1,
		nodesRaw: []byte(nodesListJSON(t, []string{"n1:9641"})),
		ntpRaw:   []byte(`["ntp-a:123"]`),
		tcbRaw:   []byte(`{"allowDebug":true}`),
		collat:   "http://collat-a"}
	f, sink, _ := gateFollower(t, contract)
	benignProbes(f)
	ctx := context.Background()
	mustAdoptV1(t, f)
	if nodes, err := f.Nodes(ctx); err != nil || !slices.Equal(nodes, []string{"n1:9641"}) {
		t.Fatalf("Nodes at v1 = %v, %v; want the v1 entries", nodes, err)
	}

	contract.db = l2
	contract.nodesRaw = []byte(nodesListJSON(t, []string{"n2:9641"}))
	contract.ntpRaw = []byte(`["ntp-b:123"]`)
	contract.tcbRaw = []byte(`{}`)
	contract.collat = "http://collat-b"
	contract.version = 2
	backdate(f)
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure with a usable candidate: %v", err)
	}
	if cfg, _ := f.Resolved(); cfg.Version != 2 {
		t.Fatalf("resolved version = %d, want 2: a fully usable candidate must be adopted", cfg.Version)
	}
	// Every entry in force is the candidate's, served from the
	// adopted snapshot.
	if nodes, err := f.Nodes(ctx); err != nil || !slices.Equal(nodes, []string{"n2:9641"}) {
		t.Fatalf("Nodes after adoption = %v, %v; want the v2 entries", nodes, err)
	}
	if list, ok, err := f.NTPServers(ctx); err != nil || !ok || !slices.Equal(list, []string{"ntp-b:123"}) {
		t.Fatalf("NTPServers after adoption = %v, %v, %v; want the v2 list", list, ok, err)
	}
	if url, ok, err := f.CollateralURL(ctx); err != nil || !ok || url != "http://collat-b" {
		t.Fatalf("CollateralURL after adoption = %q, %v, %v; want the v2 URL", url, ok, err)
	}
	if pol, ok, err := f.TCBPolicy(ctx); err != nil || !ok || pol.AllowDebug {
		t.Fatalf("TCBPolicy after adoption = %+v, %v, %v; want the v2 policy (debug off)", pol, ok, err)
	}
	// The persisted record carries the adopted entries with the
	// rest of the adopted state.
	if sink.saved == nil || sink.saved.Version != 2 || !sink.saved.ItemsRead ||
		!slices.Equal(sink.saved.NTPServers, []string{"ntp-b:123"}) ||
		sink.saved.CollateralURL != "http://collat-b" {
		t.Fatalf("persisted record = %+v, want version 2 with the adopted entries", sink.saved)
	}
}

func TestGateFirstAdoptionIsNotGated(t *testing.T) {
	contract := &fakeContract{chainID: 31337, hasChain: true, version: 1,
		db:     [][32]byte{meas(0xa1)},
		ntpRaw: []byte(`["ntp-dead:123"]`)}
	f, _, _ := gateFollower(t, contract)
	f.probeNTP = func([]string) error { return fmt.Errorf("no server answered") }
	f.probeCollateral = func(context.Context, string) error { return nil }
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("first adoption: %v", err)
	}
	// There is no adopted configuration to protect yet: the
	// first live adoption proceeds even with a dead NTP list.
	// Disciplining the clock against that list is the clock
	// gate's affair, not this gate's.
	cfg, live := f.Resolved()
	if !live || cfg.Version != 1 {
		t.Fatalf("resolved = %+v, live %v; want version 1 adopted live", cfg, live)
	}
	if list, ok, err := f.NTPServers(ctx); err != nil || !ok || !slices.Equal(list, []string{"ntp-dead:123"}) {
		t.Fatalf("NTPServers = %v, %v, %v; want the adopted v1 list", list, ok, err)
	}
}

func TestGateRejectsCandidateWithMalformedNodeList(t *testing.T) {
	l1 := [][32]byte{meas(0xa1)}
	contract := &fakeContract{chainID: 31337, hasChain: true, version: 1,
		db:       l1,
		nodesRaw: []byte(nodesListJSON(t, []string{"n1:9641"}))}
	f, _, _ := gateFollower(t, contract)
	benignProbes(f)
	ctx := context.Background()
	mustAdoptV1(t, f)
	if nodes, err := f.Nodes(ctx); err != nil || !slices.Equal(nodes, []string{"n1:9641"}) {
		t.Fatalf("Nodes at v1 = %v, %v; want the v1 entries", nodes, err)
	}

	// v2's node list has an entry that is not a host:port
	// address: the address-shape check fails, so the
	// candidate is not adopted and the v1 list keeps serving.
	// Peer reachability plays no part here.
	contract.nodesRaw = []byte(`["n2"]`)
	contract.version = 2
	backdate(f)
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure with a malformed-nodes candidate: %v", err)
	}
	if cfg, _ := f.Resolved(); cfg.Version != 1 {
		t.Fatalf("resolved version = %d, want 1: the malformed-nodes candidate must not be adopted", cfg.Version)
	}
	if nodes, err := f.Nodes(ctx); err != nil || !slices.Equal(nodes, []string{"n1:9641"}) {
		t.Fatalf("Nodes after rejection = %v, %v; want the v1 entries still serving", nodes, err)
	}
}

func TestGateRejectsCandidateWithOldShapedNodeList(t *testing.T) {
	contract := &fakeContract{chainID: 31337, hasChain: true, version: 1,
		db:       [][32]byte{meas(0xa1)},
		nodesRaw: []byte(nodesListJSON(t, []string{"n1:9641"}))}
	f, _, _ := gateFollower(t, contract)
	benignProbes(f)
	mustAdoptV1(t, f)
	// The v1 list is read and in force before the candidate
	// appears, as it is in a running node (the list is consumed
	// during startup).
	if nodes, err := f.Nodes(context.Background()); err != nil || !slices.Equal(nodes, []string{"n1:9641"}) {
		t.Fatalf("Nodes at v1 = %v, %v; want the v1 entries", nodes, err)
	}

	// The node list's entries are address strings, nothing
	// else: a candidate still carrying the old object shape
	// (entries with id and raft fields) is not a well-formed
	// list under the current rules, so the gate rejects it and
	// the v1 list keeps serving.
	contract.nodesRaw = []byte(`[{"id":"node-2","raft":"n2:9641"}]`)
	contract.version = 2
	backdate(f)
	if _, err := f.ensure(context.Background()); err != nil {
		t.Fatalf("ensure with an old-shaped candidate: %v", err)
	}
	if cfg, _ := f.Resolved(); cfg.Version != 1 {
		t.Fatalf("resolved version = %d, want 1: the old-shaped candidate must not be adopted", cfg.Version)
	}
	if nodes, err := f.Nodes(context.Background()); err != nil || !slices.Equal(nodes, []string{"n1:9641"}) {
		t.Fatalf("Nodes after rejection = %v, %v; want the v1 entries still serving", nodes, err)
	}
}

func TestGateRejectsCandidateWithDeadCollateralEndpoint(t *testing.T) {
	contract := &fakeContract{chainID: 31337, hasChain: true, version: 1,
		db:     [][32]byte{meas(0xa1)},
		collat: "http://collat-good"}
	f, _, _ := gateFollower(t, contract)
	f.probeNTP = func([]string) error { return nil }
	f.probeCollateral = func(_ context.Context, url string) error {
		if url == "http://collat-dead" {
			return fmt.Errorf("connection refused")
		}
		return nil
	}
	ctx := context.Background()
	mustAdoptV1(t, f)
	if url, ok, err := f.CollateralURL(ctx); err != nil || !ok || url != "http://collat-good" {
		t.Fatalf("CollateralURL at v1 = %q, %v, %v; want the v1 URL", url, ok, err)
	}

	contract.collat = "http://collat-dead"
	contract.version = 2
	backdate(f)
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure with a dead-collateral candidate: %v", err)
	}
	if cfg, _ := f.Resolved(); cfg.Version != 1 {
		t.Fatalf("resolved version = %d, want 1: the dead-collateral candidate must not be adopted", cfg.Version)
	}
	if url, ok, err := f.CollateralURL(ctx); err != nil || !ok || url != "http://collat-good" {
		t.Fatalf("CollateralURL after rejection = %q, %v, %v; want the v1 URL still in force", url, ok, err)
	}
}

// A candidate whose signing algorithm entry is not a
// TLS-standard name — a JOSE name is the realistic operator
// mistake — is malformed configuration and is rejected whole,
// under the validate-before-overwrite rule: the standing
// configuration stays in force (Segment 48).
func TestGateRejectsCandidateWithBadOIDCSigningAlg(t *testing.T) {
	contract := &fakeContract{chainID: 31337, hasChain: true, version: 1,
		db:      [][32]byte{meas(0xa1)},
		oidcAlg: "ecdsa_secp384r1_sha384"}
	f, _, _ := gateFollower(t, contract)
	ctx := context.Background()
	mustAdoptV1(t, f)
	if alg, ok, err := f.OIDCSigningAlg(ctx); err != nil || !ok || alg != "ecdsa_secp384r1_sha384" {
		t.Fatalf("OIDCSigningAlg at v1 = %q, %v, %v; want the v1 value", alg, ok, err)
	}

	contract.oidcAlg = "ES384"
	contract.version = 2
	backdate(f)
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure with a JOSE-named candidate: %v", err)
	}
	if cfg, _ := f.Resolved(); cfg.Version != 1 {
		t.Fatalf("resolved version = %d, want 1: the JOSE-named candidate must not be adopted", cfg.Version)
	}
	if alg, ok, err := f.OIDCSigningAlg(ctx); err != nil || !ok || alg != "ecdsa_secp384r1_sha384" {
		t.Fatalf("OIDCSigningAlg after rejection = %q, %v, %v; want the v1 value still in force", alg, ok, err)
	}
}

func TestGateRejectsCandidateWithDeadPCCSEndpoint(t *testing.T) {
	contract := &fakeContract{chainID: 31337, hasChain: true, version: 1,
		db:   [][32]byte{meas(0xa1)},
		pccs: "http://pccs-good/sgx/certification/v4/"}
	f, _, _ := gateFollower(t, contract)
	f.probeNTP = func([]string) error { return nil }
	f.probePCCS = func(_ context.Context, url string) error {
		if url == "http://pccs-dead/sgx/certification/v4/" {
			return fmt.Errorf("connection refused")
		}
		return nil
	}
	ctx := context.Background()
	mustAdoptV1(t, f)
	if url, ok, err := f.PCCSURL(ctx); err != nil || !ok || url != "http://pccs-good/sgx/certification/v4/" {
		t.Fatalf("PCCSURL at v1 = %q, %v, %v; want the v1 URL", url, ok, err)
	}

	contract.pccs = "http://pccs-dead/sgx/certification/v4/"
	contract.version = 2
	backdate(f)
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure with a dead-PCCS candidate: %v", err)
	}
	if cfg, _ := f.Resolved(); cfg.Version != 1 {
		t.Fatalf("resolved version = %d, want 1: the dead-PCCS candidate must not be adopted", cfg.Version)
	}
	if url, ok, err := f.PCCSURL(ctx); err != nil || !ok || url != "http://pccs-good/sgx/certification/v4/" {
		t.Fatalf("PCCSURL after rejection = %q, %v, %v; want the v1 URL still in force", url, ok, err)
	}
}
