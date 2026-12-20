package registry

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

// fakeContract is the state one fake chain serves for one
// contract address.
type fakeContract struct {
	noCode    bool
	chainID   uint64
	hasChain  bool
	rpc       string
	collat    string
	pccs      string
	oidcAlg   string
	caURL     string
	caHash    string
	version   uint64
	db        [][32]byte
	pairs     map[[32]byte][32]byte
	successor common.Address
	failLists bool
	// failPairs makes the upgradePairs read fail while every
	// other read succeeds.
	failPairs bool
	// chainIDRaw, when set, is served verbatim as the chainId
	// config entry (to construct malformed entries).
	chainIDRaw []byte
	// nodesRaw, when set, is served verbatim as the nodes config
	// entry (to construct malformed entries).
	nodesRaw []byte
	// ntpRaw and tcbRaw, when set, are served verbatim as the
	// NTP server list and TCB policy config entries.
	ntpRaw []byte
	tcbRaw []byte
	// noCodeAt makes eth_getCode report no code for this
	// contract while eth_call still serves its state: an
	// endpoint whose code view disagrees with its call view,
	// to exercise the candidate gate's code check itself.
	noCodeAt bool
	// loginKeys holds the contract's public-key login
	// registrations by public key hash, served by getLoginKey.
	loginKeys map[[32]byte]fakeLoginKey
}

// fakeLoginKey is one login key registration as the contract
// stores it under the key's hash: the key type and the session
// key-negotiation types.
type fakeLoginKey struct {
	keyType  string
	kemTypes []string
}

// fakeChain is a minimal JSON-RPC endpoint answering the calls
// EthRegistry makes: eth_chainId and eth_call against a fixed set
// of fake contracts.
type fakeChain struct {
	chainID   uint64
	parsed    abi.ABI
	contracts map[common.Address]*fakeContract
	// hits counts every JSON-RPC request this endpoint served,
	// so tests can assert which endpoint was dialed.
	hits atomic.Int64
}

func newFakeChain(chainID uint64, contracts map[common.Address]*fakeContract) *fakeChain {
	parsed, err := abi.JSON(strings.NewReader(contractABI))
	if err != nil {
		panic(err)
	}
	return &fakeChain{chainID: chainID, parsed: parsed, contracts: contracts}
}

type rpcRequest struct {
	ID     json.RawMessage   `json:"id"`
	Method string            `json:"method"`
	Params []json.RawMessage `json:"params"`
}

func (fc *fakeChain) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	fc.hits.Add(1)
	var req rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var result any
	var rpcErr string
	switch req.Method {
	case "eth_chainId":
		result = hexutil.EncodeUint64(fc.chainID)
	case "eth_getCode":
		var addr common.Address
		if len(req.Params) == 0 || json.Unmarshal(req.Params[0], &addr) != nil {
			rpcErr = "bad getCode params"
			break
		}
		if c, ok := fc.contracts[addr]; ok && !c.noCode && !c.noCodeAt {
			result = hexutil.Encode([]byte{0x60, 0x00})
		} else {
			result = hexutil.Encode([]byte{})
		}
	case "eth_call":
		var call struct {
			To    common.Address `json:"to"`
			Data  hexutil.Bytes  `json:"data"`
			Input hexutil.Bytes  `json:"input"`
		}
		if len(req.Params) == 0 || json.Unmarshal(req.Params[0], &call) != nil {
			rpcErr = "bad call params"
			break
		}
		if len(call.Data) == 0 {
			call.Data = call.Input
		}
		out, err := fc.call(call.To, call.Data)
		if err != nil {
			rpcErr = err.Error()
		} else {
			result = hexutil.Encode(out)
		}
	default:
		rpcErr = "unsupported method " + req.Method
	}
	resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
	if rpcErr != "" {
		resp["error"] = map[string]any{"code": -32000, "message": rpcErr}
	} else {
		resp["result"] = result
	}
	w.Header().Set("content-type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (fc *fakeChain) call(to common.Address, data []byte) ([]byte, error) {
	c, ok := fc.contracts[to]
	if !ok || c.noCode {
		// eth_call to an address without code succeeds and
		// returns empty output, which the caller cannot unpack.
		return []byte{}, nil
	}
	if len(data) < 4 {
		return nil, fmt.Errorf("short calldata")
	}
	for name, m := range fc.parsed.Methods {
		if len(m.ID) != 4 || string(m.ID) != string(data[:4]) {
			continue
		}
		switch name {
		case "getConfig":
			args, err := m.Inputs.Unpack(data[4:])
			if err != nil {
				return nil, err
			}
			key := args[0].([32]byte)
			var val []byte
			switch key {
			case KeyRPC:
				if c.rpc != "" {
					val = []byte(c.rpc)
				}
			case KeyChainID:
				if c.chainIDRaw != nil {
					val = c.chainIDRaw
				} else if c.hasChain {
					val = make([]byte, 32)
					binary.BigEndian.PutUint64(val[24:], c.chainID)
				}
			case KeyNodes:
				if c.nodesRaw != nil {
					val = c.nodesRaw
				}
			case KeyNTPServers:
				if c.ntpRaw != nil {
					val = c.ntpRaw
				}
			case KeyTCBPolicy:
				if c.tcbRaw != nil {
					val = c.tcbRaw
				}
			case KeyCollateralURL:
				if c.collat != "" {
					val = []byte(c.collat)
				}
			case KeyPCCSURL:
				if c.pccs != "" {
					val = []byte(c.pccs)
				}
			case KeyOIDCSigningAlg:
				if c.oidcAlg != "" {
					val = []byte(c.oidcAlg)
				}
			case KeyCABundleURL:
				if c.caURL != "" {
					val = []byte(c.caURL)
				}
			case KeyCABundleHash:
				if c.caHash != "" {
					val = []byte(c.caHash)
				}
			}
			return m.Outputs.Pack(val)
		case "successor":
			return m.Outputs.Pack(c.successor)
		case "configVersion":
			return m.Outputs.Pack(new(big.Int).SetUint64(c.version))
		case "nodeMeasurements":
			if c.failLists {
				return nil, fmt.Errorf("list read failed")
			}
			return m.Outputs.Pack(c.db)
		case "upgradePairs":
			if c.failPairs {
				return nil, fmt.Errorf("pairs read failed")
			}
			olds := make([][32]byte, 0, len(c.pairs))
			news := make([][32]byte, 0, len(c.pairs))
			for _, old := range sortedPairKeys(c.pairs) {
				olds = append(olds, old)
				news = append(news, c.pairs[old])
			}
			return m.Outputs.Pack(olds, news)
		case "upgradeTargetOf":
			args, err := m.Inputs.Unpack(data[4:])
			if err != nil {
				return nil, err
			}
			return m.Outputs.Pack(c.pairs[args[0].([32]byte)])
		case "getLoginKey":
			args, err := m.Inputs.Unpack(data[4:])
			if err != nil {
				return nil, err
			}
			hash := args[0].([32]byte)
			k, ok := c.loginKeys[hash]
			if !ok {
				return m.Outputs.Pack("", []string{})
			}
			return m.Outputs.Pack(k.keyType, k.kemTypes)
		}
		return nil, fmt.Errorf("unhandled method %s", name)
	}
	return nil, fmt.Errorf("unknown selector")
}

// memSink is an in-memory ConfigSink recording the last saved
// configuration.
type memSink struct {
	saved *ResolvedConfig
	saves int
}

func (s *memSink) Save(_ context.Context, cfg ResolvedConfig) error {
	cp := cfg
	s.saved = &cp
	s.saves++
	return nil
}

func (s *memSink) Load(_ context.Context) (*ResolvedConfig, error) {
	return s.saved, nil
}

func meas(b byte) [32]byte {
	var m [32]byte
	for i := range m {
		m[i] = b
	}
	return m
}

var (
	addrA = common.HexToAddress("0x00000000000000000000000000000000000000a1")
	addrB = common.HexToAddress("0x00000000000000000000000000000000000000b2")
	addrC = common.HexToAddress("0x00000000000000000000000000000000000000c3")
)

// The collateral URL is an ordinary contract configuration entry:
// the follower's getter returns the value the adopted contract
// carries, and reports absence when the contract carries none.
func TestFollowCollateralURL(t *testing.T) {
	ctx := context.Background()

	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 1, collat: "http://127.0.0.1:19001",
			db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	u, ok, err := f.CollateralURL(ctx)
	if err != nil {
		t.Fatalf("CollateralURL: %v", err)
	}
	if !ok || u != "http://127.0.0.1:19001" {
		t.Fatalf("CollateralURL = %q, %v; want the contract value, true", u, ok)
	}

	chain2 := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 1,
			db: [][32]byte{meas(0xa1)}},
	})
	srv2 := httptest.NewServer(chain2)
	defer srv2.Close()
	f2 := NewFollowingRegistry(srv2.URL, 31337, addrA)
	if _, ok, err := f2.CollateralURL(ctx); err != nil || ok {
		t.Fatalf("CollateralURL without an entry = %v, %v; want false, nil", ok, err)
	}
}

// The PCCS URL is an ordinary contract configuration entry,
// separate from the collateral URL: the follower's getter
// returns the value the adopted contract carries, and reports
// absence when the contract carries none.
func TestFollowPCCSURL(t *testing.T) {
	ctx := context.Background()

	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 1, pccs: "http://127.0.0.1:19002/sgx/certification/v4/",
			db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	u, ok, err := f.PCCSURL(ctx)
	if err != nil {
		t.Fatalf("PCCSURL: %v", err)
	}
	if !ok || u != "http://127.0.0.1:19002/sgx/certification/v4/" {
		t.Fatalf("PCCSURL = %q, %v; want the contract value, true", u, ok)
	}

	chain2 := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 1,
			db: [][32]byte{meas(0xa1)}},
	})
	srv2 := httptest.NewServer(chain2)
	defer srv2.Close()
	f2 := NewFollowingRegistry(srv2.URL, 31337, addrA)
	if _, ok, err := f2.PCCSURL(ctx); err != nil || ok {
		t.Fatalf("PCCSURL without an entry = %v, %v; want false, nil", ok, err)
	}
}

// The OIDC signing algorithm is an ordinary contract
// configuration entry under the same rules (Segment 48): the
// follower's getter returns the TLS-standard name the adopted
// contract carries, and reports absence when the contract
// carries none (the consumer then applies its default).
func TestFollowOIDCSigningAlg(t *testing.T) {
	ctx := context.Background()

	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 1, oidcAlg: "ecdsa_secp384r1_sha384",
			db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	a, ok, err := f.OIDCSigningAlg(ctx)
	if err != nil {
		t.Fatalf("OIDCSigningAlg: %v", err)
	}
	if !ok || a != "ecdsa_secp384r1_sha384" {
		t.Fatalf("OIDCSigningAlg = %q, %v; want the contract value, true", a, ok)
	}

	chain2 := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 1,
			db: [][32]byte{meas(0xa1)}},
	})
	srv2 := httptest.NewServer(chain2)
	defer srv2.Close()
	f2 := NewFollowingRegistry(srv2.URL, 31337, addrA)
	if _, ok, err := f2.OIDCSigningAlg(ctx); err != nil || ok {
		t.Fatalf("OIDCSigningAlg without an entry = %v, %v; want false, nil", ok, err)
	}
}

// The CA bundle pair is one configuration item in two
// entries: the getter returns the URL and the hash together
// when the adopted contract carries both, reports absence
// when it carries neither, and names a half-written pair as
// an error rather than adopting either half.
func TestFollowCABundle(t *testing.T) {
	ctx := context.Background()
	const hashHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	wantHash, err := ParseCABundleHash([]byte(hashHex))
	if err != nil {
		t.Fatal(err)
	}

	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 1,
			caURL: "https://ca.example.test/bundle.pem", caHash: hashHex,
			db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	u, h, ok, err := f.CABundle(ctx)
	if err != nil {
		t.Fatalf("CABundle: %v", err)
	}
	if !ok || u != "https://ca.example.test/bundle.pem" || h != wantHash {
		t.Fatalf("CABundle = %q, %x, %v; want the contract pair, true", u, h, ok)
	}

	chain2 := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 1,
			db: [][32]byte{meas(0xa1)}},
	})
	srv2 := httptest.NewServer(chain2)
	defer srv2.Close()
	f2 := NewFollowingRegistry(srv2.URL, 31337, addrA)
	if _, _, ok, err := f2.CABundle(ctx); err != nil || ok {
		t.Fatalf("CABundle without entries = %v, %v; want false, nil", ok, err)
	}

	// A URL with no hash is malformed configuration: the
	// getter must name it, not adopt the URL alone.
	chain3 := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 1,
			caURL: "https://ca.example.test/bundle.pem",
			db:    [][32]byte{meas(0xa1)}},
	})
	srv3 := httptest.NewServer(chain3)
	defer srv3.Close()
	f3 := NewFollowingRegistry(srv3.URL, 31337, addrA)
	if _, _, ok, err := f3.CABundle(ctx); err == nil || ok {
		t.Fatalf("CABundle with a URL only = %v, %v; want false and an error", ok, err)
	}

	// A malformed hash is named by the parser.
	if _, err := ParseCABundleHash([]byte("abcd")); err == nil {
		t.Fatal("ParseCABundleHash accepted a short hash")
	}
	if _, err := ParseCABundleHash([]byte("zz3456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")); err == nil {
		t.Fatal("ParseCABundleHash accepted a non-hex hash")
	}
}

// A re-walk over an unchanged contract state re-adopts the
// level without re-reading its configuration entries, so the
// re-adopted record takes its entries from the record already
// adopted (the same-state carry-over in adoptLevel). Every
// entry the adopted record holds must survive that carry-over:
// a dropped entry reads absent to the getters from then on,
// and the consumer falls back to its bootstrap value. This
// asserts the full entry set — the node list, the NTP servers,
// the TCB policy, the collateral URL, the PCCS URL and the
// OIDC signing algorithm — across repeated resolutions of the
// same state.
func TestFollowSameStateRewalkKeepsAllItems(t *testing.T) {
	ctx := context.Background()
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 7,
			nodesRaw: []byte(`["10.0.0.1:4002","10.0.0.2:4002"]`),
			ntpRaw:   []byte(`["time.example.com","10.0.0.3"]`),
			tcbRaw:   []byte(`{"allowedStatuses":["UpToDate"],"qeAllowedStatuses":["UpToDate"]}`),
			collat:   "http://127.0.0.1:19001",
			pccs:     "http://127.0.0.1:19002/sgx/certification/v4/",
			oidcAlg:  "mldsa65",
			caURL:    "https://ca.example.test/bundle.pem",
			caHash:   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			db:       [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	sink := &memSink{}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	// Complete the adopted record's entries through a getter,
	// then take the record as the reference state.
	if _, _, err := f.PCCSURL(ctx); err != nil {
		t.Fatalf("PCCSURL: %v", err)
	}
	before, ok := f.Resolved()
	if !ok {
		t.Fatal("no resolved configuration")
	}
	if !before.ItemsRead {
		t.Fatalf("adopted record does not carry its entries: %+v", before)
	}
	for _, chk := range []struct {
		name string
		ok   bool
	}{
		{"nodes", len(before.Nodes) == 2},
		{"NTP servers", before.HasNTPServers && len(before.NTPServers) == 2},
		{"TCB policy", before.HasTCBPolicy && before.TCBPolicy != ""},
		{"collateral URL", before.HasCollateralURL && before.CollateralURL == "http://127.0.0.1:19001"},
		{"PCCS URL", before.HasPCCSURL && before.PCCSURL == "http://127.0.0.1:19002/sgx/certification/v4/"},
		{"OIDC signing algorithm", before.HasOIDCSigningAlg && before.OIDCSigningAlg == "mldsa65"},
		{"CA bundle pair", before.HasCABundle && before.CABundleURL == "https://ca.example.test/bundle.pem" && before.CABundleHash == "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
	} {
		if !chk.ok {
			t.Fatalf("adopted record is missing its %s entry: %+v", chk.name, before)
		}
	}

	// Re-walk the unchanged state: the record must come through
	// each pass identical in full, entries included.
	for i := 0; i < 3; i++ {
		if err := f.Resolve(ctx); err != nil {
			t.Fatalf("Resolve (re-walk %d): %v", i, err)
		}
		after, ok := f.Resolved()
		if !ok {
			t.Fatalf("no resolved configuration after re-walk %d", i)
		}
		if !after.sameRecordAs(before) {
			t.Fatalf("record after re-walk %d = %+v, want the adopted record unchanged %+v", i, after, before)
		}
	}

	// The getters still serve the adopted entries, and the
	// persisted record keeps them too.
	u, ok, err := f.PCCSURL(ctx)
	if err != nil || !ok || u != "http://127.0.0.1:19002/sgx/certification/v4/" {
		t.Fatalf("PCCSURL after re-walks = %q, %v, %v; want the contract value, true, nil", u, ok, err)
	}
	cu, ok, err := f.CollateralURL(ctx)
	if err != nil || !ok || cu != "http://127.0.0.1:19001" {
		t.Fatalf("CollateralURL after re-walks = %q, %v, %v; want the contract value, true, nil", cu, ok, err)
	}
	servers, ok, err := f.NTPServers(ctx)
	if err != nil || !ok || len(servers) != 2 {
		t.Fatalf("NTPServers after re-walks = %v, %v, %v; want the contract list, true, nil", servers, ok, err)
	}
	if _, ok, err := f.TCBPolicy(ctx); err != nil || !ok {
		t.Fatalf("TCBPolicy after re-walks = %v, %v; want a policy, true, nil", ok, err)
	}
	nodes, err := f.Nodes(ctx)
	if err != nil || len(nodes) != 2 {
		t.Fatalf("Nodes after re-walks = %v, %v; want the contract list, nil", nodes, err)
	}
	if sink.saved == nil || !sink.saved.sameRecordAs(before) {
		t.Fatalf("persisted record = %+v, want the adopted record unchanged %+v", sink.saved, before)
	}
}

// A -> B -> C, where C is an address with no contract code: the
// walk adopts A, adopts B, stalls at C, and settles on B.
func TestFollowStallSettlesOnLastAdoptedLevel(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 2,
			db: [][32]byte{meas(0xa1)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 4,
			db: [][32]byte{meas(0xb1)}, successor: addrC},
		addrC: {noCode: true},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	sink := &memSink{}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok {
		t.Fatal("no resolved configuration")
	}
	if cfg.Contract != addrB {
		t.Fatalf("resolved contract = %s, want B %s", cfg.Contract, addrB)
	}
	if cfg.Version != 4 {
		t.Fatalf("resolved version = %d, want 4 (B)", cfg.Version)
	}
	if cfg.RPC != srv.URL {
		t.Fatalf("resolved RPC = %q, want %q", cfg.RPC, srv.URL)
	}
	if sink.saved == nil || sink.saved.Contract != addrB || sink.saved.Version != 4 {
		t.Fatalf("sink holds %+v, want B at version 4", sink.saved)
	}
	list, err := f.NodeMeasurements(ctx)
	if err != nil {
		t.Fatalf("NodeMeasurements: %v", err)
	}
	if len(list) != 1 || list[0] != meas(0xb1) {
		t.Fatalf("NodeMeasurements = %v, want B's list", list)
	}
}

// B declares an RPC endpoint that is dead. B's state is read
// through the serving endpoint and B is adopted as read there;
// following the declared endpoint fails and the walk settles on
// B's already-read state.
func TestFollowDeadDeclaredRPCSettlesOnReadState(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 2,
			db: [][32]byte{meas(0xa1)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 3, rpc: deadURL,
			db: [][32]byte{meas(0xb1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	sink := &memSink{}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok {
		t.Fatal("no resolved configuration")
	}
	if cfg.Contract != addrB || cfg.Version != 3 {
		t.Fatalf("resolved = %s version %d, want B version 3", cfg.Contract, cfg.Version)
	}
	if cfg.RPC != srv.URL {
		t.Fatalf("resolved RPC = %q, want the serving endpoint %q (the dead declared endpoint never served the adopted state)", cfg.RPC, srv.URL)
	}
	if sink.saved == nil || sink.saved.Contract != addrB {
		t.Fatalf("sink holds %+v, want B", sink.saved)
	}
}

// B declares a second, live endpoint for the same chain: after
// the re-read through it, the adopted record names the declared
// endpoint.
func TestFollowWorkingDeclaredRPCAdopted(t *testing.T) {
	bState := func(rpc string) *fakeContract {
		return &fakeContract{chainID: 31337, hasChain: true, version: 3, rpc: rpc,
			db: [][32]byte{meas(0xb1)}}
	}
	srv2 := httptest.NewServer(newFakeChain(31337, map[common.Address]*fakeContract{}))
	defer srv2.Close()
	// Rebuild srv2's chain now that its URL is known.
	srv2.Config.Handler = newFakeChain(31337, map[common.Address]*fakeContract{addrB: bState(srv2.URL)})

	srv1 := httptest.NewServer(newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 2,
			db: [][32]byte{meas(0xa1)}, successor: addrB},
		addrB: bState(srv2.URL),
	}))
	defer srv1.Close()

	f := NewFollowingRegistry(srv1.URL, 31337, addrA)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok {
		t.Fatal("no resolved configuration")
	}
	if cfg.Contract != addrB || cfg.Version != 3 {
		t.Fatalf("resolved = %s version %d, want B version 3", cfg.Contract, cfg.Version)
	}
	if cfg.RPC != srv2.URL {
		t.Fatalf("resolved RPC = %q, want the declared endpoint %q", cfg.RPC, srv2.URL)
	}
}

// B's version is below the version already adopted from A: B is
// not adopted, is not persisted, and the walk reports no progress
// past A.
func TestFollowRollbackLevelNotAdopted(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 5,
			db: [][32]byte{meas(0xa1)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 3,
			db: [][32]byte{meas(0xb1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	sink := &memSink{}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok {
		t.Fatal("no resolved configuration")
	}
	if cfg.Contract != addrA || cfg.Version != 5 {
		t.Fatalf("resolved = %s version %d, want A version 5", cfg.Contract, cfg.Version)
	}
	if sink.saved == nil || sink.saved.Contract != addrA || sink.saved.Version != 5 {
		t.Fatalf("sink holds %+v, want A at version 5 only", sink.saved)
	}
	if f.maxVersion != 5 {
		t.Fatalf("maxVersion = %d, want 5 (B must not move it)", f.maxVersion)
	}
}

// B's measurement lists cannot be read: B is not adopted even
// though its version is higher, and the walk settles on A.
func TestFollowUnreadableListsLevelNotAdopted(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 2,
			db: [][32]byte{meas(0xa1)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 4, failLists: true,
			db: [][32]byte{meas(0xb1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	sink := &memSink{}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok {
		t.Fatal("no resolved configuration")
	}
	if cfg.Contract != addrA || cfg.Version != 2 {
		t.Fatalf("resolved = %s version %d, want A version 2 (B was not adopted)", cfg.Contract, cfg.Version)
	}
	if sink.saved == nil || sink.saved.Contract != addrA {
		t.Fatalf("sink holds %+v, want A only", sink.saved)
	}
	if f.maxVersion != 2 {
		t.Fatalf("maxVersion = %d, want 2 (B must not move it)", f.maxVersion)
	}
}

// Restart case A: the persisted record names version 5 of the
// same contract, but the contract now presents version 3. The
// persisted state is the resolved configuration, and the lower
// contract state is never written over the persisted record.
func TestFollowPersistedHigherVersionWins(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 3,
			db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	saved := &ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrA, Version: 5,
		NodeMeasurements: []string{FormatMeasurement(meas(0x51))},
	}
	sink := &memSink{saved: saved}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok {
		t.Fatal("no resolved configuration")
	}
	if cfg.Contract != addrA || cfg.Version != 5 {
		t.Fatalf("resolved = %s version %d, want the persisted A version 5", cfg.Contract, cfg.Version)
	}
	if len(cfg.NodeMeasurements) != 1 || cfg.NodeMeasurements[0] != FormatMeasurement(meas(0x51)) {
		t.Fatalf("resolved DB list = %v, want the persisted record's list", cfg.NodeMeasurements)
	}
	if sink.saved == nil || sink.saved.Version != 5 {
		t.Fatalf("sink holds %+v, want the version 5 record untouched", sink.saved)
	}
	if sink.saves != 0 {
		t.Fatalf("sink Save called %d times, want 0 (the lower contract state must not overwrite the persisted record)", sink.saves)
	}
	if f.maxVersion != 5 {
		t.Fatalf("maxVersion = %d, want 5 (the floor ends at the adopted version)", f.maxVersion)
	}
}

// Restart case B: the persisted record names version 3 and the
// contract presents version 5. The contract side wins and is
// written back over the lower persisted record.
func TestFollowContractHigherVersionOverwrites(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 5,
			db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	saved := &ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrA, Version: 3,
		NodeMeasurements: []string{FormatMeasurement(meas(0x31))},
	}
	sink := &memSink{saved: saved}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok {
		t.Fatal("no resolved configuration")
	}
	if cfg.Contract != addrA || cfg.Version != 5 {
		t.Fatalf("resolved = %s version %d, want A version 5 from the contract", cfg.Contract, cfg.Version)
	}
	if sink.saved == nil || sink.saved.Version != 5 {
		t.Fatalf("sink holds %+v, want the version 5 record written over version 3", sink.saved)
	}
	if len(sink.saved.NodeMeasurements) != 1 || sink.saved.NodeMeasurements[0] != FormatMeasurement(meas(0xa1)) {
		t.Fatalf("sink DB list = %v, want the contract's list", sink.saved.NodeMeasurements)
	}
	if sink.saves != 1 {
		t.Fatalf("sink Save called %d times, want exactly 1", sink.saves)
	}
	if f.maxVersion != 5 {
		t.Fatalf("maxVersion = %d, want 5", f.maxVersion)
	}
}

// Migration with seeded versions: the persisted record is the
// predecessor A at version 5. A has since set its successor
// (A is at version 6); the successor B was deployed seeded at
// A's then-current version 5 and the owner has written its
// configuration (B is at version 6). The follower settles on
// B's version 6 configuration, never on a version below the
// persisted one, and the sink ends holding B's record.
func TestFollowMigrationSeededVersions(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 6,
			db: [][32]byte{meas(0xa1)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 6,
			db: [][32]byte{meas(0xb1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	saved := &ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrA, Version: 5,
		NodeMeasurements: []string{FormatMeasurement(meas(0xa1))},
	}
	sink := &memSink{saved: saved}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok {
		t.Fatal("no resolved configuration")
	}
	if cfg.Contract != addrB || cfg.Version != 6 {
		t.Fatalf("resolved = %s version %d, want successor B version 6", cfg.Contract, cfg.Version)
	}
	if cfg.Version < saved.Version {
		t.Fatalf("resolved version %d is below the persisted version %d", cfg.Version, saved.Version)
	}
	if sink.saved == nil || sink.saved.Contract != addrB || sink.saved.Version != 6 {
		t.Fatalf("sink holds %+v, want B's version 6 record", sink.saved)
	}
	if f.maxVersion != 6 {
		t.Fatalf("maxVersion = %d, want 6", f.maxVersion)
	}
}

// The persisted record is replaced (by a database cluster that
// followed a migration this reader has not seen) with a record
// pointing at a different contract B at a higher version, while
// the contract this reader is pointed at (A, version 5) is still
// perfectly readable. The next resolution must not stop at A:
// it adopts the persisted record and immediately re-resolves
// from B's pointer, ending at B's configuration, without any
// contract-unreadable episode in between.
func TestFollowPersistedRecordRepointsResolution(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 5,
			db: [][32]byte{meas(0xa1)}},
		addrB: {chainID: 31337, hasChain: true, version: 7,
			db: [][32]byte{meas(0xb1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	sink := &memSink{}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure (initial): %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok || cfg.Contract != addrA || cfg.Version != 5 {
		t.Fatalf("initial resolved = %+v, %v; want A version 5", cfg, ok)
	}

	// The database now holds a newer record naming B.
	sink.saved = &ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrB, Version: 7,
		NodeMeasurements: []string{FormatMeasurement(meas(0xb1))},
	}
	// Force the next ensure to re-resolve.
	f.mu.Lock()
	f.resolvedAt = time.Now().Add(-time.Minute)
	f.mu.Unlock()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure (after the record was replaced): %v", err)
	}
	cfg, ok = f.Resolved()
	if !ok {
		t.Fatal("no resolved configuration")
	}
	if cfg.Contract != addrB || cfg.Version != 7 {
		t.Fatalf("resolved = %s version %d, want B version 7 (the persisted record re-points resolution)", cfg.Contract, cfg.Version)
	}
	if f.maxVersion != 7 {
		t.Fatalf("maxVersion = %d, want 7", f.maxVersion)
	}
	list, err := f.NodeMeasurements(ctx)
	if err != nil {
		t.Fatalf("NodeMeasurements: %v", err)
	}
	if len(list) != 1 || list[0] != meas(0xb1) {
		t.Fatalf("NodeMeasurements = %v, want B's list", list)
	}
}

// The contract cannot be read at all (the RPC endpoint is dead)
// and a persisted record exists: the record is NOT adopted. The
// cache never substitutes for a live contract connection — its
// roles are the first-dial pointer and the version comparison
// party after the contract connects. Resolution fails, nothing
// is resolved, and the process-level startup gate exits on this.
func TestFollowUnreadableContractWithCacheNotAdopted(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	saved := &ResolvedConfig{
		RPC: deadURL, ChainID: 31337, Contract: addrB, Version: 7,
		NodeMeasurements: []string{FormatMeasurement(meas(0x71))},
	}
	sink := &memSink{saved: saved}
	f := NewFollowingRegistry(deadURL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err == nil {
		t.Fatal("ensure succeeded with the chain down and only a cache record, want error")
	}
	if _, ok := f.Resolved(); ok {
		t.Fatal("a configuration was resolved from the cache alone, want none")
	}
	if f.LiveResolved() {
		t.Fatal("LiveResolved is true without a live contract read")
	}
	if sink.saves != 0 {
		t.Fatalf("sink Save called %d times, want 0", sink.saves)
	}
}

// The starting contract cannot be read at all and the sink is
// empty: resolution fails, as before.
func TestFollowFirstLevelUnreadable(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrC: {noCode: true},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	f := NewFollowingRegistry(srv.URL, 31337, addrC)
	f.SetConfigSink(&memSink{})
	if _, err := f.ensure(context.Background()); err == nil {
		t.Fatal("ensure succeeded against a codeless contract, want error")
	}
	if _, ok := f.Resolved(); ok {
		t.Fatal("resolved configuration exists after a failed first read")
	}
}

// Equal version, different content: the contract side wins at
// equal version (the comparison is not ">" on the cache side),
// the sink is overwritten with the contract's record, and the
// cache's differing lists are never in effect afterwards.
func TestFollowEqualVersionDifferentContent(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 5,
			db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	saved := &ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrA, Version: 5,
		NodeMeasurements: []string{FormatMeasurement(meas(0x51))},
	}
	sink := &memSink{saved: saved}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok {
		t.Fatal("no resolved configuration")
	}
	if len(cfg.NodeMeasurements) != 1 || cfg.NodeMeasurements[0] != FormatMeasurement(meas(0xa1)) {
		t.Fatalf("resolved DB list = %v, want the contract's list (contract wins at equal version)", cfg.NodeMeasurements)
	}
	if sink.saves != 1 {
		t.Fatalf("sink Save called %d times, want exactly 1 (the winner written back)", sink.saves)
	}
	if sink.saved == nil || len(sink.saved.NodeMeasurements) != 1 || sink.saved.NodeMeasurements[0] != FormatMeasurement(meas(0xa1)) {
		t.Fatalf("sink holds %+v, want the contract's record", sink.saved)
	}
	list, err := f.NodeMeasurements(ctx)
	if err != nil || len(list) != 1 || list[0] != meas(0xa1) {
		t.Fatalf("NodeMeasurements = %v, %v; want the contract's list", list, err)
	}
}

// The cache points at the predecessor A while the manifest names
// the successor B: the first dial is the cache's pointer (A), and
// the walk follows A -> B from there.
func TestFollowCachePointsAtPredecessor(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 4,
			db: [][32]byte{meas(0xa1)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 6,
			db: [][32]byte{meas(0xb1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	saved := &ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrA, Version: 4,
		NodeMeasurements: []string{FormatMeasurement(meas(0xa1))},
	}
	sink := &memSink{saved: saved}
	// The manifest (bootstrap) pointer names B directly.
	f := NewFollowingRegistry(srv.URL, 31337, addrB)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok || cfg.Contract != addrB || cfg.Version != 6 {
		t.Fatalf("resolved = %+v, %v; want B version 6 reached through A", cfg, ok)
	}
	if sink.saved == nil || sink.saved.Contract != addrB || sink.saved.Version != 6 {
		t.Fatalf("sink holds %+v, want B version 6", sink.saved)
	}
}

// The cache points at a contract on a second endpoint, unrelated
// to the manifest pointer: the manifest endpoint receives zero
// requests — while a cache exists it is never dialed, not even as
// a probe.
func TestFollowCachePointsAtUnrelatedContract(t *testing.T) {
	manifestChain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 2,
			db: [][32]byte{meas(0xa1)}},
	})
	srvM := httptest.NewServer(manifestChain)
	defer srvM.Close()
	cacheChain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrB: {chainID: 31337, hasChain: true, version: 3,
			db: [][32]byte{meas(0xb1)}},
	})
	srvC := httptest.NewServer(cacheChain)
	defer srvC.Close()

	saved := &ResolvedConfig{
		RPC: srvC.URL, ChainID: 31337, Contract: addrB, Version: 3,
		NodeMeasurements: []string{FormatMeasurement(meas(0xb1))},
	}
	sink := &memSink{saved: saved}
	f := NewFollowingRegistry(srvM.URL, 31337, addrA)
	f.SetConfigSink(sink)
	if _, err := f.ensure(context.Background()); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok || cfg.Contract != addrB || cfg.Version != 3 {
		t.Fatalf("resolved = %+v, %v; want the cache's contract B version 3", cfg, ok)
	}
	if n := manifestChain.hits.Load(); n != 0 {
		t.Fatalf("manifest endpoint received %d requests, want 0 (a cache exists, so it is never dialed)", n)
	}
	if n := cacheChain.hits.Load(); n == 0 {
		t.Fatal("cache endpoint received no requests, want the first dial to go there")
	}
}

// The manifest RPC endpoint is dead, but a cache exists pointing
// at a live endpoint whose contract declares a second, live RPC:
// the cache pointer is dialed (never the dead manifest pointer),
// and the adopted record names the declared RPC.
func TestFollowDeadManifestRPCDeclaredRPCAdopted(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	declaredChain := newFakeChain(31337, map[common.Address]*fakeContract{})
	srvD := httptest.NewServer(declaredChain)
	defer srvD.Close()
	state := &fakeContract{chainID: 31337, hasChain: true, version: 3, rpc: srvD.URL,
		db: [][32]byte{meas(0xa1)}}
	declaredChain.contracts[addrA] = state
	servingChain := newFakeChain(31337, map[common.Address]*fakeContract{addrA: state})
	srvS := httptest.NewServer(servingChain)
	defer srvS.Close()

	saved := &ResolvedConfig{
		RPC: srvS.URL, ChainID: 31337, Contract: addrA, Version: 3,
		NodeMeasurements: []string{FormatMeasurement(meas(0xa1))},
	}
	sink := &memSink{saved: saved}
	f := NewFollowingRegistry(deadURL, 31337, addrA)
	f.SetConfigSink(sink)
	if _, err := f.ensure(context.Background()); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok {
		t.Fatal("no resolved configuration")
	}
	if cfg.RPC != srvD.URL {
		t.Fatalf("resolved RPC = %q, want the declared endpoint %q", cfg.RPC, srvD.URL)
	}
}

// A -> B -> C with every level live and versions increasing: the
// walk settles on C, and the sink ends holding C's record.
func TestFollowChainABCAllLive(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 2,
			db: [][32]byte{meas(0xa1)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 4,
			db: [][32]byte{meas(0xb1)}, successor: addrC},
		addrC: {chainID: 31337, hasChain: true, version: 6,
			db: [][32]byte{meas(0xc1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	sink := &memSink{}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok || cfg.Contract != addrC || cfg.Version != 6 {
		t.Fatalf("resolved = %+v, %v; want C version 6", cfg, ok)
	}
	if sink.saved == nil || sink.saved.Contract != addrC || sink.saved.Version != 6 {
		t.Fatalf("sink holds %+v, want C version 6", sink.saved)
	}
	list, err := f.NodeMeasurements(ctx)
	if err != nil || len(list) != 1 || list[0] != meas(0xc1) {
		t.Fatalf("NodeMeasurements = %v, %v; want C's list", list, err)
	}
}

// A wrongly-seeded successor: B was deployed below its
// predecessor's final version. With a persisted A record in
// place, B never takes effect: resolution settles on A's current
// state and the sink never holds B's record.
func TestFollowWronglySeededSuccessorStaysIneffective(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 6,
			db: [][32]byte{meas(0xa1)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 3,
			db: [][32]byte{meas(0xb1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	saved := &ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrA, Version: 5,
		NodeMeasurements: []string{FormatMeasurement(meas(0xa1))},
	}
	sink := &memSink{saved: saved}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok || cfg.Contract != addrA || cfg.Version != 6 {
		t.Fatalf("resolved = %+v, %v; want A version 6 (B below the floor stays ineffective)", cfg, ok)
	}
	if sink.saved == nil || sink.saved.Contract != addrA || sink.saved.Version != 6 {
		t.Fatalf("sink holds %+v, want A's version 6 record only", sink.saved)
	}
	if f.maxVersion != 6 {
		t.Fatalf("maxVersion = %d, want 6", f.maxVersion)
	}
}

// Repeated resolutions with no change cause no repeated sink
// writes: the winner is written back only when it differs from
// what is stored.
func TestFollowRepeatedResolutionsNoExtraSaves(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 5,
			db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	sink := &memSink{}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if sink.saves != 1 {
		t.Fatalf("sink Save called %d times after the first resolution, want 1", sink.saves)
	}
	for i := 0; i < 3; i++ {
		f.mu.Lock()
		f.resolvedAt = time.Now().Add(-time.Minute)
		f.mu.Unlock()
		if _, err := f.ensure(ctx); err != nil {
			t.Fatalf("ensure (repeat %d): %v", i, err)
		}
	}
	if sink.saves != 1 {
		t.Fatalf("sink Save called %d times after repeated resolutions, want still 1", sink.saves)
	}
}

// Restart monotonicity across two follower instances over one
// sink: the first resolves version 5; the chain is then replaced
// by a state presenting version 3; the restarted follower still
// resolves version 5 — the adopted version never decreases.
func TestFollowRestartNeverDecreases(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 5,
			db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()
	ctx := context.Background()

	sink := &memSink{}
	f1 := NewFollowingRegistry(srv.URL, 31337, addrA)
	f1.SetConfigSink(sink)
	if _, err := f1.ensure(ctx); err != nil {
		t.Fatalf("ensure (first): %v", err)
	}
	chain.contracts[addrA].version = 3
	f2 := NewFollowingRegistry(srv.URL, 31337, addrA)
	f2.SetConfigSink(sink)
	if _, err := f2.ensure(ctx); err != nil {
		t.Fatalf("ensure (restart): %v", err)
	}
	cfg, ok := f2.Resolved()
	if !ok || cfg.Version != 5 {
		t.Fatalf("resolved after restart = %+v, %v; want version 5 (never decreases)", cfg, ok)
	}
	if sink.saved == nil || sink.saved.Version != 5 {
		t.Fatalf("sink holds %+v, want the version 5 record untouched", sink.saved)
	}
}

// A malformed chainId entry (zero) on a fresh read is a loud
// defect, not a "no chain check" mode: resolution fails and
// nothing is adopted.
func TestFollowZeroChainIDEntryRejected(t *testing.T) {
	raw := make([]byte, 32) // chain id 0
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainIDRaw: raw, version: 1,
			db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	_, err := f.ensure(context.Background())
	if err == nil {
		t.Fatal("ensure succeeded with a zero chainId entry, want error")
	}
	if !strings.Contains(err.Error(), "chain id is 0") {
		t.Fatalf("ensure error = %v, want it to name the zero chain id", err)
	}
	if _, ok := f.Resolved(); ok {
		t.Fatal("a configuration was adopted from a zero-chain-id contract")
	}
}

// A chainId entry that goes malformed (mismatched) after a good
// adoption leaves the previous adopted state in force: the bad
// level is never adopted and no older or partial state takes
// effect through any side path.
func TestFollowMalformedChainIDKeepsPreviousState(t *testing.T) {
	contract := &fakeContract{chainID: 31337, hasChain: true, version: 2,
		db: [][32]byte{meas(0xa1)}}
	chain := newFakeChain(31337, map[common.Address]*fakeContract{addrA: contract})
	srv := httptest.NewServer(chain)
	defer srv.Close()
	ctx := context.Background()

	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure (good): %v", err)
	}
	before, _ := f.Resolved()
	raw := make([]byte, 32)
	binary.BigEndian.PutUint64(raw[24:], 999)
	contract.chainIDRaw = raw
	f.mu.Lock()
	f.resolvedAt = time.Now().Add(-time.Minute)
	f.mu.Unlock()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure (malformed): %v", err)
	}
	after, ok := f.Resolved()
	if !ok || !after.sameRecordAs(before) {
		t.Fatalf("resolved after malformed entry = %+v, want the previous state %+v", after, before)
	}
}

// A malformed nodes entry makes the Nodes getter fail loudly
// rather than serving a partial or stale list as if it were the
// contract's.
func TestFollowMalformedNodesEntryErrors(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 1, nodesRaw: []byte("{not json"),
			db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	if _, err := f.Nodes(context.Background()); err == nil {
		t.Fatal("Nodes succeeded with a malformed nodes entry, want error")
	}
}

// A cache record whose measurement lists do not parse, with its
// chain down, fails loudly naming the malformation; nothing is
// adopted from it.
func TestFollowMalformedSavedListsFailLoudly(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	saved := &ResolvedConfig{
		RPC: deadURL, ChainID: 31337, Contract: addrA, Version: 4,
		NodeMeasurements: []string{"not-a-measurement"},
	}
	f := NewFollowingRegistry(deadURL, 31337, addrA)
	f.SetConfigSink(&memSink{saved: saved})
	_, err := f.ensure(context.Background())
	if err == nil {
		t.Fatal("ensure succeeded with malformed saved lists and the chain down, want error")
	}
	if !strings.Contains(err.Error(), "malformed measurement lists") {
		t.Fatalf("ensure error = %v, want it to name the malformed lists", err)
	}
	if _, ok := f.Resolved(); ok {
		t.Fatal("a configuration was adopted from the malformed cache record")
	}
}

// The same malformed cache record is rescued by a live contract
// read: the contract's higher state is adopted and written back
// over the malformed cache.
func TestFollowMalformedSavedListsRescuedByContract(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 6,
			db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	saved := &ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrA, Version: 4,
		NodeMeasurements: []string{"not-a-measurement"},
	}
	sink := &memSink{saved: saved}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	if _, err := f.ensure(context.Background()); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok || cfg.Version != 6 {
		t.Fatalf("resolved = %+v, %v; want the contract's version 6", cfg, ok)
	}
	if sink.saved == nil || sink.saved.Version != 6 || len(sink.saved.NodeMeasurements) != 1 ||
		sink.saved.NodeMeasurements[0] != FormatMeasurement(meas(0xa1)) {
		t.Fatalf("sink holds %+v, want the contract's record written over the malformed cache", sink.saved)
	}
}

// Boot order, first boot: no cache file exists, so the manifest
// pointer is the first (and only) dial.
func TestBootFirstBootDialsManifest(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 2,
			db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	path := filepath.Join(t.TempDir(), "ratls-config.json")
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(NewFileConfigSink(path))
	if _, err := f.ensure(context.Background()); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if chain.hits.Load() == 0 {
		t.Fatal("manifest endpoint received no requests on first boot")
	}
	cfg, ok := f.Resolved()
	if !ok || cfg.Contract != addrA || cfg.Version != 2 {
		t.Fatalf("resolved = %+v, %v; want A version 2", cfg, ok)
	}
	// The winner was written back into the cache file.
	stored, err := NewFileConfigSink(path).Load(context.Background())
	if err != nil || stored == nil || stored.Version != 2 {
		t.Fatalf("cache file holds %+v, %v; want version 2", stored, err)
	}
}

// Boot order, chain higher: the winner is written back into the
// cache file over the lower stored record.
func TestBootChainHigherOverwritesCacheFile(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 5,
			db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()
	ctx := context.Background()

	path := filepath.Join(t.TempDir(), "ratls-config.json")
	sink := NewFileConfigSink(path)
	if err := sink.Save(ctx, ResolvedConfig{RPC: srv.URL, ChainID: 31337, Contract: addrA, Version: 3}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	stored, err := sink.Load(ctx)
	if err != nil || stored == nil || stored.Version != 5 {
		t.Fatalf("cache file holds %+v, %v; want the version 5 winner", stored, err)
	}
}

// Boot order, cache higher: the cache record is the winner and
// the file is left byte-identical (no write-back of the lower
// contract state, no rewrite of the winner).
func TestBootCacheHigherLeavesFileByteIdentical(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 3,
			db: [][32]byte{meas(0xa1)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()
	ctx := context.Background()

	path := filepath.Join(t.TempDir(), "ratls-config.json")
	sink := NewFileConfigSink(path)
	saved := ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrA, Version: 5,
		NodeMeasurements: []string{FormatMeasurement(meas(0x51))},
	}
	if err := sink.Save(ctx, saved); err != nil {
		t.Fatalf("Save: %v", err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f := NewFollowingRegistry(srv.URL, 31337, addrA)
	f.SetConfigSink(sink)
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok || cfg.Version != 5 {
		t.Fatalf("resolved = %+v, %v; want the cache's version 5", cfg, ok)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("cache file changed:\nbefore: %s\nafter:  %s", before, after)
	}
}

// Boot order, cache present with its chain down at startup:
// resolution fails (the startup gate exits on this) and the
// manifest pointer is NOT tried as a bypass — the live manifest
// endpoint receives zero requests.
func TestBootCacheChainDownManifestNotDialed(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	manifestChain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 2,
			db: [][32]byte{meas(0xa1)}},
	})
	srvM := httptest.NewServer(manifestChain)
	defer srvM.Close()
	ctx := context.Background()

	path := filepath.Join(t.TempDir(), "ratls-config.json")
	sink := NewFileConfigSink(path)
	if err := sink.Save(ctx, ResolvedConfig{RPC: deadURL, ChainID: 31337, Contract: addrB, Version: 7}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	f := NewFollowingRegistry(srvM.URL, 31337, addrA)
	f.SetConfigSink(sink)
	if _, err := f.ensure(ctx); err == nil {
		t.Fatal("ensure succeeded with the cache's chain down, want error (startup exits)")
	}
	if _, ok := f.Resolved(); ok {
		t.Fatal("a configuration was adopted with the cache's chain down")
	}
	if n := manifestChain.hits.Load(); n != 0 {
		t.Fatalf("manifest endpoint received %d requests, want 0 (no bypass around the cache)", n)
	}
}
