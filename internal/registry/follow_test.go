package registry

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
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
	version   uint64
	db        [][32]byte
	clients   [][32]byte
	upgrade   [32]byte
	hasUp     bool
	successor common.Address
	failLists bool
}

// fakeChain is a minimal JSON-RPC endpoint answering the calls
// EthRegistry makes: eth_chainId and eth_call against a fixed set
// of fake contracts.
type fakeChain struct {
	chainID   uint64
	parsed    abi.ABI
	contracts map[common.Address]*fakeContract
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
				if c.hasChain {
					val = make([]byte, 32)
					binary.BigEndian.PutUint64(val[24:], c.chainID)
				}
			case KeyCollateralURL:
				if c.collat != "" {
					val = []byte(c.collat)
				}
			}
			return m.Outputs.Pack(val)
		case "successor":
			return m.Outputs.Pack(c.successor)
		case "configVersion":
			return m.Outputs.Pack(new(big.Int).SetUint64(c.version))
		case "dbMeasurements":
			if c.failLists {
				return nil, fmt.Errorf("list read failed")
			}
			return m.Outputs.Pack(c.db)
		case "clientMeasurements":
			if c.failLists {
				return nil, fmt.Errorf("list read failed")
			}
			return m.Outputs.Pack(c.clients)
		case "upgradeTarget":
			return m.Outputs.Pack(c.upgrade)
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
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}},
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
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}},
	})
	srv2 := httptest.NewServer(chain2)
	defer srv2.Close()
	f2 := NewFollowingRegistry(srv2.URL, 31337, addrA)
	if _, ok, err := f2.CollateralURL(ctx); err != nil || ok {
		t.Fatalf("CollateralURL without an entry = %v, %v; want false, nil", ok, err)
	}
}

// A -> B -> C, where C is an address with no contract code: the
// walk adopts A, adopts B, stalls at C, and settles on B.
func TestFollowStallSettlesOnLastAdoptedLevel(t *testing.T) {
	chain := newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 2,
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 4,
			db: [][32]byte{meas(0xb1)}, clients: [][32]byte{meas(0xb2)}, successor: addrC},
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
	list, err := f.DBMeasurements(ctx)
	if err != nil {
		t.Fatalf("DBMeasurements: %v", err)
	}
	if len(list) != 1 || list[0] != meas(0xb1) {
		t.Fatalf("DBMeasurements = %v, want B's list", list)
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
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 3, rpc: deadURL,
			db: [][32]byte{meas(0xb1)}, clients: [][32]byte{meas(0xb2)}},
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
			db: [][32]byte{meas(0xb1)}, clients: [][32]byte{meas(0xb2)}}
	}
	srv2 := httptest.NewServer(newFakeChain(31337, map[common.Address]*fakeContract{}))
	defer srv2.Close()
	// Rebuild srv2's chain now that its URL is known.
	srv2.Config.Handler = newFakeChain(31337, map[common.Address]*fakeContract{addrB: bState(srv2.URL)})

	srv1 := httptest.NewServer(newFakeChain(31337, map[common.Address]*fakeContract{
		addrA: {chainID: 31337, hasChain: true, version: 2,
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}, successor: addrB},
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
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 3,
			db: [][32]byte{meas(0xb1)}, clients: [][32]byte{meas(0xb2)}},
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
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 4, failLists: true,
			db: [][32]byte{meas(0xb1)}, clients: [][32]byte{meas(0xb2)}},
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
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	saved := &ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrA, Version: 5,
		DBMeasurements:     []string{FormatMeasurement(meas(0x51))},
		ClientMeasurements: []string{FormatMeasurement(meas(0x52))},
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
	if len(cfg.DBMeasurements) != 1 || cfg.DBMeasurements[0] != FormatMeasurement(meas(0x51)) {
		t.Fatalf("resolved DB list = %v, want the persisted record's list", cfg.DBMeasurements)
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
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	saved := &ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrA, Version: 3,
		DBMeasurements:     []string{FormatMeasurement(meas(0x31))},
		ClientMeasurements: []string{FormatMeasurement(meas(0x32))},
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
	if len(sink.saved.DBMeasurements) != 1 || sink.saved.DBMeasurements[0] != FormatMeasurement(meas(0xa1)) {
		t.Fatalf("sink DB list = %v, want the contract's list", sink.saved.DBMeasurements)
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
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}, successor: addrB},
		addrB: {chainID: 31337, hasChain: true, version: 6,
			db: [][32]byte{meas(0xb1)}, clients: [][32]byte{meas(0xb2)}},
	})
	srv := httptest.NewServer(chain)
	defer srv.Close()

	saved := &ResolvedConfig{
		RPC: srv.URL, ChainID: 31337, Contract: addrA, Version: 5,
		DBMeasurements:     []string{FormatMeasurement(meas(0xa1))},
		ClientMeasurements: []string{FormatMeasurement(meas(0xa2))},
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
			db: [][32]byte{meas(0xa1)}, clients: [][32]byte{meas(0xa2)}},
		addrB: {chainID: 31337, hasChain: true, version: 7,
			db: [][32]byte{meas(0xb1)}, clients: [][32]byte{meas(0xb2)}},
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
		DBMeasurements:     []string{FormatMeasurement(meas(0xb1))},
		ClientMeasurements: []string{FormatMeasurement(meas(0xb2))},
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
	list, err := f.DBMeasurements(ctx)
	if err != nil {
		t.Fatalf("DBMeasurements: %v", err)
	}
	if len(list) != 1 || list[0] != meas(0xb1) {
		t.Fatalf("DBMeasurements = %v, want B's list", list)
	}
}

// The contract cannot be read at all (the RPC endpoint is dead)
// and a persisted record exists: the persisted configuration is
// adopted as the fallback, unchanged.
func TestFollowUnreadableContractFallsBackToPersisted(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	saved := &ResolvedConfig{
		RPC: deadURL, ChainID: 31337, Contract: addrB, Version: 7,
		DBMeasurements:     []string{FormatMeasurement(meas(0x71))},
		ClientMeasurements: []string{FormatMeasurement(meas(0x72))},
	}
	sink := &memSink{saved: saved}
	f := NewFollowingRegistry(deadURL, 31337, addrA)
	f.SetConfigSink(sink)
	ctx := context.Background()
	if _, err := f.ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	cfg, ok := f.Resolved()
	if !ok {
		t.Fatal("no resolved configuration")
	}
	if cfg.Contract != addrB || cfg.Version != 7 {
		t.Fatalf("resolved = %s version %d, want the persisted B version 7", cfg.Contract, cfg.Version)
	}
	if f.maxVersion != 7 {
		t.Fatalf("maxVersion = %d, want 7", f.maxVersion)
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
