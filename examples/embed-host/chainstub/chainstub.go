// Package chainstub is the host example's stand-in for the
// chain the login key registrations live on: an HTTP handler
// answering the one JSON-RPC call the framework's registry
// reader makes (eth_call of getLoginKey) from registrations
// the example installed. The framework side of the call — the
// EthRegistry reader, its ABI encoding and decoding — is the
// production code, exercised end to end; only the chain
// itself is stubbed, the same stub boundary the tree's other
// tests draw (everything real, the external root stubbed).
package chainstub

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// Registration is one login key registration, as the registry
// contract holds it: the key type and the session
// key-negotiation types recorded under the public key's
// SHA-256 hash.
type Registration struct {
	KeyType  string
	KemTypes []string
}

// Stub serves the registry contract's getLoginKey over
// JSON-RPC.
type Stub struct {
	mu   sync.Mutex
	keys map[[32]byte]Registration
}

// New returns an empty stub.
func New() *Stub {
	return &Stub{keys: make(map[[32]byte]Registration)}
}

// Register installs the registration for a login public key,
// keyed by the key's SHA-256 hash exactly as the contract
// keys it.
func (s *Stub) Register(pubKey []byte, reg Registration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[sha256.Sum256(pubKey)] = reg
}

var getLoginKeySelector = crypto.Keccak256([]byte("getLoginKey(bytes32)"))[:4]

type rpcRequest struct {
	ID     json.RawMessage   `json:"id"`
	Method string            `json:"method"`
	Params []json.RawMessage `json:"params"`
}

// ServeHTTP answers eth_call for getLoginKey and refuses
// everything else by name.
func (s *Stub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req rpcRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad json-rpc", http.StatusBadRequest)
		return
	}
	answer := func(result any, rpcErr string) {
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if rpcErr != "" {
			resp["error"] = map[string]any{"code": -32000, "message": rpcErr}
		} else {
			resp["result"] = result
		}
		_ = json.NewEncoder(w).Encode(resp)
	}
	if req.Method != "eth_call" {
		answer(nil, fmt.Sprintf("chainstub: method %q is not served", req.Method))
		return
	}
	if len(req.Params) < 1 {
		answer(nil, "chainstub: eth_call without a call object")
		return
	}
	var callObj struct {
		Data  string `json:"data"`
		Input string `json:"input"`
	}
	if err := json.Unmarshal(req.Params[0], &callObj); err != nil {
		answer(nil, "chainstub: bad call object")
		return
	}
	// The RPC client names the call data "input" (older
	// clients used "data"); accept either, as the tree's own
	// fake chain does.
	callData := callObj.Data
	if callData == "" {
		callData = callObj.Input
	}
	data, err := hex.DecodeString(strings.TrimPrefix(callData, "0x"))
	if err != nil || len(data) != 4+32 {
		answer(nil, "chainstub: bad call data")
		return
	}
	for i, b := range getLoginKeySelector {
		if data[i] != b {
			answer(nil, "chainstub: the call is not getLoginKey")
			return
		}
	}
	var hash [32]byte
	copy(hash[:], data[4:36])
	s.mu.Lock()
	reg, found := s.keys[hash]
	s.mu.Unlock()
	keyType := ""
	var kemTypes []string
	if found {
		keyType = reg.KeyType
		kemTypes = reg.KemTypes
	}
	if kemTypes == nil {
		kemTypes = []string{}
	}
	strTy, _ := abi.NewType("string", "", nil)
	strArrTy, _ := abi.NewType("string[]", "", nil)
	args := abi.Arguments{{Type: strTy}, {Type: strArrTy}}
	out, err := args.Pack(keyType, kemTypes)
	if err != nil {
		answer(nil, fmt.Sprintf("chainstub: pack the answer: %v", err))
		return
	}
	answer("0x"+hex.EncodeToString(out), "")
}

// ContractAddress is the registry contract address the
// example names in its configuration: the well-known first
// deployment address of the tree's local chain setups. The
// stub does not check the call's target; the address is part
// of the configuration surface, not of the stub's answers.
var ContractAddress = common.HexToAddress("0x5FbDB2315678afecb367f032d93F642f64180aa3")
