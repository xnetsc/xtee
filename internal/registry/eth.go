package registry

import (
	"context"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethclient"

	"github.com/rqlite/rqlite/v10/internal/ratls"
)

// contractABI is the read surface of MeasurementRegistry used
// by this package. It must match contracts/MeasurementRegistry.sol.
const contractABI = `[
  {"type":"function","name":"nodeMeasurements","stateMutability":"view","inputs":[],"outputs":[{"type":"bytes32[]"}]},
  {"type":"function","name":"upgradePairs","stateMutability":"view","inputs":[],"outputs":[{"name":"olds","type":"bytes32[]"},{"name":"news","type":"bytes32[]"}]},
  {"type":"function","name":"upgradeTargetOf","stateMutability":"view","inputs":[{"name":"oldM","type":"bytes32"}],"outputs":[{"type":"bytes32"}]},
  {"type":"function","name":"successor","stateMutability":"view","inputs":[],"outputs":[{"type":"address"}]},
  {"type":"function","name":"getConfig","stateMutability":"view","inputs":[{"name":"key","type":"bytes32"}],"outputs":[{"type":"bytes"}]},
  {"type":"function","name":"configVersion","stateMutability":"view","inputs":[],"outputs":[{"type":"uint256"}]},
  {"type":"function","name":"getLoginKey","stateMutability":"view","inputs":[{"name":"pubKeyHash","type":"bytes32"}],"outputs":[{"name":"keyType","type":"string"},{"name":"kemTypes","type":"string[]"}]},
  {"type":"function","name":"auditors","stateMutability":"view","inputs":[{"name":"offset","type":"uint256"},{"name":"limit","type":"uint256"}],"outputs":[{"name":"page","type":"address[]"},{"name":"total","type":"uint256"}]},
  {"type":"function","name":"auditorInfo","stateMutability":"view","inputs":[{"name":"auditor","type":"address"}],"outputs":[{"name":"registered","type":"bool"},{"name":"active","type":"bool"},{"name":"name","type":"string"},{"name":"description","type":"string"},{"name":"website","type":"string"},{"name":"contact","type":"string"},{"name":"joinedBlock","type":"uint256"},{"name":"joinedAt","type":"uint256"}]},
  {"type":"function","name":"deprecations","stateMutability":"view","inputs":[{"name":"offset","type":"uint256"},{"name":"limit","type":"uint256"}],"outputs":[{"name":"page","type":"tuple[]","components":[{"name":"auditor","type":"address"},{"name":"blockNumber","type":"uint256"},{"name":"blockTime","type":"uint256"},{"name":"reason","type":"string"}]},{"name":"total","type":"uint256"}]},
  {"type":"function","name":"joinHistory","stateMutability":"view","inputs":[{"name":"offset","type":"uint256"},{"name":"limit","type":"uint256"}],"outputs":[{"name":"page","type":"tuple[]","components":[{"name":"auditor","type":"address"},{"name":"blockNumber","type":"uint256"},{"name":"blockTime","type":"uint256"}]},{"name":"total","type":"uint256"}]},
  {"type":"function","name":"auditReports","stateMutability":"view","inputs":[{"name":"measurement","type":"bytes32"},{"name":"offset","type":"uint256"},{"name":"limit","type":"uint256"}],"outputs":[{"name":"page","type":"tuple[]","components":[{"name":"auditor","type":"address"},{"name":"measurement","type":"bytes32"},{"name":"reportUrl","type":"string"},{"name":"reportHash","type":"bytes32"},{"name":"blockNumber","type":"uint256"},{"name":"blockTime","type":"uint256"}]},{"name":"total","type":"uint256"}]},
  {"type":"function","name":"auditReportsByAuditor","stateMutability":"view","inputs":[{"name":"auditor","type":"address"},{"name":"offset","type":"uint256"},{"name":"limit","type":"uint256"}],"outputs":[{"name":"page","type":"tuple[]","components":[{"name":"auditor","type":"address"},{"name":"measurement","type":"bytes32"},{"name":"reportUrl","type":"string"},{"name":"reportHash","type":"bytes32"},{"name":"blockNumber","type":"uint256"},{"name":"blockTime","type":"uint256"}]},{"name":"total","type":"uint256"}]}
]`

// EthRegistry reads the measurement lists from the MeasurementRegistry
// contract over an Ethereum JSON-RPC endpoint.
type EthRegistry struct {
	client   *ethclient.Client
	contract common.Address
	abi      abi.ABI
}

// NewEthRegistry connects to rpcURL and binds the contract at addr.
func NewEthRegistry(rpcURL string, addr common.Address) (*EthRegistry, error) {
	c, err := ethclient.Dial(rpcURL)
	if err != nil {
		return nil, err
	}
	return NewEthRegistryWithClient(c, addr)
}

// NewEthRegistryWithClient binds the contract at addr on an existing
// client.
func NewEthRegistryWithClient(c *ethclient.Client, addr common.Address) (*EthRegistry, error) {
	parsed, err := abi.JSON(strings.NewReader(contractABI))
	if err != nil {
		return nil, err
	}
	return &EthRegistry{client: c, contract: addr, abi: parsed}, nil
}

// Client returns the underlying RPC client.
func (r *EthRegistry) Client() *ethclient.Client { return r.client }

// ContractAddr returns the bound contract address.
func (r *EthRegistry) ContractAddr() common.Address { return r.contract }

func (r *EthRegistry) callRaw(ctx context.Context, method string, args ...any) ([]any, error) {
	data, err := r.abi.Pack(method, args...)
	if err != nil {
		return nil, err
	}
	out, err := r.client.CallContract(ctx, ethereum.CallMsg{To: &r.contract, Data: data}, nil)
	if err != nil {
		return nil, fmt.Errorf("call %s: %w", method, err)
	}
	return r.abi.Unpack(method, out)
}

// Successor returns the contract's successor address, or the zero
// address when no migration is set.
func (r *EthRegistry) Successor(ctx context.Context) (common.Address, error) {
	res, err := r.callRaw(ctx, "successor")
	if err != nil {
		return common.Address{}, err
	}
	if len(res) != 1 {
		return common.Address{}, fmt.Errorf("call successor: %d results", len(res))
	}
	addr, ok := res[0].(common.Address)
	if !ok {
		return common.Address{}, fmt.Errorf("call successor: unexpected type %T", res[0])
	}
	return addr, nil
}

// GetConfig returns a contract-held configuration entry.
func (r *EthRegistry) GetConfig(ctx context.Context, key [32]byte) ([]byte, error) {
	res, err := r.callRaw(ctx, "getConfig", key)
	if err != nil {
		return nil, err
	}
	if len(res) != 1 {
		return nil, fmt.Errorf("call getConfig: %d results", len(res))
	}
	b, ok := res[0].([]byte)
	if !ok {
		return nil, fmt.Errorf("call getConfig: unexpected type %T", res[0])
	}
	return b, nil
}

func (r *EthRegistry) callBytes32List(ctx context.Context, method string) ([][32]byte, error) {
	data, err := r.abi.Pack(method)
	if err != nil {
		return nil, err
	}
	out, err := r.client.CallContract(ctx, ethereum.CallMsg{To: &r.contract, Data: data}, nil)
	if err != nil {
		return nil, fmt.Errorf("call %s: %w", method, err)
	}
	res, err := r.abi.Unpack(method, out)
	if err != nil {
		return nil, err
	}
	if len(res) != 1 {
		return nil, fmt.Errorf("call %s: %d results", method, len(res))
	}
	list, ok := res[0].([][32]byte)
	if !ok {
		return nil, fmt.Errorf("call %s: unexpected result type %T", method, res[0])
	}
	return list, nil
}

func (r *EthRegistry) NodeMeasurements(ctx context.Context) ([][32]byte, error) {
	return r.callBytes32List(ctx, "nodeMeasurements")
}

// UpgradePairs returns the contract's upgrade correspondence:
// a map from each cluster's current measurement to the
// measurement that succeeds it. The correspondence is one-to-one
// in both directions (the contract refuses a successor already
// paired to another current measurement).
func (r *EthRegistry) UpgradePairs(ctx context.Context) (map[[32]byte][32]byte, error) {
	res, err := r.callRaw(ctx, "upgradePairs")
	if err != nil {
		return nil, err
	}
	if len(res) != 2 {
		return nil, fmt.Errorf("call upgradePairs: %d results", len(res))
	}
	olds, ok := res[0].([][32]byte)
	if !ok {
		return nil, fmt.Errorf("call upgradePairs: unexpected olds type %T", res[0])
	}
	news, ok := res[1].([][32]byte)
	if !ok {
		return nil, fmt.Errorf("call upgradePairs: unexpected news type %T", res[1])
	}
	if len(olds) != len(news) {
		return nil, fmt.Errorf("call upgradePairs: %d olds but %d news", len(olds), len(news))
	}
	if len(olds) == 0 {
		return nil, nil
	}
	out := make(map[[32]byte][32]byte, len(olds))
	for i := range olds {
		out[olds[i]] = news[i]
	}
	return out, nil
}

// UpgradeTargetOf returns the measurement that succeeds old in
// the contract's upgrade correspondence; found is false when
// old has no pair.
func (r *EthRegistry) UpgradeTargetOf(ctx context.Context, old [32]byte) ([32]byte, bool, error) {
	var zero [32]byte
	res, err := r.callRaw(ctx, "upgradeTargetOf", old)
	if err != nil {
		return zero, false, err
	}
	if len(res) != 1 {
		return zero, false, fmt.Errorf("call upgradeTargetOf: %d results", len(res))
	}
	m, ok := res[0].([32]byte)
	if !ok {
		return zero, false, fmt.Errorf("call upgradeTargetOf: unexpected type %T", res[0])
	}
	if m == zero {
		return zero, false, nil
	}
	return m, true, nil
}

// LoginKey returns the public-key login registration recorded
// under pubKeyHash, the SHA-256 hash of a login public key's own
// bytes: the key's type and the session key-negotiation types
// the key may use. found is false when no registration stands
// under the hash (the contract reads an unregistered hash as an
// empty type and an empty list, and a registration always
// carries a type).
func (r *EthRegistry) LoginKey(ctx context.Context, pubKeyHash [32]byte) (keyType string, kemTypes []string, found bool, err error) {
	res, err := r.callRaw(ctx, "getLoginKey", pubKeyHash)
	if err != nil {
		return "", nil, false, err
	}
	if len(res) != 2 {
		return "", nil, false, fmt.Errorf("call getLoginKey: %d results", len(res))
	}
	keyType, ok := res[0].(string)
	if !ok {
		return "", nil, false, fmt.Errorf("call getLoginKey: unexpected key type %T", res[0])
	}
	kemTypes, ok = res[1].([]string)
	if !ok {
		return "", nil, false, fmt.Errorf("call getLoginKey: unexpected kem types type %T", res[1])
	}
	if keyType == "" {
		return "", nil, false, nil
	}
	return keyType, kemTypes, true, nil
}

// TCBPolicy returns the deployment's TCB policy from the
// contract's ratls.config.tcbPolicy configuration entry, the
// same entry the deployment's nodes follow. The boolean result
// is false when the contract carries no policy entry.
func (r *EthRegistry) TCBPolicy(ctx context.Context) (ratls.TCBPolicy, bool, error) {
	b, err := r.GetConfig(ctx, KeyTCBPolicy)
	if err != nil {
		return ratls.TCBPolicy{}, false, err
	}
	if len(b) == 0 {
		return ratls.TCBPolicy{}, false, nil
	}
	p, err := ParseTCBPolicy(b)
	if err != nil {
		return ratls.TCBPolicy{}, false, err
	}
	return p, true, nil
}

// ConfigVersion returns the contract's configuration version.
func (r *EthRegistry) ConfigVersion(ctx context.Context) (uint64, error) {
	res, err := r.callRaw(ctx, "configVersion")
	if err != nil {
		return 0, err
	}
	if len(res) != 1 {
		return 0, fmt.Errorf("call configVersion: %d results", len(res))
	}
	v, ok := res[0].(*big.Int)
	if !ok {
		return 0, fmt.Errorf("call configVersion: unexpected result type %T", res[0])
	}
	if !v.IsUint64() {
		return 0, fmt.Errorf("configVersion value %s exceeds 64 bits: malformed contract state", v)
	}
	return v.Uint64(), nil
}
