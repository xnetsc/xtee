package registry

import (
	"context"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethclient"
)

// contractABI is the read/write surface of MeasurementRegistry used
// by this package. It must match contracts/MeasurementRegistry.sol.
const contractABI = `[
  {"type":"function","name":"dbMeasurements","stateMutability":"view","inputs":[],"outputs":[{"type":"bytes32[]"}]},
  {"type":"function","name":"clientMeasurements","stateMutability":"view","inputs":[],"outputs":[{"type":"bytes32[]"}]},
  {"type":"function","name":"upgradeTarget","stateMutability":"view","inputs":[],"outputs":[{"type":"bytes32"}]},
  {"type":"function","name":"updateMyClientMeasurement","stateMutability":"nonpayable","inputs":[{"name":"newMeasurement","type":"bytes32"}],"outputs":[]},
  {"type":"function","name":"successor","stateMutability":"view","inputs":[],"outputs":[{"type":"address"}]},
  {"type":"function","name":"getConfig","stateMutability":"view","inputs":[{"name":"key","type":"bytes32"}],"outputs":[{"type":"bytes"}]},
  {"type":"function","name":"configVersion","stateMutability":"view","inputs":[],"outputs":[{"type":"uint256"}]}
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

func (r *EthRegistry) DBMeasurements(ctx context.Context) ([][32]byte, error) {
	return r.callBytes32List(ctx, "dbMeasurements")
}

func (r *EthRegistry) ClientMeasurements(ctx context.Context) ([][32]byte, error) {
	return r.callBytes32List(ctx, "clientMeasurements")
}

func (r *EthRegistry) UpgradeTarget(ctx context.Context) ([32]byte, bool, error) {
	var zero [32]byte
	data, err := r.abi.Pack("upgradeTarget")
	if err != nil {
		return zero, false, err
	}
	out, err := r.client.CallContract(ctx, ethereum.CallMsg{To: &r.contract, Data: data}, nil)
	if err != nil {
		return zero, false, fmt.Errorf("call upgradeTarget: %w", err)
	}
	res, err := r.abi.Unpack("upgradeTarget", out)
	if err != nil {
		return zero, false, err
	}
	if len(res) != 1 {
		return zero, false, fmt.Errorf("call upgradeTarget: %d results", len(res))
	}
	m, ok := res[0].([32]byte)
	if !ok {
		return zero, false, fmt.Errorf("call upgradeTarget: unexpected type %T", res[0])
	}
	if m == zero {
		return zero, false, nil
	}
	return m, true, nil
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
	return res[0].(*big.Int).Uint64(), nil
}

// UpdateMyClientMeasurement replaces the caller's own client
// measurement in the contract. This is the write a client enclave
// performs on itself after it has been upgraded: the contract accepts
// it only from the address that the old measurement is registered
// under. auth carries the caller's Ethereum account signer.
func (r *EthRegistry) UpdateMyClientMeasurement(ctx context.Context, auth *bind.TransactOpts, newMeasurement [32]byte) error {
	_ = ctx
	bound := bind.NewBoundContract(r.contract, r.abi, r.client, r.client, r.client)
	_, err := bound.Transact(auth, "updateMyClientMeasurement", newMeasurement)
	return err
}
