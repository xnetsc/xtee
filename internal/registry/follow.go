package registry

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

// Contract-held configuration keys. The contract is the highest
// trust anchor: once a reader has read configuration from the
// contract, that configuration replaces the manifest and environment
// values it started from, permanently, and the reader keeps
// following the contract from then on.
var (
	// KeyRPC holds the RPC endpoint (UTF-8 string) readers should
	// use for the chain the active contract lives on.
	KeyRPC = crypto.Keccak256Hash([]byte("ratls.config.rpc"))
	// KeyChainID holds the chain id (uint256, big-endian) of that
	// chain.
	KeyChainID = crypto.Keccak256Hash([]byte("ratls.config.chainId"))
	// KeyNodes holds the node list (UTF-8 JSON): an array of
	// {"raft": "host:port", "http": "host:port"} entries naming
	// the database nodes. Node addresses never carry a scheme in
	// configuration: node-to-node synchronisation is always WSS
	// and the database HTTP API is always HTTPS, both supplied by
	// the programs. Like every configuration entry it
	// follows the same resolution rules: manifest or environment at
	// bootstrap, the contract once read, the database table only as
	// a fallback cache.
	KeyNodes = crypto.Keccak256Hash([]byte("ratls.config.nodes"))
)

// NodeEntry is one entry of the contract's node list. Both fields
// are bare host:port addresses without a scheme; the host part may
// be a domain name or an IP.
type NodeEntry struct {
	Raft string `json:"raft"`
	HTTP string `json:"http"`
}

// Nodes returns the node list from the active contract's
// configuration, or nil when the contract carries none.
func (f *FollowingRegistry) Nodes(ctx context.Context) ([]NodeEntry, error) {
	reg, err := f.ensure(ctx)
	if err != nil {
		return nil, err
	}
	b, err := reg.GetConfig(ctx, KeyNodes)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, nil
	}
	return ParseNodeList(b)
}

// ParseNodeList parses the contract node list value. Entries are
// opaque address strings: the host part may be a domain name (the
// deployment form, so manifests can pin names and only DNS answers
// change) or an IP. Entries are passed through unchanged; name
// resolution happens in the system resolver at connection time.
func ParseNodeList(b []byte) ([]NodeEntry, error) {
	var nodes []NodeEntry
	if err := json.Unmarshal(b, &nodes); err != nil {
		return nil, fmt.Errorf("parse contract node list: %w", err)
	}
	return nodes, nil
}

// ResolvedConfig is the configuration a reader has resolved from the
// contract: where the active contract is, and how to reach its
// chain. It is persisted to the local database service, so a
// restarted reader starts from the contract state it last saw
// instead of from its manifest or environment again.
type ResolvedConfig struct {
	RPC      string         `json:"rpc"`
	ChainID  uint64         `json:"chainId"`
	Contract common.Address `json:"contract"`
	// Version is the contract's configuration version at the time
	// this configuration was resolved. Versions only ever increase.
	Version uint64 `json:"version"`
}

// ID is the configuration identity: two services may connect only
// when the configuration they resolved from the contract is the
// same, which is checked by comparing IDs during the RA-TLS
// handshake.
func (c ResolvedConfig) ID() [32]byte {
	canon := fmt.Sprintf("chainId=%d;contract=%s;rpc=%s;version=%d", c.ChainID, strings.ToLower(c.Contract.Hex()), c.RPC, c.Version)
	return sha256.Sum256([]byte(canon))
}

// ConfigSink persists the resolved configuration to the local
// database service.
type ConfigSink interface {
	Save(ctx context.Context, cfg ResolvedConfig) error
	Load(ctx context.Context) (*ResolvedConfig, error)
}

// FollowingRegistry is a Registry that reads the measurement lists
// from the active registry contract, following contract migration:
// when the contract names a successor, the successor becomes the
// active contract, and any RPC or chain configuration the contracts
// carry replaces the reader's current values. Resolved state is
// persisted through the sink, when one is set.
//
// The bootstrap RPC, chain id, and contract address are only a
// starting point (from the manifest, or from the environment where
// the manifest has no entry). Once contract data has been read, it
// is the only source used from then on.
type FollowingRegistry struct {
	bootstrapRPC      string
	bootstrapChainID  uint64
	bootstrapContract common.Address

	sink atomic.Pointer[configSinkHolder]

	mu         sync.Mutex
	active     *EthRegistry
	resolved   *ResolvedConfig
	resolvedAt time.Time
	// maxVersion is the highest configuration version ever adopted
	// (or loaded from the sink). A resolution below it is a
	// rollback and is never adopted.
	maxVersion uint64
}

type configSinkHolder struct{ sink ConfigSink }

// NewFollowingRegistry creates a FollowingRegistry starting from the
// given bootstrap location.
func NewFollowingRegistry(rpcURL string, chainID uint64, addr common.Address) *FollowingRegistry {
	return &FollowingRegistry{
		bootstrapRPC:      rpcURL,
		bootstrapChainID:  chainID,
		bootstrapContract: addr,
	}
}

// SetConfigSink sets the persistence sink. It may be called after
// construction, once the local database service is reachable.
func (f *FollowingRegistry) SetConfigSink(s ConfigSink) {
	f.sink.Store(&configSinkHolder{sink: s})
}

// Resolved returns the current resolved configuration, if a contract
// read has succeeded yet.
func (f *FollowingRegistry) Resolved() (ResolvedConfig, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.resolved == nil {
		return ResolvedConfig{}, false
	}
	return *f.resolved, true
}

// ConfigID returns the identity of the currently resolved
// configuration.
func (f *FollowingRegistry) ConfigID() ([32]byte, bool) {
	cfg, ok := f.Resolved()
	if !ok {
		return [32]byte{}, false
	}
	return cfg.ID(), true
}

const resolveInterval = 10 * time.Second
const maxMigrationHops = 8

// ensure makes sure the active contract binding is current,
// following migration and contract-held configuration.
func (f *FollowingRegistry) ensure(ctx context.Context) (*EthRegistry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.active != nil && time.Since(f.resolvedAt) < resolveInterval {
		return f.active, nil
	}
	if err := f.resolveLocked(ctx); err != nil {
		if f.active != nil {
			// Keep serving from the last contract state rather than
			// falling back to bootstrap configuration.
			return f.active, nil
		}
		// The contract could not be read: fall back to the
		// configuration stored in the database, if any.
		if f.adoptSavedLocked(ctx) {
			return f.active, nil
		}
		return nil, err
	}
	return f.active, nil
}

// adoptSavedLocked adopts the configuration stored in the database
// as the resolved configuration. It is used only when the contract
// cannot be read. It reports whether a saved configuration existed.
func (f *FollowingRegistry) adoptSavedLocked(ctx context.Context) bool {
	h := f.sink.Load()
	if h == nil {
		return false
	}
	saved, err := h.sink.Load(ctx)
	if err != nil || saved == nil {
		return false
	}
	if saved.Version > f.maxVersion {
		f.maxVersion = saved.Version
	}
	client, err := ethclient.Dial(saved.RPC)
	if err != nil {
		return false
	}
	reg, err := NewEthRegistryWithClient(client, saved.Contract)
	if err != nil {
		return false
	}
	f.active = reg
	cp := *saved
	f.resolved = &cp
	f.resolvedAt = time.Now()
	return true
}

func (f *FollowingRegistry) resolveLocked(ctx context.Context) error {
	// Normal path: read from the contract, starting from the last
	// resolved location, or from the bootstrap location on first
	// use. The configuration stored in the database is only a
	// fallback for when the contract cannot be read at all; see
	// adoptSavedLocked.
	rpcURL := f.bootstrapRPC
	chainID := f.bootstrapChainID
	contract := f.bootstrapContract
	if f.resolved != nil {
		rpcURL, chainID, contract = f.resolved.RPC, f.resolved.ChainID, f.resolved.Contract
	}

	client, err := ethclient.Dial(rpcURL)
	if err != nil {
		if f.adoptSavedLocked(ctx) {
			return nil
		}
		return err
	}
	for hop := 0; hop < maxMigrationHops; hop++ {
		reg, err := NewEthRegistryWithClient(client, contract)
		if err != nil {
			return err
		}
		// Contract-held configuration, when present, replaces the
		// current values.
		if b, err := reg.GetConfig(ctx, KeyChainID); err == nil && len(b) > 0 {
			if len(b) != 32 {
				return fmt.Errorf("contract chainId config has %d bytes", len(b))
			}
			chainID = binary.BigEndian.Uint64(b[24:])
		}
		if chainID != 0 {
			actual, err := client.ChainID(ctx)
			if err != nil {
				return err
			}
			if actual.Uint64() != chainID {
				return fmt.Errorf("chain id mismatch: configuration says %d, RPC serves %d", chainID, actual.Uint64())
			}
		}
		if b, err := reg.GetConfig(ctx, KeyRPC); err == nil && len(b) > 0 {
			if string(b) != rpcURL {
				rpcURL = string(b)
				client, err = ethclient.Dial(rpcURL)
				if err != nil {
					return err
				}
				continue // re-read this contract through the new RPC
			}
		}
		successor, err := reg.Successor(ctx)
		if err != nil {
			return err
		}
		if successor == (common.Address{}) || successor == contract {
			// Settled: this is the active contract.
			version, err := reg.ConfigVersion(ctx)
			if err != nil {
				return err
			}
			if version < f.maxVersion {
				// Configuration rollback: the contract state is
				// older than a configuration already adopted. Never
				// adopt it.
				if f.active != nil {
					f.resolvedAt = time.Now()
					return nil
				}
				return fmt.Errorf("configuration rollback: contract version %d is below already-seen version %d", version, f.maxVersion)
			}
			resolved := ResolvedConfig{RPC: rpcURL, ChainID: chainID, Contract: contract, Version: version}
			final, err := NewEthRegistryWithClient(client, contract)
			if err != nil {
				return err
			}
			f.maxVersion = version
			changed := f.resolved == nil || *f.resolved != resolved
			f.active = final
			f.resolved = &resolved
			f.resolvedAt = time.Now()
			if changed {
				if h := f.sink.Load(); h != nil {
					_ = h.sink.Save(ctx, resolved)
				}
			}
			return nil
		}
		contract = successor
	}
	return fmt.Errorf("contract migration did not settle within %d hops", maxMigrationHops)
}

// DBMeasurements implements Registry.
func (f *FollowingRegistry) DBMeasurements(ctx context.Context) ([][32]byte, error) {
	reg, err := f.ensure(ctx)
	if err != nil {
		return nil, err
	}
	return reg.DBMeasurements(ctx)
}

// ClientMeasurements implements Registry.
func (f *FollowingRegistry) ClientMeasurements(ctx context.Context) ([][32]byte, error) {
	reg, err := f.ensure(ctx)
	if err != nil {
		return nil, err
	}
	return reg.ClientMeasurements(ctx)
}

// UpgradeTarget implements Registry.
func (f *FollowingRegistry) UpgradeTarget(ctx context.Context) ([32]byte, bool, error) {
	reg, err := f.ensure(ctx)
	if err != nil {
		return [32]byte{}, false, err
	}
	return reg.UpgradeTarget(ctx)
}

// MarshalResolved serialises a ResolvedConfig for storage.
func MarshalResolved(c ResolvedConfig) (string, error) {
	b, err := json.Marshal(c)
	return string(b), err
}

// UnmarshalResolved parses a stored ResolvedConfig.
func UnmarshalResolved(s string) (*ResolvedConfig, error) {
	var c ResolvedConfig
	if err := json.Unmarshal([]byte(s), &c); err != nil {
		return nil, err
	}
	return &c, nil
}
