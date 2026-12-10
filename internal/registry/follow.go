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
	"github.com/rqlite/rqlite/v10/internal/ratls"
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
	// KeyTCBPolicy holds the TCB policy for DCAP collateral
	// verification (UTF-8 JSON, the ratls.TCBPolicy shape). It is
	// an ordinary configuration entry: it is written with setConfig
	// like every other entry, and because setConfig increments the
	// contract's configuration version, a policy change moves the
	// resolved configuration identity (ResolvedConfig.ID) exactly
	// like an RPC or node list change. There is no separate
	// mechanism for it.
	KeyTCBPolicy = crypto.Keccak256Hash([]byte("ratls.config.tcbPolicy"))
	// KeyNTPServers holds the NTP server list for the coordinated
	// clock (UTF-8 JSON): an array of server address strings, each
	// a host or host:port with the host allowed to be a domain
	// name. It follows the same resolution rules as every other
	// entry: manifest or environment at bootstrap, the contract
	// once read, the database table only as a fallback cache.
	KeyNTPServers = crypto.Keccak256Hash([]byte("ratls.config.ntpServers"))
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

// ParseTCBPolicy parses a contract TCB policy value.
func ParseTCBPolicy(b []byte) (ratls.TCBPolicy, error) {
	var p ratls.TCBPolicy
	if err := json.Unmarshal(b, &p); err != nil {
		return ratls.TCBPolicy{}, fmt.Errorf("parse contract TCB policy: %w", err)
	}
	return p, nil
}

// TCBPolicy returns the TCB policy from the active contract's
// configuration. The second result is false when the contract
// carries no policy entry.
func (f *FollowingRegistry) TCBPolicy(ctx context.Context) (ratls.TCBPolicy, bool, error) {
	reg, err := f.ensure(ctx)
	if err != nil {
		return ratls.TCBPolicy{}, false, err
	}
	b, err := reg.GetConfig(ctx, KeyTCBPolicy)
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

// ParseNTPServers parses the contract NTP server list value: a
// JSON array of address strings, each a host or host:port (the
// default NTP port is filled in by the clock package when no port
// is present; the host part may be a domain name). An empty entry
// or an entry containing whitespace is rejected: a malformed list
// must fail loudly rather than silently discipline the clock
// against the wrong servers.
func ParseNTPServers(b []byte) ([]string, error) {
	var servers []string
	if err := json.Unmarshal(b, &servers); err != nil {
		return nil, fmt.Errorf("parse contract NTP server list: %w", err)
	}
	for _, s := range servers {
		if s == "" || strings.ContainsAny(s, " \t\r\n") {
			return nil, fmt.Errorf("parse contract NTP server list: invalid server address %q", s)
		}
	}
	return servers, nil
}

// NTPServers returns the NTP server list from the active
// contract's configuration. The second result is false when the
// contract carries no NTP server entry, in which case the caller
// keeps its bootstrap list. An entry that is present but an empty
// list returns an empty list with the second result true: the
// contract value wins, and it says no NTP servers.
func (f *FollowingRegistry) NTPServers(ctx context.Context) ([]string, bool, error) {
	reg, err := f.ensure(ctx)
	if err != nil {
		return nil, false, err
	}
	b, err := reg.GetConfig(ctx, KeyNTPServers)
	if err != nil {
		return nil, false, err
	}
	if len(b) == 0 {
		return nil, false, nil
	}
	servers, err := ParseNTPServers(b)
	if err != nil {
		return nil, false, err
	}
	return servers, true, nil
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
	// The measurement lists and upgrade target from the same
	// contract read, persisted with the configuration so the
	// database fallback cache holds everything a restarted reader
	// needs to populate its peer policies while the contract is
	// unreachable. They are not part of the configuration identity
	// (see ID): the identity binds where the configuration came
	// from and its version, and the lists are read from that same
	// contract state.
	DBMeasurements     []string `json:"dbMeasurements,omitempty"`
	ClientMeasurements []string `json:"clientMeasurements,omitempty"`
	UpgradeTarget      string   `json:"upgradeTarget,omitempty"`
	HasUpgradeTarget   bool     `json:"hasUpgradeTarget,omitempty"`
}

// sameCoreAs reports whether two resolved configurations agree on
// the fields that make up the configuration identity.
func (c ResolvedConfig) sameCoreAs(o ResolvedConfig) bool {
	return c.RPC == o.RPC && c.ChainID == o.ChainID && c.Contract == o.Contract && c.Version == o.Version
}

func hexMeasurements(ms [][32]byte) []string {
	if len(ms) == 0 {
		return nil
	}
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = FormatMeasurement(m)
	}
	return out
}

func parseHexMeasurements(ss []string) ([][32]byte, error) {
	out := make([][32]byte, 0, len(ss))
	for _, s := range ss {
		m, err := ParseMeasurement(s)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

// listCache is the last known copy of the measurement lists, from a
// successful contract read or from the persisted fallback state.
type listCache struct {
	db      [][32]byte
	clients [][32]byte
	upgrade [32]byte
	hasUp   bool
}

func (c *listCache) applyTo(cfg *ResolvedConfig) {
	cfg.DBMeasurements = hexMeasurements(c.db)
	cfg.ClientMeasurements = hexMeasurements(c.clients)
	if c.hasUp {
		cfg.UpgradeTarget = FormatMeasurement(c.upgrade)
		cfg.HasUpgradeTarget = true
	} else {
		cfg.UpgradeTarget = ""
		cfg.HasUpgradeTarget = false
	}
}

func listCacheFrom(cfg *ResolvedConfig) (*listCache, error) {
	if len(cfg.DBMeasurements) == 0 && len(cfg.ClientMeasurements) == 0 && !cfg.HasUpgradeTarget {
		return nil, nil
	}
	db, err := parseHexMeasurements(cfg.DBMeasurements)
	if err != nil {
		return nil, err
	}
	cl, err := parseHexMeasurements(cfg.ClientMeasurements)
	if err != nil {
		return nil, err
	}
	c := &listCache{db: db, clients: cl, hasUp: cfg.HasUpgradeTarget}
	if cfg.HasUpgradeTarget {
		m, err := ParseMeasurement(cfg.UpgradeTarget)
		if err != nil {
			return nil, err
		}
		c.upgrade = m
	}
	return c, nil
}

func (c *listCache) equal(o *listCache) bool {
	if c == nil || o == nil {
		return c == o
	}
	if len(c.db) != len(o.db) || len(c.clients) != len(o.clients) || c.hasUp != o.hasUp || c.upgrade != o.upgrade {
		return false
	}
	for i := range c.db {
		if c.db[i] != o.db[i] {
			return false
		}
	}
	for i := range c.clients {
		if c.clients[i] != o.clients[i] {
			return false
		}
	}
	return true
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
	// cached holds the last known measurement lists, served when
	// the contract cannot be read.
	cached *listCache
	// savedOK records whether the current resolved state has been
	// persisted through the sink; a failed save is retried on the
	// next resolution even when nothing changed.
	savedOK bool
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
	f.savedOK = true // the sink already holds exactly this state
	if c, err := listCacheFrom(saved); err == nil && c != nil {
		f.cached = c
	}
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
			// Read the lists from the same contract state and
			// persist them with the configuration, so the
			// database fallback cache is complete. If the list
			// reads fail, keep the last known lists.
			listsChanged := false
			dbList, errDB := final.DBMeasurements(ctx)
			clList, errCl := final.ClientMeasurements(ctx)
			up, hasUp, errUp := final.UpgradeTarget(ctx)
			if errDB == nil && errCl == nil && errUp == nil {
				fresh := &listCache{db: dbList, clients: clList, upgrade: up, hasUp: hasUp}
				listsChanged = !fresh.equal(f.cached)
				f.cached = fresh
			}
			if f.cached != nil {
				f.cached.applyTo(&resolved)
			}
			changed := f.resolved == nil || !f.resolved.sameCoreAs(resolved) || listsChanged
			f.active = final
			f.resolved = &resolved
			f.resolvedAt = time.Now()
			if changed || !f.savedOK {
				if h := f.sink.Load(); h != nil {
					if err := h.sink.Save(ctx, resolved); err == nil {
						f.savedOK = true
					}
				} else {
					f.savedOK = true // no sink: nothing to persist
				}
			}
			return nil
		}
		contract = successor
	}
	return fmt.Errorf("contract migration did not settle within %d hops", maxMigrationHops)
}

// cachedLists returns the last known lists, if any. Callers must
// hold f.mu, or accept the small race of reading a pointer that is
// only ever replaced, never mutated.
func (f *FollowingRegistry) cachedLists() *listCache {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cached
}

func (f *FollowingRegistry) storeCachedLists(c *listCache) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cached = c
}

// DBMeasurements implements Registry. When the contract cannot be
// read, the last known list (from a successful read, or from the
// persisted fallback state) is served instead.
func (f *FollowingRegistry) DBMeasurements(ctx context.Context) ([][32]byte, error) {
	reg, err := f.ensure(ctx)
	if err != nil {
		if c := f.cachedLists(); c != nil {
			return c.db, nil
		}
		return nil, err
	}
	list, err := reg.DBMeasurements(ctx)
	if err != nil {
		if c := f.cachedLists(); c != nil {
			return c.db, nil
		}
		return nil, err
	}
	if c := f.cachedLists(); c == nil {
		f.storeCachedLists(&listCache{db: list})
	} else {
		nc := *c
		nc.db = list
		f.storeCachedLists(&nc)
	}
	return list, nil
}

// ClientMeasurements implements Registry, with the same fallback
// behaviour as DBMeasurements.
func (f *FollowingRegistry) ClientMeasurements(ctx context.Context) ([][32]byte, error) {
	reg, err := f.ensure(ctx)
	if err != nil {
		if c := f.cachedLists(); c != nil {
			return c.clients, nil
		}
		return nil, err
	}
	list, err := reg.ClientMeasurements(ctx)
	if err != nil {
		if c := f.cachedLists(); c != nil {
			return c.clients, nil
		}
		return nil, err
	}
	if c := f.cachedLists(); c == nil {
		f.storeCachedLists(&listCache{clients: list})
	} else {
		nc := *c
		nc.clients = list
		f.storeCachedLists(&nc)
	}
	return list, nil
}

// UpgradeTarget implements Registry, with the same fallback
// behaviour as DBMeasurements.
func (f *FollowingRegistry) UpgradeTarget(ctx context.Context) ([32]byte, bool, error) {
	reg, err := f.ensure(ctx)
	if err != nil {
		if c := f.cachedLists(); c != nil {
			return c.upgrade, c.hasUp, nil
		}
		return [32]byte{}, false, err
	}
	up, has, err := reg.UpgradeTarget(ctx)
	if err != nil {
		if c := f.cachedLists(); c != nil {
			return c.upgrade, c.hasUp, nil
		}
		return [32]byte{}, false, err
	}
	if c := f.cachedLists(); c == nil {
		f.storeCachedLists(&listCache{upgrade: up, hasUp: has})
	} else {
		nc := *c
		nc.upgrade, nc.hasUp = up, has
		f.storeCachedLists(&nc)
	}
	return up, has, nil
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
