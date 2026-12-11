package registry

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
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
	// follows the same resolution rules: the manifest at bootstrap,
	// the contract once read, the local cache file as the persisted
	// record.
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
	// entry: the manifest at bootstrap, the contract once read, the
	// local cache file as the persisted record.
	KeyNTPServers = crypto.Keccak256Hash([]byte("ratls.config.ntpServers"))
	// KeyCollateralURL holds the base URL of the PCS endpoint
	// DCAP collateral is fetched from (UTF-8 string), for example
	// the Intel PCS endpoint. It is an ordinary configuration
	// entry, resolved exactly like the RPC entry: manifest or
	// environment at bootstrap, the contract once read. Collateral
	// is always fetched and evaluated; this entry only names the
	// endpoint it is fetched from.
	KeyCollateralURL = crypto.Keccak256Hash([]byte("ratls.config.collateralUrl"))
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

// ParseCollateralURL parses a contract collateral URL value: a
// single base URL string. Whitespace anywhere in the value is
// rejected: a malformed entry must fail loudly rather than send
// collateral fetches to the wrong endpoint.
func ParseCollateralURL(b []byte) (string, error) {
	s := string(b)
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "", fmt.Errorf("parse contract collateral URL: invalid value %q", s)
	}
	return s, nil
}

// CollateralURL returns the PCS endpoint base URL from the
// active contract's configuration. The second result is false
// when the contract carries no collateral URL entry, in which
// case the caller keeps its bootstrap value.
func (f *FollowingRegistry) CollateralURL(ctx context.Context) (string, bool, error) {
	reg, err := f.ensure(ctx)
	if err != nil {
		return "", false, err
	}
	b, err := reg.GetConfig(ctx, KeyCollateralURL)
	if err != nil {
		return "", false, err
	}
	if len(b) == 0 {
		return "", false, nil
	}
	u, err := ParseCollateralURL(b)
	if err != nil {
		return "", false, err
	}
	return u, true, nil
}

// ResolvedConfig is the configuration a reader has resolved from the
// contract: where the active contract is, and how to reach its
// chain. It is persisted to the service's local cache file, so a
// restarted reader dials the contract state it last saw first
// instead of its manifest pointer.
type ResolvedConfig struct {
	RPC      string         `json:"rpc"`
	ChainID  uint64         `json:"chainId"`
	Contract common.Address `json:"contract"`
	// Version is the contract's configuration version at the time
	// this configuration was resolved. Versions only ever increase.
	Version uint64 `json:"version"`
	// The measurement lists and upgrade target from the same
	// contract read, persisted with the configuration so the cache
	// record holds everything the version comparison needs. They
	// are not part of the configuration identity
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

// sameRecordAs reports whether two resolved configurations are the
// same record in full: the identity fields and the persisted
// measurement lists and upgrade target.
func (c ResolvedConfig) sameRecordAs(o ResolvedConfig) bool {
	return c.sameCoreAs(o) &&
		slices.Equal(c.DBMeasurements, o.DBMeasurements) &&
		slices.Equal(c.ClientMeasurements, o.ClientMeasurements) &&
		c.UpgradeTarget == o.UpgradeTarget &&
		c.HasUpgradeTarget == o.HasUpgradeTarget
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
// successful contract read or from the persisted record.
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

// ConfigSink persists the resolved configuration record. The
// production sink is a local file in the service's own encrypted
// directory (see FileConfigSink).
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
// the manifest has no entry). Once the contract is readable, the
// contract-side configuration and the configuration persisted in
// the database are compared, and the one with the higher version
// is the resolved configuration: when the contract side is higher
// (or the two are equal), the contract side is adopted and, where
// it differs from the persisted record, written back over it; when
// the persisted record is higher, the persisted state is adopted
// and the lower contract state is never written over it. When the
// contract cannot be read at all, the persisted configuration is
// the fallback.
type FollowingRegistry struct {
	bootstrapRPC      string
	bootstrapChainID  uint64
	bootstrapContract common.Address

	sink atomic.Pointer[configSinkHolder]

	// liveResolved is set only when a configuration has been
	// adopted from a live contract read. Adopting a persisted
	// record never sets it: the cache is a first-dial pointer and
	// a version comparison party, never a substitute for a live
	// contract connection.
	liveResolved atomic.Bool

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
	// cycle holds the successor cycle that terminated a walk
	// during the most recent resolution, in walk order with the
	// first address repeated at the end to close the loop, or
	// nil when the last resolution met no cycle. See
	// DetectedCycle.
	cycle []common.Address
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
// construction. A
// state adopted before the sink was installed has not been
// persisted through it (adoptions without a sink mark the state
// as saved, there being nothing to save to), so installing a sink
// re-arms the save: the next adoption persists the then-current
// state through the new sink even when nothing changed.
func (f *FollowingRegistry) SetConfigSink(s ConfigSink) {
	f.sink.Store(&configSinkHolder{sink: s})
	f.mu.Lock()
	f.savedOK = false
	f.mu.Unlock()
}

// LiveResolved reports whether a configuration has been adopted
// from a live contract read in this process. It is the startup
// gate's success condition: a process may connect to databases
// and serve only once this is true.
func (f *FollowingRegistry) LiveResolved() bool { return f.liveResolved.Load() }

// Resolve performs one full first-resolution try against the
// current boot pointer (the cache record's pointer when a cache
// record exists, the last resolved location once one exists, else
// the manifest bootstrap pointer), bypassing the resolution
// interval cache. It is the startup gate's single attempt.
func (f *FollowingRegistry) Resolve(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.resolveLocked(ctx)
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

// DetectedCycle returns the successor cycle that terminated a
// walk during the most recent resolution: the addresses of the
// loop in the order the walk visited them, with the first
// address repeated at the end to close the loop (for example
// [A, B, A] when A's successor is B and B's successor is A). A
// cyclic chain is a misconfiguration an operator must fix; the
// walk itself settles on the last adopted level and the
// resolution otherwise proceeds normally, so this record is how
// the cycle is surfaced. It returns nil when the most recent
// resolution met no cycle.
func (f *FollowingRegistry) DetectedCycle() []common.Address {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.cycle) == 0 {
		return nil
	}
	out := make([]common.Address, len(f.cycle))
	copy(out, f.cycle)
	return out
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
			// falling back to bootstrap configuration. This is the
			// mid-run outage rule: an adopted state stays in force
			// while resolution keeps retrying.
			return f.active, nil
		}
		// No state has been adopted and the contract cannot be
		// read: there is no fallback adoption. The persisted cache
		// never substitutes for a live contract connection, so the
		// failure is returned and startup (the only caller in this
		// state) exits on it after its retries.
		return nil, err
	}
	return f.active, nil
}

// loadSavedLocked loads the persisted configuration record
// through the sink, when a sink is installed. The sink is a local
// cache file, so a read or parse failure is a distinct, named
// failure: it is returned as an error, never silently treated as
// "no saved configuration". A resolution that reads the contract
// successfully proceeds without the record (and overwrites the
// cache with the winner); a resolution that cannot read the
// contract surfaces the load error.
func (f *FollowingRegistry) loadSavedLocked(ctx context.Context) (*ResolvedConfig, error) {
	h := f.sink.Load()
	if h == nil {
		return nil, nil
	}
	saved, err := h.sink.Load(ctx)
	if err != nil {
		return nil, fmt.Errorf("load persisted configuration: %w", err)
	}
	return saved, nil
}

// adoptSavedStateLocked installs a persisted configuration record
// as the resolved configuration, raising the anti-rollback floor
// to its version. The sink already holds exactly this state, so
// nothing is saved. It is only ever called after a live contract
// read in the same resolution (the record takes part as the
// version comparison party); it is never a substitute for reading
// the contract. A record whose persisted measurement lists do not
// parse is a loud failure, not a partial adoption: the error is
// returned and nothing is installed.
func (f *FollowingRegistry) adoptSavedStateLocked(saved *ResolvedConfig) (bool, error) {
	c, err := listCacheFrom(saved)
	if err != nil {
		return false, fmt.Errorf("persisted configuration has malformed measurement lists: %w", err)
	}
	if saved.Version > f.maxVersion {
		f.maxVersion = saved.Version
	}
	client, err := ethclient.Dial(saved.RPC)
	if err != nil {
		return false, nil
	}
	reg, err := NewEthRegistryWithClient(client, saved.Contract)
	if err != nil {
		return false, nil
	}
	f.active = reg
	cp := *saved
	f.resolved = &cp
	f.resolvedAt = time.Now()
	f.savedOK = true // the sink already holds exactly this state
	if c != nil {
		f.cached = c
	}
	return true, nil
}

// levelState is one contract level whose complete state has been
// read during a resolution walk: the chain id and RPC entries it
// carries, its configuration version, its measurement lists and
// upgrade target, and its successor. The location recorded here
// is the endpoint the level was read through.
type levelState struct {
	reg       *EthRegistry
	rpc       string
	chainID   uint64
	contract  common.Address
	version   uint64
	lists     *listCache
	successor common.Address
	// declaredRPC is the RPC entry the level's configuration
	// carries, or empty when it carries none. When it names a
	// different endpoint than the one the level was read through,
	// the walk re-reads the level through the declared endpoint
	// before moving on.
	declaredRPC string
}

// readLevelOnce reads one contract level completely through the
// given client. Any read failure is an error: a level that could
// not be read completely is never adopted, and no part of its
// state (in particular its lists) is used.
func (f *FollowingRegistry) readLevelOnce(ctx context.Context, client *ethclient.Client, rpcURL string, chainID uint64, contract common.Address) (*levelState, error) {
	reg, err := NewEthRegistryWithClient(client, contract)
	if err != nil {
		return nil, err
	}
	// Contract-held configuration, when present, replaces the
	// current values.
	if b, err := reg.GetConfig(ctx, KeyChainID); err != nil {
		return nil, err
	} else if len(b) > 0 {
		if len(b) != 32 {
			return nil, fmt.Errorf("contract chainId config has %d bytes", len(b))
		}
		chainID = binary.BigEndian.Uint64(b[24:])
	}
	// In contract mode there is always a chain configuration: a
	// chain id of 0 is a defect, never a "no chain check" mode.
	// The check against the RPC endpoint is unconditional.
	if chainID == 0 {
		return nil, fmt.Errorf("chain id is 0: the chain configuration is missing or malformed")
	}
	actual, err := client.ChainID(ctx)
	if err != nil {
		return nil, err
	}
	if actual.Uint64() != chainID {
		return nil, fmt.Errorf("chain id mismatch: configuration says %d, RPC serves %d", chainID, actual.Uint64())
	}
	declaredRPC := ""
	if b, err := reg.GetConfig(ctx, KeyRPC); err != nil {
		return nil, err
	} else if len(b) > 0 {
		declaredRPC = string(b)
	}
	version, err := reg.ConfigVersion(ctx)
	if err != nil {
		return nil, err
	}
	dbList, err := reg.DBMeasurements(ctx)
	if err != nil {
		return nil, err
	}
	clList, err := reg.ClientMeasurements(ctx)
	if err != nil {
		return nil, err
	}
	up, hasUp, err := reg.UpgradeTarget(ctx)
	if err != nil {
		return nil, err
	}
	successor, err := reg.Successor(ctx)
	if err != nil {
		return nil, err
	}
	return &levelState{
		reg:         reg,
		rpc:         rpcURL,
		chainID:     chainID,
		contract:    contract,
		version:     version,
		lists:       &listCache{db: dbList, clients: clList, upgrade: up, hasUp: hasUp},
		successor:   successor,
		declaredRPC: declaredRPC,
	}, nil
}

// adoptLevel installs a completely read level as the resolved
// configuration: the active contract binding, the resolved record
// and the cached lists move to the level, and the record is
// persisted through the sink when it differs from the record the
// sink already holds, or when an earlier save is still
// outstanding. A level older than the persisted record (saved,
// loaded at the start of this resolution) is never persisted over
// it: the version only ever moves from low to high, in memory and
// in the database alike. Callers must hold f.mu and must have
// checked the level's version against f.maxVersion.
func (f *FollowingRegistry) adoptLevel(ctx context.Context, lvl *levelState, saved *ResolvedConfig) {
	resolved := ResolvedConfig{RPC: lvl.rpc, ChainID: lvl.chainID, Contract: lvl.contract, Version: lvl.version}
	listsChanged := !lvl.lists.equal(f.cached)
	f.cached = lvl.lists
	f.cached.applyTo(&resolved)
	changed := f.resolved == nil || !f.resolved.sameCoreAs(resolved) || listsChanged
	f.active = lvl.reg
	f.resolved = &resolved
	f.resolvedAt = time.Now()
	f.liveResolved.Store(true)
	if lvl.version > f.maxVersion {
		f.maxVersion = lvl.version
	}
	needSave := false
	switch {
	case saved != nil && resolved.Version < saved.Version:
		// The persisted record is newer than this level: never
		// write the older state over it. Once the walk settles,
		// resolveLocked compares the walk's result with the
		// persisted record and adopts the persisted state.
		needSave = false
	case saved != nil:
		needSave = !resolved.sameRecordAs(*saved)
	default:
		needSave = changed || !f.savedOK
	}
	if needSave {
		if h := f.sink.Load(); h != nil {
			if err := h.sink.Save(ctx, resolved); err == nil {
				f.savedOK = true
			} else {
				f.savedOK = false // retried on the next resolution
			}
		} else {
			f.savedOK = true // no sink: nothing to persist
		}
	} else if saved != nil && resolved.sameRecordAs(*saved) {
		f.savedOK = true // the sink already holds exactly this state
	}
}

// samePointerAs reports whether two resolved configurations point
// at the same contract on the same chain. The RPC string is not
// part of the comparison: one contract can be read through more
// than one endpoint, and only a different contract (or chain) is a
// different resolution target.
func (c ResolvedConfig) samePointerAs(o ResolvedConfig) bool {
	return c.ChainID == o.ChainID && c.Contract == o.Contract
}

// resolveLocked resolves the configuration once. When a sink is
// installed, the persisted record is loaded first and takes part
// in the resolution: the walk reads the contract chain, and once
// it settles, its resulting configuration is compared with the
// persisted record by version. The higher version wins. A walk
// result higher than the persisted record has already been
// written back over it during the walk (see adoptLevel); a walk
// result lower than the persisted record is replaced by the
// persisted state, and the database keeps the higher record
// untouched.
//
// When the higher persisted record points at a different contract
// than the one just read, adopting it is not the end: resolution
// immediately continues from the persisted record's pointer,
// because the contract it names may hold an even newer
// configuration. The comparison repeats until the two sides agree
// or a full pass adopts nothing higher. This fixpoint cannot
// oscillate: a pass continues the loop only when the persisted
// record is strictly newer than the walk's result, and adopting
// it raises the resolved version to the record's, so a further
// pass needs a still newer record; and regardless of how the
// record changes between passes, the pass counter forces the
// adopt-and-return branch once pass reaches maxMigrationHops, so
// a resolution runs at most maxMigrationHops+1 passes. The final
// adopted state is the version maximum across both sources.
//
// When the contract cannot be read at all, resolution fails: the
// persisted record is never adopted as a substitute for a live
// contract read.
func (f *FollowingRegistry) resolveLocked(ctx context.Context) error {
	f.cycle = nil
	for pass := 0; ; pass++ {
		saved, loadErr := f.loadSavedLocked(ctx)
		if loadErr != nil {
			// The cache could not be read or parsed. A live
			// contract read rescues the situation: the walk
			// proceeds without the record and the winner is
			// written back over the unreadable cache. Only when
			// the walk also fails is the load error surfaced.
			saved = nil
		}
		if saved != nil {
			if _, err := listCacheFrom(saved); err != nil {
				// A record whose measurement lists do not parse
				// is a loud failure when it would take part in
				// the resolution. As with a load error, a live
				// contract read rescues it by overwriting the
				// cache with the winner.
				loadErr = fmt.Errorf("persisted configuration has malformed measurement lists: %w", err)
				saved = nil
			}
		}
		if err := f.resolveWalkLocked(ctx, saved); err != nil {
			if loadErr != nil {
				return loadErr
			}
			return err
		}
		if loadErr != nil {
			// The walk succeeded: the malformed or unreadable
			// cache played no part, and the winner has been
			// written back over it.
			return nil
		}
		if saved == nil || f.resolved == nil || saved.Version <= f.resolved.Version {
			return nil
		}
		// The persisted record is newer than the configuration
		// the walk settled on. Adopting it ends the resolution
		// when it names the contract just read, or when the
		// re-resolution budget is spent: it is the highest state
		// seen. If installing it fails, the walk's result stays
		// in force for this round and the comparison runs again
		// on the next resolution; the persisted record was never
		// overwritten with the older state.
		if saved.samePointerAs(*f.resolved) || pass >= maxMigrationHops {
			_, err := f.adoptSavedStateLocked(saved)
			return err
		}
		// The persisted record names a different contract:
		// adopt it and immediately resolve again from its
		// pointer.
		ok, err := f.adoptSavedStateLocked(saved)
		if err != nil {
			return err
		}
		if !ok {
			return nil
		}
	}
}

// resolveWalkLocked performs one contract walk: it reads the
// contract chain starting from the last resolved location, or
// from the bootstrap location on first use, adopting each level
// that passes the adoption checks. saved is the persisted record
// loaded by resolveLocked, or nil.
func (f *FollowingRegistry) resolveWalkLocked(ctx context.Context, saved *ResolvedConfig) error {
	// Boot order: a persisted cache record, when one exists, is
	// the first dial — its chain pointer (RPC, chain id, contract)
	// is where resolution starts. The manifest bootstrap pointer
	// is used only when there is no cache record, and is never a
	// bypass around an existing cache. Once a configuration has
	// been resolved in this process, the walk continues from it.
	rpcURL := f.bootstrapRPC
	chainID := f.bootstrapChainID
	contract := f.bootstrapContract
	if saved != nil {
		rpcURL, chainID, contract = saved.RPC, saved.ChainID, saved.Contract
	}
	if f.resolved != nil {
		rpcURL, chainID, contract = f.resolved.RPC, f.resolved.ChainID, f.resolved.Contract
	}

	client, err := ethclient.Dial(rpcURL)
	if err != nil {
		return err
	}

	// The walk reads one contract level at a time and adopts each
	// level that passes the adoption checks: its version is not
	// below the highest version already adopted, its measurement
	// lists and upgrade target were read with it, and the adopted
	// record is the one persisted through the sink. A level that
	// is only reached or read without being adopted advances
	// nothing. When the walk stalls partway (the next level or
	// the next endpoint cannot be read), it settles on the last
	// level adopted in this walk, which is already in force; the
	// record from before the walk is never revived over an
	// adopted level. When no level in the walk is adopted, the
	// previously adopted state simply remains in force.
	//
	// The walk cannot spin forever on a cyclic successor chain:
	// it tracks the contract addresses it has visited, and a
	// successor pointing back at a visited address ends the walk
	// at that point, with the same stall semantics as any other
	// stall: the last adopted level stands, the resolution is not
	// failed, and the loop is recorded (see DetectedCycle) so an
	// operator can see the chain is cyclic and which contracts
	// form the loop. A contract naming itself as its successor
	// is not a cycle: it is the normal end of a chain. The hop
	// counter remains as a backstop for pathological chains that
	// never repeat an address.
	adopted := false
	hops := 0
	visited := make(map[common.Address]bool)
	var visitOrder []common.Address
	for {
		if !visited[contract] {
			visited[contract] = true
			visitOrder = append(visitOrder, contract)
		}
		// Read and adopt the level at contract. When the level
		// declares a different RPC endpoint for its chain, the
		// level is adopted as read through the serving endpoint
		// first, then re-read through the declared endpoint and
		// adopted again in that form; a failure during the
		// re-read leaves the serving form adopted.
		var lvl *levelState
		for {
			if hops >= maxMigrationHops {
				if adopted {
					return nil
				}
				return fmt.Errorf("contract migration did not settle within %d hops", maxMigrationHops)
			}
			hops++
			l, err := f.readLevelOnce(ctx, client, rpcURL, chainID, contract)
			if err != nil {
				if adopted {
					return nil
				}
				return err
			}
			if l.version < f.maxVersion {
				// Configuration rollback: this level's state is
				// older than a configuration already adopted. It
				// is not adopted and the walk makes no further
				// progress.
				if adopted {
					return nil
				}
				if f.active != nil {
					f.resolvedAt = time.Now()
					return nil
				}
				return fmt.Errorf("configuration rollback: contract version %d is below already-seen version %d", l.version, f.maxVersion)
			}
			f.adoptLevel(ctx, l, saved)
			adopted = true
			lvl = l
			if l.declaredRPC == "" || l.declaredRPC == rpcURL {
				break
			}
			nc, err := ethclient.Dial(l.declaredRPC)
			if err != nil {
				return nil // settle on the level as adopted
			}
			client, rpcURL, chainID = nc, l.declaredRPC, l.chainID
		}
		if lvl.successor == (common.Address{}) || lvl.successor == contract {
			// Settled: this is the active contract. A zero
			// successor and a self-successor are the normal end
			// of a chain, not a cycle.
			return nil
		}
		if visited[lvl.successor] {
			// The chain loops back to a contract this walk has
			// already read: following it would repeat the same
			// levels forever. The walk cannot proceed past this
			// point, so it settles on the last adopted level,
			// exactly as for any other stall, and records the
			// loop for the operator. Reaching this point means
			// the level just read was adopted (an unadopted
			// level returns from inside the read loop above and
			// its successor is never followed), so there is
			// always an adopted level to settle on.
			start := 0
			for i, a := range visitOrder {
				if a == lvl.successor {
					start = i
					break
				}
			}
			cycle := make([]common.Address, 0, len(visitOrder)-start+1)
			cycle = append(cycle, visitOrder[start:]...)
			cycle = append(cycle, lvl.successor)
			f.cycle = cycle
			return nil
		}
		contract = lvl.successor
	}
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
// persisted record) is served instead.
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
