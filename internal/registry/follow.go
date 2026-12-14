package registry

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"sort"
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
	// {"id": "node-id", "raft": "host:port"} entries naming the
	// cluster nodes. The id is the node's unique node ID (the
	// value it runs with as its Raft node ID); the raft field is
	// its advertised address. A node recognises its own entry
	// by ID only, never by address: the same node is reachable
	// under a name and under an IP, and another node may sit at
	// an address string equal to this node's own, so an address
	// can name a connection target but can never say which entry
	// is this node. Node addresses never carry a scheme in
	// configuration: node-to-node synchronisation is always WSS,
	// supplied by the programs. Like every configuration entry
	// it follows the same resolution rules: the manifest at
	// bootstrap, the contract once read, the local cache file
	// as the persisted record.
	//
	// The node list has one precedence rule of its own (it
	// applies to this entry only, not to the other entries):
	// the locally configured list — the value written into the
	// local configuration from the environment at build and
	// finalize time — governs only while no contract list has
	// been adopted: before the contract has been read, and
	// while the contract's entry is absent or an empty list.
	// The first non-empty contract list read is adopted and
	// persisted into the configuration cache, and from then on
	// the persisted copy governs, refreshed from the contract
	// on the follow cadence; the local value is never read
	// again. Only a run from an initial state (no persisted
	// configuration) returns to the local list. See
	// FollowingRegistry.Nodes.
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

// NodeEntry is one entry of the contract's node list. ID is the
// node's unique node ID; it is the only field that identifies
// which node the entry names. Raft is the node's advertised
// address, a bare host:port without a scheme whose host part may
// be a domain name or an IP; it names where the node is dialed,
// never which node it is.
type NodeEntry struct {
	ID   string `json:"id"`
	Raft string `json:"raft"`
}

// SetLocalNodes installs the locally configured node list: the
// value the deployment's local configuration carries (written
// from the environment at build and finalize time). It is the
// node list's bootstrap value only — see Nodes for the
// precedence it takes part in. It is set once, before the first
// resolution, and never changes afterwards.
func (f *FollowingRegistry) SetLocalNodes(nodes []NodeEntry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.localNodes = slices.Clone(nodes)
}

// Nodes returns the node list in force, under the node list's
// own precedence (see KeyNodes): a non-empty contract list,
// once read, is adopted — merged into the resolved
// configuration and persisted through the configuration sink,
// in the same cache record as every other adopted state — and
// governs from then on, refreshed by later contract reads.
// While no contract list has been adopted (the contract not yet
// read, or its entry absent, or its entry an empty list), the
// adopted record's persisted list governs when one exists, and
// the locally configured list governs otherwise. A malformed
// contract entry fails loudly: it is a defect to fix, not an
// empty list to fall back from.
func (f *FollowingRegistry) Nodes(ctx context.Context) ([]NodeEntry, error) {
	reg, err := f.ensure(ctx)
	if err == nil {
		b, err := reg.GetConfig(ctx, KeyNodes)
		if err != nil {
			return nil, err
		}
		if len(b) > 0 {
			nodes, err := ParseNodeList(b)
			if err != nil {
				return nil, err
			}
			if len(nodes) > 0 {
				f.adoptContractNodes(ctx, nodes)
				return nodes, nil
			}
		}
	}
	if adopted := f.adoptedNodes(ctx); len(adopted) > 0 {
		return adopted, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.localNodes), nil
}

// adoptContractNodes merges a contract node list just read into
// the resolved configuration and persists the merged record
// through the sink, so the list lives in the same cache record
// as the rest of the adopted state and survives restarts. A
// failed save is retried by the next resolution, like every
// other save in this follower (see adoptLevel).
func (f *FollowingRegistry) adoptContractNodes(ctx context.Context, nodes []NodeEntry) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.resolved == nil || slices.Equal(f.resolved.Nodes, nodes) {
		return
	}
	cp := *f.resolved
	cp.Nodes = slices.Clone(nodes)
	f.resolved = &cp
	if h := f.sink.Load(); h != nil {
		if err := h.sink.Save(ctx, cp); err == nil {
			f.savedOK = true
		} else {
			f.savedOK = false // retried on the next resolution
		}
	} else {
		f.savedOK = true // no sink: nothing to persist
	}
}

// adoptedNodes returns the node list of the adopted
// configuration: the in-memory resolved record's list when one
// has been adopted, otherwise the persisted record's — the copy
// in this service's encrypted partition, which governs from a
// restart until a contract read refreshes it.
func (f *FollowingRegistry) adoptedNodes(ctx context.Context) []NodeEntry {
	f.mu.Lock()
	if f.resolved != nil && len(f.resolved.Nodes) > 0 {
		nodes := slices.Clone(f.resolved.Nodes)
		f.mu.Unlock()
		return nodes
	}
	f.mu.Unlock()
	saved, err := f.loadSavedLocked(ctx)
	if err == nil && saved != nil && len(saved.Nodes) > 0 {
		return slices.Clone(saved.Nodes)
	}
	return nil
}

// ParseNodeList parses the contract node list value. Every entry
// must carry its node's unique ID: an entry without one is
// malformed configuration and is rejected by name, because there
// is no sound way to tell whether such an entry names this node
// or another — falling back to comparing addresses would be
// exactly the unsound rule the ID exists to replace. Entry
// addresses are passed through unchanged: the host part may be a
// domain name (the deployment form, so manifests can pin names
// and only DNS answers change) or an IP, and name resolution
// happens in the system resolver at connection time.
func ParseNodeList(b []byte) ([]NodeEntry, error) {
	var nodes []NodeEntry
	if err := json.Unmarshal(b, &nodes); err != nil {
		return nil, fmt.Errorf("parse contract node list: %w", err)
	}
	for i, n := range nodes {
		if n.ID == "" {
			return nil, fmt.Errorf("parse contract node list: entry %d (raft %q) has no node id: malformed configuration", i, n.Raft)
		}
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
	// The measurement list and upgrade target from the same
	// contract read, persisted with the configuration so the cache
	// record holds everything the version comparison needs. They
	// are not part of the configuration identity
	// (see ID): the identity binds where the configuration came
	// from and its version, and the list is read from that same
	// contract state.
	NodeMeasurements []string `json:"nodeMeasurements,omitempty"`
	UpgradeTarget    string   `json:"upgradeTarget,omitempty"`
	HasUpgradeTarget bool     `json:"hasUpgradeTarget,omitempty"`
	// Nodes is the contract node list adopted with this
	// configuration, persisted in the same record so the list
	// in force survives restarts in the service's encrypted
	// partition. Empty means no contract list has been adopted
	// into this record; the locally configured list then
	// governs (see Nodes).
	Nodes []NodeEntry `json:"nodes,omitempty"`
}

// sameCoreAs reports whether two resolved configurations agree on
// the fields that make up the configuration identity.
func (c ResolvedConfig) sameCoreAs(o ResolvedConfig) bool {
	return c.RPC == o.RPC && c.ChainID == o.ChainID && c.Contract == o.Contract && c.Version == o.Version
}

// sameRecordAs reports whether two resolved configurations are the
// same record in full: the identity fields and the persisted
// measurement list and upgrade target.
func (c ResolvedConfig) sameRecordAs(o ResolvedConfig) bool {
	return c.sameCoreAs(o) &&
		slices.Equal(c.NodeMeasurements, o.NodeMeasurements) &&
		c.UpgradeTarget == o.UpgradeTarget &&
		c.HasUpgradeTarget == o.HasUpgradeTarget &&
		slices.Equal(c.Nodes, o.Nodes)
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

// listCache is the last known copy of the measurement list, from a
// successful contract read or from the persisted record.
type listCache struct {
	nodes   [][32]byte
	upgrade [32]byte
	hasUp   bool
}

func (c *listCache) applyTo(cfg *ResolvedConfig) {
	cfg.NodeMeasurements = hexMeasurements(c.nodes)
	if c.hasUp {
		cfg.UpgradeTarget = FormatMeasurement(c.upgrade)
		cfg.HasUpgradeTarget = true
	} else {
		cfg.UpgradeTarget = ""
		cfg.HasUpgradeTarget = false
	}
}

func listCacheFrom(cfg *ResolvedConfig) (*listCache, error) {
	if len(cfg.NodeMeasurements) == 0 && !cfg.HasUpgradeTarget {
		return nil, nil
	}
	nodes, err := parseHexMeasurements(cfg.NodeMeasurements)
	if err != nil {
		return nil, err
	}
	c := &listCache{nodes: nodes, hasUp: cfg.HasUpgradeTarget}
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
	if len(c.nodes) != len(o.nodes) || c.hasUp != o.hasUp || c.upgrade != o.upgrade {
		return false
	}
	for i := range c.nodes {
		if c.nodes[i] != o.nodes[i] {
			return false
		}
	}
	return true
}

// ID is the configuration identity: two nodes may connect only
// when the configuration they resolved from the contract is the
// same, which is checked by comparing IDs during the RA-TLS
// handshake. The identity covers the whole accepted state a
// peer's behaviour depends on: the chain id and contract address
// (which instance this is), the configuration version, the node
// measurement list, and the upgrade target. Two resolutions of
// the same contract state therefore have the same identity even
// at equal versions with different lists, and different lists or
// targets at the same version are different configurations. The
// RPC endpoint string is NOT part of the identity: the same
// contract state read through a different endpoint spelling, or
// a different endpoint serving the same chain, is the same
// configuration.
func (c ResolvedConfig) ID() [32]byte {
	nodes := slices.Clone(c.NodeMeasurements)
	sort.Strings(nodes)
	target := ""
	if c.HasUpgradeTarget {
		target = strings.ToLower(c.UpgradeTarget)
	}
	canon := fmt.Sprintf("chainId=%d;contract=%s;version=%d;nodes=%s;upgradeTarget=%s",
		c.ChainID, strings.ToLower(c.Contract.Hex()), c.Version, strings.Join(nodes, ","), target)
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
	// localNodes is the locally configured node list, the node
	// list's bootstrap value. It governs only until a contract
	// list is adopted and persisted; see Nodes.
	localNodes []NodeEntry
	// maxVersion is the highest configuration version ever adopted
	// (or loaded from the sink). A resolution below it is a
	// rollback and is never adopted.
	maxVersion uint64
	// cached holds the last known measurement lists, served when
	// the contract cannot be read.
	cached *listCache
	// cycle holds the successor cycle that terminated a walk
	// during the most recent COMPLETED resolution, in walk order
	// with the first address repeated at the end to close the
	// loop, or nil when the last completed resolution met no
	// cycle. A failed resolution never touches it: the record of
	// a misconfiguration an operator must fix is not erased by a
	// later outage. See DetectedCycle.
	cycle []common.Address
	// rollbackSeen, rollbackFloor and rollbackOK record the most
	// recent rollback a walk detected: a level presenting a
	// configuration version (rollbackSeen) below the highest
	// version this follower has adopted (rollbackFloor). See
	// DetectedRollback.
	rollbackSeen  uint64
	rollbackFloor uint64
	rollbackOK    bool
	// truncated records that the most recent completed walk was
	// cut short by the hop budget after having adopted a level:
	// it settled on the adopted level, but the chain was not
	// followed to its end. See DetectedTruncation.
	truncated bool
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
// completed resolution met no cycle. A failed or stalled
// resolution does not clear the record: only a resolution whose
// walk followed its chain to the end replaces it.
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

// DetectedRollback reports the most recent rollback a walk
// detected: a level presenting a configuration version (seen)
// below the highest version this follower has already adopted
// (floor). The level was not adopted — the version only ever
// moves from low to high — and the detection is recorded so the
// refresh path can surface it: a chain serving an older
// configuration than the accepted one is not indistinguishable
// from a clean resolution. ok is false when no rollback has
// been detected.
func (f *FollowingRegistry) DetectedRollback() (seen, floor uint64, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.rollbackSeen, f.rollbackFloor, f.rollbackOK
}

// DetectedTruncation reports whether the most recent completed
// walk was cut short by the hop budget after having adopted a
// level: the walk settled on the adopted level, but the chain
// continues past what was examined, so a newer configuration
// may exist beyond the budget.
func (f *FollowingRegistry) DetectedTruncation() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.truncated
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

// maxLevelReads bounds how many times one level may be re-read
// through the endpoints it declares before the walk settles on
// the form already adopted. It is not a hop: hops count distinct
// levels. It exists so a level whose declared endpoint keeps
// changing cannot spin the walk inside one level forever.
const maxLevelReads = 8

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
	// current values. The entry is a uint256: a value exceeding
	// 64 bits is malformed configuration, rejected by name —
	// never silently truncated into a plausible chain id.
	if b, err := reg.GetConfig(ctx, KeyChainID); err != nil {
		return nil, err
	} else if len(b) > 0 {
		if len(b) != 32 {
			return nil, fmt.Errorf("contract chainId config has %d bytes", len(b))
		}
		v := new(big.Int).SetBytes(b)
		if !v.IsUint64() {
			return nil, fmt.Errorf("contract chainId config value exceeds 64 bits: malformed configuration")
		}
		chainID = v.Uint64()
	}
	// In contract mode there is always a chain configuration: a
	// chain id of 0 is a defect, never a "no chain check" mode.
	// The check against the RPC endpoint is unconditional, and
	// compares full values: a served chain id beyond 64 bits
	// cannot truncate into a match either.
	if chainID == 0 {
		return nil, fmt.Errorf("chain id is 0: the chain configuration is missing or malformed")
	}
	actual, err := client.ChainID(ctx)
	if err != nil {
		return nil, err
	}
	if actual.Cmp(new(big.Int).SetUint64(chainID)) != 0 {
		return nil, fmt.Errorf("chain id mismatch: configuration says %d, RPC serves %s", chainID, actual)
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
	nodeList, err := reg.NodeMeasurements(ctx)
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
		lists:       &listCache{nodes: nodeList, upgrade: up, hasUp: hasUp},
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
	// The node list adopted with the configuration is carried
	// over: the walk does not read the nodes entry (it is read
	// and merged by Nodes), and re-adopting a level must not
	// drop the list the record already holds.
	if f.resolved != nil {
		resolved.Nodes = f.resolved.Nodes
	}
	if len(resolved.Nodes) == 0 && saved != nil {
		resolved.Nodes = saved.Nodes
	}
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
	obs := &walkObservations{}
	defer obs.commit(f)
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
		if err := f.resolveWalkLocked(ctx, saved, obs); err != nil {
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

// walkObservations collects what the walks of one resolution
// observed — a successor cycle, a rollback, a hop-budget
// truncation — for the follower to record. A resolution may run
// several walks (the persisted-record fixpoint re-walks from an
// adopted record's pointer), and the records describe the
// resolution as a whole. commit applies them as documented
// there: a failed or merely stalled resolution must not erase
// the record of a misconfiguration an operator still has to
// fix.
type walkObservations struct {
	// cycle is set by any walk of the resolution that met a
	// successor cycle.
	cycle []common.Address
	// cleanSettle is set when a walk reached the end of the
	// chain it followed (a level with no successor, or a
	// self-successor): the followed chain, as examined, has no
	// cycle and was not truncated.
	cleanSettle bool
	trunc       bool
	rbSeen      uint64
	rbFloor     uint64
	rbOK        bool
}

func (o *walkObservations) commit(f *FollowingRegistry) {
	// A rollback detection is recorded whenever it was made,
	// even on a resolution that then failed: it never erases
	// anything.
	if o.rbOK {
		f.rollbackSeen, f.rollbackFloor, f.rollbackOK = o.rbSeen, o.rbFloor, true
	}
	if o.cleanSettle {
		// A walk followed its chain to the end: any earlier
		// cycle or truncation record no longer describes the
		// chain as it now stands.
		f.cycle = nil
		f.truncated = false
		return
	}
	if o.cycle != nil {
		f.cycle = o.cycle
	}
	if o.trunc {
		f.truncated = true
	}
}

// resolveWalkLocked performs one contract walk: it reads the
// contract chain starting from the last resolved location, or
// from the bootstrap location on first use, adopting each level
// that passes the adoption checks. saved is the persisted record
// loaded by resolveLocked, or nil. Observations are accumulated
// into obs, which resolveLocked commits when the resolution
// ends.
func (f *FollowingRegistry) resolveWalkLocked(ctx context.Context, saved *ResolvedConfig, obs *walkObservations) error {
	return f.walkLocked(ctx, saved, obs)
}

func (f *FollowingRegistry) walkLocked(ctx context.Context, saved *ResolvedConfig, obs *walkObservations) error {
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
	// it tracks the (chain id, contract address) pairs it has
	// visited — the same address on a different chain is a
	// different level — and a successor pointing back at a
	// visited level ends the walk at that point, with the same
	// stall semantics as any other stall: the last adopted level
	// stands, the resolution is not failed, and the loop is
	// recorded (see DetectedCycle) so an operator can see the
	// chain is cyclic and which contracts form the loop. A
	// contract naming itself as its successor is not a cycle: it
	// is the normal end of a chain. The hop counter remains as a
	// backstop for pathological chains that never repeat a level;
	// it counts distinct levels, so re-reading one level through
	// the RPC endpoint it declares is not a second hop.
	adopted := false
	hops := 0
	type levelKey struct {
		chainID uint64
		addr    common.Address
	}
	visited := make(map[levelKey]bool)
	var visitOrder []levelKey
	for {
		key := levelKey{chainID, contract}
		if !visited[key] {
			visited[key] = true
			visitOrder = append(visitOrder, key)
		}
		if hops >= maxMigrationHops {
			if adopted {
				// The budget ended a walk that had adopted:
				// it settles on the adopted level, and the
				// truncation is recorded — the chain continues
				// past what was examined.
				obs.trunc = true
				return nil
			}
			return fmt.Errorf("contract migration did not settle within %d hops", maxMigrationHops)
		}
		hops++
		// Read and adopt the level at contract. When the level
		// declares a different RPC endpoint for its chain, the
		// level is adopted as read through the serving endpoint
		// first, then re-read through the declared endpoint and
		// adopted again in that form; a failure during the
		// re-read leaves the serving form adopted.
		var lvl *levelState
		reads := 0
		for {
			reads++
			if reads > maxLevelReads {
				// The level keeps declaring further endpoints
				// without settling: settle on the form already
				// adopted, as for a failed re-read. (Reaching
				// the cap means earlier reads succeeded and
				// were adopted, so lvl is set.)
				return nil
			}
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
				// progress. The detection is recorded (see
				// DetectedRollback): a chain serving an older
				// configuration than the accepted one must not
				// look like a clean resolution.
				obs.rbSeen, obs.rbFloor, obs.rbOK = l.version, f.maxVersion, true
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
			obs.cleanSettle = true
			return nil
		}
		if visited[levelKey{lvl.chainID, lvl.successor}] {
			// The chain loops back to a level this walk has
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
			for i, k := range visitOrder {
				if k.addr == lvl.successor && k.chainID == lvl.chainID {
					start = i
					break
				}
			}
			cycle := make([]common.Address, 0, len(visitOrder)-start+1)
			for _, k := range visitOrder[start:] {
				cycle = append(cycle, k.addr)
			}
			cycle = append(cycle, lvl.successor)
			obs.cycle = cycle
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

// readPair reads the node list and the upgrade target from one
// contract binding as one pair. The two values are only ever
// used together, and they are only ever cached together: a pair
// assembled from two reads at different times could name a
// combination that never coexisted on-chain.
func readPair(ctx context.Context, reg *EthRegistry) ([][32]byte, [32]byte, bool, error) {
	nodes, err := reg.NodeMeasurements(ctx)
	if err != nil {
		return nil, [32]byte{}, false, err
	}
	up, has, err := reg.UpgradeTarget(ctx)
	if err != nil {
		return nil, [32]byte{}, false, err
	}
	return nodes, up, has, nil
}

// ReadSnapshot reads the node list and the upgrade target from
// ONE resolution: a single ensure (one locked follow of the
// contract chain) and one paired read of the resolved contract,
// so the pair a caller assembles a Snapshot from always
// coexisted. It is the combined read Holder.Refresh prefers.
// When the contract cannot be read, the last complete adopted
// pair (from a successful paired read, an adopted level, or the
// persisted record) is served instead — never a pair assembled
// field by field from different reads.
func (f *FollowingRegistry) ReadSnapshot(ctx context.Context) ([][32]byte, [32]byte, bool, error) {
	reg, err := f.ensure(ctx)
	if err == nil {
		var nodes [][32]byte
		var up [32]byte
		var has bool
		nodes, up, has, err = readPair(ctx, reg)
		if err == nil {
			f.storeCachedLists(&listCache{nodes: nodes, upgrade: up, hasUp: has})
			return nodes, up, has, nil
		}
	}
	if c := f.cachedLists(); c != nil {
		return c.nodes, c.upgrade, c.hasUp, nil
	}
	return nil, [32]byte{}, false, err
}

// NodeMeasurements implements Registry. When the contract cannot be
// read, the last known list (from a successful read, or from the
// persisted record) is served instead.
func (f *FollowingRegistry) NodeMeasurements(ctx context.Context) ([][32]byte, error) {
	nodes, _, _, err := f.ReadSnapshot(ctx)
	return nodes, err
}

// UpgradeTarget implements Registry, with the same fallback
// behaviour as NodeMeasurements.
func (f *FollowingRegistry) UpgradeTarget(ctx context.Context) ([32]byte, bool, error) {
	_, up, has, err := f.ReadSnapshot(ctx)
	return up, has, err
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
