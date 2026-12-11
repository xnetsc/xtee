// Package ratlsboot assembles an RA-TLS identity, verifier, and
// measurement registry for a process. It is shared by rqlited and
// the trusted framework host.
//
// Configuration resolution follows one rule: the contract is the
// highest trust anchor. Bootstrap values (RPC, chain id, contract
// address) come from the caller's configuration, which in deployment
// is written in the Gramine manifest; any item the caller did not
// set is taken from the environment. Those values only locate the
// first contract read. Once the contract has been read, its data is
// the only configuration used from then on: the reader follows
// contract migration, persists the resolved configuration to the
// local database service (see SetConfigSink), and starts from that
// persisted state on later runs.
package ratlsboot

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/rqlite/rqlite/v10/internal/clock"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

// Params configures Setup. Empty fields fall back to the environment
// variables RATLS_REGISTRY_RPC, RATLS_CONTRACT_ADDR, and
// RATLS_CHAIN_ID.
type Params struct {
	SoftNodeFile  string
	RegistryFile  string
	RegistryRPC   string
	ContractAddr  string
	ChainID       uint64
	RefreshPeriod time.Duration
	// TCBPolicyJSON is the bootstrap TCB policy for DCAP
	// collateral verification (JSON, the ratls.TCBPolicy shape).
	// Like the other bootstrap values it only stands until the
	// contract has been read: the contract's policy entry replaces
	// it, under the same resolution rules as every other
	// configuration item.
	TCBPolicyJSON string
	// CollateralBaseURL is the bootstrap base URL of the PCS
	// endpoint DCAP collateral is fetched from (Intel PCS in
	// production). Collateral is always fetched and always
	// evaluated; this value only names the endpoint. Like every
	// other bootstrap value it only stands until the contract has
	// been read: the contract's collateral URL entry replaces it,
	// under the same resolution rules. Empty everywhere leaves
	// the provider on the default Intel PCS endpoint.
	CollateralBaseURL string
	// NTPServers is the bootstrap NTP server list for the
	// coordinated clock (host or host:port entries). Like every
	// other bootstrap value it only stands until the contract has
	// been read: the contract's NTP server entry replaces it,
	// under the same resolution rules. Empty means no NTP
	// discipline: the clock anchors to the system time at startup
	// and runs on monotonic progression.
	NTPServers []string
}

// Boot is the assembled RA-TLS state for one process.
type Boot struct {
	Verifier   *ratls.Verifier
	Holder     *registry.Holder
	Classifier *registry.NodeClassifier
	Peers      *ratls.PeerTable
	// Clock is the process's coordinated clock. Every absolute
	// time in the process (session and token expiry, certificate
	// validity windows, the time handed to business libraries)
	// comes from it, never from the system wall clock directly.
	Clock *clock.Clock

	// httpVerifier is the verifier for the database HTTP listener:
	// identical to Verifier except that it accepts client
	// certificates carrying no configuration identity yet, so a
	// framework host can read the cached configuration from the
	// database before it has adopted it (see
	// ratls.Verifier.AcceptMissingConfigID).
	httpVerifier *ratls.Verifier
	// configLoadVerifier verifies peers for the configuration
	// cache connection only: quote chains are fully verified, but
	// neither list membership nor configuration identity can be
	// checked before the cached configuration has been read, by
	// construction. It is never used for session or business data.
	configLoadVerifier *ratls.Verifier

	// Software reports whether quotes come from the software source.
	// HardwareErr is the error the hardware attempt produced.
	Software    bool
	HardwareErr error
	// RegistryErr records the last registry resolution error, for
	// example while the contract has not been read yet.
	RegistryErr error

	identity atomic.Pointer[ratls.Identity]
	configID atomic.Pointer[configIDValue]
	source   *ratls.HardwareFirstSource
	follower *registry.FollowingRegistry
	filePath string
	params   Params
}

type configIDValue struct{ id [32]byte }

// Identity returns the current identity. It changes when the
// resolved configuration changes and the identity is re-issued.
func (b *Boot) Identity() *ratls.Identity { return b.identity.Load() }

// ConfigID returns the identity of the configuration this process
// has resolved, and whether one is known.
func (b *Boot) ConfigID() ([32]byte, bool) {
	v := b.configID.Load()
	if v == nil {
		return [32]byte{}, false
	}
	return v.id, true
}

// SetConfigSink sets the sink persisting the resolved configuration
// to the local database service, and refreshes so the current state
// is persisted.
func (b *Boot) SetConfigSink(ctx context.Context, sink registry.ConfigSink) {
	if b.follower != nil {
		b.follower.SetConfigSink(sink)
		_ = b.Holder.Refresh(ctx)
		b.maybeRotate(ctx)
	}
}

// Nodes returns the node list from the contract configuration, or
// nil when there is none (or no contract registry is in use).
func (b *Boot) Nodes() []registry.NodeEntry {
	if b.follower == nil {
		return nil
	}
	nodes, err := b.follower.Nodes(context.Background())
	if err != nil {
		return nil
	}
	return nodes
}

// Refresh re-reads the registry lists.
func (b *Boot) Refresh(ctx context.Context) error { return b.Holder.Refresh(ctx) }

func envFallback(p *Params) {
	if p.RegistryRPC == "" {
		p.RegistryRPC = os.Getenv("RATLS_REGISTRY_RPC")
	}
	if p.ContractAddr == "" {
		p.ContractAddr = os.Getenv("RATLS_CONTRACT_ADDR")
	}
	if p.ChainID == 0 {
		if v := os.Getenv("RATLS_CHAIN_ID"); v != "" {
			if n, err := strconv.ParseUint(v, 10, 64); err == nil {
				p.ChainID = n
			}
		}
	}
	if p.TCBPolicyJSON == "" {
		p.TCBPolicyJSON = os.Getenv("RATLS_TCB_POLICY")
	}
	if p.CollateralBaseURL == "" {
		p.CollateralBaseURL = os.Getenv("RATLS_COLLATERAL_URL")
	}
	if len(p.NTPServers) == 0 {
		p.NTPServers = SplitList(os.Getenv("RATLS_NTP_SERVERS"))
	}
}

// SplitList splits a comma-separated configuration value into its
// non-empty, whitespace-trimmed entries.
func SplitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// now returns the coordinated time, or the system wall clock when
// the clock has not been built yet.
func (b *Boot) now() time.Time {
	if b.Clock != nil {
		return b.Clock.Now()
	}
	return time.Now()
}

// Setup resolves the registry, generates the process identity
// (trying the real hardware quote first), and starts keeping the
// registry refreshed in the background until ctx is done. When the
// resolved configuration changes, the identity is re-issued so that
// new connections carry and require the new configuration identity.
func Setup(ctx context.Context, p Params) (*Boot, error) {
	envFallback(&p)

	var soft ratls.QuoteSource
	// The verifier's anchor hook is installed only in software
	// quote mode, from the software node configuration itself:
	// the stub arrives with the software quote source and with
	// nothing else. In hardware mode there is no hook and every
	// chain must anchor at the embedded Intel SGX Root CA.
	var anchorHook func() *x509.Certificate
	if p.SoftNodeFile != "" {
		nf, err := ratls.ReadSoftNodeFile(p.SoftNodeFile)
		if err != nil {
			return nil, fmt.Errorf("read soft node file: %w", err)
		}
		src, err := nf.Source()
		if err != nil {
			return nil, fmt.Errorf("soft node file: %w", err)
		}
		soft = src
		if nf.RootPEM != "" {
			block, _ := pem.Decode([]byte(nf.RootPEM))
			if block == nil {
				return nil, fmt.Errorf("soft node file: root is not PEM")
			}
			rootCert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("soft node file: parse root: %w", err)
			}
			anchorHook = func() *x509.Certificate { return rootCert }
		}
	}

	b := &Boot{Peers: ratls.NewPeerTable(), filePath: p.RegistryFile, params: p}

	var reg registry.Registry
	switch {
	case p.RegistryFile != "":
		reg = &registry.FileRegistry{Path: p.RegistryFile}
	case p.RegistryRPC != "" && p.ContractAddr != "":
		b.follower = registry.NewFollowingRegistry(p.RegistryRPC, p.ChainID, common.HexToAddress(p.ContractAddr))
		reg = b.follower
	default:
		return nil, fmt.Errorf("no measurement registry configured: set a registry file or contract RPC and address")
	}
	b.Holder = registry.NewHolder(reg)
	// A process that has not read the contract yet holds only its
	// local (manifest or environment) configuration. Until its first
	// successful contract read it cannot connect to any peer that
	// has already synced with the contract: the measurement lists
	// are empty, so every peer is rejected, and its own certificate
	// carries no configuration identity, so updated peers reject it.
	// That state is not fatal: the background refresher keeps
	// reading the contract, and the identity is re-issued as soon as
	// the resolved configuration is known. Only then does the
	// database table become usable as the local fallback cache.
	if err := b.Holder.Refresh(ctx); err != nil {
		b.RegistryErr = err
	} else if err := b.updateConfigID(); err != nil {
		b.RegistryErr = err
	}

	// The coordinated clock is built after the first registry
	// refresh attempt, because its server list follows the same
	// rules as every other configuration item: the contract's list
	// replaces the bootstrap list as soon as the follower has read
	// it, and the bootstrap list applies until then (the bootstrap
	// isolation rule). When servers are configured, the initial
	// synchronisation runs here and its failure fails Setup: a
	// process whose configured time source is entirely unreachable
	// must not start. Background failures after startup are fatal
	// through the clock's onFatal callback, which logs the cause
	// and the key values to stderr and exits.
	ntpServers := p.NTPServers
	if b.follower != nil {
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		if list, ok, err := b.follower.NTPServers(rctx); err == nil && ok {
			ntpServers = list
		}
		cancel()
	}
	clk := clock.New(ntpServers, func(err error) {
		log.Fatalf("coordinated clock fatal, process exiting: %v", err)
	})
	if len(ntpServers) > 0 {
		if err := clk.Sync(); err != nil {
			return nil, fmt.Errorf("NTP coordinated clock initialisation failed: %w", err)
		}
	}
	clk.Start(ctx)
	b.Clock = clk

	source := &ratls.HardwareFirstSource{
		Hardware: ratls.GramineQuoteSource{},
		Software: soft,
	}
	b.source = source
	cfgID, _ := b.ConfigID()
	id, err := ratls.GenerateIdentityAt(source, cfgID, clk.Now())
	if err != nil {
		return nil, fmt.Errorf("generate RA-TLS identity: %w", err)
	}
	b.identity.Store(id)
	b.Software, b.HardwareErr = source.UsedSoftware()

	// DCAP collateral: the provider is created unconditionally.
	// Collateral is fetched from the configured PCS endpoint and
	// evaluated on every verification; there is no configuration
	// without a provider. The base URL resolves like every other
	// configuration item: the contract's collateral URL entry
	// when the follower has read one, then the bootstrap value,
	// then (inside the provider, for an empty URL) the default
	// Intel PCS endpoint. The policy getter follows the same
	// rules: the contract's policy when the follower has one,
	// then the bootstrap value, then (signalled by returning
	// false) the strict default in the verifier.
	collateralURL := p.CollateralBaseURL
	if b.follower != nil {
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		if u, ok, err := b.follower.CollateralURL(rctx); err == nil && ok {
			collateralURL = u
		}
		cancel()
	}
	collateral := ratls.NewHTTPCollateralProvider(collateralURL)
	var bootstrapPolicy *ratls.TCBPolicy
	if p.TCBPolicyJSON != "" {
		var bp ratls.TCBPolicy
		if err := json.Unmarshal([]byte(p.TCBPolicyJSON), &bp); err != nil {
			return nil, fmt.Errorf("parse bootstrap TCB policy: %w", err)
		}
		bootstrapPolicy = &bp
	}
	policyFn := func() (ratls.TCBPolicy, bool) {
		if b.follower != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if pol, ok, err := b.follower.TCBPolicy(ctx); err == nil && ok {
				return pol, true
			}
		}
		if bootstrapPolicy != nil {
			return *bootstrapPolicy, true
		}
		return ratls.TCBPolicy{}, false
	}
	b.Verifier = &ratls.Verifier{AnchorHook: anchorHook, ExpectedConfigID: b.ConfigID, Collateral: collateral, Policy: policyFn, Now: clk.Now}
	b.httpVerifier = &ratls.Verifier{AnchorHook: anchorHook, ExpectedConfigID: b.ConfigID, Collateral: collateral, Policy: policyFn, AcceptMissingConfigID: true, Now: clk.Now}
	b.configLoadVerifier = &ratls.Verifier{AnchorHook: anchorHook, Collateral: collateral, Policy: policyFn, Now: clk.Now}
	b.Classifier = &registry.NodeClassifier{Own: id.Measurement, Holder: b.Holder}

	period := p.RefreshPeriod
	if period <= 0 {
		period = 30 * time.Second
	}
	go func() {
		t := time.NewTicker(period)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if err := b.Holder.Refresh(ctx); err == nil {
					b.RegistryErr = nil
					b.maybeRotate(ctx)
				} else {
					b.RegistryErr = err
				}
			}
		}
	}()
	return b, nil
}

// updateConfigID recomputes the configuration identity from the
// registry source.
func (b *Boot) updateConfigID() error {
	if b.follower != nil {
		if id, ok := b.follower.ConfigID(); ok {
			b.configID.Store(&configIDValue{id: id})
			return nil
		}
		return fmt.Errorf("registry contract has not resolved yet")
	}
	raw, err := os.ReadFile(b.filePath)
	if err != nil {
		return err
	}
	b.configID.Store(&configIDValue{id: sha256.Sum256(raw)})
	return nil
}

// maybeRotate re-issues the identity when the resolved configuration
// has changed since the current identity was issued.
func (b *Boot) maybeRotate(ctx context.Context) {
	if err := b.updateConfigID(); err != nil {
		return
	}
	cfgID, ok := b.ConfigID()
	if !ok {
		return
	}
	cur := b.Identity()
	if cur != nil && cur.ConfigID == cfgID {
		return
	}
	id, err := ratls.GenerateIdentityAt(b.source, cfgID, b.now())
	if err != nil {
		return
	}
	b.identity.Store(id)
	if b.Classifier != nil {
		b.Classifier.Own = id.Measurement
	}
}

// NodeServerConfig is the RA-TLS configuration for node-to-node
// listeners: full peers and the contract's upgrade target may
// connect.
func (b *Boot) NodeServerConfig() *tls.Config {
	return b.Verifier.ServerConfigDynamic(b.Identity, b.Classifier.Policy())
}

// NodeClientConfig is the RA-TLS configuration for node-to-node
// dialing, under the same policy as NodeServerConfig.
func (b *Boot) NodeClientConfig() *tls.Config {
	return b.Verifier.ClientConfigDynamic(b.Identity, b.Classifier.Policy())
}

// HTTPServerConfig is the RA-TLS configuration for the database HTTP
// listener: only clients in the contract whitelist may connect.
func (b *Boot) HTTPServerConfig() *tls.Config {
	return b.httpVerifier.ServerConfigDynamic(b.Identity, b.Holder.ClientPolicy())
}

// ConfigLoadConfig is the RA-TLS configuration for the connection
// that reads and writes the cached configuration row in the
// database (the registry.ConfigSink transport) before the
// configuration has been adopted. Quote verification is complete;
// list membership and configuration identity are not checked,
// because both are exactly what the cached row provides. Callers
// must use it for the configuration row only, never for session or
// business data: those use DBClientConfig, which is strict.
func (b *Boot) ConfigLoadConfig() *tls.Config {
	return b.configLoadVerifier.ClientConfigDynamic(b.Identity, nil)
}

// DBClientConfig is the RA-TLS configuration for connecting to a
// database node: only nodes in the contract database list may be
// connected to.
func (b *Boot) DBClientConfig() *tls.Config {
	return b.Verifier.ClientConfigDynamic(b.Identity, b.Holder.DBPolicy())
}

// CertificateDER returns the current identity certificate, DER
// encoded. Together with Sign it implements the app gateway's
// AuthSigner interface: the framework host signs its /auth
// responses with the identity, and clients verify the signature
// against the certificate (and the quote inside it).
func (b *Boot) CertificateDER() []byte {
	id := b.Identity()
	if id == nil || len(id.Certificate.Certificate) == 0 {
		return nil
	}
	return id.Certificate.Certificate[0]
}

// Sign signs a digest with the current identity's ML-DSA private
// key. The key is never exposed and never leaves process memory;
// only signatures come out.
func (b *Boot) Sign(digest []byte) ([]byte, error) {
	id := b.Identity()
	if id == nil {
		return nil, errors.New("ratlsboot: no identity")
	}
	return id.PrivateKey.Sign(rand.Reader, digest, nil)
}

// MuxPeerCallback returns the callback that records accepted node
// connections into the peer table, for tcp.NewTLSMuxWithConfig.
func (b *Boot) MuxPeerCallback() func(net.Addr, tls.ConnectionState) {
	return b.Peers.Callback(b.Verifier)
}

// WSPeerCallback returns the callback that records accepted WSS
// node connections into the peer table, for wstransport.NewServer.
func (b *Boot) WSPeerCallback() func(string, *tls.ConnectionState) {
	return func(remoteAddr string, state *tls.ConnectionState) {
		if state == nil || len(state.PeerCertificates) == 0 {
			return
		}
		if m, err := b.Verifier.VerifyLeaf(state.PeerCertificates[0]); err == nil {
			b.Peers.Set(remoteAddr, m)
		}
	}
}
