// Package ratlsboot assembles an RA-TLS identity, verifier, and
// measurement registry for a process. It is shared by rqlited and
// the trusted framework host.
//
// Configuration resolution follows one rule: the contract is the
// highest trust anchor. Bootstrap values (RPC, chain id, contract
// address) come from the caller's configuration, which in deployment
// is written in the Gramine manifest; any item the caller did not
// set is taken from the environment. Those values only locate the
// first contract read. The persisted configuration lives in the
// service's own local cache file (see Params.ConfigCachePath): its
// chain pointer is the first dial when a cache exists, and after
// the contract connects it takes part as the version comparison
// party and anti-rollback floor. The cache never substitutes for
// a live contract connection: Setup's first resolution must
// succeed (with retries) before the process connects to any
// database or serves anything. From then on the resolved
// configuration is the version maximum of the contract chain and
// the cache record: the reader follows contract migration,
// compares what the contracts present with what the cache holds
// on every resolution, adopts the higher, and writes the higher
// back over the lower. Resources built from the configuration
// (connections, policies, the coordinated clock's server set, the
// collateral endpoint) are rebuilt from the accepted
// configuration whenever it changes.
package ratlsboot

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/rqlite/rqlite/v10/internal/cabundle"
	"github.com/rqlite/rqlite/v10/internal/clock"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/registry"
	"github.com/rqlite/rqlite/v10/internal/wstransport"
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
	// PCCSURL is the bootstrap PCCS URL for DCAP quote
	// generation: the endpoint the quote provider fetches the
	// platform's PCK certificate chain from. Like every other
	// bootstrap value it only stands until the contract has
	// been read: the contract's PCCS URL entry replaces it,
	// under the same resolution rules. Empty everywhere leaves
	// quote generation on DefaultPCCSURL, the Intel PCS
	// endpoint baked into the delivered image's QCNL
	// configuration.
	PCCSURL string
	// NTPServers is the bootstrap NTP server list for the
	// coordinated clock (host or host:port entries). Like every
	// other bootstrap value it only stands until the contract has
	// been read: the contract's NTP server entry replaces it,
	// under the same resolution rules. Empty means no NTP
	// discipline: the clock anchors to the system time at startup
	// and runs on monotonic progression.
	NTPServers []string
	// NodesJSON is the locally configured node list (UTF-8
	// JSON, the contract node list's shape: an array of Raft
	// address strings): the value the
	// deployment's local configuration carries, written from
	// the environment at build and finalize time. The node
	// list's precedence is its own (see registry.KeyNodes):
	// this value governs only until a contract list is adopted
	// and persisted into the configuration cache; from then on
	// the persisted copy governs and this value is never read
	// again, and only a run from an initial state (no persisted
	// configuration) returns to it.
	NodesJSON string
	// ConfigCachePath is the path of this service's configuration
	// cache file, inside its own encrypted directory. In contract
	// mode the follower's file-backed sink is installed on it
	// before the first resolution. Empty leaves the follower
	// sink-less (non-enclave development runs).
	ConfigCachePath string
	// CABundleLocalPath is the path of the deployment's pristine
	// local CA bundle in its renamed, measured form (see
	// internal/cabundle): the local half of the node's root set.
	// When set, Setup builds the CA bundle manager over
	// CABundleDir: the merged bundle (local roots plus the
	// contract's adopted bundle, deduplicated) is written at
	// the system CA location and the framework's own outbound
	// TLS verifies against the merged set. Empty disables the
	// manager (deployments whose manifests do not carry the
	// layout: the embedded form and non-enclave runs), and the
	// framework's clients keep their platform defaults.
	CABundleLocalPath string
	// CABundleDir is the CA directory the merged bundle is
	// written into: in the delivered node manifests the
	// encrypted directory mounted at the system CA location.
	// Empty uses cabundle.DefaultDir.
	CABundleDir string
}

// Startup gate cadences. The contract gate retries the first
// resolution every startupResolveRetryDelay until it succeeds:
// there is no attempt budget and no exit, the process waits at
// the gate. The clock gate retries a failed synchronisation
// every clockGateRetryInterval, the same fixed one-minute
// cadence the clock's own background loop retries with. Neither
// interval is configuration.
const (
	startupResolveRetryDelay = 2 * time.Second
	clockGateRetryInterval   = time.Minute
)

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

	// ntpApplied is the NTP server set the coordinated clock was
	// last initialised (or re-initialised) with. The background
	// refresher compares the accepted configuration's set against
	// it and re-initialises the clock when they differ. Written by
	// Setup before the refresher starts, and by the refresher
	// alone afterwards.
	ntpApplied []string

	// pccs is the channel to the container entrypoint for the
	// PCCS URL (see pccs.go); nil outside the delivered
	// container form. pccsInForce is the PCCS URL the
	// entrypoint last confirmed applying. Both are written by
	// Setup before the refresher starts, and by the refresher
	// alone afterwards.
	pccs        *pccsPublisher
	pccsInForce string

	// ca is the CA bundle manager (see internal/cabundle),
	// built by Setup when the deployment carries the CA
	// layout; nil otherwise. The background refresher
	// reconciles it against the adopted contract bundle.
	ca *cabundle.Manager

	// Software reports whether quotes come from the software source.
	// HardwareErr is the error the hardware attempt produced.
	Software    bool
	HardwareErr error
	// RegistryErr records the last registry resolution error, for
	// example while the contract has not been read yet.
	RegistryErr error

	// IssuerKeySource, when wired by the caller after its
	// OIDC issuer is set up, returns the cluster's standing
	// signing key (see internal/oidckms Issuer.SigningKey):
	// the key the node's identity is generated from once it
	// stands, instead of a fresh ephemeral key. It is nil
	// when the process runs no issuer (the library form
	// before its host wires one, and any form with the
	// issuer feature off): the identity then keeps the
	// pre-key form for its whole life.
	IssuerKeySource func(ctx context.Context) (crypto.Signer, bool, error)

	// IssuerCertSource, when wired by the caller after its
	// OIDC issuer is set up, returns the CA-issued
	// certificate bundle placed on this node for the
	// cluster's signing key (see internal/oidckms
	// Issuer.IssuedCert): the bundle the identity is
	// generated under once it stands in force against the
	// contract's information record. It is nil under the
	// same conditions as IssuerKeySource, and a nil source
	// reports no placed certificate on every pass.
	IssuerCertSource func(ctx context.Context) ([]*x509.Certificate, bool, error)

	// IssuerCandidateSource, when wired by the caller
	// after its OIDC issuer is set up, returns the
	// candidate certificate bundle standing in the issuer
	// state beside the serving one (see internal/oidckms
	// Issuer.CandidateCert): the alternation's incoming
	// certificate. The basis presents it tentatively once
	// it stands in force against the contract's record,
	// while the serving certificate stands in the table
	// and on the contract (see computeBasis). It is nil
	// under the same conditions as IssuerCertSource.
	IssuerCandidateSource func(ctx context.Context) ([]*x509.Certificate, bool, error)

	// OnCertServed, when wired by the caller, receives the
	// certificate side's served event of the alternation:
	// the fingerprint of a candidate certificate under
	// which this node has completed an error-free verified
	// service for a client (see the verifier's OnServed).
	// It is one half of the switch's combined condition
	// (the JWKS side's event is the other half; the
	// combined switch and its owner consume both, user
	// rulings 2027-01-02); this package reports its half
	// and never deletes anything on it alone.
	OnCertServed func(fp [32]byte)

	// servedFP records the candidate fingerprint this
	// process has already reported a served event for, so
	// the event is reported once per candidate.
	servedFP atomic.Pointer[[32]byte]

	// candidateLogged records the candidate fingerprint
	// whose tentative presentation has been logged, so the
	// announcement is made once per candidate. Written by
	// the rotation pass alone.
	candidateLogged [32]byte

	identity atomic.Pointer[ratls.Identity]
	configID atomic.Pointer[configIDValue]
	// basis is the identity key basis the last rotation
	// pass computed (see computeBasis): the value the
	// identity comparison and the verifier's certificate
	// expectation both read, so the two never disagree
	// about which state the cluster key stands in. It is
	// updated on every rotation pass, including passes that
	// do not re-issue.
	basis    atomic.Pointer[basisValue]
	source   *ratls.HardwareFirstSource
	follower *registry.FollowingRegistry
	filePath string
	params   Params
	upgrade  *UpgradeDriver

	// localNodes is the locally configured node list, the node
	// list's bootstrap value. In contract mode the follower
	// applies the list's precedence (see registry.KeyNodes);
	// without a contract follower the local list is the only
	// list there is.
	localNodes []string

	// The last collateral URL and TCB policy the follower
	// actually resolved. The verifier's source getters consult
	// the follower on every verification; when the follower
	// errors, the last resolved value stays in force (never a
	// silent fall back to the bootstrap value) and the failure
	// is logged.
	lastCollateralURL atomic.Pointer[string]
	lastPolicy        atomic.Pointer[ratls.TCBPolicy]

	// debugPolicyLogged records that the debug-enclave
	// relaxation (see noteDebugPolicy) has been logged, so it
	// is announced once, not on every verification.
	debugPolicyLogged atomic.Bool

	// Source-error and detection logging state: a failure or a
	// detection is logged once per distinct value, so a hot
	// verification path cannot flood the log while nothing is
	// silent either.
	srcErrMu     sync.Mutex
	srcErrLogged map[string]string
	lastCycle    string
	lastRollback string
	truncLogged  bool
}

type configIDValue struct{ id [32]byte }

// basisValue is one computed identity key basis: the
// ratls.KeyBasis the identity is generated from, the
// thumbprint naming its key (empty when no key stands, the
// pre-key form), and the contract's issuer certificate
// information set the basis was computed against, which
// the verifier's certificate expectation reads: what this
// node presents and what it expects of peers are the same
// record's two sides.
type basisValue struct {
	basis      ratls.KeyBasis
	thumbprint string
	pairs      map[[32]byte]ratls.IssuerCertPair
	// expectKey is the cluster key the contract's record
	// set names, keyed from an in-force pair when no
	// signer stands on this node yet (the pre-key form):
	// the verifier's expectation is keyed to it, so a
	// node that has not yet received the cluster key can
	// still verify a certified peer, join, and receive
	// the key. It is nil when a signer stands (the
	// expectation keys to the signer instead) and when
	// the record set carries no pair in force.
	expectKey crypto.PublicKey
	// candidateFP is the fingerprint of the candidate
	// certificate this basis presents tentatively (the
	// alternation's overlap: the candidate stands in
	// force and is presented, the serving certificate
	// still standing behind it in the table and on the
	// contract). It is zero when the basis presents the
	// serving certificate or no certificate.
	candidateFP [32]byte
}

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

// WriteGate is the store write gate driven by the upgrade flow:
// it refuses writes on this node once the upgrade transition
// marker has been applied locally. It is nil-safe to install on a
// store before the upgrade driver starts.
func (b *Boot) WriteGate() error {
	if b.upgrade == nil {
		return nil
	}
	return b.upgrade.Gate()
}

// NoteUpgradePeer records the Raft identity of a node that joined
// as the contract's upgrade target, so the upgrade driver knows
// the successor it is handing over to. The measurement is the one
// the joiner's verified certificate carried on this connection.
func (b *Boot) NoteUpgradePeer(id, addr string, measurement [32]byte) {
	if b.upgrade != nil {
		b.upgrade.NotePeer(id, addr, measurement)
	}
}

// logSourceError logs a configuration-source failure once per
// distinct error text for that source. The sources are consulted
// on hot paths (every verification), so an unchanging failure
// must not flood the log; it must not be silent either.
// noteDebugPolicy announces, once, that the TCB policy in
// force accepts debug enclaves. The relaxation is a test-only
// opt-in carried by the policy itself (TCBPolicy.AllowDebug);
// the default policy rejects debug enclaves, so seeing this
// line means the deployment deliberately configured it.
func (b *Boot) noteDebugPolicy(p ratls.TCBPolicy) {
	if p.AllowDebug && b.debugPolicyLogged.CompareAndSwap(false, true) {
		log.Printf("RA-TLS: TCB policy allows debug enclaves (allowDebug): debug enclave quotes will be ACCEPTED by this node; the default policy rejects them")
	}
}

func (b *Boot) logSourceError(kind string, err error) {
	msg := err.Error()
	b.srcErrMu.Lock()
	if b.srcErrLogged == nil {
		b.srcErrLogged = make(map[string]string)
	}
	changed := b.srcErrLogged[kind] != msg
	if changed {
		b.srcErrLogged[kind] = msg
	}
	b.srcErrMu.Unlock()
	if changed {
		log.Printf("RA-TLS: %s source failed: %v; keeping the last resolved value", kind, err)
	}
}

// logFollowerDetections logs what the follower detected during
// its resolutions (a migration cycle, a rollback attempt, a
// truncated walk) once per change. Without this the follower's
// records have no production consumer and a wedged or attacked
// configuration chain is invisible to the operator.
func (b *Boot) logFollowerDetections() {
	if b.follower == nil {
		return
	}
	b.srcErrMu.Lock()
	defer b.srcErrMu.Unlock()
	if cyc := b.follower.DetectedCycle(); len(cyc) > 0 {
		parts := make([]string, len(cyc))
		for i, a := range cyc {
			parts[i] = a.Hex()
		}
		s := strings.Join(parts, " -> ")
		if s != b.lastCycle {
			b.lastCycle = s
			log.Printf("RA-TLS: contract migration cycle detected: %s; the walk settled on the last adopted level", s)
		}
	}
	if seen, floor, ok := b.follower.DetectedRollback(); ok {
		s := fmt.Sprintf("presented version %d, adopted floor %d", seen, floor)
		if s != b.lastRollback {
			b.lastRollback = s
			log.Printf("RA-TLS: contract configuration rollback detected: %s; the adopted configuration stands", s)
		}
	}
	if b.follower.DetectedTruncation() {
		if !b.truncLogged {
			b.truncLogged = true
			log.Printf("RA-TLS: contract migration walk exhausted its hop budget after adopting a level; the adopted level stands and the chain beyond it was not read")
		}
	} else {
		b.truncLogged = false
	}
}

// ProbePeer performs one fresh verified dial to a peer's Raft
// endpoint, so the peer table holds a CURRENT dial-verified
// measurement for its advertised address even when the Raft
// transport's pooled connection has not re-dialed it within the
// peer record's lifetime. The dial runs the full RA-TLS
// verification (quote, measurement policy, collateral); only a
// peer that passes it is recorded.
func (b *Boot) ProbePeer(addr string) {
	d := wstransport.NewDialer(b.NodeClientConfig(), "/raft")
	d.OnPeer = b.WSDialPeerCallback()
	conn, err := d.Dial(addr, 10*time.Second)
	if err != nil {
		log.Printf("RA-TLS: probe dial to peer %s failed: %v (own measurement %x)", addr, err, b.Identity().Measurement)
		return
	}
	peerText := "(not recorded)"
	if m, ok := b.Peers.Get(addr); ok {
		peerText = fmt.Sprintf("%x", m)
	}
	log.Printf("RA-TLS: probe dial to peer %s succeeded: peer measurement %s (own measurement %x)", addr, peerText, b.Identity().Measurement)
	_ = conn.Close()
}

// StartUpgrade starts the upgrade driver against the opened
// store. It first refreshes the marker state synchronously, so a
// node restarted after the marker has its write gate closed and
// its vote policy installed before it can serve.
func (b *Boot) StartUpgrade(ctx context.Context, st upgradeStore) {
	if b.upgrade != nil {
		b.upgrade.probePeer = b.ProbePeer
		b.upgrade.Start(ctx, st)
	}
}

// Nodes returns the node list in force, under the node list's
// precedence (see registry.KeyNodes): in contract mode the
// follower resolves it — the adopted contract list once one has
// been read and persisted, the locally configured list until
// then. Without a contract follower the locally configured
// list is the only list there is. A follower error is logged
// before the nil: the caller proceeds with no join targets,
// and the reason must not be silent.
func (b *Boot) Nodes() []string {
	if b.follower == nil {
		return b.localNodes
	}
	nodes, err := b.follower.Nodes(context.Background())
	if err != nil {
		log.Printf("RA-TLS: reading the contract node list failed: %v; proceeding with no join targets from the contract", err)
		return nil
	}
	return nodes
}

// Refresh re-reads the registry lists.
func (b *Boot) Refresh(ctx context.Context) error { return b.Holder.Refresh(ctx) }

// LoginKey returns the public-key login registration recorded
// under pubKeyHash in the registry contract this process
// follows, through the follower's contract channel: the
// gateway's login lookups ride the same channel as every other
// contract fact this process acts on. Without a contract
// follower (a registry file deployment) there is no contract to
// read registrations from, and the lookup fails.
func (b *Boot) LoginKey(ctx context.Context, pubKeyHash [32]byte) (keyType string, kemTypes []string, found bool, err error) {
	if b.follower == nil {
		return "", nil, false, fmt.Errorf("no registry contract is followed: public-key login registrations are unavailable")
	}
	return b.follower.LoginKey(ctx, pubKeyHash)
}

// OIDCSigningAlg returns the OIDC issuer signing algorithm
// the followed contract's configuration names, through the
// follower's adopted configuration: the value a leader
// creating the issuer key now would create it under. The
// second result is false when no contract is followed or the
// adopted configuration carries no such entry; the caller
// then applies its default. A standing issuer key is not
// governed by this value (see registry.KeyOIDCSigningAlg).
// CABundle returns the process's CA bundle manager, or nil
// when the deployment does not carry the CA layout (see
// Params.CABundleLocalPath). Consumers that make outbound TLS
// connections take their clients from the manager so they
// verify against the merged root set in force.
func (b *Boot) CABundle() *cabundle.Manager { return b.ca }

// reconcileCA brings the CA bundle manager to the state the
// adopted contract configuration names: it reads the adopted
// CA bundle pair from the follower and syncs the manager to
// it. A follower error or a failed adoption (fetch failure,
// hash mismatch) is logged and changes nothing: the
// previously adopted set stays in force, exactly as a failed
// candidate adoption keeps the previous configuration.
func (b *Boot) reconcileCA(ctx context.Context) {
	if b.ca == nil {
		return
	}
	var url string
	var hash [32]byte
	var present bool
	if b.follower != nil {
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		u, h, ok, err := b.follower.CABundle(rctx)
		cancel()
		if err != nil {
			b.logSourceError("CA bundle", err)
			return
		}
		url, hash, present = u, h, ok
	}
	if _, err := b.ca.Sync(ctx, url, hash, present); err != nil {
		log.Printf("RA-TLS: CA bundle adoption failed: %v; keeping the previously adopted set", err)
	}
}

func (b *Boot) OIDCSigningAlg(ctx context.Context) (string, bool, error) {
	if b.follower == nil {
		return "", false, nil
	}
	return b.follower.OIDCSigningAlg(ctx)
}

// OIDCIssuerCert returns the adopted contract state's OIDC
// issuer certificate information set (see
// registry.KeyOIDCIssuerCert): the information pairs keyed
// by certificate fingerprint. The second result is false
// when the adopted configuration carries no such entry.
func (b *Boot) OIDCIssuerCert(ctx context.Context) (map[[32]byte]ratls.IssuerCertPair, bool, error) {
	if b.follower == nil {
		return nil, false, nil
	}
	return b.follower.OIDCIssuerCert(ctx)
}

// computeBasis computes the identity key basis in force
// and stores it as the boot's current basis: the cluster's
// signing key from the wired issuer key source, with the
// CA-issued certificate bundle placed on this node
// attached when the placed certificate is in force
// against the contract's information record for that key
// at the coordinated clock (see ratls.PlacedCertInForce).
// A placed certificate that keys no pair of the record
// set, or whose pair is out of force (its record names a
// different key, or its window has closed), is logged by
// name and the basis is the un-certified state, exactly
// the state the verifier's expectation judges from the
// same record set. With no key source wired, or no key
// standing yet, the basis is empty: the pre-key form;
// the expectation is then keyed from the record set
// itself (see the end of this function), so the
// pre-key node can still verify a certified peer.
func (b *Boot) computeBasis(ctx context.Context) {
	var bv basisValue
	if b.IssuerKeySource != nil {
		signer, ok, err := b.IssuerKeySource(ctx)
		if err != nil {
			b.logSourceError("issuer signing key", err)
		} else if ok && signer != nil {
			bv.basis.Signer = signer
			thumb, err := ratls.KeyThumbprintOf(signer.Public())
			if err != nil {
				b.logSourceError("issuer signing key", err)
				bv.basis.Signer = nil
			} else {
				bv.thumbprint = thumb
			}
		}
	}
	if bv.basis.Signer != nil {
		set, present, err := b.OIDCIssuerCert(ctx)
		if err != nil {
			b.logSourceError("OIDC issuer certificate", err)
		} else if present {
			bv.pairs = set
		}
		if bv.pairs != nil && b.IssuerCertSource != nil {
			placed, placedPresent, err := b.IssuerCertSource(ctx)
			if err != nil {
				b.logSourceError("placed issuer certificate", err)
			} else if placedPresent && len(placed) > 0 {
				cert := placed[0]
				if ratls.PlacedCertInForce(bv.pairs, cert, bv.basis.Signer.Public(), b.now()) {
					bv.basis.Recorded = cert
					bv.basis.RecordedDER = cert.Raw
					for _, c := range placed[1:] {
						bv.basis.ChainDER = append(bv.basis.ChainDER, c.Raw)
					}
				} else {
					log.Printf("RA-TLS: the placed issuer certificate (subject %q, fingerprint %x, expires %s) is not in force against the contract's certificate information record for the cluster signing key; identities are generated in the un-certified state under that key", cert.Subject.CommonName, ratls.CertificateFingerprint(cert), cert.NotAfter)
				}
			}
		}
		// The alternation's tentative adoption: a
		// candidate certificate standing in force is
		// presented in place of the serving one, while the
		// serving certificate stands — in the table, and
		// its pair on the contract — until the switch.
		// A candidate not in force changes nothing: the
		// serving certificate (or the un-certified state)
		// continues, exactly as before the candidate
		// existed.
		if bv.pairs != nil && b.IssuerCandidateSource != nil {
			cand, candPresent, err := b.IssuerCandidateSource(ctx)
			if err != nil {
				b.logSourceError("candidate issuer certificate", err)
			} else if candPresent && len(cand) > 0 {
				cert := cand[0]
				if ratls.PlacedCertInForce(bv.pairs, cert, bv.basis.Signer.Public(), b.now()) {
					bv.basis.Recorded = cert
					bv.basis.RecordedDER = cert.Raw
					bv.basis.ChainDER = nil
					for _, c := range cand[1:] {
						bv.basis.ChainDER = append(bv.basis.ChainDER, c.Raw)
					}
					bv.candidateFP = ratls.CertificateFingerprint(cert)
					if b.candidateLogged != bv.candidateFP {
						b.candidateLogged = bv.candidateFP
						log.Printf("RA-TLS: the candidate issuer certificate (fingerprint %x) stands in force and is presented; the serving certificate stands until the switch", bv.candidateFP)
					}
				}
			}
		}
	}
	if bv.basis.Signer == nil {
		// The pre-key form: no cluster key stands on this
		// node yet, so the expectation cannot key to a
		// local signer. The contract's record set is the
		// surface a pre-key node reads, and its pairs name
		// the cluster key: key the expectation from a pair
		// in force at the coordinated clock (the first, in
		// fingerprint order), so this node can verify a
		// certified peer, join, and receive the key it
		// does not hold yet. With no pair in force the
		// record names no key in force, and the
		// expectation stands down.
		set, present, err := b.OIDCIssuerCert(ctx)
		if err != nil {
			b.logSourceError("OIDC issuer certificate", err)
		} else if present {
			bv.pairs = set
			now := b.now()
			fps := make([][32]byte, 0, len(set))
			for fp := range set {
				fps = append(fps, fp)
			}
			slices.SortFunc(fps, func(a, b [32]byte) int { return slices.Compare(a[:], b[:]) })
			for _, fp := range fps {
				info := set[fp].Cert
				if now.Before(info.NotBefore) || now.After(info.NotAfter) {
					continue
				}
				pub, err := x509.ParsePKIXPublicKey(info.PublicKeyDER)
				if err != nil {
					b.logSourceError("OIDC issuer certificate", err)
					continue
				}
				bv.expectKey = pub
				break
			}
		}
	}
	b.basis.Store(&bv)
}

// noteServed is the verifier's served-event observation
// (see ratls.Verifier.OnServed): a completed, error-free
// verified handshake under the candidate certificate the
// current basis presents tentatively. The event is
// reported once per candidate, through OnCertServed, and
// changes nothing by itself: the deletion of the old
// certificate waits for the switch's combined condition,
// whose owner consumes this report.
func (b *Boot) noteServed(fp [32]byte) {
	if fp == ([32]byte{}) {
		return
	}
	bv := b.basis.Load()
	if bv == nil || bv.candidateFP != fp {
		return
	}
	if prev := b.servedFP.Load(); prev != nil && *prev == fp {
		return
	}
	fpCopy := fp
	b.servedFP.Store(&fpCopy)
	log.Printf("RA-TLS: the candidate issuer certificate (fingerprint %x) has completed an error-free verified service for a client; the certificate side's switch condition stands", fp)
	if b.OnCertServed != nil {
		b.OnCertServed(fp)
	}
}

// certExpectation is the verifier's certificate-expectation
// hook: the expectation is the boot's current basis state,
// read from the same stored value the identity generation
// uses, so what this node presents and what it expects of
// peers are the same record's two sides: the cluster key,
// and the contract's whole information set (a peer may
// hold a different recorded certificate than this node's
// placed one — during a renewal both pairs stand — so the
// expectation carries the set, and the verifier reduces
// it to the pairs in force). It reports an expectation
// keyed to the cluster key from the moment one stands
// on this node; before that (the pre-key form) it keys
// the expectation to the key the contract's record set
// names, when the set carries a pair in force, so a
// joining node can verify the certified peers it must
// join before it holds the key itself. Only with
// neither does it report no expectation (the legacy
// rules judge).
func (b *Boot) certExpectation() (ratls.CertExpectation, bool) {
	bv := b.basis.Load()
	if bv == nil {
		return ratls.CertExpectation{}, false
	}
	if bv.basis.Signer != nil {
		return ratls.CertExpectation{PublicKey: bv.basis.Signer.Public(), Pairs: bv.pairs}, true
	}
	if bv.expectKey != nil {
		return ratls.CertExpectation{PublicKey: bv.expectKey, Pairs: bv.pairs}, true
	}
	return ratls.CertExpectation{}, false
}

func envFallback(p *Params) error {
	if p.RegistryRPC == "" {
		p.RegistryRPC = os.Getenv("RATLS_REGISTRY_RPC")
	}
	if p.ContractAddr == "" {
		p.ContractAddr = os.Getenv("RATLS_CONTRACT_ADDR")
	}
	if p.ChainID == 0 {
		if v := os.Getenv("RATLS_CHAIN_ID"); v != "" {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				// A malformed chain id is a defect, never a
				// silent degradation to 0 ("no chain check").
				return fmt.Errorf("RATLS_CHAIN_ID %q is not a valid chain id: %w", v, err)
			}
			p.ChainID = n
		}
	}
	if p.TCBPolicyJSON == "" {
		p.TCBPolicyJSON = os.Getenv("RATLS_TCB_POLICY")
	}
	if p.CollateralBaseURL == "" {
		p.CollateralBaseURL = os.Getenv("RATLS_COLLATERAL_URL")
	}
	if p.PCCSURL == "" {
		p.PCCSURL = os.Getenv("RATLS_PCCS_URL")
	}
	if len(p.NTPServers) == 0 {
		p.NTPServers = SplitList(os.Getenv("RATLS_NTP_SERVERS"))
	}
	if p.NodesJSON == "" {
		p.NodesJSON = os.Getenv("RATLS_NODES")
	}
	if p.CABundleLocalPath == "" {
		p.CABundleLocalPath = os.Getenv("RATLS_CA_BUNDLE_LOCAL")
	}
	if p.CABundleDir == "" {
		p.CABundleDir = os.Getenv("RATLS_CA_DIR")
	}
	return nil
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
	if err := envFallback(&p); err != nil {
		return nil, err
	}

	var soft ratls.QuoteSource
	// The software authority's root is read from the software
	// node configuration, but holding the root is not trusting
	// it: the verifier's anchor hook is armed further below from
	// the quote source's OBSERVED state, and answers with this
	// root only while the node's own quotes are actually
	// software quotes. A node whose quotes come from hardware
	// never trusts the software root, even with a software node
	// file configured; without one there is no hook at all and
	// every chain must anchor at the embedded Intel SGX Root CA.
	var softRoot *x509.Certificate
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
			softRoot = rootCert
		}
	}

	// The locally configured node list is parsed once, here:
	// a malformed value is a defect named at startup, never a
	// silent empty list. It is the node list's bootstrap value
	// (see Params.NodesJSON).
	var localNodes []string
	if p.NodesJSON != "" {
		nodes, err := registry.ParseNodeList([]byte(p.NodesJSON))
		if err != nil {
			return nil, fmt.Errorf("locally configured node list: %w", err)
		}
		localNodes = nodes
	}

	b := &Boot{Peers: ratls.NewPeerTable(), filePath: p.RegistryFile, params: p, localNodes: localNodes}

	var reg registry.Registry
	switch {
	case p.RegistryFile != "":
		reg = &registry.FileRegistry{Path: p.RegistryFile}
	case p.RegistryRPC != "" && p.ContractAddr != "":
		// Contract mode: there is always a chain configuration
		// (it comes from the manifest). An empty RPC, a chain id
		// of 0, or a missing/zero contract address is a defect,
		// never a legitimate working state, and fails Setup
		// loudly here.
		if !common.IsHexAddress(p.ContractAddr) {
			return nil, fmt.Errorf("contract address %q is not a valid address", p.ContractAddr)
		}
		addr := common.HexToAddress(p.ContractAddr)
		if addr == (common.Address{}) {
			return nil, fmt.Errorf("contract address is the zero address: the chain configuration is missing")
		}
		if p.ChainID == 0 {
			return nil, fmt.Errorf("chain id is 0: the chain configuration is missing or malformed")
		}
		b.follower = registry.NewFollowingRegistry(p.RegistryRPC, p.ChainID, addr)
		reg = b.follower
	default:
		return nil, fmt.Errorf("no measurement registry configured: set a registry file or contract RPC and address")
	}
	b.Holder = registry.NewHolder(reg)
	b.upgrade = NewUpgradeDriver(b.Holder, func() [32]byte {
		if id := b.Identity(); id != nil {
			return id.Measurement
		}
		return [32]byte{}
	}, b.Peers)
	if b.follower != nil {
		b.follower.SetLocalNodes(localNodes)
		if p.ConfigCachePath != "" {
			b.follower.SetConfigSink(registry.NewFileConfigSink(p.ConfigCachePath))
		}
		// Startup gate: connecting to databases and serving
		// externally are preconditioned on the contract being
		// reachable. The FIRST contract resolution must succeed
		// before anything else in this process connects or
		// serves, and Setup blocks here until it does: the gate
		// retries every startupResolveRetryDelay without an
		// attempt budget and without giving up, each failed
		// attempt logged, and nothing later in the startup
		// sequence runs meanwhile. The cache never substitutes
		// for this connection: it only supplied the first-dial
		// pointer and, once the contract is read, the version
		// comparison. Mid-run outages are not covered by this
		// gate: the background refresher keeps the adopted
		// state and keeps polling.
		var failed int
		for {
			err := b.follower.Resolve(ctx)
			if err == nil && b.follower.LiveResolved() {
				break
			}
			if err == nil {
				err = fmt.Errorf("contract resolution adopted no live configuration")
			}
			failed++
			log.Printf("gate contract: resolution attempt %d failed: %v; retrying", failed, err)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(startupResolveRetryDelay):
			}
		}
		if failed > 0 {
			log.Printf("gate contract: resolution succeeded after %d failed attempts; proceeding", failed)
		}
	}
	if err := b.Holder.Refresh(ctx); err != nil {
		b.RegistryErr = err
		log.Printf("RA-TLS: initial registry refresh failed: %v", err)
	} else if err := b.updateConfigID(); err != nil {
		b.RegistryErr = err
		log.Printf("RA-TLS: initial configuration identity unavailable: %v", err)
	}

	// The coordinated clock is built after the first registry
	// refresh attempt, because its server list follows the same
	// rules as every other configuration item: the contract's list
	// replaces the bootstrap list as soon as the follower has read
	// it, and the bootstrap list applies until then (the bootstrap
	// isolation rule). When servers are configured, the initial
	// synchronisation runs here behind the clock gate: Setup
	// blocks in runClockGate until a synchronisation round
	// succeeds, retrying every minute, because a process whose
	// configured time source is entirely unreachable must not
	// start — and must not exit either: it waits at the gate,
	// re-reading the contract on every round, until the time
	// source answers. The clock's onFatal callback is reserved
	// for the divergence watchdog (a system clock more than
	// clock.MaxDivergence away from the coordinated one), which
	// still logs the cause and exits.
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
	// From here the process log's timestamps come from the
	// coordinated clock: until its first synchronisation succeeds
	// they track the system clock, and the synchronisation's
	// correction line in the log marks where they become
	// coordinated time.
	clock.SetLogClock(clk)
	if b.follower != nil {
		// The clock's background retry rounds re-read the
		// contract through the same adoption path as this
		// gate's rounds (see adoptedNTPServers).
		clk.ServerLister = b.adoptedNTPServers
	}
	if len(ntpServers) > 0 {
		if err := b.runClockGate(ctx, clk); err != nil {
			return nil, err
		}
	}
	clk.Start(ctx)
	b.Clock = clk
	b.ntpApplied = append([]string(nil), ntpServers...)

	// The PCCS URL in force is handed to the container
	// entrypoint before the identity is generated, so in the
	// normal case (the entrypoint confirms the application,
	// which publishPCCS waits for) the node's first quote is
	// already generated against the adopted endpoint. The
	// boundary is the wait's expiry: a quote generated before
	// the entrypoint applies a value — at this first issuance
	// when the confirmation does not arrive in time, or on a
	// later re-issuance racing an application — is generated
	// against the endpoint the AESM service is then configured
	// with (the baked-in default, the deployment's initial
	// value, or the previously adopted contract value), and
	// the endpoint applies from the entrypoint's restart of
	// the AESM service onward.
	b.pccs = pccsPublisherFromEnv()
	b.publishPCCS(ctx)

	source := &ratls.HardwareFirstSource{
		Hardware: ratls.GramineQuoteSource{},
		Software: soft,
	}
	b.source = source
	// The anchor hook, armed from the quote source's observed
	// state: it answers with the software authority's root only
	// once the source has actually produced a software quote,
	// and stops answering if a later issuance succeeds on
	// hardware. The node's own identity is generated below,
	// before the verifier exists, so the state the hook reads is
	// already the node's real state when verification begins.
	anchorHook := func() *x509.Certificate {
		if softRoot != nil && source.LastWasSoftware() {
			return softRoot
		}
		return nil
	}
	cfgID, _ := b.ConfigID()
	id, err := ratls.GenerateIdentityAt(source, cfgID, clk.Now())
	if err != nil {
		return nil, fmt.Errorf("generate RA-TLS identity: %w", err)
	}
	b.identity.Store(id)
	b.Software, b.HardwareErr = source.UsedSoftware()

	// The CA bundle manager: built when the deployment carries
	// the CA layout, after the contract gate, so the first
	// merge already sees the adopted configuration. A local
	// bundle that cannot be read or parsed is a startup
	// defect, named and fatal like every other bootstrap
	// defect; a failed first adoption of the contract bundle
	// is not — reconcileCA logs it and the local set stays in
	// force until a refresh adopts it.
	if p.CABundleLocalPath != "" {
		dir := p.CABundleDir
		if dir == "" {
			dir = cabundle.DefaultDir
		}
		mgr, err := cabundle.New(dir, p.CABundleLocalPath)
		if err != nil {
			return nil, err
		}
		b.ca = mgr
		b.reconcileCA(ctx)
	}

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
		u, ok, err := b.follower.CollateralURL(rctx)
		cancel()
		if err != nil {
			b.logSourceError("collateral URL", err)
		} else if ok {
			collateralURL = u
		}
	}
	b.lastCollateralURL.Store(&collateralURL)
	collateral := ratls.NewHTTPCollateralProvider(collateralURL)
	collateral.Now = clk.Now
	if b.ca != nil {
		// Collateral fetches verify against the merged root
		// set in force, like every framework outbound call.
		collateral.Client = b.ca.HTTPClient(30 * time.Second)
	}
	// The provider consults the follower for the endpoint in force
	// on every verification, so a contract change to the collateral
	// URL re-points it (and drops its cached documents) as soon as
	// the new configuration is accepted, not at the next restart.
	// A follower ERROR is logged and keeps the last resolved URL
	// in force: an outage must not silently re-point collateral
	// fetches at the bootstrap endpoint.
	collateral.BaseURLSource = func() string {
		if b.follower != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			u, ok, err := b.follower.CollateralURL(ctx)
			cancel()
			if err != nil {
				b.logSourceError("collateral URL", err)
			} else if ok {
				b.lastCollateralURL.Store(&u)
				return u
			}
		}
		if last := b.lastCollateralURL.Load(); last != nil {
			return *last
		}
		return p.CollateralBaseURL
	}
	var bootstrapPolicy *ratls.TCBPolicy
	if p.TCBPolicyJSON != "" {
		var bp ratls.TCBPolicy
		if err := json.Unmarshal([]byte(p.TCBPolicyJSON), &bp); err != nil {
			return nil, fmt.Errorf("parse bootstrap TCB policy: %w", err)
		}
		bootstrapPolicy = &bp
		b.noteDebugPolicy(bp)
	}
	policyFn := func() (ratls.TCBPolicy, bool) {
		if b.follower != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			pol, ok, err := b.follower.TCBPolicy(ctx)
			cancel()
			if err != nil {
				b.logSourceError("TCB policy", err)
			} else if ok {
				b.lastPolicy.Store(&pol)
				b.noteDebugPolicy(pol)
				return pol, true
			}
		}
		if last := b.lastPolicy.Load(); last != nil {
			return *last, true
		}
		if bootstrapPolicy != nil {
			return *bootstrapPolicy, true
		}
		return ratls.TCBPolicy{}, false
	}
	b.Verifier = &ratls.Verifier{AnchorHook: anchorHook, ExpectedConfigID: b.ConfigID, CertExpectation: b.certExpectation, Collateral: collateral, Policy: policyFn, Now: clk.Now, OnServed: b.noteServed, AdmitPreKeyPeer: true}
	b.Classifier = registry.NewNodeClassifier(id.Measurement, b.Holder)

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
					b.logFollowerDetections()
					b.publishPCCS(ctx)
					b.maybeRotate(ctx)
					b.reinitClockIfChanged(ctx)
					b.reconcileCA(ctx)
				} else {
					b.RegistryErr = err
					log.Printf("RA-TLS: registry refresh failed: %v; keeping the adopted configuration", err)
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

// maybeRotate re-issues the identity when what it is issued
// from has changed since the current identity was issued: the
// resolved configuration's identity, the identity key basis's
// key, or the recorded certificate standing behind the basis
// (see computeBasis). The basis is recomputed on every pass,
// including passes that re-issue nothing, because the
// verifier's certificate expectation reads the same stored
// basis: a certificate recorded on the contract must reach
// verification even before this node's own identity rotates
// onto it. A failure is logged: without the log the node
// keeps serving with the old configuration identity while its
// peers require the new one, and nothing explains the
// rejections.
func (b *Boot) maybeRotate(ctx context.Context) {
	b.computeBasis(ctx)
	if err := b.updateConfigID(); err != nil {
		log.Printf("RA-TLS: identity re-issuance skipped, configuration identity unavailable: %v", err)
		return
	}
	cfgID, ok := b.ConfigID()
	if !ok {
		return
	}
	bv := b.basis.Load()
	var wantThumb string
	var wantAnchor [32]byte
	if bv != nil {
		wantThumb = bv.thumbprint
		if bv.basis.Recorded != nil {
			wantAnchor = bv.basis.AnchorHash()
		}
	}
	cur := b.Identity()
	if cur != nil && cur.ConfigID == cfgID && cur.KeyThumbprint == wantThumb && cur.AnchorHash == wantAnchor {
		return
	}
	var id *ratls.Identity
	var err error
	if bv != nil && bv.basis.Signer != nil {
		id, err = ratls.GenerateIdentityWithBasis(b.source, cfgID, b.now(), bv.basis)
	} else {
		id, err = ratls.GenerateIdentityAt(b.source, cfgID, b.now())
	}
	if err != nil {
		log.Printf("RA-TLS: identity re-issuance failed: %v; keeping the current identity", err)
		return
	}
	b.identity.Store(id)
	if b.Classifier != nil {
		b.Classifier.SetOwn(id.Measurement)
	}
	log.Printf("RA-TLS: identity re-issued for the changed configuration: new measurement %x (configuration identity %x)", id.Measurement, cfgID)
}

// adoptedNTPServers re-reads the contract through the follower's
// adoption path (a full Resolve, with its version comparison and
// cache write-back) and returns the NTP server list of the
// configuration that read adopted. ok is false when the re-read
// failed or the adopted configuration carries no NTP entry: the
// caller then keeps the list already in force (the bootstrap list
// before the first adoption, the last adopted list afterwards)
// and the round still proceeds with it. It is the single re-read
// entry point for the clock gate's rounds and for the clock's
// background retry rounds (wired as the clock's ServerLister), so
// a configuration update naming reachable servers reaches a
// stalled clock on its next round.
func (b *Boot) adoptedNTPServers(ctx context.Context) ([]string, bool) {
	if b.follower == nil {
		return nil, false
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := b.follower.Resolve(rctx); err != nil {
		log.Printf("gate clock: contract re-read failed: %v; keeping the last adopted NTP server list", err)
		return nil, false
	}
	list, ok, err := b.follower.NTPServers(rctx)
	if err != nil {
		log.Printf("gate clock: contract re-read failed: %v; keeping the last adopted NTP server list", err)
		return nil, false
	}
	if !ok {
		return nil, false
	}
	return list, true
}

// runClockGate is the startup clock gate: it blocks until the
// clock's first synchronisation succeeds, retrying every
// clockGateRetryInterval without an attempt budget and without
// giving up, so nothing later in Setup runs while the configured
// time source is entirely unreachable. Every round first
// re-reads the contract through the adoption path: when the
// adopted NTP server list has changed, the round re-initialises
// the clock onto the new list (and says so in the log); when the
// re-read fails, the round proceeds with the list already in
// force. Each failed round is logged, and the round that ends
// the gate is logged as the recovery. The only way out without a
// synchronisation is ctx ending (the process is shutting down).
func (b *Boot) runClockGate(ctx context.Context, clk *clock.Clock) error {
	var failed int
	for {
		var err error
		if list, ok := b.adoptedNTPServers(ctx); ok && !slices.Equal(list, clk.Servers()) {
			log.Printf("gate clock: NTP server list updated from the contract: now %s", strings.Join(list, ", "))
			err = clk.Reinitialize(list)
		} else {
			err = clk.Sync()
		}
		if err == nil {
			if failed > 0 {
				log.Printf("gate clock: synchronisation succeeded after %d failed attempts; proceeding", failed)
			} else {
				log.Printf("gate clock: synchronisation succeeded; proceeding")
			}
			return nil
		}
		failed++
		log.Printf("gate clock: synchronisation attempt %d failed: %v; retrying in %s", failed, err, clockGateRetryInterval)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(clockGateRetryInterval):
		}
	}
}

// reinitClockIfChanged re-initialises the coordinated clock when
// the accepted configuration's NTP server set differs from the set
// the clock is currently running with. Re-initialisation follows
// the initialisation logic, not a silent list swap: the clock
// returns to uninitialized for the duration of the re-sync (the
// framework host's clock gate closes and refuses app requests,
// exactly as before the first initialisation) and re-anchors on
// success. A set that fails on every server is not fatal: the
// clock stays uninitialized, its background loop keeps retrying
// until a round succeeds (re-reading the contract on every
// round), and the failed set stays recorded as the applied one,
// the set the clock now holds and retries from. A contract
// carrying no NTP entry leaves the bootstrap set in force.
func (b *Boot) reinitClockIfChanged(ctx context.Context) {
	if b.follower == nil || b.Clock == nil {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	list, ok, err := b.follower.NTPServers(rctx)
	cancel()
	if err != nil || !ok {
		return
	}
	if slices.Equal(list, b.ntpApplied) {
		return
	}
	if slices.Equal(list, b.Clock.Servers()) {
		// The clock already runs with the accepted set: its
		// retry loop adopted it while recovering from a stall.
		// Nothing to re-initialise; the applied record catches
		// up with the clock.
		b.ntpApplied = append([]string(nil), list...)
		return
	}
	if err := b.Clock.Reinitialize(list); err != nil {
		log.Printf("gate clock: re-initialisation failed: %v; clock gate closed, retrying until a synchronisation succeeds", err)
		b.ntpApplied = append([]string(nil), list...)
		return
	}
	b.ntpApplied = append([]string(nil), list...)
	log.Printf("coordinated clock re-initialised with the accepted configuration's NTP server set (%s)", strings.Join(list, ", "))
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

// QuoteSource returns the quote source this process generates
// its attestations from: the same source the RA-TLS identity
// was generated with (hardware first, the software source as
// the configured fallback). The app gateway takes each /auth
// exchange's bare attestation from it, read-only: the source's
// own behaviour is the identity path's, unchanged.
func (b *Boot) QuoteSource() ratls.QuoteSource {
	return b.source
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

// WSDialPeerCallback returns the callback that records WSS
// connections this node dials into the peer table, for
// wstransport.Server.SetDialPeerCallback. Unlike accepted
// connections (keyed by ephemeral remote address), a dialed
// connection is recorded under the address that was dialed —
// the peer's advertised Raft address, exactly as it appears in
// the cluster configuration — so a node that dials its
// configuration members (a leader replicating to its followers)
// holds a first-hand address-to-measurement record for each of
// them, refreshed on every dial.
func (b *Boot) WSDialPeerCallback() func(string, *tls.ConnectionState) {
	return func(dialedAddr string, state *tls.ConnectionState) {
		if state == nil || len(state.PeerCertificates) == 0 {
			return
		}
		if m, err := b.Verifier.VerifyLeaf(state.PeerCertificates[0]); err == nil {
			b.Peers.Set(dialedAddr, m)
		}
	}
}
