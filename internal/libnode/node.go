package libnode

// The framework's embedded form: the plugin interface's second
// form, in which the framework itself is the plugin. An
// external main program (the host) reaches the one bootstrap
// of the initapi contract and calls it once: it loads the
// framework library (one of the cmd/ratls builds under the
// ratls_embed tags) and resolves the symbol, or it imports
// this package in its own source (the import route) and names
// the bootstrap directly. Init below is what that call
// reaches. Everything the
// host may ever call comes back in the returned initapi.API
// value; there is no other host-callable entry, and all
// deinitialisation is that value's Finit.
//
// The embedded form differs from Run's form at the edge only.
// There is no client-facing listener and nothing is sent
// anywhere: the host owns the network, drives the node through
// the returned set, and takes every result back through the
// handler it passes with the call that produced it. There is
// no business library to load and no start entry point to
// call: the business logic is the host's own code, reached
// through the OnClientData handler parameter. The node's database is
// assembled exactly as the combined node assembles it — a
// store the library opens and serves to its own gateway over a
// Unix socket inside the data directory — and its connections
// are the library's own, never the host's.
//
// The data stage is the first form's gateway data path with
// the socket replaced by the function layer, step for step.
// OnClientData does the gateway's verification work in full: the
// session (named at OnClientConnect) is the flow's, the envelope is
// verified against the request and opened with the session's
// key, the envelope layer's own sequence mechanism judges
// replay, and the plaintext — header and body, nothing else
// leaving through any other opening — goes to the call's
// handler. SendData is the reverse: the host's plaintext
// response is sealed into the session's envelope under the
// request's sequence and handed to its handler for the host to
// send. The function layer itself adds nothing of its own: no
// sequence is tracked over the calls (anti-replay stays the
// envelope and session layer's mechanism, invoked unchanged),
// no header is read beyond the few the envelope and session
// mechanisms require, and the body is never interpreted, only
// verified, decrypted, encrypted and carried.
//
// The identity timing is the first form's own, stage by stage,
// and this edge keeps it exactly. The challenge and auth
// entries carry no client id: they run the gateway's /auth
// handlers and return the exchange's response stream, and what
// a successful login produces — a session, created and stored
// by the gateway and bound there to the authenticated identity
// — is named inside that response. The client id exists only
// inside a data flow: OnClientConnect mints it when the host brings
// the flow's session id, OnClientData and SendData are addressed by
// it, SendData's empty call and OnClientClose each destroy
// everything it carries, and its end retires it — the first
// form's forwarding layer's own lifetime for the ids it mints
// (one forwarded request each).
//
// Two boundaries of this round, stated plainly. The identity
// /auth responses are signed with is a fresh ML-DSA identity
// the library generates in memory at the bootstrap: in an
// enclave deployment that identity is the node's RA-TLS
// identity, provisioned by the same boot layer the first form
// uses, and the attestation binding of the certificate is that
// layer's work, not this form's. And the clock is the system
// wall clock (the gateway's Now and ClockReady stay unset):
// coordinated-clock discipline belongs to the same boot layer.
// Neither boundary touches the interface form itself.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/rqlite/rqlite/v10/auth"
	"github.com/rqlite/rqlite/v10/cluster"
	httpd "github.com/rqlite/rqlite/v10/http"
	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/internal/oidckms"
	"github.com/rqlite/rqlite/v10/internal/plugindata"
	"github.com/rqlite/rqlite/v10/internal/proofbundle"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/proxy"
	"github.com/rqlite/rqlite/v10/store"
	"github.com/rqlite/rqlite/v10/tcp"

	"github.com/rqlite/rqlite/v10/initapi"
)

// refuseRoundTripper fills the gateway's business-transport
// slot in the embedded form. The gateway assembled here serves
// the authentication paths only (through runAuth below); its
// data path is never invoked, because the data stage of this
// form is the OnClientData and SendData entries, not the gateway. If
// a data request ever reached it, the transport refuses by
// name rather than pretending a business logic exists behind
// it.
type refuseRoundTripper struct{}

func (refuseRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("the embedded form serves data through its OnClientData and SendData entries, not through the gateway")
}

// nodeActive enforces the one-instance rule: the node's
// services are assembled per process here exactly as the first
// form runs one node per process, so a process holds at most
// one live embedded node.
var nodeActive atomic.Bool

// node is one live embedded node: the value Init
// returns (as initapi.API) and the state its entries serve.
type node struct {
	authHandler http.Handler
	sessions    *appgw.CachedSessions

	// loginKeys is the node's own handle on the registry
	// contract's login key registrations (nil when the
	// deployment names no registry): the same reader the
	// gateway judges public-key logins against, kept so the
	// ClientInfo entry can state a public-key session's
	// registered key facts from the same source.
	loginKeys *rpcLoginKeys

	// The node's OIDC issuer suite, the JWT entries' backing:
	// the shared oidckms service, nil when the deployment
	// does not enable the feature, and its key manager's
	// stop, cancelled by shutdown.
	jwt        *oidckms.Service
	oidcCancel context.CancelFunc

	// The file capability's store, the file entries'
	// backing: the shared plugindata implementation both
	// forms serve their file entries from, opened on this
	// form's file area (see assemble).
	files *plugindata.Store

	// details holds the login-specific session details the
	// ClientInfo entry answers with, captured by OnClientAuth
	// as each login succeeds, keyed by session id. The
	// session record itself carries none of it (the first
	// form reads the same facts from its own session
	// details, captured at its logins the same way); an entry
	// is dropped when its session is found gone, and the
	// whole map dies with the node.
	detailsMu sync.Mutex
	details   map[string]*sessionDetails

	mu     sync.Mutex
	flows  map[uint64]*flow
	closed bool

	nextID atomic.Uint64

	// The node's own services, closed by Finit in reverse
	// order of assembly.
	sweepCancel context.CancelFunc
	httpSvc     *httpd.Service
	clstrSvc    *cluster.Service
	str         *store.Store
	mux         *tcp.Mux
	socketPath  string
}

// sessionDetails is the login-specific detail of one
// session, the part of the ClientInfo answer the session
// record does not carry: exactly one field is set, matching
// the provider the session was established with.
type sessionDetails struct {
	oauth  *initapi.OAuthInfo
	pubkey *initapi.PubkeyInfo
}

// deployment is the node's deployment configuration as the
// framework itself resolves it. It is not part of the
// contract: the host neither supplies these values nor sees
// them. Each value comes from the same channel the first
// form's node takes its own from:
//
//   - the data area is a fixed place, the deployment's data
//     mount itself (/data): the first form's data area is
//     likewise fixed by its manifest, never handed in at
//     runtime;
//   - the registry chain RPC endpoint and the registry
//     contract address are read from the process environment
//     under the first form's own names (RATLS_REGISTRY_RPC,
//     RATLS_CONTRACT_ADDR), the names the deployment's
//     manifest carries in both forms;
//   - the session lifetime is read from the process
//     environment under the first form's own name
//     (RATLS_SESSION_TTL_SECONDS), with the first form's
//     default of 86400 seconds.
//
// The proof bundle (Segment 55) rides the same channels: the
// bundle file's path and the manifest-bound core hash are
// read from the process environment under the proof bundle's
// own names (RATLS_PROOF_BUNDLE_FILE, RATLS_PROOF_BUNDLE_
// SHA256), the names the deployment's manifest carries in
// both forms.
type deployment struct {
	dataDir      string
	registryRPC  string
	contractAddr string
	sessionTTL   time.Duration
	// proofBundleFile and proofBundleSHA256 carry the proof
	// bundle wiring (Segment 55): the bundle file the
	// deployment package carries, and the core hash the
	// signed manifest binds. Both empty means the deployment
	// carries no bundle.
	proofBundleFile   string
	proofBundleSHA256 string
}

// resolveDeployment reads the node's deployment configuration
// from the framework's own channels, in the first form's own
// terms (its environment names, its default, its refusal of a
// malformed value by name).
func resolveDeployment() (deployment, error) {
	d := deployment{
		dataDir:           "/data",
		registryRPC:       os.Getenv("RATLS_REGISTRY_RPC"),
		contractAddr:      os.Getenv("RATLS_CONTRACT_ADDR"),
		sessionTTL:        24 * time.Hour,
		proofBundleFile:   os.Getenv("RATLS_PROOF_BUNDLE_FILE"),
		proofBundleSHA256: os.Getenv("RATLS_PROOF_BUNDLE_SHA256"),
	}
	if v := os.Getenv("RATLS_SESSION_TTL_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return deployment{}, fmt.Errorf("RATLS_SESSION_TTL_SECONDS: %w", err)
		}
		d.sessionTTL = time.Duration(n) * time.Second
	}
	if (d.registryRPC == "") != (d.contractAddr == "") {
		return deployment{}, fmt.Errorf("embedded form: RATLS_REGISTRY_RPC and RATLS_CONTRACT_ADDR name the login key registration source together, or neither does")
	}
	return d, nil
}

// Init assembles an embedded node and returns its complete
// host-callable interface set. It takes no parameters: the
// deployment configuration is the framework's own business,
// resolved by resolveDeployment from the framework's own
// channels. A non-nil error means nothing was left running.
func Init() (initapi.API, error) {
	d, err := resolveDeployment()
	if err != nil {
		return nil, err
	}
	if !nodeActive.CompareAndSwap(false, true) {
		return nil, fmt.Errorf("embedded form: a node is already running in this process (one node per process, as in the first form)")
	}
	n := &node{flows: make(map[uint64]*flow)}
	ok := false
	defer func() {
		if !ok {
			n.shutdown()
			nodeActive.Store(false)
		}
	}()
	if err := n.assemble(d); err != nil {
		return nil, err
	}
	ok = true
	log.Printf("embedded form: node running (data directory %s); the host drives it through the returned interface set", d.dataDir)
	return n, nil
}

// assemble builds the node under Init: the database
// assembly, the session schema, and the authentication
// gateway, in the combined node's own order.
func (n *node) assemble(d deployment) error {
	if err := os.MkdirAll(d.dataDir, 0o755); err != nil {
		return fmt.Errorf("embedded form: create the data directory: %w", err)
	}

	// The database assembly: the same store, cluster service,
	// proxy and HTTP service the combined node runs, with the
	// HTTP service on a Unix socket inside the data directory
	// and the gateway as its only client. Every connection
	// here is the library's own.
	nodeID, err := nodeID(d.dataDir)
	if err != nil {
		return err
	}
	muxLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("embedded form: listen for the node's own cluster transport: %w", err)
	}
	mux, err := tcp.NewMux(muxLn, nil)
	if err != nil {
		return fmt.Errorf("embedded form: create the node's cluster transport: %w", err)
	}
	n.mux = mux
	go mux.Serve()
	raftTn := tcp.NewLayer(mux.Listen(cluster.MuxRaftHeader), tcp.NewDialer(cluster.MuxRaftHeader, nil))
	str := store.New(&store.Config{
		DBConf: store.NewDBConfig(),
		Dir:    d.dataDir,
		ID:     nodeID,
	}, raftTn)
	str.HeartbeatTimeout = 2 * time.Second
	str.ElectionTimeout = 2 * time.Second
	str.LeaderLeaseTimeout = 2 * time.Second
	n.str = str
	if err := str.Open(); err != nil {
		return fmt.Errorf("embedded form: open the database: %w", err)
	}
	if err := str.Bootstrap(store.NewServer(str.ID(), str.Addr(), true)); err != nil {
		return fmt.Errorf("embedded form: bootstrap the database: %w", err)
	}
	clstr := cluster.New(mux.Listen(cluster.MuxClusterHeader), str, str, auth.NewCredentialsStore())
	n.clstrSvc = clstr
	if err := clstr.Open(); err != nil {
		return fmt.Errorf("embedded form: open the cluster service: %w", err)
	}
	clstrClient := cluster.NewClient(tcp.NewDialer(cluster.MuxClusterHeader, nil), 30*time.Second)
	pxy := proxy.New(str, clstrClient)
	n.socketPath = filepath.Join(d.dataDir, "db.sock")
	httpSvc := httpd.New("localhost:0", str, clstrClient, pxy, nil)
	httpSvc.UnixSocketPath = n.socketPath
	n.httpSvc = httpSvc
	if err := httpSvc.Start(); err != nil {
		return fmt.Errorf("embedded form: serve the database API: %w", err)
	}
	if _, err := str.WaitForLeader(30 * time.Second); err != nil {
		return fmt.Errorf("embedded form: the database never elected a leader: %w", err)
	}

	// The sessions over the node's own database, exactly as
	// Run wires them.
	dbClient := appgw.NewUnixDBClient(n.socketPath)
	sessions := &appgw.SessionStore{DB: dbClient, TTL: d.sessionTTL}
	ctx := context.Background()
	for {
		err := sessions.EnsureSchema(ctx)
		if err == nil {
			break
		}
		if !schemaNotReady(err) {
			return fmt.Errorf("embedded form: create the session table: %w", err)
		}
		select {
		case <-time.After(time.Second):
		}
	}

	sweepCtx, sweepCancel := context.WithCancel(context.Background())
	n.sweepCancel = sweepCancel
	go func() {
		ticker := time.NewTicker(appgw.SessionSweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-sweepCtx.Done():
				return
			case <-ticker.C:
				_, _ = sessions.DeleteExpired(sweepCtx)
			}
		}
	}()

	// The authentication gateway: the same server the first
	// form runs, over the same sessions, with its business
	// transport slot refused (see refuseRoundTripper). Only
	// its /auth handlers are ever invoked in this form,
	// through runAuth.
	n.sessions = appgw.NewCachedSessions(sessions)
	verifier := appgw.NewOAuthVerifier(nil, nil)
	gw := appgw.NewServer(verifier, n.sessions, refuseRoundTripper{})
	// The gateway's attestation source, composed exactly as
	// the first form's boot composes its own: the Gramine
	// hardware source first, and the software source read
	// from the deployment's software node file (the first
	// form's own RATLS_SOFT_NODE_FILE channel) as the
	// fallback for runs without attestation hardware. Each
	// /auth answer carries a bare quote from this source,
	// its report data binding the response's negotiation
	// key; this form has no identity certificate and no
	// response signature, as the first form no longer does
	// either.
	var soft ratls.QuoteSource
	if f := os.Getenv("RATLS_SOFT_NODE_FILE"); f != "" {
		nf, err := ratls.ReadSoftNodeFile(f)
		if err != nil {
			return fmt.Errorf("embedded form: read the software node file: %w", err)
		}
		src, err := nf.Source()
		if err != nil {
			return fmt.Errorf("embedded form: build the software quote source: %w", err)
		}
		soft = src
	}
	gw.QuoteSource = &ratls.HardwareFirstSource{Hardware: ratls.GramineQuoteSource{}, Software: soft}
	// The proof bundle (Segment 55), loaded and checked
	// exactly as the first form's host loads its own: the
	// bundle file against the core hash the signed manifest
	// binds. A bundle that does not belong to this
	// deployment's measurement fails assembly, so nothing is
	// left running; a deployment without a bundle leaves the
	// gateway exactly as it was.
	proofBundle, err := proofbundle.LoadBundle(d.proofBundleFile, d.proofBundleSHA256)
	if err != nil {
		return fmt.Errorf("embedded form: load the deployment's proof bundle: %w", err)
	}
	if proofBundle != nil {
		gw.ProofBundle = proofBundle
	}
	if d.registryRPC != "" {
		reg, err := newRPCLoginKeys(d.registryRPC, common.HexToAddress(d.contractAddr))
		if err != nil {
			return fmt.Errorf("embedded form: connect the login key registration source: %w", err)
		}
		gw.LoginKeys = reg
		n.loginKeys = reg
	}
	n.authHandler = gw.Handler()

	// The file capability, behind the file entries: the
	// shared plugindata store both forms serve the
	// capability from, opened on this form's file area —
	// the fixed place inside the node's data area, the
	// counterpart of the first form's designated directory
	// (its RATLS_HOST_PLUGIN_DATA_DIR channel). This form's
	// deployment always carries the area, so the capability
	// always exists here; there is no unconfigured state.
	files, err := plugindata.NewStore(filepath.Join(d.dataDir, "plugin-data"))
	if err != nil {
		return fmt.Errorf("embedded form: open the file capability's area: %w", err)
	}
	n.files = files

	// The node's OIDC issuer suite, behind the JWT entries:
	// the same shared implementation the first form wires
	// (the oidckms package), enabled by the same deployment
	// channel — the process environment under the first
	// form's own names, RATLS_OIDC_KMS and
	// RATLS_OIDC_ISSUER_URL, read by oidckms.ConfigFromEnv
	// itself. Its publish directory is the fixed place
	// inside the node's data area, as the first form's is
	// inside its own data area. Unconfigured, the suite is
	// simply absent and the JWT entries answer so.
	oc, err := oidckms.ConfigFromEnv()
	if err != nil {
		return err
	}
	if oc != nil {
		oc.PublishDir = filepath.Join(d.dataDir, oidckms.PublishDirName)
		if err := n.setupOIDC(oc, dbClient); err != nil {
			return err
		}
	}
	return nil
}

// setupOIDC wires the node's OIDC issuer suite over the
// node's own database: the issuer state table, the issuer,
// and the leader-gated key manager that creates the signing
// key as cluster state, exactly as the first form's setup
// wires them (its setupOIDCKMS). The one difference is the
// clock: this form has no coordinated-time service, so the
// suite runs on the wall clock, the same documented
// boundary the rest of this form's timekeeping stands on.
// The registration material is published and printed at
// setup and on every later key state change, as in the
// first form.
func (n *node) setupOIDC(cfg *oidckms.Config, dbClient *appgw.HTTPDBClient) error {
	oidcStore := &oidckms.Store{DB: dbClient, Now: time.Now}
	ctx := context.Background()
	for {
		err := oidcStore.EnsureSchema(ctx)
		if err == nil {
			break
		}
		if !schemaNotReady(err) {
			return fmt.Errorf("embedded form: create the OIDC issuer state table: %w", err)
		}
		select {
		case <-time.After(time.Second):
		}
	}
	issuer := oidckms.NewIssuer(cfg, oidcStore)
	issuer.Now = time.Now
	km := oidckms.NewKeyManager(cfg, issuer)
	km.IsLeader = func(ctx context.Context) (bool, error) {
		return oidckms.IsLeader(ctx, dbClient)
	}
	km.Logf = log.Printf
	refresh := func() {
		changed, err := issuer.PublishArtifacts(ctx)
		if err != nil {
			log.Printf("oidc issuer: publish registration artifacts: %v", err)
			return
		}
		for _, name := range changed {
			log.Printf("oidc issuer: registration artifact updated: %s", filepath.Join(cfg.PublishDir, name))
		}
		aliyun, aws, err := issuer.RegistrationSections(ctx)
		if err != nil {
			log.Printf("oidc issuer: render the registration document: %v", err)
			return
		}
		log.Printf("oidc issuer: cloud role registration material follows")
		log.Printf("%s", aliyun)
		log.Printf("%s", aws)
	}
	km.OnStateChange = refresh
	refresh()
	oidcCtx, cancel := context.WithCancel(context.Background())
	n.oidcCancel = cancel
	go km.Run(oidcCtx)
	n.jwt = oidckms.NewService(cfg, issuer)
	return nil
}

// loginKeyABI is the one registry contract entry the
// embedded form reads, in the registry package's own ABI
// terms: getLoginKey of the MeasurementRegistry contract.
const loginKeyABI = `[
  {"type":"function","name":"getLoginKey","stateMutability":"view","inputs":[{"name":"pubKeyHash","type":"bytes32"}],"outputs":[{"name":"keyType","type":"string"},{"name":"kemTypes","type":"string[]"}]}
]`

// rpcLoginKeys is the gateway's login key source in this
// form: the registration recorded under a login public key's
// SHA-256 hash, read from the registry contract with one
// eth_call per lookup. The call is made here, over a plain
// JSON-RPC exchange, rather than through the registry
// package's chain client: this library is also built with
// -buildmode=plugin, and the chain client's transitive
// assembly (the BLS12-381 arithmetic go-ethereum's core types
// pull in) does not assemble for dynamic linking. The call's
// ABI encoding and decoding are the contract's own, and the
// answer carries EthRegistry.LoginKey's meaning exactly,
// including its not-found rule: an unregistered hash reads as
// an empty key type, and a registration always carries a type.
type rpcLoginKeys struct {
	rpcURL   string
	contract common.Address
	abi      abi.ABI
	client   *http.Client
}

func newRPCLoginKeys(rpcURL string, contract common.Address) (*rpcLoginKeys, error) {
	parsed, err := abi.JSON(strings.NewReader(loginKeyABI))
	if err != nil {
		return nil, err
	}
	return &rpcLoginKeys{
		rpcURL:   rpcURL,
		contract: contract,
		abi:      parsed,
		client:   &http.Client{Timeout: 30 * time.Second},
	}, nil
}

// LoginKey implements appgw.LoginKeySource.
func (s *rpcLoginKeys) LoginKey(ctx context.Context, pubKeyHash [32]byte) (string, []string, bool, error) {
	data, err := s.abi.Pack("getLoginKey", pubKeyHash)
	if err != nil {
		return "", nil, false, err
	}
	call, err := json.Marshal(map[string]any{
		"to":   s.contract.Hex(),
		"data": hexutil.Encode(data),
	})
	if err != nil {
		return "", nil, false, err
	}
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "eth_call",
		"params":  []json.RawMessage{call, json.RawMessage(`"latest"`)},
	})
	if err != nil {
		return "", nil, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.rpcURL, bytes.NewReader(payload))
	if err != nil {
		return "", nil, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return "", nil, false, fmt.Errorf("call getLoginKey: %w", err)
	}
	defer resp.Body.Close()
	var rpcResp struct {
		Result string `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rpcResp); err != nil {
		return "", nil, false, fmt.Errorf("call getLoginKey: read the answer: %w", err)
	}
	if rpcResp.Error != nil {
		return "", nil, false, fmt.Errorf("call getLoginKey: %s", rpcResp.Error.Message)
	}
	out, err := hexutil.Decode(rpcResp.Result)
	if err != nil {
		return "", nil, false, fmt.Errorf("call getLoginKey: decode the answer: %w", err)
	}
	res, err := s.abi.Unpack("getLoginKey", out)
	if err != nil {
		return "", nil, false, fmt.Errorf("call getLoginKey: %w", err)
	}
	if len(res) != 2 {
		return "", nil, false, fmt.Errorf("call getLoginKey: %d results", len(res))
	}
	keyType, ok := res[0].(string)
	if !ok {
		return "", nil, false, fmt.Errorf("call getLoginKey: unexpected key type %T", res[0])
	}
	kemTypes, ok := res[1].([]string)
	if !ok {
		return "", nil, false, fmt.Errorf("call getLoginKey: unexpected kem types type %T", res[1])
	}
	if keyType == "" {
		return "", nil, false, nil
	}
	return keyType, kemTypes, true, nil
}

// schemaNotReady reports whether a session-schema creation
// error means the node's database cannot serve the operation
// right now, in a way that resolves by itself once leadership
// stabilises or a momentary stall passes, as opposed to a
// genuine failure: leadership absent or in transition
// ("leader not found", "not leader", "leadership lost"), or
// the request never reaching the store over the node's own
// socket ("dial unix", "context deadline exceeded"). It is
// the first form's own classification (the host package's
// schemaNotReady), carried here because that helper is
// package-private there, minus the formation-gate class: this
// node's store is bootstrapped directly and has no formation
// gate, so that class cannot occur in this form.
func schemaNotReady(err error) bool {
	s := err.Error()
	return strings.Contains(s, "leader not found") ||
		strings.Contains(s, "not leader") ||
		strings.Contains(s, "leadership lost") ||
		strings.Contains(s, "dial unix") ||
		strings.Contains(s, "context deadline exceeded")
}

// nodeID resolves the node's identity the way the
// database half resolves its own: a random value generated
// once and kept in the data directory, read back on later
// starts. It is never configured and never leaves the node.
func nodeID(dataDir string) (string, error) {
	path := filepath.Join(dataDir, "embed-node-id")
	if b, err := os.ReadFile(path); err == nil {
		if id := strings.TrimSpace(string(b)); id != "" {
			return id, nil
		}
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("embedded form: generate the node identity: %w", err)
	}
	id := hex.EncodeToString(raw[:])
	if err := os.WriteFile(path, []byte(id), 0o600); err != nil {
		return "", fmt.Errorf("embedded form: store the node identity: %w", err)
	}
	return id, nil
}

// OnClientChallenge implements initapi.API.
func (n *node) OnClientChallenge(request []byte) ([]byte, error) {
	return n.runAuth("/auth/challenge", request)
}

// OnClientAuth implements initapi.API. A successful login
// also leaves its login-specific detail with the node (see
// captureDetails), for the ClientInfo entry to answer with.
func (n *node) OnClientAuth(request []byte) ([]byte, error) {
	resp, err := n.runAuth("/auth", request)
	if err == nil {
		n.captureDetails(request, resp)
	}
	return resp, err
}

// errJWTNotConfigured is the JWT entries' refusal when the
// deployment does not enable the node's OIDC issuer feature:
// the first form's own words for the same state.
var errJWTNotConfigured = fmt.Errorf("the JWT interface suite is unavailable: the OIDC issuer feature is not configured on this node (RATLS_OIDC_KMS is off)")

// checkOpen reports the closed state every entry shares:
// after Finit, the whole returned set fails.
func (n *node) checkOpen() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return fmt.Errorf("embedded form: the node is closed")
	}
	return nil
}

// capabilityCtx is the capability entries' call context, the
// first form's own bound for the same calls.
func (n *node) capabilityCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 30*time.Second)
}

// JWTStatus implements initapi.API: the state of the node's
// OIDC issuer suite, answered by the shared oidckms service
// the first form's entries answer through. Unconfigured, the
// status itself says so, with the first form's own detail.
func (n *node) JWTStatus() (*initapi.JWTStatus, error) {
	if err := n.checkOpen(); err != nil {
		return nil, err
	}
	if n.jwt == nil {
		return &initapi.JWTStatus{
			Configured: false,
			Detail:     "the OIDC issuer feature is not configured on this node (RATLS_OIDC_KMS is off)",
		}, nil
	}
	ctx, cancel := n.capabilityCtx()
	defer cancel()
	st, err := n.jwt.Status(ctx)
	if err != nil {
		return nil, err
	}
	return &initapi.JWTStatus{
		Configured: st.Configured,
		Ready:      st.Ready,
		Cloud:      st.Cloud,
		Issuer:     st.Issuer,
		KID:        st.KID,
		Detail:     st.Detail,
	}, nil
}

// JWTIssue implements initapi.API: a fresh token from the
// node's own issuer, minted by the shared oidckms service.
func (n *node) JWTIssue(cloud, audience string) (string, error) {
	if err := n.checkOpen(); err != nil {
		return "", err
	}
	if n.jwt == nil {
		return "", errJWTNotConfigured
	}
	ctx, cancel := n.capabilityCtx()
	defer cancel()
	return n.jwt.Issue(ctx, cloud, audience)
}

// JWTIssuerInfo implements initapi.API: the issuer
// registration document, rendered by the shared oidckms
// service from the same source as the first form's.
func (n *node) JWTIssuerInfo() ([]byte, error) {
	if err := n.checkOpen(); err != nil {
		return nil, err
	}
	if n.jwt == nil {
		return nil, errJWTNotConfigured
	}
	ctx, cancel := n.capabilityCtx()
	defer cancel()
	return n.jwt.IssuerInfo(ctx)
}

// ClientInfo implements initapi.API: what the framework
// knows about the client behind one live data flow. The
// flow's client id names the session; the session is read
// fresh from the node's own store, as the first form reads
// its own, and a flow whose session is gone, or a client id
// that names no live flow at all, answers with the
// no-information result (nil, nil), never an error.
func (n *node) ClientInfo(clientID uint64) (*initapi.ClientInfo, error) {
	if err := n.checkOpen(); err != nil {
		return nil, err
	}
	f, err := n.flow(clientID)
	if err != nil {
		return nil, nil
	}
	ctx, cancel := n.capabilityCtx()
	defer cancel()
	sess, err := n.sessions.Get(ctx, f.sess.ID)
	if err != nil {
		return nil, err
	}
	if sess == nil {
		n.dropDetails(f.sess.ID)
		return nil, nil
	}
	info := &initapi.ClientInfo{UserID: sess.UserID, Provider: sess.Provider}
	if d := n.detailsFor(f.sess.ID); d != nil {
		info.OAuth = d.oauth
		info.Pubkey = d.pubkey
	}
	return info, nil
}

// The file entries: the file capability, served by the
// shared plugindata store the first form's entries are
// served by, over this form's file area. The semantics are
// the store's, unchanged: the name fence, the handle
// discipline and the refusal texts are the first form's
// own, because the implementation is the same one.

func (n *node) fileStore() (*plugindata.Store, error) {
	if err := n.checkOpen(); err != nil {
		return nil, err
	}
	return n.files, nil
}

// FileOpen implements initapi.API.
func (n *node) FileOpen(name string, flags int) (uint64, error) {
	s, err := n.fileStore()
	if err != nil {
		return 0, err
	}
	return s.Open(name, flags)
}

// FileRead implements initapi.API.
func (n *node) FileRead(handle uint64, buf []byte) (int, error) {
	s, err := n.fileStore()
	if err != nil {
		return 0, err
	}
	return s.Read(handle, buf)
}

// FileWrite implements initapi.API.
func (n *node) FileWrite(handle uint64, data []byte) (int, error) {
	s, err := n.fileStore()
	if err != nil {
		return 0, err
	}
	return s.Write(handle, data)
}

// FileSeek implements initapi.API.
func (n *node) FileSeek(handle uint64, offset int64, whence int) (int64, error) {
	s, err := n.fileStore()
	if err != nil {
		return 0, err
	}
	return s.Seek(handle, offset, whence)
}

// FileClose implements initapi.API.
func (n *node) FileClose(handle uint64) error {
	s, err := n.fileStore()
	if err != nil {
		return err
	}
	return s.CloseHandle(handle)
}

// FileDelete implements initapi.API.
func (n *node) FileDelete(name string) error {
	s, err := n.fileStore()
	if err != nil {
		return err
	}
	return s.Delete(name)
}

// FileList implements initapi.API.
func (n *node) FileList() ([]string, error) {
	s, err := n.fileStore()
	if err != nil {
		return nil, err
	}
	return s.List()
}

// FileSize implements initapi.API.
func (n *node) FileSize(handle uint64) (int64, error) {
	s, err := n.fileStore()
	if err != nil {
		return 0, err
	}
	return s.Size(handle)
}

// captureDetails records the login-specific detail of the
// session a successful OnClientAuth just established, for
// the ClientInfo entry. The session record carries none of
// it, so it is taken from the exchange itself, the facts the
// client presented and the framework judged: for a
// public-key login, the presented key's registered facts,
// read back from the same contract source the login was
// judged against; for an OAuth login, the presented ID
// token's claims. (This form's third login shape, the JWT
// form, presents no such facts at this edge: the issuer key
// it names is judged inside the gateway and not retained,
// so a session it establishes carries no detail here.) A
// failed login, or an exchange whose facts cannot be read,
// records nothing: ClientInfo then answers with the session
// record's own fields alone.
func (n *node) captureDetails(request, resp []byte) {
	head, body, found := bytes.Cut(resp, []byte("\r\n\r\n"))
	if !found {
		return
	}
	statusLine := string(head)
	if i := strings.IndexByte(statusLine, '\r'); i >= 0 {
		statusLine = statusLine[:i]
	}
	parts := strings.SplitN(statusLine, " ", 3)
	if len(parts) < 2 || parts[1] != "200" {
		return
	}
	var established struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(body, &established); err != nil || established.SessionID == "" {
		return
	}
	var req struct {
		Provider  string `json:"provider"`
		IDToken   string `json:"idToken"`
		PublicKey string `json:"publicKey"`
	}
	if err := json.Unmarshal(request, &req); err != nil {
		return
	}
	d := &sessionDetails{}
	switch {
	case req.Provider == "pubkey" && req.PublicKey != "":
		raw, err := base64.StdEncoding.DecodeString(req.PublicKey)
		if err != nil || n.loginKeys == nil {
			return
		}
		hash := sha256.Sum256(raw)
		ctx, cancel := n.capabilityCtx()
		defer cancel()
		keyType, kemTypes, registered, err := n.loginKeys.LoginKey(ctx, hash)
		if err != nil || !registered {
			return
		}
		d.pubkey = &initapi.PubkeyInfo{
			KeyHash:  appgw.LoginUserID(raw),
			KeyType:  keyType,
			KemTypes: kemTypes,
		}
	case req.Provider != "pubkey" && req.IDToken != "":
		claims, err := idTokenClaims(req.IDToken)
		if err != nil {
			return
		}
		d.oauth = &initapi.OAuthInfo{Claims: claims}
	default:
		return
	}
	n.detailsMu.Lock()
	if n.details == nil {
		n.details = make(map[string]*sessionDetails)
	}
	n.details[established.SessionID] = d
	n.detailsMu.Unlock()
}

// idTokenClaims reads the claims out of an ID token's
// payload segment, as presented: no verification happens
// here (the gateway verified the token before the session
// existed); this only carries the claims into the node's
// session detail, as the first form's login carries them
// into its own.
func idTokenClaims(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("the ID token does not have three segments")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// detailsFor returns the recorded login detail of one
// session, or nil when the session carries none.
func (n *node) detailsFor(sessionID string) *sessionDetails {
	n.detailsMu.Lock()
	defer n.detailsMu.Unlock()
	return n.details[sessionID]
}

// dropDetails forgets one session's recorded login detail.
func (n *node) dropDetails(sessionID string) {
	n.detailsMu.Lock()
	defer n.detailsMu.Unlock()
	delete(n.details, sessionID)
}

// runAuth runs one authentication exchange through the
// gateway's handler and returns the exchange's raw response
// stream. The request the handler sees is the POST the first
// form's listener would have delivered: the path names the
// endpoint, the given bytes are its body. Authentication
// failures are the response's own status, inside the stream;
// the error return is only for the edge's own refusals.
func (n *node) runAuth(path string, body []byte) ([]byte, error) {
	n.mu.Lock()
	closed := n.closed
	n.mu.Unlock()
	if closed {
		return nil, fmt.Errorf("embedded form: the node is closed")
	}
	req := &http.Request{
		Method:        http.MethodPost,
		RequestURI:    path,
		URL:           &url.URL{Path: path},
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Host:          "embed",
		RemoteAddr:    "embed",
		ContentLength: int64(len(body)),
		Body:          io.NopCloser(bytes.NewReader(body)),
	}
	w := &captureWriter{header: make(http.Header)}
	n.authHandler.ServeHTTP(w, req)
	return w.serialised(), nil
}

// captureWriter collects one handler response (status, headers,
// body) for runAuth, which serialises it as the raw response
// stream the contract returns.
type captureWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *captureWriter) Header() http.Header { return w.header }

func (w *captureWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *captureWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.body.Write(p)
}

func (w *captureWriter) serialised() []byte {
	status := w.status
	if status == 0 {
		status = http.StatusOK
	}
	var buf bytes.Buffer
	writeResponseHead(&buf, status, w.header)
	buf.Write(w.body.Bytes())
	return buf.Bytes()
}

// writeResponseHead serialises a response head (status line
// and headers) into buf, minus the framing headers: at this
// edge a response's end is its completion signal (the return
// of an auth call), so no Content-Length or Transfer-Encoding
// is emitted.
func writeResponseHead(buf *bytes.Buffer, status int, header http.Header) {
	fmt.Fprintf(buf, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	for k, vs := range header {
		switch http.CanonicalHeaderKey(k) {
		case "Content-Length", "Transfer-Encoding", "Connection":
			continue
		}
		for _, v := range vs {
			fmt.Fprintf(buf, "%s: %s\r\n", k, v)
		}
	}
	buf.WriteString("\r\n")
}

// OnClientConnect implements initapi.API: it judges the session the
// host names and mints the new flow's client id. No data moves
// through this entry; the flow's request follows through
// OnClientData and its response through SendData, both addressed by
// the returned id.
func (n *node) OnClientConnect(sessionID string) (uint64, error) {
	n.mu.Lock()
	closed := n.closed
	n.mu.Unlock()
	if closed {
		return 0, fmt.Errorf("embedded form: the node is closed")
	}
	sess, err := n.sessions.Get(context.Background(), sessionID)
	if err != nil {
		return 0, fmt.Errorf("embedded form: looking up the session a data flow names failed: %w", err)
	}
	if sess == nil {
		return 0, fmt.Errorf("embedded form: the session a data flow names is unknown or expired; no client id was minted")
	}
	f := &flow{id: n.nextID.Add(1), node: n, sess: sess}
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return 0, fmt.Errorf("embedded form: the node is closed")
	}
	n.flows[f.id] = f
	n.mu.Unlock()
	return f.id, nil
}

// OnClientData implements initapi.API.
func (n *node) OnClientData(clientID uint64, data []byte, handler initapi.OnClientDataHandler, ctx any) error {
	f, err := n.flow(clientID)
	if err != nil {
		return err
	}
	if handler == nil {
		return fmt.Errorf("embedded form: OnClientData for client %d carries no handler; the plaintext has no opening to leave through", clientID)
	}
	return f.onClientData(data, handler, ctx)
}

// SendData implements initapi.API.
func (n *node) SendData(clientID uint64, data []byte, handler initapi.SendDataHandler, ctx any) error {
	f, err := n.flow(clientID)
	if err != nil {
		return err
	}
	if handler == nil {
		return fmt.Errorf("embedded form: SendData for client %d carries no handler; the sealed result has no way back to the host", clientID)
	}
	return f.sendData(data, handler, ctx)
}

// OnClientClose implements initapi.API, called on one trigger only:
// the client behind the flow disconnected, as the host noticed
// it. The flow is taken out of the node's registry and killed,
// which destroys everything the client id carries and retires
// the id, so any later call or query for it finds nothing. A
// flow that ends in order never comes here: it ends through
// SendData's empty call, whose finish destroys the id's
// resources by the same path.
func (n *node) OnClientClose(clientID uint64) {
	n.mu.Lock()
	f := n.flows[clientID]
	if f != nil {
		delete(n.flows, clientID)
	}
	n.mu.Unlock()
	if f != nil {
		f.kill()
	}
}

// flow looks up a live flow by client id.
func (n *node) flow(clientID uint64) (*flow, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	f := n.flows[clientID]
	if f == nil {
		return nil, fmt.Errorf("embedded form: unknown client %d", clientID)
	}
	return f, nil
}

// dropLocked retires the flow from within its own call path
// (f.mu already held): out of the node's registry, then
// killed. Node-level callers (OnClientClose, Finit) do the same two
// steps without f.mu in hand, through kill.
func (f *flow) dropLocked() {
	f.node.mu.Lock()
	delete(f.node.flows, f.id)
	f.node.mu.Unlock()
	f.killLocked()
}

// Finit implements initapi.API: the whole deinitialisation.
func (n *node) Finit() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return fmt.Errorf("embedded form: the node is already closed")
	}
	n.closed = true
	flows := make([]*flow, 0, len(n.flows))
	for _, f := range n.flows {
		flows = append(flows, f)
	}
	n.flows = make(map[uint64]*flow)
	n.mu.Unlock()
	for _, f := range flows {
		f.kill()
	}
	n.shutdown()
	nodeActive.Store(false)
	log.Printf("embedded form: node closed; every flow, binding and service is retired")
	return nil
}

// shutdown stops the node's services in reverse order of
// assembly. It is Finit's second half and Init's unwind on
// a failed assembly; every step tolerates a part that never
// started.
func (n *node) shutdown() {
	if n.oidcCancel != nil {
		n.oidcCancel()
	}
	if n.sweepCancel != nil {
		n.sweepCancel()
	}
	if n.httpSvc != nil {
		n.httpSvc.Close()
	}
	if n.clstrSvc != nil {
		_ = n.clstrSvc.Close()
	}
	if n.str != nil {
		_ = n.str.Close(true)
	}
	if n.mux != nil {
		_ = n.mux.Close()
	}
	if n.socketPath != "" {
		_ = os.Remove(n.socketPath)
	}
}

// flow is one data flow: one client request and its
// response, from the OnClientConnect that minted its client id to
// the SendData empty call (or the OnClientClose report) that
// destroys it. The session it serves is the one OnClientConnect
// named and judged, snapshotted here at the flow's start: its
// key, its user and its provider are the flow's whole
// authority, and none of them ever leaves through a handler.
type flow struct {
	id   uint64
	node *node
	sess *appgw.Session

	mu   sync.Mutex
	dead bool

	// The request side.
	headBuf       []byte
	headDone      bool
	method        string
	target        string
	header        http.Header // the handler's plaintext header, built at the head
	stream        bool
	contentLength int64
	bodyBuf       []byte // the message form's accumulated envelope bytes
	inputEnded    bool
	reqComplete   bool // the current request's plaintext was delivered
	accepted      bool
	seq           uint64

	// The streaming request side: a pipe feeding the stream
	// reader, whose goroutine verifies frames and queues
	// their plaintext as events for the OnClientData calls to hand
	// to their handlers.
	pipeW    *io.PipeWriter
	pipeR    *io.PipeReader
	events   chan streamEvent
	eventsWG sync.WaitGroup

	// The stream drain's accounting (see accountStreamBytes):
	// how many events the bytes fed so far must produce, and
	// how many have been delivered.
	streamShadow   []byte
	streamPreamble bool
	streamBroken   bool
	streamExpected int
	streamDrained  int

	framesDelivered bool // only touched under mu, by the delivery path

	// The response side.
	respHeadBuf  []byte
	respHeadDone bool
	respStatus   int
	respBodyBuf  []byte // the message form's accumulated plaintext response body
	respWriter   *appgw.StreamWriter
	respSink     *handlerSink
	respStarted  bool // the status prefix has gone into the response stream
}

// streamEvent is one verified unit of a streaming request, in
// order: the acceptance (carrying the sequence), one frame's
// plaintext, or the refusal that ended the request.
type streamEvent struct {
	accepted bool
	seq      uint64
	data     []byte
	final    bool
	refusal  *initapi.Refusal
}

// onClientData feeds one piece of the flow's request stream, or, for
// an empty piece, ends the stream's input. A Refusal among the
// results destroys the flow: a refused request is the flow's
// end, as it is at the gateway.
func (f *flow) onClientData(data []byte, handler initapi.OnClientDataHandler, ctx any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dead {
		return fmt.Errorf("embedded form: client %d is dead", f.id)
	}
	if len(data) == 0 {
		err := f.endInput(handler, ctx)
		if _, ok := err.(*initapi.Refusal); ok {
			f.dropLocked()
		}
		return err
	}
	if f.reqComplete {
		// A client id serves exactly one request and one
		// response: it ends with its round trip and can never
		// be used again, so a further request on it is a
		// protocol violation by the host, and the flow is
		// killed.
		f.dropLocked()
		return fmt.Errorf("embedded form: client %d already carried its one request; a client id serves one request and response only, and further data kills the flow", f.id)
	}
	if !f.headDone {
		f.headBuf = append(f.headBuf, data...)
		end := bytes.Index(f.headBuf, []byte("\r\n\r\n"))
		if end < 0 {
			if len(f.headBuf) > 64<<10 {
				f.dropLocked()
				return fmt.Errorf("embedded form: client %d sent a request head over 64 KiB without completing it; the flow is killed", f.id)
			}
			return nil
		}
		head := f.headBuf[:end+4]
		rest := f.headBuf[end+4:]
		f.headBuf = nil
		if err := f.beginRequest(head, handler, ctx); err != nil {
			f.dropLocked()
			return err
		}
		if len(rest) == 0 {
			return nil
		}
		data = rest
	}
	if f.stream {
		f.accountStreamBytes(data)
		if _, err := f.pipeW.Write(data); err != nil {
			// The reader may have judged the stream and left:
			// a refusal it already queued is the call's result
			// if there is one.
			if derr := f.drainEvents(handler, ctx, false); derr != nil {
				return derr
			}
			f.dropLocked()
			return fmt.Errorf("embedded form: feeding the request stream of client %d failed (%v); the flow is killed", f.id, err)
		}
		return f.drainEvents(handler, ctx, false)
	}
	err := f.feedMessage(data, handler, ctx)
	if _, ok := err.(*initapi.Refusal); ok {
		f.dropLocked()
	}
	return err
}

// beginRequest parses a completed request head, reads the few
// fields the envelope and session mechanisms require, and sets
// the flow's request side up. Nothing else in the head is read
// or judged.
func (f *flow) beginRequest(head []byte, handler initapi.OnClientDataHandler, ctx any) error {
	method, target, headers, err := parseRequestHead(head)
	if err != nil {
		return err
	}
	path := target
	if u, perr := url.ParseRequestURI(target); perr == nil {
		path = u.Path
	}
	if path == "/auth" || path == "/auth/challenge" {
		return fmt.Errorf("embedded form: client %d sent an authentication request to the data entry; the flow is killed", f.id)
	}
	f.method, f.target = method, target
	f.header = f.handlerHeader(headers)
	if te := headers.Get("Transfer-Encoding"); te != "" && !strings.EqualFold(te, "identity") {
		return fmt.Errorf("embedded form: client %d sent a request with transfer encoding %q; this edge carries Content-Length requests, the form every client in the tree produces; the flow is killed", f.id, te)
	}
	if cl := headers.Get("Content-Length"); cl != "" {
		v, err := strconv.ParseInt(strings.TrimSpace(cl), 10, 64)
		if err != nil || v < 0 {
			return fmt.Errorf("embedded form: client %d sent a bad Content-Length %q; the flow is killed", f.id, cl)
		}
		f.contentLength = v
	}
	f.headDone = true

	// The envelope's header carrier: with no body, the
	// envelope may arrive in the X-Envelope header instead
	// (the only form a browser can send on a GET). It is
	// judged exactly as a body-carried envelope.
	if f.contentLength == 0 {
		if h := headers.Get(appgw.EnvelopeHeader); h != "" {
			body, err := base64.StdEncoding.DecodeString(h)
			if err != nil {
				return &initapi.Refusal{Status: http.StatusBadRequest, Body: "bad envelope header\n"}
			}
			return f.completeMessage(body, handler, ctx)
		}
	}

	// The stream declaration selects the form: any
	// X-Envelope-Stream header routes to the streaming path,
	// which then requires its value to be the declared one —
	// the gateway's own judgement, unchanged. Its absence is
	// the message form, the default when the parameter is not
	// given.
	if decl := headers.Get(appgw.StreamHeader); decl != "" {
		if decl != "1" {
			return &initapi.Refusal{Status: http.StatusBadRequest, Body: "bad stream declaration\n"}
		}
		f.stream = true
		f.pipeR, f.pipeW = io.Pipe()
		f.events = make(chan streamEvent, 64)
		f.eventsWG.Add(1)
		go f.runStreamReader()
	}
	return nil
}

// handlerHeader builds the plaintext header the OnClientData handler
// receives, the way the first form's gateway builds the
// business request's header: the client's headers as received,
// minus the framework's own protocol fields, with the
// authenticated user, provider and session set from the
// session record.
func (f *flow) handlerHeader(headers http.Header) http.Header {
	h := make(http.Header)
	for k, vs := range headers {
		switch http.CanonicalHeaderKey(k) {
		case "X-Session-Id", appgw.EnvelopeHeader, appgw.StreamHeader:
			continue
		}
		for _, v := range vs {
			h.Add(k, v)
		}
	}
	h.Set("X-User-Id", f.sess.UserID)
	h.Set("X-User-Provider", f.sess.Provider)
	h.Set("X-Session-Id", f.sess.ID)
	return h
}

// feedMessage accumulates one piece of a message-form request
// body and completes the request when its declared extent is
// fulfilled.
func (f *flow) feedMessage(data []byte, handler initapi.OnClientDataHandler, ctx any) error {
	f.bodyBuf = append(f.bodyBuf, data...)
	if int64(len(f.bodyBuf)) < f.contentLength {
		return nil
	}
	body := f.bodyBuf
	f.bodyBuf = nil
	if int64(len(body)) > f.contentLength {
		body = body[:f.contentLength]
	}
	return f.completeMessage(body, handler, ctx)
}

// completeMessage judges and opens a complete message-form
// request and hands its plaintext to the handler: the
// gateway's message path, step for step (decode, open against
// the request's method and target, the envelope layer's
// sequence judgement, delivery).
func (f *flow) completeMessage(body []byte, handler initapi.OnClientDataHandler, ctx any) error {
	if len(body) > 16<<20 {
		return &initapi.Refusal{Status: http.StatusBadRequest, Body: "bad envelope\n"}
	}
	env, err := appgw.DecodeEnvelope(body)
	if err != nil {
		return &initapi.Refusal{Status: http.StatusBadRequest, Body: "bad envelope\n"}
	}
	plaintext, err := appgw.OpenRequest(f.sess.Key, env, f.method, f.target)
	if err != nil {
		return &initapi.Refusal{Status: http.StatusBadRequest, Body: "decrypt failed\n"}
	}
	if refusal := f.judgeSequence(env.Seq); refusal != nil {
		return refusal
	}
	f.seq = env.Seq
	f.accepted = true
	f.reqComplete = true
	handler(ctx, f.method, f.target, f.header, plaintext, true)
	return nil
}

// judgeSequence runs the envelope and session layer's
// anti-replay judgement, the same RecordSequence call the
// gateway makes, with the gateway's own answers: the window
// is keyed by the session and lives in the session layer,
// unchanged from the first form, because it must judge across
// requests — and a client id, which lives for exactly one
// request and response and can never be used again, cannot
// carry a cross-request window. What the client-id layer
// governs is only the frame order inside its own single round
// trip: the calls for one flow are sequential, and a stream's
// frames are bound to their positions by the stream layer's
// own verification, so a frame out of order does not open.
// The function layer adds no sequence of its own over the
// calls.
func (f *flow) judgeSequence(seq uint64) *initapi.Refusal {
	accepted, err := f.node.sessions.RecordSequence(context.Background(), f.sess.ID, seq)
	if err != nil {
		log.Printf("embedded form: recording request sequence %d for session %s failed: %v; refusing the request", seq, f.sess.ID, err)
		return &initapi.Refusal{Status: http.StatusInternalServerError, Body: "sequence check failed\n"}
	}
	if !accepted {
		log.Printf("embedded form: rejected replayed request sequence %d for session %s", seq, f.sess.ID)
		return &initapi.Refusal{Status: http.StatusConflict, Body: "request sequence already used in this session\n"}
	}
	return nil
}

// runStreamReader is the streaming request's verification
// goroutine: it opens the stream (which verifies the stream
// header frame against the request), runs the sequence
// judgement before any plaintext moves, then verifies frame
// by frame and queues each frame's plaintext as an event. It
// never touches a handler: the OnClientData calls drain the events
// and make the deliveries with their own handler and context.
func (f *flow) runStreamReader() {
	// The pipe ends are captured once: a kill nils the flow's
	// fields, and this goroutine must not read them again.
	pipeR := f.pipeR
	defer f.eventsWG.Done()
	defer close(f.events)
	// Leaving closes the pipe's read side, so a feed blocked
	// on a stream this goroutine has already judged (or that
	// ended at its final frame) fails instead of hanging; the
	// feeding call checks the event queue for the refusal
	// before reporting its own error.
	defer func() { _ = pipeR.CloseWithError(io.ErrClosedPipe) }()
	seq, sr, err := appgw.OpenRequestStream(pipeR, f.sess.Key, f.method, f.target)
	if err != nil {
		f.events <- streamEvent{refusal: &initapi.Refusal{Status: http.StatusBadRequest, Body: "bad envelope stream\n"}}
		return
	}
	if refusal := f.judgeSequence(seq); refusal != nil {
		f.events <- streamEvent{refusal: refusal}
		return
	}
	f.events <- streamEvent{accepted: true, seq: seq}
	for {
		data, final, err := sr.ReadFrame()
		if err != nil {
			if err != io.EOF {
				f.events <- streamEvent{refusal: &initapi.Refusal{Status: http.StatusBadRequest, Body: "decrypt failed\n"}}
			}
			return
		}
		f.events <- streamEvent{data: data, final: final}
		if final {
			return
		}
	}
}

// accountStreamBytes tracks the stream's wire framing over
// the bytes an OnClientData call is about to feed, so the drain
// below knows exactly how many events the fed bytes must
// produce: the stream is an eight-byte preamble (whose
// completion yields the acceptance event) followed by frames
// of a five-byte header (a flags byte and a big-endian
// ciphertext length) and their ciphertext (one event per
// frame). Only the unconsumed tail is kept. A length beyond
// the stream layer's frame bound breaks the accounting: the
// reader goroutine refuses such a stream itself, and its
// refusal event is what the drain then waits for.
func (f *flow) accountStreamBytes(data []byte) {
	if f.streamBroken {
		return
	}
	f.streamShadow = append(f.streamShadow, data...)
	for {
		if !f.streamPreamble {
			if len(f.streamShadow) < 8 {
				return
			}
			f.streamShadow = f.streamShadow[8:]
			f.streamPreamble = true
			f.streamExpected++
			continue
		}
		if len(f.streamShadow) < 5 {
			return
		}
		ctLen := int(binary.BigEndian.Uint32(f.streamShadow[1:5]))
		if ctLen > 1<<20 {
			f.streamBroken = true
			f.streamExpected++
			return
		}
		if len(f.streamShadow) < 5+ctLen {
			return
		}
		f.streamShadow = f.streamShadow[5+ctLen:]
		f.streamExpected++
	}
}

// drainEvents hands the stream events the fed bytes produced
// to this call's handler, in order: it waits until every
// expected event has been delivered (the reader goroutine
// produces exactly one per preamble and per frame), so when
// an OnClientData call returns, the plaintext of every complete
// frame it carried has reached the handler. With wait set
// (the input has ended) it drains until the reader goroutine
// is done instead.
func (f *flow) drainEvents(handler initapi.OnClientDataHandler, ctx any, wait bool) error {
	for {
		if !wait && f.streamDrained >= f.streamExpected {
			return nil
		}
		select {
		case ev, ok := <-f.events:
			if !ok {
				return nil
			}
			if err := f.deliverEvent(ev, handler, ctx); err != nil {
				return err
			}
			if ev.refusal != nil {
				return nil
			}
		case <-time.After(30 * time.Second):
			f.dropLocked()
			return fmt.Errorf("embedded form: the request stream of client %d stalled; the flow is killed", f.id)
		}
	}
}

// deliverEvent applies one stream event: the acceptance sets
// the flow's sequence, a frame's plaintext goes to the
// handler, and a refusal ends the flow with the refusal as
// the call's result.
func (f *flow) deliverEvent(ev streamEvent, handler initapi.OnClientDataHandler, ctx any) error {
	switch {
	case ev.refusal != nil:
		f.dropLocked()
		return ev.refusal
	case ev.accepted:
		f.streamDrained++
		f.seq = ev.seq
		f.accepted = true
		return nil
	default:
		f.streamDrained++
		header := f.header
		if f.deliveredFrames() {
			header = nil
		}
		handler(ctx, f.method, f.target, header, ev.data, ev.final)
		f.markDelivered()
		return nil
	}
}

// deliveredFrames and markDelivered track whether the flow's
// first plaintext delivery has happened (only it carries the
// header). Kept behind the flow's own small lock-free flag:
// deliveries happen under f.mu, and the flag is only touched
// there.
func (f *flow) deliveredFrames() bool { return f.framesDelivered }
func (f *flow) markDelivered()        { f.framesDelivered = true }

// endInput completes the request from what arrived: for the
// message form, whatever envelope bytes accumulated are
// judged as they stand; for the streaming form, the pipe is
// closed and the remaining events are drained with this call's
// handler.
func (f *flow) endInput(handler initapi.OnClientDataHandler, ctx any) error {
	if f.inputEnded {
		return fmt.Errorf("embedded form: client %d's request input was already ended", f.id)
	}
	f.inputEnded = true
	if !f.headDone {
		f.dropLocked()
		return fmt.Errorf("embedded form: client %d ended a request it never began; the flow is killed", f.id)
	}
	if f.stream {
		_ = f.pipeW.Close()
		return f.drainEvents(handler, ctx, true)
	}
	if f.reqComplete {
		return nil // the request completed when its extent was fulfilled
	}
	body := f.bodyBuf
	f.bodyBuf = nil
	return f.completeMessage(body, handler, ctx)
}

// sendData feeds one piece of the flow's plaintext response
// stream, or, for an empty piece, completes the response,
// hands the sealed result through this call's handler, and
// destroys the client id.
func (f *flow) sendData(data []byte, handler initapi.SendDataHandler, ctx any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dead {
		return fmt.Errorf("embedded form: client %d is dead", f.id)
	}
	if !f.accepted {
		return fmt.Errorf("embedded form: client %d's request has not been accepted yet; there is no sequence to seal its response under", f.id)
	}
	if len(data) == 0 {
		return f.finishResponse(handler, ctx)
	}
	if !f.respHeadDone {
		f.respHeadBuf = append(f.respHeadBuf, data...)
		end := bytes.Index(f.respHeadBuf, []byte("\r\n\r\n"))
		if end < 0 {
			if len(f.respHeadBuf) > 64<<10 {
				f.dropLocked()
				return fmt.Errorf("embedded form: client %d sent a response head over 64 KiB without completing it; the flow is killed", f.id)
			}
			return nil
		}
		head := f.respHeadBuf[:end+4]
		rest := f.respHeadBuf[end+4:]
		f.respHeadBuf = nil
		status, err := parseResponseStatus(head)
		if err != nil {
			f.dropLocked()
			return err
		}
		f.respStatus = status
		f.respHeadDone = true
		if f.stream {
			// The stream writer emits its preamble into the
			// sink at construction, so the sink carries this
			// call's handler and context from the start.
			sink := &handlerSink{handler: handler, ctx: ctx}
			f.respSink = sink
			sw, err := appgw.SealResponseStream(sink, f.sess.Key, f.seq)
			if err != nil {
				f.dropLocked()
				return fmt.Errorf("embedded form: starting the response stream for client %d failed: %w", f.id, err)
			}
			f.respWriter = sw
		}
		if len(rest) == 0 {
			return nil
		}
		data = rest
	}
	if f.stream {
		f.respSink.handler, f.respSink.ctx = handler, ctx
		out := data
		if !f.respStarted {
			// The first response frame's plaintext opens with
			// the response's status code, exactly as the first
			// form's stream carries it.
			merged := make([]byte, 0, len(data)+2)
			var prefix [2]byte
			binary.BigEndian.PutUint16(prefix[:], uint16(f.respStatus))
			merged = append(merged, prefix[:]...)
			merged = append(merged, data...)
			out = merged
			f.respStarted = true
		}
		if _, err := f.respWriter.Write(out); err != nil {
			f.dropLocked()
			return fmt.Errorf("embedded form: sealing the response stream for client %d failed: %w", f.id, err)
		}
		return nil
	}
	f.respBodyBuf = append(f.respBodyBuf, data...)
	if len(f.respBodyBuf) > 16<<20 {
		f.dropLocked()
		return fmt.Errorf("embedded form: client %d's response body passed 16 MiB; the flow is killed", f.id)
	}
	return nil
}

// finishResponse completes the response at SendData's empty
// call: the sealed result goes through this call's handler,
// and the client id is destroyed with everything it carried.
func (f *flow) finishResponse(handler initapi.SendDataHandler, ctx any) error {
	if !f.respHeadDone {
		f.dropLocked()
		return fmt.Errorf("embedded form: client %d ended its response before sending any of it; the client id is destroyed", f.id)
	}
	if f.stream {
		f.respSink.handler, f.respSink.ctx = handler, ctx
		if !f.respStarted {
			var prefix [2]byte
			binary.BigEndian.PutUint16(prefix[:], uint16(f.respStatus))
			if _, err := f.respWriter.Write(prefix[:]); err != nil {
				f.dropLocked()
				return fmt.Errorf("embedded form: sealing the response stream for client %d failed: %w", f.id, err)
			}
			f.respStarted = true
		}
		if err := f.respWriter.Close(); err != nil {
			f.dropLocked()
			return fmt.Errorf("embedded form: closing the response stream for client %d failed: %w", f.id, err)
		}
		f.dropLocked()
		return nil
	}
	env, err := appgw.SealResponse(f.sess.Key, f.seq, f.respStatus, f.respBodyBuf)
	if err != nil {
		f.dropLocked()
		return fmt.Errorf("embedded form: sealing the response for client %d failed: %w", f.id, err)
	}
	out, _ := appgw.EncodeEnvelope(env)
	f.dropLocked()
	handler(ctx, out)
	return nil
}

// handlerSink is the response stream's destination: every
// sealed frame the stream writer produces goes straight to
// the handler of the SendData call that produced it, with that
// call's context. The current pair is set on the flow before
// each write, and calls for one flow are sequential.
type handlerSink struct {
	handler initapi.SendDataHandler
	ctx     any
}

func (s *handlerSink) Write(p []byte) (int, error) {
	if s.handler == nil {
		return 0, fmt.Errorf("embedded form: the response stream produced bytes with no handler to hand them to")
	}
	out := make([]byte, len(p))
	copy(out, p)
	s.handler(s.ctx, out)
	return len(p), nil
}

// kill destroys everything the client id carries, from
// outside the flow's own call path (OnClientClose, the node's
// Finit): the flow is marked dead, its stream pipe is broken
// on both sides (which ends the reader goroutine and any
// blocked feed), and its buffers are dropped. No handler is
// called for a killed flow.
func (f *flow) kill() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.killLocked()
}

// killLocked is kill for the flow's own call path, which
// already holds f.mu.
func (f *flow) killLocked() {
	f.dead = true
	if f.pipeW != nil {
		_ = f.pipeW.CloseWithError(io.ErrClosedPipe)
		f.pipeW = nil
	}
	if f.pipeR != nil {
		_ = f.pipeR.CloseWithError(io.ErrClosedPipe)
		f.pipeR = nil
	}
	f.headBuf = nil
	f.bodyBuf = nil
	f.respHeadBuf = nil
	f.respBodyBuf = nil
}

// parseResponseStatus reads the status code out of a complete
// response head. The status line is the one part of the
// response the framework reads: the status is what the
// response envelope carries. The response's headers are the
// host's own and are not read.
func parseResponseStatus(head []byte) (int, error) {
	line, _, _ := strings.Cut(string(head), "\r\n")
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return 0, fmt.Errorf("embedded form: malformed response status line %q; the flow is killed", line)
	}
	status, err := strconv.Atoi(parts[1])
	if err != nil || status < 100 || status > 999 {
		return 0, fmt.Errorf("embedded form: malformed response status %q; the flow is killed", parts[1])
	}
	return status, nil
}

// parseRequestHead parses a complete HTTP/1.1 request head
// (request line and headers, ending at the blank line) into
// its method, target and headers.
func parseRequestHead(head []byte) (string, string, http.Header, error) {
	br := bufio.NewReader(bytes.NewReader(head))
	line, err := br.ReadString('\n')
	if err != nil {
		return "", "", nil, fmt.Errorf("embedded form: reading the request line: %w", err)
	}
	parts := strings.SplitN(strings.TrimRight(line, "\r\n"), " ", 3)
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/") {
		return "", "", nil, fmt.Errorf("embedded form: malformed request line %q", strings.TrimRight(line, "\r\n"))
	}
	headers := make(http.Header)
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return "", "", nil, fmt.Errorf("embedded form: reading the request head: %w", err)
		}
		l = strings.TrimRight(l, "\r\n")
		if l == "" {
			break
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			return "", "", nil, fmt.Errorf("embedded form: malformed header line %q", l)
		}
		headers.Add(http.CanonicalHeaderKey(strings.TrimSpace(k)), strings.TrimSpace(v))
	}
	return parts[0], parts[1], headers, nil
}
