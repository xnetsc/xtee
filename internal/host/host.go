// Package host is the trusted framework host: the stable shell of
// the generic TEE framework, and the HTTP half of the combined
// node. It holds an RA-TLS identity, talks to the node's own
// database service over the enclave-internal Unix socket the
// database serves its HTTP API on, authenticates app clients,
// loads one business-logic shared library, and provides it a
// trusted environment (database storage through SQL, outbound
// network, decrypted app requests over a Unix socket).
//
// All configuration comes from environment variables. In deployment
// every variable is written in the Gramine manifest, which is part
// of the measured enclave image; the host accepts no configuration
// from outside the manifest. The variables are:
//
//	RATLS_HOST_PORT              app-facing port (default 3000)
//	RATLS_HOST_PLUGIN            path of the business library to load
//	RATLS_HOST_PLUGIN_MECHANISM  which loading mechanism loads
//	                             the business library: "capi"
//	                             (the C API mechanism of
//	                             pluginapi/ratls_plugin.h: a
//	                             -buildmode=c-shared library
//	                             loaded with dlopen; the default)
//	                             or "goplugin" (the Go plugin
//	                             mechanism: an independent Go
//	                             project built with
//	                             -buildmode=plugin against the
//	                             pluginapi Go contract, loaded
//	                             with plugin.Open and sharing
//	                             this process's Go runtime). The
//	                             mechanism is decided by this
//	                             variable alone, never inferred
//	                             from the library file; any other
//	                             value is refused at startup. The
//	                             same declaration names the
//	                             mechanism at build time: the
//	                             deployment build reads the same
//	                             variable to decide how the
//	                             packaged library is produced.
//	RATLS_HOST_PLUGINS_ALLOWED   comma-separated allowlist of library
//	                             paths; when set, RATLS_HOST_PLUGIN
//	                             must be on it. Which libraries may be
//	                             loaded is decided by these variables,
//	                             protected by the manifest.
//	RATLS_HOST_PLUGIN_DEPS       comma-separated dependency
//	                             libraries of the business library
//	                             that the enclave does not already
//	                             provide: a library packaged next
//	                             to the business library is named
//	                             by its file name, a library
//	                             anywhere else by its full path,
//	                             which is also its path inside the
//	                             enclave; the host loads them by
//	                             full path before the library itself,
//	                             so they take priority, and unlisted
//	                             dependencies resolve at the
//	                             enclave's own library paths.
//	RATLS_HOST_PLUGIN_DATA_DIR   the business library's own file
//	                             area: a dedicated directory inside
//	                             the node's data area (which is the
//	                             encrypted mount, so the area is
//	                             encrypted by where it sits). When
//	                             set, the framework's file entries
//	                             (open, read, write, seek, size, close, delete,
//	                             list) serve the library inside this
//	                             directory and nowhere else; the
//	                             library names files, never paths.
//	                             When unset, the file capability
//	                             does not exist and its entries
//	                             refuse by name.
//	RATLS_HOST_DB_SOCKET         Unix socket of this node's own
//	                             database HTTP API (a filesystem
//	                             path, or an abstract address with
//	                             a leading @). The gateway connects
//	                             only to its own database, over this
//	                             socket; the hop never leaves the
//	                             enclave and carries no RA-TLS.
//	RATLS_HOST_CONFIG_CACHE      path of the node's one config
//	                             cache file, shared with the
//	                             database program: the host's
//	                             follower reads the same persisted
//	                             record and honours the same
//	                             anti-rollback floor, so the two
//	                             halves of the node resolve one
//	                             configuration.
//	RATLS_SOFT_NODE_FILE         software quote source file
//	RATLS_REGISTRY_FILE          measurement lists JSON file
//	RATLS_REGISTRY_RPC           registry contract JSON-RPC URL
//	RATLS_CONTRACT_ADDR          registry contract address
//	RATLS_TCB_POLICY             bootstrap TCB policy JSON for DCAP
//	                             collateral verification; the contract
//	                             value replaces it once read
//	RATLS_COLLATERAL_URL         PCS endpoint base URL that DCAP
//	                             collateral is fetched from and
//	                             always evaluated against; the
//	                             contract value replaces it once
//	                             read (empty means the default
//	                             Intel PCS endpoint)
//	RATLS_NTP_SERVERS            bootstrap NTP server list for the
//	                             coordinated clock, comma-separated
//	                             host or host:port; the contract
//	                             value replaces it once read
//	RATLS_GOOGLE_CLIENT_IDS      accepted Google OAuth audiences
//	RATLS_APPLE_CLIENT_IDS       accepted Apple OAuth audiences
//	RATLS_GOOGLE_JWKS_URL        Google JWKS URL override
//	RATLS_APPLE_JWKS_URL         Apple JWKS URL override
//	RATLS_DEMO_CLIENT_IDS        accepted audiences of the demo
//	                             deployment's own OAuth provider
//	RATLS_DEMO_JWKS_URL          that provider's JWKS URL
//	RATLS_DEMO_ISSUER            that provider's issuer identifier
//	                             (its own service address)
//	RATLS_SESSION_TTL_SECONDS    session lifetime (default 86400)
package host

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/internal/oidckms"
	"github.com/rqlite/rqlite/v10/internal/plugindata"
	"github.com/rqlite/rqlite/v10/internal/ratlsboot"
	"github.com/rqlite/rqlite/v10/internal/rqlitedsvc"
)

// The plugin loading mechanisms RATLS_HOST_PLUGIN_MECHANISM
// accepts.
const (
	// PluginMechanismCAPI is the C API mechanism: a
	// -buildmode=c-shared library loaded with dlopen, speaking
	// the C ABI of pluginapi/ratls_plugin.h.
	PluginMechanismCAPI = "capi"
	// PluginMechanismGoPlugin is the Go plugin mechanism: an
	// independent Go project built with -buildmode=plugin
	// against the pluginapi Go contract, loaded with
	// plugin.Open and sharing this process's Go runtime.
	PluginMechanismGoPlugin = "goplugin"
)

// Config is the host configuration.
type Config struct {
	Port            int
	Plugin          string
	PluginMechanism string
	PluginsAllowed  []string
	PluginDeps      []string
	// PluginDataDir designates the business library's own
	// file area (RATLS_HOST_PLUGIN_DATA_DIR): a dedicated
	// directory inside the node's data area, served to the
	// library through the framework's file entries. Empty
	// means the file capability does not exist.
	PluginDataDir   string
	DBSocket        string
	ConfigCachePath string
	SoftNodeFile    string
	RegistryFile    string
	RegistryRPC     string
	ContractAddr    string
	ChainID         uint64
	TCBPolicy       string
	CollateralURL   string
	NTPServers      []string
	NodesJSON       string
	GoogleClientIDs []string
	AppleClientIDs  []string
	GoogleJWKSURL   string
	AppleJWKSURL    string
	DemoClientIDs   []string
	DemoJWKSURL     string
	DemoIssuer      string
	// OIDCKMS, when non-nil, enables the node's OIDC issuer and
	// KMS credential chain (the RATLS_OIDC_KMS switch and its
	// companion variables, parsed by the oidckms package): the
	// node is its own identity provider, registers once with
	// Alibaba Cloud RAM, and provisions its KMS keys with
	// credentials the issuer's tokens exchange for. Nil means
	// the feature is absent: no endpoints, no provisioning, no
	// state.
	OIDCKMS    *oidckms.Config
	SessionTTL time.Duration
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ConfigFromEnv reads the configuration from the environment.
func ConfigFromEnv() (*Config, error) {
	c := &Config{
		Port:            3000,
		Plugin:          os.Getenv("RATLS_HOST_PLUGIN"),
		PluginMechanism: os.Getenv("RATLS_HOST_PLUGIN_MECHANISM"),
		PluginsAllowed:  splitCSV(os.Getenv("RATLS_HOST_PLUGINS_ALLOWED")),
		PluginDeps:      splitCSV(os.Getenv("RATLS_HOST_PLUGIN_DEPS")),
		PluginDataDir:   os.Getenv("RATLS_HOST_PLUGIN_DATA_DIR"),
		DBSocket:        os.Getenv("RATLS_HOST_DB_SOCKET"),
		ConfigCachePath: os.Getenv("RATLS_HOST_CONFIG_CACHE"),
		SoftNodeFile:    os.Getenv("RATLS_SOFT_NODE_FILE"),
		RegistryFile:    os.Getenv("RATLS_REGISTRY_FILE"),
		RegistryRPC:     os.Getenv("RATLS_REGISTRY_RPC"),
		ContractAddr:    os.Getenv("RATLS_CONTRACT_ADDR"),
		TCBPolicy:       os.Getenv("RATLS_TCB_POLICY"),
		CollateralURL:   os.Getenv("RATLS_COLLATERAL_URL"),
		NTPServers:      splitCSV(os.Getenv("RATLS_NTP_SERVERS")),
		NodesJSON:       os.Getenv("RATLS_NODES"),

		GoogleClientIDs: splitCSV(os.Getenv("RATLS_GOOGLE_CLIENT_IDS")),
		AppleClientIDs:  splitCSV(os.Getenv("RATLS_APPLE_CLIENT_IDS")),
		GoogleJWKSURL:   os.Getenv("RATLS_GOOGLE_JWKS_URL"),
		AppleJWKSURL:    os.Getenv("RATLS_APPLE_JWKS_URL"),
		DemoClientIDs:   splitCSV(os.Getenv("RATLS_DEMO_CLIENT_IDS")),
		DemoJWKSURL:     os.Getenv("RATLS_DEMO_JWKS_URL"),
		DemoIssuer:      os.Getenv("RATLS_DEMO_ISSUER"),
		SessionTTL:      24 * time.Hour,
	}
	oidcCfg, err := oidckms.ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	if oidcCfg != nil {
		// The publish directory is the place the
		// deployment names for it through
		// RATLS_HOST_PUBLISH_DIR: the SGX forms name
		// /publish, a plain mount of the /qcnl class,
		// because the area is exchanged with the host
		// at run time and everything in it is public,
		// and a directory under the encrypted
		// configuration area cannot be exchanged at
		// all. Where the deployment names no place,
		// the publish directory stands beside the
		// configuration cache, in the area that path
		// names.
		if v := os.Getenv("RATLS_HOST_PUBLISH_DIR"); v != "" {
			oidcCfg.PublishDir = v
		} else if c.ConfigCachePath == "" {
			return nil, fmt.Errorf("RATLS_HOST_CONFIG_CACHE is not set and RATLS_HOST_PUBLISH_DIR names no publish directory: the OIDC issuer's publish directory is the place RATLS_HOST_PUBLISH_DIR names, or beside the configuration cache when it names none; set one of them, or switch RATLS_OIDC_KMS off to run without the feature")
		} else {
			oidcCfg.PublishDir = filepath.Join(filepath.Dir(c.ConfigCachePath), oidckms.PublishDirName)
		}
	}
	c.OIDCKMS = oidcCfg
	if v := os.Getenv("RATLS_CHAIN_ID"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("RATLS_CHAIN_ID: %w", err)
		}
		c.ChainID = n
	}
	if v := os.Getenv("RATLS_HOST_PORT"); v != "" {
		p, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("RATLS_HOST_PORT: %w", err)
		}
		c.Port = p
	}
	if v := os.Getenv("RATLS_SESSION_TTL_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("RATLS_SESSION_TTL_SECONDS: %w", err)
		}
		c.SessionTTL = time.Duration(n) * time.Second
	}
	if c.PluginMechanism == "" {
		c.PluginMechanism = PluginMechanismCAPI
	}
	switch c.PluginMechanism {
	case PluginMechanismCAPI, PluginMechanismGoPlugin:
	default:
		return nil, fmt.Errorf("RATLS_HOST_PLUGIN_MECHANISM: unknown plugin mechanism %q (accepted values: %s, %s)",
			c.PluginMechanism, PluginMechanismCAPI, PluginMechanismGoPlugin)
	}
	if c.Plugin == "" {
		return nil, fmt.Errorf("RATLS_HOST_PLUGIN is not set")
	}
	if c.DBSocket == "" {
		return nil, fmt.Errorf("RATLS_HOST_DB_SOCKET is not set")
	}
	if len(c.PluginsAllowed) > 0 {
		ok := false
		for _, p := range c.PluginsAllowed {
			if p == c.Plugin {
				ok = true
				break
			}
		}
		if !ok {
			return nil, fmt.Errorf("plugin %s is not on the allowlist RATLS_HOST_PLUGINS_ALLOWED", c.Plugin)
		}
	}
	return c, nil
}

// LoadPlugin loads the business library the configuration
// names, by the mechanism the configuration declares, and
// resolves its start entry point. This is the host's first
// startup step: it reads only the mechanism declaration and
// the library path from the configuration, and depends on no
// other part of the node (not the contract, not the followed
// configuration, not the database, not the coordinated
// clock), so a library that cannot be loaded ends the process
// before anything else starts. The library is not started
// here: Run calls its start entry point once the framework
// services are ready.
func LoadPlugin(cfg *Config) (*LoadedPlugin, error) {
	return loadPlugin(cfg.Plugin, cfg.PluginMechanism, cfg.PluginDeps)
}

// Run starts the framework host around the business library
// lib, already loaded by LoadPlugin, and blocks until ctx is
// done or a component fails. The library's start entry point
// is called at the point the framework services it uses are
// ready, below; everything before that point (the contract
// gate in Setup, the session schema) is this HTTP half's own
// startup, which the library's start depends on.
func Run(ctx context.Context, cfg *Config, lib *LoadedPlugin) error {
	startTime := time.Now()
	// The host runs the same Setup as the database program: the
	// node's one contract-reachability gate is in there (first
	// resolution retried, exiting before anything serves). The
	// host's follower reads the node's ONE config cache file —
	// the same persisted record the database program's follower
	// reads and writes — so both halves of the node first-dial
	// the same pointer, honour the same anti-rollback floor, and
	// adopt the same accepted configuration: the node has one
	// resolved configuration, not one per program.
	boot, err := ratlsboot.Setup(ctx, ratlsboot.Params{
		SoftNodeFile:      cfg.SoftNodeFile,
		RegistryFile:      cfg.RegistryFile,
		RegistryRPC:       cfg.RegistryRPC,
		ContractAddr:      cfg.ContractAddr,
		ChainID:           cfg.ChainID,
		TCBPolicyJSON:     cfg.TCBPolicy,
		CollateralBaseURL: cfg.CollateralURL,
		NTPServers:        cfg.NTPServers,
		NodesJSON:         cfg.NodesJSON,
		ConfigCachePath:   cfg.ConfigCachePath,
	})
	if err != nil {
		return fmt.Errorf("RA-TLS setup: %w", err)
	}
	if boot.Software {
		log.Printf("framework host measurement %x, software quote source in use (hardware quote failed: %v)",
			boot.Identity().Measurement, boot.HardwareErr)
	} else {
		log.Printf("framework host measurement %x, hardware quote source", boot.Identity().Measurement)
	}

	// The gateway connects only to its own database: the database
	// program of this same node serves its HTTP API on the
	// enclave-internal Unix socket, and the gateway's client dials
	// that one endpoint. There is no other database address, no
	// list to spread over and nothing to fail over to.
	dbClient := appgw.NewUnixDBClient(cfg.DBSocket)
	sessions := &appgw.SessionStore{DB: dbClient, TTL: cfg.SessionTTL, Now: boot.Clock.Now}
	// The database cluster may still be forming when the host
	// starts: a fresh node can spend minutes following and
	// announcing before its cluster exists, and for all of that
	// time the store answers schema creation with a
	// leader-absence error or the formation gate's refusal. That state is
	// not a failure, so it is retried until the store is usable,
	// however long formation takes; when formation truly fails
	// the database half exits fatally and ends the process, so
	// this wait cannot outlive it. Any other error is a genuine
	// failure and keeps the bounded behaviour: retry briefly,
	// then return it.
	waitingForLeader := false
	for {
		err := sessions.EnsureSchema(ctx)
		if err == nil {
			break
		}
		if schemaNotReady(err) {
			if !waitingForLeader {
				waitingForLeader = true
				log.Printf("framework host: the database has no leader yet (cluster still forming), waiting to create the session table")
			}
		} else if time.Since(startTime) > 60*time.Second {
			return fmt.Errorf("create session table: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	if waitingForLeader {
		log.Printf("framework host: the database has a leader, session table created")
	}

	// The OIDC issuer and KMS credential chain, where the
	// deployment enables it: set up over the same database
	// channel, on the coordinated clock, with its artifacts
	// published and its registration information printed in
	// full at this start (as at every start), and its
	// provisioning loop running for the node's lifetime.
	var oidcIssuer *oidckms.Issuer
	if cfg.OIDCKMS != nil {
		issuer, err := setupOIDCKMS(ctx, cfg.OIDCKMS, dbClient, boot.Clock.Now, boot.OIDCSigningAlg)
		if err != nil {
			return err
		}
		oidcIssuer = issuer
		// The node's RA-TLS identity is generated from the
		// issuer's cluster signing key once the key stands
		// (see ratlsboot.Boot.IssuerKeySource): the identity
		// certificate's key is the certified key, no longer a
		// fresh random one per issuance. The source is
		// installed on this host's own boot and, through the
		// service half's rendezvous, on the database half's
		// boot, whose identity is the cluster transport's.
		boot.IssuerKeySource = issuer.SigningKey
		rqlitedsvc.SetIssuerKeySource(issuer.SigningKey)
		// The same two installs for the placed issuer
		// certificate (see ratlsboot.Boot.IssuerCertSource):
		// the bundle the operator placed in the issuer's
		// publish directory, judged against the contract's
		// information record on every rotation pass.
		boot.IssuerCertSource = issuer.IssuedCert
		rqlitedsvc.SetIssuerCertSource(issuer.IssuedCert)
		boot.IssuerCandidateSource = issuer.CandidateCert
		rqlitedsvc.SetIssuerCandidateSource(issuer.CandidateCert)
	}

	// Expired sessions are swept periodically, rows and replay
	// state together, so sessions nobody ever looks up again do
	// not accumulate in the database.
	go func() {
		ticker := time.NewTicker(appgw.SessionSweepInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				n, err := sessions.DeleteExpired(ctx)
				if err != nil {
					log.Printf("framework host: session sweep failed: %v", err)
				} else if n > 0 {
					log.Printf("framework host: session sweep removed %d expired sessions", n)
				}
			}
		}
	}()

	frameworkServices.db = dbClient
	frameworkServices.net = &http.Client{Timeout: 30 * time.Second}
	if mgr := boot.CABundle(); mgr != nil {
		// The framework's outbound TLS (the business library's
		// generic HTTP requests among it) verifies against the
		// merged root set in force: the local bundle plus the
		// contract's adopted bundle.
		frameworkServices.net = mgr.HTTPClient(30 * time.Second)
	}
	frameworkServices.now = boot.Clock.Now
	// The client information query reads through the same
	// session repository the gateway serves from: a client id
	// resolves through its recorded binding to its session,
	// and the answer is read out of that session's record.
	sessionsRepo := appgw.NewCachedSessions(sessions)
	frameworkServices.sessions = sessionsRepo

	if cfg.PluginDataDir != "" {
		store, err := plugindata.NewStore(cfg.PluginDataDir)
		if err != nil {
			return fmt.Errorf("plugin data directory: %w", err)
		}
		frameworkServices.data = store
		log.Printf("framework host: plugin file capability available: the business library's file area is %s, inside the node's data area", cfg.PluginDataDir)
	}
	// The session schema creation above landed through the
	// SQL channel, so the channel accepts business calls:
	// from here the framework reports itself initialised to
	// the business library (the framework_ready query).
	frameworkServices.ready.Store(true)
	log.Printf("framework host: framework services ready: the database is up and the framework SQL channel accepts business calls; the business library's readiness query now reports ready")

	pluginTransport, err := lib.start()
	if err != nil {
		return fmt.Errorf("start business library: %w", err)
	}
	// There is no socket on this hop: the library returned its
	// event callbacks from its start entry point, and the gateway
	// drives them in process through the plugin transport.
	log.Printf("business library %s started (plugin mechanism %s)", cfg.Plugin, cfg.PluginMechanism)

	verifier := appgw.NewOAuthVerifier(cfg.GoogleClientIDs, cfg.AppleClientIDs)
	verifier.Now = boot.Clock.Now
	if mgr := boot.CABundle(); mgr != nil {
		// The login credential's JWKS fetches verify against
		// the merged root set in force, like every framework
		// outbound call.
		verifier.HTTP = mgr.HTTPClient(10 * time.Second)
	}
	if cfg.GoogleJWKSURL != "" {
		verifier.GoogleJWKSURL = cfg.GoogleJWKSURL
	}
	if cfg.AppleJWKSURL != "" {
		verifier.AppleJWKSURL = cfg.AppleJWKSURL
	}
	verifier.DemoClientIDs = cfg.DemoClientIDs
	verifier.DemoJWKSURL = cfg.DemoJWKSURL
	verifier.DemoIssuer = cfg.DemoIssuer
	// The gateway reads sessions through an in-memory cache over
	// the database store, so serving a request does not query the
	// database every time. The database remains the system of
	// record; the cache only spares the read on the hot path.
	gw := appgw.NewServer(verifier, sessionsRepo, pluginTransport)
	gw.Now = boot.Clock.Now
	// Public-key login is always served: the gateway reads
	// the registrations from the same registry contract this
	// node follows, through the boot object's contract channel
	// — the channel every other contract fact reaches this
	// process through. A key with no registration in the
	// contract cannot log in; the contract's registration
	// state is the whole of the method's availability.
	gw.LoginKeys = boot
	// The gateway refuses every app request until the coordinated
	// clock has adopted an anchor: all time on its serving path is
	// coordinated time (the session store and the OAuth verifier
	// above both take boot.Clock.Now), and none of it may be judged
	// against an uninitialised clock.
	gw.ClockReady = boot.Clock.Initialized
	// Each /auth response carries a bare hardware attestation
	// obtained for the exchange itself, its report data binding
	// the response's negotiation key, so app clients can verify
	// that the session they are about to use was established by
	// the attested host. The gateway takes the quotes from the
	// same source the boot object generated the host's RA-TLS
	// identity from.
	gw.QuoteSource = boot.QuoteSource()
	handler := gw.Handler()
	if oidcIssuer != nil {
		handler = oidcIssuer.Handler(handler)
	}
	srv := &http.Server{
		Addr:    fmt.Sprintf(":%d", cfg.Port),
		Handler: handler,
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	log.Printf("framework host serving app clients on port %d", cfg.Port)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// setupOIDCKMS builds the node's OIDC issuer over the node's
// database channel: it creates the feature's state table,
// publishes the artifacts into the publish directory, prints
// the registration information in full (two blocks, one per
// cloud — as it does at every start, first install, restart
// and post-update start alike), starts the signing key's
// lifecycle loop (which re-publishes and re-prints whenever
// the key state changes), and puts the JWT interface suite at
// the framework services' disposal for the business plugin.
// The host's part ends there: it signs, and the plugin spends
// the tokens.
func setupOIDCKMS(ctx context.Context, oc *oidckms.Config, dbClient *appgw.HTTPDBClient, now func() time.Time, signingAlgSource oidckms.SigningAlgSource) (*oidckms.Issuer, error) {
	store := &oidckms.Store{DB: dbClient, Now: now}
	if err := store.EnsureSchema(ctx); err != nil {
		return nil, fmt.Errorf("create the oidc-kms state table: %w", err)
	}
	issuer := oidckms.NewIssuer(oc, store)
	issuer.Now = now
	km := oidckms.NewKeyManager(oc, issuer)
	km.IsLeader = func(ctx context.Context) (bool, error) {
		return oidckms.IsLeader(ctx, dbClient)
	}
	// The signing algorithm a creation uses comes from the
	// contract's configuration, through the boot follower's
	// adopted state: the host hands the key manager the
	// follower's read, and the manager consults it at the
	// key's creation only.
	km.SigningAlgSource = signingAlgSource
	km.Logf = log.Printf
	refresh := func() {
		changed, err := issuer.PublishArtifacts(ctx)
		if err != nil {
			log.Printf("oidc-kms: publish the issuer artifacts: %v", err)
		}
		for _, name := range changed {
			log.Printf("oidc-kms: publish artifact updated: %s in %s; place it at the issuer address, unchanged", name, oc.PublishDir)
		}
		printRegistrationBlocks(ctx, issuer)
	}
	km.OnStateChange = refresh
	refresh()
	go km.Run(ctx)
	frameworkServices.jwt = oidckms.NewService(oc, issuer)
	log.Printf("oidc-kms: issuer running: issuer %s, publish directory %s; the JWT interface suite is available to the business plugin", oc.IssuerURL, oc.PublishDir)
	return issuer, nil
}

// printRegistrationBlocks prints the registration information
// to the log in its two per-cloud blocks, each block the exact
// bytes of that cloud's section of the registration document
// (and of that cloud's registration file). A render failure is
// logged as itself rather than silently skipped: a start
// without the full information is a defect an operator must
// see.
func printRegistrationBlocks(ctx context.Context, issuer *oidckms.Issuer) {
	aliyun, aws, err := issuer.RegistrationSections(ctx)
	if err != nil {
		log.Printf("oidc-kms: render the registration information: %v", err)
		return
	}
	log.Printf("----- OIDC registration information: aliyun -----\n%s\n----- end of OIDC registration information: aliyun -----", aliyun)
	log.Printf("----- OIDC registration information: aws -----\n%s\n----- end of OIDC registration information: aws -----", aws)
}

// schemaNotReady reports whether a schema-creation error means
// the database store cannot serve the operation right now, in
// a way that resolves by itself once cluster formation
// settles, leadership stabilises, or a momentary stall passes,
// as opposed to a genuine failure. The class is defined by the
// error's semantics, in three groups:
//
//   - Leadership is absent or in transition: the store
//     answered that there is no leader ("leader not found",
//     the HTTP layer's form), that this node is not the leader
//     ("not leader", the execute path's form), or that
//     leadership it held was lost while the operation was
//     being committed ("leadership lost while committing
//     log": the commit raced a step-down).
//   - Formation has not settled: while the database half's
//     cluster formation has not settled its write gate refuses
//     every write, and that refusal, too, ends on its own once
//     formation settles (ratlsboot.IsFormationPending).
//   - The request never reached the store: the database
//     client is HTTP over the in-process unix socket, and the
//     hop itself failed ("dial unix ...: connect: ...", the
//     connect failure presented in the LibOS's own form) or
//     the store did not answer within the client timeout
//     ("context deadline exceeded") because the database half
//     is still forming or is momentarily stalled.
//
// The plugin classifies its own start-time schema creation by
// the same family (storeNotReady in the example library).
func schemaNotReady(err error) bool {
	s := err.Error()
	return strings.Contains(s, "leader not found") ||
		strings.Contains(s, "not leader") ||
		strings.Contains(s, "leadership lost") ||
		strings.Contains(s, "dial unix") ||
		strings.Contains(s, "context deadline exceeded") ||
		ratlsboot.IsFormationPending(err)
}
