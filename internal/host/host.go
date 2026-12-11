// Package host is the trusted framework host: the stable shell of
// the generic TEE framework. It holds an RA-TLS identity, connects
// to the database service, authenticates app clients, loads one
// business-logic shared library, and provides it a trusted
// environment (database storage through SQL, outbound network,
// decrypted app requests over a Unix socket).
//
// All configuration comes from environment variables. In deployment
// every variable is written in the Gramine manifest, which is part
// of the measured enclave image; the host accepts no configuration
// from outside the manifest. The variables are:
//
//	RATLS_HOST_PORT              app-facing port (default 3000)
//	RATLS_HOST_PLUGIN            path of the business library to load
//	RATLS_HOST_PLUGINS_ALLOWED   comma-separated allowlist of library
//	                             paths; when set, RATLS_HOST_PLUGIN
//	                             must be on it. Which libraries may be
//	                             loaded is decided by these variables,
//	                             protected by the manifest.
//	RATLS_HOST_PLUGIN_DEPS       comma-separated file names of the
//	                             business library's dependency
//	                             libraries packaged next to it (the
//	                             ones the enclave does not already
//	                             provide); the host loads them by
//	                             full path before the library itself,
//	                             so they take priority, and unlisted
//	                             dependencies resolve at the
//	                             enclave's own library paths.
//	RATLS_HOST_SOCKET            Unix socket address for the business
//	                             logic (default "@ratls-business";
//	                             a leading @ is an abstract socket, so
//	                             the host needs no writable path)
//	RATLS_HOST_DB_ADDRS          comma-separated database node addresses (bare host:port)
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
//	RATLS_SESSION_TTL_SECONDS    session lifetime (default 86400)
package host

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/internal/ratlsboot"
)

// Config is the host configuration.
type Config struct {
	Port            int
	Plugin          string
	PluginsAllowed  []string
	PluginDeps      []string
	SocketAddr      string
	DBAddrs         []string
	SoftNodeFile    string
	RegistryFile    string
	RegistryRPC     string
	ContractAddr    string
	ChainID         uint64
	TCBPolicy       string
	CollateralURL   string
	NTPServers      []string
	GoogleClientIDs []string
	AppleClientIDs  []string
	GoogleJWKSURL   string
	AppleJWKSURL    string
	SessionTTL      time.Duration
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
		Port:           3000,
		Plugin:         os.Getenv("RATLS_HOST_PLUGIN"),
		PluginsAllowed: splitCSV(os.Getenv("RATLS_HOST_PLUGINS_ALLOWED")),
		PluginDeps:     splitCSV(os.Getenv("RATLS_HOST_PLUGIN_DEPS")),
		SocketAddr:     os.Getenv("RATLS_HOST_SOCKET"),
		DBAddrs:        splitCSV(os.Getenv("RATLS_HOST_DB_ADDRS")),
		SoftNodeFile:   os.Getenv("RATLS_SOFT_NODE_FILE"),
		RegistryFile:   os.Getenv("RATLS_REGISTRY_FILE"),
		RegistryRPC:    os.Getenv("RATLS_REGISTRY_RPC"),
		ContractAddr:   os.Getenv("RATLS_CONTRACT_ADDR"),
		TCBPolicy:      os.Getenv("RATLS_TCB_POLICY"),
		CollateralURL:  os.Getenv("RATLS_COLLATERAL_URL"),
		NTPServers:     splitCSV(os.Getenv("RATLS_NTP_SERVERS")),

		GoogleClientIDs: splitCSV(os.Getenv("RATLS_GOOGLE_CLIENT_IDS")),
		AppleClientIDs:  splitCSV(os.Getenv("RATLS_APPLE_CLIENT_IDS")),
		GoogleJWKSURL:   os.Getenv("RATLS_GOOGLE_JWKS_URL"),
		AppleJWKSURL:    os.Getenv("RATLS_APPLE_JWKS_URL"),
		SessionTTL:      24 * time.Hour,
	}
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
	if c.SocketAddr == "" {
		c.SocketAddr = "@ratls-business"
	}
	if v := os.Getenv("RATLS_SESSION_TTL_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return nil, fmt.Errorf("RATLS_SESSION_TTL_SECONDS: %w", err)
		}
		c.SessionTTL = time.Duration(n) * time.Second
	}
	if c.Plugin == "" {
		return nil, fmt.Errorf("RATLS_HOST_PLUGIN is not set")
	}
	if len(c.DBAddrs) == 0 {
		return nil, fmt.Errorf("RATLS_HOST_DB_ADDRS is not set")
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

// Run starts the framework host and blocks until ctx is done or a
// component fails.
func Run(ctx context.Context, cfg *Config) error {
	startTime := time.Now()
	boot, err := ratlsboot.Setup(ctx, ratlsboot.Params{
		SoftNodeFile:      cfg.SoftNodeFile,
		RegistryFile:      cfg.RegistryFile,
		RegistryRPC:       cfg.RegistryRPC,
		ContractAddr:      cfg.ContractAddr,
		ChainID:           cfg.ChainID,
		TCBPolicyJSON:     cfg.TCBPolicy,
		CollateralBaseURL: cfg.CollateralURL,
		NTPServers:        cfg.NTPServers,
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

	// Connection sequence: the contract comes first. The host
	// makes no database connection of any kind until its first
	// configuration has been resolved from the contract; only then
	// does it connect to the database, through the ordinary
	// policy-checked database client, and only then is the
	// configuration sink installed. Installing the sink lets the
	// follower compare the contract configuration with the record
	// persisted in the database, and re-resolve from the persisted
	// record when that record is the higher one.
	if err := waitForFirstResolution(ctx, boot); err != nil {
		return err
	}

	newDBClient := func(addrs []string) *appgw.HTTPDBClient {
		return appgw.NewHTTPDBClient(addrs, &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: boot.DBClientConfig(),
			},
		})
	}
	dbClient := newDynamicDBClient(contractDBAddrs(boot, cfg.DBAddrs), newDBClient)
	boot.SetConfigSink(ctx, newDBConfigSink(dbClient))
	// The sink installation triggers a resolution that may have
	// re-pointed the follower (the persisted record can name a
	// different contract with a different node list): re-point the
	// database client at the accepted configuration's list, and
	// keep re-pointing it whenever that list changes.
	dbClient.repoint(contractDBAddrs(boot, cfg.DBAddrs))
	go watchDBAddrs(ctx, boot, dbClient, cfg.DBAddrs)
	sessions := &appgw.SessionStore{DB: dbClient, TTL: cfg.SessionTTL, Now: boot.Clock.Now}
	// The database cluster may still be electing a leader when the
	// host starts; retry schema creation for a while.
	for {
		err := sessions.EnsureSchema(ctx)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
		if time.Since(startTime) > 60*time.Second {
			return fmt.Errorf("create session table: %w", err)
		}
	}

	frameworkServices.db = dbClient
	frameworkServices.net = &http.Client{Timeout: 30 * time.Second}
	frameworkServices.now = boot.Clock.Now

	if err := loadAndStartPlugin(cfg.Plugin, cfg.SocketAddr, cfg.PluginDeps); err != nil {
		return fmt.Errorf("load business library: %w", err)
	}
	if err := waitForSocket(ctx, cfg.SocketAddr, 15*time.Second); err != nil {
		return fmt.Errorf("business library socket: %w", err)
	}
	log.Printf("business library %s started, listening on %s", cfg.Plugin, cfg.SocketAddr)

	verifier := appgw.NewOAuthVerifier(cfg.GoogleClientIDs, cfg.AppleClientIDs)
	verifier.Now = boot.Clock.Now
	if cfg.GoogleJWKSURL != "" {
		verifier.GoogleJWKSURL = cfg.GoogleJWKSURL
	}
	if cfg.AppleJWKSURL != "" {
		verifier.AppleJWKSURL = cfg.AppleJWKSURL
	}
	// The gateway reads sessions through an in-memory cache over
	// the database store, so serving a request does not query the
	// database every time. The database remains the system of
	// record; the cache only spares the read on the hot path.
	gw := appgw.NewServer(verifier, appgw.NewCachedSessions(sessions), cfg.SocketAddr)
	// The gateway refuses every app request until the coordinated
	// clock has adopted an anchor: all time on its serving path is
	// coordinated time (the session store and the OAuth verifier
	// above both take boot.Clock.Now), and none of it may be judged
	// against an uninitialised clock.
	gw.ClockReady = boot.Clock.Initialized
	// /auth responses are signed with the host's RA-TLS identity,
	// so app clients can verify that the session they are about to
	// use was established by the attested host. The boot object
	// exposes only the certificate and a signing operation; the
	// identity private key stays inside it.
	gw.Signer = boot
	srv := &http.Server{
		Addr:    fmt.Sprintf(":%d", cfg.Port),
		Handler: gw.Handler(),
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

// waitForFirstResolution blocks until the boot has resolved its
// first configuration from the contract. Until then the host holds
// no configuration and makes no database connection: there is no
// configuration to connect under. The background refresher in
// ratlsboot keeps retrying the contract read; this loop only
// nudges it and watches for the result.
func waitForFirstResolution(ctx context.Context, boot *ratlsboot.Boot) error {
	for {
		if _, ok := boot.ConfigID(); ok {
			return nil
		}
		_ = boot.Refresh(ctx)
		if _, ok := boot.ConfigID(); ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for the first contract resolution: %w", ctx.Err())
		case <-time.After(time.Second):
		}
	}
}

// contractDBAddrs returns the database HTTP addresses of the
// accepted configuration's node list, or fallback (the bootstrap
// addresses) when the accepted configuration carries no node list.
func contractDBAddrs(boot *ratlsboot.Boot, fallback []string) []string {
	nodes := boot.Nodes()
	if len(nodes) == 0 {
		return fallback
	}
	addrs := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if n.HTTP != "" {
			addrs = append(addrs, n.HTTP)
		}
	}
	if len(addrs) == 0 {
		return fallback
	}
	return addrs
}

// dynamicDBClient is a database client whose node addresses follow
// the accepted configuration: when the configuration's node list
// changes, the client is rebuilt against the new addresses and
// swapped in. The RA-TLS configuration is rebuilt with it, and its
// peer policy is consulted from the registry state on every
// handshake in any case, so a swapped-in client never carries a
// superseded policy either.
type dynamicDBClient struct {
	build func(addrs []string) *appgw.HTTPDBClient

	mu    sync.RWMutex
	inner *appgw.HTTPDBClient
	addrs []string
}

func newDynamicDBClient(addrs []string, build func([]string) *appgw.HTTPDBClient) *dynamicDBClient {
	return &dynamicDBClient{build: build, inner: build(addrs), addrs: append([]string(nil), addrs...)}
}

func (d *dynamicDBClient) current() *appgw.HTTPDBClient {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.inner
}

// repoint rebuilds the client against addrs when they differ from
// the addresses currently in force.
func (d *dynamicDBClient) repoint(addrs []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if slices.Equal(addrs, d.addrs) {
		return
	}
	d.inner = d.build(addrs)
	d.addrs = append([]string(nil), addrs...)
	log.Printf("database client re-pointed at the accepted configuration's node list: %v", addrs)
}

// Execute implements appgw.DBClient.
func (d *dynamicDBClient) Execute(ctx context.Context, sql string, params ...any) error {
	return d.current().Execute(ctx, sql, params...)
}

// Query implements appgw.DBClient.
func (d *dynamicDBClient) Query(ctx context.Context, sql string, params ...any) ([]string, [][]any, error) {
	return d.current().Query(ctx, sql, params...)
}

// watchDBAddrs keeps the database client's addresses following the
// accepted configuration's node list for the life of the process.
func watchDBAddrs(ctx context.Context, boot *ratlsboot.Boot, client *dynamicDBClient, fallback []string) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			client.repoint(contractDBAddrs(boot, fallback))
		}
	}
}

func waitForSocket(ctx context.Context, addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("unix", addr, time.Second)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return fmt.Errorf("socket %s did not become ready within %s", addr, timeout)
}
