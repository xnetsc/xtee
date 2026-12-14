// Package rqlitedsvc is the rqlite server as a callable entry
// point: Run is the former main function of the rqlited command,
// renamed so the combined node (cmd/ratls-node) can start the
// database half of the node in its own process. The standalone
// rqlited command is a thin main over Run.
package rqlitedsvc

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/rqlite/rqlite-disco-clients/consul"
	"github.com/rqlite/rqlite-disco-clients/dns"
	"github.com/rqlite/rqlite-disco-clients/dnssrv"
	"github.com/rqlite/rqlite-disco-clients/etcd"
	"github.com/rqlite/rqlite/v10/auth"
	"github.com/rqlite/rqlite/v10/auto/backup"
	"github.com/rqlite/rqlite/v10/auto/restore"
	"github.com/rqlite/rqlite/v10/cdc"
	"github.com/rqlite/rqlite/v10/cluster"
	"github.com/rqlite/rqlite/v10/cluster/disco"
	"github.com/rqlite/rqlite/v10/cmd"
	"github.com/rqlite/rqlite/v10/command"
	commandproto "github.com/rqlite/rqlite/v10/command/proto"
	"github.com/rqlite/rqlite/v10/db"
	"github.com/rqlite/rqlite/v10/db/extensions"
	"github.com/rqlite/rqlite/v10/db/querylog"
	httpd "github.com/rqlite/rqlite/v10/http"
	"github.com/rqlite/rqlite/v10/internal/rarchive"
	"github.com/rqlite/rqlite/v10/internal/ratlsboot"
	"github.com/rqlite/rqlite/v10/internal/registry"
	"github.com/rqlite/rqlite/v10/internal/rtls"
	"github.com/rqlite/rqlite/v10/internal/wstransport"
	"github.com/rqlite/rqlite/v10/otlp"
	"github.com/rqlite/rqlite/v10/proxy"
	"github.com/rqlite/rqlite/v10/store"
	"github.com/rqlite/rqlite/v10/tcp"
)

const logo = `
            _ _ _
           | (_) |
  _ __ __ _| |_| |_ ___
 | '__/ _  | | | __/ _ \   The lightweight, fault-tolerant,
 | | | (_| | | | ||  __/   relational database.
 |_|  \__, |_|_|\__\___|
         | |               www.rqlite.io
         |_|

`

const name = `rqlited`
const desc = `rqlite is a lightweight, fault-tolerant relational database, which uses SQLite as its
storage engine. It provides easy-to-use and highly-available storage for relational data.

Visit https://www.rqlite.io to learn more.`

const (
	shutdownTimeout = 10 * time.Second
)

func init() {
	log.SetFlags(log.LstdFlags)
	log.SetOutput(os.Stderr)
	log.SetPrefix(fmt.Sprintf("[%s] ", name))
}

// wsClusterDialer is the WSS dialer for cluster-service traffic
// when -ratls is set. Node-to-node synchronisation runs over WSS,
// not raw TCP.
var wsClusterDialer *wstransport.Dialer

// ratlsBoot holds the process-wide RA-TLS state when -ratls is set.
// It is created once, before any listener is started.
var ratlsBoot *ratlsboot.Boot

// Run starts the rqlite server and blocks until ctx is
// cancelled, then shuts the server down. argv is the argument
// list after the program name and is parsed exactly as the
// standalone rqlited command parses its command line. Signal
// handling belongs to the caller: the standalone command wires
// its signals into ctx, and so does the combined node. Fatal
// failures exit the process via log.Fatalf, as they did when
// this was the main function; a caller assembling the server
// into a larger process accepts that a fatal failure of this
// half ends the whole process.

// dbServing is closed the first time Run's database HTTP service
// is serving. The combined node (cmd/ratls-node) runs Run in its
// own process and waits on DBServerReady before starting the
// gateway, so the gateway's first connection to the database is
// made only once the database is accepting connections on its
// Unix socket.
var dbServing = make(chan struct{})
var dbServingOnce sync.Once

// DBServerReady returns a channel that is closed once the
// database HTTP service created by Run is serving. If the
// service fails to start, the channel is never closed; Run
// reports that failure itself by exiting the process.
func DBServerReady() <-chan struct{} {
	return dbServing
}

// signalDBServing records that the database HTTP service is
// serving. Only the first call has an effect.
func signalDBServing() {
	dbServingOnce.Do(func() { close(dbServing) })
}

func Run(ctx context.Context, argv []string) {
	mainCtx := ctx

	cfg, err := ParseFlags(name, desc, &BuildInfo{
		Version:       cmd.Version,
		Commit:        cmd.Commit,
		SQLiteVersion: db.DBVersion,
	}, argv)
	if err != nil {
		log.Fatalf("failed to parse command-line flags: %s", err.Error())
	}
	fmt.Print(logo)

	// Configure logging and pump out initial message.
	log.Printf("%s starting, version %s, SQLite %s, commit %s, compiler (toolchain) %s, compiler (command) %s",
		name, cmd.Version, db.DBVersion, cmd.Commit, runtime.Compiler, cmd.CompilerCommand)
	log.Printf("%s, target architecture is %s, operating system target is %s", runtime.Version(),
		runtime.GOARCH, runtime.GOOS)
	// The launch command line is not logged: it carries flag
	// values, and some of them (the registry RPC URL above all)
	// routinely embed credentials such as API keys.
	log.Printf("launch command: %s (arguments not logged)", os.Args[0])

	// Start requested profiling.
	startProfile(cfg.CPUProfile, cfg.MemProfile, cfg.TraceProfile)

	if cfg.RATLSEnable {
		ratlsBoot, err = ratlsboot.Setup(mainCtx, ratlsboot.Params{
			SoftNodeFile:      cfg.RATLSSoftNodeFile,
			RegistryFile:      cfg.RATLSRegistryFile,
			RegistryRPC:       cfg.RATLSRegistryRPC,
			ContractAddr:      cfg.RATLSContractAddr,
			ChainID:           cfg.RATLSChainID,
			RefreshPeriod:     cfg.RATLSRefresh,
			TCBPolicyJSON:     cfg.RATLSTCBPolicy,
			CollateralBaseURL: cfg.RATLSCollateralURL,
			NTPServers:        ratlsboot.SplitList(cfg.RATLSNTPServers),
			// The configuration cache is a JSON file in this
			// node's own encrypted data directory.
			ConfigCachePath: filepath.Join(cfg.DataPath, "ratls-config.json"),
		})
		if err != nil {
			log.Fatalf("failed to set up RA-TLS: %s", err.Error())
		}
		if ratlsBoot.Software {
			log.Printf("RA-TLS enabled, measurement %x, software quote source in use (hardware quote failed: %v)",
				ratlsBoot.Identity().Measurement, ratlsBoot.HardwareErr)
		} else {
			log.Printf("RA-TLS enabled, measurement %x, hardware quote source", ratlsBoot.Identity().Measurement)
		}
	}

	// Create the internode network layer. With RA-TLS enabled,
	// node-to-node synchronisation runs over WSS (WebSocket over
	// RA-TLS), one endpoint per logical channel; otherwise the raw
	// TCP mux is used as before.
	var raftTn store.Layer
	var clusterLn net.Listener
	var mux *tcp.Mux
	var muxLn net.Listener
	var wsSrv *wstransport.Server
	if cfg.RATLSEnable {
		var err error
		wsSrv, err = wstransport.NewServer(cfg.RaftAddr, cfg.RaftAdv, ratlsBoot.NodeServerConfig(), ratlsBoot.NodeClientConfig(), ratlsBoot.WSPeerCallback())
		if err != nil {
			log.Fatalf("failed to start WSS node server: %s", err.Error())
		}
		wsSrv.SetDialPeerCallback(ratlsBoot.WSDialPeerCallback())
		raftTn = wsSrv.Layer("/raft")
		clusterLn = wsSrv.Layer("/cluster")
		wsClusterDialer = wstransport.NewDialer(ratlsBoot.NodeClientConfig(), "/cluster")
		go func() {
			if err := wsSrv.Serve(); err != nil {
				log.Printf("WSS node server stopped: %s", err.Error())
			}
		}()
		log.Println("node-to-node synchronisation over WSS (RA-TLS)")
	} else {
		var err error
		muxLn, err = net.Listen("tcp", cfg.RaftAddr)
		if err != nil {
			log.Fatalf("failed to listen on %s: %s", cfg.RaftAddr, err.Error())
		}
		mux, err = startNodeMux(cfg, muxLn)
		if err != nil {
			log.Fatalf("failed to start node mux: %s", err.Error())
		}
		raftLn := mux.Listen(cluster.MuxRaftHeader)
		raftDialer, err := cluster.CreateRaftDialer(cfg.NodeX509Cert, cfg.NodeX509Key, cfg.NodeX509CACert,
			cfg.NodeVerifyServerName, cfg.NoNodeVerify)
		if err != nil {
			log.Fatalf("failed to create Raft dialer: %s", err.Error())
		}
		raftTn = tcp.NewLayer(raftLn, raftDialer)
		clusterLn = mux.Listen(cluster.MuxClusterHeader)
	}

	// Create extension store.
	extensionsStore, err := createExtensionsStore(cfg)
	if err != nil {
		log.Fatalf("failed to create extensions store: %s", err.Error())
	}
	extensionsPaths, err := extensionsStore.List()
	if err != nil {
		log.Fatalf("failed to list extensions: %s", err.Error())
	}

	// Parse the CDC configuration, if any. CDC is enabled, or not, for the
	// life of the Store, so the Store must know about it when it is created.
	var cdcCfg *cdc.Config
	if cfg.CDCConfig != "" {
		if cdcCfg, err = cdc.NewConfig(cfg.CDCConfig); err != nil {
			log.Fatalf("failed to create CDC config: %s", err.Error())
		}
	}

	// Parse the query-log configuration, if any. Query logging is installed
	// on every database connection via the driver, so the Store must know
	// about it when it is created.
	var queryLogger *querylog.QueryLogger
	if cfg.QueryLog != "" {
		qlCfg, err := querylog.NewConfig(cfg.QueryLog)
		if err != nil {
			log.Fatalf("failed to create query-log config: %s", err.Error())
		}
		queryLogger = querylog.New(qlCfg)
	}

	// Create the store.
	str, err := createStore(cfg, raftTn, extensionsPaths, cdcCfg, queryLogger)
	if err != nil {
		log.Fatalf("failed to create store: %s", err.Error())
	}
	if cfg.RATLSEnable {
		// The upgrade flow's write gate: once this node has
		// applied the transition marker it refuses writes
		// permanently. The gate is installed before the store
		// opens; the driver itself starts after Open.
		str.WriteGate = ratlsBoot.WriteGate
	}

	// Install the auto-restore data, if necessary.
	if cfg.AutoRestoreFile != "" {
		hd, err := store.HasData(str.Path())
		if err != nil {
			log.Fatalf("failed to check for existing data: %s", err.Error())
		}
		if hd {
			log.Printf("auto-restore requested, but data already exists in %s, skipping", str.Path())
		} else {
			log.Printf("auto-restore requested, initiating download")
			start := time.Now()
			path, errOK, err := restore.DownloadFile(mainCtx, cfg.AutoRestoreFile)
			if err != nil {
				var b strings.Builder
				b.WriteString(fmt.Sprintf("failed to download auto-restore file: %s", err.Error()))
				if errOK {
					b.WriteString(", continuing with node startup anyway")
					log.Print(b.String())
				} else {
					log.Fatal(b.String())
				}
			} else {
				log.Printf("auto-restore file downloaded in %s", time.Since(start))
				if err := str.SetRestorePath(path); err != nil {
					log.Fatalf("failed to preload auto-restore data: %s", err.Error())
				}
			}
		}
	}

	// Get any credential store.
	credStr, err := credentialStore(cfg)
	if err != nil {
		log.Fatalf("failed to get credential store: %s", err.Error())
	}

	// Create cluster service now, so nodes will be able to learn information about each other.
	clstrServ, err := clusterService(cfg, clusterLn, str, str, credStr)
	if err != nil {
		log.Fatalf("failed to create cluster service: %s", err.Error())
	}

	// Create cluster client.
	clstrClient, err := createClusterClient(cfg, clstrServ)
	if err != nil {
		log.Fatalf("failed to create cluster client: %s", err.Error())
	}

	// Create the CDC service, if requested. Do this before opening the Store so the CDC
	// picks up every change.
	var cdcServ *cdc.Service
	if cdcCfg != nil {
		if cdcServ, err = createCDC(cfg, cdcCfg, str, clstrServ, clstrClient, credStr); err != nil {
			log.Fatalf("failed to create CDC Service: %s", err.Error())
		}
	}

	// Create the proxy and set its API address.
	pxy := proxy.New(str, clstrClient)
	pxy.SetAPIAddr(cfg.HTTPAdv)

	if cfg.RATLSEnable {
		// In RA-TLS mode the store opens and the upgrade driver
		// starts BEFORE the HTTP service: the driver's first
		// marker refresh is synchronous, and it installs the
		// write gate and the vote policy. The node's gateway
		// starts serving the moment the database socket accepts,
		// so the gate must already be in place by then: a node
		// restarted after the transition marker must never, in
		// any startup window, accept a write it is required to
		// refuse permanently or grant a vote to an
		// old-generation candidate.
		if err := str.Open(); err != nil {
			log.Fatalf("failed to open store: %s", err.Error())
		}
		ratlsBoot.StartUpgrade(mainCtx, str)
	}

	// Create the HTTP service.
	//
	// We want to start the HTTP server as soon as possible, so the node is responsive and external
	// systems can see that it's running. We still have to open the Store though, so the node won't
	// be able to do much until that happens however.
	httpServ, err := startHTTPService(cfg, str, clstrClient, credStr, pxy)
	if err != nil {
		log.Fatalf("failed to start HTTP server: %s", err.Error())
	}
	// startHTTPService returns once the service's listener is
	// bound and its Serve loop is running, so the database is
	// accepting connections from this point on.
	signalDBServing()

	// Now, open store. How long this takes does depend on how much data is being stored by rqlite.
	if !cfg.RATLSEnable {
		if err := str.Open(); err != nil {
			log.Fatalf("failed to open store: %s", err.Error())
		}
	}

	// Register remaining status providers.
	if cdcServ != nil {
		if err := httpServ.RegisterStatus("cdc", cdcServ); err != nil {
			log.Fatalf("failed to register cdc status provider: %s", err.Error())
		}
	}
	reporters := map[string]httpd.StatusReporter{
		"cluster":    clstrServ,
		"network":    tcp.NetworkReporter{},
		"extensions": extensionsStore,
	}
	if mux != nil {
		reporters["mux"] = mux
	}
	for n, r := range reporters {
		if err := httpServ.RegisterStatus(n, r); err != nil {
			log.Fatalf("failed to register %s status provider: %s", n, err.Error())
		}
	}

	// Create the cluster!
	nodes, err := str.Nodes()
	if err != nil {
		log.Fatalf("failed to get nodes %s", err.Error())
	}
	// In RA-TLS mode with no explicit join addresses, the
	// contract node list decides how this node forms its
	// cluster, adjudicated by ratlsboot.AdjudicateFormation:
	// every node computes the same verdict from the same adopted
	// list, so a deployment of fresh nodes started together
	// still forms exactly one cluster (see the verdict's doc
	// comment for the modes).
	probeAddrs := []string(nil)
	if cfg.RATLSEnable && cfg.JoinAddrs == "" {
		if list := ratlsBoot.Nodes(); len(list) > 0 {
			f := ratlsboot.AdjudicateFormation(list, cfg.RaftAdv, len(nodes) > 0)
			switch f.Mode {
			case ratlsboot.FormationJoinAll:
				cfg.JoinAddrs = strings.Join(f.JoinAddrs, ",")
				log.Printf("RA-TLS: using contract node list for join: %s", cfg.JoinAddrs)
			case ratlsboot.FormationJoinDesignated:
				cfg.JoinAddrs = f.Designated
				cfg.JoinAttempts = formationJoinAttempts
				cfg.JoinInterval = formationJoinInterval
				log.Printf("RA-TLS: fresh node; the contract node list designates %s as bootstrapper, joining it: %s", f.Designated, cfg.JoinAddrs)
			case ratlsboot.FormationProbeThenBootstrap:
				probeAddrs = f.JoinAddrs
				log.Printf("RA-TLS: fresh node; this node is the designated bootstrapper of the contract node list, probing for an existing cluster at %s before bootstrapping", strings.Join(probeAddrs, ","))
			}
		}
	}
	joinedExisting := false
	if len(probeAddrs) > 0 {
		joinedExisting = probeJoinCluster(mainCtx, cfg, clstrClient, str, credStr, probeAddrs)
		if joinedExisting {
			log.Printf("RA-TLS: the probe joined an existing cluster; this node does not bootstrap")
		} else {
			log.Printf("RA-TLS: no existing cluster answered the probe; bootstrapping as the designated bootstrapper")
		}
	}
	if !joinedExisting {
		if err := createCluster(mainCtx, cfg, len(nodes) > 0, clstrClient, str, httpServ, credStr); err != nil {
			log.Fatalf("clustering failure: %s", err.Error())
		}
	}

	// Tell the user the node is ready for HTTP, giving some advice on how to connect.
	if cfg.RATLSEnable {
		log.Printf("node database API available on Unix socket %s (enclave-internal, this node's gateway only)", dbSocketPath(cfg))
	} else {
		log.Printf("node HTTP API available at %s", cfg.HTTPURL())
		h, p, _ := net.SplitHostPort(cfg.HTTPAdv)
		log.Printf("connect using the command-line tool via 'rqlite -H %s -p %s'", h, p)
		log.Printf("visit the rqlite console for this node at %s/console/", cfg.HTTPURL())
	}

	// Start any requested auto-backups
	backupSrv, err := startAutoBackups(mainCtx, cfg, str)
	if err != nil {
		log.Fatalf("failed to start auto-backups: %s", err.Error())
	}
	if backupSrv != nil {
		httpServ.RegisterStatus("auto_backups", backupSrv)
	}

	// Start any requested OTLP metrics reporting.
	otlpSrv, err := startOTLPMetrics(cfg)
	if err != nil {
		log.Fatalf("failed to start OTLP metrics reporting: %s", err.Error())
	}
	if otlpSrv != nil {
		httpServ.RegisterStatus("otlp_metrics", otlpSrv)
	}

	// Block until done.
	<-mainCtx.Done()

	// Stop the HTTP server and other network access first so clients get notification as soon as
	// possible that the node is going away.
	httpServ.Close()
	clstrServ.Close()

	if cfg.RaftClusterRemoveOnShutdown {
		remover := cluster.NewRemover(clstrClient, 5*time.Second, str)
		remover.SetCredentials(cluster.CredentialsFor(credStr, cfg.JoinAs))
		log.Printf("initiating removal of this node from cluster before shutdown")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := remover.Do(shutdownCtx, cfg.NodeID, true); err != nil {
			log.Fatalf("failed to remove this node from cluster before shutdown: %s", err.Error())
		}
		log.Printf("removed this node successfully from cluster before shutdown")
	}

	if cfg.RaftStepdownOnShutdown && !str.IsStandalone() && str.IsLeader() {
		log.Printf("stepping down as Leader before shutdown")
		str.Stepdown(true, "")
	}
	if muxLn != nil {
		muxLn.Close()
	}
	if wsSrv != nil {
		_ = wsSrv.Close()
	}

	// Close the mux, which force-closes any in-flight node-to-node connections
	// (e.g. a Raft snapshot transfer from a peer that is itself shutting down).
	// Such internode reads have no deadline, so this must happen before
	// str.Close below, otherwise the pre-close snapshot and Raft shutdown could
	// block indefinitely on the Raft run goroutine.
	if mux != nil {
		if err := mux.Close(); err != nil {
			log.Printf("failed to close mux during shutdown: %s", err.Error())
		}
	}

	if err := str.Close(true); err != nil {
		log.Printf("failed to close store: %s", err.Error())
	}

	// Close the query logger only once the store, and therefore every
	// database connection that traces through it, has been closed.
	if queryLogger != nil {
		if err := queryLogger.Close(); err != nil {
			log.Printf("failed to close query logger: %s", err.Error())
		}
	}

	// Stop OTLP metrics reporting, flushing any remaining metrics.
	if otlpSrv != nil {
		otlpSrv.Stop()
	}

	stopProfile()
	log.Println("rqlite server stopped")
}

// dbSocketPath returns the Unix socket the database HTTP API is
// served on in RA-TLS mode: the -ratls-db-socket flag when set,
// else db.sock inside the node's data directory (which is also
// where the configuration cache file lives).
func dbSocketPath(cfg *Config) string {
	if cfg.RATLSDBSocket != "" {
		return cfg.RATLSDBSocket
	}
	return filepath.Join(cfg.DataPath, "db.sock")
}

func startAutoBackups(ctx context.Context, cfg *Config, str *store.Store) (*backup.Uploader, error) {
	if cfg.AutoBackupFile == "" {
		return nil, nil
	}

	b, err := backup.ReadConfigFile(cfg.AutoBackupFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read auto-backup file: %s", err.Error())
	}

	uCfg, sc, err := backup.NewStorageClient(b)
	if err != nil {
		return nil, fmt.Errorf("failed to parse auto-backup file: %s", err.Error())
	}
	provider := store.NewProvider(str, uCfg.Vacuum, !uCfg.NoCompress)
	u := backup.NewUploader(sc, provider, time.Duration(uCfg.Interval))
	u.Start(ctx, str.IsLeader)
	return u, nil
}

func startOTLPMetrics(cfg *Config) (*otlp.Service, error) {
	if cfg.OTLPEndpoint == "" {
		return nil, nil
	}

	srv := otlp.NewService(otlp.Config{
		Endpoint:           cfg.OTLPEndpoint,
		Interval:           cfg.OTLPMetricsInterval,
		Insecure:           cfg.OTLPInsecure,
		InsecureSkipVerify: cfg.OTLPNoVerify,
		CACertFile:         cfg.OTLPCACert,
		CertFile:           cfg.OTLPCert,
		KeyFile:            cfg.OTLPKey,
		NodeID:             cfg.NodeID,
		Version:            cmd.Version,
	})
	if err := srv.Start(); err != nil {
		return nil, err
	}
	return srv, nil
}

func createExtensionsStore(cfg *Config) (*extensions.Store, error) {
	str, err := extensions.NewStore(filepath.Join(cfg.DataPath, "extensions"))
	if err != nil {
		log.Fatalf("failed to create extension store: %s", err.Error())
	}

	if len(cfg.ExtensionPaths) > 0 {
		for _, path := range cfg.ExtensionPaths {
			if isDir(path) {
				if err := str.LoadFromDir(path); err != nil {
					log.Fatalf("failed to load extensions from directory: %s", err.Error())
				}
			} else if rarchive.IsZipFile(path) {
				if err := str.LoadFromZip(path); err != nil {
					log.Fatalf("failed to load extensions from zip file: %s", err.Error())
				}
			} else if rarchive.IsTarGzipFile(path) {
				if err := str.LoadFromTarGzip(path); err != nil {
					log.Fatalf("failed to load extensions from tar.gz file: %s", err.Error())
				}
			} else {
				if err := str.LoadFromFile(path); err != nil {
					log.Fatalf("failed to load extension from file: %s", err.Error())
				}
			}
		}
	}

	return str, nil
}

func createCDC(cfg *Config, cdcCfg *cdc.Config, str *store.Store, clstrServ *cluster.Service, clstrClient *cluster.Client, credStr *auth.CredentialsStore) (*cdc.Service, error) {
	CDCCluster := cdc.NewCDCCluster(str, clstrServ, clstrClient)
	cdcService, err := cdc.NewService(cfg.NodeID, cfg.DataPath, CDCCluster, str.CDCEventsC(), cdcCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create CDC Service: %s", err.Error())
	}
	CDCCluster.SetAuth(cluster.CredentialsFor(credStr, cfg.CDCAs))
	if err := cdcService.Start(); err != nil {
		return nil, fmt.Errorf("failed to start CDC Service: %s", err.Error())
	}
	return cdcService, nil
}

func createStore(cfg *Config, ln store.Layer, extensions []string, cdcCfg *cdc.Config, queryLogger *querylog.QueryLogger) (*store.Store, error) {
	dbConf := store.NewDBConfig()
	dbConf.FKConstraints = cfg.FKConstraints
	dbConf.Extensions = extensions
	dbConf.QueryLogger = queryLogger

	var storeCDCCfg *store.CDCConfig
	if cdcCfg != nil {
		storeCDCCfg = &store.CDCConfig{
			RowIDsOnly: cdcCfg.RowIDsOnly,
		}
		if cdcCfg.TableFilter != nil {
			storeCDCCfg.TableRe = cdcCfg.TableFilter.Regexp
		}
	}

	str := store.New(&store.Config{
		DBConf: dbConf,
		Dir:    cfg.DataPath,
		ID:     cfg.NodeID,
		CDC:    storeCDCCfg,
	}, ln)

	// Set optional parameters on store.
	str.RaftLogLevel = cfg.RaftLogLevel
	str.ShutdownOnRemove = cfg.RaftShutdownOnRemove
	str.SnapshotThreshold = cfg.RaftSnapThreshold
	str.SnapshotThresholdWALSize = cfg.RaftSnapThresholdWALSize
	str.SnapshotInterval = cfg.RaftSnapInterval
	str.LeaderLeaseTimeout = cfg.RaftLeaderLeaseTimeout
	str.HeartbeatTimeout = cfg.RaftHeartbeatTimeout
	str.ElectionTimeout = cfg.RaftElectionTimeout
	str.CommitTimeout = cfg.RaftCommitTimeout
	str.ApplyTimeout = cfg.RaftApplyTimeout
	str.BootstrapExpect = cfg.BootstrapExpect
	str.ReapTimeout = cfg.RaftReapNodeTimeout
	str.ReapReadOnlyTimeout = cfg.RaftReapReadOnlyNodeTimeout
	str.AutoVacInterval = cfg.AutoVacInterval
	str.AutoOptimizeInterval = cfg.AutoOptimizeInterval
	str.CompressSnapTransport = cfg.CompressSnapTransport
	str.MaxReadOnlyConns = cfg.DBMaxReadOnlyConns
	str.NoVerifyDB = true

	if store.IsNewNode(cfg.DataPath) {
		log.Printf("no preexisting node state detected in %s, node may be bootstrapping", cfg.DataPath)
	} else {
		log.Printf("preexisting node state detected in %s", cfg.DataPath)
	}

	return str, nil
}

func createDiscoService(cfg *Config, str *store.Store) (*disco.Service, error) {
	var c disco.Client
	var err error

	rc := cfg.DiscoConfigReader()
	defer func() {
		if rc != nil {
			rc.Close()
		}
	}()
	if cfg.DiscoMode == DiscoModeConsulKV {
		var consulCfg *consul.Config
		consulCfg, err = consul.NewConfigFromReader(rc)
		if err != nil {
			return nil, fmt.Errorf("create Consul config: %s", err.Error())
		}

		c, err = consul.New(cfg.DiscoKey, consulCfg)
		if err != nil {
			return nil, fmt.Errorf("create Consul client: %s", err.Error())
		}
	} else if cfg.DiscoMode == DiscoModeEtcdKV {
		var etcdCfg *etcd.Config
		etcdCfg, err = etcd.NewConfigFromReader(rc)
		if err != nil {
			return nil, fmt.Errorf("create etcd config: %s", err.Error())
		}

		c, err = etcd.New(cfg.DiscoKey, etcdCfg)
		if err != nil {
			return nil, fmt.Errorf("create etcd client: %s", err.Error())
		}
	} else {
		return nil, fmt.Errorf("invalid disco service: %s", cfg.DiscoMode)
	}
	return disco.NewService(c, str, disco.VoterSuffrage(!cfg.RaftNonVoter)), nil
}

func startHTTPService(cfg *Config, str *store.Store, cltr *cluster.Client, credStr *auth.CredentialsStore, pxy *proxy.Proxy) (*httpd.Service, error) {
	// Create HTTP server and load authentication information.
	var cs httpd.CredentialStore
	if credStr != nil {
		cs = credStr
	}
	s := httpd.New(cfg.HTTPAddr, str, cltr, pxy, cs)

	s.CACertFile = cfg.HTTPx509CACert
	s.CertFile = cfg.HTTPx509Cert
	s.KeyFile = cfg.HTTPx509Key
	s.ClientVerify = cfg.HTTPVerifyClient
	s.ClientVerifyCommonName = cfg.HTTPVerifyCommonName
	s.DefaultQueueCap = cfg.WriteQueueCap
	s.DefaultQueueBatchSz = cfg.WriteQueueBatchSz
	s.DefaultQueueTimeout = cfg.WriteQueueTimeout
	s.DefaultQueueTx = cfg.WriteQueueTx
	if cfg.RATLSEnable {
		// In RA-TLS mode the database HTTP API has no TCP
		// listener: it is served on the enclave-internal Unix
		// socket, reachable only by this node's own gateway.
		// Node-to-node traffic runs over the WSS channel, and
		// writes the local node cannot apply are forwarded to
		// the leader over that channel by the proxy, so nothing
		// outside the enclave needs this API.
		s.UnixSocketPath = dbSocketPath(cfg)
	}
	s.EnablePprof = cfg.HTTPPprof
	s.BuildInfo = map[string]any{
		"commit":             cmd.Commit,
		"version":            cmd.Version,
		"compiler_toolchain": runtime.Compiler,
		"compiler_command":   cmd.CompilerCommand,
		"build_time":         cmd.Buildtime,
	}
	s.SetAllowOrigin(cfg.HTTPAllowOrigin)
	s.SetQueueMaxRetry(int64(cfg.WriteQueueRetry))
	return s, s.Start()
}

// startNodeMux starts the TCP mux on the given listener, which should be already
// bound to the relevant interface.
func startNodeMux(cfg *Config, ln net.Listener) (*tcp.Mux, error) {
	var err error
	adv := tcp.NameAddress{
		Address: cfg.RaftAdv,
	}

	var mux *tcp.Mux
	if cfg.NodeX509Cert != "" {
		var b strings.Builder
		b.WriteString(fmt.Sprintf("enabling node-to-node encryption with cert: %s, key: %s",
			cfg.NodeX509Cert, cfg.NodeX509Key))
		if cfg.NodeX509CACert != "" {
			b.WriteString(fmt.Sprintf(", CA cert %s", cfg.NodeX509CACert))
		}
		if cfg.NodeVerifyClient {
			b.WriteString(", mutual TLS enabled")
			if cfg.NodeVerifyCommonName != "" {
				b.WriteString(fmt.Sprintf(", required peer common name %q", cfg.NodeVerifyCommonName))
			}
			mux, err = tcp.NewMutualTLSMux(ln, adv, cfg.NodeX509Cert, cfg.NodeX509Key, cfg.NodeX509CACert, cfg.NodeVerifyCommonName)
		} else {
			b.WriteString(", mutual TLS disabled")
			mux, err = tcp.NewTLSMux(ln, adv, cfg.NodeX509Cert, cfg.NodeX509Key)
		}
		log.Println(b.String())
	} else {
		mux, err = tcp.NewMux(ln, adv)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to create node-to-node mux: %s", err.Error())
	}
	go mux.Serve()
	return mux, nil
}

func credentialStore(cfg *Config) (*auth.CredentialsStore, error) {
	if cfg.AuthFile == "" {
		return nil, nil
	}
	return auth.NewCredentialsStoreFromFile(cfg.AuthFile)
}

func clusterService(cfg *Config, ln net.Listener, db cluster.Database, mgr cluster.Manager, credStr *auth.CredentialsStore) (*cluster.Service, error) {
	c := cluster.New(ln, db, mgr, credStr)
	c.SetAPIAddr(cfg.HTTPAdv)
	c.SetVersion(cmd.Version)
	c.EnableHTTPS(cfg.HTTPx509Cert != "" && cfg.HTTPx509Key != "") // Conditions met for an HTTPS API
	c.SetMaxRequestSize(cfg.NodeMaxRequestSize)
	if cfg.RATLSEnable {
		c.EnableHTTPS(true)
		c.SetJoinDecider(func(conn net.Conn, jr *commandproto.JoinRequest) {
			m, ok := ratlsBoot.Peers.Get(conn.RemoteAddr().String())
			if !ok {
				// The joiner's measurement is not on record, so
				// it is unclassified: it joins as a non-voter
				// until it is classified. Granting the suffrage
				// it asked for here would let an upgrade target
				// (or any unverified node) vote before anyone
				// has established what it is; the upgrade driver
				// promotes verified nodes later.
				jr.Voter = false
				log.Printf("RA-TLS: join from %s (node %s) has no verified peer record; forcing non-voter until classified", conn.RemoteAddr(), jr.Id)
				return
			}
			if ratlsBoot.Classifier.Classify(m) == registry.RoleUpgradeSync {
				// The contract's upgrade target joins for full data
				// synchronisation only: it must not become a voter.
				jr.Voter = false
				ratlsBoot.NoteUpgradePeer(jr.Id, jr.Address, m)
				log.Printf("RA-TLS: upgrade target %x joining as non-voter", m)
			}
		})
	}
	if err := c.Open(); err != nil {
		return nil, err
	}
	return c, nil
}

func createClusterClient(cfg *Config, clstr *cluster.Service) (*cluster.Client, error) {
	var dialerTLSConfig *tls.Config
	var err error
	var cr *rtls.CertReloader
	if cfg.RATLSEnable {
		clstrClient := cluster.NewClient(wsClusterDialer, cfg.ClusterConnectTimeout)
		if err := clstrClient.SetLocal(cfg.RaftAdv, clstr); err != nil {
			return nil, fmt.Errorf("failed to set cluster client local parameters: %s", err.Error())
		}
		if err := clstrClient.SetLocalVersion(cmd.Version); err != nil {
			return nil, fmt.Errorf("failed to set cluster client local version: %s", err.Error())
		}
		return clstrClient, nil
	} else if cfg.NodeX509Cert != "" || cfg.NodeX509CACert != "" {
		cr, err = rtls.NewCertReloader(cfg.NodeX509Cert, cfg.NodeX509Key)
		if err != nil {
			return nil, fmt.Errorf("failed to create certificate monitor: %s", err.Error())
		}
		dialerTLSConfig, err = rtls.CreateClientConfigWithFunc(cr.GetCertificate,
			cfg.NodeX509CACert, cfg.NodeVerifyServerName, cfg.NoNodeVerify)
		if err != nil {
			return nil, fmt.Errorf("failed to create TLS config for cluster dialer: %s", err.Error())
		}
	}
	clstrDialer := tcp.NewDialer(cluster.MuxClusterHeader, dialerTLSConfig)
	clstrClient := cluster.NewClient(clstrDialer, cfg.ClusterConnectTimeout)
	if err = clstrClient.SetLocal(cfg.RaftAdv, clstr); err != nil {
		return nil, fmt.Errorf("failed to set cluster client local parameters: %s", err.Error())
	}
	if err = clstrClient.SetLocalVersion(cmd.Version); err != nil {
		return nil, fmt.Errorf("failed to set cluster client local version: %s", err.Error())
	}
	return clstrClient, nil
}

// Formation retry budgets for the adjudicated formation modes
// (ratlsboot.AdjudicateFormation). The probe runs against a
// wall-clock deadline, formationProbeDeadline, measured from
// the start of the probe: a cluster that already exists
// answers a join inside that window, and when the deadline
// expires with no answer the designated node bootstraps at
// once. The deadline, not an attempt count, ends the probe;
// the per-attempt dial timeout (the cluster connect timeout,
// capped at the time remaining) and the retry interval only
// size a single attempt inside the window. The join budget
// has to outlast the designated bootstrapper's own startup
// (in the enclave that alone takes a minute or more) plus its
// probe, so a fresh node started at the same moment as its
// bootstrapper still lands its join.
const (
	formationProbeDeadline = 60 * time.Second
	formationProbeInterval = 4 * time.Second
	formationJoinAttempts  = 45
	formationJoinInterval  = 4 * time.Second
)

// probeJoinCluster makes a bounded attempt to join an existing
// cluster through any of the given peer addresses, for a fresh
// designated bootstrapper (see ratlsboot.Formation). The bound
// is the formationProbeDeadline wall clock, measured from the
// start of the probe: each attempt's dial timeout is capped
// at the time remaining, no attempt starts after the
// deadline, and the retry sleep is truncated at the deadline,
// so the probe ends at the deadline whether or not any
// attempt is still outstanding. It reports whether the node
// joined; a peer with no leader yet (a fellow fresh node
// still forming) refuses the join, so a fully fresh
// deployment never produces a false success here.
func probeJoinCluster(ctx context.Context, cfg *Config, client *cluster.Client, str *store.Store,
	credStr *auth.CredentialsStore, addrs []string) bool {
	deadline := time.Now().Add(formationProbeDeadline)
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return false
		}
		// Bound this attempt by the time left in the probe
		// window: the cluster client's connect timeout is the
		// per-attempt dial timeout, so no attempt can run past
		// the deadline by more than the joiner's own response
		// window. With several probe addresses the budget is
		// split across them, since one attempt walks them all.
		attemptTimeout := cfg.ClusterConnectTimeout
		perAddr := remaining / time.Duration(max(len(addrs), 1))
		if attemptTimeout <= 0 || attemptTimeout > perAddr {
			attemptTimeout = perAddr
		}
		attemptClient := client
		if wsClusterDialer != nil {
			attemptClient = cluster.NewClient(wsClusterDialer, attemptTimeout)
		}
		joiner := cluster.NewJoiner(attemptClient, 1, formationProbeInterval)
		joiner.SetCredentials(cluster.CredentialsFor(credStr, cfg.JoinAs))
		j, err := joiner.Do(ctx, addrs, str.ID(), cfg.RaftAdv, command.SuffrageNonVoterFromBool(cfg.RaftNonVoter))
		if err == nil {
			log.Println("successfully joined cluster at", j)
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		// Sleep between attempts, never past the deadline.
		sleep := formationProbeInterval
		if left := time.Until(deadline); left < sleep {
			sleep = left
		}
		if sleep <= 0 {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(sleep):
		}
	}
}

func createCluster(ctx context.Context, cfg *Config, hasPeers bool, client *cluster.Client, str *store.Store,
	httpServ *httpd.Service, credStr *auth.CredentialsStore) error {
	joins := cfg.JoinAddresses()
	if err := networkCheckJoinAddrs(cfg, joins); err != nil {
		return err
	}
	if joins == nil && cfg.DiscoMode == "" && !hasPeers {
		if cfg.RaftNonVoter {
			return fmt.Errorf("cannot create a new non-voting node without joining it to an existing cluster")
		}

		// Brand new node, told to bootstrap itself. So do it.
		log.Println("bootstrapping single new node")
		if err := str.Bootstrap(store.NewServer(str.ID(), cfg.RaftAdv, true)); err != nil {
			return fmt.Errorf("failed to bootstrap single new node: %s", err.Error())
		}
		return nil
	}

	// Prepare definition of being part of a cluster.
	bootDoneFn := func() bool {
		leader, _ := str.LeaderAddr()
		return leader != ""
	}
	clusterSuf := command.SuffrageNonVoterFromBool(cfg.RaftNonVoter)

	joiner := cluster.NewJoiner(client, cfg.JoinAttempts, cfg.JoinInterval)
	joiner.SetCredentials(cluster.CredentialsFor(credStr, cfg.JoinAs))
	if joins != nil && cfg.BootstrapExpect == 0 {
		// Check if this node is already a member of a single-node cluster.
		nodes, err := str.Nodes()
		if err != nil {
			return fmt.Errorf("failed to get nodes: %s", err.Error())
		}

		// If this node is the only node in a single-node cluster,
		// it doesn't make sense to join it to another cluster.
		if len(nodes) == 1 && nodes[0].ID == str.ID() {
			return fmt.Errorf("node is the only node in a single-node cluster, joining other clusters not supported")
		}

		// Explicit join operation requested, so do it.
		j, err := joiner.Do(ctx, joins, str.ID(), cfg.RaftAdv, clusterSuf)
		if err != nil {
			return fmt.Errorf("failed to join cluster: %s", err.Error())
		}
		log.Println("successfully joined cluster at", j)
		return nil
	}

	if joins != nil && cfg.BootstrapExpect > 0 {
		// Bootstrap with explicit join addresses requests.
		bs := cluster.NewBootstrapper(cluster.NewAddressProviderString(joins), client)
		bs.SetCredentials(cluster.CredentialsFor(credStr, cfg.JoinAs))
		return bs.Boot(ctx, str.ID(), cfg.RaftAdv, clusterSuf, bootDoneFn, cfg.BootstrapExpectTimeout)
	}

	if cfg.DiscoMode == "" {
		// No more clustering techniques to try. Node will just sit, probably using
		// existing Raft state.
		return nil
	}

	// DNS-based discovery requested. It's OK to proceed with this even if this node
	// is already part of a cluster. Re-joining and re-notifying other nodes will be
	// ignored when the node is already part of the cluster.
	log.Printf("discovery mode: %s", cfg.DiscoMode)
	switch cfg.DiscoMode {
	case DiscoModeDNS, DiscoModeDNSSRV:
		rc := cfg.DiscoConfigReader()
		defer func() {
			if rc != nil {
				rc.Close()
			}
		}()

		var provider interface {
			cluster.AddressProvider
			httpd.StatusReporter
		}
		if cfg.DiscoMode == DiscoModeDNS {
			dnsCfg, err := dns.NewConfigFromReader(rc)
			if err != nil {
				return fmt.Errorf("error reading DNS configuration: %s", err.Error())
			}
			provider = dns.NewWithPort(dnsCfg, cfg.RaftPort())

		} else {
			dnssrvCfg, err := dnssrv.NewConfigFromReader(rc)
			if err != nil {
				return fmt.Errorf("error reading DNS configuration: %s", err.Error())
			}
			provider = dnssrv.New(dnssrvCfg)
		}

		bs := cluster.NewBootstrapper(provider, client)
		bs.SetCredentials(cluster.CredentialsFor(credStr, cfg.JoinAs))
		httpServ.RegisterStatus("disco", provider)
		return bs.Boot(ctx, str.ID(), cfg.RaftAdv, clusterSuf, bootDoneFn, cfg.BootstrapExpectTimeout)

	case DiscoModeEtcdKV, DiscoModeConsulKV:
		discoService, err := createDiscoService(cfg, str)
		if err != nil {
			return fmt.Errorf("failed to start discovery service: %s", err.Error())
		}
		// Safe to start reporting before doing registration. If the node hasn't bootstrapped
		// yet, or isn't leader, reporting will just be a no-op until something changes.
		go discoService.StartReporting(cfg.NodeID, cfg.HTTPURL(), cfg.RaftAdv)
		httpServ.RegisterStatus("disco", discoService)

		if hasPeers {
			log.Printf("preexisting node configuration detected, not registering with discovery service")
			return nil
		}
		log.Println("no preexisting nodes, registering with discovery service")

		leader, addr, err := discoService.Register(str.ID(), cfg.HTTPURL(), cfg.RaftAdv)
		if err != nil {
			return fmt.Errorf("failed to register with discovery service: %s", err.Error())
		}
		if leader {
			log.Println("node registered as leader using discovery service")
			if err := str.Bootstrap(store.NewServer(str.ID(), str.Addr(), true)); err != nil {
				return fmt.Errorf("failed to bootstrap single new node: %s", err.Error())
			}
		} else {
			for {
				log.Printf("discovery service returned %s as join address", addr)
				if j, err := joiner.Do(ctx, []string{addr}, str.ID(), cfg.RaftAdv, clusterSuf); err != nil {
					log.Printf("failed to join cluster at %s: %s", addr, err.Error())

					time.Sleep(time.Second)
					_, addr, err = discoService.Register(str.ID(), cfg.HTTPURL(), cfg.RaftAdv)
					if err != nil {
						log.Printf("failed to get updated leader: %s", err.Error())
					}
					continue
				} else {
					log.Println("successfully joined cluster at", j)
					break
				}
			}
		}

	default:
		return fmt.Errorf("invalid disco mode %s", cfg.DiscoMode)
	}
	return nil
}

func networkCheckJoinAddrs(cfg *Config, joinAddrs []string) error {
	if cfg.RATLSEnable {
		// In WSS mode the Raft port is an HTTPS endpoint by design,
		// so this probe would always misfire.
		return nil
	}
	if len(joinAddrs) > 0 {
		log.Println("checking that supplied join addresses are not incorrectly set to the HTTP(S) addresses")
		if addr, ok := httpd.AnyServingHTTP(joinAddrs); ok {
			return fmt.Errorf(`join address '%s' serves HTTP, not Raft. `+
				`Pass the target node's Raft address instead (default port 4002)`, addr)
		}
	}
	return nil
}
