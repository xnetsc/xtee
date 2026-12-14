// Command ratls-node is the combined node: the single process
// the enclave manifest names as its entrypoint. It assembles the
// node's two halves in this one process: the rqlite database
// (rqlitedsvc.Run) and the framework host (host.Run). The
// gateway reaches the database only over the enclave-internal
// Unix socket the database serves its HTTP API on, exactly as
// when the two halves ran as separate programs; no child
// process is created anywhere.
//
// The command line is rqlited's, passed through unchanged (the
// manifest's loader.argv); the gateway is configured through
// its environment (the manifest's loader.env), exactly as when
// the two halves ran as separate programs. The two per-node
// values, the node ID and the advertised Raft address, arrive
// through the environment instead: the manifest declares
// RATLS_NODE_ID and RATLS_RAFT_ADV as passthrough variables, so
// the operator supplies them at start time, they never enter
// the signed manifest, and every node of a deployment presents
// the same measurement. main turns them into the database's
// -node-id and -raft-adv-addr flags. Startup order is fixed:
// the business library is loaded first (a library that cannot
// be loaded ends the process before anything else starts),
// then the database half starts, and the gateway starts last,
// once the database half signals in-process that its socket
// server is serving, which is after the database's startup
// gate (contract reachable, configuration resolved) has
// passed, so the node serves app clients only when the whole
// node is up.
// A fatal failure in either half ends the process, as it did
// under the former supervisor.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/rqlite/rqlite/v10/internal/host"
	"github.com/rqlite/rqlite/v10/internal/rqlitedsvc"
)

func main() {
	hostCfg, err := host.ConfigFromEnv()
	if err != nil {
		log.Fatalf("ratls-node: configuration: %v", err)
	}

	// First startup step: load the business library. A library
	// that cannot be loaded ends the process here, before the
	// database starts.
	lib, err := host.LoadPlugin(hostCfg)
	if err != nil {
		log.Fatalf("ratls-node: load business library: %v", err)
	}
	log.Printf("ratls-node: business library %s loaded (plugin mechanism %s)", hostCfg.Plugin, hostCfg.PluginMechanism)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go rqlitedsvc.Run(ctx, databaseArgs())

	if err := waitForDatabase(ctx); err != nil {
		log.Fatalf("ratls-node: %v", err)
	}
	log.Printf("ratls-node: database is up, starting the gateway")
	if err := host.Run(ctx, hostCfg, lib); err != nil {
		log.Fatalf("ratls-node: framework host: %v", err)
	}
}

// databaseArgs assembles the database half's argument list:
// the per-node flags derived from the passthrough environment
// (see the package comment), followed by the manifest's own
// arguments. An unset variable adds no flag, and the database
// applies its own defaults (the node ID defaults to the
// advertised Raft address, which defaults to the bind address).
func databaseArgs() []string {
	args := []string{}
	if v := os.Getenv("RATLS_NODE_ID"); v != "" {
		args = append(args, "-node-id", v)
	}
	if v := os.Getenv("RATLS_RAFT_ADV"); v != "" {
		args = append(args, "-raft-adv-addr", v)
	}
	return append(args, os.Args[1:]...)
}

// waitForDatabase waits until the database half signals that
// its HTTP service is serving on the Unix socket, the context
// is cancelled, or ten minutes pass. The wait is in-process on
// purpose: the gateway must not probe the socket with real
// connections, because a connection opened before the database
// is accepting is itself a failure mode of the socket path
// (under Gramine such a connection's first use can wait
// indefinitely in the platform layer). The database half
// reports its own fatal failures by exiting the process, so
// there is no exit channel to watch here.
func waitForDatabase(ctx context.Context) error {
	select {
	case <-rqlitedsvc.DBServerReady():
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(10 * time.Minute):
		return fmt.Errorf("database did not start serving within ten minutes")
	}
}
