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
// -node-id and -raft-adv-addr flags. The database half starts
// first; the gateway starts once the database socket accepts
// connections, which is after the database's startup gate
// (contract reachable, configuration resolved) has passed, so
// the node serves app clients only when the whole node is up.
// A fatal failure in either half ends the process, as it did
// under the former supervisor.
package main

import (
	"context"
	"fmt"
	"log"
	"net"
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go rqlitedsvc.Run(ctx, databaseArgs())

	if err := waitForSocket(ctx, hostCfg.DBSocket); err != nil {
		log.Fatalf("ratls-node: %v", err)
	}
	log.Printf("ratls-node: database is up, starting the gateway")
	if err := host.Run(ctx, hostCfg); err != nil {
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

// waitForSocket waits until the database's Unix socket accepts
// a connection, the context is cancelled, or ten minutes pass.
// The database half reports its own fatal failures by exiting
// the process, so there is no exit channel to watch here.
func waitForSocket(ctx context.Context, path string) error {
	deadline := time.Now().Add(10 * time.Minute)
	for {
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			conn.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("database socket %s did not become ready", path)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}
