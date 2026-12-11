// Command ratls-node is the entrypoint of the combined node: the
// single program the enclave manifest names. It starts the node's
// two programs, rqlited and ratls-host, in that order: the host is
// started once the database's Unix socket accepts connections,
// which is after rqlited's startup gate (contract reachable,
// configuration resolved) has passed, so the node serves app
// clients only when the whole node is up. If either program
// exits, the other is stopped and the node exits with the first
// program's status.
//
// The command line is rqlited's, passed through unchanged; the
// host is configured through its environment, as the manifest
// provides it. RATLS_NODE_DB_BIN and RATLS_NODE_HOST_BIN override
// the program paths (defaults /app/rqlited and /app/ratls-host).
package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func start(name string, args ...string) (*exec.Cmd, chan error, error) {
	cmd := exec.Command(name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return cmd, done, nil
}

// waitSocket waits until path accepts a Unix connection or the
// database process exits.
func waitSocket(path string, dbDone chan error) error {
	deadline := time.Now().Add(10 * time.Minute)
	for {
		select {
		case err := <-dbDone:
			return fmt.Errorf("rqlited exited before its database socket was ready: %v", err)
		default:
		}
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			conn.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("database socket %s did not become ready", path)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func stop(cmd *exec.Cmd) {
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}
}

func main() {
	dbBin := envOr("RATLS_NODE_DB_BIN", "/app/rqlited")
	hostBin := envOr("RATLS_NODE_HOST_BIN", "/app/ratls-host")
	socket := os.Getenv("RATLS_HOST_DB_SOCKET")
	if socket == "" {
		fmt.Fprintln(os.Stderr, "ratls-node: RATLS_HOST_DB_SOCKET is not set")
		os.Exit(1)
	}

	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT)

	db, dbDone, err := start(dbBin, os.Args[1:]...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ratls-node: start rqlited: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("ratls-node: rqlited started, waiting for the database socket")
	if err := waitSocket(socket, dbDone); err != nil {
		fmt.Fprintf(os.Stderr, "ratls-node: %v\n", err)
		stop(db)
		os.Exit(1)
	}
	fmt.Println("ratls-node: database is up, starting ratls-host")
	host, hostDone, err := start(hostBin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ratls-node: start ratls-host: %v\n", err)
		stop(db)
		os.Exit(1)
	}

	code := 0
	select {
	case err := <-dbDone:
		fmt.Fprintf(os.Stderr, "ratls-node: rqlited exited: %v\n", err)
		stop(host)
		if err != nil {
			code = 1
		}
	case err := <-hostDone:
		fmt.Fprintf(os.Stderr, "ratls-node: ratls-host exited: %v\n", err)
		stop(db)
		if err != nil {
			code = 1
		}
	case sig := <-sigs:
		fmt.Fprintf(os.Stderr, "ratls-node: received %v, stopping the node\n", sig)
		stop(db)
		stop(host)
	}
	os.Exit(code)
}
