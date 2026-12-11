// Command e2e-dbclient is a test helper that speaks to a combined
// node's database HTTP API over the enclave-internal Unix socket
// the database serves it on. It exists so the e2e scripts can drive
// the database API of a node directly: scripts/e2e-upgrade.sh uses
// it to write through the cluster, read data back from the upgrade
// node itself, and inspect the raft configuration. There is no
// client identity and no TLS on this hop: the socket is reachable
// only inside the enclave (in direct-mode runs, only on this
// machine), which is the boundary the merged design puts the API
// behind.
//
// Usage:
//
//	e2e-dbclient -socket <path> <exec|query|get> <arg>
//
// exec and query take one SQL statement. get takes an HTTP API path
// (for example /nodes?nonvoters) and prints the status and body.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appgw"
)

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "e2e-dbclient:", err)
	os.Exit(1)
}

func main() {
	socket := flag.String("socket", "", "Unix socket of the node's database HTTP API")
	flag.Parse()
	args := flag.Args()
	if *socket == "" || len(args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: e2e-dbclient -socket <path> <exec|query|get> <arg>")
		os.Exit(2)
	}
	cmd, arg := args[0], args[1]
	ctx := context.Background()

	client := appgw.NewUnixDBClient(*socket)
	httpClient := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", *socket)
			},
		},
	}

	switch cmd {
	case "exec":
		if err := client.Execute(ctx, arg); err != nil {
			fatal(err)
		}
		fmt.Println("OK")
	case "query":
		cols, rows, err := client.Query(ctx, arg)
		if err != nil {
			fatal(err)
		}
		out, err := json.Marshal(map[string]any{"columns": cols, "rows": rows})
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	case "get":
		resp, err := httpClient.Get("http://unix" + arg)
		if err != nil {
			fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		if err != nil {
			fatal(err)
		}
		fmt.Printf("status %d\n%s\n", resp.StatusCode, body)
		if resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown command:", cmd)
		os.Exit(2)
	}
}
