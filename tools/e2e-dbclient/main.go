// Command e2e-dbclient is a test helper that speaks to the
// database service HTTP API in file-registry mode, acting as the
// client identity in the given software node file. It exists so the
// e2e scripts can drive the RA-TLS database API without a contract:
// scripts/e2e-upgrade.sh uses it to write through the cluster, read
// data back from the upgrade node itself, and inspect the raft
// configuration; scripts/e2e-whitelist.sh uses it to show that a
// client identity outside the whitelist is refused while a
// whitelisted one succeeds.
//
// Usage:
//
//	e2e-dbclient -soft <node.json> -registry <registry.json> \
//	    [-servers <hex,hex>] <addr> <exec|query|get> <arg>
//
// exec and query take one SQL statement. get takes an HTTP API path
// (for example /nodes?nonvoters) and prints the status and body.
// By default the database server is verified against the registry
// database list (ratlsboot DBClientConfig). -servers overrides the
// accepted server measurements, for a client that must also accept
// the upgrade target as a database server during an upgrade window;
// quote chain and configuration identity verification are unchanged.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/internal/ratls"
	"github.com/rqlite/rqlite/v10/internal/ratlsboot"
	"github.com/rqlite/rqlite/v10/internal/registry"
)

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "e2e-dbclient:", err)
	os.Exit(1)
}

func main() {
	soft := flag.String("soft", "", "software node file (client identity)")
	regFile := flag.String("registry", "", "file registry JSON")
	servers := flag.String("servers", "", "comma-separated server measurements to accept (default: registry database list)")
	flag.Parse()
	args := flag.Args()
	if *soft == "" || *regFile == "" || len(args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: e2e-dbclient -soft <node.json> -registry <registry.json> [-servers <hex,hex>] <addr> <exec|query|get> <arg>")
		os.Exit(2)
	}
	addr, cmd, arg := args[0], args[1], args[2]

	ctx := context.Background()
	boot, err := ratlsboot.Setup(ctx, ratlsboot.Params{
		SoftNodeFile: *soft,
		RegistryFile: *regFile,
	})
	if err != nil {
		fatal(err)
	}

	var tlsCfg *tls.Config
	if *servers == "" {
		tlsCfg = boot.DBClientConfig()
	} else {
		accepted := make(map[[32]byte]bool)
		for _, s := range strings.Split(*servers, ",") {
			m, err := registry.ParseMeasurement(strings.TrimSpace(s))
			if err != nil {
				fatal(err)
			}
			accepted[m] = true
		}
		policy := ratls.PeerPolicy(func(m [32]byte) error {
			if accepted[m] {
				return nil
			}
			return fmt.Errorf("ratls: server measurement %x not in accepted set", m)
		})
		tlsCfg = boot.Verifier.ClientConfigDynamic(boot.Identity, policy)
	}
	httpClient := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}

	switch cmd {
	case "exec":
		client := appgw.NewHTTPDBClient([]string{addr}, httpClient)
		if err := client.Execute(ctx, arg); err != nil {
			fatal(err)
		}
		fmt.Println("OK")
	case "query":
		client := appgw.NewHTTPDBClient([]string{addr}, httpClient)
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
		resp, err := httpClient.Get("https://" + addr + arg)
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
