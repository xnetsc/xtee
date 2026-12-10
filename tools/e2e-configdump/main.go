// Command e2e-configdump is a test helper that reads the shared
// configuration row (ratls_config) out of the database service
// through its RA-TLS HTTP API, acting as a whitelisted client. It
// exists so scripts/e2e-contract.sh can observe which contract the
// running services have resolved and cached. Usage:
//
//	e2e-configdump <rpc> <contract-addr> <chain-id> <soft-node-file> <db-addr[,db-addr...]>
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/rqlite/rqlite/v10/internal/appgw"
	"github.com/rqlite/rqlite/v10/internal/ratlsboot"
)

func main() {
	if len(os.Args) != 6 {
		fmt.Fprintln(os.Stderr, "usage: e2e-configdump <rpc> <contract-addr> <chain-id> <soft-node-file> <db-addrs>")
		os.Exit(2)
	}
	var chainID uint64
	if _, err := fmt.Sscan(os.Args[3], &chainID); err != nil {
		panic(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	boot, err := ratlsboot.Setup(ctx, ratlsboot.Params{
		SoftNodeFile: os.Args[4],
		RegistryRPC:  os.Args[1],
		ContractAddr: os.Args[2],
		ChainID:      chainID,
	})
	if err != nil {
		panic(err)
	}
	addrs := strings.Split(os.Args[5], ",")
	httpClient := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: boot.DBClientConfig(),
		},
	}
	client := appgw.NewHTTPDBClient(addrs, httpClient)
	_, rows, err := client.Query(ctx, `SELECT config FROM ratls_config WHERE id = 1`)
	if err != nil {
		panic(err)
	}
	if len(rows) == 0 {
		fmt.Println("NO CONFIG ROW")
		return
	}
	fmt.Println(rows[0][0])
}
