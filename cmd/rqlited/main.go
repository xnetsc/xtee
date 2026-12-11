// Command rqlited is the rqlite server.
package main

import (
	"os"
	"syscall"

	"github.com/rqlite/rqlite/v10/internal/rqlitedsvc"
)

func main() {
	// Handle signals first, so signal handling is established before anything else.
	sigCh := rqlitedsvc.HandleSignals(syscall.SIGINT, syscall.SIGTERM, os.Interrupt)
	ctx, _ := rqlitedsvc.CreateContext(sigCh)
	rqlitedsvc.Run(ctx, os.Args[1:])
}
