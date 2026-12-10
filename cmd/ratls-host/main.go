// Command ratls-host is the trusted framework host: the stable TEE
// shell. It loads one business-logic shared library and provides it
// a trusted environment. All configuration comes from environment
// variables, which in deployment are written in the Gramine
// manifest. See the internal/host package documentation.
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/rqlite/rqlite/v10/internal/host"
)

func main() {
	cfg, err := host.ConfigFromEnv()
	if err != nil {
		log.Fatalf("configuration: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := host.Run(ctx, cfg); err != nil {
		log.Fatalf("framework host: %v", err)
	}
}
