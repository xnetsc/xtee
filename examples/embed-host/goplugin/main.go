// Command embed-host-goplugin is the embedded-form host
// example for the Go plugin build route: it loads the
// framework library built with -buildmode=plugin, resolves
// its one bootstrap symbol, and runs the shared scenario
// (examples/embed-host/driver) against the node the bootstrap
// returns.
//
// Usage: embed-host-goplugin <path to ratls-embed.so>
package main

import (
	"fmt"
	"os"
	"plugin"

	"github.com/rqlite/rqlite/v10/embedapi"
	"github.com/rqlite/rqlite/v10/examples/embed-host/driver"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: embed-host-goplugin <path to ratls-embed.so>")
		os.Exit(2)
	}
	p, err := plugin.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "embed-host: opening the library:", err)
		os.Exit(1)
	}
	sym, err := p.Lookup(embedapi.NewSymbol)
	if err != nil {
		fmt.Fprintln(os.Stderr, "embed-host: resolving the bootstrap symbol:", err)
		os.Exit(1)
	}
	var newFn embedapi.NewFunc
	switch v := sym.(type) {
	case embedapi.NewFunc:
		newFn = v
	case *embedapi.NewFunc:
		newFn = *v
	default:
		fmt.Fprintf(os.Stderr, "embed-host: the bootstrap symbol has type %T, want the contract's NewFunc\n", sym)
		os.Exit(1)
	}
	starter := func(cfg embedapi.Config) (embedapi.API, error) {
		return newFn(cfg)
	}
	if err := driver.Run(starter); err != nil {
		fmt.Fprintln(os.Stderr, "embed-host: FAIL:", err)
		os.Exit(1)
	}
}
