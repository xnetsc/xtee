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

	"github.com/rqlite/rqlite/v10/examples/embed-host/driver"
	"github.com/rqlite/rqlite/v10/initapi"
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
	sym, err := p.Lookup(initapi.InitSymbol)
	if err != nil {
		fmt.Fprintln(os.Stderr, "embed-host: resolving the bootstrap symbol:", err)
		os.Exit(1)
	}
	var initFn initapi.InitFunc
	switch v := sym.(type) {
	case initapi.InitFunc:
		initFn = v
	case *initapi.InitFunc:
		initFn = *v
	default:
		fmt.Fprintf(os.Stderr, "embed-host: the bootstrap symbol has type %T, want the contract's InitFunc\n", sym)
		os.Exit(1)
	}
	starter := func(cfg initapi.Config) (initapi.API, error) {
		return initFn(cfg)
	}
	if err := driver.Run(starter); err != nil {
		fmt.Fprintln(os.Stderr, "embed-host: FAIL:", err)
		os.Exit(1)
	}
}
