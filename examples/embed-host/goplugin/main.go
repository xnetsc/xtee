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
	// driver.Main runs the scenario in a process that starts
	// with the deployment's values in its environment, as a
	// real deployment's manifest environment stands from the
	// process's start; the load below happens in that process.
	os.Exit(driver.Main(func() (driver.Starter, error) {
		p, err := plugin.Open(os.Args[1])
		if err != nil {
			return nil, fmt.Errorf("opening the library: %w", err)
		}
		sym, err := p.Lookup(initapi.InitSymbol)
		if err != nil {
			return nil, fmt.Errorf("resolving the bootstrap symbol: %w", err)
		}
		var initFn initapi.InitFunc
		switch v := sym.(type) {
		case initapi.InitFunc:
			initFn = v
		case *initapi.InitFunc:
			initFn = *v
		default:
			return nil, fmt.Errorf("the bootstrap symbol has type %T, want the contract's InitFunc", sym)
		}
		starter := func() (initapi.API, error) {
			return initFn()
		}
		return starter, nil
	}))
}
