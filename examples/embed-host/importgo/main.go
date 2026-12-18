// Command embed-host-importgo is the embedded-form host
// example for the import route: it imports the framework
// package (internal/libnode) in its own source, calls its
// bootstrap (libnode.Init) directly, and runs the
// shared scenario (examples/embed-host/driver) against the
// node the bootstrap returns.
//
// There is no library file on this route: no dlopen, no
// plugin.Open, no archive. The framework is compiled into
// the host binary by the host's own build, in the host's
// single Go runtime, and the binary this command builds is
// the whole payload. A deployment of this route ships that
// one binary.
//
// Usage: embed-host-importgo (no arguments)
package main

import (
	"os"

	"github.com/rqlite/rqlite/v10/examples/embed-host/driver"
	"github.com/rqlite/rqlite/v10/initapi"
	"github.com/rqlite/rqlite/v10/internal/libnode"
)

func main() {
	// driver.Main runs the scenario in a process that starts
	// with the deployment's values in its environment, as a
	// real deployment's manifest environment stands from the
	// process's start; the bootstrap below is called in that
	// process.
	os.Exit(driver.Main(func() (driver.Starter, error) {
		starter := func() (initapi.API, error) {
			return libnode.Init()
		}
		return starter, nil
	}))
}
