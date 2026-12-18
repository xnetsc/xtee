// Command embed-host-importgo is the embedded-form host
// example for the import route: it imports the framework
// package (internal/hostembed) in its own source, calls its
// bootstrap (hostembed.EmbedNew) directly, and runs the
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
	"fmt"
	"os"

	"github.com/rqlite/rqlite/v10/embedapi"
	"github.com/rqlite/rqlite/v10/examples/embed-host/driver"
	"github.com/rqlite/rqlite/v10/internal/hostembed"
)

func main() {
	starter := func(cfg embedapi.Config) (embedapi.API, error) {
		return hostembed.EmbedNew(cfg)
	}
	if err := driver.Run(starter); err != nil {
		fmt.Fprintln(os.Stderr, "embed-host: FAIL:", err)
		os.Exit(1)
	}
}
