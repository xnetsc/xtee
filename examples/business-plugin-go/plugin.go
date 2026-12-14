// Command business-plugin is the example business plugin in
// its Go plugin form: this package is the project's main
// package for the -buildmode=plugin build.
//
//	go build -buildmode=plugin -o business.so .
//
// The framework host loads the result with plugin.Open when
// the deployment's configuration names the goplugin mechanism,
// looks up RatlsPluginStart, and calls it with the framework
// services. The plugin runs in the host's own Go runtime.
//
// The same project also builds the C API form, from the shim
// under cmd/capi:
//
//	go build -buildmode=c-shared -o business.so ./cmd/capi
//
// Both forms run the one business logic implementation in
// internal/notes.
package main

import (
	"github.com/rqlite/rqlite/v10/pluginapi"

	"example.com/business-plugin/internal/notes"
)

// RatlsPluginStart is the entry point the framework host looks
// up by the name pluginapi.StartSymbol. It is the project's
// notes.Start under the contract's start type.
var RatlsPluginStart pluginapi.StartFunc = notes.Start

func main() {}
