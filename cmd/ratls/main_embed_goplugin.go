//go:build ratls_embed && ratls_embed_goplugin && !ratls_embed_capi

// Command ratls, built with the ratls_embed and
// ratls_embed_goplugin build tags, is the framework in its
// embedded form (the plugin interface's second form),
// built as a Go plugin library:
//
//	go build -tags "ratls_embed ratls_embed_goplugin" -buildmode=plugin -o ratls-embed.so ./cmd/ratls
//
// An embedding main program (the host) loads the result with
// plugin.Open, resolves the one symbol the embedapi contract
// names (RatlsEmbedNew), and calls it once: the call returns
// the complete host-callable interface set, and everything
// the host may ever call is in that set. The framework in
// this form is the plugin: it opens no client-facing
// listener, loads no business library and calls no start
// entry point. The business logic is the host's own code,
// reached through the OnData entry's handler parameter;
// nothing of it is compiled in here.
package main

import (
	"github.com/rqlite/rqlite/v10/embedapi"
	"github.com/rqlite/rqlite/v10/internal/hostembed"
)

// RatlsEmbedNew is the library's one bootstrap symbol, of the
// embedapi contract's NewFunc type.
var RatlsEmbedNew embedapi.NewFunc = hostembed.EmbedNew

func main() {}
