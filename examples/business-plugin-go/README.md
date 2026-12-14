# Example business plugin

This is the reference project for authors of business logic
for the trusted framework host. It is an independent Go
project, with its own module, on purpose: a business plugin is
not part of the host's tree, and this project shows the shape
an author's own project takes. It implements per-user notes
stored through the framework's SQL interface:

```
POST /notes  {"body": "text"}   create a note for the caller
GET  /notes                     list the caller's notes
GET  /healthz                   {"ok": true}
```

## The contract

The project's only coupling to the host is the contract module
`github.com/rqlite/rqlite/v10/pluginapi`, referenced by the
replace in go.mod. That module carries the contract in both of
its forms: `ratls_plugin.h` (the C ABI) and `contract.go` (the
Go interface the logic in `internal/notes` is written
against). The replace points at the contract's source
directory, here and in the host's module alike, because
`plugin.Open` verifies that every package the host and the
plugin share was built from the same source: a replace to one
source tree makes that hold by construction. Point the replace
at your own checkout of the contract module if this project
lives elsewhere.

The second coupling is the toolchain: the plugin must be
built with the same Go toolchain binary that built the host,
or `plugin.Open` refuses it (its error names the package whose
build differs). There is no third coupling: the plugin brings
its own dependencies and its own module graph.

## The two forms

Which loading mechanism a deployment uses is written in its
configuration (`RATLS_HOST_PLUGIN_MECHANISM`); this one
project builds both forms, from the one logic implementation
in `internal/notes`:

Go plugin form (the host loads it with `plugin.Open` and it
shares the host's Go runtime):

```
go build -buildmode=plugin -o business.so .
```

C API form (the host loads it with dlopen and speaks the C
ABI of `ratls_plugin.h`):

```
go build -buildmode=c-shared -o business.so ./cmd/capi
```

## Layout

- `plugin.go` — the Go plugin entry point: the exported
  `RatlsPluginStart` symbol the host looks up.
- `cmd/capi/` — the C API shim: adapts the C framework API to
  the Go contract and exports the logic's callbacks through
  the C event table.
- `internal/notes/` — the business logic itself, written
  against the contract's Go interface only.
