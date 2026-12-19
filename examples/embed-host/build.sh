#!/bin/sh
# build.sh: build the embedded form's three routes and their
# host examples, and run each route's scenario end to end.
#
# Two routes build the framework library from the one
# entrypoint package cmd/ratls, selected by Go build tags,
# the language's own mechanism, never by which directory the
# script points at:
#
#   ratls-embed-capi.so      -tags "ratls_embed
#                            ratls_embed_capi"
#                            -buildmode=c-shared, loaded by
#                            the host example with dlopen
#   ratls-embed-goplugin.so  -tags "ratls_embed
#                            ratls_embed_goplugin"
#                            -buildmode=plugin, loaded by the
#                            host example with plugin.Open
#
# The third route builds no library at all: the import
# route's host example (examples/embed-host/importgo)
# imports the framework package (internal/libnode) in its
# own source and calls its bootstrap directly, so the
# framework is compiled into that host binary by the host's
# own build, in the host's single Go runtime. Its payload is
# the one binary; no library file exists on this route.
#
# The scenario on all three routes is the shared host
# scenario (examples/embed-host/driver), identical on all:
# the full client lifecycle (authentication with no client
# id, message-form and streaming-form traffic, context round
# trips, replay and binding refusals, ordered and disconnect
# ends, the surface audit, close). Each run's output lands
# in a log next to this script's directory, in seg30-logs/
# at the repository's scratch root when run from the segment
# worktree.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${SEG30_OUT:-$HOME/workspace/sgx-test/seg30-build}
LOGS=${SEG30_LOGS:-$HOME/workspace/sgx-test/seg30-logs}
mkdir -p "$OUT" "$LOGS"

export CGO_ENABLED=1
cd "$ROOT"

echo "== building the C-route library (ratls-embed-capi.so)"
go build -tags "ratls_embed ratls_embed_capi" -buildmode=c-shared -o "$OUT/ratls-embed-capi.so" ./cmd/ratls

echo "== building the Go-plugin-route library (ratls-embed-goplugin.so)"
go build -tags "ratls_embed ratls_embed_goplugin" -buildmode=plugin -o "$OUT/ratls-embed-goplugin.so" ./cmd/ratls

echo "== building the host examples"
go build -o "$OUT/embed-host-capi" ./examples/embed-host/capi
go build -o "$OUT/embed-host-goplugin" ./examples/embed-host/goplugin

echo "== building the import-route host example (the framework package compiles into it)"
go build -o "$OUT/embed-host-importgo" ./examples/embed-host/importgo

run_route() {
  name=$1; shift
  echo "== running the scenario on the $name route"
  if "$@" > "$LOGS/$name.log" 2>&1; then
    cat "$LOGS/$name.log"
  else
    rc=$?
    cat "$LOGS/$name.log"
    echo "== the $name route FAILED (exit $rc, log $LOGS/$name.log)" >&2
    exit 1
  fi
}

run_route capi "$OUT/embed-host-capi" "$OUT/ratls-embed-capi.so"

run_route goplugin "$OUT/embed-host-goplugin" "$OUT/ratls-embed-goplugin.so"

run_route import "$OUT/embed-host-importgo"

echo "== all routes passed"
