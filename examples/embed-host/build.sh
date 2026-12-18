#!/bin/sh
# build.sh: build the embedded form's two library routes and
# the two host examples, and run the shared host scenario
# (examples/embed-host/driver) end to end on each route.
#
# The library routes are the form's two compilations, selected
# here by the build script as the user's shape prescribes:
#
#   ratls-embed-capi.so      -buildmode=c-shared, loaded by
#                            the host example with dlopen
#   ratls-embed-goplugin.so  -buildmode=plugin, loaded by the
#                            host example with plugin.Open
#
# The scenario is identical on both routes: the full client
# lifecycle (authentication with no client id, message-form
# and streaming-form traffic, context round trips, replay and
# binding refusals, ordered and disconnect ends, the surface
# audit, close). Each run's output lands in a log next to this
# script's directory, in seg30-logs/ at the repository's
# scratch root when run from the segment worktree.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${SEG30_OUT:-$HOME/workspace/sgx-test/seg30-build}
LOGS=${SEG30_LOGS:-$HOME/workspace/sgx-test/seg30-logs}
mkdir -p "$OUT" "$LOGS"

export CGO_ENABLED=1
cd "$ROOT"

echo "== building the C-route library (ratls-embed-capi.so)"
go build -buildmode=c-shared -o "$OUT/ratls-embed-capi.so" ./cmd/ratls-embed-capi

echo "== building the Go-plugin-route library (ratls-embed-goplugin.so)"
go build -buildmode=plugin -o "$OUT/ratls-embed-goplugin.so" ./cmd/ratls-embed-goplugin

echo "== building the host examples"
go build -o "$OUT/embed-host-capi" ./examples/embed-host/capi
go build -o "$OUT/embed-host-goplugin" ./examples/embed-host/goplugin

echo "== running the scenario on the C route"
"$OUT/embed-host-capi" "$OUT/ratls-embed-capi.so" 2>&1 | tee "$LOGS/capi.log"

echo "== running the scenario on the Go plugin route"
"$OUT/embed-host-goplugin" "$OUT/ratls-embed-goplugin.so" 2>&1 | tee "$LOGS/goplugin.log"

echo "== both routes passed"
