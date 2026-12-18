#!/bin/sh
# build.sh: build the embedded form's three library routes
# and their host examples, and run each route's scenario end
# to end.
#
# The library routes are the form's three compilations of
# the one entrypoint package cmd/ratls, selected by Go build
# tags, the language's own mechanism, never by which
# directory the script points at:
#
#   ratls-embed-capi.so      -tags "ratls_embed
#                            ratls_embed_capi"
#                            -buildmode=c-shared, loaded by
#                            the host example with dlopen
#   ratls-embed-goplugin.so  -tags "ratls_embed
#                            ratls_embed_goplugin"
#                            -buildmode=plugin, loaded by the
#                            host example with plugin.Open
#   libratls-embed.a         -tags "ratls_embed
#                            ratls_embed_capi"
#                            -buildmode=c-archive, linked
#                            into the static host example
#                            (examples/embed-host/static, a C
#                            program) when that host is built;
#                            no library file exists at run
#                            time on this route
#
# The c-shared and c-archive routes are one source file and
# one tag set; only the build mode differs. The static
# route's host is a C program: a static archive carries its
# own Go runtime, so its host must not be a Go program.
#
# The scenario on the two dynamic routes is the shared host
# scenario (examples/embed-host/driver), identical on both:
# the full client lifecycle (authentication with no client
# id, message-form and streaming-form traffic, context round
# trips, replay and binding refusals, ordered and disconnect
# ends, the surface audit, close). The static route runs the
# part of the scenario its C host can drive through the C
# table alone (bootstrap, one login challenge, close); its
# header in examples/embed-host/static/main.c says why. Each
# run's output lands in a log next to this script's
# directory, in seg30-logs/ at the repository's scratch root
# when run from the segment worktree.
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

echo "== building the static-route library (libratls-embed.a)"
go build -tags "ratls_embed ratls_embed_capi" -buildmode=c-archive -o "$OUT/libratls-embed.a" ./cmd/ratls

echo "== building the host examples"
go build -o "$OUT/embed-host-capi" ./examples/embed-host/capi
go build -o "$OUT/embed-host-goplugin" ./examples/embed-host/goplugin

echo "== building the static host example (the archive links into it)"
gcc -I"$ROOT/embedapi" -o "$OUT/embed-host-static" \
  "$ROOT/examples/embed-host/static/main.c" "$OUT/libratls-embed.a" \
  -lm -lpthread -ldl

echo "== running the scenario on the C route"
"$OUT/embed-host-capi" "$OUT/ratls-embed-capi.so" 2>&1 | tee "$LOGS/capi.log"

echo "== running the scenario on the Go plugin route"
"$OUT/embed-host-goplugin" "$OUT/ratls-embed-goplugin.so" 2>&1 | tee "$LOGS/goplugin.log"

echo "== running the scenario on the static route"
# The static host's data directory is this script's scratch:
# a fresh one per run, as the dynamic routes' hosts make for
# themselves, because the node's bootstrap is a new-cluster
# operation and refuses a directory a previous run populated.
rm -rf "$OUT/data-static"
EMBED_STATIC_DATA_DIR="$OUT/data-static" "$OUT/embed-host-static" 2>&1 | tee "$LOGS/static.log"

echo "== all routes passed"
