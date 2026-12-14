#!/usr/bin/env bash
# Go module downloads go through a fast proxy (the same
# GOPROXY the image build sets in docker/Dockerfile).
export GOPROXY=https://goproxy.cn,direct
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"
W=/tmp/e2e-manual
rm -rf "$W"; mkdir -p "$W"
go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-host" ./cmd/ratls-host
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
(cd examples/business-plugin-go && go build -buildmode=c-shared -o "$W/business.so" ./cmd/capi)
M=0x1111111111111111111111111111111111111111111111111111111111111111
"$W/ratls-softauth" -out "$W/auth" -measurements "$M" -names node >/dev/null

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18104 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18104"
sleep 0.5
printf '{"nodeMeasurements": ["%s"]}' "$M" > "$W/registry.json"
nohup "$W/rqlited" -node-id db1 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-file "$W/registry.json" "$W/dbdata" > "$W/rqlited.log" 2>&1 &
sleep 6
RATLS_HOST_PORT=3000 RATLS_HOST_PLUGIN="$W/business.so" \
RATLS_HOST_DB_SOCKET="$W/dbdata/db.sock" \
RATLS_SOFT_NODE_FILE="$W/auth/node-node.json" \
RATLS_REGISTRY_FILE="$W/registry.json" \
RATLS_GOOGLE_CLIENT_IDS=test-client-id \
nohup "$W/ratls-host" > "$W/host.log" 2>&1 &
sleep 5
tail -3 "$W/host.log"
echo "stack up (workdir $W)"
