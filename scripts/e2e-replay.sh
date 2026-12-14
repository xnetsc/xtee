#!/usr/bin/env bash
# Go module downloads go through a fast proxy (the same
# GOPROXY the image build sets in docker/Dockerfile).
export GOPROXY=https://goproxy.cn,direct
# Replay protection of the app session channel, end to end: the
# app client seals one POST /notes request and submits it twice
# verbatim; the node's gateway must accept the first submission
# and reject the second as a replay, and the note must be stored
# exactly once. Runs the same stack as scripts/e2e.sh (one
# combined node, example business library, fake Google JWKS).
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

W=$(mktemp -d "$HOME/workspace/.e2e.XXXXXX")
echo "workdir: $W"
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

M=0x1111111111111111111111111111111111111111111111111111111111111111

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-host" ./cmd/ratls-host
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/e2e-jwks" ./tools/e2e-jwks
go build -o "$W/e2e-appclient" ./tools/e2e-appclient
(cd examples/business-plugin-go && go build -buildmode=c-shared -o "$W/business.so" ./cmd/capi)

"$W/ratls-softauth" -out "$W/auth" -measurements "$M" -names node

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18097 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18097"
sleep 0.5
cat > "$W/registry.json" <<EOF
{"nodeMeasurements": ["$M"]}
EOF

# Database service with RA-TLS.
"$W/rqlited" -node-id db1 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata" > "$W/rqlited.log" 2>&1 &
for i in $(seq 1 50); do
  grep -q "service listening on" "$W/rqlited.log" && break || sleep 0.4
done
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "node database: RA-TLS enabled"

# Fake Google JWKS + token minter.
"$W/e2e-jwks" 127.0.0.1:18080 test-client-id user-123 > "$W/jwks.out" 2>"$W/jwks.log" &
sleep 1

# The node's gateway with the example business library.
RATLS_HOST_PORT=3000 \
RATLS_HOST_PLUGIN="$W/business.so" \
RATLS_HOST_PLUGINS_ALLOWED="$W/business.so" \
RATLS_HOST_DB_SOCKET="$W/dbdata/db.sock" \
RATLS_SOFT_NODE_FILE="$W/auth/node-node.json" \
RATLS_REGISTRY_FILE="$W/registry.json" \
RATLS_GOOGLE_CLIENT_IDS=test-client-id \
RATLS_GOOGLE_JWKS_URL="http://127.0.0.1:18080/jwks.json" \
"$W/ratls-host" > "$W/host.log" 2>&1 &
for i in $(seq 1 75); do
  grep -q "serving app clients" "$W/host.log" && break || sleep 0.4
done
grep -q "business library" "$W/host.log" && echo "gateway: business library started"

"$W/e2e-appclient" -base http://127.0.0.1:3000 \
  -mint http://127.0.0.1:18080/token \
  -root "$W/auth/root.pem" \
  -expect "$M" \
  -user user-123 \
  -note "replay-note" \
  -replay
echo "E2E REPLAY PASS"
