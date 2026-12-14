#!/usr/bin/env bash
# Go module downloads go through a fast proxy (the same
# GOPROXY the image build sets in docker/Dockerfile).
export GOPROXY=https://goproxy.cn,direct
# Log hygiene end-to-end run. The rule under test: printed service
# logs contain no sensitive information. The run stands up the same
# stack as scripts/e2e.sh (two combined nodes, example business
# library, fake OAuth minter) and drives it with
# tools/e2e-logscan-client, which performs the genuine app client
# flow and reports the two secret values it used: the identity
# token submitted to /auth and the derived session key (in the
# base64 form the database stores and in hex). The script then
# scans every captured service log (both nodes' databases and
# gateways) for those exact values and fails if any appears.
#
# The minter's own output is not scanned: it is a test fixture that
# prints a token by design, not a service. The client's output is
# the source of the scanned values, so it is not scanned either.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

W=$(mktemp -d "$HOME/workspace/.e2e-logscan.XXXXXX")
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
go build -o "$W/e2e-logscan-client" ./tools/e2e-logscan-client
(cd examples/business-plugin-go && go build -buildmode=c-shared -o "$W/business.so" ./cmd/capi)

"$W/ratls-softauth" -out "$W/auth" -measurements "$M" -names node

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18096 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18096"
sleep 0.5
cat > "$W/registry.json" <<EOF
{"nodeMeasurements": ["$M"]}
EOF

"$W/rqlited" -node-id db1 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata" > "$W/rqlited.log" 2>&1 &
for i in $(seq 1 50); do
  grep -q "service listening on" "$W/rqlited.log" && break || sleep 0.4
done

"$W/rqlited" -node-id db2 -raft-addr localhost:4102 \
  -join localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata2" > "$W/rqlited2.log" 2>&1 &
for i in $(seq 1 75); do
  grep -q "successfully joined cluster" "$W/rqlited2.log" && break || sleep 0.4
done
grep -q "successfully joined cluster" "$W/rqlited2.log" && echo "node2 database: joined cluster"

"$W/e2e-jwks" 127.0.0.1:18080 test-client-id user-123 > "$W/jwks.out" 2>"$W/jwks.log" &
sleep 1

start_host() { # $1 = port, $2 = db data dir, $3 = log
  RATLS_HOST_PORT="$1" \
  RATLS_HOST_PLUGIN="$W/business.so" \
  RATLS_HOST_PLUGINS_ALLOWED="$W/business.so" \
  RATLS_HOST_DB_SOCKET="$2/db.sock" \
  RATLS_SOFT_NODE_FILE="$W/auth/node-node.json" \
  RATLS_REGISTRY_FILE="$W/registry.json" \
  RATLS_GOOGLE_CLIENT_IDS=test-client-id \
  RATLS_GOOGLE_JWKS_URL="http://127.0.0.1:18080/jwks.json" \
  "$W/ratls-host" > "$3" 2>&1 &
  for i in $(seq 1 75); do
    grep -q "serving app clients" "$3" && break || sleep 0.4
  done
  grep -q "business library" "$3"
}

start_host 3000 "$W/dbdata" "$W/host.log"
echo "node1 gateway: business library started"
start_host 3100 "$W/dbdata2" "$W/host2.log"
echo "node2 gateway: business library started"

"$W/e2e-logscan-client" -base http://127.0.0.1:3000 \
  -mint http://127.0.0.1:18080/token \
  -root "$W/auth/root.pem" \
  -expect "$M" \
  -user user-123 \
  -note "logscan-note" > "$W/client.out" 2>&1
grep -q "E2E APP FLOW PASS" "$W/client.out" && echo "app flow: pass"

TOKEN=$(sed -n 's/^TOKEN //p' "$W/client.out")
KEY_B64=$(sed -n 's/^SESSIONKEY_B64 //p' "$W/client.out")
KEY_HEX=$(sed -n 's/^SESSIONKEY_HEX //p' "$W/client.out")
[ -n "$TOKEN" ] && [ -n "$KEY_B64" ] && [ -n "$KEY_HEX" ] || {
  echo "client did not report the values to scan for" >&2
  cat "$W/client.out" >&2
  exit 1
}

# Give background log lines a moment to flush, then scan the
# service logs for the exact secret values.
sleep 1
fail=0
for log in "$W/rqlited.log" "$W/rqlited2.log" "$W/host.log" "$W/host2.log"; do
  [ -s "$log" ] || { echo "log $log is empty, scan would prove nothing" >&2; exit 1; }
  for value in "$TOKEN" "$KEY_B64" "$KEY_HEX"; do
    if grep -F -q "$value" "$log"; then
      echo "SENSITIVE VALUE FOUND in $log" >&2
      fail=1
    fi
  done
done
[ "$fail" -eq 0 ] || exit 1
echo "log scan: identity token and session key absent from all service logs"
echo "E2E LOGSCAN PASS"
