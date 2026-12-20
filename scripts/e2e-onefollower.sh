#!/usr/bin/env bash
# Go module downloads go through a fast proxy (the same
# GOPROXY the image build sets in docker/Dockerfile).
export GOPROXY=https://goproxy.cn,direct
# One-follower-per-node end-to-end run: the combined node's two
# programs (database and host) share ONE config cache file, so
# the host consumes the same persisted record and anti-rollback
# floor as the database program.
#
# Scenario: a predecessor contract P names a successor S (admin
# migrate). A node first runs against S and writes its cache
# file naming S. The node is then restarted with its bootstrap
# (manifest) pointer aimed at a DEAD RPC endpoint and at P: the
# cache record is the only live pointer. The whole node must
# start — database and gateway — and the gateway must serve.
# Before the fix, the host ran its follower WITHOUT the cache
# file: its gate first-dialed the dead manifest pointer, failed
# its startup resolution, and exited, killing the node even
# though the database half had resolved S from the cache.
#
# The companion property — a chain presenting a lower version
# than the cache gives both halves the same configuration
# identity — is pinned at the follower level by
# TestTwoFollowersShareOneCacheRecord in internal/registry.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

W=$(mktemp -d "$HOME/workspace/.e2e-onefollower.XXXXXX")
echo "workdir: $W"
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  pkill -f "hardhat node" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

RPC=http://127.0.0.1:8545
DEAD_RPC=http://127.0.0.1:59999
CHAIN_ID=31337
M=0x1111111111111111111111111111111111111111111111111111111111111111
NODES_JSON="[\"localhost:4052\"]"
TCB_POLICY_JSON='{"allowedStatuses":["UpToDate"],"qeAllowedStatuses":["UpToDate"]}'

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-host" ./cmd/ratls-host
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/e2e-jwks" ./tools/e2e-jwks
go build -o "$W/e2e-appclient" ./tools/e2e-appclient
(cd examples/business-plugin-go && go build -buildmode=c-shared -o "$W/business.so" ./cmd/capi)

"$W/ratls-softauth" -out "$W/auth" -measurements "$M" -names node

python3 scripts/collateral-server.py "$W/auth/collateral" 18106 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18106"
sleep 0.5

admin() {
  (cd contracts && env "$@" npx hardhat run scripts/admin.js --network localhost)
}

start_chain() {
  setsid bash -c "cd '$PWD/contracts' && exec npx hardhat node --hostname 127.0.0.1 --port 8545" > "$W/chain.log" 2>&1 &
  CHAIN_PID=$!
  for i in $(seq 1 60); do
    if curl -s --max-time 2 -X POST -H 'content-type: application/json' \
        --data '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}' "$RPC" 2>/dev/null | grep -q 0x7a69; then
      echo "chain: up (pid $CHAIN_PID)"
      return 0
    fi
    sleep 1
  done
  echo "chain did not start"; cat "$W/chain.log"; return 1
}

# start_db <bootstrap-rpc> <bootstrap-contract> <log>
start_db() {
  "$W/rqlited" -node-id db1 -raft-addr localhost:4052 \
    -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
    -ratls-registry-rpc "$1" -ratls-contract-addr "$2" -ratls-chain-id "$CHAIN_ID" \
    -ratls-refresh 5s \
    -ratls-config-cache "$W/dbdata/ratls-config.json" \
    "$W/dbdata" > "$3" 2>&1 &
  DB_PID=$!
  for i in $(seq 1 75); do
    grep -q "service listening on" "$3" && break || sleep 0.4
  done
  grep -q "service listening on" "$3"
}

# start_host <bootstrap-rpc> <bootstrap-contract> <log>
start_host() {
  RATLS_HOST_PORT=3050 \
  RATLS_HOST_PLUGIN="$W/business.so" \
  RATLS_HOST_PLUGINS_ALLOWED="$W/business.so" \
  RATLS_HOST_DB_SOCKET="$W/dbdata/db.sock" \
  RATLS_HOST_CONFIG_CACHE="$W/dbdata/ratls-config.json" \
  RATLS_SOFT_NODE_FILE="$W/auth/node-node.json" \
  RATLS_REGISTRY_RPC="$1" \
  RATLS_CONTRACT_ADDR="$2" \
  RATLS_CHAIN_ID="$CHAIN_ID" \
  RATLS_GOOGLE_CLIENT_IDS=test-client-id \
  RATLS_GOOGLE_JWKS_URL="http://127.0.0.1:18086/jwks.json" \
  "$W/ratls-host" > "$3" 2>&1 &
  HOST_PID=$!
  for i in $(seq 1 100); do
    grep -q "serving app clients" "$3" && break || sleep 0.4
  done
  grep -q "serving app clients" "$3"
}

run_app() {
  "$W/e2e-appclient" -base "http://127.0.0.1:3050" -mint http://127.0.0.1:18086/token \
    -root "$W/auth/root.pem" -expect "$M" -user user-123 -note "$1"
}

# ---------------------------------------------------------------------------
# Chain, predecessor, successor.
# ---------------------------------------------------------------------------
start_chain
P=$(ACTION=deploy admin | grep '^ADDR=' | cut -d= -f2)
RPC_URL="$RPC" CHAIN_ID="$CHAIN_ID" NODES_JSON="$NODES_JSON" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
  NODEM="$M" ACTION=setup CONTRACT="$P" admin > "$W/setup.log" 2>&1
grep -q SETUP_DONE "$W/setup.log"
S=$(RPC_URL="$RPC" CHAIN_ID="$CHAIN_ID" NODES_JSON="$NODES_JSON" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
  NODEM="$M" ACTION=migrate OLD="$P" admin | grep '^ADDR=' | cut -d= -f2)
echo "predecessor: $P  successor: $S"

"$W/e2e-jwks" 127.0.0.1:18086 test-client-id user-123 > "$W/jwks.out" 2>"$W/jwks.log" &
sleep 1

# ---------------------------------------------------------------------------
# Baseline: the node runs against the successor and writes its
# cache file naming the successor.
# ---------------------------------------------------------------------------
start_db "$RPC" "$S" "$W/db1.log"
start_host "$RPC" "$S" "$W/host1.log"
run_app "baseline-against-successor"
echo "baseline: node up against the successor, gateway serves"
ROW=$(cat "$W/dbdata/ratls-config.json")
echo "$ROW" | grep -qi "$(echo "$S" | tr 'A-F' 'a-f')" || { echo "cache file does not name the successor: $ROW"; exit 1; }
echo "baseline: the node's cache file names the successor"
kill "$DB_PID" "$HOST_PID" 2>/dev/null || true
wait "$DB_PID" 2>/dev/null || true
wait "$HOST_PID" 2>/dev/null || true
sleep 1

# ---------------------------------------------------------------------------
# Restart with the bootstrap pointer dead and aimed at the
# predecessor: the cache record is the only live pointer, for
# BOTH halves. The whole node must start and the gateway must
# serve.
# ---------------------------------------------------------------------------
start_db "$DEAD_RPC" "$P" "$W/db2.log"
start_host "$DEAD_RPC" "$P" "$W/host2.log"
echo "restart: whole node started with a dead bootstrap pointer, from the cache record alone"
run_app "served-from-cache-pointed-successor"
echo "restart: gateway serves against the successor the cache names"
kill "$DB_PID" "$HOST_PID" 2>/dev/null || true

echo "e2e-onefollower PASS"
