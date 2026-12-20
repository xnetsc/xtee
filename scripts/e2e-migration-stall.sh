#!/usr/bin/env bash
# Go module downloads go through a fast proxy (the same
# GOPROXY the image build sets in docker/Dockerfile).
export GOPROXY=https://goproxy.cn,direct
# Migration-stall end-to-end run: a three-level contract chain
# A -> B -> C where C is a deployed contract whose level can
# never be adopted (its chainId configuration entry names a
# different chain than the endpoint serves, so the level read
# fails its chain check), against
# a real local chain (Hardhat node). A combined node
# bootstrapped only at A must resolve to B: B is
# the last level whose adoption completes before the walk stalls
# at C. Resolution must not fall back to A (the record from before
# the walk) and must not fail.
#
# Chain state built by the script:
#   A: populated, config version 3, successor B
#   B: populated with a higher configuration (version 5) and its
#      own node list, successor C
#   C: a deployed contract whose chainId entry disagrees with
#      the chain, so its level is never adopted and the walk
#      stalls after B. (C must be a real contract: setSuccessor
#      rejects codeless addresses.)
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

W=$(mktemp -d "$HOME/workspace/.e2e-migration-stall.XXXXXX")
echo "workdir: $W"
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  pkill -f "hardhat node" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

RPC=http://127.0.0.1:8545
CHAIN_ID=31337
M=0x1111111111111111111111111111111111111111111111111111111111111111
NODES="[\"localhost:4002\"]"
TCB_POLICY_JSON='{"allowedStatuses":["UpToDate"],"qeAllowedStatuses":["UpToDate"]}'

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
python3 scripts/collateral-server.py "$W/auth/collateral" 18101 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18101"
sleep 0.5

admin() {
  (cd contracts && env "$@" npx hardhat run scripts/admin.js --network localhost)
}

setsid bash -c "cd '$PWD/contracts' && exec npx hardhat node --hostname 127.0.0.1 --port 8545" > "$W/chain.log" 2>&1 &
CHAIN_PID=$!
for i in $(seq 1 60); do
  if curl -s --max-time 2 -X POST -H 'content-type: application/json' \
      --data '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}' "$RPC" 2>/dev/null | grep -q 0x7a69; then
    echo "chain: up (pid $CHAIN_PID)"
    break
  fi
  sleep 1
done
curl -s --max-time 2 -X POST -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}' "$RPC" | grep -q 0x7a69

# ---------------------------------------------------------------------------
# Build the A -> B -> C chain. Versions: A ends at 3 (setup's
# addNodeMeasurements and setConfig, then migrate's
# setSuccessor), B ends at 5 (deployed seeded at A's version 2,
# its population's addNodeMeasurements and setConfig, then
# setSuccessor), C is populated with a chainId entry naming the
# wrong chain, so no reader can ever adopt its level.
# ---------------------------------------------------------------------------
A=$(ACTION=deploy admin | grep '^ADDR=' | cut -d= -f2)
RPC_URL="$RPC" CHAIN_ID="$CHAIN_ID" NODES_JSON="$NODES" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
  NODEM="$M" ACTION=setup CONTRACT="$A" admin > "$W/setup-a.log" 2>&1
grep -q SETUP_DONE "$W/setup-a.log"
echo "contract A: $A"

B=$(RPC_URL="$RPC" CHAIN_ID="$CHAIN_ID" NODES_JSON="$NODES" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
  NODEM="$M" ACTION=migrate OLD="$A" admin | grep '^ADDR=' | cut -d= -f2)
echo "contract B: $B"

C_ADDR=$(ACTION=deploy admin | grep '^ADDR=' | cut -d= -f2)
RPC_URL="$RPC" CHAIN_ID=999 NODES_JSON="$NODES" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
  NODEM="$M" ACTION=setup CONTRACT="$C_ADDR" admin > "$W/setup-c.log" 2>&1
grep -q SETUP_DONE "$W/setup-c.log"
echo "contract C: $C_ADDR (deployed; its chainId entry names chain 999, so its level is unadoptable)"

ACTION=set-successor CONTRACT="$B" SUCCESSOR="$C_ADDR" admin > "$W/set-successor.log" 2>&1
grep -q SET_DONE "$W/set-successor.log"
echo "contract B successor: $C_ADDR"

# ---------------------------------------------------------------------------
# The database node bootstraps at A only.
# ---------------------------------------------------------------------------
"$W/rqlited" -node-id db1 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-rpc "$RPC" -ratls-contract-addr "$A" -ratls-chain-id "$CHAIN_ID" \
  -ratls-refresh 5s \
  -ratls-config-cache "$W/dbdata/ratls-config.json" \
  "$W/dbdata" > "$W/rqlited.log" 2>&1 &
for i in $(seq 1 75); do
  grep -q "service listening on" "$W/rqlited.log" && break || sleep 0.4
done
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "db1: up, bootstrapped at A only"

config_row() {
  cat "$W/dbdata/ratls-config.json" 2>/dev/null || true
}

B_HEX=$(echo "${B#0x}" | tr 'A-F' 'a-f')
ROW=""
for i in $(seq 1 40); do
  ROW=$(config_row)
  echo "$ROW" | tr 'A-F' 'a-f' | grep -q "\"contract\":\"0x$B_HEX\"" && break || sleep 3
done
echo "$ROW" | tr 'A-F' 'a-f' | grep -q "\"contract\":\"0x$B_HEX\"" || {
  echo "STALL SETTLE FAILED: cached configuration does not name B: $ROW"
  exit 1
}
echo "$ROW" | grep -q '"version":5' || {
  echo "STALL SETTLE FAILED: cached configuration is not B's version 5: $ROW"
  exit 1
}
echo "stall settle: cached configuration names B at version 5 (not A, not failure)"

# ---------------------------------------------------------------------------
# The node's gateway also bootstraps at A only; the full app flow
# proves the whole node settled on the same configuration (B).
# ---------------------------------------------------------------------------
"$W/e2e-jwks" 127.0.0.1:18080 test-client-id user-123 > "$W/jwks.out" 2>"$W/jwks.log" &
sleep 1

RATLS_HOST_PORT=3000 \
RATLS_HOST_PLUGIN="$W/business.so" \
RATLS_HOST_PLUGINS_ALLOWED="$W/business.so" \
RATLS_HOST_DB_SOCKET="$W/dbdata/db.sock" \
RATLS_SOFT_NODE_FILE="$W/auth/node-node.json" \
RATLS_REGISTRY_RPC="$RPC" \
RATLS_CONTRACT_ADDR="$A" \
RATLS_CHAIN_ID="$CHAIN_ID" \
RATLS_GOOGLE_CLIENT_IDS=test-client-id \
RATLS_GOOGLE_JWKS_URL="http://127.0.0.1:18080/jwks.json" \
"$W/ratls-host" > "$W/host.log" 2>&1 &
HOST_PID=$!
for i in $(seq 1 100); do
  grep -q "serving app clients" "$W/host.log" && break || sleep 0.4
done
grep -q "serving app clients" "$W/host.log"
echo "host: up, bootstrapped at A only"

"$W/e2e-appclient" -base http://127.0.0.1:3000 -mint http://127.0.0.1:18080/token \
  -root "$W/auth/root.pem" -expect "$M" -user user-123 -note "hello-from-migration-stall-e2e"
echo "app flow: OK against the stalled-at-B configuration"

echo "E2E MIGRATION STALL PASS"
