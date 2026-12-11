#!/usr/bin/env bash
# Contract-mode end-to-end run: the real services against a real
# local chain (Hardhat node), with the registry contract as the
# only configuration source. Exercises, in order:
#
#   1. deployment and population of the MeasurementRegistry
#      contract (measurement lists plus rpc, chainId, nodes and
#      tcbPolicy configuration entries);
#   2. db1 bootstrapping and db2 joining through the contract node
#      list, the framework host configured from the contract only,
#      and the full app client flow;
#   3. outage: with the chain stopped, a restarted framework host
#      holds no configuration and serves nothing (it connects to
#      the contract first and to the database only once it holds a
#      configuration; there is no pre-configuration database
#      connection). The database nodes keep their persisted
#      configuration. When the chain returns with the contract
#      restored to the persisted version, the host resolves and
#      serves again;
#   4. migration: a successor contract is deployed and pointed to,
#      and the running services follow it (the cached configuration
#      row names the successor, and the app flow still succeeds);
#   5. mismatch: an extra database node whose resolved
#      configuration differs from the cluster's does not join.
#      The node is pointed at an independent registry contract
#      (same measurement lists, its own configuration): its
#      configuration identity differs, so the cluster refuses it.
#      A node pointed at the superseded contract is not a mismatch
#      case: readers follow the successor pointer by design, so
#      such a node migrates and joins with the current
#      configuration. Step 5 therefore uses the independent
#      contract, which is the configuration mismatch the gate
#      exists for.
#   6. client self-update: a test client account registers its
#      measurement on the current (successor) contract, then the
#      Go helper EthRegistry.UpdateMyClientMeasurement replaces
#      it; the contract's client list afterwards holds the new
#      measurement and not the old one.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

W=$(mktemp -d "$HOME/workspace/.e2e-contract.XXXXXX")
echo "workdir: $W"
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  pkill -f "hardhat node" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

RPC=http://127.0.0.1:8545
CHAIN_ID=31337
DBM=0x1111111111111111111111111111111111111111111111111111111111111111
CLM=0x2222222222222222222222222222222222222222222222222222222222222222
NODES_ONE="[{\"raft\":\"localhost:4002\",\"http\":\"localhost:4001\"}]"
NODES_FULL="[{\"raft\":\"localhost:4002\",\"http\":\"localhost:4001\"},{\"raft\":\"localhost:4102\",\"http\":\"localhost:4101\"}]"
TCB_POLICY_JSON='{"allowedStatuses":["UpToDate"],"qeAllowedStatuses":["UpToDate"]}'

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-host" ./cmd/ratls-host
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/e2e-jwks" ./tools/e2e-jwks
go build -o "$W/e2e-appclient" ./tools/e2e-appclient
go build -o "$W/e2e-configdump" ./tools/e2e-configdump
go build -o "$W/e2e-clientreg" ./tools/e2e-clientreg
go build -buildmode=c-shared -o "$W/business.so" ./examples/business-plugin

"$W/ratls-softauth" -out "$W/auth" -measurements "$DBM,$CLM" -names db,host

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18100 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18100"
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

stop_chain() {
  kill -TERM -"$CHAIN_PID" 2>/dev/null || true
  for i in $(seq 1 20); do
    if ! curl -s --max-time 2 -X POST -H 'content-type: application/json' \
        --data '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}' "$RPC" >/dev/null 2>&1; then
      echo "chain: stopped"
      return 0
    fi
    sleep 0.5
  done
  echo "chain did not stop"; return 1
}

deploy_and_setup() {
  # $1 = node list JSON. Prints the contract address on stdout.
  local addr
  addr=$(ACTION=deploy admin | grep '^ADDR=' | cut -d= -f2)
  RPC_URL="$RPC" CHAIN_ID="$CHAIN_ID" NODES_JSON="$1" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
    DBM="$DBM" CLM="$CLM" ACTION=setup CONTRACT="$addr" admin > "$W/setup.log" 2>&1
  grep -q SETUP_DONE "$W/setup.log"
  echo "$addr"
}

start_host_nowait() {
  RATLS_HOST_PORT=3000 \
  RATLS_HOST_PLUGIN="$W/business.so" \
  RATLS_HOST_PLUGINS_ALLOWED="$W/business.so" \
  RATLS_HOST_DB_ADDRS="localhost:4001" \
  RATLS_SOFT_NODE_FILE="$W/auth/node-host.json" \
  RATLS_REGISTRY_RPC="$RPC" \
  RATLS_CONTRACT_ADDR="$C1" \
  RATLS_CHAIN_ID="$CHAIN_ID" \
  RATLS_GOOGLE_CLIENT_IDS=test-client-id \
  RATLS_GOOGLE_JWKS_URL="http://127.0.0.1:18080/jwks.json" \
  "$W/ratls-host" > "$1" 2>&1 &
  HOST_PID=$!
}

start_host() {
  start_host_nowait "$1"
  for i in $(seq 1 100); do
    grep -q "serving app clients" "$1" && break || sleep 0.4
  done
  grep -q "serving app clients" "$1"
}

run_app() {
  "$W/e2e-appclient" -base http://127.0.0.1:3000 -mint http://127.0.0.1:18080/token \
    -root "$W/auth/root.pem" -expect "$CLM" -user user-123 -note "$1"
}

config_row() {
  "$W/e2e-configdump" "$RPC" "$C1" "$CHAIN_ID" "$W/auth/node-host.json" "localhost:4001" 2>/dev/null || true
}

# ---------------------------------------------------------------------------
# 1. Chain, contract deployment and population.
# ---------------------------------------------------------------------------
start_chain
C1=$(deploy_and_setup "$NODES_ONE")
echo "contract: $C1"

# ---------------------------------------------------------------------------
# 2. Services from the contract only.
# ---------------------------------------------------------------------------
"$W/rqlited" -node-id db1 -http-addr localhost:4001 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-rpc "$RPC" -ratls-contract-addr "$C1" -ratls-chain-id "$CHAIN_ID" \
  -ratls-refresh 5s \
  "$W/dbdata" > "$W/rqlited.log" 2>&1 &
for i in $(seq 1 75); do
  grep -q "service listening on" "$W/rqlited.log" && break || sleep 0.4
done
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "db1: up, contract mode"

# Grow the contract node list to both nodes; db1 adopts the new
# configuration version (its cached row proves it), then db2 joins
# through the list.
RPC_URL="$RPC" CHAIN_ID="$CHAIN_ID" NODES_JSON="$NODES_FULL" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
  DBM="$DBM" CLM="$CLM" ACTION=setup CONTRACT="$C1" admin > "$W/setup2.log" 2>&1
grep -q SETUP_DONE "$W/setup2.log"
for i in $(seq 1 40); do
  ROW=$(config_row)
  echo "$ROW" | grep -q '"version":2' && break || sleep 3
done
echo "$ROW" | grep -q '"version":2' && echo "db1: adopted node list configuration (version 2)"

"$W/rqlited" -node-id db2 -http-addr localhost:4101 -raft-addr localhost:4102 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-rpc "$RPC" -ratls-contract-addr "$C1" -ratls-chain-id "$CHAIN_ID" \
  -ratls-refresh 5s \
  "$W/dbdata2" > "$W/rqlited2.log" 2>&1 &
for i in $(seq 1 75); do
  grep -q "successfully joined cluster" "$W/rqlited2.log" && break || sleep 0.4
done
grep -q "successfully joined cluster" "$W/rqlited2.log" && echo "db2: joined cluster through the contract node list"

"$W/e2e-jwks" 127.0.0.1:18080 test-client-id user-123 > "$W/jwks.out" 2>"$W/jwks.log" &
sleep 1

start_host "$W/host.log"
grep -q "business library" "$W/host.log" && echo "host: up, contract mode"
run_app "hello-from-contract-e2e"
echo "app flow: OK against contract configuration"

# ---------------------------------------------------------------------------
# 3. Outage: chain down, host restarted. The host connects to the
#    contract first and holds no configuration while the chain is
#    down, so it serves nothing; the database nodes keep running
#    on their persisted configuration.
# ---------------------------------------------------------------------------
stop_chain
kill "$HOST_PID" 2>/dev/null || true
wait "$HOST_PID" 2>/dev/null || true
start_host_nowait "$W/host2.log"
sleep 6
if grep -q "serving app clients" "$W/host2.log"; then
  echo "OUTAGE PROOF FAILED: the host served without a resolved configuration"
  exit 1
fi
if run_app "hello-during-chain-outage" 2>/dev/null; then
  echo "OUTAGE PROOF FAILED: the app flow succeeded while the host held no configuration"
  exit 1
fi
echo "host: restarted with the chain down, holds no configuration and serves nothing"

# The chain comes back as a fresh node; redeploying the same
# contract from the same account reproduces the same address. The
# configuration is written twice, as it was before the outage, so
# the restored contract stands at version 2, the version the
# database holds persisted: versions only ever move upward, and a
# redeployed contract at a lower version would be a rollback the
# database side refuses to follow.
start_chain
C1_AGAIN=$(deploy_and_setup "$NODES_FULL")
[ "$C1_AGAIN" = "$C1" ] || { echo "redeployed contract address $C1_AGAIN != $C1"; exit 1; }
RPC_URL="$RPC" CHAIN_ID="$CHAIN_ID" NODES_JSON="$NODES_FULL" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
  DBM="$DBM" CLM="$CLM" ACTION=setup CONTRACT="$C1" admin > "$W/setup3.log" 2>&1
grep -q "SETUP_DONE version=2" "$W/setup3.log"
echo "contract: redeployed identically at $C1, restored to version 2"
for i in $(seq 1 60); do
  grep -q "serving app clients" "$W/host2.log" && break || sleep 1
done
grep -q "serving app clients" "$W/host2.log"
run_app "hello-after-chain-return"
echo "app flow: OK after the chain returned"

# ---------------------------------------------------------------------------
# 4. Migration to a successor contract.
# ---------------------------------------------------------------------------
C2=$(RPC_URL="$RPC" CHAIN_ID="$CHAIN_ID" NODES_JSON="$NODES_FULL" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
  DBM="$DBM" CLM="$CLM" ACTION=migrate OLD="$C1" admin | grep '^ADDR=' | cut -d= -f2)
echo "successor contract: $C2"
C2_HEX=$(echo "${C2#0x}" | tr 'A-F' 'a-f')
ROW=""
for i in $(seq 1 40); do
  ROW=$(config_row)
  echo "$ROW" | tr 'A-F' 'a-f' | grep -q "$C2_HEX" && break || sleep 3
done
echo "$ROW" | tr 'A-F' 'a-f' | grep -q "$C2_HEX" || { echo "cached configuration did not follow migration: $ROW"; exit 1; }
echo "migration: cached configuration names the successor"
for i in $(seq 1 40); do
  if run_app "hello-after-migration"; then break; fi
  sleep 3
done
run_app "hello-after-migration-final"
echo "app flow: OK after migration"

# ---------------------------------------------------------------------------
# 5. Mismatch: a node resolving a different configuration.
# ---------------------------------------------------------------------------
C3=$(deploy_and_setup "$NODES_FULL")
echo "independent contract: $C3"
"$W/rqlited" -node-id db3 -http-addr localhost:4201 -raft-addr localhost:4202 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-rpc "$RPC" -ratls-contract-addr "$C3" -ratls-chain-id "$CHAIN_ID" \
  -ratls-refresh 5s \
  "$W/dbdata3" > "$W/rqlited3.log" 2>&1 &
DB3_PID=$!
for i in $(seq 1 45); do
  if grep -q "successfully joined cluster" "$W/rqlited3.log"; then
    echo "MISMATCH PROOF FAILED: db3, resolving a different configuration, joined the cluster"
    exit 1
  fi
  if ! kill -0 "$DB3_PID" 2>/dev/null; then break; fi
  sleep 2
done
if grep -q "successfully joined cluster" "$W/rqlited3.log"; then
  echo "MISMATCH PROOF FAILED: db3, resolving a different configuration, joined the cluster"
  exit 1
fi
grep -q "failed to join cluster" "$W/rqlited3.log" && echo "mismatch: db3 was refused by the cluster"
kill "$DB3_PID" 2>/dev/null || true
# The cluster itself is untouched: the app flow still succeeds
# against the two original nodes.
run_app "hello-after-mismatch-attempt"
echo "app flow: OK after the mismatch attempt"

# ---------------------------------------------------------------------------
# 6. Client self-update through the Go registry helper.
# ---------------------------------------------------------------------------
OLDCM=0x4444444444444444444444444444444444444444444444444444444444444444
NEWCM=0x5555555555555555555555555555555555555555555555555555555555555555
CLIENT_MEAS="$OLDCM" CLIENT_KEY_FILE="$W/client-key.txt" ACTION=register-client CONTRACT="$C2" \
  admin > "$W/register-client.log" 2>&1
grep -q REGISTER_DONE "$W/register-client.log"
"$W/e2e-clientreg" -rpc "$RPC" -contract "$C2" -key-file "$W/client-key.txt" \
  -old "$OLDCM" -new "$NEWCM" > "$W/clientreg.out" 2>&1 || { cat "$W/clientreg.out"; exit 1; }
grep -q "CLIENT_MEASUREMENT $NEWCM" "$W/clientreg.out"
if grep -q "CLIENT_MEASUREMENT $OLDCM" "$W/clientreg.out"; then
  echo "CLIENT UPDATE FAILED: old measurement still in the client list"
  cat "$W/clientreg.out"
  exit 1
fi
grep -q "CLIENT_MEASUREMENT $CLM" "$W/clientreg.out"
echo "client update: Go helper replaced the registered client measurement on the successor contract"

echo "E2E CONTRACT PASS"
