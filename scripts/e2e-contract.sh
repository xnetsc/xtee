#!/usr/bin/env bash
# Go module downloads go through a fast proxy (the same
# GOPROXY the image build sets in docker/Dockerfile).
export GOPROXY=https://goproxy.cn,direct
# Contract-mode end-to-end run: the real combined nodes against a
# real local chain (Hardhat node), with the registry contract as
# the only configuration source. Exercises, in order:
#
#   1. deployment and population of the MeasurementRegistry
#      contract (the one node measurement list plus rpc, chainId,
#      nodes and tcbPolicy configuration entries);
#   2. node1 (database + its gateway, one combined node)
#      bootstrapping from the contract while the contract node
#      list names one node; the list growing to three nodes:
#      node2 and node3 join through the list; node1 is killed
#      whole (database and gateway together, they are one node)
#      and the app flow still succeeds through node2's gateway;
#      node1 is restarted;
#   3. the connectivity model:
#      a. mid-run outage: with the chain stopped, the nodes stay
#         up and keep serving on the adopted state; the chain
#         returns (redeployed identically, restored, then bumped
#         one version) and the nodes adopt the bumped
#         configuration without a restart;
#      b. startup gate: with the chain down, the gateway process,
#         a database node with a cache, and a database node with
#         no cache each stay at the first contract resolution,
#         retrying without an attempt budget and never serving
#         (the node's one cache file never substitutes for a live
#         contract connection, and the manifest pointer is not
#         tried around the cache);
#      c. a chain that comes up on the 2nd startup attempt lets
#         the process start normally;
#   4. migration: a successor contract is deployed and pointed
#      to, and the running nodes follow it (node1's cache FILE
#      names the successor, and the app flow still succeeds);
#   5. mismatch: an extra database node whose resolved
#      configuration differs from the cluster's does not join.
#      The node is pointed at an independent registry contract
#      (same measurement list, its own configuration): its
#      configuration identity differs, so the cluster refuses it.
#      A node pointed at the superseded contract is not a mismatch
#      case: readers follow the successor pointer by design, so
#      such a node migrates and joins with the current
#      configuration. Step 5 therefore uses the independent
#      contract, which is the configuration mismatch the gate
#      exists for.
#   6. the one list: the configuration node1 resolved and cached
#      carries the node measurement list, and the app client
#      verifies the gateway's node against that same list (the
#      run_app calls throughout pass it as the expected set).
#      There is no second, client-side list any more.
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
M=0x1111111111111111111111111111111111111111111111111111111111111111
NODES_ONE="[\"localhost:4002\"]"
NODES_FULL="[\"localhost:4002\",\"localhost:4102\",\"localhost:4202\"]"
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
    NODEM="$M" ACTION=setup CONTRACT="$addr" admin > "$W/setup.log" 2>&1
  grep -q SETUP_DONE "$W/setup.log"
  echo "$addr"
}

setup_again() {
  # One more setup run against $C1: bumps the configuration
  # version by one.
  RPC_URL="$RPC" CHAIN_ID="$CHAIN_ID" NODES_JSON="$NODES_FULL" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
    NODEM="$M" ACTION=setup CONTRACT="$C1" admin > "$W/setup-again.log" 2>&1
  grep -q SETUP_DONE "$W/setup-again.log"
}

HOST_RPC="$RPC"
# start_host <log> <port> <db-data-dir>
start_host_nowait() {
  RATLS_HOST_PORT="$2" \
  RATLS_HOST_PLUGIN="$W/business.so" \
  RATLS_HOST_PLUGINS_ALLOWED="$W/business.so" \
  RATLS_HOST_DB_SOCKET="$3/db.sock" \
  RATLS_SOFT_NODE_FILE="$W/auth/node-node.json" \
  RATLS_REGISTRY_RPC="$HOST_RPC" \
  RATLS_CONTRACT_ADDR="$C1" \
  RATLS_CHAIN_ID="$CHAIN_ID" \
  RATLS_GOOGLE_CLIENT_IDS=test-client-id \
  RATLS_GOOGLE_JWKS_URL="http://127.0.0.1:18080/jwks.json" \
  "$W/ratls-host" > "$1" 2>&1 &
  HOST_PID=$!
}

start_host() {
  start_host_nowait "$1" "$2" "$3"
  # The wait covers a fresh node's formation flow: a node
  # whose contract list is non-empty follows, then announces,
  # before it bootstraps (the follow deadline alone is 60 s),
  # and the gateway serves only once the database has a
  # leader. Later starts return as soon as the line appears.
  for i in $(seq 1 300); do
    grep -q "serving app clients" "$1" && break || sleep 0.4
  done
  grep -q "serving app clients" "$1"
}

# run_app <gateway-port> <note>
run_app() {
  "$W/e2e-appclient" -base "http://127.0.0.1:$1" -mint http://127.0.0.1:18080/token \
    -root "$W/auth/root.pem" -expect "$M" -user user-123 -note "$2"
}

# config_row prints node1's configuration cache FILE (the node's
# one cache, in its encrypted directory).
config_row() {
  cat "$W/dbdata/ratls-config.json" 2>/dev/null || true
}

assert_startup_stall() {
  # logfile label pid -- with the chain down, the process must
  # still be alive at the contract gate after more logged
  # attempts than the old 3-attempt budget, having never served.
  # The caller kills the process once the assertion has run:
  # left alone it would wait at the gate forever, by design.
  local log=$1 label=$2 pid=$3 attempts=0 i
  for i in $(seq 1 60); do
    attempts=$(grep -c "gate contract: resolution attempt" "$log" || true)
    [ "$attempts" -ge 4 ] && break
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "$label: exited at the contract gate" >&2; cat "$log" >&2; exit 1
    fi
    sleep 0.5
  done
  [ "$attempts" -ge 4 ] || { echo "$label: only $attempts gate attempts logged, want at least 4 (past the old budget of 3)" >&2; cat "$log" >&2; exit 1; }
  kill -0 "$pid" 2>/dev/null || { echo "$label: exited at the contract gate after $attempts attempts" >&2; exit 1; }
  if grep -q "serving app clients" "$log" || grep -q "service listening on" "$log"; then
    echo "$label: served despite the chain being down at startup" >&2
    exit 1
  fi
  echo "$label: still retrying at the contract gate after $attempts attempts, never served"
}

start_db1() {
  "$W/rqlited" -node-id db1 -raft-addr localhost:4002 \
    -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
    -ratls-registry-rpc "$RPC" -ratls-contract-addr "$C1" -ratls-chain-id "$CHAIN_ID" \
    -ratls-refresh 5s \
    -ratls-config-cache "$W/dbdata/ratls-config.json" \
    "$W/dbdata" > "$1" 2>&1 &
  DB1_PID=$!
  for i in $(seq 1 75); do
    grep -q "service listening on" "$1" && break || sleep 0.4
  done
  grep -q "service listening on" "$1"
}

# start_db <node-id> <raft-addr> <data-dir> <log>
start_db() {
  "$W/rqlited" -node-id "$1" -raft-addr "$2" \
    -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
    -ratls-registry-rpc "$RPC" -ratls-contract-addr "$C1" -ratls-chain-id "$CHAIN_ID" \
    -ratls-refresh 5s \
    -ratls-config-cache "$3/ratls-config.json" \
    "$3" > "$4" 2>&1 &
}

# ---------------------------------------------------------------------------
# 1. Chain, contract deployment and population.
# ---------------------------------------------------------------------------
start_chain
C1=$(deploy_and_setup "$NODES_ONE")
echo "contract: $C1"

# ---------------------------------------------------------------------------
# 2. Combined nodes from the contract only.
# ---------------------------------------------------------------------------
start_db1 "$W/rqlited.log"
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "node1 database: up, contract mode"

"$W/e2e-jwks" 127.0.0.1:18080 test-client-id user-123 > "$W/jwks.out" 2>"$W/jwks.log" &
sleep 1

# Node1's gateway starts while the contract node list names ONE
# node.
start_host "$W/host.log" 3000 "$W/dbdata"
HOST1_PID=$HOST_PID
grep -q "business library" "$W/host.log" && echo "node1 gateway: up, contract mode, one-node list"
run_app 3000 "hello-from-contract-e2e"
echo "app flow: OK against the one-node list"

# Grow the contract node list to three nodes (version 4: each
# setup run is two version increments, addNodeMeasurements and
# setConfig). Node1 adopts it; its cache file proves it.
setup_again
for i in $(seq 1 40); do
  ROW=$(config_row)
  echo "$ROW" | grep -q '"version":4' && break || sleep 3
done
echo "$ROW" | grep -q '"version":4' && echo "node1: adopted node list configuration (version 4)"

start_db db2 localhost:4102 "$W/dbdata2" "$W/rqlited2.log"
DB2_PID=$!
for i in $(seq 1 75); do
  grep -q "successfully joined cluster" "$W/rqlited2.log" && break || sleep 0.4
done
grep -q "successfully joined cluster" "$W/rqlited2.log" && echo "node2 database: joined cluster through the contract node list"
start_host "$W/host2.log" 3100 "$W/dbdata2"
HOST2_PID=$HOST_PID

start_db db3n localhost:4202 "$W/dbdata3n" "$W/rqlited3n.log"
DB3N_PID=$!
for i in $(seq 1 75); do
  grep -q "successfully joined cluster" "$W/rqlited3n.log" && break || sleep 0.4
done
grep -q "successfully joined cluster" "$W/rqlited3n.log" && echo "node3 database: joined cluster through the contract node list"
start_host "$W/host3.log" 3200 "$W/dbdata3n"

# Kill node1 whole (database and gateway: one node). The
# remaining two nodes hold quorum, and the app flow still
# succeeds through node2's gateway. The survivors need an
# election first, so the flow is retried until it succeeds.
kill "$DB1_PID" "$HOST1_PID" 2>/dev/null || true
wait "$DB1_PID" 2>/dev/null || true
wait "$HOST1_PID" 2>/dev/null || true
for i in $(seq 1 40); do
  if run_app 3100 "hello-through-node2"; then break; fi
  sleep 3
done
run_app 3100 "hello-through-node2-final"
echo "app flow: OK through node2's gateway with node1 down"
start_db1 "$W/rqlited1b.log"
start_host "$W/host1b.log" 3000 "$W/dbdata"
HOST1_PID=$HOST_PID
echo "node1: restarted"

# ---------------------------------------------------------------------------
# 3a. Mid-run outage: the chain goes down and the nodes stay up,
#     serving on the adopted state. The chain returns
#     (redeployed identically and restored, then bumped to
#     version 3) and the nodes adopt version 3 with no restart.
# ---------------------------------------------------------------------------
stop_chain
sleep 2
run_app 3000 "hello-during-midrun-outage"
kill -0 "$HOST1_PID" 2>/dev/null || { echo "node1 gateway exited during a mid-run outage" >&2; exit 1; }
kill -0 "$DB1_PID" 2>/dev/null || { echo "node1 database exited during a mid-run outage" >&2; exit 1; }
kill -0 "$DB2_PID" 2>/dev/null || { echo "node2 database exited during a mid-run outage" >&2; exit 1; }
echo "mid-run outage: the nodes stayed up and kept serving on the adopted state"

start_chain
C1_AGAIN=$(deploy_and_setup "$NODES_FULL")
[ "$C1_AGAIN" = "$C1" ] || { echo "redeployed contract address $C1_AGAIN != $C1"; exit 1; }
setup_again  # restored to version 4, the adopted state
setup_again  # bumped to version 6
echo "contract: redeployed identically at $C1 and bumped to version 6"
for i in $(seq 1 40); do
  ROW=$(config_row)
  echo "$ROW" | grep -q '"version":6' && break || sleep 3
done
echo "$ROW" | grep -q '"version":6' || { echo "node1 did not adopt version 6 without a restart: $ROW"; exit 1; }
run_app 3000 "hello-after-bump"
echo "mid-run: bumped configuration adopted without a restart"

# ---------------------------------------------------------------------------
# 3b. Startup gate: with the chain down, startup does not exit:
#     the gateway process, a database node with a cache, and a
#     database node with no cache each stay at the contract gate,
#     retrying without an attempt budget and never serving. The
#     cache never substitutes for a live contract connection.
#     Each subject is killed once its assertion has run.
# ---------------------------------------------------------------------------
kill "$HOST1_PID" 2>/dev/null || true
wait "$HOST1_PID" 2>/dev/null || true
stop_chain

start_host_nowait "$W/host-gate.log" 3000 "$W/dbdata"
assert_startup_stall "$W/host-gate.log" "gateway process, chain down" "$HOST_PID"
kill "$HOST_PID" 2>/dev/null || true
wait "$HOST_PID" 2>/dev/null || true

mkdir -p "$W/dbdata9"
cp "$W/dbdata/ratls-config.json" "$W/dbdata9/ratls-config.json"
"$W/rqlited" -node-id db9 -raft-addr localhost:4402 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-rpc "$RPC" -ratls-contract-addr "$C1" -ratls-chain-id "$CHAIN_ID" \
  -ratls-refresh 5s \
  "$W/dbdata9" > "$W/rqlited9.log" 2>&1 &
DB9_PID=$!
assert_startup_stall "$W/rqlited9.log" "database node with a cache, chain down" "$DB9_PID"
kill "$DB9_PID" 2>/dev/null || true
wait "$DB9_PID" 2>/dev/null || true

"$W/rqlited" -node-id db8 -raft-addr localhost:4502 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-rpc "$RPC" -ratls-contract-addr "$C1" -ratls-chain-id "$CHAIN_ID" \
  -ratls-refresh 5s \
  "$W/dbdata8" > "$W/rqlited8.log" 2>&1 &
DB8_PID=$!
assert_startup_stall "$W/rqlited8.log" "database node with no cache, chain down" "$DB8_PID"
kill "$DB8_PID" 2>/dev/null || true
wait "$DB8_PID" 2>/dev/null || true

# ---------------------------------------------------------------------------
# 3c. The chain comes up on the 2nd startup attempt: a gating
#     proxy in front of the real chain refuses the first attempt
#     and forwards from the moment the test opens it.
# ---------------------------------------------------------------------------
start_chain
C1_AGAIN=$(deploy_and_setup "$NODES_FULL")
[ "$C1_AGAIN" = "$C1" ] || { echo "redeployed contract address $C1_AGAIN != $C1"; exit 1; }
setup_again  # version 4
setup_again  # version 6, matching the adopted state
cat > "$W/proxy.py" <<'PYEOF'
import http.client, http.server, os, sys

FLAG = sys.argv[1]

class H(http.server.BaseHTTPRequestHandler):
    def _go(self):
        if not os.path.exists(FLAG):
            self.send_response(502)
            self.end_headers()
            return
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else None
        conn = http.client.HTTPConnection("127.0.0.1", 8545, timeout=10)
        conn.request(self.command, self.path, body=body,
                     headers={"content-type": "application/json"})
        resp = conn.getresponse()
        data = resp.read()
        self.send_response(resp.status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    do_POST = _go
    do_GET = _go
    def log_message(self, *a):
        pass

http.server.ThreadingHTTPServer(("127.0.0.1", 8546), H).serve_forever()
PYEOF
python3 "$W/proxy.py" "$W/proxy-open.flag" > "$W/proxy.log" 2>&1 &
PROXY_PID=$!
sleep 1
"$W/rqlited" -node-id db7 -raft-addr localhost:4602 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-rpc "http://127.0.0.1:8546" -ratls-contract-addr "$C1" -ratls-chain-id "$CHAIN_ID" \
  -ratls-refresh 5s \
  "$W/dbdata7" > "$W/rqlited7.log" 2>&1 &
DB7_PID=$!
for i in $(seq 1 60); do
  grep -q "gate contract: resolution attempt 1 failed" "$W/rqlited7.log" && break || sleep 0.25
done
grep -q "gate contract: resolution attempt 1 failed" "$W/rqlited7.log" || { echo "first startup attempt did not fail against the closed proxy" >&2; cat "$W/rqlited7.log" >&2; exit 1; }
touch "$W/proxy-open.flag"  # the chain "comes up" for the 2nd attempt
for i in $(seq 1 100); do
  grep -q "service listening on" "$W/rqlited7.log" && break || sleep 0.4
done
grep -q "service listening on" "$W/rqlited7.log" || { echo "node did not start when the chain came up on the 2nd attempt" >&2; cat "$W/rqlited7.log" >&2; exit 1; }
grep -q "gate contract: resolution succeeded after 1 failed attempts" "$W/rqlited7.log" \
  && echo "startup gate: chain up on the 2nd attempt, recovery logged, node started normally"
kill "$DB7_PID" $PROXY_PID 2>/dev/null || true

# ---------------------------------------------------------------------------
# 4. Migration to a successor contract.
# ---------------------------------------------------------------------------
start_host "$W/host1c.log" 3000 "$W/dbdata"
HOST1_PID=$HOST_PID
C2=$(RPC_URL="$RPC" CHAIN_ID="$CHAIN_ID" NODES_JSON="$NODES_FULL" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
  NODEM="$M" ACTION=migrate OLD="$C1" admin | grep '^ADDR=' | cut -d= -f2)
echo "successor contract: $C2"
C2_HEX=$(echo "${C2#0x}" | tr 'A-F' 'a-f')
ROW=""
for i in $(seq 1 40); do
  ROW=$(config_row)
  echo "$ROW" | tr 'A-F' 'a-f' | grep -q "$C2_HEX" && break || sleep 3
done
echo "$ROW" | tr 'A-F' 'a-f' | grep -q "$C2_HEX" || { echo "cached configuration did not follow migration: $ROW"; exit 1; }
echo "migration: node1's cache file names the successor"
for i in $(seq 1 40); do
  if run_app 3000 "hello-after-migration"; then break; fi
  sleep 3
done
run_app 3000 "hello-after-migration-final"
echo "app flow: OK after migration"

# ---------------------------------------------------------------------------
# 5. Mismatch: a node resolving a different configuration.
# ---------------------------------------------------------------------------
C3=$(deploy_and_setup "$NODES_FULL")
echo "independent contract: $C3"
"$W/rqlited" -node-id dbx -raft-addr localhost:4302 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-rpc "$RPC" -ratls-contract-addr "$C3" -ratls-chain-id "$CHAIN_ID" \
  -ratls-refresh 5s \
  "$W/dbdataX" > "$W/rqlitedX.log" 2>&1 &
DBX_PID=$!
for i in $(seq 1 45); do
  if grep -q "successfully joined cluster" "$W/rqlitedX.log"; then
    echo "MISMATCH PROOF FAILED: dbx, resolving a different configuration, joined the cluster"
    exit 1
  fi
  if ! kill -0 "$DBX_PID" 2>/dev/null; then break; fi
  sleep 2
done
if grep -q "successfully joined cluster" "$W/rqlitedX.log"; then
  echo "MISMATCH PROOF FAILED: dbx, resolving a different configuration, joined the cluster"
  exit 1
fi
grep -q "failed to join cluster" "$W/rqlitedX.log" && echo "mismatch: dbx was refused by the cluster"
kill "$DBX_PID" 2>/dev/null || true
# The cluster itself is untouched: the app flow still succeeds.
run_app 3000 "hello-after-mismatch-attempt"
echo "app flow: OK after the mismatch attempt"

# ---------------------------------------------------------------------------
# 6. The one list: node1's cached resolved configuration carries
#    the node measurement list, the same list every run_app call
#    in this script verified the gateway's node against.
# ---------------------------------------------------------------------------
ROW=$(config_row)
echo "$ROW" | grep -q '"nodeMeasurements":\["0x1111111111111111111111111111111111111111111111111111111111111111"\]' \
  || { echo "cached configuration does not carry the one node list: $ROW"; exit 1; }
echo "one list: the cached resolved configuration carries the node measurement list the app client verified against"

echo "E2E CONTRACT PASS"
