#!/usr/bin/env bash
# Contract-mode end-to-end run: the real services against a real
# local chain (Hardhat node), with the registry contract as the
# only configuration source. Exercises, in order:
#
#   1. deployment and population of the MeasurementRegistry
#      contract (measurement lists plus rpc, chainId, nodes and
#      tcbPolicy configuration entries);
#   2. db1 bootstrapping from the contract, the framework host
#      started while the contract node list names one node, the
#      list growing to two nodes: the host's database client is
#      re-pointed at the accepted list at runtime (its log shows
#      the re-point), db2 joins through the list, db1 is killed
#      and the app flow still succeeds through db2, then db1 is
#      restarted;
#   3. the connectivity model:
#      a. mid-run outage: with the chain stopped, both services
#         stay up and keep serving on the adopted state; the
#         chain returns (redeployed identically, restored, then
#         bumped one version) and both services adopt the bumped
#         configuration without a restart;
#      b. startup gate: with the chain down, a host with no
#         cache, a host WITH a cache, and a database node with a
#         cache each retry the first contract resolution 3 times
#         and then EXIT (the cache never substitutes for a live
#         contract connection, and the manifest pointer is not
#         tried around the cache);
#      c. a chain that comes up on the 2nd startup attempt lets
#         the process start normally;
#   4. migration: a successor contract is deployed and pointed to,
#      and the running services follow it (db1's cache FILE names
#      the successor, and the app flow still succeeds);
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
NODES_FULL="[{\"raft\":\"localhost:4002\",\"http\":\"localhost:4001\"},{\"raft\":\"localhost:4102\",\"http\":\"localhost:4101\"},{\"raft\":\"localhost:4202\",\"http\":\"localhost:4201\"}]"
TCB_POLICY_JSON='{"allowedStatuses":["UpToDate"],"qeAllowedStatuses":["UpToDate"]}'

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-host" ./cmd/ratls-host
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/e2e-jwks" ./tools/e2e-jwks
go build -o "$W/e2e-appclient" ./tools/e2e-appclient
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

setup_again() {
  # One more setup run against $C1: bumps the configuration
  # version by one.
  RPC_URL="$RPC" CHAIN_ID="$CHAIN_ID" NODES_JSON="$NODES_FULL" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
    DBM="$DBM" CLM="$CLM" ACTION=setup CONTRACT="$C1" admin > "$W/setup-again.log" 2>&1
  grep -q SETUP_DONE "$W/setup-again.log"
}

# HOST_CACHE names the host's cache file (in its own directory);
# it differs per host instance so the no-cache cases can use a
# path that does not exist.
HOST_CACHE="$W/hostdata/ratls-config.json"
HOST_RPC="$RPC"
start_host_nowait() {
  RATLS_HOST_PORT=3000 \
  RATLS_HOST_PLUGIN="$W/business.so" \
  RATLS_HOST_PLUGINS_ALLOWED="$W/business.so" \
  RATLS_HOST_DB_ADDRS="localhost:4001" \
  RATLS_HOST_CONFIG_CACHE="$HOST_CACHE" \
  RATLS_SOFT_NODE_FILE="$W/auth/node-host.json" \
  RATLS_REGISTRY_RPC="$HOST_RPC" \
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

# config_row prints db1's configuration cache FILE.
config_row() {
  cat "$W/dbdata/ratls-config.json" 2>/dev/null || true
}

wait_exit() {
  # pid tries -- wait for a process to exit; fail if it does not
  local pid=$1 tries=$2 i
  for i in $(seq 1 "$tries"); do
    if ! kill -0 "$pid" 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  echo "process $pid did not exit" >&2
  return 1
}

assert_startup_exit() {
  # logfile label -- the process named by $HOST_PID/$2's pid has
  # exited after exactly 3 logged resolution attempts, having
  # never served.
  local log=$1 label=$2 pid=$3
  wait_exit "$pid" 90
  local attempts
  attempts=$(grep -c "startup contract resolution attempt" "$log" || true)
  [ "$attempts" = "3" ] || { echo "$label: log shows $attempts startup resolution attempts, want 3" >&2; cat "$log" >&2; exit 1; }
  grep -q "attempt 3 of 3" "$log" || { echo "$label: no 3rd attempt in the log" >&2; exit 1; }
  if grep -q "serving app clients" "$log"; then
    echo "$label: served despite the chain being down at startup" >&2
    exit 1
  fi
  echo "$label: exited after 3 startup resolution attempts, never served"
}

start_db1() {
  "$W/rqlited" -node-id db1 -http-addr localhost:4001 -raft-addr localhost:4002 \
    -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
    -ratls-registry-rpc "$RPC" -ratls-contract-addr "$C1" -ratls-chain-id "$CHAIN_ID" \
    -ratls-refresh 5s \
    "$W/dbdata" > "$1" 2>&1 &
  DB1_PID=$!
  for i in $(seq 1 75); do
    grep -q "service listening on" "$1" && break || sleep 0.4
  done
  grep -q "service listening on" "$1"
}

# ---------------------------------------------------------------------------
# 1. Chain, contract deployment and population.
# ---------------------------------------------------------------------------
start_chain
C1=$(deploy_and_setup "$NODES_ONE")
echo "contract: $C1"

# ---------------------------------------------------------------------------
# 2. Services from the contract only; the host's database client
#    follows the accepted node list at runtime.
# ---------------------------------------------------------------------------
start_db1 "$W/rqlited.log"
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "db1: up, contract mode"

"$W/e2e-jwks" 127.0.0.1:18080 test-client-id user-123 > "$W/jwks.out" 2>"$W/jwks.log" &
sleep 1

# The host starts while the contract node list names ONE node.
start_host "$W/host.log"
grep -q "business library" "$W/host.log" && echo "host: up, contract mode, one-node list"
run_app "hello-from-contract-e2e"
echo "app flow: OK against the one-node list"

# Grow the contract node list to both nodes (version 2). db1
# adopts it (its cache file proves it), and the host's database
# client is re-pointed at the two-node list at runtime.
setup_again
for i in $(seq 1 40); do
  ROW=$(config_row)
  echo "$ROW" | grep -q '"version":2' && break || sleep 3
done
echo "$ROW" | grep -q '"version":2' && echo "db1: adopted node list configuration (version 2)"
for i in $(seq 1 40); do
  grep -q "re-pointed" "$W/host.log" && break || sleep 1
done
grep -q "re-pointed" "$W/host.log" || { echo "host database client was not re-pointed at the grown node list" >&2; exit 1; }
echo "host: database client re-pointed at the accepted configuration's node list"

"$W/rqlited" -node-id db2 -http-addr localhost:4101 -raft-addr localhost:4102 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-rpc "$RPC" -ratls-contract-addr "$C1" -ratls-chain-id "$CHAIN_ID" \
  -ratls-refresh 5s \
  "$W/dbdata2" > "$W/rqlited2.log" 2>&1 &
DB2_PID=$!
for i in $(seq 1 75); do
  grep -q "successfully joined cluster" "$W/rqlited2.log" && break || sleep 0.4
done
grep -q "successfully joined cluster" "$W/rqlited2.log" && echo "db2: joined cluster through the contract node list"

"$W/rqlited" -node-id db3n -http-addr localhost:4201 -raft-addr localhost:4202 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-rpc "$RPC" -ratls-contract-addr "$C1" -ratls-chain-id "$CHAIN_ID" \
  -ratls-refresh 5s \
  "$W/dbdata3n" > "$W/rqlited3n.log" 2>&1 &
DB3N_PID=$!
for i in $(seq 1 75); do
  grep -q "successfully joined cluster" "$W/rqlited3n.log" && break || sleep 0.4
done
grep -q "successfully joined cluster" "$W/rqlited3n.log" && echo "db3n: joined cluster through the contract node list"

# Kill db1: the remaining two nodes hold quorum, and the app
# flow still succeeds through them via the host's re-pointed
# client (a two-node cluster could not promise this: losing one
# of two voters loses quorum, so this step runs on three). The
# survivors need an election first, so the flow is retried until
# it succeeds.
kill "$DB1_PID" 2>/dev/null || true
wait "$DB1_PID" 2>/dev/null || true
for i in $(seq 1 40); do
  if run_app "hello-through-db2"; then break; fi
  sleep 3
done
run_app "hello-through-db2-final"
echo "app flow: OK through the remaining nodes with db1 down"
start_db1 "$W/rqlited1b.log"
echo "db1: restarted"

# ---------------------------------------------------------------------------
# 3a. Mid-run outage: the chain goes down and BOTH services stay
#     up, serving on the adopted state. The chain returns
#     (redeployed identically and restored, then bumped to
#     version 3) and both services adopt version 3 with no
#     restart.
# ---------------------------------------------------------------------------
stop_chain
sleep 2
run_app "hello-during-midrun-outage"
kill -0 "$HOST_PID" 2>/dev/null || { echo "host exited during a mid-run outage" >&2; exit 1; }
kill -0 "$DB1_PID" 2>/dev/null || { echo "db1 exited during a mid-run outage" >&2; exit 1; }
kill -0 "$DB2_PID" 2>/dev/null || { echo "db2 exited during a mid-run outage" >&2; exit 1; }
echo "mid-run outage: both services stayed up and kept serving on the adopted state"

start_chain
C1_AGAIN=$(deploy_and_setup "$NODES_FULL")
[ "$C1_AGAIN" = "$C1" ] || { echo "redeployed contract address $C1_AGAIN != $C1"; exit 1; }
setup_again  # restored to version 2
setup_again  # bumped to version 3
echo "contract: redeployed identically at $C1 and bumped to version 3"
for i in $(seq 1 40); do
  ROW=$(config_row)
  echo "$ROW" | grep -q '"version":3' && break || sleep 3
done
echo "$ROW" | grep -q '"version":3' || { echo "db1 did not adopt version 3 without a restart: $ROW"; exit 1; }
for i in $(seq 1 40); do
  grep -q '"version":3' "$HOST_CACHE" && break || sleep 3
done
grep -q '"version":3' "$HOST_CACHE" || { echo "host did not adopt version 3 without a restart"; exit 1; }
run_app "hello-after-bump"
echo "mid-run: bumped configuration adopted by both services without a restart"

# ---------------------------------------------------------------------------
# 3b. Startup gate: with the chain down, startup exits after 3
#     attempts — host without a cache, host with a cache, and a
#     database node with a cache. The cache never substitutes
#     for a live contract connection.
# ---------------------------------------------------------------------------
kill "$HOST_PID" 2>/dev/null || true
wait "$HOST_PID" 2>/dev/null || true
stop_chain

HOST_CACHE="$W/hostdata-nocache/ratls-config.json"
start_host_nowait "$W/host-nocache.log"
assert_startup_exit "$W/host-nocache.log" "host with no cache, chain down" "$HOST_PID"

HOST_CACHE="$W/hostdata/ratls-config.json"
start_host_nowait "$W/host-cached.log"
assert_startup_exit "$W/host-cached.log" "host with a cache, chain down" "$HOST_PID"

mkdir -p "$W/dbdata9"
cp "$W/dbdata/ratls-config.json" "$W/dbdata9/ratls-config.json"
"$W/rqlited" -node-id db9 -http-addr localhost:4401 -raft-addr localhost:4402 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-rpc "$RPC" -ratls-contract-addr "$C1" -ratls-chain-id "$CHAIN_ID" \
  -ratls-refresh 5s \
  "$W/dbdata9" > "$W/rqlited9.log" 2>&1 &
DB9_PID=$!
wait_exit "$DB9_PID" 90
attempts=$(grep -c "startup contract resolution attempt" "$W/rqlited9.log" || true)
[ "$attempts" = "3" ] || { echo "db node with a cache, chain down: log shows $attempts attempts, want 3" >&2; cat "$W/rqlited9.log" >&2; exit 1; }
if grep -q "service listening on" "$W/rqlited9.log"; then
  echo "db node served despite the chain being down at startup" >&2
  exit 1
fi
echo "database node with a cache, chain down: exited after 3 startup resolution attempts, never served"

# ---------------------------------------------------------------------------
# 3c. The chain comes up on the 2nd startup attempt: a gating
#     proxy in front of the real chain refuses the first attempt
#     and forwards from the moment the test opens it.
# ---------------------------------------------------------------------------
start_chain
C1_AGAIN=$(deploy_and_setup "$NODES_FULL")
[ "$C1_AGAIN" = "$C1" ] || { echo "redeployed contract address $C1_AGAIN != $C1"; exit 1; }
setup_again  # version 2
setup_again  # version 3, matching the adopted state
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
HOST_CACHE="$W/hostdata-retry/ratls-config.json"
HOST_RPC="http://127.0.0.1:8546"
start_host_nowait "$W/host-retry.log"
for i in $(seq 1 60); do
  grep -q "attempt 1 of 3 failed" "$W/host-retry.log" && break || sleep 0.25
done
grep -q "attempt 1 of 3 failed" "$W/host-retry.log" || { echo "first startup attempt did not fail against the closed proxy" >&2; cat "$W/host-retry.log" >&2; exit 1; }
touch "$W/proxy-open.flag"  # the chain "comes up" for the 2nd attempt
for i in $(seq 1 100); do
  grep -q "serving app clients" "$W/host-retry.log" && break || sleep 0.4
done
grep -q "serving app clients" "$W/host-retry.log" || { echo "host did not start when the chain came up on the 2nd attempt" >&2; cat "$W/host-retry.log" >&2; exit 1; }
run_app "hello-after-retry-success"
echo "startup gate: chain up on the 2nd attempt, host started normally"
kill $PROXY_PID 2>/dev/null || true
HOST_RPC="$RPC"
HOST_CACHE="$W/hostdata/ratls-config.json"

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
echo "migration: db1's cache file names the successor"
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
"$W/rqlited" -node-id dbx -http-addr localhost:4301 -raft-addr localhost:4302 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-rpc "$RPC" -ratls-contract-addr "$C3" -ratls-chain-id "$CHAIN_ID" \
  -ratls-refresh 5s \
  "$W/dbdataX" > "$W/rqlitedX.log" 2>&1 &
DB3_PID=$!
for i in $(seq 1 45); do
  if grep -q "successfully joined cluster" "$W/rqlitedX.log"; then
    echo "MISMATCH PROOF FAILED: dbx, resolving a different configuration, joined the cluster"
    exit 1
  fi
  if ! kill -0 "$DB3_PID" 2>/dev/null; then break; fi
  sleep 2
done
if grep -q "successfully joined cluster" "$W/rqlitedX.log"; then
  echo "MISMATCH PROOF FAILED: dbx, resolving a different configuration, joined the cluster"
  exit 1
fi
grep -q "failed to join cluster" "$W/rqlitedX.log" && echo "mismatch: dbx was refused by the cluster"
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
