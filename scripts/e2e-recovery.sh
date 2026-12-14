#!/usr/bin/env bash
# Go module downloads go through a fast proxy (the same
# GOPROXY the image build sets in docker/Dockerfile).
export GOPROXY=https://goproxy.cn,direct
# Node ID and cold-restart recovery end-to-end run, in local
# software form: real database nodes (cmd/rqlited, RA-TLS
# software quote source) against a real local chain (Hardhat
# node), started WITHOUT -node-id, so each node's ID comes from
# the persisted-ID resolution in the node itself (generated once
# into its data directory, loaded from then on).
#
# Legs, in order:
#   0. a two-node cluster forms through the contract node list
#      (address strings only), a row is written and read back;
#   A. both nodes stop and restart with their saved ID files
#      intact: the normal path — the loaded IDs are the ones in
#      the stored cluster configuration, the data is present and
#      writable, and neither data directory gains a peers.json
#      or a peers.info;
#   B. both nodes stop, both saved ID files are deleted (the
#      data itself is untouched), and both restart: the nodes
#      come back under new IDs, the recovery path arms on both,
#      each rewrites its stored cluster configuration in place,
#      the two rewritten configurations are identical, no peers
#      file appears on either side, and the data is present and
#      writable;
#   C. one node restarts while the other keeps running: it
#      returns by the normal path and its data directory gains
#      no peers.json or peers.info;
#   D. a single node (its own contract, a one-address list):
#      write, stop, restart with the ID file intact (normal
#      path, no peers.info), then stop, delete the ID file, and
#      restart (recovery path: stored configuration rewritten in
#      place, data present and writable).
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

W=$(mktemp -d "$HOME/workspace/.e2e-recovery.XXXXXX")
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
NODES_TWO="[\"localhost:4002\",\"localhost:4102\"]"
NODES_ONE="[\"localhost:4202\"]"
TCB_POLICY_JSON='{"allowedStatuses":["UpToDate"],"qeAllowedStatuses":["UpToDate"]}'

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth

"$W/ratls-softauth" -out "$W/auth" -measurements "$M" -names node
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

deploy_and_setup() {
  # $1 = node list JSON. Prints the contract address on stdout.
  local addr
  addr=$(ACTION=deploy admin | grep '^ADDR=' | cut -d= -f2)
  RPC_URL="$RPC" CHAIN_ID="$CHAIN_ID" NODES_JSON="$1" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
    NODEM="$M" ACTION=setup CONTRACT="$addr" admin > "$W/setup-$addr.log" 2>&1
  grep -q SETUP_DONE "$W/setup-$addr.log"
  echo "$addr"
}

# start_db <raft-addr> <contract> <data-dir> <log>
# Deliberately no -node-id: the node resolves its own ID.
start_db() {
  "$W/rqlited" -raft-addr "$1" \
    -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
    -ratls-registry-rpc "$RPC" -ratls-contract-addr "$2" -ratls-chain-id "$CHAIN_ID" \
    -ratls-refresh 5s \
    "$3" > "$4" 2>&1 &
}

stop_pid() {
  kill "$1" 2>/dev/null || true
  for i in $(seq 1 30); do
    kill -0 "$1" 2>/dev/null || return 0
    sleep 0.5
  done
  kill -9 "$1" 2>/dev/null || true
  wait "$1" 2>/dev/null || true
}

db_exec() { # <data-dir> <sql>
  curl -s --max-time 10 --unix-socket "$1/db.sock" -X POST http://localhost/db/execute \
    -H 'content-type: application/json' -d "[\"$2\"]"
}

db_query() { # <data-dir> <sql>
  curl -s --max-time 10 --unix-socket "$1/db.sock" \
    "http://localhost/db/query?q=$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1]))' "$2")"
}

# exec_until <data-dir> <sql> <needle> <seconds>: issue the
# write until its effect is visible on the same node. A write
# issued in the first instants of a leader's life can be
# refused while leadership settles (observed in this run's
# first leg: the cluster was healthy, the single unrepeated
# insert was not); a real client retries, and so does this
# script. Visibility, not the response body, is the success
# criterion.
exec_until() {
  local i
  for i in $(seq 1 "$4"); do
    db_exec "$1" "$2" >/dev/null 2>&1 || true
    if db_query "$1" "SELECT v FROM t" 2>/dev/null | grep -q "$3"; then return 0; fi
    sleep 1
  done
  echo "write not visible on $1 within $4 s: $2" >&2
  return 1
}

create_table() { # <data-dir>
  local i
  for i in $(seq 1 30); do
    db_exec "$1" "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)" >/dev/null 2>&1 || true
    if db_query "$1" "SELECT name FROM sqlite_master WHERE name='t'" 2>/dev/null | grep -q '"t"'; then return 0; fi
    sleep 1
  done
  echo "table t not created on $1 within 30 s" >&2
  return 1
}

is_leader() { # <data-dir>
  curl -s --max-time 5 --unix-socket "$1/db.sock" http://localhost/status 2>/dev/null | grep -q '"state":"Leader"'
}

wait_leader() { # <data-dir-a> <data-dir-b> <seconds>
  local i
  for i in $(seq 1 "$3"); do
    if is_leader "$1" || is_leader "$2"; then return 0; fi
    sleep 1
  done
  echo "no leader emerged within $3 s" >&2
  return 1
}

wait_row() { # <data-dir> <needle> <seconds>
  local i
  for i in $(seq 1 "$3"); do
    if db_query "$1" "SELECT v FROM t" 2>/dev/null | grep -q "$2"; then return 0; fi
    sleep 1
  done
  echo "row $2 not visible on $1 within $3 s" >&2
  return 1
}

no_peers_files() { # <data-dir> <label>
  if [ -e "$1/raft/peers.json" ] || [ -e "$1/raft/peers.info" ]; then
    echo "$2: unexpected peers file in $1/raft" >&2
    ls -la "$1/raft" >&2
    exit 1
  fi
}

D1="$W/dbdata1" D2="$W/dbdata2" D3="$W/dbdata3"

# ---------------------------------------------------------------------------
# 0. Chain, contracts, and a two-node cluster formed through the
#    address-only node list.
# ---------------------------------------------------------------------------
start_chain
C1=$(deploy_and_setup "$NODES_TWO")
echo "contract (two-node list): $C1"
C3=$(deploy_and_setup "$NODES_ONE")
echo "contract (one-node list): $C3"

start_db localhost:4002 "$C1" "$D1" "$W/node1.log"
P1=$!
# node1 is fresh with a two-address list: it runs the formation
# flow (follow, then announce) and bootstraps alone.
for i in $(seq 1 150); do
  is_leader "$D1" && break || sleep 1
done
is_leader "$D1" || { echo "node1 did not become leader" >&2; tail -30 "$W/node1.log" >&2; exit 1; }
echo "node1: leader after formation"

start_db localhost:4102 "$C1" "$D2" "$W/node2.log"
P2=$!
wait_row "$D1" "never" 1 >/dev/null 2>&1 || true # socket warm-up only
for i in $(seq 1 90); do
  grep -q "successfully joined cluster" "$W/node2.log" && break || sleep 1
done
grep -q "successfully joined cluster" "$W/node2.log" || { echo "node2 did not join" >&2; tail -30 "$W/node2.log" >&2; exit 1; }
echo "node2: joined through the contract node list"

ID1=$(tr -d '[:space:]' < "$D1/ratls-node-id")
ID2=$(tr -d '[:space:]' < "$D2/ratls-node-id")
[ -n "$ID1" ] && [ -n "$ID2" ] && [ "$ID1" != "$ID2" ] || { echo "saved node IDs missing or not distinct: '$ID1' '$ID2'" >&2; exit 1; }
grep -q "generated new node ID $ID1 at random" "$W/node1.log" || { echo "node1 generation log line missing" >&2; exit 1; }
echo "node IDs generated and saved: node1=$ID1 node2=$ID2"

create_table "$D1"
exec_until "$D1" "INSERT INTO t (v) VALUES ('alpha')" "alpha" 30
wait_row "$D2" "alpha" 30
echo "leg 0: row written on node1 and replicated to node2"

# ---------------------------------------------------------------------------
# A. Both restart with the saved IDs intact: normal path.
# ---------------------------------------------------------------------------
stop_pid "$P1"; stop_pid "$P2"
start_db localhost:4002 "$C1" "$D1" "$W/node1-a.log"; P1=$!
start_db localhost:4102 "$C1" "$D2" "$W/node2-a.log"; P2=$!
wait_leader "$D1" "$D2" 120 || { tail -30 "$W/node1-a.log" "$W/node2-a.log" >&2; exit 1; }
grep -q "node ID $ID1 loaded from" "$W/node1-a.log" || { echo "leg A: node1 did not load its saved ID" >&2; exit 1; }
grep -q "node ID $ID2 loaded from" "$W/node2-a.log" || { echo "leg A: node2 did not load its saved ID" >&2; exit 1; }
grep -q "is in the stored cluster configuration" "$W/node1-a.log" || { echo "leg A: node1 did not take the normal restart path" >&2; exit 1; }
grep -q "is in the stored cluster configuration" "$W/node2-a.log" || { echo "leg A: node2 did not take the normal restart path" >&2; exit 1; }
no_peers_files "$D1" "leg A node1"
no_peers_files "$D2" "leg A node2"
wait_row "$D1" "alpha" 30
exec_until "$D1" "INSERT INTO t (v) VALUES ('beta')" "beta" 30
wait_row "$D2" "beta" 30
echo "leg A PASS: saved-ID restart, normal path, no peers files, data present and writable"

# ---------------------------------------------------------------------------
# B. Both restart with the saved ID files deleted: recovery path.
# ---------------------------------------------------------------------------
stop_pid "$P1"; stop_pid "$P2"
rm "$D1/ratls-node-id" "$D2/ratls-node-id"
start_db localhost:4002 "$C1" "$D1" "$W/node1-b.log"; P1=$!
start_db localhost:4102 "$C1" "$D2" "$W/node2-b.log"; P2=$!
wait_leader "$D1" "$D2" 180 || { tail -40 "$W/node1-b.log" "$W/node2-b.log" >&2; exit 1; }
NEWID1=$(tr -d '[:space:]' < "$D1/ratls-node-id")
NEWID2=$(tr -d '[:space:]' < "$D2/ratls-node-id")
[ "$NEWID1" != "$ID1" ] && [ "$NEWID2" != "$ID2" ] || { echo "leg B: IDs did not change after deletion" >&2; exit 1; }
grep -q "no saved node ID found" "$W/node1-b.log" || { echo "leg B: node1 not-found log line missing" >&2; exit 1; }
grep -q "RA-TLS recovery: armed" "$W/node1-b.log" || { echo "leg B: node1 recovery did not arm" >&2; tail -40 "$W/node1-b.log" >&2; exit 1; }
grep -q "RA-TLS recovery: armed" "$W/node2-b.log" || { echo "leg B: node2 recovery did not arm" >&2; tail -40 "$W/node2-b.log" >&2; exit 1; }
grep -q "RA-TLS recovery: rewrote the stored cluster configuration" "$W/node1-b.log" || { echo "leg B: node1 did not rewrite its stored configuration" >&2; exit 1; }
grep -q "RA-TLS recovery: rewrote the stored cluster configuration" "$W/node2-b.log" || { echo "leg B: node2 did not rewrite its stored configuration" >&2; exit 1; }
CFGB1=$(grep "RA-TLS recovery: rewrote the stored cluster configuration" "$W/node1-b.log" | sed -E 's/.*configuration to (\[.*\]) in place.*/\1/')
CFGB2=$(grep "RA-TLS recovery: rewrote the stored cluster configuration" "$W/node2-b.log" | sed -E 's/.*configuration to (\[.*\]) in place.*/\1/')
[ -n "$CFGB1" ] && [ "$CFGB1" = "$CFGB2" ] || { echo "leg B: rewritten configurations differ: '$CFGB1' vs '$CFGB2'" >&2; exit 1; }
case "$CFGB1" in
  *"$NEWID1@localhost:4002"*"$NEWID2@localhost:4102"*) ;;
  *) echo "leg B: rewritten configuration does not name the new IDs: $CFGB1" >&2; exit 1 ;;
esac
no_peers_files "$D1" "leg B node1"
no_peers_files "$D2" "leg B node2"
echo "leg B: stored configuration rewritten identically on both nodes: $CFGB1"
wait_row "$D1" "alpha" 30
exec_until "$D1" "INSERT INTO t (v) VALUES ('gamma')" "gamma" 30
wait_row "$D2" "gamma" 30
echo "leg B PASS: deleted-ID cold restart recovered by in-place configuration rewrite, data present and writable"
ID1=$NEWID1 ID2=$NEWID2

# ---------------------------------------------------------------------------
# C. One node restarts while the other keeps running.
# ---------------------------------------------------------------------------
stop_pid "$P2"
start_db localhost:4102 "$C1" "$D2" "$W/node2-c.log"; P2=$!
wait_row "$D2" "gamma" 90 || { tail -40 "$W/node2-c.log" >&2; exit 1; }
grep -q "node ID $ID2 loaded from" "$W/node2-c.log" || { echo "leg C: node2 did not load its saved ID" >&2; exit 1; }
if [ -e "$D2/raft/peers.json" ]; then
  echo "leg C: peers.json appeared in the restarted node's data directory" >&2
  exit 1
fi
exec_until "$D1" "INSERT INTO t (v) VALUES ('delta')" "delta" 30
wait_row "$D2" "delta" 30
echo "leg C PASS: single restart against a live cluster, no peers.json, still replicating"

# ---------------------------------------------------------------------------
# D. Single node: normal restart, then deleted-ID recovery restart.
# ---------------------------------------------------------------------------
start_db localhost:4202 "$C3" "$D3" "$W/node3.log"
P3=$!
for i in $(seq 1 150); do
  is_leader "$D3" && break || sleep 1
done
is_leader "$D3" || { echo "node3 did not become leader" >&2; tail -30 "$W/node3.log" >&2; exit 1; }
ID3=$(tr -d '[:space:]' < "$D3/ratls-node-id")
create_table "$D3"
exec_until "$D3" "INSERT INTO t (v) VALUES ('solo')" "solo" 30
echo "node3: single-node cluster up, ID $ID3"

stop_pid "$P3"
start_db localhost:4202 "$C3" "$D3" "$W/node3-a.log"; P3=$!
for i in $(seq 1 90); do
  is_leader "$D3" && break || sleep 1
done
is_leader "$D3" || { echo "leg D: node3 normal restart did not recover leadership" >&2; tail -30 "$W/node3-a.log" >&2; exit 1; }
grep -q "node ID $ID3 loaded from" "$W/node3-a.log" || { echo "leg D: node3 did not load its saved ID" >&2; exit 1; }
no_peers_files "$D3" "leg D normal restart"
wait_row "$D3" "solo" 15
echo "leg D part 1 PASS: single-node saved-ID restart, normal path, no peers files"

stop_pid "$P3"
rm "$D3/ratls-node-id"
start_db localhost:4202 "$C3" "$D3" "$W/node3-b.log"; P3=$!
for i in $(seq 1 120); do
  is_leader "$D3" && break || sleep 1
done
is_leader "$D3" || { echo "leg D: node3 recovery restart did not recover leadership" >&2; tail -40 "$W/node3-b.log" >&2; exit 1; }
grep -q "RA-TLS recovery: armed" "$W/node3-b.log" || { echo "leg D: node3 recovery did not arm" >&2; exit 1; }
grep -q "join probe skipped" "$W/node3-b.log" || { echo "leg D: node3 join probe was not skipped for a single-node configuration" >&2; exit 1; }
grep -q "RA-TLS recovery: rewrote the stored cluster configuration" "$W/node3-b.log" || { echo "leg D: node3 did not rewrite its stored configuration" >&2; exit 1; }
no_peers_files "$D3" "leg D recovery restart"
wait_row "$D3" "solo" 15
exec_until "$D3" "INSERT INTO t (v) VALUES ('solo2')" "solo2" 30
echo "leg D part 2 PASS: single-node deleted-ID restart recovered by in-place configuration rewrite, data present and writable"

stop_pid "$P1"; stop_pid "$P2"; stop_pid "$P3"
echo "E2E RECOVERY PASS"
