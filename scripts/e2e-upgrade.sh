#!/usr/bin/env bash
# Upgrade-target end-to-end run, in file-registry mode. A two-node
# cluster runs with one measurement; a third node whose measurement
# is the registry's upgrade target joins it. The test proves:
#
#   - the upgrade node joins and receives full data synchronisation
#     (a row written on the cluster before it joined is read back
#     from the upgrade node itself, through its own HTTP API);
#   - the upgrade node is not a voter (the leader's log shows the
#     join decider forcing it to non-voter, and the cluster's raft
#     configuration, read through /nodes?nonvoters&ver=2, lists it with
#     voter=false while the original nodes are voters);
#   - a node whose measurement is in neither the peer set nor the
#     upgrade target is refused: it never joins and never appears
#     in the cluster configuration.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

W=$(mktemp -d "$HOME/workspace/.e2e-upgrade.XXXXXX")
echo "workdir: $W"
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

DBM=0x1111111111111111111111111111111111111111111111111111111111111111
CLM=0x2222222222222222222222222222222222222222222222222222222222222222
UPG=0x3333333333333333333333333333333333333333333333333333333333333333
ROGUE=0x4444444444444444444444444444444444444444444444444444444444444444

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/e2e-dbclient" ./tools/e2e-dbclient

"$W/ratls-softauth" -out "$W/auth" -measurements "$DBM,$CLM,$UPG,$ROGUE" -names db,host,upg,rogue

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18095 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18095"
sleep 0.5
cat > "$W/registry.json" <<EOF
{"dbMeasurements": ["$DBM"], "clientMeasurements": ["$CLM"], "upgradeTarget": "$UPG"}
EOF

start_node() {
  # name http raft joinaddr identity datadir logfile
  local name=$1 http=$2 raft=$3 join=$4 ident=$5 data=$6 log=$7
  local joinargs=()
  if [ -n "$join" ]; then
    joinargs=(-join "$join")
  fi
  "$W/rqlited" -node-id "$name" -http-addr "$http" -raft-addr "$raft" \
    "${joinargs[@]}" \
    -ratls -ratls-soft-node-file "$ident" \
    -ratls-registry-file "$W/registry.json" \
    "$data" > "$log" 2>&1 &
}

wait_log() {
  # logfile pattern tries
  local log=$1 pat=$2 tries=$3
  for i in $(seq 1 "$tries"); do
    grep -q "$pat" "$log" && return 0 || sleep 0.4
  done
  echo "timed out waiting for '$pat' in $log" >&2
  tail -20 "$log" >&2
  return 1
}

# Two-node cluster with the current measurement.
start_node db1 localhost:4001 localhost:4002 "" "$W/auth/node-db.json" "$W/dbdata1" "$W/db1.log"
wait_log "$W/db1.log" "service listening on" 50
start_node db2 localhost:4101 localhost:4102 localhost:4002 "$W/auth/node-db.json" "$W/dbdata2" "$W/db2.log"
wait_log "$W/db2.log" "successfully joined cluster" 75
echo "cluster: two nodes up"

# Write a row through the cluster, as the whitelisted client. The
# first write retries while the cluster finishes electing a leader.
created=""
for i in $(seq 1 75); do
  if "$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
      localhost:4001 exec "CREATE TABLE upgrade_probe (id INTEGER PRIMARY KEY, note TEXT)" 2>/dev/null; then
    created=1; break
  fi
  sleep 0.4
done
[ -n "$created" ] || { echo "could not create the probe table" >&2; exit 1; }
"$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  localhost:4001 exec "INSERT INTO upgrade_probe (id, note) VALUES (1, 'written-before-upgrade')"
echo "cluster: probe row written"

# The upgrade target joins.
start_node db3 localhost:4201 localhost:4202 localhost:4002 "$W/auth/node-upg.json" "$W/dbdata3" "$W/db3.log"
wait_log "$W/db3.log" "successfully joined cluster" 75
echo "upgrade node: joined"

# The leader's join decider forced it to non-voter.
grep -q "joining as non-voter" "$W/db1.log" || {
  echo "leader log does not show the upgrade join decider forcing non-voter" >&2
  grep -i "upgrade" "$W/db1.log" >&2 || true
  exit 1
}
echo "upgrade node: join decider forced non-voter"

# Full data synchronisation: the probe row is read back from the
# upgrade node itself, through its own HTTP API.
found=""
for i in $(seq 1 75); do
  out=$("$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
    -servers "$DBM,$UPG" \
    localhost:4201 query "SELECT note FROM upgrade_probe WHERE id = 1" 2>/dev/null || true)
  case "$out" in
    *written-before-upgrade*) found=1; break ;;
  esac
  sleep 0.4
done
[ -n "$found" ] || { echo "probe row never became readable on the upgrade node" >&2; exit 1; }
echo "upgrade node: synchronised data read back from the upgrade node itself"

# The cluster's own raft configuration lists the upgrade node as a
# non-voter and the original nodes as voters.
"$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  localhost:4001 get "/nodes?nonvoters&ver=2" > "$W/nodes.txt"
python3 - "$W/nodes.txt" <<'PYEOF'
import json, sys
lines = open(sys.argv[1]).read().splitlines()
nodes = json.loads(lines[1])["nodes"]
by_addr = {n["addr"]: n["voter"] for n in nodes}
want = {"localhost:4002": True, "localhost:4102": True, "localhost:4202": False}
for addr, voter in want.items():
    if by_addr.get(addr) != voter:
        print(f"node {addr}: voter={by_addr.get(addr)}, want {voter}", file=sys.stderr)
        sys.exit(1)
print("raft configuration:", by_addr)
PYEOF
echo "upgrade node: raft configuration confirms non-voter"

# A node with an unrelated measurement is refused.
start_node db4 localhost:4301 localhost:4302 localhost:4002 "$W/auth/node-rogue.json" "$W/dbdata4" "$W/db4.log"
sleep 12
if grep -q "successfully joined cluster" "$W/db4.log"; then
  echo "rogue node joined the cluster" >&2
  exit 1
fi
"$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  localhost:4001 get "/nodes?nonvoters&ver=2" > "$W/nodes2.txt"
if grep -q "localhost:4302" "$W/nodes2.txt"; then
  echo "rogue node appears in the cluster configuration" >&2
  exit 1
fi
echo "rogue node: refused, absent from the cluster configuration"

echo "E2E UPGRADE PASS"
