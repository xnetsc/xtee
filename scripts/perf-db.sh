#!/usr/bin/env bash
# Database performance run: a 3-node RA-TLS cluster (file registry,
# software quotes) benchmarked through the RA-TLS HTTPS API, then a
# plain 3-node rqlite cluster as the no-RA-TLS baseline. Node
# addresses are bare host:port in domain form throughout.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

W=$(mktemp -d "$HOME/workspace/.perf.XXXXXX")
echo "workdir: $W"
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

DBM=0x1111111111111111111111111111111111111111111111111111111111111111
CLM=0x2222222222222222222222222222222222222222222222222222222222222222

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/perf-db" ./tools/perf-db

"$W/ratls-softauth" -out "$W/auth" -measurements "$DBM,$CLM" -names db,host

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18102 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18102"
sleep 0.5
cat > "$W/registry.json" <<EOF
{"dbMeasurements": ["$DBM"], "clientMeasurements": ["$CLM"]}
EOF

wait_log() { # file pattern label
  for i in $(seq 1 100); do
    grep -q "$2" "$1" && return 0 || sleep 0.4
  done
  echo "TIMEOUT waiting for '$2' in $1 ($3)"; tail -5 "$1"; exit 1
}

# --- RA-TLS cluster: localhost:4001/4101/4201 (HTTP), 4002/4102/4202 (node) ---
"$W/rqlited" -node-id db1 -http-addr localhost:4001 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata1" > "$W/rqlited1.log" 2>&1 &
wait_log "$W/rqlited1.log" "service listening on" db1
"$W/rqlited" -node-id db2 -http-addr localhost:4101 -raft-addr localhost:4102 \
  -join localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata2" > "$W/rqlited2.log" 2>&1 &
wait_log "$W/rqlited2.log" "successfully joined cluster" db2
"$W/rqlited" -node-id db3 -http-addr localhost:4201 -raft-addr localhost:4202 \
  -join localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata3" > "$W/rqlited3.log" 2>&1 &
wait_log "$W/rqlited3.log" "successfully joined cluster" db3
echo "ratls cluster up: 3 nodes"

"$W/perf-db" -bases localhost:4001,localhost:4101,localhost:4201 \
  -soft-node-file "$W/auth/node-host.json" \
  -registry-file "$W/registry.json"

kill $(jobs -p) 2>/dev/null || true
wait 2>/dev/null || true

# --- Plain cluster (baseline): localhost:4301/4401/4501, raft +2 ---
"$W/rqlited" -node-id p1 -http-addr localhost:4301 -raft-addr localhost:4302 \
  "$W/pdata1" > "$W/plain1.log" 2>&1 &
wait_log "$W/plain1.log" "service listening on" p1
"$W/rqlited" -node-id p2 -http-addr localhost:4401 -raft-addr localhost:4402 \
  -join localhost:4302 \
  "$W/pdata2" > "$W/plain2.log" 2>&1 &
wait_log "$W/plain2.log" "successfully joined cluster" p2
"$W/rqlited" -node-id p3 -http-addr localhost:4501 -raft-addr localhost:4502 \
  -join localhost:4302 \
  "$W/pdata3" > "$W/plain3.log" 2>&1 &
wait_log "$W/plain3.log" "successfully joined cluster" p3
echo "plain cluster up: 3 nodes"

"$W/perf-db" -plain -bases localhost:4301,localhost:4401,localhost:4501

echo "PERF PASS"
