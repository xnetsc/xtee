#!/usr/bin/env bash
# Collateral negative test: the software authority constructs its
# collateral document set with the platform's own TCB level marked
# OutOfDate. Collateral is fetched and evaluated on every
# handshake in the run, so the second database node cannot join
# the cluster, and a client handshake against the first node is
# refused with the TCB status named. The control is
# scripts/e2e.sh: the same stack with the documents constructed
# UpToDate passes end to end.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

W=$(mktemp -d "$HOME/workspace/.e2e-collateral.XXXXXX")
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
go build -o "$W/e2e-dbclient" ./tools/e2e-dbclient

"$W/ratls-softauth" -out "$W/auth" -measurements "$DBM,$CLM" -names db,host -collateral-outofdate
cat > "$W/registry.json" <<EOF
{"dbMeasurements": ["$DBM"], "clientMeasurements": ["$CLM"]}
EOF

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18105 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18105"
sleep 0.5

# First database node: it starts and serves; only handshakes that
# evaluate its platform's collateral are affected.
"$W/rqlited" -node-id db1 -http-addr localhost:4001 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata" > "$W/rqlited.log" 2>&1 &
for i in $(seq 1 50); do
  grep -q "service listening on" "$W/rqlited.log" && break || sleep 0.4
done
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "db: RA-TLS enabled"

# Second node: its join handshake evaluates db1's collateral, is
# refused, and it never joins the cluster.
"$W/rqlited" -node-id db2 -http-addr localhost:4101 -raft-addr localhost:4102 \
  -join localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata2" > "$W/rqlited2.log" 2>&1 &
sleep 15
if grep -q "successfully joined cluster" "$W/rqlited2.log"; then
  echo "COLLATERAL NEGATIVE FAILED: db2 joined the cluster although the platform collateral is OutOfDate"
  exit 1
fi
echo "db2: cluster join refused (no successful join in its log)"

# The refusal surfaces deterministically on the client path: the
# client tool verifies db1, evaluates the same collateral, and
# fails with the TCB status named.
if "$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
    localhost:4001 query "SELECT 1" > "$W/client.log" 2>&1; then
  echo "COLLATERAL NEGATIVE FAILED: client query succeeded although the platform collateral is OutOfDate"
  cat "$W/client.log"
  exit 1
fi
grep -q "OutOfDate" "$W/client.log" \
  && echo "client: handshake refused with the TCB status named: $(grep 'OutOfDate' "$W/client.log" | head -1)"

grep -q "/sgx/certification/v4/tcb" "$W/collateral.log" && echo "collateral: TCB info fetched"
echo "E2E COLLATERAL PASS"
