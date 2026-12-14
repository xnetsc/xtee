#!/usr/bin/env bash
# Go module downloads go through a fast proxy (the same
# GOPROXY the image build sets in docker/Dockerfile).
export GOPROXY=https://goproxy.cn,direct
# Single-list admission end-to-end run, in file-registry mode.
# There is one measurement list, the node list, and it governs
# node-to-node admission: a node whose measurement is not the
# cluster's own cannot join or synchronise, because the RA-TLS
# (WSS) handshake only accepts a peer with the identical
# measurement. The test proves:
#
#   - a second node with the listed measurement joins the
#     cluster and synchronises (a row written on the first node
#     is read back through the second node's own database
#     socket);
#   - a node with an unlisted (rogue) measurement never joins:
#     its join is refused at the handshake, it never appears in
#     the cluster configuration, and the cluster stays healthy
#     for the admitted nodes afterwards.
#
# This replaces the pre-merge client-whitelist run: the separate
# client list it tested no longer exists. App clients are not
# measurement-checked against a list of their own; they verify
# the NODE they talk to against this same node list (covered by
# scripts/e2e-attest.sh and the -expect set in scripts/e2e.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

W=$(mktemp -d "$HOME/workspace/.e2e-whitelist.XXXXXX")
echo "workdir: $W"
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

M=0x1111111111111111111111111111111111111111111111111111111111111111
ROGUE=0x4444444444444444444444444444444444444444444444444444444444444444

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/e2e-dbclient" ./tools/e2e-dbclient

"$W/ratls-softauth" -out "$W/auth" -measurements "$M,$ROGUE" -names node,rogue

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18094 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18094"
sleep 0.5
cat > "$W/registry.json" <<EOF
{"nodeMeasurements": ["$M"]}
EOF

"$W/rqlited" -node-id db1 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata" > "$W/db1.log" 2>&1 &
for i in $(seq 1 50); do
  grep -q "service listening on" "$W/db1.log" && break || sleep 0.4
done
grep -q "RA-TLS enabled" "$W/db1.log" && echo "node1: RA-TLS enabled"

# A write on node1, retried while the single node finishes
# electing itself leader.
created=""
for i in $(seq 1 75); do
  if "$W/e2e-dbclient" -socket "$W/dbdata/db.sock" \
      exec "CREATE TABLE admission_probe (id INTEGER PRIMARY KEY, note TEXT)" 2>/dev/null; then
    created=1; break
  fi
  sleep 0.4
done
[ -n "$created" ] || { echo "node1 could not write" >&2; exit 1; }
"$W/e2e-dbclient" -socket "$W/dbdata/db.sock" \
  exec "INSERT INTO admission_probe (id, note) VALUES (1, 'from-node1')"
echo "node1: write succeeded"

# A second node with the listed measurement joins and syncs.
"$W/rqlited" -node-id db2 -raft-addr localhost:4102 \
  -join localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata2" > "$W/db2.log" 2>&1 &
for i in $(seq 1 75); do
  grep -q "successfully joined cluster" "$W/db2.log" && break || sleep 0.4
done
grep -q "successfully joined cluster" "$W/db2.log" && echo "node2: joined (listed measurement admitted)"
found=""
for i in $(seq 1 75); do
  out=$("$W/e2e-dbclient" -socket "$W/dbdata2/db.sock" query "SELECT note FROM admission_probe WHERE id = 1" 2>/dev/null || true)
  case "$out" in
    *from-node1*) found=1; break ;;
  esac
  sleep 0.4
done
[ -n "$found" ] || { echo "row written on node1 never became readable on node2" >&2; exit 1; }
echo "node2: synchronised data read back through its own socket"

# A node with an unlisted measurement is refused: it never joins
# and never appears in the configuration.
"$W/rqlited" -node-id db3 -raft-addr localhost:4202 \
  -join localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-rogue.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata3" > "$W/db3.log" 2>&1 &
sleep 12
if grep -q "successfully joined cluster" "$W/db3.log"; then
  echo "rogue node joined the cluster" >&2
  exit 1
fi
"$W/e2e-dbclient" -socket "$W/dbdata/db.sock" get "/nodes?nonvoters&ver=2" > "$W/nodes.txt"
if grep -q "localhost:4202" "$W/nodes.txt"; then
  echo "rogue node appears in the cluster configuration" >&2
  exit 1
fi
echo "rogue node: refused at the handshake, absent from the configuration"

# The cluster is still healthy for the admitted nodes.
"$W/e2e-dbclient" -socket "$W/dbdata/db.sock" \
  exec "INSERT INTO admission_probe (id, note) VALUES (2, 'still-healthy')"
echo "node1: healthy after the refusal"

echo "E2E WHITELIST PASS"
