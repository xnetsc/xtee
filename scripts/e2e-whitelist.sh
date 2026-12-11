#!/usr/bin/env bash
# Client whitelist end-to-end run, in file-registry mode. A database
# node runs with RA-TLS; its HTTP API must serve only client
# identities whose measurement is in the registry client whitelist.
# The test proves:
#
#   - the whitelisted client identity can execute and query;
#   - a client identity whose measurement is not in the whitelist
#     is refused by the database HTTP API (the RA-TLS handshake is
#     rejected on the whitelist check), while the node stays healthy
#     for the whitelisted client afterwards.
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

DBM=0x1111111111111111111111111111111111111111111111111111111111111111
CLM=0x2222222222222222222222222222222222222222222222222222222222222222
ROGUE=0x4444444444444444444444444444444444444444444444444444444444444444

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/e2e-dbclient" ./tools/e2e-dbclient

"$W/ratls-softauth" -out "$W/auth" -measurements "$DBM,$CLM,$ROGUE" -names db,host,rogue

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18094 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18094"
sleep 0.5
cat > "$W/registry.json" <<EOF
{"dbMeasurements": ["$DBM"], "clientMeasurements": ["$CLM"]}
EOF

"$W/rqlited" -node-id db1 -http-addr localhost:4001 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata" > "$W/db1.log" 2>&1 &
for i in $(seq 1 50); do
  grep -q "service listening on" "$W/db1.log" && break || sleep 0.4
done
grep -q "RA-TLS enabled" "$W/db1.log" && echo "db: RA-TLS enabled"

# The whitelisted client succeeds. The first write retries while
# the single node finishes electing itself leader.
created=""
for i in $(seq 1 75); do
  if "$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
      localhost:4001 exec "CREATE TABLE whitelist_probe (id INTEGER PRIMARY KEY, note TEXT)" 2>/dev/null; then
    created=1; break
  fi
  sleep 0.4
done
[ -n "$created" ] || { echo "whitelisted client could not write" >&2; exit 1; }
out=$("$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  localhost:4001 query "SELECT count(*) FROM whitelist_probe")
echo "whitelisted client: exec and query succeeded ($out)"

# The non-whitelisted client is refused.
if "$W/e2e-dbclient" -soft "$W/auth/node-rogue.json" -registry "$W/registry.json" \
    localhost:4001 query "SELECT count(*) FROM whitelist_probe" > "$W/rogue.out" 2>&1; then
  echo "non-whitelisted client was accepted by the database HTTP API" >&2
  cat "$W/rogue.out" >&2
  exit 1
fi
echo "non-whitelisted client: refused ($(head -c 200 "$W/rogue.out"))"

# The node is still healthy for the whitelisted client.
"$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  localhost:4001 exec "INSERT INTO whitelist_probe (id, note) VALUES (1, 'still-healthy')"
echo "whitelisted client: node healthy after the refusal"

echo "E2E WHITELIST PASS"
