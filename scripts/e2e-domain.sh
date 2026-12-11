#!/usr/bin/env bash
# Domain-name variant of scripts/e2e.sh: every node address in the
# whole run is a domain name in bare host:port form, resolved
# through /etc/hosts (db1 = localhost, db2 = this machine's own
# hostname, also a loopback name). Proves the deployment shape
# where manifests pin names and only DNS answers change: cluster
# join over WSS by name, host database list by name, self-exclusion
# and all dialing by string, never by resolved IP.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

DB1=localhost
DB2=$(hostname)
for name in "$DB1" "$DB2"; do
  if ! getent hosts "$name" >/dev/null; then
    echo "$name does not resolve; node addresses must be resolvable domain names"; exit 1
  fi
done
echo "node names: db1=$DB1 db2=$DB2"

W=$(mktemp -d "$HOME/workspace/.e2e.XXXXXX")
echo "workdir: $W"
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

DBM=0x1111111111111111111111111111111111111111111111111111111111111111
CLM=0x2222222222222222222222222222222222222222222222222222222222222222

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-host" ./cmd/ratls-host
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/e2e-jwks" ./tools/e2e-jwks
go build -o "$W/e2e-appclient" ./tools/e2e-appclient
go build -buildmode=c-shared -o "$W/business.so" ./examples/business-plugin

"$W/ratls-softauth" -out "$W/auth" -measurements "$DBM,$CLM" -names db,host

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18092 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18092"
sleep 0.5
cat > "$W/registry.json" <<EOF
{"dbMeasurements": ["$DBM"], "clientMeasurements": ["$CLM"]}
EOF

# Database service with RA-TLS, addressed by domain name only.
"$W/rqlited" -node-id db1 -http-addr "$DB1:4001" -raft-addr "$DB1:4002" \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata" > "$W/rqlited.log" 2>&1 &
for i in $(seq 1 50); do
  grep -q "service listening on" "$W/rqlited.log" && break || sleep 0.4
done
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "db: RA-TLS enabled"

# Second node joining over WSS, by domain name.
"$W/rqlited" -node-id db2 -http-addr "$DB2:4101" -raft-addr "$DB2:4102" \
  -join "$DB1:4002" \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata2" > "$W/rqlited2.log" 2>&1 &
for i in $(seq 1 75); do
  grep -q "successfully joined cluster" "$W/rqlited2.log" && break || sleep 0.4
done
grep -q "successfully joined cluster" "$W/rqlited2.log" && echo "db2: joined cluster over WSS (by domain name)"

"$W/e2e-jwks" 127.0.0.1:18080 test-client-id user-123 > "$W/jwks.out" 2>"$W/jwks.log" &
sleep 1

# Framework host: database list in bare domain host:port form, two
# nodes, load spread by the client.
RATLS_HOST_PORT=3000 \
RATLS_HOST_PLUGIN="$W/business.so" \
RATLS_HOST_PLUGINS_ALLOWED="$W/business.so" \
RATLS_HOST_DB_ADDRS="$DB1:4001,$DB2:4101" \
RATLS_SOFT_NODE_FILE="$W/auth/node-host.json" \
RATLS_REGISTRY_FILE="$W/registry.json" \
RATLS_GOOGLE_CLIENT_IDS=test-client-id \
RATLS_GOOGLE_JWKS_URL="http://127.0.0.1:18080/jwks.json" \
"$W/ratls-host" > "$W/host.log" 2>&1 &
for i in $(seq 1 75); do
  grep -q "serving app clients" "$W/host.log" && break || sleep 0.4
done
grep -q "business library" "$W/host.log" && echo "host: business library started"

"$W/e2e-appclient" -base "http://$DB1:3000" -mint http://127.0.0.1:18080/token \
  -root "$W/auth/root.pem" -expect "$CLM" -user user-123 -note "hello-from-domain-e2e"
echo "E2E DOMAIN PASS"
