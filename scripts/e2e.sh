#!/usr/bin/env bash
# Local end-to-end run of the RA-TLS database service and the trusted
# framework host, without Gramine or SGX hardware. Exercises:
#   software-quote RA-TLS between host and database, OAuth + ML-KEM
#   session establishment (token bound to the client's ML-KEM key,
#   /auth response signed by the host's RA-TLS identity and verified
#   by the client), session storage in the database, plaintext
#   forwarding over a Unix socket to the example business library,
#   and storage of business data through the framework SQL interface.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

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
python3 scripts/collateral-server.py "$W/auth/collateral" 18091 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18091"
sleep 0.5
cat > "$W/registry.json" <<EOF
{"dbMeasurements": ["$DBM"], "clientMeasurements": ["$CLM"]}
EOF

# Database service with RA-TLS.
"$W/rqlited" -node-id db1 -http-addr localhost:4001 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata" > "$W/rqlited.log" 2>&1 &
for i in $(seq 1 50); do
  grep -q "service listening on" "$W/rqlited.log" && break || sleep 0.4
done
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "db: RA-TLS enabled"

# Second database node joining over WSS (Raft + cluster channels).
"$W/rqlited" -node-id db2 -http-addr localhost:4101 -raft-addr localhost:4102 \
  -join localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata2" > "$W/rqlited2.log" 2>&1 &
for i in $(seq 1 75); do
  grep -q "successfully joined cluster" "$W/rqlited2.log" && break || sleep 0.4
done
grep -q "successfully joined cluster" "$W/rqlited2.log" && echo "db2: joined cluster over WSS"

# Fake Google JWKS + token minter. The app client fetches its own
# KEM-bound token from the minter's /token endpoint at run time.
"$W/e2e-jwks" 127.0.0.1:18080 test-client-id user-123 > "$W/jwks.out" 2>"$W/jwks.log" &
sleep 1

# Framework host with the example business library.
RATLS_HOST_PORT=3000 \
RATLS_HOST_PLUGIN="$W/business.so" \
RATLS_HOST_PLUGINS_ALLOWED="$W/business.so" \
RATLS_HOST_DB_ADDRS="localhost:4001" \
RATLS_SOFT_NODE_FILE="$W/auth/node-host.json" \
RATLS_REGISTRY_FILE="$W/registry.json" \
RATLS_GOOGLE_CLIENT_IDS=test-client-id \
RATLS_GOOGLE_JWKS_URL="http://127.0.0.1:18080/jwks.json" \
"$W/ratls-host" > "$W/host.log" 2>&1 &
for i in $(seq 1 75); do
  grep -q "serving app clients" "$W/host.log" && break || sleep 0.4
done
grep -q "business library" "$W/host.log" && echo "host: business library started"

"$W/e2e-appclient" -base http://127.0.0.1:3000 \
  -mint http://127.0.0.1:18080/token \
  -root "$W/auth/root.pem" \
  -expect "$CLM" \
  -user user-123 \
  -note "hello-from-e2e"

# The collateral documents were actually fetched during the run:
# the serving log records every request the verifiers made.
grep -q "/sgx/certification/v4/tcb" "$W/collateral.log" && echo "collateral: TCB info fetched"
grep -q "/sgx/certification/v4/qe/identity" "$W/collateral.log" && echo "collateral: QE identity fetched"
echo "E2E PASS"
