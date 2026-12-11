#!/usr/bin/env bash
# Attestation negative test: the app client verifies the /auth
# response's attestation binding at session establishment (host
# identity certificate quote chain, measurement against the
# client's expected set, response signature). A framework host
# running under a DIFFERENT measurement, issued by the same
# software authority so its quote chain verifies, must be refused
# by the app client at /auth verification time. A control run
# against the same host with the correct expected measurement
# succeeds, proving the refusal is the measurement check and not
# a broken host.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

W=$(mktemp -d "$HOME/workspace/.e2e-attest.XXXXXX")
echo "workdir: $W"
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

DBM=0x1111111111111111111111111111111111111111111111111111111111111111
CLM=0x2222222222222222222222222222222222222222222222222222222222222222
CLM2=0x3333333333333333333333333333333333333333333333333333333333333333

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-host" ./cmd/ratls-host
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/e2e-jwks" ./tools/e2e-jwks
go build -o "$W/e2e-appclient" ./tools/e2e-appclient
go build -buildmode=c-shared -o "$W/business.so" ./examples/business-plugin

# One authority issues all three node files, so every host's quote
# chain verifies against the same root; only measurements differ.
# The registry whitelists both host measurements as database
# clients, so the second host starts and serves normally: the
# only gate under test is the app client's expected set.
"$W/ratls-softauth" -out "$W/auth" -measurements "$DBM,$CLM,$CLM2" -names db,host,host2

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18093 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18093"
sleep 0.5
cat > "$W/registry.json" <<EOF
{"dbMeasurements": ["$DBM"], "clientMeasurements": ["$CLM", "$CLM2"]}
EOF

"$W/rqlited" -node-id db1 -http-addr localhost:4001 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata" > "$W/rqlited.log" 2>&1 &
for i in $(seq 1 50); do
  grep -q "service listening on" "$W/rqlited.log" && break || sleep 0.4
done
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "db: RA-TLS enabled"

"$W/e2e-jwks" 127.0.0.1:18080 test-client-id user-123 > "$W/jwks.out" 2>"$W/jwks.log" &
sleep 1

start_host() { # $1 = port, $2 = node file, $3 = socket, $4 = log
  RATLS_HOST_PORT="$1" \
  RATLS_HOST_PLUGIN="$W/business.so" \
  RATLS_HOST_PLUGINS_ALLOWED="$W/business.so" \
  RATLS_HOST_SOCKET="$3" \
  RATLS_HOST_DB_ADDRS="localhost:4001" \
  RATLS_SOFT_NODE_FILE="$2" \
  RATLS_REGISTRY_FILE="$W/registry.json" \
  RATLS_GOOGLE_CLIENT_IDS=test-client-id \
  RATLS_GOOGLE_JWKS_URL="http://127.0.0.1:18080/jwks.json" \
  "$W/ratls-host" > "$4" 2>&1 &
  for i in $(seq 1 75); do
    grep -q "serving app clients" "$4" && break || sleep 0.4
  done
  grep -q "business library" "$4"
}

start_host 3000 "$W/auth/node-host.json" "@ratls-business" "$W/host.log"
echo "host (expected measurement): serving"

start_host 3001 "$W/auth/node-host2.json" "@ratls-business-2" "$W/host2.log"
echo "host (other measurement): serving"

appclient() { # $1 = base URL, $2 = expected measurements
  "$W/e2e-appclient" -base "$1" -mint http://127.0.0.1:18080/token \
    -root "$W/auth/root.pem" -expect "$2" -user user-123 -note "hello-from-attest-e2e"
}

# Positive control: the expected host passes the full flow.
appclient http://127.0.0.1:3000 "$CLM" > "$W/client-good.log" 2>&1
grep -q "E2E APP FLOW PASS" "$W/client-good.log" && echo "client: expected host accepted"

# Negative: the other host, with only the first host's measurement
# expected, is refused at /auth verification time.
if appclient http://127.0.0.1:3001 "$CLM" > "$W/client-bad.log" 2>&1; then
  echo "ATTEST NEGATIVE FAILED: app client accepted a host with an unexpected measurement"
  cat "$W/client-bad.log"
  exit 1
fi
grep -q "not in the expected set" "$W/client-bad.log" \
  && echo "client: unexpected host refused at /auth verification: $(grep 'not in the expected set' "$W/client-bad.log" | head -1)"

# Control: the same other host is accepted when its measurement
# is the expected one, so the refusal above is the measurement
# check itself.
appclient http://127.0.0.1:3001 "$CLM2" > "$W/client-control.log" 2>&1
grep -q "E2E APP FLOW PASS" "$W/client-control.log" && echo "client: control run accepted with the matching expectation"

echo "E2E ATTEST PASS"
