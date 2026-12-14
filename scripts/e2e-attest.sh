#!/usr/bin/env bash
# Go module downloads go through a fast proxy (the same
# GOPROXY the image build sets in docker/Dockerfile).
export GOPROXY=https://goproxy.cn,direct
# Attestation negative test: the app client verifies the /auth
# response's attestation binding at session establishment (node
# identity certificate quote chain, measurement against the
# client's expected set drawn from the one node list, response
# signature). A combined node running under a DIFFERENT
# measurement, issued by the same software authority so its quote
# chain verifies, must be refused by the app client at /auth
# verification time. A control run against the same node with
# the correct expected measurement succeeds, proving the refusal
# is the measurement check and not a broken node.
#
# Both measurements are in the registry's one node list, so both
# nodes start and serve normally: the only gate under test is
# the app client's expected set.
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

M=0x1111111111111111111111111111111111111111111111111111111111111111
M2=0x3333333333333333333333333333333333333333333333333333333333333333

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-host" ./cmd/ratls-host
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/e2e-jwks" ./tools/e2e-jwks
go build -o "$W/e2e-appclient" ./tools/e2e-appclient
(cd examples/business-plugin-go && go build -buildmode=c-shared -o "$W/business.so" ./cmd/capi)

# One authority issues both node files, so every node's quote
# chain verifies against the same root; only measurements
# differ.
"$W/ratls-softauth" -out "$W/auth" -measurements "$M,$M2" -names node,node2

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18093 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18093"
sleep 0.5
cat > "$W/registry.json" <<EOF
{"nodeMeasurements": ["$M", "$M2"]}
EOF

start_node() { # $1 = node file, $2 = raft addr, $3 = data dir, $4 = app port, $5 = tag
  "$W/rqlited" -node-id "$5" -raft-addr "$2" \
    -ratls -ratls-soft-node-file "$1" \
    -ratls-registry-file "$W/registry.json" \
    "$3" > "$W/$5-db.log" 2>&1 &
  for i in $(seq 1 50); do
    grep -q "service listening on" "$W/$5-db.log" && break || sleep 0.4
  done
  grep -q "RA-TLS enabled" "$W/$5-db.log"
  RATLS_HOST_PORT="$4" \
  RATLS_HOST_PLUGIN="$W/business.so" \
  RATLS_HOST_PLUGINS_ALLOWED="$W/business.so" \
  RATLS_HOST_DB_SOCKET="$3/db.sock" \
  RATLS_SOFT_NODE_FILE="$1" \
  RATLS_REGISTRY_FILE="$W/registry.json" \
  RATLS_GOOGLE_CLIENT_IDS=test-client-id \
  RATLS_GOOGLE_JWKS_URL="http://127.0.0.1:18080/jwks.json" \
  "$W/ratls-host" > "$W/$5-host.log" 2>&1 &
  for i in $(seq 1 75); do
    grep -q "serving app clients" "$W/$5-host.log" && break || sleep 0.4
  done
  grep -q "business library" "$W/$5-host.log"
}

"$W/e2e-jwks" 127.0.0.1:18080 test-client-id user-123 > "$W/jwks.out" 2>"$W/jwks.log" &
sleep 1

start_node "$W/auth/node-node.json" localhost:4002 "$W/dbdata" 3000 db1
echo "node (expected measurement): serving"

start_node "$W/auth/node-node2.json" localhost:4102 "$W/dbdata2" 3001 db2
echo "node (other measurement): serving"

appclient() { # $1 = base URL, $2 = expected measurements
  "$W/e2e-appclient" -base "$1" -mint http://127.0.0.1:18080/token \
    -root "$W/auth/root.pem" -expect "$2" -user user-123 -note "hello-from-attest-e2e"
}

# Positive control: the expected node passes the full flow.
appclient http://127.0.0.1:3000 "$M" > "$W/client-good.log" 2>&1
grep -q "E2E APP FLOW PASS" "$W/client-good.log" && echo "client: expected node accepted"

# Negative: the other node, with only the first node's
# measurement expected, is refused at /auth verification time.
if appclient http://127.0.0.1:3001 "$M" > "$W/client-bad.log" 2>&1; then
  echo "ATTEST NEGATIVE FAILED: app client accepted a node with an unexpected measurement"
  cat "$W/client-bad.log"
  exit 1
fi
grep -q "not in the expected set" "$W/client-bad.log" \
  && echo "client: unexpected node refused at /auth verification: $(grep 'not in the expected set' "$W/client-bad.log" | head -1)"

# Control: the same other node is accepted when its measurement
# is the expected one, so the refusal above is the measurement
# check itself.
appclient http://127.0.0.1:3001 "$M2" > "$W/client-control.log" 2>&1
grep -q "E2E APP FLOW PASS" "$W/client-control.log" && echo "client: control run accepted with the matching expectation"

echo "E2E ATTEST PASS"
