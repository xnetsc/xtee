#!/usr/bin/env bash
# Go module downloads go through a fast proxy (the same
# GOPROXY the image build sets in docker/Dockerfile).
export GOPROXY=https://goproxy.cn,direct
# Collateral negative test: the software authority constructs its
# collateral document set with the platform's own TCB level marked
# OutOfDate. Collateral is fetched and evaluated on every
# handshake in the run, so the second node cannot join the
# cluster, and an app client opening a session with the first
# node is refused at /auth verification with the TCB status
# named. The control is scripts/e2e.sh: the same stack with the
# documents constructed UpToDate passes end to end.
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

M=0x1111111111111111111111111111111111111111111111111111111111111111

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-host" ./cmd/ratls-host
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/e2e-jwks" ./tools/e2e-jwks
go build -o "$W/e2e-appclient" ./tools/e2e-appclient
(cd examples/business-plugin-go && go build -buildmode=c-shared -o "$W/business.so" ./cmd/capi)

"$W/ratls-softauth" -out "$W/auth" -measurements "$M" -names node -collateral-outofdate
cat > "$W/registry.json" <<EOF
{"nodeMeasurements": ["$M"]}
EOF

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18105 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18105"
sleep 0.5

# First node: it starts and serves; only handshakes that
# evaluate its platform's collateral are affected.
"$W/rqlited" -node-id db1 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata" > "$W/rqlited.log" 2>&1 &
for i in $(seq 1 50); do
  grep -q "service listening on" "$W/rqlited.log" && break || sleep 0.4
done
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "node1 database: RA-TLS enabled"

"$W/e2e-jwks" 127.0.0.1:18080 test-client-id user-123 > "$W/jwks.out" 2>"$W/jwks.log" &
sleep 1

RATLS_HOST_PORT=3000 \
RATLS_HOST_PLUGIN="$W/business.so" \
RATLS_HOST_PLUGINS_ALLOWED="$W/business.so" \
RATLS_HOST_DB_SOCKET="$W/dbdata/db.sock" \
RATLS_SOFT_NODE_FILE="$W/auth/node-node.json" \
RATLS_REGISTRY_FILE="$W/registry.json" \
RATLS_GOOGLE_CLIENT_IDS=test-client-id \
RATLS_GOOGLE_JWKS_URL="http://127.0.0.1:18080/jwks.json" \
"$W/ratls-host" > "$W/host.log" 2>&1 &
for i in $(seq 1 75); do
  grep -q "serving app clients" "$W/host.log" && break || sleep 0.4
done
grep -q "business library" "$W/host.log" && echo "node1 gateway: serving"

# Second node: its join handshake evaluates node1's collateral,
# is refused, and it never joins the cluster.
"$W/rqlited" -node-id db2 -raft-addr localhost:4102 \
  -join localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata2" > "$W/rqlited2.log" 2>&1 &
sleep 15
if grep -q "successfully joined cluster" "$W/rqlited2.log"; then
  echo "COLLATERAL NEGATIVE FAILED: db2 joined the cluster although the platform collateral is OutOfDate"
  exit 1
fi
echo "node2: cluster join refused (no successful join in its log)"

# The refusal surfaces deterministically on the client path: the
# app client verifies node1's /auth attestation, evaluates the
# same collateral, and fails with the TCB status named.
if "$W/e2e-appclient" -base http://127.0.0.1:3000 -mint http://127.0.0.1:18080/token \
    -root "$W/auth/root.pem" -expect "$M" -user user-123 -note "hello-from-collateral-e2e" \
    > "$W/client.log" 2>&1; then
  echo "COLLATERAL NEGATIVE FAILED: app client opened a session although the platform collateral is OutOfDate"
  cat "$W/client.log"
  exit 1
fi
grep -q "OutOfDate" "$W/client.log" \
  && echo "client: /auth verification refused with the TCB status named: $(grep 'OutOfDate' "$W/client.log" | head -1)"

grep -q "/sgx/certification/v4/tcb" "$W/collateral.log" && echo "collateral: TCB info fetched"
echo "E2E COLLATERAL PASS"
