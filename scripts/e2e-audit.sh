#!/usr/bin/env bash
# Go module downloads go through a fast proxy (the same
# GOPROXY the image build sets in docker/Dockerfile).
export GOPROXY=https://goproxy.cn,direct
# Audit-registry end-to-end run: one combined node in direct
# mode (software quotes) against a real local chain (Hardhat
# node), with the registry contract as its configuration
# source. Exercises, in order:
#
#   1. deployment and population of the MeasurementRegistry
#      contract: the demo node measurement and configuration
#      (the admin setup), and a demo public-key login key;
#   2. the auditor registry: the owner places an auditor on
#      the active list, the auditor writes its own profile and
#      files an audit report against the node's measurement;
#   3. the node serving, and the app client verifying the node
#      (the existing /auth attestation flow) and then finding
#      the report for the verified measurement through the
#      appclient audit lookup, printed with the auditor's
#      profile and its active status;
#   4. the read tooling (contract-calls audit-read) returning
#      the same report from the chain;
#   5. the owner deprecating the auditor: the report still
#      reads back through the client lookup, now with the
#      auditor shown as deprecated.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

W=$(mktemp -d "$HOME/workspace/.e2e-audit.XXXXXX")
echo "workdir: $W"
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  pkill -f "hardhat node" 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

RPC=http://127.0.0.1:8545
CHAIN_ID=31337
M=0x1111111111111111111111111111111111111111111111111111111111111111
NODES_ONE="[\"localhost:4002\"]"
TCB_POLICY_JSON='{"allowedStatuses":["UpToDate"],"qeAllowedStatuses":["UpToDate"]}'
REPORT_URL="https://audits.example/ratls-node-2026-12.pdf"
REPORT_HASH="0x$(printf 'audit-e2e demo report contents' | sha256sum | cut -d' ' -f1)"
LOGIN_HASH="0x$(printf 'audit-e2e demo login public key' | sha256sum | cut -d' ' -f1)"

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-host" ./cmd/ratls-host
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/e2e-jwks" ./tools/e2e-jwks
go build -o "$W/e2e-appclient" ./tools/e2e-appclient
go build -o "$W/contract-calls" ./tools/contract-calls
(cd examples/business-plugin-go && go build -buildmode=c-shared -o "$W/business.so" ./cmd/capi)

"$W/ratls-softauth" -out "$W/auth" -measurements "$M" -names node

python3 scripts/collateral-server.py "$W/auth/collateral" 18102 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18102"
sleep 0.5

admin() {
  (cd contracts && env "$@" npx hardhat run scripts/admin.js --network localhost)
}
audit() {
  (cd contracts && env "$@" npx hardhat run scripts/audit.js --network localhost)
}

setsid bash -c "cd '$PWD/contracts' && exec npx hardhat node --hostname 127.0.0.1 --port 8545" > "$W/chain.log" 2>&1 &
CHAIN_PID=$!
for i in $(seq 1 60); do
  if curl -s --max-time 2 -X POST -H 'content-type: application/json' \
      --data '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}' "$RPC" 2>/dev/null | grep -q 0x7a69; then
    echo "chain: up (pid $CHAIN_PID)"
    break
  fi
  sleep 1
done
curl -s --max-time 2 -X POST -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}' "$RPC" | grep -q 0x7a69

# ---------------------------------------------------------------------------
# 1. Contract deployment and population: measurement, config,
#    login key.
# ---------------------------------------------------------------------------
C1=$(ACTION=deploy admin | grep '^ADDR=' | cut -d= -f2)
echo "contract: $C1"
RPC_URL="$RPC" CHAIN_ID="$CHAIN_ID" NODES_JSON="$NODES_ONE" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
  NODEM="$M" ACTION=setup CONTRACT="$C1" admin > "$W/setup.log" 2>&1
grep -q SETUP_DONE "$W/setup.log" && echo "setup: measurement and configuration registered"
CONTRACT="$C1" ACTION=register-login-key LOGIN_HASH="$LOGIN_HASH" LOGIN_KEY_TYPE=ed25519 \
  LOGIN_KEM_TYPES=X25519MLKEM768 audit | grep -q LOGIN_KEY_SET
echo "setup: demo login key registered"

# ---------------------------------------------------------------------------
# 2. The auditor: added by the owner, profile and report filed
#    from the auditor's own wallet.
# ---------------------------------------------------------------------------
AUDITOR=$(CONTRACT="$C1" ACTION=auditor-address audit | grep '^ADDR=' | cut -d= -f2)
echo "auditor: $AUDITOR"
CONTRACT="$C1" ACTION=add-auditor audit | grep -q ADDED
CONTRACT="$C1" ACTION=set-profile PROFILE_NAME="Example Audit Partners" \
  PROFILE_DESCRIPTION="Enclave and contract audits" PROFILE_WEBSITE="https://audits.example" \
  PROFILE_CONTACT="reports@audits.example" audit | grep -q PROFILE_SET
CONTRACT="$C1" ACTION=file-report MEASUREMENT="$M" REPORT_URL="$REPORT_URL" \
  REPORT_HASH="$REPORT_HASH" audit | grep -q REPORT_FILED
echo "auditor: active, profile written, report filed for the node measurement"

# The read tooling sees the same state.
"$W/contract-calls" audit-read --rpc "$RPC" --contract-addr "$C1" --measurement "$M" > "$W/read1.json"
grep -q "$REPORT_URL" "$W/read1.json" && grep -q '"total": 1' "$W/read1.json"
echo "audit-read: the report reads back by measurement"
"$W/contract-calls" audit-read --rpc "$RPC" --contract-addr "$C1" --auditor "$AUDITOR" > "$W/read2.json"
grep -q '"name": "Example Audit Partners"' "$W/read2.json" && grep -q '"active": true' "$W/read2.json"
echo "audit-read: the auditor record reads back, active, with its profile"

# ---------------------------------------------------------------------------
# 3. The node serves; the app client verifies it and finds the
#    report for the verified measurement.
# ---------------------------------------------------------------------------
"$W/rqlited" -node-id db1 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-rpc "$RPC" -ratls-contract-addr "$C1" -ratls-chain-id "$CHAIN_ID" \
  -ratls-refresh 5s \
  "$W/dbdata" > "$W/rqlited.log" 2>&1 &
for i in $(seq 1 75); do
  grep -q "service listening on" "$W/rqlited.log" && break || sleep 0.4
done
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "node database: up, contract mode"

"$W/e2e-jwks" 127.0.0.1:18080 test-client-id user-123 > "$W/jwks.out" 2>"$W/jwks.log" &
sleep 1

RATLS_HOST_PORT=3000 \
RATLS_HOST_PLUGIN="$W/business.so" \
RATLS_HOST_PLUGINS_ALLOWED="$W/business.so" \
RATLS_HOST_DB_SOCKET="$W/dbdata/db.sock" \
RATLS_SOFT_NODE_FILE="$W/auth/node-node.json" \
RATLS_REGISTRY_RPC="$RPC" \
RATLS_CONTRACT_ADDR="$C1" \
RATLS_CHAIN_ID="$CHAIN_ID" \
RATLS_GOOGLE_CLIENT_IDS=test-client-id \
RATLS_GOOGLE_JWKS_URL="http://127.0.0.1:18080/jwks.json" \
"$W/ratls-host" > "$W/host.log" 2>&1 &
# The wait covers the fresh node's formation flow: a node
# whose contract list is non-empty follows, then announces,
# before it bootstraps (the follow deadline alone is 60 s),
# and the gateway serves only once the database has a leader.
for i in $(seq 1 900); do
  grep -q "serving app clients" "$W/host.log" && break || sleep 0.4
done
grep -q "serving app clients" "$W/host.log" && echo "node gateway: serving app clients"

run_app() {
  "$W/e2e-appclient" -base "http://127.0.0.1:3000" -mint http://127.0.0.1:18080/token \
    -root "$W/auth/root.pem" -expect "$M" -user user-123 -note "$1" \
    -audit-rpc "$RPC" -audit-contract "$C1"
}

run_app "hello-from-audit-e2e" > "$W/app1.log" 2>&1
grep -q "host attestation verified" "$W/app1.log"
grep -q "audit report: $REPORT_URL" "$W/app1.log"
grep -q '"Example Audit Partners"' "$W/app1.log"
grep -q "\[active\]" "$W/app1.log"
echo "app client: node verified; audit lookup found the report, auditor active"

# ---------------------------------------------------------------------------
# 4. Deprecation: the report still reads back, the auditor now
#    shown as deprecated.
# ---------------------------------------------------------------------------
CONTRACT="$C1" ACTION=deprecate REASON="e2e: auditor retired" audit | grep -q DEPRECATED
echo "auditor: deprecated by the owner"

run_app "hello-after-deprecation" > "$W/app2.log" 2>&1
grep -q "audit report: $REPORT_URL" "$W/app2.log"
grep -q "\[deprecated\]" "$W/app2.log"
echo "app client: report still found after deprecation, auditor shown deprecated"

"$W/contract-calls" audit-read --rpc "$RPC" --contract-addr "$C1" --auditor "$AUDITOR" > "$W/read3.json"
grep -q '"active": false' "$W/read3.json"
"$W/contract-calls" audit-read --rpc "$RPC" --contract-addr "$C1" --deprecations > "$W/read4.json"
grep -q "e2e: auditor retired" "$W/read4.json"
echo "audit-read: auditor record shows deprecated; deprecation history carries the reason"

echo "E2E AUDIT PASS"
