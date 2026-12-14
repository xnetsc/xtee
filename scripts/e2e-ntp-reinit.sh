#!/usr/bin/env bash
# Go module downloads go through a fast proxy (the same
# GOPROXY the image build sets in docker/Dockerfile).
export GOPROXY=https://goproxy.cn,direct
# Coordinated-clock re-initialisation end-to-end run: the NTP
# server set is contract configuration, and when the accepted set
# changes, the framework host's clock re-initialises with the
# initialisation semantics, not a silent list swap:
#
#   1. the contract's ntpServers names a first (working) fake SNTP
#      server; the host boots on it and the app flow succeeds;
#   2. the contract's ntpServers is changed to a second working
#      server whose replies are delayed, stretching the re-sync:
#      while it runs, the host's clock is uninitialized again and
#      the gateway refuses app requests (503), exactly as before
#      the first initialisation; when the re-sync completes the
#      gate reopens and the app flow succeeds;
#   3. the contract's ntpServers is changed to an unreachable
#      server: the new version is only an adoption candidate,
#      and the validate-before-overwrite gate rejects it (every
#      server in it is dead), so it is never adopted — the
#      adopted set stays in force, the clock is never
#      re-initialised onto the dead set, the gate never closes,
#      and the app flow keeps succeeding; when the contract
#      then names a reachable set, that candidate validates, is
#      adopted, and the clock re-initialises onto it. The host
#      never exits.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

W=$(mktemp -d "$HOME/workspace/.e2e-ntp-reinit.XXXXXX")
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
NODES="[\"localhost:4002\"]"
TCB_POLICY_JSON='{"allowedStatuses":["UpToDate"],"qeAllowedStatuses":["UpToDate"]}'

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-host" ./cmd/ratls-host
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/fake-ntp" ./tools/fake-ntp
go build -o "$W/e2e-jwks" ./tools/e2e-jwks
go build -o "$W/e2e-appclient" ./tools/e2e-appclient
(cd examples/business-plugin-go && go build -buildmode=c-shared -o "$W/business.so" ./cmd/capi)

"$W/ratls-softauth" -out "$W/auth" -measurements "$M" -names node

python3 scripts/collateral-server.py "$W/auth/collateral" 18106 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18106"
sleep 0.5

admin() {
  (cd contracts && env "$@" npx hardhat run scripts/admin.js --network localhost)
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

# Two fake SNTP servers. The second delays its replies by 2.5s
# (inside the clock's 3s query timeout), so the re-initialisation
# it takes part in has an observable uninitialized window.
"$W/fake-ntp" -addr 127.0.0.1:11230 -offset 2s > "$W/ntp1.log" 2>&1 &
"$W/fake-ntp" -addr 127.0.0.1:11231 -offset 3s -delay 2500ms > "$W/ntp2.log" 2>&1 &
sleep 1
grep -q "listening" "$W/ntp1.log" && grep -q "listening" "$W/ntp2.log" && echo "fake-ntp: both servers listening"

setup_contract() {
  # $1 = NTP servers JSON written into the contract.
  local addr
  addr=$(ACTION=deploy admin | grep '^ADDR=' | cut -d= -f2)
  RPC_URL="$RPC" CHAIN_ID="$CHAIN_ID" NODES_JSON="$NODES" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
    NTP_SERVERS_JSON="$1" \
    NODEM="$M" ACTION=setup CONTRACT="$addr" admin > "$W/setup.log" 2>&1
  grep -q SETUP_DONE "$W/setup.log"
  echo "$addr"
}

set_ntp() {
  # $1 = NTP servers JSON; rewrites the configuration entries on
  # the running contract, raising its configuration version.
  RPC_URL="$RPC" CHAIN_ID="$CHAIN_ID" NODES_JSON="$NODES" TCB_POLICY_JSON="$TCB_POLICY_JSON" \
    NTP_SERVERS_JSON="$1" \
    NODEM="$M" ACTION=setup CONTRACT="$C1" admin > "$W/setup-ntp.log" 2>&1
  grep -q SETUP_DONE "$W/setup-ntp.log"
}

C1=$(setup_contract '["127.0.0.1:11230"]')
echo "contract: $C1 (ntpServers = first set)"

"$W/rqlited" -node-id db1 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-rpc "$RPC" -ratls-contract-addr "$C1" -ratls-chain-id "$CHAIN_ID" \
  -ratls-refresh 5s \
  "$W/dbdata" > "$W/rqlited.log" 2>&1 &
for i in $(seq 1 75); do
  grep -q "service listening on" "$W/rqlited.log" && break || sleep 0.4
done
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "db1: up"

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
HOST_PID=$!
for i in $(seq 1 100); do
  grep -q "serving app clients" "$W/host.log" && break || sleep 0.4
done
grep -q "serving app clients" "$W/host.log" && echo "host: up, clock initialised on the first NTP set"

run_app() {
  "$W/e2e-appclient" -base http://127.0.0.1:3000 -mint http://127.0.0.1:18080/token \
    -root "$W/auth/root.pem" -expect "$M" -user user-123 -note "$1"
}

gate_status() {
  curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:3000/ 2>/dev/null || echo "000"
}

run_app "hello-before-ntp-change"
echo "app flow: OK on the first NTP set"
[ "$(gate_status)" != "503" ] || { echo "gate closed before any change"; exit 1; }

# ---------------------------------------------------------------------------
# Change the accepted NTP set to the delayed second server. The
# host re-initialises: the gate must close (503) while the re-sync
# runs and reopen when it completes.
# ---------------------------------------------------------------------------
set_ntp '["127.0.0.1:11231"]'
echo "contract: ntpServers changed to the second (delayed) set"
SAW_CLOSED=0
SAW_REOPENED=0
for i in $(seq 1 240); do
  S=$(gate_status)
  if [ "$S" = "503" ]; then
    SAW_CLOSED=1
  elif [ "$SAW_CLOSED" = "1" ] && [ "$S" != "000" ]; then
    # A real HTTP response other than 503: the gate reopened. (A
    # connection failure, status 000, is not a reopening.)
    SAW_REOPENED=1
    break
  fi
  sleep 0.5
done
[ "$SAW_CLOSED" = "1" ] || { echo "GATE PROOF FAILED: the gate never closed during re-initialisation"; tail -5 "$W/host.log"; exit 1; }
[ "$SAW_REOPENED" = "1" ] || { echo "GATE PROOF FAILED: the gate never reopened after re-initialisation"; tail -5 "$W/host.log"; exit 1; }
echo "gate: closed (503) during re-initialisation, reopened after"
grep -q "re-initialised" "$W/host.log" && echo "host: clock re-initialisation logged"
run_app "hello-after-ntp-change"
echo "app flow: OK on the second NTP set"

# ---------------------------------------------------------------------------
# Change the contract's NTP set to an unreachable server: the
# new version is an adoption candidate, and the
# validate-before-overwrite gate probes it before anything is
# overwritten — every server in it is dead, so the candidate is
# rejected and never adopted. The adopted (second) set stays in
# force: the clock is never re-initialised onto the dead set,
# the gate never closes, and the app flow keeps succeeding on
# the adopted set. The host never exits.
# ---------------------------------------------------------------------------
set_ntp '["127.0.0.1:11299"]'
echo "contract: ntpServers changed to an unreachable set"
for i in $(seq 1 240); do
  grep -q "configuration candidate rejected" "$W/host.log" && break || sleep 0.5
done
grep -q "configuration candidate rejected" "$W/host.log" \
  && grep -q "NTP server list" "$W/host.log" \
  && grep -q "stays in force" "$W/host.log" \
  || { echo "REJECTION PROOF FAILED: no rejection line naming the NTP entry"; tail -5 "$W/host.log"; exit 1; }
echo "host: dead-NTP candidate rejected at the gate, the entry and the standing configuration named"
kill -0 "$HOST_PID" 2>/dev/null || { echo "REJECTION PROOF FAILED: the host exited on a dead-NTP candidate"; tail -5 "$W/host.log"; exit 1; }
# The gate must stay open for a sustained window: a change
# that is never adopted cannot close it.
for i in $(seq 1 20); do
  [ "$(gate_status)" != "503" ] || { echo "REJECTION PROOF FAILED: the gate closed on a candidate that was never adopted"; tail -5 "$W/host.log"; exit 1; }
  sleep 0.5
done
run_app "hello-on-adopted-set-after-rejection"
echo "app flow: OK on the adopted (second) set, the rejected set never took effect"

# ---------------------------------------------------------------------------
# Name a reachable set again: the new candidate validates, is
# adopted, and the clock re-initialises onto it; the app flow
# succeeds on it. The host never exited.
# ---------------------------------------------------------------------------
REINIT_BEFORE=$(grep -c "re-initialised" "$W/host.log" || true)
set_ntp '["127.0.0.1:11230"]'
echo "contract: ntpServers restored to the first (working) set"
for i in $(seq 1 240); do
  [ "$(grep -c "re-initialised" "$W/host.log" || true)" -gt "$REINIT_BEFORE" ] && break || sleep 0.5
done
[ "$(grep -c "re-initialised" "$W/host.log" || true)" -gt "$REINIT_BEFORE" ] || { echo "ADOPTION PROOF FAILED: the reachable set was not adopted and re-initialised onto"; tail -5 "$W/host.log"; exit 1; }
kill -0 "$HOST_PID" 2>/dev/null || { echo "ADOPTION PROOF FAILED: the host exited"; tail -5 "$W/host.log"; exit 1; }
echo "host: reachable set adopted and re-initialised onto, host never exited"
run_app "hello-after-ntp-recovery"
echo "app flow: OK after the reachable set was adopted"

echo "E2E NTP REINIT PASS"
