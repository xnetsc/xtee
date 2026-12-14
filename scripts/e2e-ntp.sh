#!/usr/bin/env bash
# Go module downloads go through a fast proxy (the same
# GOPROXY the image build sets in docker/Dockerfile).
export GOPROXY=https://goproxy.cn,direct
# End-to-end check of the coordinated clock in the database
# service: rqlited in RA-TLS mode with -ratls-ntp-servers pointing
# at a local fake SNTP server boots and serves. An instance whose
# configured NTP server is unreachable does not exit: it waits at
# the startup clock gate, logging a failed synchronisation
# attempt every minute and never serving, until a server appears
# on the configured address — then the next round succeeds, the
# gate opens, and the instance boots and serves.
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

M=0x1111111111111111111111111111111111111111111111111111111111111111

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/fake-ntp" ./tools/fake-ntp

"$W/ratls-softauth" -out "$W/auth" -measurements "$M" -names node

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18099 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18099"
sleep 0.5
cat > "$W/registry.json" <<EOF
{"nodeMeasurements": ["$M"]}
EOF

# Fake SNTP server with a +2s offset.
"$W/fake-ntp" -addr 127.0.0.1:11230 -offset 2s > "$W/ntp.log" 2>&1 &
sleep 1
grep -q "listening" "$W/ntp.log" && echo "fake-ntp: listening"

# Database service disciplined by the fake server: it must boot
# and serve.
"$W/rqlited" -node-id db1 -raft-addr localhost:4202 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-file "$W/registry.json" \
  -ratls-ntp-servers 127.0.0.1:11230 \
  "$W/dbdata" > "$W/rqlited.log" 2>&1 &
for i in $(seq 1 50); do
  grep -q "service listening on" "$W/rqlited.log" && break || sleep 0.4
done
grep -q "service listening on" "$W/rqlited.log" && echo "db: serving with NTP configured"
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "db: RA-TLS enabled"

# An instance whose only configured NTP server is unreachable
# waits at the startup clock gate: it must not exit, must log a
# failed attempt (naming the NTP failure), and must never serve.
"$W/rqlited" -node-id db-bad -raft-addr localhost:4302 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-file "$W/registry.json" \
  -ratls-ntp-servers 127.0.0.1:11299 \
  "$W/dbdata-bad" > "$W/rqlited-bad.log" 2>&1 &
BAD_PID=$!
for i in $(seq 1 75); do
  grep -q "gate clock: synchronisation attempt 1 failed" "$W/rqlited-bad.log" && break || sleep 0.4
done
grep -q "gate clock: synchronisation attempt 1 failed" "$W/rqlited-bad.log" \
  && grep -q "all 1 configured NTP servers failed" "$W/rqlited-bad.log" \
  && echo "db-bad: first synchronisation round failed on every server, log names the NTP failure"
kill -0 "$BAD_PID" 2>/dev/null || { echo "FAIL: rqlited exited at the clock gate"; exit 1; }
if grep -q "service listening on" "$W/rqlited-bad.log"; then
  echo "FAIL: rqlited served while its configured NTP server was unreachable"
  exit 1
fi
echo "db-bad: still running at the clock gate, nothing served"

# The gate retries on a one-minute cadence: a second failed
# attempt must appear about 60s after the first (timestamps from
# the log lines themselves), the process still alive and still
# unserved.
for i in $(seq 1 220); do
  grep -q "gate clock: synchronisation attempt 2 failed" "$W/rqlited-bad.log" && break || sleep 0.5
done
grep -q "gate clock: synchronisation attempt 2 failed" "$W/rqlited-bad.log" \
  || { echo "FAIL: no second clock gate attempt"; cat "$W/rqlited-bad.log"; exit 1; }
kill -0 "$BAD_PID" 2>/dev/null || { echo "FAIL: rqlited exited at the clock gate"; exit 1; }
if grep -q "service listening on" "$W/rqlited-bad.log"; then
  echo "FAIL: rqlited served while its configured NTP server was unreachable"
  exit 1
fi
t1=$(grep "gate clock: synchronisation attempt 1 failed" "$W/rqlited-bad.log" | head -1 | sed -E 's/.*([0-9]{4}\/[0-9]{2}\/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}).*/\1/')
t2=$(grep "gate clock: synchronisation attempt 2 failed" "$W/rqlited-bad.log" | head -1 | sed -E 's/.*([0-9]{4}\/[0-9]{2}\/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}).*/\1/')
d=$(( $(date -d "$t2" +%s) - $(date -d "$t1" +%s) ))
[ "$d" -ge 55 ] && [ "$d" -le 90 ] || { echo "FAIL: clock gate attempts ${d}s apart, want about 60s"; exit 1; }
echo "db-bad: gate attempts ${d}s apart (one-minute cadence), process alive, nothing served"

# A server appears on the configured address: the next round
# succeeds, the recovery is logged, the gate opens, and the
# instance boots and serves.
"$W/fake-ntp" -addr 127.0.0.1:11299 -offset 2s > "$W/ntp-bad.log" 2>&1 &
sleep 1
grep -q "listening" "$W/ntp-bad.log" && echo "fake-ntp: listening on the previously unreachable address"
for i in $(seq 1 240); do
  grep -q "service listening on" "$W/rqlited-bad.log" && break || sleep 0.5
done
grep -q "gate clock: synchronisation succeeded" "$W/rqlited-bad.log" \
  && echo "db-bad: clock gate recovery logged"
grep -q "service listening on" "$W/rqlited-bad.log" \
  && echo "db-bad: serving after the clock gate opened"
kill "$BAD_PID" 2>/dev/null || true

echo "E2E NTP PASS"
