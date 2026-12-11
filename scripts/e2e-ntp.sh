#!/usr/bin/env bash
# End-to-end check of the coordinated clock in the database
# service: rqlited in RA-TLS mode with -ratls-ntp-servers pointing
# at a local fake SNTP server boots and serves, and an instance
# whose configured NTP server is unreachable exits non-zero at
# startup, because a sync round that fails on every configured
# server is fatal.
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

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/fake-ntp" ./tools/fake-ntp

"$W/ratls-softauth" -out "$W/auth" -measurements "$DBM" -names db

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18099 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18099"
sleep 0.5
cat > "$W/registry.json" <<EOF
{"dbMeasurements": ["$DBM"], "clientMeasurements": []}
EOF

# Fake SNTP server with a +2s offset.
"$W/fake-ntp" -addr 127.0.0.1:11230 -offset 2s > "$W/ntp.log" 2>&1 &
sleep 1
grep -q "listening" "$W/ntp.log" && echo "fake-ntp: listening"

# Database service disciplined by the fake server: it must boot
# and serve.
"$W/rqlited" -node-id db1 -http-addr localhost:4201 -raft-addr localhost:4202 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-file "$W/registry.json" \
  -ratls-ntp-servers 127.0.0.1:11230 \
  "$W/dbdata" > "$W/rqlited.log" 2>&1 &
for i in $(seq 1 50); do
  grep -q "service listening on" "$W/rqlited.log" && break || sleep 0.4
done
grep -q "service listening on" "$W/rqlited.log" && echo "db: serving with NTP configured"
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "db: RA-TLS enabled"

# An instance whose only configured NTP server is unreachable must
# exit non-zero at startup, with the reason in its log.
set +e
timeout 60 "$W/rqlited" -node-id db-bad -http-addr localhost:4301 -raft-addr localhost:4302 \
  -ratls -ratls-soft-node-file "$W/auth/node-db.json" \
  -ratls-registry-file "$W/registry.json" \
  -ratls-ntp-servers 127.0.0.1:11299 \
  "$W/dbdata-bad" > "$W/rqlited-bad.log" 2>&1
rc=$?
set -e
if [ "$rc" -eq 0 ]; then
  echo "FAIL: rqlited with an unreachable NTP server exited 0"
  exit 1
fi
grep -q "NTP coordinated clock initialisation failed" "$W/rqlited-bad.log" \
  && grep -q "all 1 configured NTP servers failed" "$W/rqlited-bad.log" \
  && echo "db-bad: exited $rc at startup, log names the NTP failure"

echo "E2E NTP PASS"
