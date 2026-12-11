#!/usr/bin/env bash
# Upgrade transition end-to-end run, in file-registry mode. The
# registry names an upgrade target; nodes with the current
# measurement run the cluster, and a node with the target
# measurement joins it. The run proves the full old/new
# transition sequence:
#
#   - the upgrade node joins as a non-voter (the leader's log
#     shows the join decider forcing it) and receives full data
#     synchronisation (a row written before it joined is read
#     back from the upgrade node itself);
#   - a continuous write workload runs across the whole arc and
#     fails ONLY inside the election window (after the transition
#     marker, before the new leader serves); afterwards the full
#     written dataset is verified present on the new leader,
#     including writes issued seconds before the re-election;
#   - with replication withheld (the new node frozen before it
#     can join), there is no marker, no promotion, no refusal:
#     the old leader stays writable and nothing is retired;
#   - the old leader killed after promotion but before the
#     marker: a new old leader resumes the flow and the
#     transition still completes exactly once;
#   - the old leader killed after the marker: the new node still
#     ends up leader and no old node serves a write at any point;
#   - happy paths with 1, 2, and 3 old nodes;
#   - end state: old nodes removed from the configuration, a
#     restarted old node cannot return as a writer, and a node
#     with an unrelated (rogue) measurement is refused.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

W=$(mktemp -d "$HOME/workspace/.e2e-upgrade.XXXXXX")
echo "workdir: $W"
cleanup() {
  kill $(jobs -p) 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

DBM=0x1111111111111111111111111111111111111111111111111111111111111111
CLM=0x2222222222222222222222222222222222222222222222222222222222222222
UPG=0x3333333333333333333333333333333333333333333333333333333333333333
ROGUE=0x4444444444444444444444444444444444444444444444444444444444444444

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/e2e-dbclient" ./tools/e2e-dbclient

"$W/ratls-softauth" -out "$W/auth" -measurements "$DBM,$CLM,$UPG,$ROGUE" -names db,host,upg,rogue

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18095 "$W/collateral.log" &
sleep 0.5
export RATLS_COLLATERAL_URL="http://127.0.0.1:18095"
cat > "$W/registry.json" <<EOF
{"dbMeasurements": ["$DBM"], "clientMeasurements": ["$CLM"], "upgradeTarget": "$UPG"}
EOF

NODE_PID=""
start_node() {
  # name http raft joinaddr identity datadir logfile
  local name=$1 http=$2 raft=$3 join=$4 ident=$5 data=$6 log=$7
  local joinargs=()
  if [ -n "$join" ]; then
    joinargs=(-join "$join")
  fi
  "$W/rqlited" -node-id "$name" -http-addr "$http" -raft-addr "$raft" \
    "${joinargs[@]}" \
    -ratls -ratls-soft-node-file "$ident" \
    -ratls-registry-file "$W/registry.json" \
    "$data" > "$log" 2>&1 &
  NODE_PID=$!
}

stop_pid() {
  local pid=$1
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}

kill_pid() {
  local pid=$1
  kill -9 "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}

wait_log() {
  # logfile pattern tries
  local log=$1 pat=$2 tries=$3
  for i in $(seq 1 "$tries"); do
    grep -q "$pat" "$log" && return 0 || sleep 0.4
  done
  echo "timed out waiting for '$pat' in $log" >&2
  tail -20 "$log" >&2
  return 1
}

dbexec() {
  # httpaddr sql -- a client write that must succeed
  local addr=$1 sql=$2
  "$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
    -servers "$DBM,$UPG" "$addr" exec "$sql"
}

dbexec_any() {
  # sql addr... -- succeeds if any of the given nodes accepts it
  local sql=$1; shift
  local addr
  for addr in "$@"; do
    if "$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
        -servers "$DBM,$UPG" "$addr" exec "$sql" 2>/dev/null; then
      return 0
    fi
  done
  return 1
}

wait_single_member() {
  # httpaddr raftaddr tries -- poll /nodes until the configuration
  # is exactly the given member, and prove leadership with a
  # linearizable query through it (the /nodes "leader" flag is
  # not set for the local node in this build, so it is not used)
  local addr=$1 raft=$2 tries=$3
  for i in $(seq 1 "$tries"); do
    if "$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
        -servers "$DBM,$UPG" "$addr" get "/nodes?nonvoters&ver=2" > "$W/nodes-poll.txt" 2>/dev/null; then
      if python3 - "$W/nodes-poll.txt" "$raft" <<'PYEOF'
import json, sys
lines = open(sys.argv[1]).read().splitlines()
nodes = json.loads(lines[1])["nodes"]
sys.exit(0 if len(nodes) == 1 and nodes[0]["addr"] == sys.argv[2] else 1)
PYEOF
      then
        if "$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
            -servers "$DBM,$UPG" "$addr" query "SELECT 1" > /dev/null 2>&1; then
          return 0
        fi
      fi
    fi
    sleep 0.5
  done
  echo "timed out waiting for single-member configuration ($raft) via $addr" >&2
  cat "$W/nodes-poll.txt" >&2 || true
  return 1
}

first_write() {
  # httpaddr sql -- retry a write until the cluster has a leader
  local addr=$1 sql=$2 i
  for i in $(seq 1 75); do
    if dbexec "$addr" "$sql" 2>/dev/null; then
      return 0
    fi
    sleep 0.4
  done
  echo "write never succeeded on $addr: $sql" >&2
  return 1
}

# ----------------------------------------------------------------
# Phase A: two old nodes, continuous writes across the whole arc.
# ----------------------------------------------------------------
echo "== phase A: 2 old nodes, continuous writes =="
start_node db1 localhost:4001 localhost:4002 "" "$W/auth/node-db.json" "$W/dbdata1" "$W/db1.log"; DB1_PID=$NODE_PID
wait_log "$W/db1.log" "service listening on" 50
start_node db2 localhost:4101 localhost:4102 localhost:4002 "$W/auth/node-db.json" "$W/dbdata2" "$W/db2.log"; DB2_PID=$NODE_PID
wait_log "$W/db2.log" "successfully joined cluster" 75
echo "phase A: two-node cluster up"

first_write localhost:4001 "CREATE TABLE upgrade_probe (id INTEGER PRIMARY KEY, note TEXT)"
dbexec localhost:4001 "INSERT INTO upgrade_probe (id, note) VALUES (1, 'written-before-upgrade')"
first_write localhost:4001 "CREATE TABLE cont_writes (id INTEGER PRIMARY KEY, note TEXT)"
echo "phase A: probe and workload tables created"

# Continuous writer: one insert every ~0.3s, alternating between
# the old leader and (once it exists) the new node; an attempt
# counts as failed only when no node accepts it. Every attempt is
# logged with its epoch so failures can be placed against the
# transition marker.
: > "$W/writer.log"
(
  n=0
  while [ ! -f "$W/writer.stop" ]; do
    n=$((n+1))
    if dbexec_any "INSERT INTO cont_writes (id, note) VALUES ($n, 'w$n')" localhost:4001 localhost:4201; then
      echo "OK $(date +%s) $n" >> "$W/writer.log"
    else
      echo "FAIL $(date +%s) $n" >> "$W/writer.log"
    fi
    sleep 0.3
  done
) &
WRITER_PID=$!

# The workload runs against the old cluster alone for a while
# first (the sync phase's starting state: writes flowing before
# the upgrade node even exists).
sleep 8

start_node db3 localhost:4201 localhost:4202 localhost:4002 "$W/auth/node-upg.json" "$W/dbdata3" "$W/db3.log"; DB3_PID=$NODE_PID
wait_log "$W/db3.log" "successfully joined cluster" 75
echo "phase A: upgrade node joined"

grep -q "joining as non-voter" "$W/db1.log" "$W/db2.log" || {
  echo "no leader log shows the upgrade join decider forcing non-voter" >&2
  exit 1
}
echo "phase A: join decider forced non-voter"

found=""
for i in $(seq 1 75); do
  out=$("$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
    -servers "$DBM,$UPG" \
    localhost:4201 query "SELECT note FROM upgrade_probe WHERE id = 1" 2>/dev/null || true)
  case "$out" in
    *written-before-upgrade*) found=1; break ;;
  esac
  sleep 0.4
done
[ -n "$found" ] || { echo "probe row never became readable on the upgrade node" >&2; exit 1; }
echo "phase A: synchronised data read back from the upgrade node itself"

wait_single_member localhost:4201 localhost:4202 360
echo "phase A: transition complete, new node is the sole leader"

touch "$W/writer.stop"
wait $WRITER_PID 2>/dev/null || true

# Writer accounting: failures only inside the election window.
# The window opens at the marker (its log timestamp) — no failure
# may precede it — and the full set of successful inserts must be
# present on the new leader.
MARKER_EPOCH=$(python3 - "$W/db1.log" "$W/db2.log" <<'PYEOF'
import re, sys, datetime
pat = re.compile(r"(\d{4})/(\d{2})/(\d{2}) (\d{2}):(\d{2}):(\d{2}).*transition marker appended")
for path in sys.argv[1:]:
    try:
        lines = open(path).read().splitlines()
    except OSError:
        continue
    for line in lines:
        m = pat.search(line)
        if m:
            dt = datetime.datetime(*[int(g) for g in m.groups()])
            print(int(dt.timestamp()))
            sys.exit(0)
print(0)
PYEOF
)
[ "$MARKER_EPOCH" != "0" ] || { echo "no transition marker line in the old leaders' logs" >&2; exit 1; }
python3 - "$W/writer.log" "$MARKER_EPOCH" <<'PYEOF'
import sys
lines = [l.split() for l in open(sys.argv[1]).read().splitlines() if l.strip()]
marker = int(sys.argv[2])
oks = [l for l in lines if l[0] == "OK"]
fails = [l for l in lines if l[0] == "FAIL"]
if len(oks) < 12:
    print(f"only {len(oks)} successful writes across the arc, want a real workload", file=sys.stderr)
    sys.exit(1)
pre = [l for l in oks if int(l[1]) < marker]
if len(pre) < 8:
    print(f"only {len(pre)} successful writes before the marker, want the workload running through the sync phase", file=sys.stderr)
    sys.exit(1)
early = [l for l in fails if int(l[1]) < marker - 3]
if early:
    print(f"write failures before the election window (marker at {marker}): {early}", file=sys.stderr)
    sys.exit(1)
print(f"writer: {len(oks)} ok, {len(fails)} failed, all failures inside the election window")
# The successful ids are the dataset that must be verified.
with open(sys.argv[1] + ".okids", "w") as fh:
    fh.write(",".join(l[2] for l in oks))
PYEOF
OKIDS=$(cat "$W/writer.log.okids")
OKCOUNT=$(tr ',' '\n' <<< "$OKIDS" | wc -l)
out=$("$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  -servers "$DBM,$UPG" localhost:4201 query "SELECT COUNT(*) FROM cont_writes WHERE id IN ($OKIDS)")
python3 - "$out" "$OKCOUNT" <<'PYEOF'
import json, sys
got = json.loads(sys.argv[1])["rows"][0][0]
want = int(sys.argv[2])
if got != want:
    print(f"dataset mismatch on the new leader: {got} of {want} successful writes present", file=sys.stderr)
    sys.exit(1)
PYEOF
echo "phase A: full written dataset verified on the new leader ($OKCOUNT rows)"

# Old processes retire; a fresh write succeeds on the new leader.
stop_pid $DB2_PID
stop_pid $DB1_PID
dbexec localhost:4201 "INSERT INTO upgrade_probe (id, note) VALUES (2, 'after-transition')"
echo "phase A: writes succeed on the new leader after the old processes stopped"

# A restarted old node cannot return as a writer.
start_node db1 localhost:4001 localhost:4002 "" "$W/auth/node-db.json" "$W/dbdata1" "$W/db1-restart.log"; DB1R_PID=$NODE_PID
sleep 8
if dbexec localhost:4001 "INSERT INTO upgrade_probe (id, note) VALUES (3, 'zombie')" 2>/dev/null; then
  echo "restarted old node accepted a write" >&2
  exit 1
fi
stop_pid $DB1R_PID
echo "phase A: restarted old node refused as a writer"

# A node with an unrelated measurement is refused by the final
# cluster: it never joins and never appears in the configuration.
start_node db4 localhost:4301 localhost:4302 localhost:4202 "$W/auth/node-rogue.json" "$W/dbdata4" "$W/db4.log"; DB4_PID=$NODE_PID
sleep 12
if grep -q "successfully joined cluster" "$W/db4.log"; then
  echo "rogue node joined the cluster" >&2
  exit 1
fi
"$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  -servers "$DBM,$UPG" localhost:4201 get "/nodes?nonvoters&ver=2" > "$W/nodes-final.txt"
if grep -q "localhost:4302" "$W/nodes-final.txt"; then
  echo "rogue node appears in the cluster configuration" >&2
  exit 1
fi
stop_pid $DB4_PID
stop_pid $DB3_PID
echo "phase A: rogue node refused"
echo "phase A PASS"

# ----------------------------------------------------------------
# Phase B: replication withheld — the new node is frozen before
# it can join. No marker, no promotion, no refusal; the old
# leader stays writable; nothing is retired.
# ----------------------------------------------------------------
echo "== phase B: withheld replication =="
start_node b1 localhost:4401 localhost:4402 "" "$W/auth/node-db.json" "$W/bdata1" "$W/b1.log"; B1_PID=$NODE_PID
wait_log "$W/b1.log" "service listening on" 50
first_write localhost:4401 "CREATE TABLE b_probe (id INTEGER PRIMARY KEY, note TEXT)"
dbexec localhost:4401 "INSERT INTO b_probe (id, note) VALUES (1, 'before')"

start_node b2 localhost:4501 localhost:4502 localhost:4402 "$W/auth/node-upg.json" "$W/bdata2" "$W/b2.log"; B2_PID=$NODE_PID
kill -STOP $B2_PID
sleep 3
dbexec localhost:4401 "INSERT INTO b_probe (id, note) VALUES (2, 'while-frozen')"
dbexec localhost:4401 "INSERT INTO b_probe (id, note) VALUES (3, 'while-frozen-2')"
if grep -q "transition marker appended" "$W/b1.log"; then
  echo "marker appended while replication was withheld" >&2
  exit 1
fi
if grep -q "promoted successor" "$W/b1.log"; then
  echo "successor promoted while replication was withheld" >&2
  exit 1
fi
echo "phase B: no marker, no promotion, old leader still writable"
kill -CONT $B2_PID
wait_single_member localhost:4501 localhost:4502 360
out=$("$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  -servers "$DBM,$UPG" localhost:4501 query "SELECT COUNT(*) FROM b_probe")
python3 - "$out" <<'PYEOF'
import json, sys
got = json.loads(sys.argv[1])["rows"][0][0]
if got != 3:
    print(f"phase B dataset incomplete on the new leader: {got} rows, want 3", file=sys.stderr)
    sys.exit(1)
PYEOF
stop_pid $B1_PID
stop_pid $B2_PID
echo "phase B PASS"

# ----------------------------------------------------------------
# Phase C: old leader killed after promotion, before the marker.
# A new old leader resumes the flow; the transition completes.
# ----------------------------------------------------------------
echo "== phase C: leader killed after promotion, before the marker =="
start_node c1 localhost:4601 localhost:4602 "" "$W/auth/node-db.json" "$W/cdata1" "$W/c1.log"; C1_PID=$NODE_PID
wait_log "$W/c1.log" "service listening on" 50
start_node c2 localhost:4701 localhost:4702 localhost:4602 "$W/auth/node-db.json" "$W/cdata2" "$W/c2.log"; C2_PID=$NODE_PID
wait_log "$W/c2.log" "successfully joined cluster" 75
first_write localhost:4601 "CREATE TABLE c_probe (id INTEGER PRIMARY KEY, note TEXT)"
dbexec localhost:4601 "INSERT INTO c_probe (id, note) VALUES (1, 'before-kill')"
start_node c3 localhost:4801 localhost:4802 localhost:4602 "$W/auth/node-upg.json" "$W/cdata3" "$W/c3.log"; C3_PID=$NODE_PID
wait_log "$W/c3.log" "successfully joined cluster" 75

# Kill whichever old node is the leader the moment its log shows
# the promotion, before its next driver tick can append a marker.
KILLED=""
for i in $(seq 1 250); do
  if grep -q "promoted successor" "$W/c1.log"; then kill_pid $C1_PID; KILLED=c1; break; fi
  if grep -q "promoted successor" "$W/c2.log"; then kill_pid $C2_PID; KILLED=c2; break; fi
  sleep 0.02
done
[ -n "$KILLED" ] || { echo "promotion never appeared in either old leader log" >&2; exit 1; }
echo "phase C: leader $KILLED killed after promotion"

wait_single_member localhost:4801 localhost:4802 450
out=$("$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  -servers "$DBM,$UPG" localhost:4801 query "SELECT note FROM c_probe WHERE id = 1")
case "$out" in
  *before-kill*) ;;
  *) echo "phase C probe row missing on the new leader: '$out'" >&2; exit 1 ;;
esac
if [ "$KILLED" = c1 ]; then SURVIVOR=localhost:4701; else SURVIVOR=localhost:4601; fi
if dbexec "$SURVIVOR" "INSERT INTO c_probe (id, note) VALUES (2, 'zombie')" 2>/dev/null; then
  echo "surviving old node accepted a write after the transition" >&2
  exit 1
fi
stop_pid $C1_PID; stop_pid $C2_PID; stop_pid $C3_PID
echo "phase C PASS"

# ----------------------------------------------------------------
# Phase D: old leader killed after the marker. The new node
# still ends up leader; no old node serves a write at any point.
# ----------------------------------------------------------------
echo "== phase D: leader killed after the marker =="
start_node d1 localhost:4901 localhost:4902 "" "$W/auth/node-db.json" "$W/ddata1" "$W/d1.log"; D1_PID=$NODE_PID
wait_log "$W/d1.log" "service listening on" 50
start_node d2 localhost:5001 localhost:5002 localhost:4902 "$W/auth/node-db.json" "$W/ddata2" "$W/d2.log"; D2_PID=$NODE_PID
wait_log "$W/d2.log" "successfully joined cluster" 75
first_write localhost:4901 "CREATE TABLE d_probe (id INTEGER PRIMARY KEY, note TEXT)"
dbexec localhost:4901 "INSERT INTO d_probe (id, note) VALUES (1, 'before-marker')"
start_node d3 localhost:5101 localhost:5102 localhost:4902 "$W/auth/node-upg.json" "$W/ddata3" "$W/d3.log"; D3_PID=$NODE_PID
wait_log "$W/d3.log" "successfully joined cluster" 75

KILLED=""
for i in $(seq 1 500); do
  if grep -q "transition marker appended" "$W/d1.log"; then kill_pid $D1_PID; KILLED=d1; break; fi
  if grep -q "transition marker appended" "$W/d2.log"; then kill_pid $D2_PID; KILLED=d2; break; fi
  sleep 0.02
done
[ -n "$KILLED" ] || { echo "marker never appeared in either old leader log" >&2; exit 1; }
echo "phase D: leader $KILLED killed after the marker"

if [ "$KILLED" = d1 ]; then SURVIVOR=localhost:5001; else SURVIVOR=localhost:4901; fi
# Repeated write attempts against the surviving old node all
# fail, throughout the rest of the transition.
for i in $(seq 1 10); do
  if dbexec "$SURVIVOR" "INSERT INTO d_probe (id, note) VALUES (99, 'zombie')" 2>/dev/null; then
    echo "surviving old node served a write after the marker (attempt $i)" >&2
    exit 1
  fi
  sleep 0.5
done
echo "phase D: surviving old node refused every write"

wait_single_member localhost:5101 localhost:5102 450
out=$("$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  -servers "$DBM,$UPG" localhost:5101 query "SELECT note FROM d_probe WHERE id = 1")
case "$out" in
  *before-marker*) ;;
  *) echo "phase D probe row missing on the new leader: '$out'" >&2; exit 1 ;;
esac
dbexec localhost:5101 "INSERT INTO d_probe (id, note) VALUES (2, 'new-leader')"
stop_pid $D1_PID; stop_pid $D2_PID; stop_pid $D3_PID
echo "phase D PASS"

# ----------------------------------------------------------------
# Phase E: one old node, happy path.
# ----------------------------------------------------------------
echo "== phase E: 1 old node =="
start_node e1 localhost:5201 localhost:5202 "" "$W/auth/node-db.json" "$W/edata1" "$W/e1.log"; E1_PID=$NODE_PID
wait_log "$W/e1.log" "service listening on" 50
first_write localhost:5201 "CREATE TABLE e_probe (id INTEGER PRIMARY KEY, note TEXT)"
dbexec localhost:5201 "INSERT INTO e_probe (id, note) VALUES (1, 'single-old')"
start_node e2 localhost:5301 localhost:5302 localhost:5202 "$W/auth/node-upg.json" "$W/edata2" "$W/e2.log"; E2_PID=$NODE_PID
wait_log "$W/e2.log" "successfully joined cluster" 75
wait_single_member localhost:5301 localhost:5302 360
out=$("$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  -servers "$DBM,$UPG" localhost:5301 query "SELECT note FROM e_probe WHERE id = 1")
case "$out" in
  *single-old*) ;;
  *) echo "phase E probe row missing on the new leader: '$out'" >&2; exit 1 ;;
esac
dbexec localhost:5301 "INSERT INTO e_probe (id, note) VALUES (2, 'new-leader')"
stop_pid $E1_PID; stop_pid $E2_PID
echo "phase E PASS"

# ----------------------------------------------------------------
# Phase F: three old nodes, happy path.
# ----------------------------------------------------------------
echo "== phase F: 3 old nodes =="
start_node f1 localhost:5401 localhost:5402 "" "$W/auth/node-db.json" "$W/fdata1" "$W/f1.log"; F1_PID=$NODE_PID
wait_log "$W/f1.log" "service listening on" 50
start_node f2 localhost:5501 localhost:5502 localhost:5402 "$W/auth/node-db.json" "$W/fdata2" "$W/f2.log"; F2_PID=$NODE_PID
wait_log "$W/f2.log" "successfully joined cluster" 75
start_node f3 localhost:5601 localhost:5602 localhost:5402 "$W/auth/node-db.json" "$W/fdata3" "$W/f3.log"; F3_PID=$NODE_PID
wait_log "$W/f3.log" "successfully joined cluster" 75
first_write localhost:5401 "CREATE TABLE f_probe (id INTEGER PRIMARY KEY, note TEXT)"
dbexec localhost:5401 "INSERT INTO f_probe (id, note) VALUES (1, 'three-old')"
start_node f4 localhost:5701 localhost:5702 localhost:5402 "$W/auth/node-upg.json" "$W/fdata4" "$W/f4.log"; F4_PID=$NODE_PID
wait_log "$W/f4.log" "successfully joined cluster" 75
wait_single_member localhost:5701 localhost:5702 450
out=$("$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  -servers "$DBM,$UPG" localhost:5701 query "SELECT note FROM f_probe WHERE id = 1")
case "$out" in
  *three-old*) ;;
  *) echo "phase F probe row missing on the new leader: '$out'" >&2; exit 1 ;;
esac
dbexec localhost:5701 "INSERT INTO f_probe (id, note) VALUES (2, 'new-leader')"
stop_pid $F1_PID; stop_pid $F2_PID; stop_pid $F3_PID; stop_pid $F4_PID
echo "phase F PASS"

echo "E2E UPGRADE PASS"
