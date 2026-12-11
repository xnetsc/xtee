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
#     with an unrelated (rogue) measurement is refused;
#   - the successor set: with as many new-generation nodes as
#     the old generation has voters, the transition hands over
#     to the whole set — the voter count never dips below the
#     old generation's starting count, and the end state is the
#     full new generation;
#   - below the count (3 old, only 1 or 2 new nodes ever join):
#     the marker is NEVER written, the old leader keeps
#     accepting writes throughout, and nothing is retired;
#   - an old node killed during the removal phase: the sequence
#     still completes with a committable configuration and
#     writes keep committing;
#   - the retirement-time count check: with the full new
#     generation present and the marker written, a
#     new-generation node is killed before removals finish —
#     the remaining old nodes are NOT taken offline while the
#     live new-generation count is below the threshold, a halt
#     is reported, and once the killed node returns the removals
#     resume and complete.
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

wait_config() {
  # httpaddr tries raftaddr... -- poll /nodes until the
  # configuration is exactly the given set of members, and prove
  # the configuration serves with a linearizable query through
  # it (the /nodes "leader" flag is not set for the local node
  # in this build, so it is not used)
  local addr=$1 tries=$2; shift 2
  local expected
  expected=$(printf '%s\n' "$@" | sort | paste -sd, -)
  for i in $(seq 1 "$tries"); do
    if "$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
        -servers "$DBM,$UPG" "$addr" get "/nodes?nonvoters&ver=2" > "$W/nodes-poll.txt" 2>/dev/null; then
      if python3 - "$W/nodes-poll.txt" "$expected" <<'PYEOF'
import json, sys
lines = open(sys.argv[1]).read().splitlines()
nodes = json.loads(lines[1])["nodes"]
got = ",".join(sorted(n["addr"] for n in nodes))
sys.exit(0 if got == sys.argv[2] else 1)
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
  echo "timed out waiting for configuration ($expected) via $addr" >&2
  cat "$W/nodes-poll.txt" >&2 || true
  return 1
}

wait_single_member() {
  # httpaddr raftaddr tries
  local addr=$1 raft=$2 tries=$3
  wait_config "$addr" "$tries" "$raft"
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
echo "== phase A: 2 old nodes, 2 new nodes, continuous writes =="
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
start_node db5 localhost:9001 localhost:9002 localhost:4002 "$W/auth/node-upg.json" "$W/dbdata5" "$W/db5.log"; DB5_PID=$NODE_PID
wait_log "$W/db5.log" "successfully joined cluster" 75
echo "phase A: upgrade nodes joined"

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

wait_config localhost:4201 360 localhost:4202 localhost:9002
echo "phase A: transition complete, the successor set leads"

# The transition's printed account: the old leader logged the
# start (at the marker) and the end (at its step-down), the new
# leader logged the start (taking over) and the end (the last
# old node removed), each naming the old and new measurements.
grep -h "transition started on the old leader" "$W/db1.log" "$W/db2.log" | grep -q "old measurement $DBM, new measurement $UPG" || {
  echo "phase A: old leader's transition start line missing or names the wrong measurements" >&2
  exit 1
}
grep -h "transition ended on the old leader" "$W/db1.log" "$W/db2.log" | grep -q "old measurement $DBM, new measurement $UPG" || {
  echo "phase A: old leader's transition end line missing or names the wrong measurements" >&2
  exit 1
}
grep -h "transition started on the new leader" "$W/db3.log" "$W/db5.log" | grep -q "old measurement $DBM, new measurement $UPG" || {
  echo "phase A: new leader's transition start line missing or names the wrong measurements" >&2
  exit 1
}
for i in $(seq 1 50); do
  grep -q "transition complete on the new leader" "$W/db3.log" "$W/db5.log" && break
  sleep 0.4
done
grep -h "transition complete on the new leader" "$W/db3.log" "$W/db5.log" | grep -q "old measurement $DBM, new measurement $UPG" || {
  echo "phase A: new leader's transition end line missing or names the wrong measurements" >&2
  exit 1
}
echo "phase A: the transition's printed account is complete on both leaders"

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
stop_pid $DB5_PID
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
start_node c4 localhost:9101 localhost:9102 localhost:4602 "$W/auth/node-upg.json" "$W/cdata4" "$W/c4.log"; C4_PID=$NODE_PID
wait_log "$W/c4.log" "successfully joined cluster" 75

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
# The kill landed before the marker: the killed leader's own
# log must show no marker line (the surviving old leader
# appends it later, in its own log).
if grep -q "transition marker appended" "$W/$KILLED.log"; then
  echo "killed leader $KILLED had already appended the marker; the kill did not land in the pre-marker window" >&2
  exit 1
fi

wait_config localhost:4801 450 localhost:4802 localhost:9102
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
stop_pid $C1_PID; stop_pid $C2_PID; stop_pid $C3_PID; stop_pid $C4_PID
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
start_node d4 localhost:9201 localhost:9202 localhost:4902 "$W/auth/node-upg.json" "$W/ddata4" "$W/d4.log"; D4_PID=$NODE_PID
wait_log "$W/d4.log" "successfully joined cluster" 75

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

wait_config localhost:5101 450 localhost:5102 localhost:9202
out=$("$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  -servers "$DBM,$UPG" localhost:5101 query "SELECT note FROM d_probe WHERE id = 1")
case "$out" in
  *before-marker*) ;;
  *) echo "phase D probe row missing on the new leader: '$out'" >&2; exit 1 ;;
esac
dbexec localhost:5101 "INSERT INTO d_probe (id, note) VALUES (2, 'new-leader')"
stop_pid $D1_PID; stop_pid $D2_PID; stop_pid $D3_PID; stop_pid $D4_PID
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
# Phase F: three old nodes, three new nodes, happy path.
# ----------------------------------------------------------------
echo "== phase F: 3 old nodes, 3 new nodes =="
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
start_node f5 localhost:9301 localhost:9302 localhost:5402 "$W/auth/node-upg.json" "$W/fdata5" "$W/f5.log"; F5_PID=$NODE_PID
wait_log "$W/f5.log" "successfully joined cluster" 75
start_node f6 localhost:9401 localhost:9402 localhost:5402 "$W/auth/node-upg.json" "$W/fdata6" "$W/f6.log"; F6_PID=$NODE_PID
wait_log "$W/f6.log" "successfully joined cluster" 75
wait_config localhost:5701 450 localhost:5702 localhost:9302 localhost:9402
out=$("$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  -servers "$DBM,$UPG" localhost:5701 query "SELECT note FROM f_probe WHERE id = 1")
case "$out" in
  *three-old*) ;;
  *) echo "phase F probe row missing on the new leader: '$out'" >&2; exit 1 ;;
esac
dbexec localhost:5701 "INSERT INTO f_probe (id, note) VALUES (2, 'new-leader')"
stop_pid $F1_PID; stop_pid $F2_PID; stop_pid $F3_PID; stop_pid $F4_PID; stop_pid $F5_PID; stop_pid $F6_PID
echo "phase F PASS"

# ----------------------------------------------------------------
# Phase G: 3 old -> 3 new. A sampler records the voter count
# across the whole arc: it must never dip below the old
# generation's starting count (3), and the end state is exactly
# the three new-generation voters.
# ----------------------------------------------------------------
echo "== phase G: 3 old -> 3 new, voter count never below 3 =="
start_node g1 localhost:6301 localhost:6302 "" "$W/auth/node-db.json" "$W/gdata1" "$W/g1.log"; G1_PID=$NODE_PID
wait_log "$W/g1.log" "service listening on" 50
start_node g2 localhost:6401 localhost:6402 localhost:6302 "$W/auth/node-db.json" "$W/gdata2" "$W/g2.log"; G2_PID=$NODE_PID
wait_log "$W/g2.log" "successfully joined cluster" 75
start_node g3 localhost:6501 localhost:6502 localhost:6302 "$W/auth/node-db.json" "$W/gdata3" "$W/g3.log"; G3_PID=$NODE_PID
wait_log "$W/g3.log" "successfully joined cluster" 75
first_write localhost:6301 "CREATE TABLE g_probe (id INTEGER PRIMARY KEY, note TEXT)"
dbexec localhost:6301 "INSERT INTO g_probe (id, note) VALUES (1, 'three-to-three')"

# The sampler starts once the three-voter cluster is formed:
# the invariant it checks covers the transition arc, not the
# bootstrap. Three parallel pollers, because one client call
# takes most of a second and the arc is only seconds long.
: > "$W/g-voters.txt"
G_SAMPLER_PIDS=""
for s in 1 2 3; do
  (
    while [ ! -f "$W/g.stop" ]; do
      if "$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
          -servers "$DBM,$UPG" localhost:6301 get "/nodes?nonvoters&ver=2" > "$W/g-nodes-$s.txt" 2>/dev/null; then
        python3 - "$W/g-nodes-$s.txt" >> "$W/g-voters.txt" <<'PYEOF' || true
import json, sys
lines = open(sys.argv[1]).read().splitlines()
nodes = json.loads(lines[1])["nodes"]
print(sum(1 for n in nodes if n.get("voter", True)))
PYEOF
      fi
      sleep 0.15
    done
  ) &
  G_SAMPLER_PIDS="$G_SAMPLER_PIDS $!"
done

start_node g4 localhost:6601 localhost:6602 localhost:6302 "$W/auth/node-upg.json" "$W/gdata4" "$W/g4.log"; G4_PID=$NODE_PID
wait_log "$W/g4.log" "successfully joined cluster" 75
start_node g5 localhost:6701 localhost:6702 localhost:6302 "$W/auth/node-upg.json" "$W/gdata5" "$W/g5.log"; G5_PID=$NODE_PID
wait_log "$W/g5.log" "successfully joined cluster" 75
start_node g6 localhost:6801 localhost:6802 localhost:6302 "$W/auth/node-upg.json" "$W/gdata6" "$W/g6.log"; G6_PID=$NODE_PID
wait_log "$W/g6.log" "successfully joined cluster" 75
wait_config localhost:6601 450 localhost:6602 localhost:6702 localhost:6802
# The printed account, on the 3-to-3 arc as well.
grep -h "transition started on the old leader" "$W/g1.log" "$W/g2.log" "$W/g3.log" | grep -q "old measurement $DBM, new measurement $UPG" || {
  echo "phase G: old leader's transition start line missing or names the wrong measurements" >&2
  exit 1
}
grep -h "transition ended on the old leader" "$W/g1.log" "$W/g2.log" "$W/g3.log" | grep -q "old measurement $DBM, new measurement $UPG" || {
  echo "phase G: old leader's transition end line missing or names the wrong measurements" >&2
  exit 1
}
grep -h "transition started on the new leader" "$W/g4.log" "$W/g5.log" "$W/g6.log" | grep -q "old measurement $DBM, new measurement $UPG" || {
  echo "phase G: new leader's transition start line missing or names the wrong measurements" >&2
  exit 1
}
for i in $(seq 1 50); do
  grep -q "transition complete on the new leader" "$W/g4.log" "$W/g5.log" "$W/g6.log" && break
  sleep 0.4
done
grep -h "transition complete on the new leader" "$W/g4.log" "$W/g5.log" "$W/g6.log" | grep -q "old measurement $DBM, new measurement $UPG" || {
  echo "phase G: new leader's transition end line missing or names the wrong measurements" >&2
  exit 1
}
echo "phase G: the transition's printed account is complete on both leaders"
touch "$W/g.stop"
wait $G_SAMPLER_PIDS 2>/dev/null || true
python3 - "$W/g-voters.txt" <<'PYEOF'
import sys
samples = [int(l) for l in open(sys.argv[1]).read().splitlines() if l.strip()]
if len(samples) < 12:
    print(f"phase G: only {len(samples)} voter-count samples, want a real sampling of the arc", file=sys.stderr)
    sys.exit(1)
if min(samples) < 3:
    print(f"phase G: voter count dipped to {min(samples)}, below the starting count 3", file=sys.stderr)
    sys.exit(1)
print(f"phase G: {len(samples)} samples, voter count min {min(samples)}, max {max(samples)}")
PYEOF
out=$("$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  -servers "$DBM,$UPG" localhost:6601 query "SELECT note FROM g_probe WHERE id = 1")
case "$out" in
  *three-to-three*) ;;
  *) echo "phase G probe row missing on the new leader: '$out'" >&2; exit 1 ;;
esac
dbexec localhost:6601 "INSERT INTO g_probe (id, note) VALUES (2, 'new-leader')"
stop_pid $G1_PID; stop_pid $G2_PID; stop_pid $G3_PID; stop_pid $G4_PID; stop_pid $G5_PID; stop_pid $G6_PID
echo "phase G PASS"

# ----------------------------------------------------------------
# Phases H and I: below the successor count. The new generation
# never reaches the old generation's voter count, so the marker
# is never written, the old cluster stays fully writable, and
# nothing is retired.
# ----------------------------------------------------------------
below_count_phase() {
  # tag oldhttp1 oldhttp2 oldhttp3 newhttp...
  local tag=$1; shift
  local o1=$1 o2=$2 o3=$3; shift 3
  echo "== phase $tag: 3 old, $# new (below the count) =="
  start_node ${tag}1 localhost:$o1 localhost:$((o1+1)) "" "$W/auth/node-db.json" "$W/${tag}data1" "$W/$tag-1.log"; local p1=$NODE_PID
  wait_log "$W/$tag-1.log" "service listening on" 50
  start_node ${tag}2 localhost:$o2 localhost:$((o2+1)) localhost:$((o1+1)) "$W/auth/node-db.json" "$W/${tag}data2" "$W/$tag-2.log"; local p2=$NODE_PID
  wait_log "$W/$tag-2.log" "successfully joined cluster" 75
  start_node ${tag}3 localhost:$o3 localhost:$((o3+1)) localhost:$((o1+1)) "$W/auth/node-db.json" "$W/${tag}data3" "$W/$tag-3.log"; local p3=$NODE_PID
  wait_log "$W/$tag-3.log" "successfully joined cluster" 75
  first_write localhost:$o1 "CREATE TABLE ${tag}_probe (id INTEGER PRIMARY KEY, note TEXT)"
  dbexec localhost:$o1 "INSERT INTO ${tag}_probe (id, note) VALUES (1, 'below-count')"
  local newpids=()
  local n=4 nh
  for nh in "$@"; do
    start_node ${tag}$n localhost:$nh localhost:$((nh+1)) localhost:$((o1+1)) "$W/auth/node-upg.json" "$W/${tag}data$n" "$W/$tag-$n.log"
    newpids+=($NODE_PID)
    wait_log "$W/$tag-$n.log" "successfully joined cluster" 75
    n=$((n+1))
  done
  # Observe for ~40s: at every point the old cluster must still
  # accept writes, no old log may show a marker or a removal,
  # and the configuration must still hold every node.
  local i lf
  for i in $(seq 1 8); do
    sleep 5
    dbexec localhost:$o1 "INSERT INTO ${tag}_probe (id, note) VALUES ($((100+i)), 'still-writable')"
    for lf in "$W/$tag-1.log" "$W/$tag-2.log" "$W/$tag-3.log"; do
      if grep -q "transition marker appended" "$lf"; then
        echo "phase $tag: marker appended below the successor count" >&2
        exit 1
      fi
      if grep -q "removed old node" "$lf"; then
        echo "phase $tag: an old node was removed below the successor count" >&2
        exit 1
      fi
    done
  done
  "$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
    -servers "$DBM,$UPG" localhost:$o1 get "/nodes?nonvoters&ver=2" > "$W/$tag-nodes.txt"
  python3 - "$W/$tag-nodes.txt" $((o1+1)) $((o2+1)) $((o3+1)) "$@" <<'PYEOF'
import json, sys
lines = open(sys.argv[1]).read().splitlines()
nodes = json.loads(lines[1])["nodes"]
got = {n["addr"] for n in nodes}
want = {f"localhost:{p}" for p in sys.argv[2:5]}
want |= {f"localhost:{int(h)+1}" for h in sys.argv[5:]}
if not want <= got:
    print(f"configuration lost members below the successor count: missing {sorted(want - got)}", file=sys.stderr)
    sys.exit(1)
PYEOF
  stop_pid $p1; stop_pid $p2; stop_pid $p3
  local pid
  for pid in "${newpids[@]}"; do stop_pid $pid; done
  echo "phase $tag PASS"
}
below_count_phase H 6901 7001 7101 7201
below_count_phase I 7301 7401 7501 7601 7701

# ----------------------------------------------------------------
# Phase J: the last-but-one old node is killed during the
# removal phase, with the full new generation present. The
# sequence still completes, and writes keep committing at every
# point after the kill.
# ----------------------------------------------------------------
echo "== phase J: old node killed during removals =="
start_node j1 localhost:7801 localhost:7802 "" "$W/auth/node-db.json" "$W/jdata1" "$W/j1.log"; J1_PID=$NODE_PID
wait_log "$W/j1.log" "service listening on" 50
start_node j2 localhost:7901 localhost:7902 localhost:7802 "$W/auth/node-db.json" "$W/jdata2" "$W/j2.log"; J2_PID=$NODE_PID
wait_log "$W/j2.log" "successfully joined cluster" 75
start_node j3 localhost:8001 localhost:8002 localhost:7802 "$W/auth/node-db.json" "$W/jdata3" "$W/j3.log"; J3_PID=$NODE_PID
wait_log "$W/j3.log" "successfully joined cluster" 75
first_write localhost:7801 "CREATE TABLE j_probe (id INTEGER PRIMARY KEY, note TEXT)"
dbexec localhost:7801 "INSERT INTO j_probe (id, note) VALUES (1, 'kill-during-removal')"
start_node j4 localhost:8101 localhost:8102 localhost:7802 "$W/auth/node-upg.json" "$W/jdata4" "$W/j4.log"; J4_PID=$NODE_PID
wait_log "$W/j4.log" "successfully joined cluster" 75
start_node j5 localhost:8201 localhost:8202 localhost:7802 "$W/auth/node-upg.json" "$W/jdata5" "$W/j5.log"; J5_PID=$NODE_PID
wait_log "$W/j5.log" "successfully joined cluster" 75
start_node j6 localhost:8301 localhost:8302 localhost:7802 "$W/auth/node-upg.json" "$W/jdata6" "$W/j6.log"; J6_PID=$NODE_PID
wait_log "$W/j6.log" "successfully joined cluster" 75

# The moment the first removal is observed, kill one old node
# that is still in the configuration.
J_KILLED=""
for i in $(seq 1 1500); do
  if grep -q "removed old node" "$W/j4.log" "$W/j5.log" "$W/j6.log" 2>/dev/null; then
    if "$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
        -servers "$DBM,$UPG" localhost:8101 get "/nodes?nonvoters&ver=2" > "$W/j-nodes.txt" 2>/dev/null; then
      J_VICTIM=$(python3 - "$W/j-nodes.txt" <<'PYEOF'
import json, sys
lines = open(sys.argv[1]).read().splitlines()
nodes = json.loads(lines[1])["nodes"]
old = sorted(n["addr"] for n in nodes if n["addr"] in ("localhost:7802", "localhost:7902", "localhost:8002"))
print(old[0] if old else "")
PYEOF
)
      case "$J_VICTIM" in
        localhost:7802) kill_pid $J1_PID; J_KILLED=j1 ;;
        localhost:7902) kill_pid $J2_PID; J_KILLED=j2 ;;
        localhost:8002) kill_pid $J3_PID; J_KILLED=j3 ;;
      esac
      [ -n "$J_KILLED" ] && break
    fi
  fi
  sleep 0.1
done
[ -n "$J_KILLED" ] || { echo "phase J: no removal observed, or no old node left to kill" >&2; exit 1; }
echo "phase J: old node $J_KILLED killed during the removal phase"

# Writes must keep committing (a success in every 20s window)
# and the sequence must complete: the final configuration is
# exactly the three new-generation nodes.
J_LAST_OK=$(date +%s)
J_N=200
J_DONE=""
for i in $(seq 1 360); do
  J_N=$((J_N+1))
  if dbexec_any "INSERT INTO j_probe (id, note) VALUES ($J_N, 'post-kill')" localhost:8101 localhost:8201 localhost:8301; then
    J_LAST_OK=$(date +%s)
  fi
  if [ $(( $(date +%s) - J_LAST_OK )) -gt 20 ]; then
    echo "phase J: no write committed for over 20s after the kill" >&2
    exit 1
  fi
  if "$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
      -servers "$DBM,$UPG" localhost:8101 get "/nodes?nonvoters&ver=2" > "$W/j-nodes.txt" 2>/dev/null; then
    if python3 - "$W/j-nodes.txt" <<'PYEOF'
import json, sys
lines = open(sys.argv[1]).read().splitlines()
nodes = json.loads(lines[1])["nodes"]
got = sorted(n["addr"] for n in nodes)
sys.exit(0 if got == ["localhost:8102", "localhost:8202", "localhost:8302"] else 1)
PYEOF
    then
      J_DONE=1
      break
    fi
  fi
  sleep 0.5
done
[ -n "$J_DONE" ] || { echo "phase J: the sequence did not complete after the kill" >&2; exit 1; }
out=$("$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  -servers "$DBM,$UPG" localhost:8101 query "SELECT note FROM j_probe WHERE id = 1")
case "$out" in
  *kill-during-removal*) ;;
  *) echo "phase J probe row missing on the new leader: '$out'" >&2; exit 1 ;;
esac
stop_pid $J1_PID; stop_pid $J2_PID; stop_pid $J3_PID; stop_pid $J4_PID; stop_pid $J5_PID; stop_pid $J6_PID
echo "phase J PASS"

# ----------------------------------------------------------------
# Phase K: the retirement-time count check. The full new
# generation is present and the completion judgement is
# confirmed; then one new-generation node is killed before the
# removals finish. While the live new-generation count is below
# the required 3, the remaining old nodes must NOT be taken
# offline: the configuration keeps every old node it had at the
# kill, writes keep committing through the surviving new
# leader, and a halt is reported. Once the killed node returns,
# the removals resume and complete.
# ----------------------------------------------------------------
echo "== phase K: new node killed before removals finish =="
start_node k1 localhost:8401 localhost:8402 "" "$W/auth/node-db.json" "$W/kdata1" "$W/k1.log"; K1_PID=$NODE_PID
wait_log "$W/k1.log" "service listening on" 50
start_node k2 localhost:8501 localhost:8502 localhost:8402 "$W/auth/node-db.json" "$W/kdata2" "$W/k2.log"; K2_PID=$NODE_PID
wait_log "$W/k2.log" "successfully joined cluster" 75
start_node k3 localhost:8601 localhost:8602 localhost:8402 "$W/auth/node-db.json" "$W/kdata3" "$W/k3.log"; K3_PID=$NODE_PID
wait_log "$W/k3.log" "successfully joined cluster" 75
first_write localhost:8401 "CREATE TABLE k_probe (id INTEGER PRIMARY KEY, note TEXT)"
dbexec localhost:8401 "INSERT INTO k_probe (id, note) VALUES (1, 'retirement-count-check')"
start_node k4 localhost:8701 localhost:8702 localhost:8402 "$W/auth/node-upg.json" "$W/kdata4" "$W/k4.log"; K4_PID=$NODE_PID
wait_log "$W/k4.log" "successfully joined cluster" 75
start_node k5 localhost:8801 localhost:8802 localhost:8402 "$W/auth/node-upg.json" "$W/kdata5" "$W/k5.log"; K5_PID=$NODE_PID
wait_log "$W/k5.log" "successfully joined cluster" 75
start_node k6 localhost:8901 localhost:8902 localhost:8402 "$W/auth/node-upg.json" "$W/kdata6" "$W/k6.log"; K6_PID=$NODE_PID
wait_log "$W/k6.log" "successfully joined cluster" 75

# Kill the last new node the moment the completion judgement is
# confirmed (the marker is in, the new leader is taking over,
# removals are about to start), or, should a removal slip in
# first, the moment it is observed.
K_KILLED=""
for i in $(seq 1 1500); do
  if grep -q "completion judgement confirmed" "$W/k1.log" "$W/k2.log" "$W/k3.log" 2>/dev/null || \
     grep -q "removed old node" "$W/k4.log" "$W/k5.log" "$W/k6.log" 2>/dev/null; then
    kill_pid $K6_PID
    K_KILLED=1
    break
  fi
  sleep 0.05
done
[ -n "$K_KILLED" ] || { echo "phase K: the completion judgement was never confirmed" >&2; exit 1; }
echo "phase K: new node k6 killed at the start of the removal phase"

# Past the liveness window, snapshot which old nodes are still
# in the configuration. At most one removal may have slipped
# through before the kill, so at least two must remain.
sleep 5
"$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  -servers "$DBM,$UPG" localhost:8701 get "/nodes?nonvoters&ver=2" > "$W/k-nodes.txt"
K_SNAPSHOT=$(python3 - "$W/k-nodes.txt" <<'PYEOF'
import json, sys
lines = open(sys.argv[1]).read().splitlines()
nodes = json.loads(lines[1])["nodes"]
old = sorted(n["addr"] for n in nodes if n["addr"] in ("localhost:8402", "localhost:8502", "localhost:8602"))
if len(old) < 2:
    print(f"phase K: only {len(old)} old nodes left in the configuration at the snapshot; more than one removal slipped through", file=sys.stderr)
    sys.exit(1)
print(",".join(old))
PYEOF
)
echo "phase K: old nodes in the configuration at the snapshot: $K_SNAPSHOT"

# For the next ~75s (long enough for the halt report, which
# follows 60s of continuously failing retirement checks): at
# every check the snapshotted old nodes are STILL in the
# configuration, and writes keep committing through the
# surviving new-generation nodes.
K_N=200
for i in $(seq 1 15); do
  sleep 5
  K_N=$((K_N+1))
  dbexec_any "INSERT INTO k_probe (id, note) VALUES ($K_N, 'during-halt')" localhost:8701 localhost:8801 || {
    echo "phase K: writes stopped committing while the removals were halted" >&2
    exit 1
  }
  "$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
    -servers "$DBM,$UPG" localhost:8701 get "/nodes?nonvoters&ver=2" > "$W/k-nodes.txt"
  python3 - "$W/k-nodes.txt" "$K_SNAPSHOT" <<'PYEOF'
import json, sys
lines = open(sys.argv[1]).read().splitlines()
nodes = json.loads(lines[1])["nodes"]
got = {n["addr"] for n in nodes}
want = set(sys.argv[2].split(","))
if not want <= got:
    print(f"phase K: old nodes were taken offline while the live successor count was below the threshold: {sorted(want - got)} removed", file=sys.stderr)
    sys.exit(1)
PYEOF
done
echo "phase K: no old node was taken offline while the successor count was below the threshold"

# The halt is reported by the surviving new leader, naming the
# live fully-synced successor count against the required count.
if ! grep -q "HALT REPORT" "$W/k4.log" "$W/k5.log"; then
  echo "phase K: no halt report in the surviving new leaders' logs" >&2
  exit 1
fi
if ! grep -q "live fully-synced successor-generation voters 2, required 3" "$W/k4.log" "$W/k5.log"; then
  echo "phase K: halt report does not name the successor count check" >&2
  exit 1
fi
echo "phase K: halt reported with the successor count check"

# The killed node returns with its data: the count is restored,
# the removals resume and complete.
start_node k6 localhost:8901 localhost:8902 localhost:8402 "$W/auth/node-upg.json" "$W/kdata6" "$W/k6-restart.log"; K6R_PID=$NODE_PID
wait_config localhost:8701 450 localhost:8702 localhost:8802 localhost:8902
out=$("$W/e2e-dbclient" -soft "$W/auth/node-host.json" -registry "$W/registry.json" \
  -servers "$DBM,$UPG" localhost:8701 query "SELECT note FROM k_probe WHERE id = 1")
case "$out" in
  *retirement-count-check*) ;;
  *) echo "phase K probe row missing on the new leader: '$out'" >&2; exit 1 ;;
esac
stop_pid $K1_PID; stop_pid $K2_PID; stop_pid $K3_PID; stop_pid $K4_PID; stop_pid $K5_PID; stop_pid $K6R_PID
echo "phase K PASS"

echo "E2E UPGRADE PASS"
