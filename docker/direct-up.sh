#!/bin/sh
# Local test mode driver: brings one node of this repository up
# on this machine, end to end, with no operator input at all.
#
#   bash docker/direct-up.sh
#
# This is a local testing flow only. The node runs under
# gramine-direct (Gramine's non-SGX runner): no SGX hardware is
# involved and there is no SGX protection of any kind, so
# nothing about this run says anything about a production
# deployment's security or performance.
#
# The driver supplies everything the production flow takes from
# the operator, from local test material it manages itself:
#
#   - the chain is the repository's own Hardhat project's local
#     node (chain id 31337), started by this script in a
#     container; the deployment target is that chain.
#   - the key is the Hardhat local node's published test
#     account 0 key, the same well-known test key this
#     repository's tests use. It is written to the driver's work
#     directory and holds nothing of value anywhere.
#   - the software quote authority (measurement, node file and
#     collateral documents) is generated once per work directory
#     by the build's ratls-softauth tool and reused afterwards,
#     and the collateral documents are served by a small
#     container the driver starts, at the paths the verifier
#     fetches them from.
#   - in the buildah form, the node's time: a small responder
#     the driver starts on the host's 127.0.0.1:123, answering
#     with the host clock, and the setup calls name it as the
#     node's only NTP server, because the public servers are
#     not reachable from every machine that form runs on. The
#     Docker form keeps the configured NTP servers.
#   - the start parameters of the node are taken from the first
#     entry of the .env node list.
#
# Everything else follows the same rules as the production flow:
# the build is the one-command build (the shell image, the
# payload set and the tools; nothing is rendered at build time,
# the instance renders the deployed values in at its start),
# the contract is deployed
# and set up with the contract-deploy tool (which writes the
# chain configuration start back into .env), the setup calls are
# rendered with the contract-calls tool, and the node is started
# with start-node-direct.sh. There is no signed image, no image
# file export and no delivery bundle in this mode: the unsigned
# image the build produces is run where it was built.
#
# The driver's state lives in docker/dist/direct (the work
# directory): the key, the authority, the setup calls,
# the node log and the node's data directory. Rerunning the
# driver deploys a fresh registry contract; when the deployment
# changes, the node's data, CA and cache directories are
# reset, because a node that has adopted a configuration
# keeps following the copy in its own cache directory (see
# the README's configuration lifecycle) and would otherwise
# keep following the previous deployment. Remove the work
# directory to start from nothing.
set -e
cd "$(dirname "$0")/.."
ROOT=$PWD
WORK=docker/dist/direct
CHAIN_ID=31337
RPC_HOST=http://127.0.0.1:8545
RPC_NODE=http://ratls-direct-chain:8545
COLLATERAL_NODE=http://ratls-direct-collateral:8651
NODE_IMAGE=node:24-bookworm-slim
CHAIN_CONTAINER=ratls-direct-chain
COLLATERAL_CONTAINER=ratls-direct-collateral
SNTP_CONTAINER=ratls-direct-sntp

# The runner: Docker when a daemon answers, buildah where
# none does (the same selection docker/build.sh makes for
# the image builder). In the buildah form the chain, the
# collateral endpoint and the node run as buildah chroot
# processes on the host network instead of containers on a
# bridge network: the addresses the Docker form reaches by
# container name are host addresses then, and the state the
# Docker form reads back from the daemon (which containers
# run, which host port the chain published, container logs)
# is kept in files in the work directory instead (chain.pid,
# chain.port, chain.log, collateral.pid, collateral.log,
# node.pid). With a daemon answering, every step below is
# the Docker form unchanged.
if docker info >/dev/null 2>&1; then
  DRIVER=docker
elif command -v buildah >/dev/null 2>&1; then
  DRIVER=buildah
  B="buildah --storage-driver vfs"
  RPC_NODE=$RPC_HOST
  COLLATERAL_NODE=http://127.0.0.1:8651
else
  echo "direct-up: docker is not available on this machine; the local test mode needs docker" >&2
  exit 1
fi
mkdir -p "$WORK"

# The chain installs its npm packages when it starts. On a
# machine whose egress goes through a proxy named in the
# environment, a container on a bridge network would use
# the machine's network as it is, so only the buildah form
# (which shares the host network) passes the proxy variables
# in, by name, taking the values from this script's own
# environment.
PROXY_ARGS=""
CA_ARGS=""
if [ "$DRIVER" = buildah ]; then
  for v in http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY; do
    if [ -n "$(printenv "$v" 2>/dev/null)" ]; then
      PROXY_ARGS="$PROXY_ARGS -e $v"
    fi
  done
  # The image build stages the host CA bundle into the
  # build for the same npm download (see the Dockerfile:
  # the bundle lets TLS verify through the build machine's
  # egress proxy, and Node does not read the system CA
  # store by default). The chain runs the stock node image,
  # so the buildah form mounts the bundle and names it the
  # same way.
  CA_ARGS="-v /etc/ssl/certs/ca-certificates.crt:/usr/local/share/ca-certificates/host-egress-ca.crt -e NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/host-egress-ca.crt"
fi

set_env() {
  # set_env KEY VALUE: replace the KEY= line of ./.env, or append
  # it when absent (the same write-back shape the finalize
  # script uses).
  if grep -q "^$1=" .env; then
    sed -i "s|^$1=.*|$1=$2|" .env
  else
    echo "$1=$2" >> .env
  fi
}

env_value() {
  # env_value KEY: the value of one KEY= line in ./.env.
  sed -n "s|^$1=||p" .env | head -n 1
}

# The measurement this driver issues and registers is
# recorded under the deployment's designated main program
# (the PROGRAM key of .env), the same name the packaging
# records it under.
PROGRAM=$(env_value PROGRAM)
if [ -z "$PROGRAM" ]; then
  echo "direct-up: PROGRAM is not set in .env: it names the payload set's designated main program, under which the measurement is recorded" >&2
  exit 1
fi

chain_id_now() {
  curl -s -m 3 -X POST -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' \
    "$RPC_HOST/" 2>/dev/null || true
}

# --- build (the shell image, the payload set and the tools) --
echo "direct-up: building"
bash docker/build.sh

# --- the local chain --------------------------------------------
# The chain is always this driver's own container: the node
# reaches it by its container name, so a foreign chain that
# happens to answer on the host port cannot stand in for it.
# When the host port is taken, the container publishes a
# different host port; inside the network it is always 8545.
if [ "$DRIVER" = docker ]; then
docker network inspect ratls-net >/dev/null 2>&1 || docker network create ratls-net >/dev/null
if docker ps --format '{{.Names}}' | grep -qx "$CHAIN_CONTAINER"; then
  HOST_PORT=$(docker port "$CHAIN_CONTAINER" 8545 | sed -n 's/.*:\([0-9][0-9]*\)$/\1/p' | head -n 1)
  RPC_HOST="http://127.0.0.1:$HOST_PORT"
  echo "direct-up: the local chain container is already running (host port $HOST_PORT)"
else
  docker rm -f "$CHAIN_CONTAINER" >/dev/null 2>&1 || true
  HOST_PORT=8545
  if [ -n "$(chain_id_now)" ]; then
    HOST_PORT=18545
    echo "direct-up: port 8545 is taken by another service; the local chain publishes $HOST_PORT on the host instead"
  fi
  RPC_HOST="http://127.0.0.1:$HOST_PORT"
  echo "direct-up: starting the repository's Hardhat local chain"
  docker volume create ratls-direct-node-modules >/dev/null
  docker run -d --name "$CHAIN_CONTAINER" --network ratls-net \
    -p "$HOST_PORT:8545" \
    -v "$ROOT/contracts:/contracts" \
    -v ratls-direct-node-modules:/contracts/node_modules \
    -w /contracts "$NODE_IMAGE" \
    sh -c "npm install --no-audit --no-fund && npx hardhat node --hostname 0.0.0.0 --port 8545" >/dev/null
fi
else
if [ -f "$WORK/chain.pid" ] && kill -0 "$(cat "$WORK/chain.pid")" 2>/dev/null && [ -f "$WORK/chain.port" ]; then
  HOST_PORT=$(cat "$WORK/chain.port")
  RPC_HOST="http://127.0.0.1:$HOST_PORT"
  RPC_NODE=$RPC_HOST
  echo "direct-up: the local chain process is already running (host port $HOST_PORT)"
else
  HOST_PORT=8545
  if [ -n "$(chain_id_now)" ]; then
    HOST_PORT=18545
    echo "direct-up: port 8545 is taken by another service; the local chain publishes $HOST_PORT on the host instead"
  fi
  RPC_HOST="http://127.0.0.1:$HOST_PORT"
  RPC_NODE=$RPC_HOST
  echo "direct-up: starting the repository's Hardhat local chain"
  mkdir -p "$WORK/node-modules"
  $B rm "$CHAIN_CONTAINER" >/dev/null 2>&1 || true
  $B from --name "$CHAIN_CONTAINER" "$NODE_IMAGE" >/dev/null
  setsid nohup $B run --isolation chroot $PROXY_ARGS $CA_ARGS \
    -v "$ROOT/contracts:/contracts" \
    -v "$ROOT/$WORK/node-modules:/contracts/node_modules" \
    "$CHAIN_CONTAINER" \
    sh -c "cd /contracts && npm install --no-audit --no-fund && npx hardhat node --hostname 0.0.0.0 --port $HOST_PORT" \
    > "$WORK/chain.log" 2>&1 &
  echo $! > "$WORK/chain.pid"
  printf '%s\n' "$HOST_PORT" > "$WORK/chain.port"
fi
fi
waited=0
while :; do
  case "$(chain_id_now)" in
    *'"result":"0x7a69"'*) break ;;
    *'"result":"0x'*)
      echo "direct-up: the chain at $RPC_HOST does not answer with chain id $CHAIN_ID" >&2
      exit 1
      ;;
  esac
  if [ "$waited" -ge 600 ]; then
    echo "direct-up: the local chain did not come up within 600 seconds; its last log lines:" >&2
    if [ "$DRIVER" = docker ]; then
      docker logs --tail 20 "$CHAIN_CONTAINER" >&2 || true
    else
      tail -n 20 "$WORK/chain.log" >&2 || true
    fi
    exit 1
  fi
  sleep 5; waited=$((waited + 5))
  if [ $((waited % 60)) -eq 0 ]; then
    echo "direct-up: waiting for the local chain (${waited}s)"
  fi
done
echo "direct-up: local chain is up at $RPC_HOST (chain id $CHAIN_ID)"

# --- the key ------------------------------------------------------
# The Hardhat local node's published test account 0 key (the
# same key this repository's tool tests use). Local test
# material only; it is not an operator secret.
if [ ! -f "$WORK/key" ]; then
  printf '%s\n' "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" > "$WORK/key"
  chmod 600 "$WORK/key"
  echo "direct-up: wrote the local test key to $WORK/key"
fi

# --- deploy -------------------------------------------------------
echo "direct-up: deploying the registry contract to the local chain"
docker/dist/contract-deploy deploy \
  --rpc "$RPC_HOST" --chain-id "$CHAIN_ID" \
  --payload docker/dist/contract-deploy.json \
  --key-file "$WORK/key" --env-file .env
CONTRACT_ADDR=$(env_value CONTRACT_ADDR)

# The node runs in a container and reaches the chain and the
# collateral endpoint by their container names, so the values
# rendered into the manifest (and written into the contract)
# use those names; the host-side tools above and below keep
# using the host-side addresses given to them as parameters.
# In the buildah form the two variables hold the host
# addresses instead (see the runner selection above).
set_env REGISTRY_RPC "$RPC_NODE"
set_env COLLATERAL_URL "$COLLATERAL_NODE"
cp .env docker/dist/.env

# --- the software quote authority (generated once) ----------------
AUTHORITY_FRESH=0
if [ ! -f "$WORK/authority/node-node.json" ]; then
  rm -rf "$WORK/authority"
  MEASUREMENT="0x$(openssl rand -hex 32)"
  printf '%s\n' "$MEASUREMENT" > "$WORK/measurement"
  docker/dist/ratls-softauth -out "$WORK/authority" \
    -measurements "$MEASUREMENT" -names "$PROGRAM"
  AUTHORITY_FRESH=1
  echo "direct-up: generated the software quote authority (measurement $MEASUREMENT)"
fi
if [ ! -f "$WORK/measurement" ]; then
  echo "direct-up: $WORK/authority exists but $WORK/measurement is missing; remove $WORK and rerun to regenerate the pair" >&2
  exit 1
fi
MEASUREMENT=$(cat "$WORK/measurement")

# --- the collateral endpoint --------------------------------------
if [ "$AUTHORITY_FRESH" = "1" ]; then
  if [ "$DRIVER" = docker ]; then
    docker rm -f "$COLLATERAL_CONTAINER" >/dev/null 2>&1 || true
  elif [ -f "$WORK/collateral.pid" ]; then
    kill "$(cat "$WORK/collateral.pid")" 2>/dev/null || true
    rm -f "$WORK/collateral.pid"
  fi
fi
COLLATERAL_RUNNING=0
if [ "$DRIVER" = docker ]; then
  if docker ps --format '{{.Names}}' | grep -qx "$COLLATERAL_CONTAINER"; then
    COLLATERAL_RUNNING=1
  fi
elif [ -f "$WORK/collateral.pid" ] && kill -0 "$(cat "$WORK/collateral.pid")" 2>/dev/null; then
  COLLATERAL_RUNNING=1
fi
if [ "$COLLATERAL_RUNNING" = "0" ]; then
  cat > "$WORK/collateral-server.js" <<'EOF'
// Serves the software platform's collateral documents at the
// paths the verifier fetches them from, in the response shapes
// the verifier expects (the issuer chain travels in a header,
// URL-escaped). The documents are the ones ratls-softauth wrote
// into the mounted directory.
const http = require('http');
const fs = require('fs');
const dir = '/collateral';
const chain = encodeURIComponent(fs.readFileSync(dir + '/issuer-chain.pem', 'utf8'));
const routes = {
  '/sgx/certification/v4/tcb': ['tcb-info.json', 'SGX-TCB-Info-Issuer-Chain'],
  '/sgx/certification/v4/qe/identity': ['qe-identity.json', 'SGX-QE-Identity-Issuer-Chain'],
  '/sgx/certification/v4/rootcacrl': ['root-ca-crl.der', null],
  '/sgx/certification/v4/pckcrl': ['pck-crl.der', null],
};
http.createServer((req, res) => {
  const route = routes[req.url.split('?')[0]];
  if (!route) {
    res.statusCode = 404;
    res.end('not found');
    return;
  }
  if (route[1]) res.setHeader(route[1], chain);
  res.end(fs.readFileSync(dir + '/' + route[0]));
}).listen(8651, '0.0.0.0');
EOF
  if [ "$DRIVER" = docker ]; then
    docker rm -f "$COLLATERAL_CONTAINER" >/dev/null 2>&1 || true
    docker run -d --name "$COLLATERAL_CONTAINER" --network ratls-net \
      -p 8651:8651 \
      -v "$ROOT/$WORK/authority/collateral:/collateral:ro" \
      -v "$ROOT/$WORK/collateral-server.js:/server.js:ro" \
      "$NODE_IMAGE" node /server.js >/dev/null
  else
    $B rm "$COLLATERAL_CONTAINER" >/dev/null 2>&1 || true
    $B from --name "$COLLATERAL_CONTAINER" "$NODE_IMAGE" >/dev/null
    setsid nohup $B run --isolation chroot \
      -v "$ROOT/$WORK/authority/collateral:/collateral" \
      -v "$ROOT/$WORK/collateral-server.js:/server.js" \
      "$COLLATERAL_CONTAINER" node /server.js \
      > "$WORK/collateral.log" 2>&1 &
    echo $! > "$WORK/collateral.pid"
  fi
  waited=0
  while :; do
    if curl -s -m 3 -o /dev/null "http://127.0.0.1:8651/sgx/certification/v4/qe/identity"; then
      break
    fi
    if [ "$waited" -ge 60 ]; then
      echo "direct-up: the collateral endpoint did not come up within 60 seconds; its last log lines:" >&2
      if [ "$DRIVER" = docker ]; then
        docker logs --tail 20 "$COLLATERAL_CONTAINER" >&2 || true
      else
        tail -n 20 "$WORK/collateral.log" >&2 || true
      fi
      exit 1
    fi
    sleep 2; waited=$((waited + 2))
  done
  echo "direct-up: collateral endpoint is up"
fi

# --- the local time source (buildah form only) ------------------
# The node's clock gate opens only after an NTP answer, the
# contract candidate check probes the named servers the same
# way, and the public servers do not answer from every machine
# the buildah form runs on, so in this form the driver supplies
# the time itself, like everything else it supplies: a small
# responder on the host's 127.0.0.1:123 answering with the host
# clock, and the setup calls below name 127.0.0.1 as the node's
# only NTP server. The responder's replies go out on a
# connected socket: this class of machine refuses the
# destination-carrying send (sendto) for ordinary processes
# and lets a connected socket's send through, which is also
# why an NTP client here can ask but a plain responder cannot
# answer.
if [ "$DRIVER" = buildah ]; then
  SNTP_RUNNING=0
  if [ -f "$WORK/sntp.pid" ] && kill -0 "$(cat "$WORK/sntp.pid")" 2>/dev/null; then
    SNTP_RUNNING=1
  fi
  if [ "$SNTP_RUNNING" = "0" ]; then
    cat > "$WORK/sntp-server.js" <<'EOF'
// Minimal SNTP responder: answers a client's 48-byte request
// with the host clock in NTP wire format. Replies go out on a
// connected socket bound to the same port: this machine
// refuses destination-carrying sends (sendto) for ordinary
// processes, while sends on a connected socket pass, which is
// also why NTP clients here can ask but a plain responder
// cannot answer.
const dgram = require('dgram');
const EPOCH = 2208988800; // seconds between 1900 and 1970
function stamp(buf, off, ms) {
  buf.writeUInt32BE((Math.floor(ms / 1000) + EPOCH) >>> 0, off);
  buf.writeUInt32BE(Math.floor((ms % 1000) / 1000 * 4294967296) >>> 0, off + 4);
}
const srv = dgram.createSocket({ type: 'udp4', reuseAddr: true });
srv.on('message', (msg, rinfo) => {
  if (msg.length < 48) return;
  const recv = Date.now();
  const out = Buffer.alloc(48);
  out[0] = 0x24; // LI 0, version 4, mode 4 (server)
  out[1] = 1;    // stratum 1
  msg.copy(out, 24, 40, 48); // originate = the client's transmit stamp
  stamp(out, 16, recv);      // reference
  stamp(out, 32, recv);      // receive
  stamp(out, 40, Date.now()); // transmit
  const reply = dgram.createSocket({ type: 'udp4', reuseAddr: true });
  reply.bind(123, '127.0.0.1', () => {
    reply.connect(rinfo.port, rinfo.address, () => {
      reply.send(out, (e) => {
        if (e) console.log('send error', e.code || e.message);
        reply.close();
      });
    });
  });
});
srv.bind(123, '0.0.0.0');
EOF
    $B rm "$SNTP_CONTAINER" >/dev/null 2>&1 || true
    $B from --name "$SNTP_CONTAINER" "$NODE_IMAGE" >/dev/null
    setsid nohup $B run --isolation chroot \
      -v "$ROOT/$WORK/sntp-server.js:/server.js" \
      "$SNTP_CONTAINER" node /server.js \
      > "$WORK/sntp.log" 2>&1 &
    echo $! > "$WORK/sntp.pid"
    echo "direct-up: local time responder is up (127.0.0.1:123)"
  fi
fi

# --- the setup calls ----------------------------------------------
. ./.env
# In the buildah form the node's only NTP server is the
# driver's own responder (see the local time source above).
if [ "$DRIVER" = buildah ]; then
  NTP_SERVERS=127.0.0.1
fi
printf '{"%s": "%s"}\n' "$PROGRAM" "$MEASUREMENT" > "$WORK/measurements.json"
docker/dist/contract-calls calls \
  --contract-addr "$CONTRACT_ADDR" --chain-id "$CHAIN_ID" \
  --measurements "$WORK/measurements.json" \
  --rpc "$REGISTRY_RPC" --nodes "$NODES" \
  --tcb-policy "${TCB_POLICY:-}" --ntp-servers "${NTP_SERVERS:-}" \
  --collateral-url "${COLLATERAL_URL:-}" \
  --oidc-signing-alg "${OIDC_SIGNING_ALG:-}" \
  --ca-bundle-url "${CA_BUNDLE_URL:-}" --ca-bundle-hash "${CA_BUNDLE_HASH:-}" \
  > "$WORK/contract-calls.json"
echo "direct-up: applying the setup calls"
docker/dist/contract-deploy apply \
  --rpc "$RPC_HOST" --chain-id "$CHAIN_ID" \
  --calls "$WORK/contract-calls.json" \
  --key-file "$WORK/key"

# --- the node -------------------------------------------------------
# A node that has adopted a configuration follows the copy in
# its own cache directory from then on, so a changed
# deployment starts from fresh data, CA and cache directories.
if [ -f "$WORK/deployed-address" ] && [ "$(cat "$WORK/deployed-address")" != "$CONTRACT_ADDR" ]; then
  rm -rf "$WORK/node-data" "$WORK/node-ca" "$WORK/node-cache"
  echo "direct-up: the deployment changed; reset the node's data, CA and cache directories"
fi
printf '%s\n' "$CONTRACT_ADDR" > "$WORK/deployed-address"

RAFT_ADV=$(printf '%s' "$NODES" | sed -n 's/^[[:space:]]*\[[[:space:]]*"\([^"]*\)".*/\1/p')
if [ -z "$RAFT_ADV" ]; then
  echo "direct-up: the first entry of the NODES list in .env does not parse as a raft address: $NODES" >&2
  exit 1
fi
RAFT_HOST=${RAFT_ADV%%:*}
if [ "$DRIVER" = docker ]; then
  docker rm -f "$RAFT_HOST" >/dev/null 2>&1 || true
elif [ -f "$WORK/node.pid" ]; then
  OLD_NODE_PID=$(cat "$WORK/node.pid")
  kill "$OLD_NODE_PID" 2>/dev/null || true
  waited_stop=0
  while kill -0 "$OLD_NODE_PID" 2>/dev/null && [ "$waited_stop" -lt 10 ]; do
    sleep 1; waited_stop=$((waited_stop + 1))
  done
  rm -f "$WORK/node.pid"
fi
echo "direct-up: starting node $RAFT_ADV"
if [ "$DRIVER" = docker ]; then
  nohup ./docker/start-node-direct.sh \
    --raft-adv "$RAFT_ADV" \
    --data-dir "$ROOT/$WORK/node-data" \
    --ca-dir "$ROOT/$WORK/node-ca" \
    --cache-dir "$ROOT/$WORK/node-cache" \
    --port 3000 --name "$RAFT_HOST" \
    --payload-dir "$ROOT/docker/dist/payload" \
    --state-dir "$ROOT/$WORK/node-state" \
    --soft-node-file "$ROOT/$WORK/authority/node-node.json" \
    > "$WORK/node.log" 2>&1 &
else
  setsid nohup ./docker/start-node-direct.sh \
    --raft-adv "$RAFT_ADV" \
    --data-dir "$ROOT/$WORK/node-data" \
    --ca-dir "$ROOT/$WORK/node-ca" \
    --cache-dir "$ROOT/$WORK/node-cache" \
    --port 3000 --name "$RAFT_HOST" \
    --payload-dir "$ROOT/docker/dist/payload" \
    --state-dir "$ROOT/$WORK/node-state" \
    --soft-node-file "$ROOT/$WORK/authority/node-node.json" \
    > "$WORK/node.log" 2>&1 &
  echo $! > "$WORK/node.pid"
fi
NODE_PID=$!

waited=0
seen=0
while :; do
  code=$(curl -s -m 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:3000/ 2>/dev/null || true)
  if [ -n "$code" ] && [ "$code" != "000" ]; then
    break
  fi
  # The container counts as stopped only once it has been seen
  # running and is then gone: before its first appearance the
  # start script is still loading and inspecting the image,
  # which is not a stop.
  if [ "$DRIVER" = docker ]; then
    if docker ps --format '{{.Names}}' | grep -qx "$RAFT_HOST"; then
      seen=1
    elif [ "$seen" -eq 1 ]; then
      echo "direct-up: the node container stopped before serving; its log tail:" >&2
      tail -n 30 "$WORK/node.log" >&2 || true
      exit 1
    fi
  else
    if kill -0 "$NODE_PID" 2>/dev/null; then
      seen=1
    elif [ "$seen" -eq 1 ]; then
      echo "direct-up: the node process stopped before serving; its log tail:" >&2
      tail -n 30 "$WORK/node.log" >&2 || true
      exit 1
    fi
  fi
  if [ "$waited" -ge 300 ]; then
    echo "direct-up: the node did not serve within 300 seconds; its log tail:" >&2
    tail -n 30 "$WORK/node.log" >&2 || true
    exit 1
  fi
  sleep 3; waited=$((waited + 3))
done

if [ "$DRIVER" = docker ]; then
cat <<EOF
direct-up: the local test node is serving.

  node        $RAFT_ADV, container $RAFT_HOST
  gateway     http://127.0.0.1:3000
  contract    $CONTRACT_ADDR on the local chain (id $CHAIN_ID)
  node log    $WORK/node.log
  work dir    $WORK (key, authority, setup calls, node data)

Further nodes of the NODES list start the same way, one
start-node-direct.sh call per entry, with that entry's raft
address, a fresh data directory, a free gateway port, the
entry's raft host as the container name, and the same
--soft-node-file $ROOT/$WORK/authority/node-node.json.

Stop the node with: docker rm -f $RAFT_HOST
Stop the local chain and the collateral endpoint with:
  docker rm -f $CHAIN_CONTAINER $COLLATERAL_CONTAINER
EOF
else
cat <<EOF
direct-up: the local test node is serving.

  node        $RAFT_ADV, process $(cat "$WORK/node.pid")
  gateway     http://127.0.0.1:3000
  contract    $CONTRACT_ADDR on the local chain (id $CHAIN_ID)
  node log    $WORK/node.log
  work dir    $WORK (key, authority, setup calls, node data)

This run used the buildah form (no Docker daemon answered):
the chain, the collateral endpoint and the node are
processes sharing the host network, so their ports are the
host's own and a further node cannot share this machine in
this form. Their process ids are recorded in $WORK/chain.pid,
$WORK/collateral.pid, $WORK/sntp.pid and $WORK/node.pid.

Stop the node with: kill $(cat "$WORK/node.pid")
Stop the local chain, the collateral endpoint and the local
time responder with:
  kill $(cat "$WORK/chain.pid")
  kill $(cat "$WORK/collateral.pid")
  kill $(cat "$WORK/sntp.pid")
EOF
fi
