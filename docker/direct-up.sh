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
#   - the start parameters of the node are taken from the first
#     entry of the .env node list.
#
# Everything else follows the same rules as the production flow:
# the build is the one-command build, the contract is deployed
# and set up with the contract-deploy tool (which writes the
# chain configuration start back into .env), the setup calls are
# rendered with the contract-calls tool, and the node is started
# with start-node-direct.sh. There is no signed image, no image
# file export and no delivery bundle in this mode: the unsigned
# image the build produces is run where it was built.
#
# The driver's state lives in docker/dist/direct (the work
# directory): the key, the authority, the rendered setup calls,
# the node log and the node's data directory. Rerunning the
# driver deploys a fresh registry contract; when the deployment
# changes, the node's data directory is reset, because a node
# that has adopted a configuration keeps following the copy in
# its own data directory (see the README's configuration
# lifecycle) and would otherwise keep following the previous
# deployment. Remove the work directory to start from nothing.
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

command -v docker >/dev/null 2>&1 || {
  echo "direct-up: docker is not available on this machine; the local test mode needs docker" >&2
  exit 1
}
mkdir -p "$WORK"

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

chain_id_now() {
  curl -s -m 3 -X POST -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' \
    "$RPC_HOST/" 2>/dev/null || true
}

# --- build (first pass: the deployment payload and the tools) --
echo "direct-up: building (first pass)"
bash docker/build.sh

# --- the local chain --------------------------------------------
# The chain is always this driver's own container: the node
# reaches it by its container name, so a foreign chain that
# happens to answer on the host port cannot stand in for it.
# When the host port is taken, the container publishes a
# different host port; inside the network it is always 8545.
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
    docker logs --tail 20 "$CHAIN_CONTAINER" >&2 || true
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
set_env REGISTRY_RPC "$RPC_NODE"
set_env COLLATERAL_URL "$COLLATERAL_NODE"

# --- the software quote authority (generated once) ----------------
AUTHORITY_FRESH=0
if [ ! -f "$WORK/authority/node-node.json" ]; then
  rm -rf "$WORK/authority"
  MEASUREMENT="0x$(openssl rand -hex 32)"
  printf '%s\n' "$MEASUREMENT" > "$WORK/measurement"
  docker/dist/ratls-softauth -out "$WORK/authority" \
    -measurements "$MEASUREMENT" -names node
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
  docker rm -f "$COLLATERAL_CONTAINER" >/dev/null 2>&1 || true
fi
if ! docker ps --format '{{.Names}}' | grep -qx "$COLLATERAL_CONTAINER"; then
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
  docker rm -f "$COLLATERAL_CONTAINER" >/dev/null 2>&1 || true
  docker run -d --name "$COLLATERAL_CONTAINER" --network ratls-net \
    -p 8651:8651 \
    -v "$ROOT/$WORK/authority/collateral:/collateral:ro" \
    -v "$ROOT/$WORK/collateral-server.js:/server.js:ro" \
    "$NODE_IMAGE" node /server.js >/dev/null
  waited=0
  while :; do
    if curl -s -m 3 -o /dev/null "http://127.0.0.1:8651/sgx/certification/v4/qe/identity"; then
      break
    fi
    if [ "$waited" -ge 60 ]; then
      echo "direct-up: the collateral endpoint did not come up within 60 seconds; its last log lines:" >&2
      docker logs --tail 20 "$COLLATERAL_CONTAINER" >&2 || true
      exit 1
    fi
    sleep 2; waited=$((waited + 2))
  done
  echo "direct-up: collateral endpoint is up"
fi

# --- build (second pass: the deployed values are rendered in) ---
echo "direct-up: building (second pass, with the deployed contract rendered in)"
bash docker/build.sh

# --- the setup calls ----------------------------------------------
. ./.env
printf '{"node": "%s"}\n' "$MEASUREMENT" > "$WORK/measurements.json"
docker/dist/contract-calls calls \
  --contract-addr "$CONTRACT_ADDR" --chain-id "$CHAIN_ID" \
  --measurements "$WORK/measurements.json" \
  --rpc "$REGISTRY_RPC" --nodes "$NODES" \
  --tcb-policy "${TCB_POLICY:-}" --ntp-servers "${NTP_SERVERS:-}" \
  --collateral-url "${COLLATERAL_URL:-}" \
  --oidc-signing-alg "${OIDC_SIGNING_ALG:-}" \
  > "$WORK/contract-calls.json"
echo "direct-up: applying the setup calls"
docker/dist/contract-deploy apply \
  --rpc "$RPC_HOST" --chain-id "$CHAIN_ID" \
  --calls "$WORK/contract-calls.json" \
  --key-file "$WORK/key"

# --- the node -------------------------------------------------------
# A node that has adopted a configuration follows the copy in
# its own data directory from then on, so a changed deployment
# starts from a fresh data directory.
if [ -f "$WORK/deployed-address" ] && [ "$(cat "$WORK/deployed-address")" != "$CONTRACT_ADDR" ]; then
  rm -rf "$WORK/node-data"
  echo "direct-up: the deployment changed; reset the node's data directory"
fi
printf '%s\n' "$CONTRACT_ADDR" > "$WORK/deployed-address"

RAFT_ADV=$(printf '%s' "$NODES" | sed -n 's/^[[:space:]]*\[[[:space:]]*"\([^"]*\)".*/\1/p')
if [ -z "$RAFT_ADV" ]; then
  echo "direct-up: the first entry of the NODES list in .env does not parse as a raft address: $NODES" >&2
  exit 1
fi
RAFT_HOST=${RAFT_ADV%%:*}
docker rm -f "$RAFT_HOST" >/dev/null 2>&1 || true
echo "direct-up: starting node $RAFT_ADV"
nohup ./docker/start-node-direct.sh \
  --raft-adv "$RAFT_ADV" \
  --data-dir "$ROOT/$WORK/node-data" \
  --port 3000 --name "$RAFT_HOST" \
  --soft-node-file "$ROOT/$WORK/authority/node-node.json" \
  > "$WORK/node.log" 2>&1 &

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
  if docker ps --format '{{.Names}}' | grep -qx "$RAFT_HOST"; then
    seen=1
  elif [ "$seen" -eq 1 ]; then
    echo "direct-up: the node container stopped before serving; its log tail:" >&2
    tail -n 30 "$WORK/node.log" >&2 || true
    exit 1
  fi
  if [ "$waited" -ge 300 ]; then
    echo "direct-up: the node did not serve within 300 seconds; its log tail:" >&2
    tail -n 30 "$WORK/node.log" >&2 || true
    exit 1
  fi
  sleep 3; waited=$((waited + 3))
done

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
