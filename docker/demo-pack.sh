#!/bin/sh
# SGX hardware demo, pack stage: run on the build machine.
#
#   bash docker/demo-pack.sh
#
# Builds this repository and packs everything the demo's run
# machine needs into one copyable file,
# docker/dist/demo-package.tar.gz (with a .sha256 sidecar).
# The run machine never builds anything: it receives the
# package, unpacks it and runs the demo-run.sh inside it
# (see docker/demo-run.sh, which the package carries). The
# middle step is the copy itself:
#
#   scp docker/dist/demo-package.tar.gz demo-machine:
#
# The deployment the pack prepares:
#
#   - the registry contract is deployed by this stage to a
#     throwaway local Hardhat chain (chain id 31337) on this
#     machine, with the Hardhat local node's published test
#     account 0 key as the deployment key, for one purpose:
#     learning the address the contract lands at. The run
#     stage deploys the same payload to its own fresh
#     Hardhat chain with the same key as the chain's first
#     transaction, so the contract lands at the same
#     address; the run stage verifies this and refuses a
#     mismatch. The address is recorded in the package
#     (contract-address.txt) and in the packed .env, whose
#     values start-node.sh passes into the node instance,
#     whose entry renders with them there. Nothing is
#     rendered or signed at pack time: the measurement is
#     produced inside the run machine's instance and read
#     back by the run stage, which renders the setup calls
#     from it there.
#   - the node list is the single demo node, demo-node:4002.
#   - the OAuth configuration is the demo provider's, through
#     the same initial-configuration channel the other
#     providers use (.env, build arguments, manifest): client
#     id demo-client-id, the demo OAuth server's JWKS endpoint
#     under its container name on the run machine's node
#     network (http://ratls-demo-oauth:8080/jwks.json), and the
#     server's own issuer identifier (the --public-host
#     address when given, otherwise
#     http://ratls-demo-oauth:8080). The Google and Apple
#     slots stay empty in this deployment: no token the demo
#     accepts is verified against an external provider.
#   - the chain endpoint the packed configuration names is
#     the run machine's chain container name
#     (http://ratls-demo-chain:8545): the run stage's Hardhat
#     node is the node's contract RPC.
#   - collateral and quote-provider configuration stay at
#     their empty defaults: the node's DCAP collateral follows
#     the contract, and its quote provider keeps the Intel
#     PCS endpoint. The node image is the production form
#     (the framework shell, the payload prepared and signed
#     inside the instance, in-container AESM); nothing in the
#     package is a software quote or a software node file.
#
# The package carries: the shell image tar and checksum, the
# payload set, start-node.sh and the kernel step, the packed
# .env, the deployment payload, the contract-deploy and
# contract-calls tools, the demo OAuth server, the demo
# collateral service and reference app client binaries,
# the demo client page, the Hardhat project files the run
# stage's chain needs (package.json, package-lock.json,
# hardhat.config.js), the expected contract address, and
# demo-run.sh itself.
#
# The pack stage's own state lives in docker/dist/demo (the
# work directory): the deployment key and the throwaway
# chain's container (ratls-pack-chain, removed when the pack
# completes). Remove the work directory to start from nothing.
set -e
cd "$(dirname "$0")/.."
ROOT=$PWD
WORK=docker/dist/demo
PKG=docker/dist/demo-package
CHAIN_ID=31337
RPC_HOST=http://127.0.0.1:8545
RPC_NODE=http://ratls-demo-chain:8545
NODE_IMAGE=node:24-bookworm-slim
CHAIN_CONTAINER=ratls-pack-chain
CLIENT_ID=demo-client-id
OAUTH_NODE=http://ratls-demo-oauth:8080/jwks.json
OAUTH_ISSUER=http://ratls-demo-oauth:8080
RAFT_ADV=demo-node:4002
ISSUER_PORT=13080

# --public-host names the address a browser uses to reach the
# demo machine. When it is given, the demo OAuth server's
# issuer is that public address (http://<public-host>:13080):
# the issuer is baked into the signed manifest like every
# OAuth parameter, so the value the node expects and the
# value in the tokens the server issues are the same public
# identifier the browser itself uses. The JWKS fetch address
# does not change with it: the node keeps fetching the keys
# over the node network under the server's container name.
# Without --public-host the issuer falls back to the
# container-name identifier, which only same-network clients
# can make sense of.
while [ $# -gt 0 ]; do
  case "$1" in
    --public-host) PUBLIC_HOST=$2; shift 2 ;;
    --public-host=*) PUBLIC_HOST=${1#--public-host=}; shift ;;
    *) echo "usage: bash docker/demo-pack.sh [--public-host HOST]" >&2; exit 2 ;;
  esac
done
if [ -n "${PUBLIC_HOST:-}" ]; then
  OAUTH_ISSUER="http://$PUBLIC_HOST:$ISSUER_PORT"
fi

command -v docker >/dev/null 2>&1 || {
  echo "demo-pack: docker is not available on this machine; the pack stage needs docker" >&2
  exit 1
}
mkdir -p "$WORK"

set_env() {
  # set_env KEY VALUE: replace the KEY= line of ./.env, or append
  # it when absent (the write-back shape the packaging uses)
  # script uses).
  if grep -q "^$1=" .env; then
    sed -i "s|^$1=.*|$1=$2|" .env
  else
    echo "$1=$2" >> .env
  fi
}

# The image tar and the payload are named after the
# deployment's designated main program (the PROGRAM key of
# .env), the same parameter the packaging names them after.
PROGRAM=$(sed -n 's|^PROGRAM=||p' .env | head -n 1)
if [ -z "$PROGRAM" ]; then
  echo "demo-pack: PROGRAM is not set in .env: it names the payload set's designated main program, after which the image tar is named" >&2
  exit 1
fi

env_value() {
  # env_value KEY: the value of one KEY= line in ./.env.
  sed -n "s|^$1=||p" .env | head -n 1
}

chain_id_now() {
  curl -s -m 3 -X POST -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' \
    "$RPC_HOST/" 2>/dev/null || true
}

# --- the demo configuration ---------------------------------------
# Settled before the build; start-node.sh passes these
# values into the instance at run time and the entry renders
# with them there.
# The NODES line cannot go through set_env: its value carries
# double quotes that must survive in the file in escaped form
# (the file is sourced as shell), and sed's replacement would
# eat the escapes. Rewrite the line directly instead.
grep -v '^NODES=' .env > .env.demo-tmp || true
printf 'NODES=[\\"%s\\"]\n' "$RAFT_ADV" >> .env.demo-tmp
mv .env.demo-tmp .env
set_env GOOGLE_IDS ""
set_env APPLE_IDS ""
set_env GOOGLE_JWKS_URL ""
set_env APPLE_JWKS_URL ""
set_env DEMO_IDS "$CLIENT_ID"
set_env DEMO_JWKS_URL "$OAUTH_NODE"
set_env DEMO_ISSUER "$OAUTH_ISSUER"
set_env COLLATERAL_URL ""
set_env PCCS_URL ""
set_env TCB_POLICY ""
set_env INITIAL_CONFIG_VERSION 0

# --- build (the shell image, the payload set and the tools) --
echo "demo-pack: building"
bash docker/build.sh

# --- the throwaway local chain ------------------------------------
docker network inspect ratls-net >/dev/null 2>&1 || docker network create ratls-net >/dev/null
if docker ps --format '{{.Names}}' | grep -qx "$CHAIN_CONTAINER"; then
  HOST_PORT=$(docker port "$CHAIN_CONTAINER" 8545 | sed -n 's/.*:\([0-9][0-9]*\)$/\1/p' | head -n 1)
  RPC_HOST="http://127.0.0.1:$HOST_PORT"
  echo "demo-pack: the pack chain container is already running (host port $HOST_PORT)"
else
  docker rm -f "$CHAIN_CONTAINER" >/dev/null 2>&1 || true
  HOST_PORT=8545
  if [ -n "$(chain_id_now)" ]; then
    HOST_PORT=18545
    echo "demo-pack: port 8545 is taken by another service; the pack chain publishes $HOST_PORT on the host instead"
  fi
  RPC_HOST="http://127.0.0.1:$HOST_PORT"
  echo "demo-pack: starting a throwaway Hardhat chain"
  docker volume create ratls-pack-node-modules >/dev/null
  docker run -d --name "$CHAIN_CONTAINER" --network ratls-net \
    -p "$HOST_PORT:8545" \
    -v "$ROOT/contracts:/contracts" \
    -v ratls-pack-node-modules:/contracts/node_modules \
    -w /contracts "$NODE_IMAGE" \
    sh -c "npm install --no-audit --no-fund && npx hardhat node --hostname 0.0.0.0 --port 8545" >/dev/null
fi
waited=0
while :; do
  case "$(chain_id_now)" in
    *'"result":"0x7a69"'*) break ;;
    *'"result":"0x'*)
      echo "demo-pack: the chain at $RPC_HOST does not answer with chain id $CHAIN_ID" >&2
      exit 1
      ;;
  esac
  if [ "$waited" -ge 600 ]; then
    echo "demo-pack: the pack chain did not come up within 600 seconds; its last log lines:" >&2
    docker logs --tail 20 "$CHAIN_CONTAINER" >&2 || true
    exit 1
  fi
  sleep 5; waited=$((waited + 5))
  if [ $((waited % 60)) -eq 0 ]; then
    echo "demo-pack: waiting for the pack chain (${waited}s)"
  fi
done
echo "demo-pack: pack chain is up at $RPC_HOST (chain id $CHAIN_ID)"

# --- the key ------------------------------------------------------
# The Hardhat local node's published test account 0 key (the
# same key this repository's tool tests use). Local test
# material only; it is not an operator secret. The run stage
# writes the same key from its own script, so the deployment
# transaction is the same account's first transaction on both
# chains and the contract address matches.
if [ ! -f "$WORK/key" ]; then
  printf '%s\n' "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" > "$WORK/key"
  chmod 600 "$WORK/key"
  echo "demo-pack: wrote the local test key to $WORK/key"
fi

# --- deploy -------------------------------------------------------
echo "demo-pack: deploying the registry contract to the pack chain"
docker/dist/contract-deploy deploy \
  --rpc "$RPC_HOST" --chain-id "$CHAIN_ID" \
  --payload docker/dist/contract-deploy.json \
  --key-file "$WORK/key" --env-file .env
CONTRACT_ADDR=$(env_value CONTRACT_ADDR)
echo "demo-pack: registry deployed at $CONTRACT_ADDR"

# The run machine's node reaches its chain by the chain
# container's name; that is the endpoint the packed
# configuration names for the instance's render.
set_env REGISTRY_RPC "$RPC_NODE"
cp .env docker/dist/.env

# The pack chain has served its purpose; the run stage starts
# its own.
docker rm -f "$CHAIN_CONTAINER" >/dev/null 2>&1 || true

# --- assemble the package ------------------------------------------
rm -rf "$PKG"
mkdir -p "$PKG/contracts"
cp "docker/dist/$PROGRAM.tar" "$PKG/"
cp "docker/dist/$PROGRAM.tar.sha256" "$PKG/"
cp -a docker/dist/payload "$PKG/payload"
cp docker/dist/start-node.sh "$PKG/"
cp docker/dist/update-kernel.sh "$PKG/"
cp docker/dist/.env "$PKG/.env"
cp docker/dist/contract-deploy.json "$PKG/"
cp docker/dist/contract-deploy "$PKG/"
cp docker/dist/contract-calls "$PKG/"
cp docker/dist/demo-oauth "$PKG/"
cp docker/dist/demo-collateral "$PKG/"
cp docker/dist/e2e-appclient "$PKG/"
# The run stage's containers (chain, OAuth server, page) run
# on this runtime image; the package carries it so the run
# never depends on a registry being reachable from the demo
# machine. The pull refreshes the local copy when a registry
# answers; when none does, a copy already in the local store
# serves (the pack machine's registry is not the run's).
docker pull node:24-bookworm-slim >/dev/null 2>&1 || \
  docker image inspect node:24-bookworm-slim >/dev/null
docker save node:24-bookworm-slim -o "$PKG/node-runtime.tar"
cp examples/demo-client/demo-client.html "$PKG/"
cp docker/demo-run.sh "$PKG/"
chmod +x "$PKG/demo-run.sh" "$PKG/contract-deploy" "$PKG/contract-calls" "$PKG/demo-oauth" "$PKG/demo-collateral" "$PKG/e2e-appclient" "$PKG/start-node.sh" "$PKG/update-kernel.sh"
cp contracts/package.json contracts/package-lock.json contracts/hardhat.config.js "$PKG/contracts/"
printf '%s\n' "$CONTRACT_ADDR" > "$PKG/contract-address.txt"
rm -f docker/dist/demo-package.tar.gz docker/dist/demo-package.tar.gz.sha256
tar -czf docker/dist/demo-package.tar.gz -C docker/dist demo-package
(cd docker/dist && sha256sum demo-package.tar.gz > demo-package.tar.gz.sha256)

cat <<EOF
demo-pack: the demo package is ready.

  package     docker/dist/demo-package.tar.gz
  sha256      $(cat docker/dist/demo-package.tar.gz.sha256)
  contract    $CONTRACT_ADDR (the run stage's chain deployment must land here; the measurement is produced in the run stage's instance and read back there)

Copy it to the demo machine, unpack it there and run the
script it carries:

  scp docker/dist/demo-package.tar.gz demo-machine:
  ssh demo-machine
  tar -xzf demo-package.tar.gz
  cd demo-package
  bash demo-run.sh --public-host <the address a browser uses to reach the demo machine>
EOF
