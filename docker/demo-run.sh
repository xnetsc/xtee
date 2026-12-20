#!/bin/sh
# SGX hardware demo, run stage: run on the demo machine, from
# the unpacked demo package produced by docker/demo-pack.sh.
#
#   bash demo-run.sh [--public-host HOST]
#
#   --public-host  the host name or address a browser uses to
#                  reach this machine (default 127.0.0.1). The
#                  demo page's prefilled gateway and issuer
#                  URLs are rendered with it, so pass the
#                  machine's public address when the page will
#                  be opened from elsewhere.
#
# This machine builds nothing. The package carries the
# framework shell image, the payload set, the deployment
# tools, the test issuer and app client binaries, the demo
# page and the Hardhat project files; this script runs them:
#
#   1. the chain: a Hardhat node (the repository's contracts
#      project, in a container named ratls-demo-chain,
#      restarted unless stopped) resident on this machine as
#      the deployment's contract RPC endpoint. The node's
#      configuration points at it by its container name, and
#      this script verifies that address answers from inside
#      the node network before the node starts.
#   2. the registry: deployed to that chain with the same
#      test key the pack stage used, as the account's first
#      transaction, so it lands at the address recorded in
#      the package (contract-address.txt); a mismatch stops
#      the run. The setup calls are NOT part of this step:
#      they carry the measurement, which exists only once
#      the node instance has prepared its payload (step 4),
#      so they are rendered and broadcast there. On a rerun
#      against a chain that already holds the registry at
#      that address, the deployment is already in the
#      chain's history and is skipped.
#   3. the demo's own OAuth server: the build's demo-oauth
#      server in a container named ratls-demo-oauth, on this
#      machine. Its /authorize is a real authorization page
#      (client, scope and demo accounts shown; a token is
#      issued only after a person signs in and authorizes
#      there), and it serves /jwks.json and /token. Its
#      tokens carry its own issuer identifier, and the node
#      verifies them against its JWKS endpoint, configured
#      as the demo provider in the node's initial
#      configuration. The page is configured with this server
#      as its OAuth provider; no external provider takes
#      part anywhere in the flow.
#   4. the node: started from the package's start-node.sh,
#      a real SGX node in the framework shell image (the
#      payload prepared and signed inside the instance,
#      in-container AESM, the Intel PCS quote endpoint).
#      start-node.sh first runs the package's kernel step on
#      this host; on a machine whose kernel does not yet
#      carry the SGX race fix, that step installs the fixed
#      kernel and stops for a reboot, and this script stops
#      with it, printing the step's reboot demand at once:
#      reboot the machine and run this same command again,
#      and the run then proceeds with no further manual
#      step. Once the node is up, this script reads the
#      measurement back from the node's framework state,
#      renders the setup calls with the package's
#      contract-calls tool and broadcasts them, registering
#      the measurement and the deployment configuration.
#   5. the demo page: rendered with this deployment's values
#      and served by a container named ratls-demo-page.
#
# The only external service the running demo depends on is
# the Intel PCS endpoint, which is where DCAP collateral
# belongs; everything else runs on this machine.
#
# Ports on this host: gateway 13000, OAuth server 13080,
# demo page 13088, local chain 8545 (18545 when 8545 is
# taken).
#
# State lives in run/ inside the package directory: the key,
# the signing key, the framework state (with the read-back
# measurement), the rendered page, the node log and
# the node's data directory. Container logs are read with
# docker logs under the container names above. Stop the
# pieces with:
#   docker rm -f demo-node ratls-demo-page ratls-demo-oauth ratls-demo-collateral ratls-demo-chain
set -e
cd "$(dirname "$0")"
PKG=$PWD
WORK=$PKG/run
CHAIN_ID=31337
RPC_HOST=http://127.0.0.1:8545
RPC_NODE=http://ratls-demo-chain:8545
NODE_IMAGE=node:24-bookworm-slim
CHAIN_CONTAINER=ratls-demo-chain
OAUTH_CONTAINER=ratls-demo-oauth
PAGE_CONTAINER=ratls-demo-page
COLLATERAL_CONTAINER=ratls-demo-collateral
NODE_NAME=demo-node
RAFT_ADV=demo-node:4002
GATEWAY_PORT=13000
ISSUER_PORT=13080
PAGE_PORT=13088
ISSUER_INNER_PORT=8080
CLIENT_ID=demo-client-id
COLLATERAL_PORT=13091
# The page's collateral base is this deployment's own
# collateral service (a CORS-adding proxy in front of the
# Intel PCS endpoint, see tools/demo-collateral): a browser
# cannot fetch the Intel endpoint directly, because it sends
# no CORS headers. The service's inner port is 8091.
PCS_URL=https://api.trustedservices.intel.com/sgx/certification/v4/
PUBLIC_HOST=127.0.0.1

while [ $# -gt 0 ]; do
  case "$1" in
    --public-host)
      [ $# -ge 2 ] || { echo "demo-run: --public-host needs a value: the host name or address a browser uses to reach this machine" >&2; exit 2; }
      PUBLIC_HOST=$2; shift 2 ;;
    *)
      echo "demo-run: unknown argument $1" >&2
      echo "usage: bash demo-run.sh [--public-host HOST]" >&2
      exit 2 ;;
  esac
done

if ! docker info >/dev/null 2>&1; then
  # Docker is this script's own environment to provision, like
  # every other tool in the flow: install it when it is absent
  # (the Ubuntu package), start it, and only then proceed.
  echo "demo-run: docker is not available; installing it"
  command -v apt-get >/dev/null 2>&1 || {
    echo "demo-run: docker is absent and this machine has no apt-get to install it with" >&2
    exit 1
  }
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io
  systemctl enable --now docker 2>/dev/null || service docker start || true
  docker info >/dev/null 2>&1 || {
    echo "demo-run: docker was installed but its daemon is not reachable" >&2
    exit 1
  }
fi
[ -e /dev/sgx_enclave ] || {
  echo "demo-run: /dev/sgx_enclave is not present; the demo node runs only on SGX hardware" >&2
  exit 1
}
for f in contract-deploy.json \
         contract-deploy contract-calls demo-oauth demo-collateral e2e-appclient demo-client.html node-runtime.tar \
         contract-address.txt contracts/package.json \
         contracts/package-lock.json contracts/hardhat.config.js \
         start-node.sh update-kernel.sh .env; do
  [ -f "$PKG/$f" ] || { echo "demo-run: the package is missing $f; unpack a complete demo package (see docker/demo-pack.sh)" >&2; exit 1; }
done
mkdir -p "$WORK"

EXPECTED_ADDR=$(cat "$PKG/contract-address.txt")
# The address is validated before anything uses it: the page
# rendering below substitutes it into the page and then greps
# the rendered page for the same value, so an empty or
# malformed address would make the substitution and the
# check agree on the same wrong value and pass vacuously.
printf '%s' "$EXPECTED_ADDR" | grep -Eq '^0x[0-9a-fA-F]{40}$' || {
  echo "demo-run: contract-address.txt does not carry a contract address (read \"$EXPECTED_ADDR\"); the pack stage records the registry address there" >&2
  exit 1
}
# The image and payload files are named after the package's
# designated main program, read from the packed .env.
PROGRAM=$(grep '^PROGRAM=' "$PKG/.env" 2>/dev/null | tail -1 | cut -d= -f2-)
[ -n "$PROGRAM" ] || { echo "demo-run: the package's .env carries no PROGRAM; the pack stage writes the deployment's designated main program there" >&2; exit 1; }
for f in "$PROGRAM.tar" "$PROGRAM.tar.sha256" "payload/$PROGRAM"; do
  [ -f "$PKG/$f" ] || { echo "demo-run: the package is missing $f; unpack a complete demo package (see docker/demo-pack.sh)" >&2; exit 1; }
done

chain_id_now() {
  curl -s -m 3 -X POST -H 'content-type: application/json' \
    --data '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' \
    "$RPC_HOST/" 2>/dev/null || true
}

# --- the chain (resident Hardhat contract RPC) --------------------
# The chain, OAuth and page containers run on the node
# runtime image; the package carries it, so the run never
# depends on a registry being reachable from the demo machine.
if ! docker image inspect node:24-bookworm-slim >/dev/null 2>&1; then
  echo "demo-run: loading the runtime image from the package"
  docker load -i "$PKG/node-runtime.tar" >/dev/null
fi
docker network inspect ratls-net >/dev/null 2>&1 || docker network create ratls-net >/dev/null
if docker ps --format '{{.Names}}' | grep -qx "$CHAIN_CONTAINER"; then
  HOST_PORT=$(docker port "$CHAIN_CONTAINER" 8545 | sed -n 's/.*:\([0-9][0-9]*\)$/\1/p' | head -n 1)
  RPC_HOST="http://127.0.0.1:$HOST_PORT"
  echo "demo-run: the chain container is already running (host port $HOST_PORT)"
else
  docker rm -f "$CHAIN_CONTAINER" >/dev/null 2>&1 || true
  HOST_PORT=8545
  if [ -n "$(chain_id_now)" ]; then
    HOST_PORT=18545
    echo "demo-run: port 8545 is taken by another service; the chain publishes $HOST_PORT on the host instead"
  fi
  RPC_HOST="http://127.0.0.1:$HOST_PORT"
  echo "demo-run: starting the resident Hardhat chain"
  docker volume create ratls-demo-node-modules >/dev/null
  docker run -d --name "$CHAIN_CONTAINER" --network ratls-net \
    --restart unless-stopped \
    -p "$HOST_PORT:8545" \
    -v "$PKG/contracts:/contracts" \
    -v ratls-demo-node-modules:/contracts/node_modules \
    -w /contracts "$NODE_IMAGE" \
    sh -c "npm install --no-audit --no-fund && npx hardhat node --hostname 0.0.0.0 --port 8545" >/dev/null
fi
waited=0
while :; do
  case "$(chain_id_now)" in
    *'"result":"0x7a69"'*) break ;;
    *'"result":"0x'*)
      echo "demo-run: the chain at $RPC_HOST does not answer with chain id $CHAIN_ID" >&2
      exit 1
      ;;
  esac
  if [ "$waited" -ge 600 ]; then
    echo "demo-run: the chain did not come up within 600 seconds; its last log lines:" >&2
    docker logs --tail 20 "$CHAIN_CONTAINER" >&2 || true
    exit 1
  fi
  sleep 5; waited=$((waited + 5))
  if [ $((waited % 60)) -eq 0 ]; then
    echo "demo-run: waiting for the chain (${waited}s)"
  fi
done
echo "demo-run: chain is up at $RPC_HOST (chain id $CHAIN_ID)"

# The node's RPC endpoint is the chain container's name on the
# node network; prove that address answers from inside that
# network before anything depends on it.
if docker run --rm --network ratls-net "$NODE_IMAGE" node -e '
  fetch("http://ratls-demo-chain:8545", {method: "POST", headers: {"content-type": "application/json"},
    body: JSON.stringify({jsonrpc: "2.0", id: 1, method: "eth_chainId", params: []})})
    .then(r => r.json()).then(j => { if (j.result !== "0x7a69") { console.error("unexpected chain id", j); process.exit(1); } })
    .catch(e => { console.error(e); process.exit(1); });' >/dev/null 2>&1; then
  echo "demo-run: the chain answers at $RPC_NODE from inside the node network"
else
  echo "demo-run: the chain does not answer at $RPC_NODE from inside the node network" >&2
  exit 1
fi

# --- the key ------------------------------------------------------
# The Hardhat local node's published test account 0 key, the
# same key the pack stage deployed with. Local test material
# only; it is not an operator secret.
if [ ! -f "$WORK/key" ]; then
  printf '%s\n' "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80" > "$WORK/key"
  chmod 600 "$WORK/key"
fi

# --- the registry ---------------------------------------------------
CODE=$(curl -s -m 5 -X POST -H 'content-type: application/json' \
  --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getCode\",\"params\":[\"$EXPECTED_ADDR\",\"latest\"]}" \
  "$RPC_HOST/" | sed -n 's/.*"result":"\(0x[0-9a-fA-F]*\)".*/\1/p')
if [ -n "$CODE" ] && [ "$CODE" != "0x" ]; then
  echo "demo-run: the registry is already deployed at $EXPECTED_ADDR on this chain; the deployment is in its history, skipping it"
else
  printf 'REGISTRY_RPC=%s\nCHAIN_ID=%s\nCONTRACT_ADDR=\n' "$RPC_HOST" "$CHAIN_ID" > "$WORK/deploy.env"
  echo "demo-run: deploying the registry contract to the local chain"
  "$PKG/contract-deploy" deploy \
    --rpc "$RPC_HOST" --chain-id "$CHAIN_ID" \
    --payload "$PKG/contract-deploy.json" \
    --key-file "$WORK/key" --env-file "$WORK/deploy.env"
  DEPLOYED_ADDR=$(sed -n 's|^CONTRACT_ADDR=||p' "$WORK/deploy.env" | head -n 1)
  [ "$DEPLOYED_ADDR" = "$EXPECTED_ADDR" ] || {
    echo "demo-run: the registry deployed at $DEPLOYED_ADDR, not at the $EXPECTED_ADDR the pack stage recorded; the pack stage and this chain disagree (the deployment must be the key's first transaction on a fresh chain)" >&2
    exit 1
  }
  echo "demo-run: registry deployed at $DEPLOYED_ADDR"
fi

# --- the demo's OAuth server ---------------------------------------
if docker ps --format '{{.Names}}' | grep -qx "$OAUTH_CONTAINER"; then
  echo "demo-run: the OAuth server container is already running"
else
  docker rm -f "$OAUTH_CONTAINER" >/dev/null 2>&1 || true
  docker run -d --name "$OAUTH_CONTAINER" --network ratls-net \
    --restart unless-stopped \
    -p "$ISSUER_PORT:$ISSUER_INNER_PORT" \
    -v "$PKG/demo-oauth:/demo-oauth:ro" \
    -e DEMO_OAUTH_DISPLAY_ADDRESS="http://$PUBLIC_HOST:$ISSUER_PORT" \
    "$NODE_IMAGE" /demo-oauth "0.0.0.0:$ISSUER_INNER_PORT" "http://$PUBLIC_HOST:$ISSUER_PORT" "$CLIENT_ID" >/dev/null
  echo "demo-run: started the demo OAuth server"
fi
waited=0
while :; do
  if curl -s -m 3 -o /dev/null "http://127.0.0.1:$ISSUER_PORT/jwks.json"; then
    break
  fi
  if [ "$waited" -ge 60 ]; then
    echo "demo-run: the OAuth server did not come up within 60 seconds; its last log lines:" >&2
    docker logs --tail 20 "$OAUTH_CONTAINER" >&2 || true
    exit 1
  fi
  sleep 2; waited=$((waited + 2))
done
echo "demo-run: OAuth server is up at http://127.0.0.1:$ISSUER_PORT"
# The issuer the packed configuration renders into the
# node's manifest and the issuer this server stamps into
# its tokens are one value: the public address. Prove they
# agree before going on: a token whose iss is anything else
# means the pack was made for a different --public-host than
# this run. The
# /token endpoint answers the bare JWT as text/plain, the
# shape its app clients consume (the reference app client
# takes the response body itself as the token), so the iss
# is read out of the token's own payload segment.
TOKEN_JWT=$(curl -s -m 5 "http://127.0.0.1:$ISSUER_PORT/token?nonce=demo-run-check")
TOKEN_ISS=$(printf '%s' "$TOKEN_JWT" | docker run --rm -i "$NODE_IMAGE" node -e '
  let d = "";
  process.stdin.on("data", c => d += c).on("end", () => {
    try {
      const t = d.trim().split(".")[1];
      const claims = JSON.parse(Buffer.from(t, "base64url").toString());
      console.log(claims.iss || "");
    } catch (e) { console.log(""); }
  });')
if [ "$TOKEN_ISS" != "http://$PUBLIC_HOST:$ISSUER_PORT" ]; then
  echo "demo-run: the OAuth server issues tokens with iss \"$TOKEN_ISS\", not the \"http://$PUBLIC_HOST:$ISSUER_PORT\" this run deploys; the pack stage must be run with the same --public-host as this run (the issuer is rendered into the signed manifest from the packed configuration)" >&2
  exit 1
fi
echo "demo-run: OAuth tokens carry iss $TOKEN_ISS"

# --- the demo's collateral service ----------------------------------
if docker ps --format '{{.Names}}' | grep -qx "$COLLATERAL_CONTAINER"; then
  echo "demo-run: the collateral service container is already running"
else
  docker rm -f "$COLLATERAL_CONTAINER" >/dev/null 2>&1 || true
  [ -f /etc/ssl/certs/ca-certificates.crt ] || {
    echo "demo-run: the collateral service needs the host's TLS root bundle at /etc/ssl/certs/ca-certificates.crt to verify the Intel endpoint" >&2
    exit 1
  }
  docker run -d --name "$COLLATERAL_CONTAINER" --network ratls-net \
    --restart unless-stopped \
    -p "$COLLATERAL_PORT:8091" \
    -v /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro \
    -v "$PKG/demo-collateral:/demo-collateral:ro" \
    --entrypoint /demo-collateral \
    "$NODE_IMAGE" "0.0.0.0:8091" >/dev/null
  echo "demo-run: started the collateral service"
fi
waited=0
while :; do
  code=$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$COLLATERAL_PORT/sgx/certification/v4/pckcrl?ca=processor" || true)
  if [ -n "$code" ] && [ "$code" != "000" ]; then
    break
  fi
  if [ "$waited" -ge 60 ]; then
    echo "demo-run: the collateral service did not answer within 60 seconds; its last log lines:" >&2
    docker logs --tail 20 "$COLLATERAL_CONTAINER" >&2 || true
    exit 1
  fi
  sleep 2; waited=$((waited + 2))
done
echo "demo-run: collateral service is up at http://127.0.0.1:$COLLATERAL_PORT (proxying $PCS_URL with browser CORS headers)"

# --- the node -------------------------------------------------------
docker rm -f "$NODE_NAME" >/dev/null 2>&1 || true
echo "demo-run: starting the SGX node $RAFT_ADV from the package's shell image and payload"
nohup "$PKG/start-node.sh" \
  --raft-adv "$RAFT_ADV" \
  --data-dir "$WORK/node-data" \
  --ca-dir "$WORK/node-ca" \
  --cache-dir "$WORK/node-cache" \
  --port "$GATEWAY_PORT" --name "$NODE_NAME" \
  --payload-dir "$PKG/payload" \
  --key-file "$WORK/enclave-key.pem" \
  --state-dir "$WORK/state" \
  > "$WORK/node.log" 2>&1 &

waited=0
seen=0
while :; do
  # The start script stops at the kernel step when that
  # step has installed the fixed kernel: no container ever
  # appears in that case, so the wait below would burn its
  # full budget on a run that has already ended. Surface
  # the step's reboot demand at once instead.
  if grep -q "KERNEL_STEP_RESULT=installed-reboot-required" "$WORK/node.log" 2>/dev/null; then
    echo "demo-run: the node's kernel step installed the fixed kernel and stopped for a reboot; the demand it printed:" >&2
    grep -A 20 "KERNEL REPLACED" "$WORK/node.log" >&2 || tail -n 30 "$WORK/node.log" >&2 || true
    echo "demo-run: reboot this machine, then run the same command again: bash demo-run.sh --public-host $PUBLIC_HOST" >&2
    exit 1
  fi
  if docker logs "$NODE_NAME" 2>&1 | grep -q "serving app clients"; then
    break
  fi
  # The container counts as stopped only once it has been seen
  # running and is then gone: before its first appearance the
  # start script is still loading the image, which is not a
  # stop.
  if docker ps --format '{{.Names}}' | grep -qx "$NODE_NAME"; then
    seen=1
  elif [ "$seen" -eq 1 ]; then
    echo "demo-run: the node container stopped before serving; its log tail:" >&2
    docker logs --tail 30 "$NODE_NAME" >&2 || true
    tail -n 30 "$WORK/node.log" >&2 || true
    exit 1
  fi
  if [ "$waited" -ge 600 ]; then
    echo "demo-run: the node did not serve within 600 seconds; its log tail:" >&2
    docker logs --tail 30 "$NODE_NAME" >&2 || true
    tail -n 30 "$WORK/node.log" >&2 || true
    exit 1
  fi
  sleep 5; waited=$((waited + 5))
done
echo "demo-run: node is serving app clients on port $GATEWAY_PORT"

# --- the setup calls (the measurement exists only now) --------------
MEASUREMENT=$(cat "$WORK/state/measurement" 2>/dev/null | tr -d ' \t\r\n')
[ -n "$MEASUREMENT" ] || { echo "demo-run: the node's framework state carries no measurement at $WORK/state/measurement; the instance did not prepare (see $WORK/node.log)" >&2; exit 1; }
echo "demo-run: the instance prepared measurement $MEASUREMENT"
if [ -f "$WORK/calls-applied" ] && [ "$(cat "$WORK/calls-applied")" = "$MEASUREMENT" ]; then
  echo "demo-run: the setup calls for this measurement are already applied on this chain; skipping them"
else
  printf '{"%s": "%s"}\n' "$PROGRAM" "$MEASUREMENT" > "$WORK/measurements.json"
  set -a
  # shellcheck disable=SC1091
  . "$PKG/.env"
  set +a
  "$PKG/contract-calls" calls \
    --contract-addr "$EXPECTED_ADDR" --chain-id "$CHAIN_ID" \
    --measurements "$WORK/measurements.json" \
    --rpc "$RPC_NODE" --nodes "$NODES" \
    --tcb-policy "${TCB_POLICY:-}" --ntp-servers "${NTP_SERVERS:-}" \
    --collateral-url "${COLLATERAL_URL:-}" \
    --oidc-signing-alg "${OIDC_SIGNING_ALG:-}" \
    --ca-bundle-url "${CA_BUNDLE_URL:-}" --ca-bundle-hash "${CA_BUNDLE_HASH:-}" \
    > "$WORK/contract-calls.json"
  echo "demo-run: applying the setup calls (measurement and configuration)"
  "$PKG/contract-deploy" apply \
    --rpc "$RPC_HOST" --chain-id "$CHAIN_ID" \
    --calls "$WORK/contract-calls.json" \
    --key-file "$WORK/key"
  printf '%s\n' "$MEASUREMENT" > "$WORK/calls-applied"
fi

COLLATERAL_URL="http://$PUBLIC_HOST:$COLLATERAL_PORT/sgx/certification/v4/"

# --- the demo page --------------------------------------------------
# The served page is rendered from the package page with this
# deployment's values: the gateway and the OAuth server at the
# public host, the chain RPC and the registry contract address
# (which the page reads live in its contract step), the
# collateral at the Intel PCS endpoint, no
# extra trusted root (on hardware the quote chain anchors at
# the Intel SGX Root CA), and the TCB policy preset to accept
# the cloud baseline status ConfigurationAndSWHardeningNeeded:
# the verifier treats that combined status as needing both
# its configuration and its software-hardening allowance, so
# the preset checks both boxes (the node's own default
# policy accepts the same status).
# Every substitution is verified before the page is served.
mkdir -p "$WORK/web"
cp "$PKG/demo-client.html" "$WORK/web/demo-client.html"
sed -i \
  -e "s|\(id=\"gw\" value=\"\)[^\"]*\"|\1http://$PUBLIC_HOST:$GATEWAY_PORT\"|" \
  -e "s|\(id=\"rpc\" value=\"\)[^\"]*\"|\1http://$PUBLIC_HOST:$HOST_PORT\"|" \
  -e "s|\(id=\"contract\" value=\"\)[^\"]*\"|\1$EXPECTED_ADDR\"|" \
  -e "s|\(id=\"collateral\" value=\"\)[^\"]*\"|\1$COLLATERAL_URL\"|" \
  -e "s|\(id=\"issuerbase\" value=\"\)[^\"]*\"|\1http://$PUBLIC_HOST:$ISSUER_PORT\"|" \
  -e "s|issuerBase: 'http://127.0.0.1:$ISSUER_PORT'|issuerBase: 'http://$PUBLIC_HOST:$ISSUER_PORT'|" \
  -e "s|<input type=\"checkbox\" id=\"pol-config\">|<input type=\"checkbox\" id=\"pol-config\" checked>|" \
  -e "s|<input type=\"checkbox\" id=\"pol-swhardening\">|<input type=\"checkbox\" id=\"pol-swhardening\" checked>|" \
  "$WORK/web/demo-client.html"
awk '
  /<textarea id="rootpem"/ {
    print "<textarea id=\"rootpem\" spellcheck=\"false\"></textarea>";
    if ($0 !~ /<\/textarea>/) skip = 1;
    next;
  }
  skip && /<\/textarea>/ { skip = 0; next; }
  skip { next; }
  { print; }
' "$WORK/web/demo-client.html" > "$WORK/web/demo-client.html.tmp"
mv "$WORK/web/demo-client.html.tmp" "$WORK/web/demo-client.html"
grep -q "id=\"gw\" value=\"http://$PUBLIC_HOST:$GATEWAY_PORT\"" "$WORK/web/demo-client.html" \
  || { echo "demo-run: the rendered page does not carry the gateway value" >&2; exit 1; }
grep -q "id=\"rpc\" value=\"http://$PUBLIC_HOST:$HOST_PORT\"" "$WORK/web/demo-client.html" \
  || { echo "demo-run: the rendered page does not carry the contract RPC value" >&2; exit 1; }
grep -q "id=\"contract\" value=\"$EXPECTED_ADDR\"" "$WORK/web/demo-client.html" \
  || { echo "demo-run: the rendered page does not carry the contract address" >&2; exit 1; }
grep -q "id=\"collateral\" value=\"$COLLATERAL_URL\"" "$WORK/web/demo-client.html" \
  || { echo "demo-run: the rendered page does not carry the collateral value" >&2; exit 1; }
grep -q "id=\"issuerbase\" value=\"http://$PUBLIC_HOST:$ISSUER_PORT\"" "$WORK/web/demo-client.html" \
  || { echo "demo-run: the rendered page does not carry the issuer value" >&2; exit 1; }
grep -q "issuerBase: 'http://$PUBLIC_HOST:$ISSUER_PORT'" "$WORK/web/demo-client.html" \
  || { echo "demo-run: the rendered page does not carry the provider issuer value" >&2; exit 1; }
if grep -q '127\.0\.0\.1' "$WORK/web/demo-client.html"; then
  echo "demo-run: the rendered page still carries a loopback address; a browser on another machine could not use it" >&2
  exit 1
fi
grep -q 'id="pol-config" checked' "$WORK/web/demo-client.html" \
  || { echo "demo-run: the rendered page does not carry the TCB policy preset" >&2; exit 1; }
grep -q 'id="pol-swhardening" checked' "$WORK/web/demo-client.html" \
  || { echo "demo-run: the rendered page does not carry the TCB policy preset (software hardening)" >&2; exit 1; }
grep -A1 '<textarea id="rootpem"' "$WORK/web/demo-client.html" | grep -q 'BEGIN CERTIFICATE' \
  && { echo "demo-run: the rendered page still carries an extra trusted root" >&2; exit 1; }

cat > "$WORK/page-server.js" <<'EOF'
// Serves the rendered demo page directory on the page port.
const http = require('http');
const fs = require('fs');
const path = require('path');
http.createServer((req, res) => {
  const name = req.url.split('?')[0].replace(/^\/+/, '') || 'demo-client.html';
  const file = path.join('/web', path.basename(name));
  fs.readFile(file, (err, data) => {
    if (err) {
      res.statusCode = 404;
      res.end('not found');
      return;
    }
    res.setHeader('content-type', 'text/html; charset=utf-8');
    res.end(data);
  });
}).listen(13088, '0.0.0.0');
EOF
docker rm -f "$PAGE_CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$PAGE_CONTAINER" --network ratls-net \
  --restart unless-stopped \
  -p "$PAGE_PORT:13088" \
  -v "$WORK/web:/web:ro" \
  -v "$WORK/page-server.js:/server.js:ro" \
  "$NODE_IMAGE" node /server.js >/dev/null
waited=0
while :; do
  if curl -s -m 3 -o /dev/null "http://127.0.0.1:$PAGE_PORT/demo-client.html"; then
    break
  fi
  if [ "$waited" -ge 60 ]; then
    echo "demo-run: the demo page did not come up within 60 seconds; its last log lines:" >&2
    docker logs --tail 20 "$PAGE_CONTAINER" >&2 || true
    exit 1
  fi
  sleep 2; waited=$((waited + 2))
done

cat <<EOF
demo-run: the SGX hardware demo is serving.

  node        $RAFT_ADV, container $NODE_NAME (real SGX, shell image with the payload prepared in the instance)
  measurement $MEASUREMENT
  gateway     http://$PUBLIC_HOST:$GATEWAY_PORT
  page        http://$PUBLIC_HOST:$PAGE_PORT/demo-client.html
  OAuth       http://$PUBLIC_HOST:$ISSUER_PORT (the demo's own OAuth server, container $OAUTH_CONTAINER; authorization page at /authorize)
  collateral  $COLLATERAL_URL (the demo collateral service, proxying Intel PCS with browser CORS headers)
  contract    $EXPECTED_ADDR on this machine's Hardhat chain (id $CHAIN_ID, container $CHAIN_CONTAINER)
  node log    $WORK/node.log (and: docker logs $NODE_NAME)
  chain log   docker logs $CHAIN_CONTAINER
  work dir    $WORK

Stop everything with:
  docker rm -f $NODE_NAME $PAGE_CONTAINER $OAUTH_CONTAINER $COLLATERAL_CONTAINER $CHAIN_CONTAINER
EOF
