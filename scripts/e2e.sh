#!/usr/bin/env bash
# Go module downloads go through a fast proxy (the same
# GOPROXY the image build sets in docker/Dockerfile).
export GOPROXY=https://goproxy.cn,direct
# Local end-to-end run of two combined nodes (each one rqlited
# plus its ratls-host gateway), without Gramine or SGX hardware.
# Exercises: software-quote RA-TLS between the nodes (WSS),
# OAuth + X25519MLKEM768 hybrid session establishment at a
# node's gateway (token bound to the client's combined key,
# the /auth response's bare quote verified by the client
# against the one node measurement list), the gateway reaching
# its own database over the node's internal Unix socket, session
# storage in the database, plaintext forwarding over a Unix
# socket to the example business library, and storage of
# business data through the framework SQL interface.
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
go build -o "$W/ratls-host" ./cmd/ratls-host
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/e2e-jwks" ./tools/e2e-jwks
go build -o "$W/e2e-appclient" ./tools/e2e-appclient
go build -o "$W/e2e-dbclient" ./tools/e2e-dbclient
go build -o "$W/proof-bundle" ./tools/proof-bundle

# The business library is built in the form the plugin
# mechanism configuration names (RATLS_HOST_PLUGIN_MECHANISM,
# default capi): the same declaration the gateways below are
# started with, so how the library is produced and how the
# host loads it cannot disagree. The Go plugin form is
# compiled from the independent plugin project directory
# RATLS_HOST_PLUGIN_SOURCE names, with this script's Go
# toolchain, the one that also builds the host: a Go plugin is
# admitted only by a host built with the same toolchain
# against the same contract source.
PLUGIN_MECHANISM="${RATLS_HOST_PLUGIN_MECHANISM:-capi}"
case "$PLUGIN_MECHANISM" in
  capi)
    (cd examples/business-plugin-go && go build -buildmode=c-shared -o "$W/business.so" ./cmd/capi)
    ;;
  goplugin)
    if [ -z "${RATLS_HOST_PLUGIN_SOURCE:-}" ]; then
      echo "RATLS_HOST_PLUGIN_MECHANISM=goplugin requires RATLS_HOST_PLUGIN_SOURCE to name the plugin source directory" >&2
      exit 1
    fi
    (cd "$RATLS_HOST_PLUGIN_SOURCE" && go build -buildmode=plugin -o "$W/business.so" .)
    ;;
  *)
    echo "unknown RATLS_HOST_PLUGIN_MECHANISM \"$PLUGIN_MECHANISM\" (accepted values: capi, goplugin)" >&2
    exit 1
    ;;
esac

"$W/ratls-softauth" -out "$W/auth" -measurements "$M" -names node

# The proof bundle (Segment 55), a finalize in miniature: a
# bundle signing key is generated, the software node file is
# stamped with its signer hash (the software authority's
# quotes carry the file's MRSIGNER verbatim, so the client
# chain closes exactly as it will against a hardware quote),
# and a bundle for the run's one measurement is generated
# over the packaged business library. The gateways below are
# started with the bundle file and the core hash its manifest
# would bind, and the app client verifies the bundle it is
# served against the pinned published spec.
openssl genrsa -3 -out "$W/bundle-key.pem" 3072 2>/dev/null
BUNDLE_MRSIGNER=$("$W/proof-bundle" mrsigner --signer-key "$W/bundle-key.pem")
python3 - "$W/auth/node-node.json" "$BUNDLE_MRSIGNER" <<'PYEOF'
import json, sys
path, mr = sys.argv[1], sys.argv[2]
doc = json.load(open(path))
doc["mrsigner"] = list(bytes.fromhex(mr))
json.dump(doc, open(path, "w"))
PYEOF
COREHASH=$("$W/proof-bundle" corehash \
  --spec docs/proof-spec.json \
  --artifact "$W/business.so" --form first --mechanism "$PLUGIN_MECHANISM" \
  --framework-commit e2e --signer-key "$W/bundle-key.pem")
"$W/proof-bundle" sign \
  --spec docs/proof-spec.json \
  --artifact "$W/business.so" --form first --mechanism "$PLUGIN_MECHANISM" \
  --framework-commit e2e --signer-key "$W/bundle-key.pem" \
  --measurement "$M" --out "$W/proof-bundle.json"
EMPTY_LIST_HASH=$(python3 -c "import hashlib; print(hashlib.sha256(b'[]').hexdigest())")

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18091 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18091"
sleep 0.5
cat > "$W/registry.json" <<EOF
{"nodeMeasurements": ["$M"]}
EOF

# Node 1's database with RA-TLS.
"$W/rqlited" -node-id db1 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata" > "$W/rqlited.log" 2>&1 &
for i in $(seq 1 50); do
  grep -q "service listening on" "$W/rqlited.log" && break || sleep 0.4
done
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "node1 database: RA-TLS enabled"

# Node 2's database joining over WSS (Raft + cluster channels).
"$W/rqlited" -node-id db2 -raft-addr localhost:4102 \
  -join localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata2" > "$W/rqlited2.log" 2>&1 &
for i in $(seq 1 75); do
  grep -q "successfully joined cluster" "$W/rqlited2.log" && break || sleep 0.4
done
grep -q "successfully joined cluster" "$W/rqlited2.log" && echo "node2 database: joined cluster over WSS"

# Fake Google JWKS + token minter. The app client fetches its own
# KEM-bound token from the minter's /token endpoint at run time.
"$W/e2e-jwks" 127.0.0.1:18080 test-client-id user-123 > "$W/jwks.out" 2>"$W/jwks.log" &
sleep 1

start_host() { # $1 = port, $2 = db data dir, $3 = log
  RATLS_HOST_PORT="$1" \
  RATLS_HOST_PLUGIN="$W/business.so" \
  RATLS_HOST_PLUGIN_MECHANISM="$PLUGIN_MECHANISM" \
  RATLS_HOST_PLUGINS_ALLOWED="$W/business.so" \
  RATLS_HOST_DB_SOCKET="$2/db.sock" \
  RATLS_SOFT_NODE_FILE="$W/auth/node-node.json" \
  RATLS_REGISTRY_FILE="$W/registry.json" \
  RATLS_HOST_PROOF_BUNDLE="$W/proof-bundle.json" \
  RATLS_PROOF_BUNDLE_SHA256="$COREHASH" \
  RATLS_GOOGLE_CLIENT_IDS=test-client-id \
  RATLS_GOOGLE_JWKS_URL="http://127.0.0.1:18080/jwks.json" \
  "$W/ratls-host" > "$3" 2>&1 &
  for i in $(seq 1 75); do
    grep -q "serving app clients" "$3" && break || sleep 0.4
  done
  grep -q "business library" "$3"
}

# Each node's gateway, against its own database only.
start_host 3000 "$W/dbdata" "$W/host.log"
echo "node1 gateway: business library started"
start_host 3100 "$W/dbdata2" "$W/host2.log"
echo "node2 gateway: business library started"

"$W/e2e-appclient" -base http://127.0.0.1:3000 \
  -mint http://127.0.0.1:18080/token \
  -root "$W/auth/root.pem" \
  -expect "$M" \
  -user user-123 \
  -note "hello-from-e2e" \
  -spec docs/proof-spec.json \
  -declass-hash "$EMPTY_LIST_HASH"
echo "proof bundle: /auth carried a bundle the client verified and explained"

# The same data is served through node2's gateway (its database
# was synchronised over RA-TLS): the note written through node1
# is read back, and a second note is written, through node2.
"$W/e2e-appclient" -base http://127.0.0.1:3100 \
  -mint http://127.0.0.1:18080/token \
  -root "$W/auth/root.pem" \
  -expect "$M" \
  -user user-123 \
  -note "hello-from-node2"

# The header carrier: the same flow once more with every GET
# envelope carried in the X-Envelope header and no request body —
# the only form a browser can send a sealed read in. The note
# written through node1 is read back through the header carrier.
"$W/e2e-appclient" -base http://127.0.0.1:3000 \
  -mint http://127.0.0.1:18080/token \
  -root "$W/auth/root.pem" \
  -expect "$M" \
  -user user-123 \
  -note "hello-via-header-envelope" \
  -header-read
echo "header carrier: GET envelopes accepted from the X-Envelope header"

# The database API itself answers on the node's internal Unix
# socket.
"$W/e2e-dbclient" -socket "$W/dbdata/db.sock" query "SELECT 1" > /dev/null
echo "database socket: query answered"

# The collateral documents were actually fetched during the run:
# the serving log records every request the verifiers made.
grep -q "/sgx/certification/v4/tcb" "$W/collateral.log" && echo "collateral: TCB info fetched"
grep -q "/sgx/certification/v4/qe/identity" "$W/collateral.log" && echo "collateral: QE identity fetched"
echo "E2E PASS"
