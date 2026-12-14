#!/usr/bin/env bash
# Go module downloads go through a fast proxy (the same
# GOPROXY the image build sets in docker/Dockerfile).
export GOPROXY=https://goproxy.cn,direct
# OAuth through the production endpoint path: the framework host
# runs with NO JWKS URL overrides, so its verifier fetches the
# providers' real default URLs (https://www.googleapis.com/oauth2
# /v3/certs and https://appleid.apple.com/auth/keys). For the run,
# those two hostnames resolve to a local identity-provider helper
# (tools/e2e-oauth-idp): an augmented copy of /etc/hosts naming
# them at 127.0.0.1 is bind-mounted over /etc/hosts for the run
# and unmounted afterwards, which restores the original file (the
# file itself can sit on a read-only mount, hence the bind mount
# rather than an edit). The helper serves JWKS documents with
# exactly the real endpoints' JSON shape over HTTPS on port 443,
# with a certificate for the real hostnames issued by a local CA;
# the host process trusts that CA through SSL_CERT_FILE, which the
# verifier's default HTTP client honors via the system root pool.
# Proxy variables are stripped from the host process so the fetch
# really resolves locally.
#
# The app flow must succeed for BOTH providers through this path,
# and a token signed by a key that is not published at the
# hijacked endpoints must be rejected with 401 for both.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/workspace/envs/go/bin:$PATH"

W=$(mktemp -d "$HOME/workspace/.e2e-oauth-dns.XXXXXX")
echo "workdir: $W"
HOSTS_MOUNTED=0
cleanup() {
  if [ "$HOSTS_MOUNTED" = 1 ]; then umount /etc/hosts 2>/dev/null || true; fi
  kill $(jobs -p) 2>/dev/null || true
  wait 2>/dev/null || true
}
trap cleanup EXIT

M=0x1111111111111111111111111111111111111111111111111111111111111111
GOOGLE_AUD=dns-google-client-id
APPLE_AUD=dns-apple-client-id

go build -o "$W/rqlited" ./cmd/rqlited
go build -o "$W/ratls-host" ./cmd/ratls-host
go build -o "$W/ratls-softauth" ./cmd/ratls-softauth
go build -o "$W/e2e-oauth-idp" ./tools/e2e-oauth-idp
go build -o "$W/e2e-appclient" ./tools/e2e-appclient
(cd examples/business-plugin-go && go build -buildmode=c-shared -o "$W/business.so" ./cmd/capi)

"$W/ratls-softauth" -out "$W/auth" -measurements "$M" -names node

# The authority's constructed collateral documents are served at
# the collateral URL every process in this run is configured with,
# so collateral is fetched and evaluated throughout the run.
python3 scripts/collateral-server.py "$W/auth/collateral" 18098 "$W/collateral.log" &
export RATLS_COLLATERAL_URL="http://127.0.0.1:18098"
sleep 0.5
cat > "$W/registry.json" <<EOF
{"nodeMeasurements": ["$M"]}
EOF

# Local CA and the identity provider's server certificate, valid
# for both real provider hostnames.
openssl req -x509 -newkey rsa:2048 -keyout "$W/ca-key.pem" -out "$W/ca.pem" \
  -days 2 -nodes -subj "/CN=e2e-oauth-test-ca" > /dev/null 2>&1
printf 'subjectAltName=DNS:www.googleapis.com,DNS:appleid.apple.com\n' > "$W/san.cnf"
openssl req -newkey rsa:2048 -keyout "$W/idp-key.pem" -out "$W/idp.csr" \
  -nodes -subj "/CN=www.googleapis.com" > /dev/null 2>&1
openssl x509 -req -in "$W/idp.csr" -CA "$W/ca.pem" -CAkey "$W/ca-key.pem" \
  -CAcreateserial -out "$W/idp-cert.pem" -days 2 -extfile "$W/san.cnf" > /dev/null 2>&1
echo "idp tls: local CA and server certificate generated"

# Hijack the two provider hostnames for the duration of the run.
cp /etc/hosts "$W/hosts"
printf '127.0.0.1 www.googleapis.com appleid.apple.com\n' >> "$W/hosts"
mount --bind "$W/hosts" /etc/hosts
HOSTS_MOUNTED=1
getent hosts www.googleapis.com | grep -q '^127\.0\.0\.1'
getent hosts appleid.apple.com | grep -q '^127\.0\.0\.1'
echo "dns: provider hostnames resolve to 127.0.0.1"

# The identity provider: real-shaped JWKS over HTTPS on 443, token
# minting for the harness on a plain local port.
"$W/e2e-oauth-idp" -cert "$W/idp-cert.pem" -key "$W/idp-key.pem" \
  -google-aud "$GOOGLE_AUD" -apple-aud "$APPLE_AUD" -user user-123 \
  > "$W/idp.log" 2>&1 &
sleep 1
grep -q "e2e-oauth-idp" "$W/idp.log"

# The node's database with RA-TLS.
"$W/rqlited" -node-id db1 -raft-addr localhost:4002 \
  -ratls -ratls-soft-node-file "$W/auth/node-node.json" \
  -ratls-registry-file "$W/registry.json" \
  "$W/dbdata" > "$W/rqlited.log" 2>&1 &
for i in $(seq 1 50); do
  grep -q "service listening on" "$W/rqlited.log" && break || sleep 0.4
done
grep -q "RA-TLS enabled" "$W/rqlited.log" && echo "node database: RA-TLS enabled"

# The node's gateway: production OAuth configuration. Both client id
# sets are configured, NO JWKS URL overrides are set (the verifier
# uses its default provider URLs), the local CA is trusted through
# SSL_CERT_FILE, and proxy variables are removed so the JWKS fetch
# resolves through the hijacked names.
env -u http_proxy -u https_proxy -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u all_proxy \
RATLS_HOST_PORT=3000 \
RATLS_HOST_PLUGIN="$W/business.so" \
RATLS_HOST_PLUGINS_ALLOWED="$W/business.so" \
RATLS_HOST_DB_SOCKET="$W/dbdata/db.sock" \
RATLS_SOFT_NODE_FILE="$W/auth/node-node.json" \
RATLS_REGISTRY_FILE="$W/registry.json" \
RATLS_GOOGLE_CLIENT_IDS="$GOOGLE_AUD" \
RATLS_APPLE_CLIENT_IDS="$APPLE_AUD" \
SSL_CERT_FILE="$W/ca.pem" \
"$W/ratls-host" > "$W/host.log" 2>&1 &
for i in $(seq 1 75); do
  grep -q "serving app clients" "$W/host.log" && break || sleep 0.4
done
grep -q "business library" "$W/host.log" && echo "gateway: up, production OAuth endpoints, no JWKS overrides"

run_app() {
  # $1 = provider, $2 = mint path, $3 = note text.
  "$W/e2e-appclient" -base http://127.0.0.1:3000 \
    -mint "http://127.0.0.1:18081$2" -provider "$1" \
    -root "$W/auth/root.pem" -expect "$M" -user user-123 -note "$3"
}

# Both providers end to end through the real endpoint path.
run_app google /token/google "hello-google-over-real-jwks-path"
echo "app flow: OK for google through the production JWKS URL"
run_app apple /token/apple "hello-apple-over-real-jwks-path"
echo "app flow: OK for apple through the production JWKS URL"

# Proof the verifier really fetched both documents at the
# hijacked endpoints: the provider helper logged both serves.
grep -q "JWKS google served" "$W/idp.log"
grep -q "JWKS apple served" "$W/idp.log"
echo "jwks: both provider documents were fetched from the hijacked endpoints"

# Negative: tokens signed by an unpublished key are rejected with
# 401 for both providers.
for provider in google apple; do
  if run_app "$provider" "/rogue/$provider" "rogue-note-$provider" > "$W/rogue-$provider.out" 2>&1; then
    echo "ROGUE TOKEN ACCEPTED for $provider"
    cat "$W/rogue-$provider.out"
    exit 1
  fi
  grep -q "401" "$W/rogue-$provider.out" || { echo "rogue $provider rejection was not a 401:"; cat "$W/rogue-$provider.out"; exit 1; }
  echo "rogue token: rejected with 401 for $provider"
done

echo "E2E OAUTH DNS PASS"
