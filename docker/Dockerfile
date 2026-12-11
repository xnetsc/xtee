# Deployment packaging for the RA-TLS database service and the
# trusted framework host (HTTP service). Build from the repository
# root:
#
#   docker build -f docker/Dockerfile --target db   -t ratls-db:latest .
#   docker build -f docker/Dockerfile --target host -t ratls-host:latest .
#
# docker/build.sh builds everything, including the measurement
# artifacts and the deployable contract.

# ---------------------------------------------------------------------------
# Go build: database service, framework host, tools, example business library
# ---------------------------------------------------------------------------
FROM docker.io/library/golang:1.27-bookworm AS go-build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
# modules are vendored into the build context by docker/build.sh
ENV GOPROXY=off GOFLAGS=-mod=vendor
COPY . .
RUN go build -o /out/rqlited ./cmd/rqlited \
 && go build -o /out/ratls-host ./cmd/ratls-host \
 && go build -o /out/ratls-softauth ./cmd/ratls-softauth \
 && go build -buildmode=c-shared -o /out/business.so ./examples/business-plugin
# Collect the business library's resolved dependency libraries.
# The image stages copy the ones named by PLUGIN_DEPS next to the
# business library, where the loader finds them first.
RUN mkdir -p /out/deps \
 && (ldd /out/business.so | grep -o '/[^ ]*' | sort -u | while read -r lib; do cp "$lib" /out/deps/ || true; done || true)

# ---------------------------------------------------------------------------
# Contract build: the deployable MeasurementRegistry artifact (ABI + bytecode)
# ---------------------------------------------------------------------------
# The contract artifact is compiled on the host before the image
# build (docker/build.sh runs `npx hardhat compile`); this stage
# only packages it.
FROM scratch AS contracts-build
COPY contracts/artifacts/contracts/MeasurementRegistry.sol/MeasurementRegistry.json /out/MeasurementRegistry.json

FROM scratch AS contracts-out
COPY --from=contracts-build /out/ /

# ---------------------------------------------------------------------------
# Gramine base (Ubuntu 24.04 + Gramine from the official package repository)
# ---------------------------------------------------------------------------
FROM docker.io/library/ubuntu:24.04 AS gramine-base
COPY docker/.ca/ca-certificates.crt /usr/local/share/ca-certificates/host-egress-ca.crt
RUN apt-get update && apt-get install -y --no-install-recommends curl gnupg ca-certificates lsb-release \
 && update-ca-certificates \
 && curl -fsSLo /usr/share/keyrings/gramine-keyring.gpg "https://packages.gramineproject.io/gramine-keyring-$(lsb_release -sc).gpg" \
 && echo "deb [arch=amd64 signed-by=/usr/share/keyrings/gramine-keyring.gpg] https://packages.gramineproject.io/ $(lsb_release -sc) main" > /etc/apt/sources.list.d/gramine.list \
 && apt-get update && apt-get install -y --no-install-recommends gramine \
 && rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------------------
# Database service image
# ---------------------------------------------------------------------------
FROM gramine-base AS db
ARG CONTRACT_ADDR=0x0000000000000000000000000000000000000001
ARG REGISTRY_RPC=http://127.0.0.1:8545
ARG CHAIN_ID=31337
ARG NODE_ID=db1
ARG HTTP_ADV=ratls-db:4001
ARG RAFT_ADV=ratls-db:4002
ARG TCB_POLICY=
ARG COLLATERAL_URL=
ARG NTP_SERVERS=
ENV CONTRACT_ADDR=$CONTRACT_ADDR REGISTRY_RPC=$REGISTRY_RPC CHAIN_ID=$CHAIN_ID \
    NODE_ID=$NODE_ID HTTP_ADV=$HTTP_ADV RAFT_ADV=$RAFT_ADV \
    TCB_POLICY=$TCB_POLICY COLLATERAL_URL=$COLLATERAL_URL NTP_SERVERS=$NTP_SERVERS
WORKDIR /app
COPY --from=go-build /out/rqlited /app/rqlited
COPY docker/manifests/rqlited.manifest.template /app/rqlited.manifest.template
COPY docker/run-db.sh /app/run.sh
RUN chmod +x /app/run.sh && mkdir -p /data \
 && gramine-manifest \
      -Dnode_id=$NODE_ID -Dhttp_adv=$HTTP_ADV -Draft_adv=$RAFT_ADV \
      -Dregistry_rpc=$REGISTRY_RPC -Dcontract_addr=$CONTRACT_ADDR -Dchain_id=$CHAIN_ID \
      -Dtcb_policy=$TCB_POLICY -Dcollateral_url=$COLLATERAL_URL -Dntp_servers=$NTP_SERVERS \
      -Darch_libdir=/lib/x86_64-linux-gnu \
      /app/rqlited.manifest.template /app/rqlited.manifest
RUN --mount=type=secret,id=enclave_key \
    if [ -f /run/secrets/enclave_key ]; then \
      gramine-sgx-sign --manifest /app/rqlited.manifest --key /run/secrets/enclave_key \
        --output /app/rqlited.manifest.sgx; \
    fi
EXPOSE 4001 4002
ENTRYPOINT ["/app/run.sh"]

# ---------------------------------------------------------------------------
# Framework host (HTTP service) image
# ---------------------------------------------------------------------------
FROM gramine-base AS host
ARG CONTRACT_ADDR=0x0000000000000000000000000000000000000001
ARG REGISTRY_RPC=http://127.0.0.1:8545
ARG CHAIN_ID=31337
ARG DB_ADDRS=ratls-db:4001
ARG GOOGLE_IDS=
ARG APPLE_IDS=
ARG TCB_POLICY=
ARG COLLATERAL_URL=
ARG NTP_SERVERS=
ARG PLUGIN=/app/business.so
ARG PLUGIN_SHA256=
ARG PLUGIN_DEPS=
ENV CONTRACT_ADDR=$CONTRACT_ADDR REGISTRY_RPC=$REGISTRY_RPC CHAIN_ID=$CHAIN_ID \
    DB_ADDRS=$DB_ADDRS GOOGLE_IDS=$GOOGLE_IDS APPLE_IDS=$APPLE_IDS PLUGIN=$PLUGIN \
    TCB_POLICY=$TCB_POLICY COLLATERAL_URL=$COLLATERAL_URL NTP_SERVERS=$NTP_SERVERS
WORKDIR /app
COPY --from=go-build /out/ratls-host /app/ratls-host
COPY --from=go-build /out/business.so /app/business.so
COPY --from=go-build /out/deps /tmp/plugin-deps
COPY docker/manifests/ratls-host.manifest.template /app/ratls-host.manifest.template
COPY docker/run-host.sh /app/run.sh
# When PLUGIN_SHA256 is configured, the library packaged here must
# hash to it; this pins the library between the writing of the
# configuration and this build. After packaging, the library is
# protected by the enclave measurement.
# The dependency libraries named by PLUGIN_DEPS (the ones the
# enclave does not already provide) are copied next to the
# business library and added to the manifest's trusted files;
# dependencies not listed resolve at the enclave's own paths.
RUN chmod +x /app/run.sh \
 && if [ -n "$PLUGIN_SHA256" ]; then \
      actual=$(sha256sum $PLUGIN | awk '{print $1}'); \
      if [ "$actual" != "$PLUGIN_SHA256" ]; then \
        echo "business library hash mismatch: configured PLUGIN_SHA256=$PLUGIN_SHA256, packaged file has $actual" >&2; \
        exit 1; \
      fi; \
    fi \
 && : > /tmp/plugin_trusted.txt \
 && if [ -n "$PLUGIN_DEPS" ]; then \
      for b in $(echo "$PLUGIN_DEPS" | tr ',' ' '); do \
        if [ ! -e "/tmp/plugin-deps/$b" ]; then \
          echo "configured plugin dependency $b was not found among the business library's resolved dependencies; PLUGIN_DEPS may only name libraries the business library actually depends on" >&2; \
          exit 1; \
        fi; \
        cp "/tmp/plugin-deps/$b" "/app/$b"; \
        echo "\"file:/app/$b\"," >> /tmp/plugin_trusted.txt; \
      done; \
    fi \
 && gramine-manifest \
      -Ddb_addrs=$DB_ADDRS -Dregistry_rpc=$REGISTRY_RPC -Dcontract_addr=$CONTRACT_ADDR \
      -Dchain_id=$CHAIN_ID -Dgoogle_ids=$GOOGLE_IDS -Dapple_ids=$APPLE_IDS -Dplugin=$PLUGIN \
      -Dtcb_policy=$TCB_POLICY -Dcollateral_url=$COLLATERAL_URL -Dntp_servers=$NTP_SERVERS \
      -Dplugin_deps=$PLUGIN_DEPS -Dplugin_trusted="$(cat /tmp/plugin_trusted.txt)" \
      -Darch_libdir=/lib/x86_64-linux-gnu \
      /app/ratls-host.manifest.template /app/ratls-host.manifest
RUN --mount=type=secret,id=enclave_key \
    if [ -f /run/secrets/enclave_key ]; then \
      gramine-sgx-sign --manifest /app/ratls-host.manifest --key /run/secrets/enclave_key \
        --output /app/ratls-host.manifest.sgx; \
    fi
EXPOSE 3000
ENTRYPOINT ["/app/run.sh"]

# ---------------------------------------------------------------------------
# Plugin load check. The checker is compiled against this image's
# own libraries, then run in a stage derived from the finished host
# image, so the check executes with the target image's dynamic
# loader and system libraries, never with the build host's. The
# checker repeats the framework host's load sequence for the
# packaged business library set and audits the set's full
# dependency closure against the rendered manifest's trusted
# files. The same stages audit the two framework binaries: the
# DT_NEEDED closure of ratls-host against the host manifest's
# trusted files, and of rqlited against the database manifest's
# trusted files. docker/build.sh builds these targets on every
# run (plain and finalize alike) and the build fails here, with
# the loader's or the audit's specific reason, when the packaged
# set cannot be loaded or any of the three programs pulls in a
# library its manifest does not trust. The checker exists only
# in these stages; the shipped images (the db and host targets
# above) never contain it.
# ---------------------------------------------------------------------------
FROM gramine-base AS loadcheck-build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/*
COPY tools/plugin-loadcheck/main.c /src/main.c
RUN mkdir -p /out && gcc -O2 -Wall -Wextra -o /out/plugin-loadcheck /src/main.c -ldl

FROM host AS host-loadcheck
ARG PLUGIN=/app/business.so
ARG PLUGIN_DEPS=
COPY --from=loadcheck-build /out/plugin-loadcheck /usr/local/bin/plugin-loadcheck
RUN set -- $(printf '%s' "$PLUGIN_DEPS" | tr ',' ' '); \
    /usr/local/bin/plugin-loadcheck --manifest /app/ratls-host.manifest "$PLUGIN" "$@"
RUN /usr/local/bin/plugin-loadcheck --manifest /app/ratls-host.manifest --audit-only /app/ratls-host

FROM db AS db-loadcheck
COPY --from=loadcheck-build /out/plugin-loadcheck /usr/local/bin/plugin-loadcheck
RUN /usr/local/bin/plugin-loadcheck --manifest /app/rqlited.manifest --audit-only /app/rqlited

# ---------------------------------------------------------------------------
# Artifacts: signed SGX manifests and measurements for both services,
# plus the deployable contract. Extracted by docker/build.sh.
# ---------------------------------------------------------------------------
FROM gramine-base AS artifacts-build
ARG CONTRACT_ADDR=0x0000000000000000000000000000000000000001
ARG REGISTRY_RPC=http://127.0.0.1:8545
ARG CHAIN_ID=31337
ARG NODE_ID=db1
ARG HTTP_ADV=ratls-db:4001
ARG RAFT_ADV=ratls-db:4002
ARG DB_ADDRS=ratls-db:4001
ARG GOOGLE_IDS=
ARG APPLE_IDS=
ARG TCB_POLICY=
ARG COLLATERAL_URL=
ARG NTP_SERVERS=
ARG PLUGIN=/app/business.so
ARG PLUGIN_SHA256=
ARG PLUGIN_DEPS=
WORKDIR /work
COPY --from=go-build /out/rqlited /work/db/rqlited
COPY --from=go-build /out/ratls-host /work/host/ratls-host
COPY --from=go-build /out/business.so /work/host/business.so
# The manifest templates name the binaries by their runtime paths
# under /app (see sgx.trusted_files in the templates), so the same
# files must also exist at those paths in this stage, or
# gramine-manifest cannot hash them when expanding trusted files.
COPY --from=go-build /out/rqlited /app/rqlited
COPY --from=go-build /out/ratls-host /app/ratls-host
COPY --from=go-build /out/business.so /app/business.so
COPY --from=go-build /out/deps /work/host-deps
COPY docker/manifests/ /work/manifests/
COPY docker/measure.py /work/measure.py
COPY --from=contracts-build /out/MeasurementRegistry.json /work/out/MeasurementRegistry.json
RUN --mount=type=secret,id=enclave_key mkdir -p /work/out \
 && cp /run/secrets/enclave_key /work/enclave-key.pem \
 && cd /work/db \
 && gramine-manifest \
      -Dnode_id=$NODE_ID -Dhttp_adv=$HTTP_ADV -Draft_adv=$RAFT_ADV \
      -Dregistry_rpc=$REGISTRY_RPC -Dcontract_addr=$CONTRACT_ADDR -Dchain_id=$CHAIN_ID \
      -Dtcb_policy=$TCB_POLICY -Dcollateral_url=$COLLATERAL_URL -Dntp_servers=$NTP_SERVERS \
      -Darch_libdir=/lib/x86_64-linux-gnu \
      /work/manifests/rqlited.manifest.template rqlited.manifest \
 && gramine-sgx-sign --manifest rqlited.manifest --key /work/enclave-key.pem --output rqlited.manifest.sgx \
 && cd /work/host \
 && if [ -n "$PLUGIN_SHA256" ]; then \
      actual=$(sha256sum /work/host/business.so | awk '{print $1}'); \
      if [ "$actual" != "$PLUGIN_SHA256" ]; then \
        echo "business library hash mismatch: configured PLUGIN_SHA256=$PLUGIN_SHA256, packaged file has $actual" >&2; \
        exit 1; \
      fi; \
    fi \
 && : > /tmp/plugin_trusted.txt \
 && if [ -n "$PLUGIN_DEPS" ]; then \
      for b in $(echo "$PLUGIN_DEPS" | tr ',' ' '); do \
        if [ ! -e "/work/host-deps/$b" ]; then \
          echo "configured plugin dependency $b was not found among the business library's resolved dependencies; PLUGIN_DEPS may only name libraries the business library actually depends on" >&2; \
          exit 1; \
        fi; \
        cp "/work/host-deps/$b" "/work/host/$b"; \
        echo "\"file:/app/$b\"," >> /tmp/plugin_trusted.txt; \
      done; \
    fi \
 && gramine-manifest \
      -Ddb_addrs=$DB_ADDRS -Dregistry_rpc=$REGISTRY_RPC -Dcontract_addr=$CONTRACT_ADDR \
      -Dchain_id=$CHAIN_ID -Dgoogle_ids=$GOOGLE_IDS -Dapple_ids=$APPLE_IDS -Dplugin=$PLUGIN \
      -Dtcb_policy=$TCB_POLICY -Dcollateral_url=$COLLATERAL_URL -Dntp_servers=$NTP_SERVERS \
      -Dplugin_deps=$PLUGIN_DEPS -Dplugin_trusted="$(cat /tmp/plugin_trusted.txt)" \
      -Darch_libdir=/lib/x86_64-linux-gnu \
      /work/manifests/ratls-host.manifest.template ratls-host.manifest \
 && gramine-sgx-sign --manifest ratls-host.manifest --key /work/enclave-key.pem --output ratls-host.manifest.sgx \
 && cp /work/db/rqlited.manifest.sgx /work/db/rqlited.sig /work/out/ \
 && cp /work/host/ratls-host.manifest.sgx /work/host/ratls-host.sig /work/out/ \
 && python3 /work/measure.py /work/db/rqlited.sig /work/host/ratls-host.sig > /work/out/measurements.json \
 && cat /work/out/measurements.json

FROM scratch AS artifacts
COPY --from=artifacts-build /work/out/ /
