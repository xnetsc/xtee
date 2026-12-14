# Deployment packaging for the combined node (the database and
# the framework host gateway in one process, in one enclave).
# Build from the repository root:
#
#   docker build -f docker/Dockerfile --target node -t ratls-node:latest .
#
# docker/build.sh builds everything, including the measurement
# artifacts and the deployable contract.

# ---------------------------------------------------------------------------
# Go build: node entrypoint, tools, example business library.
# The standalone database and host programs are not built here:
# the combined entrypoint assembles both halves in its own
# process, and the delivered image carries only what the node
# runs (see docker/gen-trusted-files.py for the protected-set
# rule that follows from this).
# ---------------------------------------------------------------------------
FROM docker.io/library/golang:1.27-bookworm AS go-build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY go.mod go.sum ./
# The module cache is staged into the build context by
# docker/build.sh (docker/.gomodcache), and this stage builds
# in module mode against it. It must not build in vendor mode:
# a vendored build compiles the plugin contract package
# (pluginapi) out of the vendor copy, while a Go plugin
# compiles it out of the source directory its own module's
# replace names, and plugin.Open's build-identity check then
# refuses the plugin as built against a different version of
# the package. In module mode the host and the plugin resolve
# the contract to the same source directory and the identity
# holds, exactly as in every non-image build of this tree.
ENV GOPROXY=off GOFLAGS=-mod=mod GOMODCACHE=/src/docker/.gomodcache
COPY . .
# The business library is produced in the form the one plugin
# mechanism declaration names (RATLS_HOST_PLUGIN_MECHANISM,
# passed by docker/build.sh from the deployment configuration;
# the same value is rendered into the manifest for the host's
# loader). The capi form is the example project's C API build.
# The goplugin form compiles the independent plugin project
# directory RATLS_HOST_PLUGIN_SOURCE names, with this stage's
# Go toolchain, the same one that builds the host above:
# plugin.Open admits a plugin only from a host built with the
# same toolchain against the same contract source. The plugin
# project is its own module, so its build resolves its own
# module graph (-mod=mod) against the staged module cache,
# the same module mode the host above builds in.
ARG RATLS_HOST_PLUGIN_MECHANISM=capi
ARG RATLS_HOST_PLUGIN_SOURCE=
RUN go build -o /out/ratls-node ./cmd/ratls-node \
 && go build -o /out/ratls-softauth ./cmd/ratls-softauth \
 && if [ "$RATLS_HOST_PLUGIN_MECHANISM" = "goplugin" ]; then \
      if [ -z "$RATLS_HOST_PLUGIN_SOURCE" ]; then \
        echo "RATLS_HOST_PLUGIN_MECHANISM=goplugin requires RATLS_HOST_PLUGIN_SOURCE to name the plugin source directory" >&2; exit 1; \
      fi; \
      if [ ! -d "/src/$RATLS_HOST_PLUGIN_SOURCE" ]; then \
        echo "plugin source directory $RATLS_HOST_PLUGIN_SOURCE (named by RATLS_HOST_PLUGIN_SOURCE) does not exist in the build context" >&2; exit 1; \
      fi; \
      (cd "/src/$RATLS_HOST_PLUGIN_SOURCE" && GOFLAGS=-mod=mod go build -buildmode=plugin -o /out/business.so .); \
    elif [ "$RATLS_HOST_PLUGIN_MECHANISM" = "capi" ]; then \
      (cd /src/examples/business-plugin-go && GOFLAGS=-mod=mod go build -buildmode=c-shared -o /out/business.so ./cmd/capi); \
    else \
      echo "unknown RATLS_HOST_PLUGIN_MECHANISM \"$RATLS_HOST_PLUGIN_MECHANISM\" (accepted values: capi, goplugin)" >&2; exit 1; \
    fi
# Collect the business library's resolved dependency libraries.
# The image stage copies the ones named by PLUGIN_DEPS next to the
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
# Gramine base (Ubuntu 24.04 + the patched Gramine tree)
#
# The Gramine in this image is upstream Gramine at the version
# pinned in gramine-patches/, with that directory's patches
# applied. It is never compiled here and never installed from
# the distribution package: docker/build.sh downloads the exact
# compiled tree the gramine-release workflow published as a
# GitHub Release asset for this repository's patch state,
# verifies its SHA-256, and stages it at docker/.gramine (see
# gramine-patches/README.md for the asset naming rules). Only
# Gramine's runtime libraries are installed from the
# distribution; the staged tree is then copied over the root.
# ---------------------------------------------------------------------------
FROM docker.io/library/ubuntu:24.04 AS gramine-base
COPY docker/.ca/ca-certificates.crt /usr/local/share/ca-certificates/host-egress-ca.crt
RUN apt-get update && apt-get install -y --no-install-recommends curl gnupg ca-certificates lsb-release libcurl4 libprotobuf-c1 python3 python3-click python3-cryptography python3-jinja2 python3-pyelftools python3-tomli python3-tomli-w python3-voluptuous \
 && update-ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY docker/.gramine/ /

# ---------------------------------------------------------------------------
# Combined node image
# ---------------------------------------------------------------------------
FROM gramine-base AS node
ARG CONTRACT_ADDR=0x0000000000000000000000000000000000000001
ARG REGISTRY_RPC=http://127.0.0.1:8545
ARG CHAIN_ID=31337
ARG GOOGLE_IDS=
ARG APPLE_IDS=
ARG TCB_POLICY=
ARG COLLATERAL_URL=
ARG GOOGLE_JWKS_URL=
ARG APPLE_JWKS_URL=
ARG NTP_SERVERS=
ARG PLUGIN=/app/business.so
ARG PLUGIN_SHA256=
ARG PLUGIN_DEPS=
ARG RATLS_HOST_PLUGIN_MECHANISM=capi
ARG DEBUG=
ENV CONTRACT_ADDR=$CONTRACT_ADDR REGISTRY_RPC=$REGISTRY_RPC CHAIN_ID=$CHAIN_ID \
    GOOGLE_IDS=$GOOGLE_IDS APPLE_IDS=$APPLE_IDS PLUGIN=$PLUGIN \
    TCB_POLICY=$TCB_POLICY COLLATERAL_URL=$COLLATERAL_URL NTP_SERVERS=$NTP_SERVERS \
    GOOGLE_JWKS_URL=$GOOGLE_JWKS_URL APPLE_JWKS_URL=$APPLE_JWKS_URL \
    DEBUG=$DEBUG
WORKDIR /app
COPY --from=go-build /out/ratls-node /app/ratls-node
COPY --from=go-build /out/business.so /app/business.so
COPY --from=go-build /out/deps /tmp/plugin-deps
COPY docker/manifests/node.manifest.template /app/node.manifest.template
COPY docker/gen-trusted-files.py /tmp/gen-trusted-files.py
COPY docker/run-node.sh /app/run.sh
# When PLUGIN_SHA256 is configured, the library packaged here must
# hash to it; this pins the library between the writing of the
# configuration and this build. After packaging, the library is
# protected by the enclave measurement.
# The dependency libraries named by PLUGIN_DEPS (the ones the
# enclave does not already provide) are copied next to the
# business library and added to the manifest's trusted files;
# dependencies not listed resolve at the enclave's own paths.
# The CA root bundle at /etc/ssl/certs/ca-certificates.crt comes
# from the base image's ca-certificates package; the trusted-file
# generator takes it as a named required input, so a build
# without it fails there, naming the file.
RUN chmod +x /app/run.sh && mkdir -p /data \
 && if [ -n "$PLUGIN_SHA256" ]; then \
      actual=$(sha256sum $PLUGIN | awk '{print $1}'); \
      if [ "$actual" != "$PLUGIN_SHA256" ]; then \
        echo "business library hash mismatch: configured PLUGIN_SHA256=$PLUGIN_SHA256, packaged file has $actual" >&2; \
        exit 1; \
      fi; \
    fi \
 && if [ -n "$PLUGIN_DEPS" ]; then \
      for b in $(echo "$PLUGIN_DEPS" | tr ',' ' '); do \
        if [ ! -e "/tmp/plugin-deps/$b" ]; then \
          echo "configured plugin dependency $b was not found among the business library's resolved dependencies; PLUGIN_DEPS may only name libraries the business library actually depends on" >&2; \
          exit 1; \
        fi; \
        cp "/tmp/plugin-deps/$b" "/app/$b"; \
      done; \
    fi \
 && python3 /tmp/gen-trusted-files.py \
      --runtime-dir "$(dirname "$(find /usr -path '*gramine/runtime*' -name 'ld-linux-x86-64.so.2' | head -n 1)")" \
      --app-dir /app \
      --ca-bundle /etc/ssl/certs/ca-certificates.crt \
      > /tmp/trusted_files.txt \
 && cp /tmp/trusted_files.txt /app/trusted-files.txt \
 && gramine-manifest \
      -Dregistry_rpc=$REGISTRY_RPC -Dcontract_addr=$CONTRACT_ADDR -Dchain_id=$CHAIN_ID \
      -Dgoogle_ids=$GOOGLE_IDS -Dapple_ids=$APPLE_IDS -Dplugin=$PLUGIN \
      -Dtcb_policy=$TCB_POLICY -Dcollateral_url=$COLLATERAL_URL -Dntp_servers=$NTP_SERVERS \
      -Dgoogle_jwks_url=$GOOGLE_JWKS_URL -Dapple_jwks_url=$APPLE_JWKS_URL \
      -Dplugin_deps=$PLUGIN_DEPS -Dplugin_mechanism=$RATLS_HOST_PLUGIN_MECHANISM \
      -Dtrusted_files="$(cat /tmp/trusted_files.txt)" \
      -Darch_libdir=/lib/x86_64-linux-gnu \
      /app/node.manifest.template /app/node.manifest
RUN --mount=type=secret,id=enclave_key \
    if [ -f /run/secrets/enclave_key ]; then \
      gramine-sgx-sign --manifest /app/node.manifest --key /run/secrets/enclave_key \
        --output /app/node.manifest.sgx; \
    fi
EXPOSE 3000 4002
ENTRYPOINT ["/app/run.sh"]

# ---------------------------------------------------------------------------
# Plugin load check. The checker is compiled against this image's
# own libraries, then run in a stage derived from the finished node
# image, so the check executes with the target image's dynamic
# loader and system libraries, never with the build host's. The
# checker repeats the framework host's load sequence for the
# packaged business library set and audits the set's full
# dependency closure against the rendered manifest's trusted
# files. For the goplugin mechanism the load simulation does not
# apply: a Go plugin can only be loaded by a Go host built with
# the same toolchain against the same contract source, which no
# C checker can stand in for (its load is exercised by the host
# binary itself, and by the test suites), so the packaged plugin
# gets the trusted closure audit alone (--audit-only), the same
# audit the entrypoint binary below gets. The same stage also
# audits the node entrypoint binary: the DT_NEEDED closure of
# ratls-node against the one manifest's trusted files. Both invocations also require the node's CA
# root bundle to be present in the image and in the manifest's
# trusted files (--require-trusted): the bundle is the one
# trusted file outside every ELF closure, and this is the gate
# that fails, naming it, when it is missing from either place.
# docker/build.sh builds this
# target on every run (plain and finalize alike) and the build
# fails here, with the loader's or the audit's specific reason,
# when the packaged set cannot be loaded or any of the programs
# pulls in a library the manifest does not trust. The checker
# exists only in this stage; the shipped image (the node target
# above) never contains it.
# ---------------------------------------------------------------------------
FROM gramine-base AS loadcheck-build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev \
 && rm -rf /var/lib/apt/lists/*
COPY tools/plugin-loadcheck/main.c /src/main.c
RUN mkdir -p /out && gcc -O2 -Wall -Wextra -o /out/plugin-loadcheck /src/main.c -ldl

FROM node AS node-loadcheck
ARG PLUGIN=/app/business.so
ARG PLUGIN_DEPS=
ARG RATLS_HOST_PLUGIN_MECHANISM=capi
COPY --from=loadcheck-build /out/plugin-loadcheck /usr/local/bin/plugin-loadcheck
RUN if [ "$RATLS_HOST_PLUGIN_MECHANISM" = "goplugin" ]; then \
      /usr/local/bin/plugin-loadcheck --manifest /app/node.manifest --audit-only \
        --require-trusted /etc/ssl/certs/ca-certificates.crt "$PLUGIN"; \
    else \
      set -- $(printf '%s' "$PLUGIN_DEPS" | tr ',' ' '); \
      /usr/local/bin/plugin-loadcheck --manifest /app/node.manifest \
        --require-trusted /etc/ssl/certs/ca-certificates.crt "$PLUGIN" "$@"; \
    fi
RUN /usr/local/bin/plugin-loadcheck --manifest /app/node.manifest --audit-only \
      --require-trusted /etc/ssl/certs/ca-certificates.crt /app/ratls-node

# ---------------------------------------------------------------------------
# Artifacts: the signed SGX manifest and the node's one
# measurement, plus the deployable contract. Extracted by
# docker/build.sh.
# ---------------------------------------------------------------------------
FROM gramine-base AS artifacts-build
ARG CONTRACT_ADDR=0x0000000000000000000000000000000000000001
ARG REGISTRY_RPC=http://127.0.0.1:8545
ARG CHAIN_ID=31337
ARG GOOGLE_IDS=
ARG APPLE_IDS=
ARG TCB_POLICY=
ARG COLLATERAL_URL=
ARG GOOGLE_JWKS_URL=
ARG APPLE_JWKS_URL=
ARG NTP_SERVERS=
ARG PLUGIN=/app/business.so
ARG PLUGIN_SHA256=
ARG PLUGIN_DEPS=
ARG RATLS_HOST_PLUGIN_MECHANISM=capi
ARG DEBUG=
ENV DEBUG=$DEBUG
WORKDIR /work
COPY --from=go-build /out/ratls-node /work/node/ratls-node
COPY --from=go-build /out/business.so /work/node/business.so
# The manifest template names the binaries by their runtime paths
# under /app (see sgx.trusted_files in the template), so the same
# files must also exist at those paths in this stage, or
# gramine-manifest cannot hash them when expanding trusted files.
COPY --from=go-build /out/ratls-node /app/ratls-node
COPY --from=go-build /out/business.so /app/business.so
COPY --from=go-build /out/deps /work/node-deps
COPY docker/manifests/ /work/manifests/
COPY docker/measure.py /work/measure.py
COPY docker/gen-trusted-files.py /tmp/gen-trusted-files.py
COPY --from=contracts-build /out/MeasurementRegistry.json /work/out/MeasurementRegistry.json
RUN --mount=type=secret,id=enclave_key mkdir -p /work/out \
 && cp /run/secrets/enclave_key /work/enclave-key.pem \
 && cd /work/node \
 && if [ -n "$PLUGIN_SHA256" ]; then \
      actual=$(sha256sum /work/node/business.so | awk '{print $1}'); \
      if [ "$actual" != "$PLUGIN_SHA256" ]; then \
        echo "business library hash mismatch: configured PLUGIN_SHA256=$PLUGIN_SHA256, packaged file has $actual" >&2; \
        exit 1; \
      fi; \
    fi \
 && if [ -n "$PLUGIN_DEPS" ]; then \
      for b in $(echo "$PLUGIN_DEPS" | tr ',' ' '); do \
        if [ ! -e "/work/node-deps/$b" ]; then \
          echo "configured plugin dependency $b was not found among the business library's resolved dependencies; PLUGIN_DEPS may only name libraries the business library actually depends on" >&2; \
          exit 1; \
        fi; \
        cp "/work/node-deps/$b" "/work/node/$b"; \
        cp "/work/node-deps/$b" "/app/$b"; \
      done; \
    fi \
 && python3 /tmp/gen-trusted-files.py \
      --runtime-dir "$(dirname "$(find /usr -path '*gramine/runtime*' -name 'ld-linux-x86-64.so.2' | head -n 1)")" \
      --app-dir /app \
      --ca-bundle /etc/ssl/certs/ca-certificates.crt \
      > /tmp/trusted_files.txt \
 && gramine-manifest \
      -Dregistry_rpc=$REGISTRY_RPC -Dcontract_addr=$CONTRACT_ADDR -Dchain_id=$CHAIN_ID \
      -Dgoogle_ids=$GOOGLE_IDS -Dapple_ids=$APPLE_IDS -Dplugin=$PLUGIN \
      -Dtcb_policy=$TCB_POLICY -Dcollateral_url=$COLLATERAL_URL -Dntp_servers=$NTP_SERVERS \
      -Dgoogle_jwks_url=$GOOGLE_JWKS_URL -Dapple_jwks_url=$APPLE_JWKS_URL \
      -Dplugin_deps=$PLUGIN_DEPS -Dplugin_mechanism=$RATLS_HOST_PLUGIN_MECHANISM \
      -Dtrusted_files="$(cat /tmp/trusted_files.txt)" \
      -Darch_libdir=/lib/x86_64-linux-gnu \
      /work/manifests/node.manifest.template node.manifest \
 && gramine-sgx-sign --manifest node.manifest --key /work/enclave-key.pem --output node.manifest.sgx \
 && cp /work/node/node.manifest.sgx /work/node/node.sig /work/out/ \
 && python3 /work/measure.py /work/node/node.sig > /work/out/measurements.json \
 && cat /work/out/measurements.json

FROM scratch AS artifacts
COPY --from=artifacts-build /work/out/ /
