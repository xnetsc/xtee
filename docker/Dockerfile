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
# The archive hosts are swapped for a fast mirror before the
# first apt-get: same suites and paths, only the host changes
# (mirrors.aliyun.com serves the debian and debian-security
# trees under the same paths deb.debian.org and
# security.debian.org use).
RUN set -e; for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do \
      if [ -f "$f" ]; then \
        sed -i -e 's|http://deb.debian.org|http://mirrors.aliyun.com|g' \
               -e 's|http://security.debian.org|http://mirrors.aliyun.com|g' "$f"; \
      fi; \
    done
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
# The host's CA bundle, staged by docker/build.sh next to the
# patched Gramine tree: a build machine behind a TLS-intercepting
# egress proxy trusts that proxy through its own CA store, and
# the fetches inside this build must verify through the same
# bundle (the gramine-base stage installs it the same way).
COPY docker/.ca/ca-certificates.crt /usr/local/share/ca-certificates/host-egress-ca.crt
RUN update-ca-certificates
WORKDIR /src
COPY . .
# The module graph is downloaded inside this build, so the
# machine running docker/build.sh needs no Go toolchain of its
# own; after the download, the stage builds offline in module
# mode. It must not build in vendor mode: a vendored build
# compiles the plugin contract package (pluginapi) out of the
# vendor copy, while a Go plugin compiles it out of the source
# directory its own module's replace names, and plugin.Open's
# build-identity check then refuses the plugin as built against
# a different version of the package. In module mode the host
# and the plugin resolve the contract to the same source
# directory and the identity holds, exactly as in every
# non-image build of this tree.
# The download goes through a module proxy; after it,
# GOPROXY is switched off below and the stage builds offline.
# Which proxy answers fastest depends on where the build
# runs, so the download step probes the candidates with a
# real fetch of one small module file and uses the fastest
# that answers; when none answers it falls back to the
# long-standing default, goproxy.cn. The choice is made
# inside the build and needs no operator setting.
RUN best=; best_time=; \
    for proxy in https://goproxy.cn https://proxy.golang.org https://goproxy.io; do \
      t=$(curl -fs -o /dev/null -w '%{time_total}' --max-time 10 \
        "$proxy/github.com/pkg/errors/@v/v0.9.1.info" 2>/dev/null) || continue; \
      if [ -z "$best" ] || awk -v a="$t" -v b="$best_time" 'BEGIN { exit !(a < b) }'; then \
        best=$proxy; best_time=$t; \
      fi; \
    done; \
    if [ -n "$best" ]; then chosen="$best,direct"; else chosen="https://goproxy.cn,direct"; fi; \
    echo "go module proxy: $chosen"; \
    GOPROXY="$chosen" go mod download
ENV GOPROXY=off GOFLAGS=-mod=mod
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
# module graph (-mod=mod) against this stage's module cache,
# the same module mode the host above builds in.
ARG RATLS_HOST_PLUGIN_MECHANISM=capi
ARG RATLS_HOST_PLUGIN_SOURCE=
RUN go build -o /out/ratls-node ./cmd/ratls \
 && go build -o /out/ratls-softauth ./cmd/ratls-softauth \
 && go build -o /out/contract-calls ./tools/contract-calls \
 && go build -o /out/contract-deploy ./tools/contract-deploy \
 && go build -o /out/e2e-jwks ./tools/e2e-jwks \
 && go build -o /out/e2e-appclient ./tools/e2e-appclient \
 && go build -o /out/demo-oauth ./tools/demo-oauth \
 && go build -o /out/demo-collateral ./tools/demo-collateral \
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
# The contract is compiled inside the build, so the machine
# running docker/build.sh needs no Node.js of its own either.
FROM docker.io/library/node:24-bookworm-slim AS contracts-compile
# The same host CA bundle as the go-build stage: npm and the
# Solidity compiler download must verify through the build
# machine's egress proxy. Node does not read the system CA
# store by default, so the bundle is named explicitly.
COPY docker/.ca/ca-certificates.crt /usr/local/share/ca-certificates/host-egress-ca.crt
ENV NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/host-egress-ca.crt
WORKDIR /contracts
COPY contracts/package.json contracts/package-lock.json ./
RUN npm install --no-audit --no-fund
COPY contracts/ ./
RUN rm -rf artifacts cache && npx hardhat compile

FROM scratch AS contracts-build
COPY --from=contracts-compile /contracts/artifacts/contracts/MeasurementRegistry.sol/MeasurementRegistry.json /out/MeasurementRegistry.json

FROM scratch AS contracts-out
COPY --from=contracts-build /out/ /

# ---------------------------------------------------------------------------
# Contract deployment payload: the registry's creation payload
# (deployment bytecode with the ABI-encoded constructor argument
# appended), rendered by the contract-calls tool from the compiled
# artifact and annotated for review. The operator signs and
# broadcasts it with their own wallet (through the contract-deploy
# tool); no build step holds a private key. Extracted by
# docker/build.sh on every build.
# ---------------------------------------------------------------------------
FROM go-build AS deploy-gen
ARG INITIAL_CONFIG_VERSION=0
COPY --from=contracts-build /out/MeasurementRegistry.json /work/MeasurementRegistry.json
RUN mkdir -p /out-deploy \
 && /out/contract-calls deploy --artifact /work/MeasurementRegistry.json \
      --initial-config-version "$INITIAL_CONFIG_VERSION" \
      > /out-deploy/contract-deploy.json

FROM scratch AS deploy-out
COPY --from=deploy-gen /out-deploy/ /

# ---------------------------------------------------------------------------
# Operator tooling: the contract-deploy binary, extracted by
# docker/build.sh into docker/dist on every build, so deploying
# the contract and applying its setup calls need no Go toolchain
# on the operator's machine either. The stage also carries the
# two e2e helpers the hardware demo driver runs (the test
# issuer and the reference app client), so that flow needs no
# Go toolchain either.
# ---------------------------------------------------------------------------
FROM scratch AS tools-out
COPY --from=go-build /out/contract-deploy /
COPY --from=go-build /out/contract-calls /
COPY --from=go-build /out/ratls-softauth /
COPY --from=go-build /out/e2e-jwks /
COPY --from=go-build /out/e2e-appclient /
COPY --from=go-build /out/demo-oauth /
COPY --from=go-build /out/demo-collateral /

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
# The archive hosts are swapped for a fast mirror before the
# first apt-get: same suites and paths, only the host changes
# (mirrors.aliyun.com serves the ubuntu tree, including the
# security pocket, under the same path archive.ubuntu.com and
# security.ubuntu.com use). Every stage derived from this one
# (node, loadcheck-build, artifacts-build) inherits the swap.
RUN set -e; for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do \
      if [ -f "$f" ]; then \
        sed -i -e 's|http://archive.ubuntu.com|http://mirrors.aliyun.com|g' \
               -e 's|http://security.ubuntu.com|http://mirrors.aliyun.com|g' "$f"; \
      fi; \
    done
COPY docker/.ca/ca-certificates.crt /usr/local/share/ca-certificates/host-egress-ca.crt
RUN apt-get update && apt-get install -y --no-install-recommends curl gnupg ca-certificates lsb-release libcurl4 libprotobuf-c1 python3 python3-click python3-cryptography python3-jinja2 python3-pyelftools python3-tomli python3-tomli-w python3-voluptuous \
 && update-ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY docker/.gramine/ /

# ---------------------------------------------------------------------------
# Combined node image
# ---------------------------------------------------------------------------
FROM gramine-base AS node
# The AESM service ships inside the image: the enclave loader
# reaches it through its socket when the node starts, and the
# entrypoint starts it inside the container before the node.
# A run machine provides the SGX devices only; no host AESM
# service is expected. The packages come from Intel's SGX
# repository for this image's Ubuntu base.
#
# The DCAP quote provider library ships too: it is the library
# the AESM service's quote plugin loads to fetch the platform's
# PCK certificate chain and produce a quote carrying that
# chain. Without it the service can only return quotes with no
# chain, which verifiers reject; the package also carries the
# QCNL configuration the library reads.
RUN mkdir -p /etc/apt/keyrings \
 && curl -fsSL https://download.01.org/intel-sgx/sgx_repo/ubuntu/intel-sgx-deb.key | gpg --dearmor -o /etc/apt/keyrings/intel-sgx.gpg \
 && echo "deb [signed-by=/etc/apt/keyrings/intel-sgx.gpg] https://download.01.org/intel-sgx/sgx_repo/ubuntu noble main" > /etc/apt/sources.list.d/intel-sgx.list \
 && apt-get update && apt-get install -y --no-install-recommends \
      sgx-aesm-service libsgx-aesm-pce-plugin libsgx-aesm-ecdsa-plugin libsgx-aesm-quote-ex-plugin \
      libsgx-dcap-default-qpl \
 && rm -rf /var/lib/apt/lists/*
# The QCNL configuration is baked in, pointing at the Intel
# PCS endpoint: the quote provider reads the PCCS URL from
# these files when the AESM service starts, and the package's
# own default names a local PCCS that does not exist. Both
# files carry the URL (the QCNL reads the first; the quote
# provider library reads the second). A deployment's initial
# PCCS_URL, and later the contract's PCCS URL entry, replace
# this baked value at container runtime through the
# entrypoint, never by rebuilding the image; the baked value
# governs until then. The grep makes the build fail loudly if
# the package's shipped file no longer carries the value this
# step rewrites.
RUN sed -i -E 's|"pccs_url": "[^"]*"|"pccs_url": "https://api.trustedservices.intel.com/sgx/certification/v4/"|' /etc/sgx_default_qcnl.conf \
 && grep -q '"pccs_url": "https://api.trustedservices.intel.com/sgx/certification/v4/"' /etc/sgx_default_qcnl.conf \
 && cp /etc/sgx_default_qcnl.conf /etc/sgx_default_qpl.conf
ARG CONTRACT_ADDR=0x0000000000000000000000000000000000000001
ARG REGISTRY_RPC=http://127.0.0.1:8545
ARG CHAIN_ID=31337
ARG GOOGLE_IDS=
ARG APPLE_IDS=
ARG TCB_POLICY=
ARG COLLATERAL_URL=
ARG PCCS_URL=
ARG GOOGLE_JWKS_URL=
ARG APPLE_JWKS_URL=
ARG DEMO_IDS=
ARG DEMO_JWKS_URL=
ARG DEMO_ISSUER=
ARG NTP_SERVERS=
# The deployment's node list, rendered into the manifest as the
# node's initial local list: the same NODES value the finalize
# run's setup calls write into the contract. A node uses the
# local list until the contract's list is adopted; from then on
# the contract is the list's only source.
ARG NODES=
ARG PLUGIN=/app/business.so
ARG PLUGIN_SHA256=
ARG PLUGIN_DEPS=
ARG RATLS_HOST_PLUGIN_MECHANISM=capi
ARG DEBUG=
# The proof bundle inputs (Segment 55): the declared
# declassification list (the packaging configuration's
# DECLASSIFICATION value, verbatim), the hash of the
# business's own proof artifact when one was packaged, and
# the framework identity. All three are packaging inputs;
# the business author supplies nothing.
ARG DECLASSIFICATION=
ARG BUSINESS_PROOF_SHA256=
ARG FRAMEWORK_COMMIT=
ENV CONTRACT_ADDR=$CONTRACT_ADDR REGISTRY_RPC=$REGISTRY_RPC CHAIN_ID=$CHAIN_ID \
    GOOGLE_IDS=$GOOGLE_IDS APPLE_IDS=$APPLE_IDS PLUGIN=$PLUGIN \
    TCB_POLICY=$TCB_POLICY COLLATERAL_URL=$COLLATERAL_URL PCCS_URL=$PCCS_URL NTP_SERVERS=$NTP_SERVERS \
    NODES=$NODES \
    GOOGLE_JWKS_URL=$GOOGLE_JWKS_URL APPLE_JWKS_URL=$APPLE_JWKS_URL \
    DEBUG=$DEBUG
WORKDIR /app
COPY --from=go-build /out/ratls-node /app/ratls-node
COPY --from=go-build /out/business.so /app/business.so
COPY --from=go-build /out/deps /tmp/plugin-deps
COPY docker/manifests/node.manifest.template /app/node.manifest.template
COPY docker/gen-trusted-files.py /tmp/gen-trusted-files.py
COPY docker/proof-bundle.py /tmp/proof-bundle.py
COPY docker/measure.py /tmp/measure.py
COPY docs/proof-spec.json /tmp/proof-spec.json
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
RUN --mount=type=secret,id=enclave_key chmod +x /app/run.sh && mkdir -p /data \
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
 && COREHASH="" \
 && BUNDLE_PATH="" \
 && if [ -f /run/secrets/enclave_key ]; then \
      COREHASH=$(python3 /tmp/proof-bundle.py corehash \
        --spec /tmp/proof-spec.json --declassification "$DECLASSIFICATION" \
        --artifact "$PLUGIN" --form first \
        --mechanism "$RATLS_HOST_PLUGIN_MECHANISM" \
        --framework-commit "$FRAMEWORK_COMMIT" \
        --business-proof-sha256 "$BUSINESS_PROOF_SHA256" \
        --signer-key /run/secrets/enclave_key) \
      && BUNDLE_PATH=/app/proof-bundle.json; \
    fi \
 && gramine-manifest \
      -Dregistry_rpc=$REGISTRY_RPC -Dcontract_addr=$CONTRACT_ADDR -Dchain_id=$CHAIN_ID \
      -Dgoogle_ids=$GOOGLE_IDS -Dapple_ids=$APPLE_IDS -Dplugin=$PLUGIN \
      -Dtcb_policy=$TCB_POLICY -Dcollateral_url=$COLLATERAL_URL -Dpccs_url=$PCCS_URL -Dntp_servers=$NTP_SERVERS \
      -Dnodes="$NODES" \
      -Dgoogle_jwks_url=$GOOGLE_JWKS_URL -Dapple_jwks_url=$APPLE_JWKS_URL \
      -Ddemo_ids=$DEMO_IDS -Ddemo_jwks_url=$DEMO_JWKS_URL -Ddemo_issuer=$DEMO_ISSUER \
      -Dplugin_deps=$PLUGIN_DEPS -Dplugin_mechanism=$RATLS_HOST_PLUGIN_MECHANISM \
      -Dproof_bundle_sha256=$COREHASH -Dproof_bundle_path=$BUNDLE_PATH -Dproof_bundle_mount= \
      -Dtrusted_files="$(cat /tmp/trusted_files.txt)" \
      -Darch_libdir=/lib/x86_64-linux-gnu \
      /app/node.manifest.template /app/node.manifest
RUN --mount=type=secret,id=enclave_key \
    if [ -f /run/secrets/enclave_key ]; then \
      gramine-sgx-sign --manifest /app/node.manifest --key /run/secrets/enclave_key \
        --output /app/node.manifest.sgx \
      && MEASUREMENT=$(python3 /tmp/measure.py /app/node.sig | python3 -c "import json,sys; print(json.load(sys.stdin)['node'])") \
      && python3 /tmp/proof-bundle.py sign \
           --spec /tmp/proof-spec.json --declassification "$DECLASSIFICATION" \
           --artifact "$PLUGIN" --form first \
           --mechanism "$RATLS_HOST_PLUGIN_MECHANISM" \
           --framework-commit "$FRAMEWORK_COMMIT" \
           --business-proof-sha256 "$BUSINESS_PROOF_SHA256" \
           --signer-key /run/secrets/enclave_key \
           --measurement "$MEASUREMENT" --out /app/proof-bundle.json; \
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
# NODES is not a manifest input either; the artifacts stage
# takes it only as the input to the setup-calls rendering
# below, where it becomes the ratls.config.nodes list the calls
# write into the contract. It is the one source of the node
# list for a deployment.
ARG NODES=
ARG GOOGLE_IDS=
ARG APPLE_IDS=
ARG TCB_POLICY=
ARG COLLATERAL_URL=
ARG PCCS_URL=
ARG OIDC_SIGNING_ALG=
ARG GOOGLE_JWKS_URL=
ARG APPLE_JWKS_URL=
ARG DEMO_IDS=
ARG DEMO_JWKS_URL=
ARG DEMO_ISSUER=
ARG NTP_SERVERS=
ARG PLUGIN=/app/business.so
ARG PLUGIN_SHA256=
ARG PLUGIN_DEPS=
ARG RATLS_HOST_PLUGIN_MECHANISM=capi
ARG DEBUG=
ARG DECLASSIFICATION=
ARG BUSINESS_PROOF_SHA256=
ARG FRAMEWORK_COMMIT=
ENV DEBUG=$DEBUG
WORKDIR /work
COPY --from=go-build /out/ratls-node /work/node/ratls-node
COPY --from=go-build /out/business.so /work/node/business.so
COPY --from=go-build /out/contract-calls /work/contract-calls
# The manifest template names the binaries by their runtime paths
# under /app (see sgx.trusted_files in the template), so the same
# files must also exist at those paths in this stage, or
# gramine-manifest cannot hash them when expanding trusted files.
COPY --from=go-build /out/ratls-node /app/ratls-node
COPY --from=go-build /out/business.so /app/business.so
COPY --from=go-build /out/deps /work/node-deps
COPY docker/manifests/ /work/manifests/
COPY docker/measure.py /work/measure.py
COPY docker/proof-bundle.py /work/proof-bundle.py
COPY docs/proof-spec.json /work/proof-spec.json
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
 && COREHASH=$(python3 /work/proof-bundle.py corehash \
      --spec /work/proof-spec.json --declassification "$DECLASSIFICATION" \
      --artifact /app/business.so --form first \
      --mechanism "$RATLS_HOST_PLUGIN_MECHANISM" \
      --framework-commit "$FRAMEWORK_COMMIT" \
      --business-proof-sha256 "$BUSINESS_PROOF_SHA256" \
      --signer-key /work/enclave-key.pem) \
 && gramine-manifest \
      -Dregistry_rpc=$REGISTRY_RPC -Dcontract_addr=$CONTRACT_ADDR -Dchain_id=$CHAIN_ID \
      -Dgoogle_ids=$GOOGLE_IDS -Dapple_ids=$APPLE_IDS -Dplugin=$PLUGIN \
      -Dtcb_policy=$TCB_POLICY -Dcollateral_url=$COLLATERAL_URL -Dpccs_url=$PCCS_URL -Dntp_servers=$NTP_SERVERS \
      -Dnodes="$NODES" \
      -Dgoogle_jwks_url=$GOOGLE_JWKS_URL -Dapple_jwks_url=$APPLE_JWKS_URL \
      -Ddemo_ids=$DEMO_IDS -Ddemo_jwks_url=$DEMO_JWKS_URL -Ddemo_issuer=$DEMO_ISSUER \
      -Dplugin_deps=$PLUGIN_DEPS -Dplugin_mechanism=$RATLS_HOST_PLUGIN_MECHANISM \
      -Dproof_bundle_sha256=$COREHASH -Dproof_bundle_path=/app/proof-bundle.json -Dproof_bundle_mount= \
      -Dtrusted_files="$(cat /tmp/trusted_files.txt)" \
      -Darch_libdir=/lib/x86_64-linux-gnu \
      /work/manifests/node.manifest.template node.manifest \
 && gramine-sgx-sign --manifest node.manifest --key /work/enclave-key.pem --output node.manifest.sgx \
 && cp /work/node/node.manifest.sgx /work/node/node.sig /work/out/ \
 && python3 /work/measure.py /work/node/node.sig > /work/out/measurements.json \
 && cat /work/out/measurements.json \
 && MEASUREMENT=$(python3 -c "import json; print(json.load(open('/work/out/measurements.json'))['node'])") \
 && python3 /work/proof-bundle.py sign \
      --spec /work/proof-spec.json --declassification "$DECLASSIFICATION" \
      --artifact /app/business.so --form first \
      --mechanism "$RATLS_HOST_PLUGIN_MECHANISM" \
      --framework-commit "$FRAMEWORK_COMMIT" \
      --business-proof-sha256 "$BUSINESS_PROOF_SHA256" \
      --signer-key /work/enclave-key.pem \
      --measurement "$MEASUREMENT" --out /work/out/proof-bundle.json \
 # The setup calls the operator broadcasts after this finalize
 # (through the contract-deploy tool) are rendered only when the
 # run was given a real contract address; with the placeholder
 # address there is no contract to set up yet, so no calls file
 # is produced at all.
 && if [ "$CONTRACT_ADDR" != "0x0000000000000000000000000000000000000001" ]; then \
      /work/contract-calls calls \
        --contract-addr "$CONTRACT_ADDR" --chain-id "$CHAIN_ID" \
        --measurements /work/out/measurements.json \
        --rpc "$REGISTRY_RPC" --nodes "$NODES" \
        --tcb-policy "$TCB_POLICY" --ntp-servers "$NTP_SERVERS" \
        --collateral-url "$COLLATERAL_URL" --pccs-url "$PCCS_URL" \
        --oidc-signing-alg "$OIDC_SIGNING_ALG" \
        > /work/out/contract-calls.json; \
    fi

FROM scratch AS artifacts
COPY --from=artifacts-build /work/out/ /
