# Deployment packaging for the combined node (the database and
# the framework host gateway in one process, in one enclave).
# Build from the repository root:
#
#   docker build -f docker/Dockerfile --target node --build-arg PROGRAM=ratls-node -t ratls-node:latest .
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
ARG RATLS_HOST_PLUGIN_MECHANISM
ARG RATLS_HOST_PLUGIN_SOURCE=
# The node program's packaged name is the deployment's PROGRAM
# parameter (the payload set's designated main program); this
# stage mints it under that name and every later stage takes
# the name from the same parameter.
ARG PROGRAM
ARG PLUGIN_FILE
RUN go build -buildmode=pie -o /out/$PROGRAM ./cmd/ratls \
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
      (cd "/src/$RATLS_HOST_PLUGIN_SOURCE" && GOFLAGS=-mod=mod go build -buildmode=plugin -o /out/$PLUGIN_FILE .); \
    elif [ "$RATLS_HOST_PLUGIN_MECHANISM" = "capi" ]; then \
      (cd /src/examples/business-plugin-go && GOFLAGS=-mod=mod go build -buildmode=c-shared -o /out/$PLUGIN_FILE ./cmd/capi); \
    else \
      echo "unknown RATLS_HOST_PLUGIN_MECHANISM \"$RATLS_HOST_PLUGIN_MECHANISM\" (accepted values: capi, goplugin)" >&2; exit 1; \
    fi
# Collect the business library's resolved dependency libraries.
# The image stage copies the ones named by PLUGIN_DEPS next to the
# business library, where the loader finds them first.
RUN mkdir -p /out/deps \
 && (ldd /out/$PLUGIN_FILE | grep -o '/[^ ]*' | sort -u | while read -r lib; do cp "$lib" /out/deps/ || true; done || true)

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
ARG INITIAL_CONFIG_VERSION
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
# ---------------------------------------------------------------------------
# The framework shell. The image carries no payload and no
# rendered manifest: it carries the framework's two programs
# (the preparation entry xtee and the start logic
# xtee-start), the manifest templates and the trusted-file
# generator, installed at the same layout the host form's
# preparation installs (/opt/xtee, the two programs linked
# into PATH). The program set is supplied inside the
# container instance at /payload (a volume), the signing key
# at the path SIGN_KEY names (a mounted secret), and the
# framework state lives on the /var/lib/xtee volume, so the
# prepared record survives the container's restarts.
#
# The entrypoint is the entry's serve verb: it takes its
# parameters from the container environment (PROGRAM, the
# bootstrap configuration set, RATLS_RAFT_ADV), prepares the
# supplied set (or skips: the state volume's prepared record
# decides), and execs into the start logic's foreground
# mode. Swapping the executable inside the instance needs
# no image rebuild: replace the /payload set, restart the
# container, and the entrypoint renders and signs the new
# set and runs it; the measurement follows the prepared
# product and is read back from the state volume.
# ---------------------------------------------------------------------------
COPY deploy/host/xtee /opt/xtee/bin/xtee
COPY deploy/host/xtee-start /opt/xtee/bin/xtee-start
COPY docker/manifests/node.manifest.template /opt/xtee/lib/node.manifest.template
COPY deploy/host/program.manifest.template /opt/xtee/lib/program.manifest.template
COPY docker/gen-trusted-files.py /opt/xtee/lib/gen-trusted-files.py
RUN chmod 0755 /opt/xtee/bin/xtee /opt/xtee/bin/xtee-start /opt/xtee/lib/gen-trusted-files.py \
 && ln -sfn /opt/xtee/bin/xtee /usr/local/bin/xtee \
 && ln -sfn /opt/xtee/bin/xtee-start /usr/local/bin/xtee-start \
 && mkdir -p /app /data /ca /config /payload /var/lib/xtee /qcnl
ENV FORM=node \
    XTEE_SERVE=1 \
    CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt \
    ARCH_LIBDIR=/lib/x86_64-linux-gnu \
    STATE_DIR=/var/lib/xtee \
    APP_DIR=/app \
    DATA_DIR=/data \
    CA_DIR=/ca \
    CACHE_DIR=/config \
    QCNL_DIR=/qcnl \
    PAYLOAD_DIR=/payload \
    SIGN_KEY=/run/secrets/enclave-key
EXPOSE 3000 4002
ENTRYPOINT ["/opt/xtee/bin/xtee"]

# ---------------------------------------------------------------------------
# Payload: the program set this build produced (the main
# program, the business plugin and the plugin's resolved
# dependency libraries), exported for the flows that supply
# a set to an instance or a host (docker/build.sh extracts
# it into dist/payload/). The set is a build product, not
# part of the shell image.
# ---------------------------------------------------------------------------
FROM scratch AS payload-out
ARG PROGRAM
ARG PLUGIN_FILE
COPY --from=go-build /out/$PROGRAM /$PROGRAM
COPY --from=go-build /out/$PLUGIN_FILE /$PLUGIN_FILE
COPY --from=go-build /out/deps /deps
