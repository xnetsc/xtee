# xtee

xtee is a general purpose trusted execution environment framework. A node is one enclave running two programs together: a distributed SQLite database service and a stable framework host, both under Gramine on Intel SGX. The actual business logic ships as a replaceable shared library that the framework loads. The framework stays stable and provides the business library with a trusted environment: attested network channels, database storage through SQL, and authenticated app client traffic. The business library can change at any time without changing the framework.

The framework is the shell. The business library is the application.

## Components

**Combined node** (`cmd/ratls-node` starts `cmd/rqlited` and `cmd/ratls-host` in one enclave). There is one node type, one manifest, one measurement, one deployment unit.

The database service is rqlite (Raft replicated SQLite) extended with RA-TLS. Nodes authenticate each other with RA-TLS certificates that carry a DCAP quote; a node only accepts peers whose enclave measurement is identical to its own, plus, during upgrades, the single upgrade target measurement read from the registry contract, which may join for full data synchronisation only and never as a voter. Node to node synchronisation runs over WSS (WebSocket over RA-TLS), because plain TCP is hard to route in complex networks. The database HTTP API is served on a Unix socket inside the enclave and has no external listener; the only consumer is the node's own gateway.

The framework host is the node's gateway to the application clients. It authenticates app clients with Google or Apple OAuth and performs an ML-KEM-768 key agreement during authentication. The client's key-negotiation public key participates in the OAuth flow itself: its SHA-256 hash rides in the ID token's nonce claim, under the provider's signature, and the host verifies the token and that binding before any session is created, so a key that did not go through the OAuth flow has no relation to the credential and a substituted key is rejected. The /auth response is signed with the node's RA-TLS identity and carries the identity certificate; the client verifies the quote chain, the measurement against the contract's node list, and the response signature before using the session, so the return values of session establishment are attestation-bound. The resulting session key, its expiry, and the user id are stored in the database, so any node can serve any session. Later traffic is authenticated by the session password alone, with no further attestation: only the TEE knows the session password, so a response that decrypts under it is thereby proven to come from the TEE. Every application request is decrypted with the session key and handed to the business library in the same process, as a raw byte stream through the event callbacks, and the response travels back through the same interface. The host is also the database client for the business library: it reaches its own node's database over the internal Unix socket and exposes a generic SQL interface to the library, so the library gets data storage without holding database credentials of its own.

**Business library** (a `.so` you provide). Loaded by the host at startup in one of two forms, selected by configuration (`RATLS_HOST_PLUGIN_MECHANISM`): a library implementing the stable C interface in `pluginapi/ratls_plugin.h`, or a Go plugin built with `-buildmode=plugin` against the Go contract in the `pluginapi` package, sharing the host's Go runtime. Both forms present the same event model and the same framework services to the business logic. `examples/business-plugin-go` is a complete reference implementation, an independent Go project carrying one business logic in both build forms, written so that authors of real business libraries can copy its shape.

**Registry contract** (`contracts/`). A Solidity contract that is the highest trust anchor of the system. It holds the one node measurement list (the same list nodes check each other against and app clients check the node they open a session with against), the upgrade target, and the shared configuration (RPC endpoint, chain id, node list, and further keys) with a version number that only increases. The contract owner delegates day to day management to a passkey (simulated here with a local P-256 key); the owner private key stays in cold storage and is only used to replace the passkey or in an emergency.

## Trust and configuration rules

- Peers connect only when both sides use the same resolved configuration. The configuration identity is bound into every RA-TLS certificate, and a mismatch refuses the connection.
- Configuration resolution starts from the manifest or, where the manifest has no entry, from the unsafe environment (`.env`). Once the contract holds a value, the contract wins permanently; nodes keep following the contract, including contract migration to a successor address. The resolved configuration is cached as a JSON file in the node's own encrypted directory, one cache file per node; the cache is the first dial pointer and the version comparison party, never a substitute for a live contract connection: a node whose first contract resolution fails (after retries) exits before serving. The configuration version comes from the contract and can only increase, which prevents rollback.
- Algorithms we control are post-quantum: node identity keys and certificates use ML-DSA-65, TLS key agreement uses X25519MLKEM768, and app session establishment uses ML-KEM-768. The exceptions are the parts we do not control: the SGX attestation signature, the OAuth providers' signatures, the passkey (P-256), and the contract owner's on-chain signature.
- The node stores its data on one encrypted filesystem path; its remaining paths are protected files. Which business library may be loaded, and which of its dependency libraries are packaged next to it, is decided by configuration protected in the manifest.

## Repository layout

| Path | Contents |
|---|---|
| `cmd/ratls-node` | combined node entrypoint: starts the node's two programs in the enclave |
| `cmd/rqlited` | database service binary (rqlite with RA-TLS wiring) |
| `cmd/ratls-host` | framework host (gateway) binary |
| `cmd/ratls-softauth` | issues software quote material for testing without SGX hardware |
| `internal/ratls` | RA-TLS: quote parsing and verification, in-memory ML-DSA identity, TLS configuration |
| `internal/registry` | the node measurement list and contract following configuration resolution |
| `internal/ratlsboot` | bootstrap shared by the node's programs |
| `internal/wstransport` | WSS node to node transport |
| `internal/appgw` | app gateway: OAuth verification, session store, database client over the node's internal Unix socket |
| `internal/host` | framework host: plugin loading, framework API for the library |
| `pluginapi` | the plugin contracts between host and business library: the C interface header and the Go contract module |
| `examples/business-plugin-go` | reference business library: an independent Go project, one logic in both build forms |
| `contracts` | the registry contract and its Hardhat tests |
| `docker` | image packaging: Dockerfile, build and finalize scripts, manifest, start scripts |
| `scripts` | end to end tests and performance tests |
| `tools` | test and benchmark helpers, and the operator tools of a deployment: `contract-calls` renders the unsigned contract payloads during the build, `contract-deploy` deploys the contract and broadcasts its setup calls with the operator's key |

## Prerequisites

Only machine-level prerequisites exist; everything else is arranged by the scripts themselves, and the steps below never ask for a tool to be installed or an artifact to be fetched by hand.

- Build machine: a Linux machine with Docker (where no Docker daemon runs, buildah is used instead), git, and network access to the image registries, the module proxies, the Gramine release and the chain RPC endpoint. Base system utilities (sh, curl, tar, sha256sum, openssl) are the only other assumption. The build needs no Go or Node.js toolchain: both run inside the image build, and the patched Gramine tree is downloaded and checksum-verified by the build itself.
- For the deployment steps: the target chain's RPC endpoint, and the contract owner's key, provided to the deployment tool as a key file or an environment variable at that moment. The key never enters any build.
- Run machine: an SGX machine with Docker. It receives exactly one file, the delivery bundle; it needs no repository checkout and builds nothing.

## Configuration

All deployment configuration lives in `.env` in the repository root; the committed file is the template, carrying unsafe example values for local use. Set the values for a deployment before building. Almost every value is baked into the signed manifest at finalize time and covered by the measurement. Exactly two values are not in any configuration file: a node's id and its advertised address, which the manifest declares as passthrough because they must differ per node; they are parameters of the start script, listed under "Run a node" below.

| Key | Required | Default in the template | What it controls |
|---|---|---|---|
| `CONTRACT_ADDR` | set by the deployment tool | placeholder `0x0000000000000000000000000000000000000001` | registry contract address baked into the manifest. The deployment tool writes the deployed address back into `.env`; nobody edits it by hand. |
| `REGISTRY_RPC` | yes, for a real deployment | `http://127.0.0.1:8545` | chain RPC endpoint baked into the manifest; also written back by the deployment tool. |
| `CHAIN_ID` | yes, for a real deployment | `31337` | chain id baked into the manifest; also written back by the deployment tool. |
| `NODES` | yes, for a real deployment | one entry, the template node | the deployment's node list: a JSON array with one entry per node, each entry carrying the node's unique `id` and its advertised `raft` address (bare `host:port`), for example `[{"id":"node1","raft":"node1.example:4002"},{"id":"node2","raft":"node2.example:4002"}]`. The finalize run's setup calls write this list into the contract as `ratls.config.nodes`; every node reads the one list from the contract and follows it, and a node recognises itself in the list by its id alone. This key is the list's only source. |
| `INITIAL_CONFIG_VERSION` | no | `0` | the configuration version a first contract deployment starts from, rendered into the deployment payload: `0` for a first deployment, or the predecessor contract's current version for a successor deployment, so the version sequence continues across the migration chain. |
| `GOOGLE_IDS`, `APPLE_IDS` | no | empty (accepts none) | accepted OAuth audiences, comma separated. |
| `GOOGLE_JWKS_URL`, `APPLE_JWKS_URL` | no | empty (the provider's published default) | the OAuth providers' JWKS endpoints, when a deployment must fetch the providers' signing keys from a specific address. |
| `TCB_POLICY` | no | empty | bootstrap TCB policy for DCAP collateral verification, as JSON (`{"allowedStatuses":[...],"qeAllowedStatuses":[...]}`): which TCB statuses are acceptable for a platform and for its quoting enclave. Once the registry contract holds a policy entry it replaces this value, under the same rules as every other configuration item. Empty means no bootstrap policy: until the contract provides one, only `UpToDate` is accepted for both. |
| `COLLATERAL_URL` | no | empty (the default Intel PCS endpoint) | base URL of the PCS endpoint DCAP collateral (TCB info, QE identity, revocation lists) is fetched from, for example `https://api.trustedservices.intel.com`. Collateral is always fetched from this endpoint and always evaluated; the contract value replaces this bootstrap value once read. |
| `NTP_SERVERS` | no | the public time servers in the template | NTP servers for the coordinated clock, comma separated. Once the registry contract holds an NTP entry it replaces this list, under the same rules as every other configuration item. |
| `PLUGIN_SHA256` | no | empty (not pinned) | SHA-256 of the business library; when set, the build fails if the packaged library hashes differently, so the library cannot change between the writing of this configuration and the build. Once packaged, the library is protected by the enclave measurement. |
| `PLUGIN_DEPS` | no | empty | dependency libraries of the business library that the enclave does not already provide, comma separated file names. The build copies exactly these next to the business library and the host loads them first, by full path; unlisted dependencies resolve at the enclave's own library paths. Example: the library depends on `a.so` and `b.so`, the enclave already provides `b.so`, so only `a.so` is listed. |
| `RATLS_HOST_PLUGIN_MECHANISM` | no | `capi` | the form the business library is built and loaded in: `capi` or `goplugin`. One declaration drives both the build and the host's loader; see "Writing a business library". |
| `RATLS_HOST_PLUGIN_SOURCE` | when the mechanism is `goplugin` | empty | the plugin project's source directory, relative to the repository root. A qualifying plugin project is an independent Go project with its own module, depending on the `pluginapi` contract module through a replace directive to the same source the host uses, and nothing else of the host's tree; the build compiles it with the same Go toolchain as the host. `examples/business-plugin-go` is such a project. |
| `GRAMINE_RELEASE_REPO` | no | `xnetsc/xtee` | the GitHub repository whose releases the build downloads the patched Gramine tree from. |

Node addresses never carry a scheme. The programs force `wss` for node synchronisation; the database API is on the node's internal Unix socket and has no network address. RPC and OAuth endpoints are external services and keep their schemes.

## Build

On the build machine, from a fresh clone, with `.env` set as above:

```sh
bash docker/build.sh
```

One command produces every build artifact in `docker/dist/`:

| File | Contents |
|---|---|
| `ratls-node.tar` | combined node image, in docker save format; not finalized yet |
| `ratls-node.tar.sha256` | checksum of the image file |
| `MeasurementRegistry.json` | deployable registry contract (ABI and bytecode) |
| `contract-deploy.json` | the contract deployment payload: deployment bytecode with the constructor argument appended, annotated with the contract name, the constructor signature and the decoded argument |
| `contract-deploy` | the deployment tool binary used by the deployment steps below |
| `start-node.sh` | SGX mode start script |
| `start-node-direct.sh` | direct test mode start script |
| `.env` | the configuration this build used |

This build does not sign the manifest and produces no measurement. The contract parameters in `.env` are still placeholders at this point, so the enclave is not finished yet.

The build downloads the patched Gramine tree published as a release asset of this repository for the patch state in `gramine-patches/` and verifies its SHA-256 before use (see `gramine-patches/README.md` for the naming rules). The asset is published by the repository's `gramine-release` workflow when the patch state changes; if the asset for the current patch state is not published yet, the build stops at that step, naming the missing asset, and rerunning the same command after publication completes the build.

## Deploy and finalize

Still on the build machine.

1. Deploy the contract, with the deployment tool from the build. It verifies that the RPC endpoint's actual chain id equals `--chain-id` and refuses, naming both, when they differ; deploys the contract from the deployment payload; confirms the receipt and the code at the new address; and writes `CONTRACT_ADDR`, `REGISTRY_RPC` and `CHAIN_ID` back into `.env`, so the next step needs no manual editing:

```sh
docker/dist/contract-deploy deploy --rpc https://... --chain-id 1 \
    --payload docker/dist/contract-deploy.json --key-file /path/to/owner-key
```

`--rpc`, `--chain-id` (decimal) and `--payload` are required. The key is given in exactly one of two forms: `--key-file PATH`, a file holding the hex private key, or `--key-env VAR`, the name of an environment variable holding it. The key is never printed, and it never reaches the build: the build's artifacts are unsigned payloads, and signing happens only here, in this tool, on this machine. `--env-file` names the file the chain values are written back to and defaults to `.env` in the repository root.

2. Finalize the artifacts:

```sh
bash docker/finalize.sh
```

Finalize rebuilds with signing enabled. Only this run generates the enclave signing key (kept in `docker/dist/enclave-key.pem`; replace it with your own key and finalize again for production), signs the manifest, and produces `docker/dist/measurements.json` with the node's one final measurement. Only now is the enclave actually built. The optional flags `--contract-addr`, `--rpc`, `--chain-id`, `--google-ids`, `--apple-ids`, `--plugin-sha256` and `--nodes` override the corresponding `.env` values for the run. The run also writes `docker/dist/contract-calls.json`, the ordered setup calls, and assembles the delivery bundle `docker/dist/ratls-node-bundle.tar.gz` (with `ratls-node-bundle.tar.gz.sha256` beside it): exactly the finalized `ratls-node.tar`, its checksum, `start-node.sh`, and `measurements.json`.

3. Broadcast the setup calls, in order, with the same tool and key. The tool checks that the calls document names this chain and that every call targets the deployed contract, broadcasts one call at a time, and verifies each receipt before sending the next. The first call registers the finalized measurement in the contract's node list; the second writes the deployment configuration, including the `NODES` list:

```sh
docker/dist/contract-deploy apply --rpc https://... --chain-id 1 \
    --calls docker/dist/contract-calls.json --key-file /path/to/owner-key
```

## Run a node

On each run machine, the whole flow is: receive the bundle, import the image, start the node. The run machine needs no repository checkout, and nothing in this section builds anything.

```sh
sha256sum -c ratls-node-bundle.tar.gz.sha256
tar -xzf ratls-node-bundle.tar.gz
cd ratls-node-bundle
./start-node.sh --node-id node1 --raft-adv node1.example:4002 --data-dir ./node1-data
```

Every value that differs per node is a parameter of the start script; a missing required parameter is reported by name, with what it is for, before anything is started, and there are no silent defaults for required parameters:

| Parameter | Required | What it is |
|---|---|---|
| `--node-id` | yes | this node's unique id: the `id` of its entry in the `NODES` list |
| `--raft-adv` | yes | this node's advertised node-to-node address, bare `host:port`: the `raft` of its entry in the `NODES` list. Its port is published on this host to the node's raft port |
| `--data-dir` | yes | host directory holding this node's data, mounted at `/data` and created when missing; a relative path is taken relative to the bundle directory |
| `--port` | no, default `3000` | host port published to the node's gateway port |
| `--name` | no, default `ratls-node` | container name |

The script verifies the image file against `ratls-node.tar.sha256`, loads it with `docker load` (the loaded image's tag is `ratls-node:latest`, exactly what the tar carries), and creates the `ratls-net` docker network when missing. Nothing is built, rendered or signed on the run machine: the signed manifest is inside the image. One bundle serves every node of the deployment, with the same measurement: repeat the same start on each node, with that node's own `--node-id`, `--raft-adv` and `--data-dir` (and its own `--port` and `--name` when several nodes share one host).

The SGX start script requires SGX hardware and refuses to start without it. The `start-node-direct.sh` script in `docker/dist` takes the same parameters and runs the same image under gramine-direct; it exists only for development testing, provides no SGX protection, and its behaviour and performance say nothing about the SGX deployment.

## Writing a business library

The host loads exactly one business library at startup. The library can take two forms, a C API form and a Go plugin form; both forms present the same event model and the same framework services to the business logic, and only the contract surface and the build differ. Which form a deployment uses is one declaration, described at the end of this section. `examples/business-plugin-go` is the reference implementation: an independent Go project that implements one notes service once and builds it in both forms.

### The event model (both forms)

There is no socket between the host and the business library. The host calls the library's start entry once; through that call the library receives the framework services and hands back three event callbacks. Application requests then reach the library as an in-process, connection-style event stream:

- A client arrives: the open callback carries only the host-assigned client id. Returning success accepts the client; returning failure refuses it, and the host ends it without further events.
- Content arrives: the data callback delivers the raw HTTP request byte stream for a client id, request head and body concatenated, in the order the host received them, over as many calls as the content takes. The host does not parse the stream; the library parses it itself. The request stream carries the authenticated user id in the `X-User-Id` header, set by the host from the session. Returning failure from the data callback kills that client: the host stops delivering its events and ends it.
- The library answers through the framework's send entry: the raw HTTP response byte stream for a client id, in as many calls as it takes, in call order.
- An empty payload is not symmetric. From the host, an empty data call only marks the client's request body complete: the client id stays usable, and the library answers as usual. From the library, an empty send is the end of the client: the host ends the connection, the id is retired, no further events arrive for it (not even the close callback), and there is no separate end signal.
- The close callback is the severed side: the host calls it when the client disconnected or the connection failed, to tell the library the client is dead, and the id is void from that moment. It is never the library's own closing: a library that ends a client with an empty send does not receive it.

Event order is guaranteed per client id. Events for different clients may arrive concurrently, so the callbacks must be safe under concurrent calls.

The framework services are the same in both forms: execute a write SQL statement, query with a read SQL statement (parameters bound to `?` placeholders; a query returns column names and rows), perform an outbound HTTP request, read the coordinated time (business logic that needs absolute time takes it from here, never from the system clock), ask whether the framework is initialised (the database is started and the SQL channel can accept business calls), and the client send entry above. The library holds no database credentials; the SQL interface is its storage.

### The C API form

The contract is the header `pluginapi/ratls_plugin.h`. The library is built with `-buildmode=c-shared` and loaded with dlopen. It exports the entry point `RatlsPluginStart` with the header's `RatlsPluginStartFunc` shape: the call receives the framework API table (`RatlsFrameworkAPI`, valid for the lifetime of the process) and stores a pointer to its event table (`RatlsPluginEvents`, which must likewise stay valid for the lifetime of the process) in the out parameter; a non-zero return aborts the host's startup. SQL parameters and results cross this surface as JSON text, and strings the framework returns are released with the table's `free_string` entry. A library written in Go in this form carries its own Go runtime; a library written in another language needs only to export the C ABI the header declares.

### The Go plugin form

The contract is the Go package in `pluginapi` (`contract.go`), a module of its own with no dependencies; a plugin project depends on exactly that module and on nothing else of the host's tree. The plugin is an independent Go project, built with `-buildmode=plugin` and loaded with `plugin.Open`, and it runs in the host's own Go runtime rather than bringing a second one. Its entry point is an exported variable or function named `RatlsPluginStart` of the contract's `StartFunc` type in the plugin's package main: the host calls it once with the framework interface, the plugin returns its events implementation, and a non-nil error aborts the host's startup.

`plugin.Open` admits a plugin only when every package the host and the plugin share was built from the same source, with the same Go toolchain and the same build settings, and refuses the load with an error naming the package otherwise. Both sides therefore reference the contract module's source identically (in this repository, by a replace directive to the `pluginapi` directory), and the plugin must be built with the same Go toolchain that built the host.

### Selecting the mechanism

`RATLS_HOST_PLUGIN_MECHANISM` in the deployment configuration names the form: `capi` (the default when unset) or `goplugin`; any other value is refused at build time and at host startup. The one declaration drives both sides: the build produces the packaged library in the named form, and the same value is rendered into the manifest, where the host reads it to choose its loader. Directory contents never select the mechanism.

The Go plugin form additionally requires `RATLS_HOST_PLUGIN_SOURCE`, a build-side setting that names the plugin project's source directory relative to the repository root; the build compiles that project with the same Go toolchain that builds the host. Which library is packaged, and which of its dependencies are packaged next to it, is configuration protected by the manifest, as described above (`PLUGIN_SHA256`, `PLUGIN_DEPS`).

## Tests

```sh
go build ./... && go vet ./... && go test ./...
(cd contracts && npx hardhat test)     # registry contract tests
bash scripts/e2e.sh                    # two combined nodes over WSS, gateways, plugin, app client flow
bash scripts/e2e-domain.sh             # same, with domain name node addresses throughout
bash scripts/e2e-contract.sh           # contract mode against a local chain: deployment, startup gate, migration, mismatch, the one list
bash scripts/e2e-upgrade.sh            # upgrade transition between node generations, end to end
bash scripts/e2e-attest.sh             # app client refuses a node whose measurement is not in its expected set
bash scripts/e2e-oauth-dns.sh          # OAuth via the production JWKS URLs, provider hostnames hijacked to a local real-shaped JWKS
bash scripts/perf-db.sh                # database performance: writes, batched writes, linearizable reads
bash scripts/perf-http.sh              # HTTP service performance: auth and application requests
```
