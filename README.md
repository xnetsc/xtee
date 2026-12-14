# xtee

xtee is a general purpose trusted execution environment framework. A node is one enclave running two programs together: a distributed SQLite database service and a stable framework host, both under Gramine on Intel SGX. The actual business logic ships as a replaceable shared library that the framework loads. The framework stays stable and provides the business library with a trusted environment: attested network channels, database storage through SQL, and authenticated app client traffic. The business library can change at any time without changing the framework.

The framework is the shell. The business library is the application.

## Components

**Combined node** (`cmd/ratls-node` starts `cmd/rqlited` and `cmd/ratls-host` in one enclave). There is one node type, one manifest, one measurement, one deployment unit.

The database service is rqlite (Raft replicated SQLite) extended with RA-TLS. Nodes authenticate each other with RA-TLS certificates that carry a DCAP quote; a node only accepts peers whose enclave measurement is identical to its own, plus, during upgrades, the single upgrade target measurement read from the registry contract, which may join for full data synchronisation only and never as a voter. Node to node synchronisation runs over WSS (WebSocket over RA-TLS), because plain TCP is hard to route in complex networks. The database HTTP API is served on a Unix socket inside the enclave and has no external listener; the only consumer is the node's own gateway.

The framework host is the node's gateway to the application clients. It authenticates app clients with Google or Apple OAuth and performs an ML-KEM-768 key agreement during authentication. The client's key-negotiation public key participates in the OAuth flow itself: its SHA-256 hash rides in the ID token's nonce claim, under the provider's signature, and the host verifies the token and that binding before any session is created, so a key that did not go through the OAuth flow has no relation to the credential and a substituted key is rejected. The /auth response is signed with the node's RA-TLS identity and carries the identity certificate; the client verifies the quote chain, the measurement against the contract's node list, and the response signature before using the session, so the return values of session establishment are attestation-bound. The resulting session key, its expiry, and the user id are stored in the database, so any node can serve any session. Later traffic is authenticated by the session password alone, with no further attestation: only the TEE knows the session password, so a response that decrypts under it is thereby proven to come from the TEE. Every application request is decrypted with the session key and forwarded in plaintext over a Unix socket to the business library, and the response travels back through the same channel. The host is also the database client for the business library: it reaches its own node's database over the internal Unix socket and exposes a generic SQL interface to the library, so the library gets data storage without holding database credentials of its own.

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
| `tools` | test and benchmark helpers |

## Build

Prerequisites: a Linux build machine with Docker (or buildah), Go, and Node.js with npm for the contract compile. Deployment configuration lives in `.env` in the repository root; the committed file carries unsafe example values for local use, so adjust it before building for a real deployment.

```sh
bash docker/build.sh
```

One command produces every build artifact in `docker/dist/`:

| File | Contents |
|---|---|
| `ratls-node.tar` | combined node image |
| `MeasurementRegistry.json` | deployable registry contract (ABI and bytecode) |
| `contract-deploy.json` | contract deployment payload: the bytecode with the ABI-encoded constructor argument appended, annotated with its function and decoded parameters for review before signing |
| `start-node.sh` | SGX mode start script |
| `start-node-direct.sh` | direct test mode start script |
| `.env` | the configuration this build used |

This build does not sign the manifest and produces no measurement. The contract parameters in `.env` are still placeholders at this point, so the enclave is not finished yet.

## Deploy and finalize

No build step uses a private key. Contract deployment and contract setup are unsigned payloads in JSON artifacts; the operator signs and broadcasts them with their own wallet.

1. Deploy the contract: sign and broadcast the `deploymentData` payload from `docker/dist/contract-deploy.json` as a contract-creation transaction. The file also carries the plain bytecode and the constructor argument (the initial configuration version, `INITIAL_CONFIG_VERSION` in `.env`) as separate fields, and annotates the payload with the function it invokes and its decoded parameters, so what gets signed can be reviewed first. Note the deployed contract address.
2. Finalize the artifacts with the deployed contract's parameters:

```sh
bash docker/finalize.sh --contract-addr 0x... --rpc https://... --chain-id 1
```

Finalize writes the parameters into `.env` and rebuilds with signing enabled. Only this run generates the enclave signing key (kept in `docker/dist/`, replace it with your own key and finalize again for production), signs the manifest, and produces `docker/dist/measurements.json` with the node's one final measurement. Only now is the enclave actually built.

3. Set the contract up: sign and broadcast the calls in `docker/dist/contract-calls.json` in order, with the contract owner's key. The calls register the final measurement in the contract's node list and write the deployment configuration: the RPC endpoint, the chain id, the node list, and the TCB policy, NTP server list and collateral URL when configured. Each call is annotated with its function, a description of what it does, and its decoded parameters. The file exists exactly when the finalize run was given a real contract address; a finalize run without one produces no calls file, and measurements and the signed manifest are produced either way.
4. Start the node from `docker/dist/`:

```sh
./start-node.sh    # the combined node, SGX mode
```

The SGX start script requires SGX hardware and refuses to start without it. The `start-node-direct.sh` script runs the same image under gramine-direct and exists only for development testing; direct mode provides no SGX protection, and its behaviour and performance say nothing about the SGX deployment.

## Configuration reference (`.env`)

| Key | Meaning |
|---|---|
| `CONTRACT_ADDR` | registry contract address (placeholder until deployed) |
| `INITIAL_CONFIG_VERSION` | configuration version a fresh contract deployment starts from, written into `contract-deploy.json` as the constructor argument. A first deployment uses 0; a successor deployment uses the predecessor's current `configVersion`, so the version sequence continues across the migration chain. |
| `REGISTRY_RPC` | chain RPC endpoint |
| `CHAIN_ID` | chain id |
| `RAFT_ADV` | advertised node-to-node address of the node, bare `host:port` |
| `GOOGLE_IDS`, `APPLE_IDS` | accepted OAuth audiences, comma separated |
| `TCB_POLICY` | bootstrap TCB policy for DCAP collateral verification, as JSON (`{"allowedStatuses":[...],"qeAllowedStatuses":[...]}`): which TCB statuses are acceptable for a platform and for its quoting enclave. Once the registry contract holds a policy entry it replaces this value, under the same rules as every other configuration item. Empty means no bootstrap policy: until the contract provides one, only `UpToDate` is accepted for both. |
| `COLLATERAL_URL` | base URL of the PCS endpoint DCAP collateral (TCB info, QE identity, revocation lists) is fetched from, for example `https://api.trustedservices.intel.com`. Collateral is always fetched from this endpoint and always evaluated; the contract value replaces this bootstrap value once read. Empty leaves the endpoint on the default Intel PCS endpoint. |
| `PLUGIN_SHA256` | optional SHA-256 of the business library; when set, the build fails if the packaged library hashes differently, so the library cannot change between the writing of the configuration and the build. Empty means not pinned. Once packaged, the library is protected by the enclave measurement. |
| `PLUGIN_DEPS` | dependency libraries of the business library that the enclave does not already provide, comma separated file names. The build copies exactly these next to the business library and the host loads them first, by full path; unlisted dependencies resolve at the enclave's own library paths. Example: the library depends on `a.so` and `b.so`, the enclave already provides `b.so`, so only `a.so` is listed. |

Node addresses never carry a scheme. The programs force `wss` for node synchronisation; the database API is on the node's internal Unix socket and has no network address. RPC and OAuth endpoints are external services and keep their schemes.

## Writing a business library

The contract between the framework and your library is `pluginapi/ratls_plugin.h`:

- Export `RatlsPluginStart(const char *socket_addr, const RatlsFrameworkAPI *api)`. A leading `@` in the socket address is an abstract Unix socket.
- Listen on that socket and serve HTTP. The host forwards decrypted application requests there, with the authenticated user id in the `X-User-Id` header.
- Use the framework API for everything else: `db_execute` and `db_query` run SQL against the node's database (parameters are JSON arrays bound to `?` placeholders; query results come back as JSON), and `http_request` performs outbound HTTP calls. Strings the framework returns are released with `free_string`.
- The entry point must not block before the socket is listening; the host waits for the socket to appear.

The Go form's contract is the `pluginapi` Go package: the plugin exports a start function of the contract's type, receives the same framework services, and answers with the same client event model; `examples/business-plugin-go` implements one notes service once and builds it in both forms. The host loads exactly one business library. Which library, which dependencies, and which loading mechanism, are configuration protected by the manifest, as described above.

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
