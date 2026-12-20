# xtee

xtee is a general purpose trusted execution environment framework. Its core is a node that runs inside one Intel SGX enclave under Gramine: a Raft-replicated SQLite database and the framework host in one program, serving application clients over an attested, session-encrypted channel, with the actual business logic loaded as a replaceable library. A registry contract on a chain is the node's trust anchor: it holds the node measurement list, the upgrade pairs, the shared configuration and the login key registrations, and a node takes its peers, its configuration and its login authority from that contract. The framework comes in two forms with the same capabilities: in the first form the framework is the executable and loads the business library; in the second, embedded form the framework is itself a library that an external host program loads. The one capability difference between the forms is generic outbound HTTP, which only the first form provides.

## Components

**Combined node** (`cmd/ratls`, built with no `ratls_embed` build tags). One program, one process, one manifest, one measurement, one deployment unit. The single process assembles the node's two halves in-process: the database half (`internal/rqlitedsvc`, rqlite with RA-TLS wiring) and the framework host (`internal/host`); no child process is created anywhere.

The database service is rqlite (Raft replicated SQLite) extended with RA-TLS. Nodes authenticate each other with RA-TLS certificates that carry a DCAP quote; a node only accepts peers whose enclave measurement is identical to its own, plus, during an upgrade, the measurement paired with its own in the registry contract's upgrade correspondence (see the upgrade flow under the registry contract below). Node to node synchronisation runs over WSS (WebSocket over RA-TLS), because plain TCP is hard to route in complex networks. The database HTTP API is served on a Unix socket inside the enclave and has no external listener; the only consumer is the node's own gateway.

The framework host is the node's gateway to the application clients. It serves exactly two login methods:

- OAuth. The host verifies an OIDC ID token from a configured provider (Google, Apple, or a deployment's own demo provider). The client's key-negotiation key participates in the OAuth flow itself: the SHA-256 hash of its key bytes rides in the token's nonce claim, under the provider's signature, and the host verifies the token and that binding before any session is created, so a key that did not go through the OAuth flow has no relation to the credential and a substituted key is rejected. Negotiation on this path is the one fixed type, the hybrid X25519MLKEM768 (RFC 10024); the path declares no negotiation type, there being no registered key to declare one against.
- Public-key login. The client takes a one-time challenge from `/auth/challenge` and presents a signature over that challenge alone, with a key whose registration stands in the registry contract. The method is always served; a key with no registration in the contract cannot log in, so the contract's registration state is the whole of the method's availability. The registration is keyed by the SHA-256 hash of the key's raw bytes and records the key's type and the list of negotiation types the key may use; the negotiation type a login presents must be in that list, and a presented key whose type judged from its bytes differs from the registered type is refused.

A login's content has two shapes, told apart by the body's own form: a JSON field form, and a JWT form, a JWS compact serialization of a token an external issuer signed. In the JWT form the client first takes the challenge, composes the login nonce from the negotiation type, the negotiation key and the challenge, and carries the composed nonce to the issuer as the nonce of its login there; the issuer signs the composed nonce into the token's nonce claim. A public-key-signed token is verified against the issuer's registered login key, the session's user id is the token's subject and the provider is its issuer. An HMAC-signed token names the session whose key signed it in its `kid` header and is verified against that session's key, so the first session that can root such tokens is one a public-key-signed login established.

Every successful login ends in the same session establishment. The `/auth` response carries the session id, the negotiation key, the expiry, the user id, and a bare DCAP quote obtained for this exchange, whose report data is the SHA-512 hash of the negotiation key bytes. The negotiation key is the node's ephemeral negotiation public key itself for the Diffie-Hellman groups, and the encapsulation ciphertext for ML-KEM and the hybrid groups. No certificate and no response signature are involved: the client verifies the quote, compares its measurement against the contract's node list, and compares the report data against the hash of the negotiation key it received, so a negotiation key substituted on the way cannot match the report data the hardware signed. The session key is derived from the negotiated shared secret by PBKDF2-HMAC-SHA256, with the session id as the salt and 1,600,000 iterations; the negotiated secret itself is never used as the session key. The session record (key, expiry, user id, and the login details of its creation) is stored in the database, so any node can serve any session. Later traffic travels in envelopes sealed under the session key, each request carrying a per-session sequence number; a sequence that was already used is refused before the request reaches the business logic. Every application request is decrypted with the session key and handed to the business library in the same process, as a raw byte stream through the event callbacks, and the response travels back through the same interface.

The host is also the node's OIDC identity provider. It keeps the cluster's signing key as replicated database state (deleting the state row yields a new key at the next leader start), generates the issuer documents once at the key's creation (the discovery document, the JWKS, and the cloud registration material) and stores them in the state row; the document outlets serve the stored originals. The signing algorithm is read at the key's creation from the contract configuration entry `ratls.config.oidcSigningAlg` and defaults to `ecdsa_secp256r1_sha256`. The host's whole part in the feature is providing the registration documents, signing tokens locally and maintaining the signing key and the TLS chain; what a token is spent on (exchanging it for cloud credentials, calling a KMS, using keys) is the business library's own work, through the JWT interface suite and the generic HTTP callback.

The host is also the database client for the business library: it reaches its own node's database over the internal Unix socket and exposes a generic SQL interface to the library, so the library gets data storage without holding database credentials of its own.

**Business library** (a `.so` you provide). Loaded by the host at startup in one of two build forms, selected by configuration (`RATLS_HOST_PLUGIN_MECHANISM`): a library implementing the stable C interface in `pluginapi/ratls_plugin.h`, or a Go plugin built with `-buildmode=plugin` against the Go contract in the `pluginapi` package, sharing the host's Go runtime. Both build forms present the same event model and the same framework services to the business logic. `examples/business-plugin-go` is a complete reference implementation, an independent Go project carrying one business logic in both build forms, written so that authors of real business libraries can copy its shape.

**Registry contract** (`contracts/`). A Solidity contract that is the highest trust anchor of the system. It holds the one node measurement list (the same list nodes check each other against and app clients check the node they open a session with against), the upgrade pairs (each current measurement paired with the measurement that succeeds it), the login key registrations of the public-key login, and the shared configuration (RPC endpoint, chain id, node list, and further keys) with a version number that only increases. The upgrade pairs drive the cluster handover: nodes of the successor measurement join as non-voters and synchronise, each is promoted to voter once it has replicated through the leader's commit index, and the transition completes when the successor generation holds at least as many fully synced voters as the old generation, after which the old generation shuts down. Day to day management is delegated to a passkey, a P-256 key that acts by presenting a signature to the contract's `executeWithPasskey` entry; the passkey cannot replace itself, cannot transfer ownership and cannot set a successor. The owner key can perform every operation, including replacing the passkey; it stays in cold storage and is used only to replace the passkey or in an emergency.

## Trust and configuration rules

- Peers connect only when both sides use the same resolved configuration. The configuration identity is bound into every RA-TLS certificate, and a mismatch refuses the connection.
- Configuration resolution starts from the manifest or, where the manifest has no entry, from the unsafe environment (`.env`). Once the contract holds a value, the contract wins permanently; nodes keep following the contract, including contract migration to a successor address. The resolved configuration is cached as a JSON file in the node's own encrypted directory, one cache file per node; the cache is the first dial pointer and the version comparison party, never a substitute for a live contract connection: a node whose first contract resolution fails (after retries) exits before serving. The configuration version comes from the contract and can only increase, which prevents rollback.
- Algorithms we control are post-quantum where the carrying standard provides them: node identity keys and certificates use ML-DSA-65, TLS key agreement uses X25519MLKEM768, and OAuth session establishment uses the fixed hybrid X25519MLKEM768. Public-key login negotiates a type the client chooses from the list registered for its key; the negotiation menu is drawn from the TLS standards (the three RFC 10024 hybrids, the named elliptic curves including secp256k1, x25519, x448, and the ffdhe groups). The exceptions are the parts we do not control: the SGX attestation signature, the OAuth providers' signatures, the passkey (P-256), and the contract owner's on-chain signature.
- The node stores its data on one encrypted filesystem path; its remaining paths are protected files. Which business library may be loaded, and which of its dependency libraries are packaged next to it, is decided by configuration protected in the manifest.
- The node's TLS root set is the merge of two bundles. The local bundle ships with the deployment, integrity-protected in the manifest's trusted files under a renamed path no TLS library searches (`/app/ca-bundle.local.pem`); it is a merge source and is not reachable at any standard CA path. The contract may publish a second bundle through the `ratls.config.caBundleUrl` and `ratls.config.caBundleHash` entries: a node fetches the bundle from the URL, verifies its SHA-256 against the hash entry, and only then adopts it. A dedicated directory on the node's encrypted data volume is mounted at the system CA location (`/etc/ssl/certs`), so what any program reading the standard CA path sees is that directory's content, never the image's own CA directory. At startup the node checks the directory: when the merged bundle file is absent it merges the local bundle with the currently adopted contract bundle (the local bundle alone when none is adopted yet), writes the merged bundle there, and records beside it the hash of the contract bundle merged in; whenever a newly adopted contract bundle's hash differs from the record, it re-merges from the two pristine sources and rewrites file and record. The merge deduplicates by certificate, so a root present in both bundles, or repeated in one, appears once. The framework's own outbound TLS verifies against the same merged set. Nothing about the contract bundle enters any manifest or trusted file: changing it changes no measurement, and a failed adoption (an unreachable URL, a hash mismatch) changes nothing on disk and keeps the previously adopted set.

## Repository layout

| Path | Contents |
|---|---|
| `cmd/ratls` | the framework's one entrypoint package: with no `ratls_embed` build tags it builds the combined node (one process assembling the database half and the framework host in-process); with `-tags "ratls_embed ratls_embed_capi"` and `-buildmode=c-shared`, or `-tags "ratls_embed ratls_embed_goplugin"` and `-buildmode=plugin`, it builds the embedded form's library; the third route imports the same packages in source |
| `cmd/rqlited` | the upstream rqlite server command, retained from the rqlite tree; the node's database half is `internal/rqlitedsvc`, run in-process by `cmd/ratls` |
| `cmd/ratls-host` | the framework host as a standalone binary; the combined node runs the same host in-process, and the standalone binary is what the end to end scripts drive |
| `cmd/ratls-softauth` | issues software quote material for testing without SGX hardware |
| `internal/ratls` | RA-TLS: quote parsing and verification, in-memory ML-DSA identity, TLS configuration |
| `internal/registry` | the node measurement list and contract following configuration resolution |
| `internal/ratlsboot` | bootstrap shared by the node's programs, including the upgrade handover |
| `internal/rqlitedsvc` | the database half of the combined node: rqlite with RA-TLS wiring, run in-process |
| `internal/wstransport` | WSS node to node transport |
| `internal/appgw` | app gateway: OAuth and public-key login verification, the JWT login forms, session store, database client over the node's internal Unix socket |
| `internal/appclient` | the app client side of session establishment: login, quote verification against the contract record, session key derivation |
| `internal/host` | framework host: plugin loading, framework API for the library |
| `internal/libnode` | the framework's embedded form: the node assembled as a library behind the `initapi` contract |
| `internal/oidckms` | the node's own OIDC identity provider: the cluster signing key, the stored issuer documents, local JWT signing |
| `internal/plugindata` | the business library's file capability store behind the host's file entries |
| `pluginapi` | the plugin contracts between host and business library: the C interface header and the Go contract module |
| `initapi` | the embedded form's contract between an embedding host program and the framework library: the C interface header (`ratls_init.h`) and the Go contract module; the bootstrap is the zero-parameter `Init` (symbol `RatlsInit`), teardown the zero-parameter `Finit` |
| `examples/business-plugin-go` | reference business library: an independent Go project, one logic in both build forms |
| `examples/embed-host` | reference embedding host programs for the embedded form's three routes, with the driver that runs the full scenario against each |
| `examples/demo-client` | the hardware demo's client page |
| `contracts` | the registry contract and its Hardhat tests |
| `docker` | image packaging for both forms: the combined node's Dockerfile, build and finalize scripts, manifest and start scripts, the embedded form's own parallel set (Dockerfile.embed, build-embed, finalize-embed, start-embed, start-embed-direct and run-embed, and its own manifest template under `docker/manifests`), and the hardware demo's pack and run scripts (demo-pack, demo-run) |
| `deploy` | the host deployment forms without containers: `deploy/host` (the combined node's single file `ratls-node-host.sh`) and `deploy/host-embed` (the embedded form's single file `ratls-embed-host.sh`), each with the `build-single.sh` that generates it, and `deploy/kernel` with the host kernel step |
| `scripts` | end to end tests and performance tests |
| `tools` | test and benchmark helpers, and the operator tools of a deployment: `contract-calls` renders the unsigned contract payloads during the build (including the login key setup calls, its `login-keys` subcommand), `contract-deploy` deploys the contract and broadcasts its setup calls with the operator's key, `demo-oauth` and `demo-collateral` are the hardware demo's servers |

## Local test mode

This mode runs one node of this repository on a single machine, for local testing only. The node runs under gramine-direct, Gramine's non-SGX runner: no SGX hardware is involved, there is no SGX protection of any kind, and the run's behaviour and performance say nothing about a production deployment. One command drives the whole flow, and it takes no operator input at all: the chain, the key, the quote material and the start parameters are all local test material the scripts supply and manage themselves (the production mode's chain and key are the operator's own; nothing in this section applies to it). The driver covers the combined node only; the embedded form's local testing is its own pair of flows, described under "The embedded form".

### Prerequisites

One machine with Docker, git, and network access to the image registries and the module proxies. Base system utilities (sh, curl, tar, sha256sum, openssl) are the only other assumption. No SGX hardware, no chain and no key are needed: the driver arranges all three.

### Configuration

The mode reads the same `.env` in the repository root as the production mode; the committed file is the template. The keys that carry a local run:

| Key | Local meaning |
|---|---|
| `NODES` | the deployment's node list, a JSON array of raft address strings (bare `host:port`), one per node. The list carries addresses only: a node's id is generated by the node itself and appears in no configuration. In `.env` the value is written with its double quotes escaped, as the template's line shows, because the file is sourced as shell. The driver starts the list's first entry; further entries are started by hand as described below. |
| `REGISTRY_RPC`, `CHAIN_ID`, `CONTRACT_ADDR` | the chain configuration start. The template values already name the local chain (`http://127.0.0.1:8545`, chain id `31337`); the deployment tool writes the deployed contract address back, and the driver points the RPC value at the chain container's name, which is the address the node itself can reach. Nobody edits these by hand in this mode. |
| `COLLATERAL_URL` | the collateral endpoint the node fetches the platform's DCAP collateral from. The driver sets it to the local endpoint it starts, which serves the generated software platform's documents. |
| `NTP_SERVERS` | NTP servers for the coordinated clock, comma separated; the template's public servers are the local default. |
| `TCB_POLICY` | bootstrap TCB policy for collateral verification, as JSON; empty means no bootstrap policy. |
| `RATLS_HOST_PLUGIN_MECHANISM`, `RATLS_HOST_PLUGIN_SOURCE` | which form the business library is built and loaded in (`capi` or `goplugin`, with the plugin project's directory for `goplugin`); the same declaration as in production, see "Writing a business library". |
| `PLUGIN_SHA256`, `PLUGIN_DEPS` | the packaged business library's pin and its packaged dependency libraries, exactly as in production. |
| `GOOGLE_IDS`, `APPLE_IDS`, `GOOGLE_JWKS_URL`, `APPLE_JWKS_URL` | accepted OAuth audiences and JWKS endpoints; only relevant when a local run exercises the OAuth flow. |
| `INITIAL_CONFIG_VERSION` | the configuration version the local deployment starts from; `0` for a local run. |
| `GRAMINE_RELEASE_REPO` | the GitHub repository whose releases the build downloads the patched Gramine tree from. |

Everything `.env` carries, and everything rendered from it into the manifest, governs initialization only. A node starts from those values; the first time it reads the contract it adopts the contract's configuration and stores it in its own data directory, and from then on it uses only that stored copy, refreshing it from the contract as it follows. The `.env` values are not consulted again, unless the node is run again from the initial state, with a fresh data directory. The node list follows the same rule with one refinement: a node uses the list rendered into its manifest until the contract's list is non-empty; from the first non-empty contract list on, the contract is the list's only source.

### Run it

From a fresh clone:

```sh
bash docker/direct-up.sh
```

The driver performs the whole flow itself:

1. Builds the repository with the one build command (`bash docker/build.sh`), which produces the deployment payload, the deployment tool, the setup-call renderer and the software quote tool in `docker/dist/`.
2. Starts the chain: the repository's own Hardhat project's local node (chain id `31337`), in a container, and waits until it answers. (When a chain with id `31337` already answers on port `8545`, the driver uses it instead.)
3. Writes the local test key (the Hardhat local node's published test account key, the same well-known key this repository's tests use) into its work directory.
4. Deploys the registry contract to the local chain with the deployment tool, which writes the chain configuration start back into `.env`.
5. Generates the software quote authority once per work directory (a measurement, the node's quote file, and the platform collateral documents) with the build's `ratls-softauth` tool, and starts a small local endpoint serving the collateral documents at the paths the verifier fetches them from.
6. Builds a second time, so the deployed contract address and the local endpoints are rendered into the image and the manifest.
7. Renders the setup calls with the build's `contract-calls` tool and broadcasts them with the deployment tool: the measurement is registered and the configuration, including the `NODES` list, is written into the contract.
8. Starts the node list's first entry with `start-node-direct.sh`, supplying every parameter itself, and waits until the gateway serves at `http://127.0.0.1:3000`.

The driver's state lives in its work directory, `docker/dist/direct/`: the test key, the quote authority, the rendered setup calls, the node log (`node.log`) and the node's data directory. Rerunning the driver deploys a fresh registry contract; when the deployment changes, the node's data directory is reset, because a node that has adopted a configuration follows the copy in its own data directory and would otherwise keep following the previous deployment. Remove the work directory to start from nothing.

### Further nodes, stopping, cleaning up

Each further entry of the `NODES` list is started with one call, with that entry's own values:

```sh
./docker/start-node-direct.sh --raft-adv node2:4002 \
    --data-dir /path/to/fresh-data --port 3001 --name node2 \
    --soft-node-file /path/to/docker/dist/direct/authority/node-node.json
```

Every value that differs per node is a parameter; a missing required parameter is reported by name, with what it is for, before anything is started, and there are no silent defaults for required parameters:

| Parameter | Required | What it is |
|---|---|---|
| `--raft-adv` | yes | this node's advertised node-to-node address, bare `host:port`: the `raft` of its entry in the `NODES` list. Its port is published on this host to the node's raft port |
| `--data-dir` | yes | host directory holding this node's data, mounted at `/data` and created when missing; a relative path is taken relative to the script's directory |
| `--port` | no, default `3000` | host port published to the node's gateway port |
| `--name` | no, default `ratls-node` | container name; on one host, name each node after its raft host so the entries reach each other |
| `--soft-node-file` | no | path of this node's software quote file, mounted into the container at the path the manifest's quote source reads. The driver always passes it; without a quote file the node cannot attest |

Stop the node with `docker rm -f <container name>`, and the local chain and collateral endpoint with `docker rm -f ratls-direct-chain ratls-direct-collateral`.

### How this mode differs from production mode

- No signing: there is no enclave signing key, no signed manifest and no SGX measurement. The measurement registered in the contract is a generated software measurement, registered through the same setup calls.
- Quotes are software quotes, issued into a generated node file by the build's `ratls-softauth` tool, instead of SGX quotes; collateral comes from the driver's local endpoint serving the generated documents, instead of a PCS endpoint.
- No image file is exported and no delivery bundle is assembled: the unsigned image the build produces is run on the machine that built it.
- There is no build machine and run machine split: one machine does everything.
- The chain and the key are local test material the scripts supply, not operator inputs.
- The node runs under gramine-direct, not inside an SGX enclave.

## Production mode

### Prerequisites

Only machine-level prerequisites exist; everything else is arranged by the scripts themselves, and the steps below never ask for a tool to be installed or an artifact to be fetched by hand.

- Build machine: a Linux machine with Docker (where no Docker daemon runs, buildah is used instead), git, and network access to the image registries, the module proxies, the Gramine release and the chain RPC endpoint. Base system utilities (sh, curl, tar, sha256sum, openssl) are the only other assumption. The build needs no Go or Node.js toolchain: both run inside the image build, and the patched Gramine tree is downloaded and checksum-verified by the build itself.
- For the deployment steps: the target chain's RPC endpoint, and the contract owner's key, provided to the deployment tool as a key file or an environment variable at that moment. The key never enters any build.
- Run machine: an SGX machine with Docker. It receives exactly two files, the delivery bundle and the `ratls-node-bundle.tar.gz.sha256` checksum that stands beside it; it needs no repository checkout and builds nothing.

### Configuration

All deployment configuration lives in `.env` in the repository root; the committed file is the template, carrying unsafe example values for local use. Set the values for a deployment before building. Almost every value is baked into the signed manifest at finalize time and covered by the measurement. Exactly one value is in no configuration file: a node's advertised address, which the manifest declares as passthrough because it must differ per node; it is a parameter of the start script, listed under "Run a node" below. A node's id is generated by the node itself and is not configured anywhere.

Everything `.env` carries, and everything rendered from it into the manifest, governs initialization only. A node starts from those values; the first time it reads the contract it adopts the contract's configuration and stores it in its own encrypted data directory, and from then on it uses only that stored copy, refreshing it from the contract as it follows. The `.env` values and the manifest are not consulted again, unless the node is run again from the initial state, with a fresh data directory. Changing any configuration of an already initialized node (the node list, the NTP servers, any other item) therefore goes through the contract, never through editing `.env` and restarting; for the node list that is the deployment tool's update command under "Deploy and finalize". To start over from `.env`, wipe the node's data directory and run it again.

| Key | Required | Default in the template | What it controls |
|---|---|---|---|
| `CONTRACT_ADDR` | set by the deployment tool | placeholder `0x0000000000000000000000000000000000000001` | registry contract address baked into the manifest. The deployment tool writes the deployed address back into `.env`; nobody edits it by hand. |
| `REGISTRY_RPC` | yes, for a real deployment | `http://127.0.0.1:8545` | chain RPC endpoint baked into the manifest; also written back by the deployment tool. |
| `CHAIN_ID` | yes, for a real deployment | `31337` | chain id baked into the manifest; also written back by the deployment tool. |
| `NODES` | yes, for a real deployment | one entry, the template node | the deployment's node list: a JSON array with one entry per node, each entry the node's advertised raft address (bare `host:port`), for example `["node1.example:4002","node2.example:4002"]`. The list carries addresses only: a node's id is generated by the node itself and appears in no configuration. This key feeds two places with the same value: the deployment's setup calls write it into the contract as `ratls.config.nodes`, and the build renders it into the manifest as the node's initial local list. A node uses the local list until the contract's list is non-empty; from then on the contract is the list's only source, and every node follows the one list from the contract. This key is the list's only operator-side source. In `.env` the value is written with its double quotes escaped, as the template's line shows, because the file is sourced as shell; the build refuses a value whose quotes did not survive, naming the problem. |
| `INITIAL_CONFIG_VERSION` | no | `0` | the configuration version a first contract deployment starts from, rendered into the deployment payload: `0` for a first deployment, or the predecessor contract's current version for a successor deployment, so the version sequence continues across the migration chain. |
| `GOOGLE_IDS`, `APPLE_IDS` | no | empty (accepts none) | accepted OAuth audiences, comma separated. |
| `GOOGLE_JWKS_URL`, `APPLE_JWKS_URL` | no | empty (the provider's published default) | the OAuth providers' JWKS endpoints, when a deployment must fetch the providers' signing keys from a specific address. |
| `DEMO_IDS` | no | empty (accepts none) | accepted audiences of the demo provider: a deployment's own OAuth server (the hardware demo's `demo-oauth`), verified as its own provider. Like every OAuth value here it is rendered into the signed manifest at finalize time and covered by the measurement; it is not a contract configuration item and not a runtime passthrough. |
| `DEMO_JWKS_URL` | no | empty | the demo provider's JWKS endpoint: the address the node fetches that server's signing keys from. |
| `DEMO_ISSUER` | no | empty | the demo provider's issuer identifier: that server's own service address, the `iss` its tokens must carry. |
| `TCB_POLICY` | no | empty | bootstrap TCB policy for DCAP collateral verification, as JSON (`{"allowedStatuses":[...],"qeAllowedStatuses":[...]}`): which TCB statuses are acceptable for a platform and for its quoting enclave. Once the registry contract holds a policy entry it replaces this value, under the same rules as every other configuration item. Empty means no bootstrap policy: until the contract provides one, only `UpToDate` is accepted for both. |
| `COLLATERAL_URL` | no | empty (the default Intel PCS endpoint) | base URL of the PCS endpoint DCAP collateral (TCB info, QE identity, revocation lists) is fetched from, for example `https://api.trustedservices.intel.com`. Collateral is always fetched from this endpoint and always evaluated; the contract value replaces this bootstrap value once read. |
| `PCCS_URL` | no | empty (the Intel PCS endpoint baked into the image) | PCCS URL for DCAP quote generation, as the full certification API root, for example `https://api.trustedservices.intel.com/sgx/certification/v4/`: the endpoint the quote provider fetches the platform's PCK certificate chain from when a quote is generated. A separate key from `COLLATERAL_URL`, because the two name the same service for different consumers in different shapes: the collateral key is a base URL the node's verifier appends document paths to, this key is the versioned API root the quote provider outside the enclave is configured with. It has three sources, in order: the Intel PCS endpoint baked into the image's QCNL configuration; this key, rendered by the entrypoint into that configuration before the AESM service first starts; and the contract's `ratls.config.pccsUrl` entry, which the finalize run's setup calls write from this same key and which replaces the earlier sources once the node adopts it, under the same rules as every other configuration item. On adoption the node publishes the value to the container entrypoint, which rewrites the QCNL configuration and restarts the AESM service, so quotes generated afterwards are generated against the adopted endpoint. |
| `NTP_SERVERS` | no | the public time servers in the template | NTP servers for the coordinated clock, comma separated. Once the registry contract holds an NTP entry it replaces this list, under the same rules as every other configuration item. |
| `OIDC_SIGNING_ALG` | no | empty (no contract entry written) | the signing algorithm the node's own OIDC issuer creates its signing key under, as a TLS-standard algorithm name: one of `rsa_pkcs1_sha256`, `rsa_pkcs1_sha384`, `rsa_pkcs1_sha512`, `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512`, `mldsa65`. The finalize run's setup calls write it as the contract's `ratls.config.oidcSigningAlg` entry. Empty writes no entry, and the issuer then creates its key under the default `ecdsa_secp256r1_sha256`. The entry is read only at the key's creation: a key that already stands keeps the algorithm it was created under, whatever the entry later says. |
| `CA_BUNDLE_URL` and `CA_BUNDLE_HASH` | no | empty (no contract entries written) | a pair, supplied together or not at all: the URL the contract's own CA root bundle is fetched from, and the SHA-256 of that bundle's bytes in hex. The finalize run's setup calls write them as the contract's `ratls.config.caBundleUrl` and `ratls.config.caBundleHash` entries. A node that adopts the pair fetches the bundle, verifies its SHA-256 against the hash entry before adopting it, and merges it with its local bundle (see "Trust and configuration rules"); a bundle that fails verification is not adopted and the previously adopted set stays in force. Empty writes no entries, and the node's root set is then its local bundle alone. The pair can also be written or changed later with `setConfig`, like every other configuration entry; a state carrying only one of them is malformed and the node refuses it by name. |
| `PLUGIN_SHA256` | no | empty (not pinned) | SHA-256 of the business library; when set, the build fails if the packaged library hashes differently, so the library cannot change between the writing of this configuration and the build. Once packaged, the library is protected by the enclave measurement. |
| `PLUGIN_DEPS` | no | empty | dependency libraries of the business library that the enclave does not already provide, comma separated file names. The build copies exactly these next to the business library and the host loads them first, by full path; unlisted dependencies resolve at the enclave's own library paths. Example: the library depends on `a.so` and `b.so`, the enclave already provides `b.so`, so only `a.so` is listed. |
| `RATLS_HOST_PLUGIN_MECHANISM` | no | `capi` | the form the business library is built and loaded in: `capi` or `goplugin`. One declaration drives both the build and the host's loader; see "Writing a business library". |
| `RATLS_HOST_PLUGIN_SOURCE` | when the mechanism is `goplugin` | empty | the plugin project's source directory, relative to the repository root. A qualifying plugin project is an independent Go project with its own module, depending on the `pluginapi` contract module through a replace directive to the same source the host uses, and nothing else of the host's tree; the build compiles it with the same Go toolchain as the host. `examples/business-plugin-go` is such a project. |
| `GRAMINE_RELEASE_REPO` | no | `xnetsc/xtee` | the GitHub repository whose releases the build downloads the patched Gramine tree from. |

Node addresses never carry a scheme. The programs force `wss` for node synchronisation; the database API is on the node's internal Unix socket and has no network address. RPC and OAuth endpoints are external services and keep their schemes.

### Build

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
| `contract-calls` | the setup-call rendering tool the build itself uses (the local test mode's driver uses it too) |
| `ratls-softauth` | the software quote authority tool (used by the local test mode) |
| `demo-oauth` | the hardware demo's OAuth server (see "Hardware demo") |
| `demo-collateral` | the hardware demo's collateral service (see "Hardware demo") |
| `e2e-appclient` | the reference application client the end-to-end scripts drive against a deployment |
| `e2e-jwks` | the end-to-end scripts' test identity provider: serves a JWKS document and mints provider-shaped identity tokens |
| `start-node.sh` | production start script |
| `update-kernel.sh` | the host kernel step the start script runs first (see "Run a node") |
| `start-node-direct.sh` | the local test mode's start script (see "Local test mode") |
| `.env` | the configuration this build used |

This build does not sign the manifest and produces no measurement. The contract parameters in `.env` are still placeholders at this point, so the enclave is not finished yet.

The build downloads the patched Gramine tree published as a release asset of this repository for the patch state in `gramine-patches/` and verifies its SHA-256 before use (see `gramine-patches/README.md` for the naming rules). The asset is published by the repository's `gramine-release` workflow when the patch state changes; if the asset for the current patch state is not published yet, the build stops at that step, naming the missing asset, and rerunning the same command after publication completes the build. A verified asset is kept in a local cache (`docker/.gramine-cache/`) keyed by the patch state, and later builds verify and reuse it instead of downloading again. Inside the image build, the Go module download probes the public module proxies and uses the fastest one that answers, falling back to `goproxy.cn` when none does; no operator setting is involved in either behaviour. The embedded form's build (`docker/build-embed.sh`) shares both behaviours.

### Deploy and finalize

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

Finalize rebuilds with signing enabled. Only this run generates the enclave signing key (kept in `docker/dist/enclave-key.pem`; replace it with your own key and finalize again for production), signs the manifest, and produces `docker/dist/measurements.json` with the node's one final measurement. Only now is the enclave actually built. The optional flags `--contract-addr`, `--rpc`, `--chain-id`, `--google-ids`, `--apple-ids`, `--demo-ids`, `--demo-jwks-url`, `--demo-issuer`, `--plugin-sha256` and `--nodes` override the corresponding `.env` values for the run. The run also writes `docker/dist/contract-calls.json`, the ordered setup calls, and assembles the delivery bundle `docker/dist/ratls-node-bundle.tar.gz` (with `ratls-node-bundle.tar.gz.sha256` beside it): exactly the finalized `ratls-node.tar`, its checksum, `start-node.sh`, `update-kernel.sh`, and `measurements.json`.

3. Broadcast the setup calls, in order, with the same tool and key. The tool checks that the calls document names this chain and that every call targets the deployed contract, broadcasts one call at a time, and verifies each receipt before sending the next. The first call registers the finalized measurement in the contract's node list; the second writes the deployment configuration, including the `NODES` list:

```sh
docker/dist/contract-deploy apply --rpc https://... --chain-id 1 \
    --calls docker/dist/contract-calls.json --key-file /path/to/owner-key
```

The login key registrations of the public-key login are rendered by the `contract-calls` tool's `login-keys` subcommand and broadcast the same way, with the manager's key.

#### Change the node list later

The `.env` file stays the operator-side home of the node list after deployment. To change the list, edit `NODES` in `.env` and run the tool once more; it reads the chain configuration start and the list from `.env`, compares the list with the one the contract holds, and writes the new list through the contract's configuration path at a higher configuration version. The contract is not redeployed, and every running node picks the new list up through configuration following; no node ever reads a local list at runtime beyond its initialization values.

```sh
docker/dist/contract-deploy update-nodes --key-file /path/to/owner-key
```

When the contract's list already matches `.env`, the tool reports that and sends nothing.

### Run a node

On each run machine, the whole flow is: receive the bundle, import the image, start the node. The run machine needs no repository checkout, and nothing in this section builds anything.

```sh
sha256sum -c ratls-node-bundle.tar.gz.sha256
tar -xzf ratls-node-bundle.tar.gz
cd ratls-node-bundle
./start-node.sh --raft-adv node1.example:4002 --data-dir ./node1-data
```

Every value that differs per node is a parameter of the start script; a missing required parameter is reported by name, with what it is for, before anything is started, and there are no silent defaults for required parameters:

| Parameter | Required | What it is |
|---|---|---|
| `--raft-adv` | yes | this node's advertised node-to-node address, bare `host:port`: the `raft` of its entry in the `NODES` list. Its port is published on this host to the node's raft port |
| `--data-dir` | yes | host directory holding this node's data, mounted at `/data` and created when missing; a relative path is taken relative to the bundle directory |
| `--port` | no, default `3000` | host port published to the node's gateway port |
| `--name` | no, default `ratls-node` | container name |

Before anything is started, the script runs the bundle's `update-kernel.sh` on this host: the kernel step. The node needs the host kernel to carry the fix for the SGX driver's EAUG/EREMOVE data race (a page removed while a fault on it is being served can leave a dangling PTE to a freed EPC page, after which the enclave thread that touches the page never returns; under this node's page churn that wedges a few percent of starts on stock kernels). The step checks the running kernel for the fix by disassembly. A kernel that already carries it makes the step a no-op. Otherwise the step downloads the fixed kernel's packages from this repository's `kernel-6.8.0-151-sgxfix` release, verifies their SHA-256 sums against the values compiled into the script, installs them, and sets the fixed kernel as the boot target, with the previously running kernel kept in the boot menu as the fallback entry; it then prints a prominent reboot demand and the start script stops without starting the node, because the fix is not in effect until the host reboots. Nothing asks anyone to run the start script again by hand: before it stops, the start script registers a systemd unit, `ratls-node-autostart.service`, whose start command is the start script itself with the same arguments, and enables it; after the reboot the unit runs the start script, the step then reports the running kernel as fixed, and the node starts. The unit stays enabled, so every later reboot of the host returns through it the same way. If registering the unit itself fails, the script says so by name, and says that a manual rerun after the reboot is needed after all. The step runs as root (it re-runs itself through sudo when needed) and is idempotent.

The script verifies the image file against `ratls-node.tar.sha256`, loads it with `docker load` (the loaded image's tag is `ratls-node:latest`, exactly what the tar carries), and creates the `ratls-net` docker network when missing. Nothing is built, rendered or signed on the run machine: the signed manifest is inside the image. The image also carries the AESM service: the entrypoint starts it inside the container before the node, so the run machine provides the SGX devices only and no host AESM service is expected. The image also carries the DCAP quote provider library and its QCNL configuration, baked in pointing at the Intel PCS endpoint (see `PCCS_URL` above for how a deployment, and then the contract, replace that endpoint). One boundary is worth knowing: the AESM service reads the QCNL configuration only when it starts, so an adopted contract endpoint takes effect through an entrypoint restart of the service, and the node waits for the entrypoint to confirm the restart before issuing the identity that follows an adoption; a quote requested in the interval before the restart lands is still generated against the previous endpoint. One bundle serves every node of the deployment, with the same measurement: repeat the same start on each node, with that node's own `--raft-adv` and `--data-dir` (and its own `--port` and `--name` when several nodes share one host).

Stop a node with `docker rm -f <container name>` (the default name is `ratls-node`). The start script runs its container in the foreground, so interrupting the script stops the node the same way.

The start script requires SGX hardware and refuses to start without it.

## Host deployment without containers

Both forms also deploy without a container, as one self-contained file per form that operations receives: `deploy/host/ratls-node-host.sh` for the combined node and `deploy/host-embed/ratls-embed-host.sh` for the embedded form. Each file is generated from its parts by the `build-single.sh` beside it (`bash deploy/host/build-single.sh`, `bash deploy/host-embed/build-single.sh`) and committed in that generated form. The file embeds its entry program, its manifest template and its trusted-file generator, and downloads everything else it needs from this repository's releases with SHA-256 verification; no other file from this repository is needed to run it, and nothing is built on the host.

Run once on a fresh SGX host, the file prepares the environment and starts nothing: the kernel step (a host whose kernel lacks the SGX race fix receives the fixed kernel and ends the run with a reboot demand; nothing needs to be run again after the reboot), the Intel SGX runtime and the AESM service, the QCNL configuration with the initial PCCS URL, the patched Gramine, the entry program linked into `/usr/local/bin`, the signing key, and the seeded configuration. The preparation is idempotent: a second run changes nothing. Both single-file sets run on SGX hosts only, and neither has a local test variant; local testing uses the container sets described in this document. The two forms then differ in configuration and payload, as follows. `deploy/host/README.md` and `deploy/host-embed/README.md` state each form's full configuration set, installed layout and operating flow.

### The combined node on a host

The operator configuration is `/etc/ratls-host/config.env`, written by the preparation on its first run and filled in by the operator: `REGISTRY_RPC`, `CONTRACT_ADDR`, `CHAIN_ID`, `NODES` (a JSON array of node addresses), `RATLS_RAFT_ADV` (this node's advertised raft address; it is passed through at start time and never enters the signed manifest, so all nodes of a deployment share one measurement), the OAuth values, `TCB_POLICY`, `COLLATERAL_URL`, `PCCS_URL`, `NTP_SERVERS`, and optionally `PLUGIN_SHA256` and `RATLS_HOST_PLUGIN_MECHANISM`. The entry's own locations (`APP_DIR`, `STATE_DIR`, `DATA_DIR`, `SIGN_KEY`) are configuration of the same file or of the start command's environment, with the prepared layout as their default. The registry contract a host deployment names is deployed with the production mode's deployment tool (see "Deploy and finalize"); its address is one of the values the operator writes into this file.

The deployment payload is only the program binaries: `ratls-node` and the business library with its packaged dependency libraries. Nothing else is delivered: no template, no scripts, no keys. The entry program is the whole runtime surface:

```sh
ratls-node-host start [SOURCE_DIR]   # deliver (or redeliver) and run
ratls-node-host run /path/to/program [args...]   # run one staged program instead of the node
ratls-node-host supervise            # the supervisor loop, foreground
ratls-node-host check [SOURCE_DIR]   # one reconciliation pass, then exit
ratls-node-host stop                 # stop supervisor and enclave
ratls-node-host status               # print the recorded state
```

`start` detaches the supervisor and returns once the node is up, so a deployment system's SSH call completes. The source argument names where the payload was delivered; without it the entry takes the deployment system's injected directory, then the source recorded in its state, then the run location itself. At the head of every pass the supervisor mirrors the source into the run location (`/app` by default) and verifies the mirror against the source's content hash before anything else happens; a failed sync changes nothing and leaves a running node untouched. Change detection is by content hash over the run location (each regular file's relative path and SHA-256, the sorted list hashed again), rechecked every 5 seconds. Unchanged and running means no action. Changed means re-render and re-sign first, and restart the enclave only after a good render, so a payload that fails to render leaves the old node serving; a dead enclave is restarted from the existing render; the recorded hash is updated only after a successful start. A `start` over a changed payload is a takeover: the new instance claims the state record, the old supervisor sees a claim that is not its own and exits with its enclave, and the new supervisor starts only once both are confirmed gone; there is never a second supervisor or a second enclave. A repeated `start` with the same payload is a no-op that verifies the state and prints the measurement block. The first supervisor run registers a systemd boot unit for its own supervise command, so a host reboot returns the node with no further command.

After a successful start the entry computes the enclave measurement from the signed manifest's `.sig` and prints it as a delimited block (`MEASUREMENT=` and `TIME=` between two rules), on `start`'s own output, so it lands in the deployment system's release log; the same values are kept in `/var/lib/ratls-host/measurement` and `measurement.time`. The node also publishes its PCCS URL in force on the channel `/qcnl/pccs_url`; the supervisor applies it by rewriting the QCNL and QPL configuration and restarting the AESM service, and writes the applied marker only once the service is back. The node's state lives under `/var/lib/ratls-host` (the rendered and signed manifests and `node.log` in its `run/`, the supervisor's own `supervisor.log` beside them); the node's data is `/data/db`; the gateway listens on the host's port 3000 and raft on the port in `RATLS_RAFT_ADV`, with no port mapping layer. Updating is a redelivery plus `start`; rolling back is delivering the earlier binaries and `start` again, which re-renders and re-signs on them and returns the measurement to the earlier value; `stop` shuts the node down without a successor.

The same entry also runs one arbitrary program in an enclave, through `run`: `ratls-node-host run /path/to/program [args...]`. The shape is one main program plus its dependency closure, where the closure is the directory the program sits in (the program and the files staged alongside it, staged together in their own directory). At launch the entry mirrors that directory into its program run location under `/var/lib/ratls-host`, enumerates the closure into the rendered program manifest's trusted files (the closure's dependency closure as the trusted-file generator computes it, with every file of the closure added), sets the manifest's entrypoint to the program and its argv to the program plus the given arguments, and signs with the host's operator key, the same key and channel the node flow signs with; no new configuration or key handling is involved. The program then runs under the same supervisor as the node: the launch takes over from whatever target ran before, `stop` and `status` apply to it unchanged, the boot autostart brings back whichever target was last launched, and a later `start` makes the node the target again (rollback remains a node-payload operation and does not apply to a program target). The launch records the program's exit code: a program that exits 0 has completed and is left completed, a program that exits nonzero is relaunched, as a failed node is. The measurement block is printed exactly as for the node, and the program's own output is `/var/lib/ratls-host/run/program.log`. The program manifest carries a default allow set of resolver and clock files, readable inside the enclave and not measured, so a program's name resolution works out of the box on any host: `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, and `/etc/localtime`. They only steer connections and the clock and carry no trust (a forged resolver answer still has to present a certificate chaining to the pinned bundle), which is why they are allowed rather than trusted; the set is a fixed default in the entry, not a per-launch choice. The CA root bundle is not in that set: it is the trust root, so the entry renders it into the trusted files, pinned per launch (the closure's own staged bundle when it carries one, else the host's); a host whose bundle differs yields a different measurement, and a bundle swapped after signing fails the enclave's hash check. A program launched this way does not follow the contract's CA bundle: its trust set is exactly the bundle pinned at its launch, and the node's contract-following merge described in "Trust and configuration rules" serves the node itself, not launched programs.

### The embedded form on a host

The configuration set is exactly two keys, both per-deployment facts with no defaults: `REGISTRY_RPC` and `CONTRACT_ADDR`. They are seeded into `/etc/ratls-embed-host/config.env` from the preparation command's environment when it carries them, and a value passed with a start call's environment wins over the file for that call; a start that lacks either value is refused, naming what is missing. The two values reach the framework library through the rendered manifest's environment, the channel the first form's manifest uses; the bootstrap takes no parameters and the host program hands the library nothing. The data directory is `/data` and the run location is `/app`, both fixed; the session lifetime comes from the process environment under the first form's name, with the first form's default.

The payload takes one of two shapes: the pair (the host program under the name `embed-host`, the library under the name `ratls-embed.so`, plus any dependency libraries), or the import route's single binary (the host program under the name `embed-host`, with the framework compiled into it and no library file). The entry follows the shape it finds, and the measurement block it prints names the shape it rendered:

```sh
ratls-embed-host start /path/to/the/pushed/payload
```

The entry copies the payload into the run location, renders and signs the manifest there, starts a detached supervisor, prints the resulting measurement as a delimited block once the deployment is up, and returns. A later delivery followed by the same call is a takeover, and the outgoing set is preserved as a snapshot that `ratls-embed-host rollback` restores as a whole. The first supervisor run registers a boot autostart unit for itself, so a host reboot brings the deployment back with no further command. `status`, `stop` and `check` forward to the same entry.

## The embedded form

In the embedded form the framework itself is the plugin: an external host program (the deployment's own HTTP service) owns the process and the network, loads the framework library, and drives it by function calls. The framework in this form opens no client-facing listener, loads no business library and calls no start entry point; its database and cluster connections remain its own, exactly as in the first form, and the bytes it produces reach the network only because the host sends what its handlers hand it.

The contract is the `initapi` package, in two forms with identical semantics: the C header `ratls_init.h` for the library built with `-buildmode=c-shared` and loaded with dlopen, and the Go contract module for the other routes. The host resolves the one symbol, `RatlsInit`, and calls `Init` once. The bootstrap takes no parameters, and everything the host may ever call comes back from that call in the returned API value; there is no other host-callable entry. Configuration reaches the framework through the framework's own channels (the chain RPC endpoint and the contract address from the process environment, the session lifetime likewise, the data directory fixed at `/data`), never through the bootstrap. Teardown is the returned set's `Finit`, likewise with no parameters.

The event set mirrors the first form's client flow. `OnClientChallenge` and `OnClientAuth` carry a login through the same challenge, authentication and session establishment as the first form's gateway; what a successful authentication produces is a session id, carried inside the authentication response. The client id belongs to the data stage alone: at a flow's first data the host brings the session id to `OnClientConnect`, which returns the client id that addresses the flow from then on. `OnClientData` verifies and decrypts the data it is given and delivers the plaintext through the handler the call carries; `SendData` seals a response, and an empty `SendData` ends the client; `OnClientClose` reports that the client disconnected. The capability set is the first form's with one exception: this form has no generic HTTP entry. Client information, the JWT suite and the file capability are present in both forms.

Three build routes produce the library from the one entrypoint package `cmd/ratls`, selected by Go build tags, the language's own mechanism: the C API route (`-tags "ratls_embed ratls_embed_capi"`, `-buildmode=c-shared`), the Go plugin route (`-tags "ratls_embed ratls_embed_goplugin"`, `-buildmode=plugin`), and the source import route, in which the host program imports the framework packages (`internal/libnode` and `initapi`) in its own source. On the first two routes the deployment payload is a pair, the host program and `ratls-embed.so` beside it; on the import route it is the single host binary. `examples/embed-host` is the reference host: one example per route (capi, goplugin, importgo), plus the driver that runs the full scenario against each.

The embedded form has its own deployment sets, parallel to the combined node's. The container set:

1. Build, with `EMBED_MECHANISM` naming the route (`capi`, `goplugin` or `import`; the default is `capi`):

   ```sh
   EMBED_MECHANISM=capi bash docker/build-embed.sh
   ```

   This produces `docker/dist-embed/`: the unsigned image `ratls-embed.tar` with its checksum, the paired start scripts and the kernel step. The contract parameters are still placeholders at this point.

2. Deploy the registry contract with the combined node's deployment tool (the command in step 1 of "Deploy and finalize" above; the tool writes the deployed address, the RPC endpoint and the chain id back into `.env`), then finalize:

   ```sh
   bash docker/finalize-embed.sh
   ```

   Finalize writes the parameters into `.env` (the flags `--contract-addr` and `--rpc` override the `.env` values for the run), rebuilds with signing enabled, produces `docker/dist-embed/measurements.json` with the deployment's one measurement, and assembles the delivery bundle `docker/dist-embed/ratls-embed-bundle.tar.gz` (with its `.sha256` beside it). The finalize honours the build's route declaration: `EMBED_MECHANISM` names the same route for both scripts.

3. Register the measurement. This form's finalize produces no setup-calls file of its own, so the operator renders the calls with the combined build's `contract-calls` tool (in `docker/dist/`, produced by `bash docker/build.sh`), naming this form's measurements file, and broadcasts them with the deployment tool, as in the combined node's step 3:

   ```sh
   docker/dist/contract-calls calls --contract-addr 0x... --chain-id 1 \
       --measurements docker/dist-embed/measurements.json \
       --rpc https://... --nodes '["node1.example:4002"]' \
       > docker/dist-embed/contract-calls.json
   docker/dist/contract-deploy apply --rpc https://... --chain-id 1 \
       --calls docker/dist-embed/contract-calls.json --key-file /path/to/owner-key
   ```

   The rendered calls register the measurement in the contract's node list and write the deployment configuration, exactly as the combined node's do.

4. On the run machine, verify and unpack the bundle, and start the deployment from inside it:

   ```sh
   sha256sum -c ratls-embed-bundle.tar.gz.sha256
   tar -xzf ratls-embed-bundle.tar.gz
   cd ratls-embed-bundle
   ./start-embed.sh --data-dir /path/to/data
   ```

   `--data-dir` is required and is mounted at `/data` in the enclave; `--name` names the container (default `ratls-embed`). The script runs the bundle's kernel step on the host first. If the step installs the fixed kernel, the script stops there with the step's reboot demand, exactly as the combined node's start script does: before it stops, it registers a systemd unit, `ratls-embed-autostart.service`, whose start command is the start script itself with the same arguments, and enables it; after the reboot the unit runs the start script, the step then reports the running kernel as fixed, and the deployment starts. The unit stays enabled, so every later reboot of the host returns through it the same way. If registering the unit itself fails, the script says so by name, and says that a manual rerun after the reboot is needed after all. The script refuses to start without SGX hardware. It publishes no ports and joins no container network: the form carries no listener of its own, and what the host program does with the network is the host program's own business. Stop the deployment with `docker rm -f <container name>` (the default name is `ratls-embed`); the start script runs its container in the foreground, so interrupting the script stops it the same way.

The host set without containers is `deploy/host-embed` (see "Host deployment without containers").

### Local testing

Two local flows exist; neither involves SGX hardware, signing or a measurement.

The reference hosts, on this machine: `bash examples/embed-host/build.sh` builds all three routes' libraries and host examples with the machine's Go toolchain and runs each route's full scenario end to end on the host itself, in the host's own processes. No container and no Gramine are involved, and the scenario's chain is the driver's own in-process stub, so no chain runs and no contract is deployed. The script's build output and per-route logs land in the scratch directories it names, overridable through its `SEG30_OUT` and `SEG30_LOGS` environment variables.

The deployment image under gramine-direct: build the image for the chosen route with `bash docker/build-embed.sh` (the unsigned build is enough; the build leaves the image loaded under the name `ratls-embed:latest`, the name the start script runs, and the image carries the contract address and RPC endpoint from `.env` at build time), then start it from `docker/dist-embed`:

```sh
./start-embed-direct.sh --data-dir /path/to/data [--name NAME]
```

`--data-dir` is required and is mounted at `/data`; `--name` defaults to `ratls-embed`. The deployment runs under gramine-direct, with no SGX protection of any kind. Stop it with `docker rm -f <container name>`.

## Hardware demo

The demo covers the combined node only; the embedded form has no demo. The demo runs in two stages, because the demo machine is small and builds do not belong on it: a pack stage on the build machine, a copy, and a run stage on the demo machine. Followed step by step, the flow needs no manual intervention at any point, with one exception stated up front: starting the node runs the delivery bundle's kernel step, and on a demo machine whose kernel does not yet carry the SGX race fix, the step installs the fixed kernel and stops for a reboot, and the run script stops with it, printing the reboot demand. Reboot the machine and run the same command again, and the flow then completes with no further manual step: every mid-flow action (starting the chain, deploying the registry, registering the measurement, broadcasting the setup calls, generating the OAuth signing key, wiring the OAuth endpoints into the node and the page) is performed by the scripts themselves, and no step asks for a file to be edited, a value to be written by hand, a contract to be called by hand, or a tool to be installed by hand.

Prerequisites, the only ones: the build machine has Docker and network access to the image registries, the module proxies and this repository's Gramine release (the build arranges everything else itself, as in production mode). The demo machine has SGX hardware (the run script refuses to start without `/dev/sgx_enclave`) and network access to the image registries (for the chain's Hardhat dependencies, which the run script installs itself; the chain's runtime image travels inside the package, so no registry is needed for it) and to the Intel PCS endpoint; Docker itself is installed by the run script when absent. The operator's own input is exactly two things: the address a browser uses to reach the demo machine (the `--public-host` value in step 3) and the copy in step 2.

1. On the build machine, pack:

   ```sh
   bash docker/demo-pack.sh --public-host <the address a browser uses to reach the demo machine>
   ```

   The `--public-host` value is baked into the pack, because one of the values it determines is an OAuth parameter: the demo OAuth server's issuer is the public address (`http://<public-host>:13080`), and OAuth parameters are rendered into the signed manifest at finalize, as for every provider. The run stage in step 3 takes the same value and refuses to continue if the tokens the OAuth server issues carry a different issuer, so a pack and a run made for different addresses cannot be mixed silently.

   The script sets the demo deployment's configuration values in `.env` itself, builds the repository, starts a throwaway local Hardhat chain, deploys the registry contract to it with the Hardhat local node's published test account key, finalizes against that deployment (signed image, production measurement, setup calls), and packs one file, `docker/dist/demo-package.tar.gz` with a `.sha256` sidecar: the delivery bundle, the deployment payload and setup calls, the deployment tool, the demo OAuth server and reference app client binaries, the demo page, the Hardhat project files, the expected contract address, and the run script itself. It prints the package checksum, the production measurement and the contract address when done.

2. Copy the package to the demo machine:

   ```sh
   scp docker/dist/demo-package.tar.gz demo-machine:
   ```

3. On the demo machine, unpack and run:

   ```sh
   tar -xzf demo-package.tar.gz
   cd demo-package
   bash demo-run.sh --public-host <the address a browser uses to reach this machine>
   ```

   The script builds nothing. It starts a Hardhat node resident on this machine as the deployment's contract RPC (installing the chain's dependencies itself) and verifies that the node's configured RPC address answers from inside the node network; deploys the registry to that chain with the same key as the account's first transaction, so it lands at the address the finalized image was built against (a mismatch stops the run), and broadcasts the setup calls, registering the production measurement and the deployment configuration; starts the demo's own OAuth server (the build's `demo-oauth`: a real authorization page at `/authorize` showing the client, the scope and the demo accounts, issuing its nonce-bound ID token only after a person signs in and authorizes there, plus `/jwks.json` and `/token`), whose signing key it generates at start, and checks that the tokens it issues carry this deployment's public issuer; starts the demo's collateral service (the build's `demo-collateral`: it fetches the DCAP collateral documents from the Intel PCS endpoint on the server side and returns them with the CORS headers a browser requires, which the Intel endpoint itself does not send, so the page's verification step can fetch them from the browser); starts the node from the bundle's `start-node.sh`; and renders the demo page with this deployment's values and serves it. It waits until the node serves, then prints the deployment's addresses. The node's OAuth verification for this deployment is configured by the pack stage, through the same initial-configuration channel the other providers use, for the demo provider only: the demo server's own JWKS endpoint, the demo client id, and the server's own issuer identifier; the Google and Apple slots stay empty, and no credential the demo mints is presented to an external provider.

4. Open the page and run the demo:

   ```
   http://<the --public-host address>:13088/demo-client.html
   ```

   Every field is prefilled for this deployment, and the page is organised as the numbered flow itself, one section per step with its own status badge. Generate the key, sign in (the demo OAuth server's page asks you to choose a demo account and authorize), send `/auth`, verify the quote, read the registry contract from the page (it fetches the measurement list, the node list, the configuration version and the upgrade pairs from the chain RPC rendered into it, and compares the quote's measurement against the contract's list, showing both and the conclusion), establish the session, write a note, read it back. Long values on the page (HTTP bodies, envelopes, documents) are shown folded with a preview and expand to the full text; the folding is display only. The gateway is on port `13000`, the OAuth server on `13080`, the collateral service on `13091`, the page on `13088` and the chain on `8545` of the demo machine. The running demo's only external dependency is the Intel PCS endpoint, which is where DCAP collateral belongs; closing the build machine down does not affect it.

The node is the production form with nothing substituted: the finalized, signed image (its measurement is the production measurement), running under gramine-sgx on real SGX hardware, with the AESM service inside the container and the quote provider's baked-in Intel PCS endpoint. Its attestation is a real SGX quote, and the collateral the page and the app client verify it against comes from the Intel PCS endpoint. There is no software quote authority, no software node file and no local collateral endpoint in this flow. What is local test material is the deployment's surroundings, stated in the scripts' own headers: the chain is a local Hardhat node (chain id `31337`), not a public chain; the deployment key is that node's published test account key; and the OAuth server is the demo's own, with demo accounts. The page's rendered values are: gateway and OAuth server at `--public-host`, collateral at the Intel PCS endpoint, no extra trusted root, and the TCB policy preset to accept `ConfigurationAndSWHardeningNeeded`. The run stage's state lives in `demo-package/run/`; stop the pieces with `docker rm -f demo-node ratls-demo-page ratls-demo-oauth ratls-demo-collateral ratls-demo-chain`.

## Writing a business library

The host loads exactly one business library at startup. The library can take two build forms, a C API form and a Go plugin form; both build forms present the same event model and the same framework services to the business logic, and only the contract surface and the build differ. Which build form a deployment uses is one declaration, described at the end of this section. `examples/business-plugin-go` is the reference implementation: an independent Go project that implements one notes service once and builds it in both build forms.

### The event model (both build forms)

There is no socket between the host and the business library. The host calls the library's start entry once; through that call the library receives the framework services and hands back three event callbacks. Application requests then reach the library as an in-process, connection-style event stream:

- A client arrives: the open callback carries only the host-assigned client id. Returning success accepts the client; returning failure refuses it, and the host ends it without further events.
- Content arrives: the data callback delivers the raw HTTP request byte stream for a client id, request head and body concatenated, in the order the host received them, over as many calls as the content takes. The host does not parse the stream; the library parses it itself. The request stream carries the authenticated user id in the `X-User-Id` header, set by the host from the session. Returning failure from the data callback kills that client: the host stops delivering its events and ends it.
- The library answers through the framework's send entry: the raw HTTP response byte stream for a client id, in as many calls as it takes, in call order.
- An empty payload is not symmetric. From the host, an empty data call only marks the client's request body complete: the client id stays usable, and the library answers as usual. From the library, an empty send is the end of the client: the host ends the connection, the id is retired, no further events arrive for it (not even the close callback), and there is no separate end signal.
- The close callback is the severed side: the host calls it when the client disconnected or the connection failed, to tell the library the client is dead, and the id is void from that moment. It is never the library's own closing: a library that ends a client with an empty send does not receive it.

Event order is guaranteed per client id. Events for different clients may arrive concurrently, so the callbacks must be safe under concurrent calls.

The framework services are the same in both build forms: execute a write SQL statement, query with a read SQL statement (parameters bound to `?` placeholders; a query returns column names and rows), perform an outbound HTTP request (a simple form, and a full form that carries the complete request and response, a per-request CA bundle, and a per-request client certificate and key for mTLS), read the coordinated time (business logic that needs absolute time takes it from here, never from the system clock), ask whether the framework is initialised (the database is started and the SQL channel can accept business calls), ask what the framework knows about the client behind a client id (the login details recorded at that session's creation), the JWT suite of the node's own OIDC issuer (the issuer's status, a token signed by the issuer for a named cloud and audience, and the issuer information the registration documents carry), a file capability of eight handle operations (open, read, write, seek, close, delete, list, size) over names in the library's own data area, and the client send entry above. The library holds no database credentials; the SQL interface is its storage.

### The C API form

The contract is the header `pluginapi/ratls_plugin.h`. The library is built with `-buildmode=c-shared` and loaded with dlopen. It exports the entry point `RatlsPluginStart` with the header's `RatlsPluginStartFunc` shape: the call receives the framework API table (`RatlsFrameworkAPI`, valid for the lifetime of the process) and stores a pointer to its event table (`RatlsPluginEvents`, which must likewise stay valid for the lifetime of the process) in the out parameter; a non-zero return aborts the host's startup. SQL parameters and results cross this surface as JSON text, and strings the framework returns are released with the table's `free_string` entry. A library written in Go in this form carries its own Go runtime; a library written in another language needs only to export the C ABI the header declares. The reference project builds its C API form with `go build -buildmode=c-shared -o business.so ./cmd/capi`, run in `examples/business-plugin-go`.

### The Go plugin form

The contract is the Go package in `pluginapi` (`contract.go`), a module of its own with no dependencies; a plugin project depends on exactly that module and on nothing else of the host's tree. The plugin is an independent Go project, built with `-buildmode=plugin` and loaded with `plugin.Open`, and it runs in the host's own Go runtime rather than bringing a second one. Its entry point is an exported variable or function named `RatlsPluginStart` of the contract's `StartFunc` type in the plugin's package main: the host calls it once with the framework interface, the plugin returns its events implementation, and a non-nil error aborts the host's startup.

`plugin.Open` admits a plugin only when every package the host and the plugin share was built from the same source, with the same Go toolchain and the same build settings, and refuses the load with an error naming the package otherwise. Both sides therefore reference the contract module's source identically (in this repository, by a replace directive to the `pluginapi` directory), and the plugin must be built with the same Go toolchain that built the host. The reference project builds its Go plugin form with `go build -buildmode=plugin -o business.so .`, run in the project's root.

### Selecting the mechanism

`RATLS_HOST_PLUGIN_MECHANISM` in the deployment configuration names the build form: `capi` (the default when unset) or `goplugin`; any other value is refused at build time and at host startup. The one declaration drives both sides: the build produces the packaged library in the named form, and the same value is rendered into the manifest, where the host reads it to choose its loader. Directory contents never select the mechanism.

The Go plugin form additionally requires `RATLS_HOST_PLUGIN_SOURCE`, a build-side setting that names the plugin project's source directory relative to the repository root; the build compiles that project with the same Go toolchain that builds the host. Which library is packaged, and which of its dependencies are packaged next to it, is configuration protected by the manifest, as described above (`PLUGIN_SHA256`, `PLUGIN_DEPS`).

In a deployment the image build compiles the library itself under this declaration: with `capi` it builds the reference project's C API form (its `cmd/capi` entry, with the command above); with `goplugin` it builds the project `RATLS_HOST_PLUGIN_SOURCE` names, the reference project being one such project. The standalone builds above are the author's own check that a library builds in its form; no separately built library artifact is handed to the deployment build. The declaration lives in `.env`, so the local test mode and the production mode select the form the same way, before the same build command.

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
bash scripts/e2e-replay.sh             # a sealed request submitted twice verbatim is refused as a replay
bash scripts/e2e-recovery.sh           # node id and cold-restart recovery against a local chain
bash scripts/e2e-whitelist.sh          # single-list admission in file-registry mode
bash scripts/e2e-collateral.sh        # a node whose platform TCB level is out of date cannot join
bash scripts/e2e-logscan.sh            # printed service logs contain no sensitive information
bash scripts/e2e-onefollower.sh        # the node's halves share one configuration cache file
bash scripts/e2e-ntp.sh                # coordinated clock against a local fake SNTP server
bash scripts/e2e-ntp-reinit.sh         # the clock re-initialises when the contract's NTP server set changes
bash scripts/e2e-migration-stall.sh    # a contract level that can never be adopted stalls the migration
bash examples/embed-host/build.sh      # embedded form: all three routes built and run end to end
bash scripts/perf-db.sh                # database performance: writes, batched writes, linearizable reads
bash scripts/perf-http.sh              # HTTP service performance: auth and application requests
```
