# Release proofs

A static certificate can be shared by every instance of the same finalized
SGX image under the same policy and review keys. No user data enters the
prover. Generate another certificate for a different MRENCLAVE or private
model. A policy or circuit change requires a new setup and new client pins.

The checked-in `releaseproof/wire/trust.json` contains `null` to preserve
existing deployments. A production rollout replaces it **before building**
the host and distributes the same file independently to the app. There is
no runtime switch. The public `releaseclient` entry point always requires
pins, including when built outside the host tree.

## What is checked

There are three separate assertions.

1. The DCAP quote identifies the enclave and binds the login transcript
   to the deployment's trust file. A client checks this for every session.
2. A Groth16 proof establishes a property of a private, finite model of
   both components. Each component contains every required edge and only
   permitted edges. No path through their union connects a sensitive
   source to a forbidden sink.
3. Two Ed25519 reviews bind that very model, policy and verification key
   to the finalized MRENCLAVE. The framework reviewer covers the runtime
   and the business reviewer covers the application. Both need to review
   the boundary and all code sharing the address space. They sign separate
   role-specific messages and may keep the model and implementation private.

The second assertion is mathematical. The third depends on independent
review. The tool does not extract a sound graph from arbitrary Go, C or
machine code. An omitted dependency could make a model pass even though
the image violates the agreement. A required edge describes a dependency
in the model. It cannot establish that an operation runs on every request,
that its arithmetic is correct or that a retention deadline is met.

Use a conservative model of all possible explicit and implicit flows,
including errors, response codes and headers, logs, SQL, files, RPC,
replication, upgrades and outbound requests. Include the Gramine manifest,
trusted files, dynamic libraries, runtime options and external host in
the review. Include every runtime configuration the contract can select,
or constrain that configuration in measured code. Reject an image when
coverage is unknown. This check makes no general claim about timing,
cache or page access patterns, other physical channels, the SGX hardware
or the integrity of a client's own software. Protect login credentials
before sending them. The response check occurs *after* the login request.

## Model and policy

The public policy gives 16 distinct labels, a human-readable agreement,
source and forbidden masks, and two sets of allowed and required adjacency
rows. Bit `j` of row `i` means information can flow from label `i` to
label `j`. Label zero is the least significant bit. Label meanings and
the treatment of any allowed disclosure must be agreed independently.
Every source must be inside a private cut, every forbidden sink outside,
and every present edge starting inside must also end inside. This covers
cycles and paths crossing the component boundary multiple times.

The private model contains two sets of 16 actual rows and a fresh random
31-byte nonzero salt in hex. Generate a salt with `openssl rand -hex 31`.
Keep the model and salt in a private directory outside the Docker build
context. The files under `testdata/` exercise one small example only.
They include a fixed test salt and synthetic measurement.

The circuit uses the five public field elements
`[M_hi, M_lo, P_hi, P_lo, C]`. M is the verified 32-byte MRENCLAVE and P
is SHA-256 of the exact policy file. Each is split into two 128-bit
big-endian limbs. C commits to a fixed-length sequence using BN254 MiMC.
In order, the words are the domain `xtee/flow/v1`, the four limbs, the
private salt, two framework words and two business words. Each graph
word packs eight rows in big-endian order. The verifier accepts the fixed
compressed Groth16 encoding with three proof points and no extra wires.
Only the offline module depends on gnark. It checks the proof with gnark
and the app verifier before exporting it.

## Build and issue a certificate

Run these commands from the repository root. Use a separate private
working directory per release. The policy, reviewer public keys and
setup artifacts can be reused across releases of one policy.

```sh
export XTEE_RELEASE_DIR=/absolute/path/to/private-release
go -C tools/releaseproof build -o "$XTEE_RELEASE_DIR/releaseproof" .
(
  cd "$XTEE_RELEASE_DIR"
  ./releaseproof -framework framework.pub -business business.pub setup
)
cp "$XTEE_RELEASE_DIR/trust.json" releaseproof/wire/trust.json
```

Setup takes `policy.json` and two distinct Ed25519 public keys in PKIX
PEM format. It creates `proving.key`, `verifying.key` and `trust.json`.
The built-in setup is single-party and requires trusting the setup
operator to discard the randomness. Run it in an independently controlled
environment. Pin the output for the agreed circuit and policy. Never accept
a replacement key supplied by a node. Private signing keys stay with the
reviewers.

Run the normal finalize command with the real contract parameters.
With `XTEE_RELEASE_DIR` set, both `docker/finalize.sh` and
`docker/finalize-embed.sh` run the prover on the final measurement and
the private `model.json`. An existing `unsigned.json` is checked against
that exact measurement and model and reused only on success. No private
inputs or proof files are added to delivery bundles. For an offline
build, leave the variable unset during finalize and transfer the final
`measurements.json` to the private directory. There, run
`./releaseproof prove` once. In either workflow, give the reviewers the
final measurement file, the exact signed image and the model to inspect.

Each reviewer runs the following commands on a separate review machine
after independently checking coverage. Use `framework` or `business` as
the role. The example uses OpenSSL for detached signing.

```sh
role=framework
./releaseproof -role "$role" -out "$role.msg" review
openssl pkeyutl -sign -rawin -inkey "$role.pem" -in "$role.msg" -out "$role.sig"
```

Review recomputes the private commitment and verifies the proof before
emitting the signing message. It never signs on the reviewer's behalf.
Return only the detached signatures. Assemble and check the public record
in the private directory with the final `measurements.json` present.

```sh
./releaseproof -framework framework.sig -business business.sig -out signed.json assemble
./releaseproof -evidence signed.json verify
./releaseproof -evidence signed.json -out record.json record
```

Pass the `keys` and `values` arrays from `record.json` to the existing
`MeasurementRegistry.setConfig` method. The key is SHA-256 of
`xtee/flow/v1/measurement`, one zero byte and the raw MRENCLAVE. The
value is compact JSON containing a commitment, proof and two signatures.
The tool does not send transactions. Publish the record before starting
the node or enabling its upgrade pair. Preserve needed records when
migrating contracts. Removing a record is not a revocation mechanism
because a previously verified static certificate can be cached.

## App and upgrades

Use `github.com/rqlite/rqlite/v10/releaseclient` from the app. Supply
the original trust file, the independently provisioned starting
measurement, the chain ID, contract and a trusted RPC. Treat the RPC
view of contract state as a trust dependency. Initialize once.

```go
client, err := releaseclient.New(releaseclient.Config{
    RPC: rpc, ChainID: chainID, Contract: contract,
    Baseline: initialMeasurement, TrustJSON: string(trustFile),
})
if err != nil {
    return err
}
```

Generate fresh negotiation material for each login. Keep the exact
request body locally. Verify before decapsulating or sending any
application payload. Reject on every error without a legacy retry.

```go
session, err := client.VerifyAuth(ctx, requestBody, responseBody, expectedUserID)
if err != nil {
    return err
}
// Use session.NegotiationKey and session.ID to complete this exchange.
```

The existing `tools/e2e-appclient` helper uses the public API when built
with embedded pins. Pass `-rpc`, `-chain-id`, `-contract`, one baseline
in `-expect`, and the expected `-user` alongside its normal login inputs.
It refuses these registry flags on an unpinned build. Release mode uses
the default Intel collateral endpoint and ignores the legacy `-collateral`
setting. No software test root is accepted.

The public API uses the Intel root and strict TCB policy. A bare login
response cannot provide its own trust configuration or challenge. The
64-byte REPORTDATA is SHA-512 over the following concatenation.

* ASCII `xtee/auth/release/v1` followed by a zero byte.
* SHA-256 of the trust file with outer whitespace removed.
* SHA-256 of the exact login request body.
* Negotiation key bytes, session ID and user ID, each prefixed by
  its byte length as an unsigned big-endian 64-bit integer.
* Expiration in Unix seconds as a big-endian 64-bit integer.

The client reads the registered nodes and upgrade pairs at a stable
contract version on each login. It accepts the registered baseline or
its registered direct successor. Advance the app baseline after the
migration, before removing the pair. An unrelated registered measurement
or a second hop receives no access. The combined node checks its own
certificate at startup and enforces the existing role classifier plus
release verification in both RA-TLS directions. The embedded form uses
the same app binding and has no inter-node RA-TLS admission path here.
Neither a new contract pair nor a node response can replace the pinned
policy. Coordinate a new trust file and app release for a policy change.

## Checks

Run `go test ./releaseproof/... ./releaseclient ./internal/appclient
./internal/appgw ./internal/registry ./internal/ratlsboot` and
`go -C tools/releaseproof test ./...`. The release proof workflow also
builds an isolated pinned test deployment, checks a software quote using
a test-only root, exercises proof reuse and pair removal, and runs the
finalize hook against synthetic data.
