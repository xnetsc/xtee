# Host deployment (no container)

This directory is the host-native deployment form of the combined
ratls node: the node runs directly on an SGX host, with no
container. It exists for production environments that do not allow
containers. The container form (docker/) is unchanged and remains
the form the demo and the release build use; both forms run the
same node under the same manifest template and the same
configuration set.

The split of responsibilities in this form:

* **The environment layer** (this directory, installed once per
  host by `prepare-host.sh`): the Intel SGX runtime with the
  system AESM service, the DCAP quote components and QCNL
  configuration, the patched Gramine release asset, the entry
  program `ratls-node-host`, and the manifest template it renders.
  These belong to the host, are versioned with the environment,
  and are never pushed by the deployment system.
* **The application payload** (pushed by the deployment system):
  the program binaries only, `ratls-node` and `business.so` plus
  any dependency libraries packaged next to the business library.
  Nothing else is pushed: no template, no scripts, no keys.
  Where the deployment system drops the payload is its own
  configuration and is only a staging input: the entry copies
  each drop into the environment's run location, and the
  enclave always starts from there.
* **The entry program** owns everything runtime: copying drops
  into the run location, watching it, rendering and signing,
  starting and supervising the enclave, and applying the PCCS
  URLs the node publishes. The deployment system does none of
  this.

## The deployment system (Spug) side

Spug is agentless and drives hosts over SSH. It has no process
supervision, no file watching and no keepalive, and it brings no
structured output back: a command's output lands in the release
record's log only. This form uses exactly the capabilities it
has: transfer the payload, then run one command that returns.

**Standard release.** Configure the release to build and transfer
the payload files (`ratls-node`, `business.so`, and any plugin
dependency libraries) as the version content. Where they land
is Spug-side configuration (the deployment-path and storage-path
settings); the entry does not care where that is. Set the
post-deploy hook to the bare command:

```
ratls-node-host start
```

The hook needs no path argument in this form: Spug injects
`SPUG_DST_DIR` for the release, and the entry takes its source
from there.

**Custom release.** Use a data-transfer action to deliver the
same payload files to the target path of your choice, followed
by an execute-command action naming that path as the source:

```
ratls-node-host start /the/transfer/target
```

In both forms the command is a bare-name call: the entry is on
the host's PATH (the preparation script links it into
`/usr/local/bin`), and `start` detaches the supervisor and
returns success once the node is up, so the SSH command completes
instead of hanging on a foreground process. The one piece of
output to look for in the release log is the measurement block,
below.

**The drop point is only a staging input.** Whatever path Spug
delivers to, the entry copies the binaries from there into the
run location the preparation script created (`/app` by default,
the `APP_DIR` configuration item), and everything else (the
content hash, the records, the render, the signature, the
enclave itself) anchors on the run location. The enclave never
starts from Spug's path.

## From zero to a running node

1. **Prepare the host** (once, and again whenever the environment
   itself changes: a new patched-Gramine asset, a new entry):

   ```
   bash deploy/host/prepare-host.sh
   ```

   It installs the SGX packages and the patched Gramine asset
   (downloaded from this repository's GitHub releases for the
   checkout's patch state, SHA-256 verified), enables the system
   AESM service, writes the initial PCCS URL into the QCNL
   configuration, installs the entry and the template under
   `/opt/ratls-host` with the PATH link, writes the operator
   configuration file `/etc/ratls-host/config.env` (first time
   only), generates the enclave signing key at
   `/etc/ratls-host/enclave-key.pem` when absent, creates the
   runtime directories, and ends with a self-check that names
   anything still missing. It is idempotent: rerunning it only
   does the missing work. The signing key defines this host's
   signer fingerprint (MRSIGNER); keep it and back it up, because
   replacing it makes this host a different signer.

2. **Fill in the configuration** in `/etc/ratls-host/config.env`.
   Every value there is an operator input, supplied through that
   file (or the environment of the start command): `REGISTRY_RPC`,
   `CONTRACT_ADDR`, `CHAIN_ID`, `NODES` (a JSON array of raft
   addresses), `RATLS_RAFT_ADV` (this node's advertised raft
   address; it is passed through at start time and never enters
   the signed manifest, so all nodes of a deployment share one
   measurement), the OAuth values, `TCB_POLICY`, `COLLATERAL_URL`,
   `PCCS_URL`, `NTP_SERVERS`, and optionally `PLUGIN_SHA256` and
   `RATLS_HOST_PLUGIN_MECHANISM`. Where the values come from is
   the operator's affair; this tooling only consumes them. The
   entry's own locations are configuration of the same file or
   of the start command's environment (`APP_DIR` for the run
   location, `STATE_DIR`, `DATA_DIR`, `SIGN_KEY`); their
   defaults are the layout below, fixed when the environment
   was prepared and never derived from the deployment system's
   paths.

3. **Push the payload and start**, through Spug as above. The
   first start copies the drop into the run location, renders
   the manifest from the installed template against it, signs
   it with the host key, starts the enclave, and prints the
   measurement block (next section).

## Layout on the host

| Path | What it is |
| --- | --- |
| `/app` | the payload's run location: a real directory owned by the environment (`APP_DIR` configuration item), into which the entry copies every drop. The manifest template mounts the payload at the host path `/app`, so the run location is `/app` for this template. Spug's own drop point is not in this table: it is Spug-side configuration, anywhere. |
| `/data/db` | the node's data directory (the encrypted mount's host side): the database, the node ID, the adopted-configuration cache. The node's own affair; never pushed, never in the payload. |
| `/qcnl` | the PCCS control channel between the node and the supervisor (one public value, the PCCS URL in force). |
| `/opt/ratls-host` | the installed environment: `bin/ratls-node-host`, `lib/node.manifest.template`, `lib/gen-trusted-files.py`, and the `gramine-release` marker recording the installed asset. |
| `/usr/local/bin/ratls-node-host` | the PATH link to the entry. |
| `/etc/ratls-host/config.env` | the operator configuration (above). |
| `/etc/ratls-host/enclave-key.pem` | the operator signing key (mode 0600). |
| `/var/lib/ratls-host` | the entry's state: `run/` (the rendered and signed manifests, the `.sig`, and `node.log`), `payload.hash`, `measurement`, `measurement.time`, `source`, the supervisor and enclave process records, `supervisor.log`. |

The node listens on the host's own network: the gateway on port
3000 and raft on the port in `RATLS_RAFT_ADV`. There is no port
mapping layer; firewall the host accordingly.

## The entry program

```
ratls-node-host start [SOURCE_DIR]   deployment entry point (above)
ratls-node-host supervise            the supervisor loop, foreground
ratls-node-host check [SOURCE_DIR]   one reconciliation pass, then exit
ratls-node-host stop                 stop supervisor and enclave
ratls-node-host status               print the recorded state
```

**The source and the run location.** `start` and `check` name
the drop point with their optional source argument; without it
the entry uses the injected `SPUG_DST_DIR`, then the source
recorded in the state directory, then the run location itself
(no staging step). At the head of every reconciliation pass the
supervisor mirrors the source into the run location: files the
drop no longer carries are removed there, and the mirror is
verified against the source's content hash before anything
else happens. A drop whose hash is still moving between two
reads is not copied yet; it is retried on the next pass. A
failed sync changes nothing and leaves the running node
untouched. When the normalized source path is the run location
itself (a deployment that drops the payload straight into it),
the copy is skipped and the pass works in place.

**Change detection is by content hash**, anchored on the run
location. The state record holds the hash of the run location's
payload that was last rendered, signed and successfully
started. The hash covers the directory's regular files
(relative path plus per-file SHA-256, the sorted list hashed
again), so identical content hashes identically wherever it was
dropped. The supervisor rechecks every `CHECK_INTERVAL` seconds
(default 5): unchanged and running means no action; changed
means re-render and re-sign first, and only then restart the
enclave, so a payload that fails to render leaves the old node
serving; a dead enclave is restarted. The recorded hash is
updated only after a successful start.

**What a launch does depends on the hash.** Every `start` first
syncs the run location with the source and hashes it, before any
process is touched (a failed sync fails the launch and leaves a
running instance exactly as it was). Then:

* *The recorded payload, already running and supervised*: the
  launch verifies the state, prints the measurement block, and
  exits. Nothing is re-rendered or restarted, and the recorded
  supervisor keeps its role. A repeated launch with the same
  files is a no-op.
* *The recorded payload, running but its supervisor is gone*:
  the launch's supervisor adopts the enclave as it stands,
  watching the recorded loader process; it does not restart it.
  If the enclave later dies, the supervisor relaunches it from
  the existing render.
* *The recorded payload, not running*: the new supervisor
  relaunches it from the existing render, without re-rendering.
* *A changed payload*: the launch is a takeover. Spug's update
  is push-then-launch, so the new instance writes its claim
  into the state record, the old supervisor sees a claim that
  is not its own and exits by itself (stopping its enclave),
  and the new instance waits until both old processes are
  confirmed gone before its supervisor starts the new enclave.
  If they will not stop, `start` fails loudly and starts
  nothing: there is never a second supervisor or a second
  enclave.

The same applies to a manual relaunch; `stop` is the way to
shut the node down without a successor.

**The measurement.** After a successful start the entry computes
the enclave measurement from the signed `.sig` (MRENCLAVE, the
same extraction as `docker/measure.py`) and prints it as a
delimited block, with the time it was produced:

```
============================================================
MEASUREMENT=0x<64 hex digits>
TIME=2026-12-16T05:41:39Z
============================================================
```

`start` prints the block on its own output, so in a Spug release
it lands in the release record's log, standing out at a glance;
`check` prints it when it (re)started the node. The same two
values are kept in the state records
(`/var/lib/ratls-host/measurement` and
`/var/lib/ratls-host/measurement.time`) for later reference. A
measurement changes whenever anything measured changes: the
payload binaries, the host runtime libraries in the trusted set,
the installed template, or a configuration value. Reporting the
measurement is where this tooling's responsibility ends: what is
done with the value afterwards is outside this directory.

**The PCCS channel.** As in the container form, the node
publishes the PCCS URL in force on `/qcnl/pccs_url`; the
supervisor applies it by rewriting `/etc/sgx_default_qcnl.conf`
and `/etc/sgx_default_qpl.conf` and restarting the system AESM
service, and writes the applied marker only once the service is
back. The initial value comes from the preparation script's
`PCCS_URL` (default the Intel PCS endpoint) and from
`config.env`'s `PCCS_URL` at supervisor start; after that the
supervisor follows the value the node publishes on the channel.

## Updating, rolling back, stopping

* **Update**: push the new binaries and run the hook command.
  The takeover above does the rest; the new measurement block
  appears in the release log and in the state records.
* **Rollback**: roll the release back in Spug (the standard form
  points the deployment path at the previous version again; the
  custom form re-delivers the earlier files) and run
  `ratls-node-host start` again; the entry copies the earlier
  binaries into the run location, the content hash differs, so
  it re-renders, re-signs and restarts on them, and the
  measurement returns to the earlier value.
* **Stop**: `ratls-node-host stop`. Spug does not stop the node
  by itself; removing a release does not stop the supervisor.
* **Logs**: the node's own output is `/var/lib/ratls-host/run/
  node.log`; the supervisor's is `/var/lib/ratls-host/
  supervisor.log`. `ratls-node-host status` prints what is alive
  and how the recorded and current payload hashes compare.
