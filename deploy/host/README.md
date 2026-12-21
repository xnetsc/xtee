# Host deployment (no container)

This directory is the host-native deployment form of the
combined node: the node runs directly on an SGX host, with no
container. It exists for production environments that do not
allow containers. The container form (docker/) follows the
same logic with the same entry; both forms run the same node
under the same manifest template and the same configuration
set.

The split of responsibilities in this form:

* **The environment layer** (this directory, installed once
  per host by running the generated single file
  `xtee.sh` with no arguments): the Intel SGX
  runtime with the system AESM service, the DCAP quote
  components and QCNL configuration, the patched Gramine
  release asset, the entry program `xtee`, the start
  logic `xtee-start`, and the manifest templates they render.
  These belong to the host, are versioned with the
  environment, and are never pushed by the deployment system.
* **The application payload** (pushed by the deployment
  system): the program files only, `ratls-node` and
  `business.so` plus any dependency libraries packaged next
  to the business library. Nothing else is pushed: no
  template, no scripts, no keys. Where the deployment system
  drops the payload is its own configuration and is only a
  staging input: the entry folds each drop into the
  environment's run location, and the enclave always starts
  from there.
* **The entry program** prepares: it folds the payload set
  into the run location, renders and signs, and writes the
  prepared record. **The start logic** owns everything after
  that: serving the prepared record's generation, the PCCS
  channel, the boot autostart, stopping, status, and
  restoring backups. The deployment system does none of this.

## The deployment system (Spug) side

Spug is agentless and drives hosts over SSH. It has no
process supervision, no file watching and no keepalive, and
it brings no structured output back: a command's output
lands in the release record's log only. This form uses
exactly the capabilities it has: transfer the payload, then
run one command.

Configure the release to build and transfer the payload
files (`ratls-node`, `business.so`, and any plugin dependency
libraries) as the version content. Where they land is
Spug-side configuration (the deployment-path and
storage-path settings). Set the post-deploy hook to the
entry call naming the transferred files:

```
xtee $SPUG_DST_DIR/ratls-node $SPUG_DST_DIR/business.so
```

The first operand is the payload set's main program, the
operands after it are the set's other files (or whole
directories), and everything after an explicit `--` would be
the main program's own arguments; the node takes none. The
call is a bare-name call: the entry is on the host's PATH
(the preparation links it into `/usr/local/bin`).

The command does not return while the release record is
open: as its last step the entry execs itself into the start
logic's log follower, so the release log shows the enclave's
output as one continuous process. The enclave's life is not
tied to that window: it belongs to the start logic, and
closing the Spug window (or the SSH session ending) kills
only the follower. The one piece of output to look for in
the release log is the measurement block the entry prints
once the deployment is up.

**The drop point is only a staging input.** Whatever path
Spug delivers to, the entry folds the files from there into
the run location the preparation created (`/app`), and
everything else (the content hash, the records, the render,
the signature, the enclave itself) anchors on the run
location and the framework state. The enclave never starts
from Spug's path.

## From zero to a running node

1. **Prepare the host** (once, and again whenever the
   environment itself changes: a new patched-Gramine asset,
   a new entry):

   ```
   sudo bash deploy/host/xtee.sh
   ```

   It installs the SGX packages and the patched Gramine
   asset (downloaded from this repository's GitHub releases
   for the checkout's patch state, SHA-256 verified), enables
   the system AESM service, writes the initial PCCS URL into
   the QCNL configuration, installs the entry and the start
   logic under `/opt/xtee` with the PATH links, seeds
   the operator configuration file
   `/etc/xtee/config.env`, generates the enclave
   signing key at `/etc/xtee/enclave-key.pem` when
   absent, creates the runtime directories, and ends with a
   self-check that names anything still missing. It is
   idempotent: rerunning it only does the missing work. The
   signing key defines this host's signer fingerprint
   (MRSIGNER); keep it and back it up, because replacing it
   makes this host a different signer.

2. **Fill in the configuration** in
   `/etc/xtee/config.env`. Every value the machinery
   consumes was established when the environment was
   prepared, in that file: the preparation seeds it from its
   own command's environment and seeds this deployment's
   standing values as values in the file. There are no
   default values anywhere in the logic: a value no channel
   supplies fails the step that consumes it, naming the
   parameter. The set: `REGISTRY_RPC`, `CONTRACT_ADDR`,
   `CHAIN_ID`, `NODES` (a JSON array of raft addresses),
   `RATLS_RAFT_ADV` (this node's advertised raft address; a
   start-time value the start logic passes through, never
   part of the signed manifest, so all nodes of a deployment
   share one measurement), the OAuth values, `TCB_POLICY`,
   `COLLATERAL_URL`, `PCCS_URL`, `NTP_SERVERS`, and
   optionally `PLUGIN_SHA256` and
   `RATLS_HOST_PLUGIN_MECHANISM`. The payload's own
   designation lives in the same file: `PROGRAM` names the
   payload set's designated main program (the shipped
   configuration carries `ratls-node`, the node program) and
   `PLUGIN_FILE` the business library's file name inside the
   set (the shipped configuration carries `business.so`);
   every artifact name the entry derives follows `PROGRAM`.
   The entry's own locations are seeded into the same file
   by the preparation (`STATE_DIR`, `APP_DIR`, `DATA_DIR`,
   `QCNL_DIR`, `SIGN_KEY`, `CA_BUNDLE`, `ARCH_LIBDIR`,
   `RATLS_MODE`): they are the layout below, fixed when the
   environment was prepared.

3. **Push the payload and start**, through Spug as above.
   The first call folds the drop into the run location,
   renders the manifest from the installed template against
   it, signs it with the host key, hands the prepared record
   to the start logic, and prints the measurement block
   (under "The entry program").

## Layout on the host

| Path | What it is |
| --- | --- |
| `/app` | the payload's run location: a real directory owned by the environment, into which the entry folds every drop. The manifest template mounts the payload at the host path `/app`. Spug's own drop point is not in this table: it is Spug-side configuration, anywhere. |
| `/data/db` | the node's data directory (the encrypted mount's host side): the database, the node ID, the adopted-configuration cache. The node's own affair; never pushed, never in the payload. |
| `/qcnl` | the PCCS control channel between the node and the start logic (one public value, the PCCS URL in force). |
| `/opt/xtee` | the installed environment: `bin/xtee`, `bin/xtee-start`, `lib/node.manifest.template`, `lib/program.manifest.template`, `lib/gen-trusted-files.py`, `lib/config.path` (the record of this install's configuration file location, through which the entry and the start logic locate the file), and the `gramine-release` marker recording the installed asset. |
| `/usr/local/bin/xtee`, `/usr/local/bin/xtee-start` | the PATH links. |
| `/etc/xtee/config.env` | the prepared environment (above), at this path under the default layout; the preparation's `CONFIG_DIR` knob seeds it elsewhere, and the entry reads the file its own install's `lib/config.path` records. |
| `/etc/xtee/enclave-key.pem` | the operator signing key (mode 0600). |
| `/var/lib/xtee` | the framework state: the prepared record (`prepared`, with `prepared.args`, `payload.hash`, `measurement`, `measurement.time`, `config.inforce`), `run/` (the rendered and signed artifacts, the enclave and supervisor logs and process records), `backups/` (below), and, while a program is the target, the `program/` run location holding the mirrored closure. |

The node listens on the host's own network: the gateway on
port 3000 and raft on the port in `RATLS_RAFT_ADV`. There is
no port mapping layer; firewall the host accordingly.

## The entry program

```
xtee <main program> [files-or-directories...] [-- args...]
```

The command line is the whole operator surface: the first
operand designates the payload set's main program by its
path; the operands after it are payload files or whole
directories added to the set; everything after the explicit
`--` is the main program's own arguments, recorded with the
preparation and rendered verbatim into the manifest's
loader.argv. The boundary is the `--` alone, never a
filesystem test. The command takes no other parameters: no
flags, no verbs; every other value comes from the prepared
environment.

What a call does, in order:

1. **Prepare.** The set (the main file, the listed files and
   directories, and the dependency closure the trusted-file
   analysis computes over them) is folded into the run
   location, replacing what a previous set left there. The
   target follows the designation: in this form, a main
   whose name is the configuration's `PROGRAM` is the node
   (the plugin the configuration names must be in the set);
   any other main is a program target (below). The form's
   manifest template is rendered against the set and signed
   with the host key, and the prepared record is written:
   form, target, main, the payload hash, a preparation hash
   over the set, the arguments and the render-relevant
   configuration, the measurement, the generation.
   Preparation is decided by content: a call whose set,
   arguments and configuration hash to the standing record
   renders nothing again.
2. **Preserve.** Before a re-render replaces a prepared set,
   the whole outgoing enclave is preserved as a backup (see
   "Backups").
3. **Hand over.** The entry asks the start logic to serve
   the prepared generation and waits until its enclave is
   up; on a fresh preparation with the old instance running,
   the start logic stops the old before starting the new.
   The entry then prints the measurement block and execs
   itself into the start logic's log follower.

The measurement block names the value the deployment
registers in the contract for this node (the registration
itself is the contract tooling's work, under "Deploy and set up" in the
top-level README):

```
  node measurement (register this value):
    0x....
  rendered at ... with this configuration in force:
    ...
```

## The start logic

`xtee-start` is a separate program. It reads only the
prepared record: which form, which target, which main
program, which generation. It never renders and never
signs, and it knows no preparation parameters.

```
xtee-start supervise    own the prepared enclave: start it
                        if it is not running, follow the
                        prepared record's generation (a
                        fresh preparation with the old
                        instance running stops the old
                        before the new starts; never two at
                        once), apply the node's PCCS
                        channel, and register the host's
                        boot autostart (the xtee.service
                        unit runs this command)
xtee-start ensure       make sure the prepared generation
                        is served and wait for its enclave
xtee-start stop         stop the supervisor and its enclave
xtee-start status       report the prepared set and its
                        processes
xtee-start follow       relay the prepared enclave's log
xtee-start backups      list the backups
xtee-start rollback [ID]
                        restore a backup (the newest by
                        default) and serve it again
```

This file forwards `status`, `stop`, `supervise`, `ensure`,
`follow`, `backups` and `rollback` to the start logic, and
every other invocation to the entry. Start-time values (the
node's advertised raft address, the initial PCCS URL) are
read by the start logic from the prepared environment; they
never enter a manifest.

## Running another program

The same entry prepares any program, not only the node: a
call whose main is not the configuration's `PROGRAM` is a
program target. The set is the main file, the listed files
and directories, and the analysis-computed closure, mirrored
into the state directory's `program/` run location and run
under the generic program manifest (the program's own
arguments after `--` are its loader.argv; there is no raft,
no chain configuration and no plugin in this target). The
start logic runs a program target to its recorded completion
and records its exit code; the follower shows its output the
same way. This is the form's diagnostic and tooling channel:
one command prepares and runs a program inside the enclave,
with the same preparation, backup and record machinery as
the node.

## Backups

Before any re-render, the whole old enclave is preserved
under the state directory's `backups/`, as one complete
restore unit: the prepared payload set, the rendered and
signed artifacts, the prepared record and the configuration
it was rendered with, and the entire data area as stored.
Restoring one brings the old enclave back under its original
measurement, able to decrypt its own data; the new enclave
cannot decrypt the old one's data, so a backup serves
rollback to the old instance, never migration into the new
one. Backups may coexist, several of the same enclave
included: the decision to take a new one is made on the
variable parts (the data area's contents and the allowed
files' contents); a prospective backup whose measurement
and variable parts are identical to an existing backup is
not taken again.

`xtee-start rollback` verifies the backup's checklist,
stops the running instance, puts the backup's payload,
artifacts, data area and records back, and hands the
restored generation to the start logic.

## Updating, rolling back, stopping

* **Update**: push the new payload and make the same entry
  call. The changed set re-renders (the old enclave is
  backed up first), the start logic stops the old instance
  and starts the new one, and the measurement block names
  the new measurement to register.
* **Roll back**: `xtee-start rollback` (or through this
  file, `xtee.sh rollback`), optionally naming a backup ID
  from `xtee-start backups`.
* **Stop**: `xtee-start stop`. The boot autostart stays
  registered; the next boot serves the prepared record
  again. A stopped deployment that should not come back is
  stopped and its prepared record removed by hand.

## Sources

`xtee.sh` is generated by
`deploy/host/single/build-single.sh` from the parts in
this directory (the glue in `single/`, the entry program
`xtee`, the start logic `xtee-start`), the form's
manifest templates in `deploy/host/` and
`docker/manifests/`, and the product's shared parts (the
kernel step in `deploy/kernel/`, the trusted-file generator
in `docker/`). Regenerate it after changing any part, and
commit the regenerated file with the part's change.
