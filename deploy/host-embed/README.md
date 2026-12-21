# Embedded form, host mode (no container)

The embedded (library) form run directly on an SGX host, with
no container. In this form the framework is a library loaded
by an embedding host program; the host program is the
enclave's entrypoint, and the measurement covers the host
program, the library and their dependency closure. The
example host program in `examples/embed-host` is the
reference instance of a host program; a deployment's own
host program takes its place without any change to this
machinery.

Operations receives exactly one file:

    deploy/host-embed/xtee.sh

It is self-contained: the entry program, the start logic,
the manifest template and the trusted-file generator are
embedded in it, and everything else it needs it downloads
from the project's releases with SHA-256 verification. Hand
operations that one file; nothing else from this repository
is needed, and no document in this repository needs to be
read to run it (the file's own header states the full
configuration set and the installed layout).

Running it once on a fresh host prepares the environment:
the kernel step (the running kernel is checked for the SGX
EAUG/EREMOVE race fix and replaced only when the fix is
absent; a host that just received the fixed kernel ends the
run with a reboot demand and needs nothing run again after
the reboot), the Intel SGX runtime and the AESM service, the
QCNL configuration with the initial PCCS URL, the patched
Gramine, the entry program and the start logic, the signing
key and the seeded configuration. The preparation installs
no process of this deployment and starts nothing; a second
run changes nothing (idempotent). The first supervisor run
registers the boot autostart for the start logic, so a host
reboot brings the deployment back with no further command.

## The configuration set

Every value the machinery consumes was established when the
environment was prepared, in the install's configuration
file (at `/etc/xtee/config.env` under the default layout;
the entry and the start logic locate it through the record
the preparation leaves in the install's lib directory,
`config.path`):
the preparation seeds it from its own command's environment
and seeds this deployment's standing values as values in the
file. There are no default values anywhere in the logic: a
value no channel supplies fails the step that consumes it,
naming the parameter.

    REGISTRY_RPC    the registry chain RPC endpoint
    CONTRACT_ADDR   the registry contract address
    PROGRAM         the payload set's designated main
                    program, the embedding host program;
                    the shipped configuration carries
                    `embed-host`, the example host program
    EMBED_LIBRARY   the framework library's file name inside
                    the set, on the routes that load it
                    dynamically; the shipped configuration
                    carries `ratls-embed.so`. The import
                    route declares it empty (the key present
                    with an empty value); an undeclared key,
                    or a declared library the set does not
                    carry, fails the render by name

The two chain values reach the framework library through
the rendered manifest's environment; the library reads them
there itself, under the first form's own names, and the
bootstrap takes no parameters: the host program hands it
nothing. The data directory is `/data`, the run location is
`/app`, and the library's remaining values come from its own
channels, the first form's own.

## Layout

    /opt/xtee/bin/xtee         the preparation entry
    /opt/xtee/bin/xtee-start   the start logic
    /opt/xtee/lib/                   the manifest template
                                                 and the trusted-file
                                                 generator
    /opt/xtee/lib/config.path        the record of this install's
                                                 configuration file
                                                 location
    /usr/local/bin/xtee              PATH link to the entry
    /usr/local/bin/xtee-start        PATH link to the start logic
    /etc/xtee/config.env             the prepared environment
    /etc/xtee/enclave-key.pem        the host's signing key
    /var/lib/xtee/                   framework state: the prepared
                                                 record, renders,
                                                 backups
    /app                                         the payload run location
    /data                                        the deployment's data

## Running

The deployment system pushes the payload to its drop point
and calls the entry with the payload's own operands:

    xtee /path/to/embed-host /path/to/ratls-embed.so

The command line is the whole surface: the first operand is
the set's main program (here the host program), the operands
after it are payload files or whole directories added to the
set, and everything after an explicit `--` is the main
program's own arguments. The command takes no other
parameters: no flags, no verbs. The prepared set is the main
file, the listed files and directories, and the dependency
closure the trusted-file analysis computes over them.

The entry folds the set into the run location, renders and
signs the manifest, and writes the prepared record in the
framework state. Preparation is decided by content: when the
set, the arguments and the render-relevant configuration
hash to what the prepared record already carries, nothing is
rendered again. Before a re-render replaces a prepared set,
the whole outgoing enclave is preserved as a backup (see
below). The entry then hands the prepared record to the
start logic, which makes sure that generation is the one
served (stopping a running older generation first; never two
at once), and the entry execs itself into the start logic's
log follower: the caller sees one continuous process and the
enclave's output, while the enclave's life belongs to the
start logic alone and does not end when the caller closes.

The payload takes one of two shapes, and the configuration
declares which: the dynamic routes' pair (the host program
under the name the `PROGRAM` key gives it and the library
under the name the `EMBED_LIBRARY` key gives it, plus any
dependency libraries), or the import route's single binary
(the host program under its `PROGRAM` name, the framework
compiled into it from source, no library file; the route
declares `EMBED_LIBRARY` empty in the configuration). The
measurement block the entry prints names the shape it
rendered.

The start logic is a separate program with its own verbs:

    xtee-start status            report the prepared set and
                                 its processes
    xtee-start stop              stop the supervisor and its
                                 enclave
    xtee-start backups           list the backups
    xtee-start rollback [ID]     restore a backup (the newest
                                 by default) and serve it again

This file forwards `status`, `stop`, `supervise`, `ensure`,
`follow`, `backups` and `rollback` to the start logic, and
every other invocation to the entry.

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
files' contents); a prospective backup whose measurement and
variable parts are identical to an existing backup is not
taken again.

## Sources

`xtee.sh` is generated by
`deploy/host-embed/single/build-single.sh` from the parts in
this directory (the glue in `single/`, the entry program
`xtee`, the start logic `xtee-start`), the form's
manifest template in `docker/manifests/`, and the product's
shared parts (the kernel step in `deploy/kernel/`, the
trusted-file generator in `docker/`). Regenerate it after
changing any part, and commit the regenerated file with the
part's change.
