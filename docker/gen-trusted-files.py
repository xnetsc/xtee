#!/usr/bin/env python3
# gen-trusted-files.py -- compute the exact sgx.trusted_files set
# for the combined node image and print it as manifest entries,
# one `"file:<path>",` line per file, on stdout.
#
# The set is, by the deployment's protected-set rule, exactly
# the files the delivered runtime depends on, and nothing else:
# every file a shipped program depends on enters the set, and a
# dependency that cannot be found anywhere in the environment
# the enclave runs in fails the build by name; there is no
# partial set and no silent skip. The set is:
#   * the programs the node actually runs: the entrypoint the
#     manifest names, and the shared libraries packaged with it
#     (the business library and any dependency libraries packaged
#     next to it, which the host loads by full path). Programs
#     that are built but never executed or loaded by the
#     delivered node are not in the image and not in the set.
#   * the full transitive DT_NEEDED closure of those programs.
#     A needed name is resolved the way the build machine's own
#     dynamic loader resolves it, with two locations the enclave
#     arrangement itself puts first, in this order:
#       - a name containing a slash is a path, taken as it is;
#       - the app directory: a library packaged in the set wins
#         over every other copy (the operator's explicit set is
#         the deployment's first word on what runs);
#       - the Gramine runtime directory: the enclave loader's
#         one compiled-in default directory, whose copies the
#         enclave loader itself opens;
#       - the requiring object's RPATH chain (the object itself
#         first, then the objects that required it, nearest
#         first; an object's RPATH counts only when it carries
#         no RUNPATH, as the loader rules), with $ORIGIN
#         expanded against the directory of the object that
#         carries the entry;
#       - the packaging environment's LD_LIBRARY_PATH, when the
#         flow defines one;
#       - the requiring object's own RUNPATH (the loader
#         consults it only for that object's direct needs, which
#         is exactly the resolution performed here);
#       - the loader cache (/etc/ld.so.cache);
#       - the directories the loader configuration names
#         (/etc/ld.so.conf and its included files);
#       - the standard system directories: the multiarch
#         directories under /lib and /usr/lib, then /lib and
#         /usr/lib themselves.
#     The first locations keep the positions they have always
#     had in this tool, so a set that resolved before resolves
#     to the same copies now; the loader search behind them
#     reaches the copies a C-compiled program or library picks
#     up from the system it was built on, wherever they sit.
#     Only the one resolved copy is included, under its own
#     path: placement is identity, so the file sits inside the
#     enclave at the path it was found at, under protection. A
#     name that resolves nowhere after this whole search fails
#     the build, naming the name and its requirer; the failure
#     aborts the render, it does not widen or trim the set.
#   * the ELF interpreter of each shipped executable, resolved
#     the way Gramine's LibOS resolves it: by basename in the
#     library paths, whose defaults are /lib (the Gramine
#     runtime directory) and then /lib64, first hit only (see
#     find_interp in the LibOS runtime linker),
#   * any extra files named with --extra, which exist only for
#     files the runtime is measured to open beyond the dependency
#     closure (each such addition is justified by a diagnostic
#     run, never by guesswork),
#   * the runtime's own by-name files (RUNTIME_BY_NAME below):
#     files inside the Gramine runtime directory that the
#     runtime's own code opens by name at run time, in no
#     DT_NEEDED table, so no closure walk can find them. The
#     list is a measured fact about the shipped runtime,
#     established by running a battery of the affected calls
#     (name and address lookup above all) with only per-file
#     mounts in place and ablating candidates until the
#     battery's verdicts stop changing; a name on the list
#     that the runtime directory does not carry is a candidate
#     that this runtime does not have, and is omitted, never
#     an error (the depended-upon files above are the ones
#     whose absence fails the build).
#   * Classification of every file that comes in, by the
#     file's nature in its home environment, including its
#     mutability from outside the enclave: a file that is
#     executed is protected (it is in the trusted set above);
#     a file that is only read and is not rewritten in
#     normal operation is protected the same way; a file
#     enters the allowed list only when both halves of one
#     test hold: it is read-write in normal operation, by
#     either side (a file the outside may read and write
#     counts as read-write: the resolver configuration and
#     the hosts file are the standing examples, rewritten
#     by the environment the enclave runs in), and that
#     mutability does not affect security, because the
#     enclave consumes the file's content as untrusted
#     input and nothing the enclave's security rests on
#     has its content decided by that file. A file that is
#     mutable but whose mutability would affect security
#     does not enter the allowed list on this basis.
#     Whichever list a file is in, it is mounted by a
#     mount naming that exact file, never by its directory
#     (see --file-mounts and --check-manifest below, whose
#     check covers both lists).
#   * a CA root bundle, named with --ca-bundle: the one further
#     file the runtime opens beyond the closure. It is a trust
#     anchor, so it is measured like the programs themselves: a
#     bundle the host could swap would let the host substitute
#     verification results. The node's callers name the
#     deployment's pristine local bundle at its renamed path
#     (/app/ca-bundle.local.pem): the local half of the node's
#     root set, which the framework merges with the contract's
#     adopted bundle into the bundle served at the system CA
#     location (see the node manifest's CA layout note). The
#     host entry's run verb names the bundle file it assembled
#     for the launch the same way: a launched program's TLS
#     verification has the same trust anchor to protect, so its
#     bundle is pinned per launch rather than read from the
#     host unmeasured. A missing bundle fails the build, naming
#     the file.
#
# An ELF object whose dynamic section cannot be read (a
# DT_NEEDED or RPATH/RUNPATH string the file's own string table
# does not cover) fails the build by name: an object whose
# needs cannot be determined is not an object without needs.
#
# Paths are printed as image host paths, because the trusted-file
# check matches a file's host URI after mount translation; for
# the Gramine runtime directory (mounted at /lib in the enclave)
# the caller passes the image path of that directory.
#
# Usage:
#   gen-trusted-files.py --runtime-dir DIR --app-dir DIR \
#       --program NAME [--ca-bundle PATH] [--extra PATH ...]
#   gen-trusted-files.py --runtime-dir DIR --app-dir DIR \
#       --plugin-deps NAME
#   gen-trusted-files.py --runtime-dir DIR --app-dir DIR \
#       --program NAME --ca-bundle PATH --file-mounts \
#       [--file-mount-alias HOST=INSIDE ...]
#   gen-trusted-files.py --check-manifest MANIFEST \
#       --runtime-dir DIR --app-dir DIR
#
# --program is required and names the payload set's one
# designated main program (its basename inside --app-dir):
# the designation comes from the caller's parameter channel
# (the PROGRAM key of the deployment configuration), never
# from a default here, and a set whose designated main is
# absent fails the build, naming the file.
#
# --ca-bundle is required by the node's callers and by the
# host entry's run verb alike; it is optional only in form,
# for a caller with no bundle to pin.
#
# The --plugin-deps mode prints, for the one packaged library
# it names, the dependency libraries the host must load before
# that library itself: the library's transitive DT_NEEDED
# closure, resolved as above, restricted to the copies the
# enclave loader cannot reach by its own search. The enclave
# loader searches by bare name only in its runtime directory
# (and in the process library path the manifest renders, whose
# entries name the payload directory and that same runtime
# directory); a copy anywhere else, in the app directory or in
# any system location, is therefore printed, so the host loads
# it by path first and the library's needs resolve against it.
# A copy in the runtime directory is found by the loader itself
# and is not printed; a name that resolves nowhere fails, as
# in the trusted-set walk. The output is one comma-separated
# line, each dependency before the library that needs it: a
# copy in the app directory is printed as its basename (the
# host joins it onto the library's own directory, as it always
# has), and a copy anywhere else is printed as its full path,
# which is also its path inside the enclave (placement is
# identity). A library merely present in the app directory is
# not a dependency and is never printed: presence is not
# dependence, and loading such a library would start whatever
# it carries inside the enclave.
#
# The --file-mounts mode computes the same set and prints it
# as manifest mount lines instead of trusted entries: one
# single-file mount per set member that no directory mount
# covers, naming the exact file (the runtime directory's files
# at their /lib paths, every other file at its own path, which
# is its path inside the enclave as well; a file the caller
# places at a different inside path is declared with
# --file-mount-alias). The payload directory's own files get
# no line: the /app mount covers them, and it is the one
# directory mount the deployment keeps, because the directory
# is the deployment's own. No other directory is mounted
# whole, anywhere: a protected file is present inside the
# enclave through its own mount or through /app, never
# through its containing directory.
#
# The --check-manifest mode verifies a rendered manifest
# against that same rule, over the manifest's final lists:
# every trusted and allowed entry names one specific existing
# file (a directory entry is a violation), every listed file
# is covered by a single-file mount at its own path or by one
# of the excepted directory mounts (the payload directory
# /app, the enclave-produced data area at the /data mount,
# and the enclave-produced areas of their own: the CA
# area at the /etc/ssl/certs mount and the config cache
# area at the /config mount, each its own area outside the
# data volume, bound to the measurement like the data
# area), and no other host directory is
# mounted whole. A violation stops the render, naming the
# entry. The /qcnl control channel's directory mount and its
# directory entry in the node form are the standing exception
# the check names in its verdict: the channel's files are
# created and replaced at run time by design, so no per-file
# list can name them at prepare time. The issuer publish
# area's directory mount is an exception of the same class:
# its files (the JWKS, the discovery and registration
# documents, the CSR, and the certificate the operator
# places back) are created and replaced at run time by
# design, and every one of them is public, so the area is
# a plain mount at its own host path.
#
# Only the Python standard library is used, so the script runs in
# the packaging image, which carries python3 for Gramine's own
# tooling but no binutils.

import argparse
import glob
import os
import re
import struct
import sys


# The runtime's own by-name files: files inside the Gramine
# runtime directory that the runtime's code opens by name at
# run time, in no DT_NEEDED table. Measured on 2026-12-20
# against the pinned runtime (Gramine 1.9, glibc 2.40) with a
# direct-mode battery under per-file mounts only: the battery
# (getaddrinfo for a files name, a numeric address and a DNS
# name, getpwnam, getgrnam, getservbyname) fails every lookup
# with the dependency closure alone and passes in full with
# exactly this one file added, the /etc data files being
# mounted separately by the callers as before. Name service
# beyond the files database needed no module in the battery:
# the runtime's libc answers DNS through its internal path
# once /etc/resolv.conf is present (libnss_dns.so.2 and
# libresolv.so.2, mounted or not, changed no verdict), and
# the compat and db modules had no battery call. The list is
# a fact about this runtime, not a search result: a member
# the runtime directory does not carry is omitted from the
# set, and a runtime whose by-name behaviour differs must be
# re-measured, not assumed. The runtime tree carries no gconv
# module directory and no locale data at all, so charset
# conversion beyond the built-in set and named locales are
# unavailable in the enclave however the mounts are shaped;
# there is no file to name for them.
RUNTIME_BY_NAME = (
    "libnss_files.so.2",
)


class MalformedELF(Exception):
    """A file with a valid ELF header whose dynamic section
    cannot be read: its dependency names are undeterminable,
    which the protected-set rule treats as a build failure,
    never as an object without dependencies."""


def _elf_string(data, strtab_off, offset, path):
    if strtab_off + offset >= len(data):
        raise MalformedELF(
            "%s: a dynamic string at offset %d runs past the end of "
            "the file; the object's dependency names cannot be read"
            % (path, offset))
    end = data.index(b"\0", strtab_off + offset)
    return data[strtab_off + offset:end].decode("utf-8", "replace")


def parse_elf(path):
    """Return (needed, interp, rpath, runpath): the DT_NEEDED
    names, the PT_INTERP string, and the DT_RPATH / DT_RUNPATH
    directory lists (raw, unexpanded; None when the tag is
    absent) of a 64-bit little-endian ELF file, or (None, None,
    None, None) when the file is not one. A file that carries
    the ELF header but whose dynamic strings cannot be read
    raises MalformedELF."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None, None, None, None
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None, None, None, None
    e_phoff, = struct.unpack_from("<Q", data, 0x20)
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    loads = []
    dynamic = None
    interp = None
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(data):
            break
        (p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz,
         _memsz, _align) = struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1:  # PT_LOAD
            loads.append((p_vaddr, p_offset, p_filesz))
        elif p_type == 2:  # PT_DYNAMIC
            dynamic = (p_offset, p_filesz)
        elif p_type == 3:  # PT_INTERP
            raw = data[p_offset:p_offset + p_filesz]
            interp = raw.split(b"\0")[0].decode("utf-8", "replace")

    def vaddr_to_offset(addr):
        for vaddr, offset, filesz in loads:
            if vaddr <= addr < vaddr + filesz:
                return offset + (addr - vaddr)
        return None

    needed = []
    rpath = None
    runpath = None
    if dynamic is not None:
        dyn_off, dyn_size = dynamic
        strtab_addr = None
        needed_offs = []
        rpath_off = None
        runpath_off = None
        for j in range(dyn_size // 16):
            if dyn_off + j * 16 + 16 > len(data):
                raise MalformedELF(
                    "%s: the dynamic section is truncated; the "
                    "object's dependency names cannot be read" % path)
            d_tag, d_val = struct.unpack_from("<qQ", data, dyn_off + j * 16)
            if d_tag == 0:  # DT_NULL
                break
            if d_tag == 1:  # DT_NEEDED
                needed_offs.append(d_val)
            elif d_tag == 5:  # DT_STRTAB
                strtab_addr = d_val
            elif d_tag == 15:  # DT_RPATH
                rpath_off = d_val
            elif d_tag == 29:  # DT_RUNPATH
                runpath_off = d_val
        if needed_offs or rpath_off is not None or runpath_off is not None:
            if strtab_addr is None:
                raise MalformedELF(
                    "%s: the dynamic section names dependencies but "
                    "carries no string table; the object's dependency "
                    "names cannot be read" % path)
            strtab_off = vaddr_to_offset(strtab_addr)
            if strtab_off is None:
                raise MalformedELF(
                    "%s: the dynamic string table lies outside the "
                    "file's loaded segments; the object's dependency "
                    "names cannot be read" % path)
            for o in needed_offs:
                needed.append(_elf_string(data, strtab_off, o, path))
            if rpath_off is not None:
                rpath = _elf_string(data, strtab_off, rpath_off, path).split(":")
            if runpath_off is not None:
                runpath = _elf_string(data, strtab_off, runpath_off, path).split(":")
    return needed, interp, rpath, runpath


def _expand_path_entry(entry, origin):
    """Expand one RPATH/RUNPATH entry against the directory of
    the object that carries it: $ORIGIN (and ${ORIGIN}) is that
    directory, $LIB is the loader's library directory name,
    $PLATFORM the machine name. An empty entry names the
    process's working directory, which a prepare-time analysis
    has no fixed value for; it is skipped."""
    if not entry:
        return None
    out = entry.replace("${ORIGIN}", origin).replace("$ORIGIN", origin)
    out = out.replace("${LIB}", "lib").replace("$LIB", "lib")
    machine = os.uname().machine
    out = out.replace("${PLATFORM}", machine).replace("$PLATFORM", machine)
    return out


def _load_cache_entries():
    """The loader cache's (soname, path) pairs, in cache order,
    from /etc/ld.so.cache in the current glibc format. A cache
    in any other state (absent, an older format) contributes no
    entries: the configuration and standard directories behind
    it are searched directly as well."""
    try:
        with open("/etc/ld.so.cache", "rb") as f:
            data = f.read()
    except OSError:
        return []
    if len(data) < 48 or data[:17] != b"glibc-ld.so.cache":
        return []
    nlibs, = struct.unpack_from("<I", data, 20)

    def cstr(off):
        if off >= len(data):
            return None
        end = data.index(b"\0", off)
        return data[off:end].decode("utf-8", "replace")

    entries = []
    for i in range(nlibs):
        off = 48 + i * 24
        if off + 24 > len(data):
            break
        _flags, key, value, _osversion = struct.unpack_from("<iIII", data, off)
        soname = cstr(key)
        path = cstr(value)
        if soname and path:
            entries.append((soname, path))
    return entries


def _load_conf_dirs():
    """The directories the loader configuration names, in
    order: /etc/ld.so.conf and the files its include lines pull
    in. Comments and blank lines carry no directory."""
    dirs = []

    def read_conf(path):
        try:
            with open(path, "r") as f:
                lines = f.read().splitlines()
        except OSError:
            return
        for line in lines:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("include "):
                for inc in sorted(glob.glob(line[len("include "):].strip())):
                    read_conf(inc)
            elif line.startswith("/"):
                dirs.append(line)

    read_conf("/etc/ld.so.conf")
    return dirs


def _standard_dirs():
    """The standard system directories behind the cache: the
    multiarch directories that exist under /lib and /usr/lib,
    then /lib and /usr/lib themselves."""
    dirs = []
    for parent in ("/lib", "/usr/lib"):
        dirs.extend(sorted(glob.glob(parent + "/*-linux-gnu")))
    dirs.extend(["/lib", "/usr/lib"])
    return dirs


def _is_loader_elf(path):
    """True when the file can serve a 64-bit little-endian
    object's need: not an ELF at all (the loader opens it the
    same way), or an ELF of that class. A cache entry pointing
    at another class's copy is not the copy the loader would
    take for this walk, so the search moves on."""
    try:
        with open(path, "rb") as f:
            head = f.read(6)
    except OSError:
        return False
    if len(head) < 6 or head[:4] != b"\x7fELF":
        return True
    return head[4] == 2 and head[5] == 1


class Resolver:
    """Resolves DT_NEEDED names for the walk, in the order the
    header lays out. The search inputs come from the object
    files themselves, the packaging environment, and the
    machine's own loader configuration; nothing here carries a
    value of the tool's own."""

    def __init__(self, app_dir, runtime_dir):
        self.app_dir = app_dir
        self.runtime_dir = runtime_dir
        self.env_dirs = [d for d in
                         os.environ.get("LD_LIBRARY_PATH", "").split(":")
                         if d]
        self.cache_entries = _load_cache_entries()
        self.conf_dirs = _load_conf_dirs()
        self.std_dirs = _standard_dirs()

    def _in_dirs(self, dirs, name):
        for d in dirs:
            if d is None:
                continue
            cand = os.path.join(d, name)
            if os.path.isfile(cand):
                return cand
        return None

    def resolve(self, name, rpath_chain, own_runpath):
        """The one file the loader opens for a DT_NEEDED name
        required by an object whose RPATH chain (nearest first,
        each entry already expanded against its owner's
        directory) and own RUNPATH (likewise expanded) are
        given, or None when it resolves nowhere."""
        if "/" in name:
            return name if os.path.isfile(name) else None
        hit = self._in_dirs([self.app_dir, self.runtime_dir], name)
        if hit is not None:
            return hit
        for dirs in rpath_chain:
            hit = self._in_dirs(dirs, name)
            if hit is not None:
                return hit
        hit = self._in_dirs(self.env_dirs, name)
        if hit is not None:
            return hit
        if own_runpath:
            hit = self._in_dirs(own_runpath, name)
            if hit is not None:
                return hit
        for soname, path in self.cache_entries:
            if soname == name and os.path.isfile(path) \
                    and _is_loader_elf(path):
                return path
        hit = self._in_dirs(self.conf_dirs, name)
        if hit is not None:
            return hit
        return self._in_dirs(self.std_dirs, name)


def _path_lists(path):
    """(own_rpath, own_runpath) of one object: its RPATH and
    RUNPATH directory lists, each expanded against the
    object's own directory, None when the tag is absent. The
    RPATH list is the object's search contribution only when
    the object carries no RUNPATH; the caller applies that
    loader rule."""
    _needed, _interp, rpath, runpath = parse_elf(os.path.realpath(path))
    origin = os.path.dirname(os.path.realpath(path))

    def expand(entries):
        if entries is None:
            return None
        out = []
        for e in entries:
            d = _expand_path_entry(e, origin)
            if d is not None:
                out.append(d)
        return tuple(out)

    own_rpath = expand(rpath) if runpath is None else None
    return own_rpath, expand(runpath)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime-dir", required=True,
                    help="image path of Gramine's runtime directory "
                         "(mounted at /lib in the enclave)")
    ap.add_argument("--app-dir", required=True,
                    help="directory holding the shipped programs; "
                         "a parameter of the render, with no "
                         "default")
    ap.add_argument("--program", default=None,
                    help="the payload set's designated main program "
                         "(its basename inside --app-dir): the only "
                         "executable root, alongside the shared "
                         "libraries packaged in the app directory. "
                         "Required by the trusted-set mode: the "
                         "designation is a parameter of the "
                         "deployment, and a set without its "
                         "designated main fails the build")
    ap.add_argument("--extra", action="append", default=None,
                    help="extra file to trust (repeatable); only for "
                         "files a diagnostic run measured the "
                         "runtime opening beyond the closure")
    ap.add_argument("--ca-bundle", default=None,
                    help="a CA root bundle to pin in the trusted "
                         "set (the file the program's TLS "
                         "verification reads as its roots); when "
                         "given, always part of the trusted set, "
                         "and the build fails when it is absent; "
                         "the node's callers name the deployment "
                         "bundle, the host entry's run verb names "
                         "the bundle file it assembled for the "
                         "launch")
    ap.add_argument("--plugin-deps", default=None,
                    help="print the named packaged library's own "
                         "dependency closure that the enclave "
                         "loader cannot reach by its own search "
                         "(one comma-separated line, dependencies "
                         "first) instead of the trusted set; see "
                         "the header")
    ap.add_argument("--file-mounts", action="store_true",
                    help="print the trusted set as single-file "
                         "manifest mount lines instead of "
                         "trusted entries; see the header")
    ap.add_argument("--file-mount-alias", action="append",
                    default=None, metavar="HOST=INSIDE",
                    help="in --file-mounts mode, the set member "
                         "at HOST is mounted at INSIDE instead "
                         "of at its own path (repeatable); for "
                         "a member the caller places at a fixed "
                         "inside path, such as a staged CA "
                         "bundle")
    ap.add_argument("--check-manifest", default=None,
                    metavar="MANIFEST",
                    help="verify the rendered manifest at this "
                         "path against the per-file mount rule "
                         "and print the verdict, instead of "
                         "computing a set; see the header")
    args = ap.parse_args()

    if args.check_manifest is not None:
        return check_manifest(args)

    if args.plugin_deps is None:
        # The trusted-set mode's parameters, required by name:
        # they are parameters of the deployment, and a call
        # without them has no set to compute.
        if args.program is None:
            print("gen-trusted-files: --program is required for "
                  "the trusted set; it names the payload set's "
                  "designated main program", file=sys.stderr)
            return 1
        if args.ca_bundle is None:
            print("gen-trusted-files: --ca-bundle is required for "
                  "the trusted set; it names the CA root bundle "
                  "the set pins", file=sys.stderr)
            return 1

    app_dir = args.app_dir
    resolver = Resolver(app_dir, args.runtime_dir)

    if args.plugin_deps is not None:
        return plugin_deps(args, resolver)

    try:
        trusted = compute_set(args, resolver)
    except BuildError as e:
        print("gen-trusted-files: %s" % e, file=sys.stderr)
        return 1

    if args.file_mounts:
        try:
            lines = file_mounts(args, trusted)
        except BuildError as e:
            print("gen-trusted-files: %s" % e, file=sys.stderr)
            return 1
        for line in lines:
            print(line)
        return 0

    total = 0
    for path in sorted(trusted):
        try:
            total += os.path.getsize(path)
        except OSError:
            pass
        print('"file:%s",' % path)
    print("gen-trusted-files: %d files, %d bytes" % (len(trusted), total),
          file=sys.stderr)
    return 0


class BuildError(Exception):
    """A named build failure: the message states what is
    wrong and what would make it right, and the caller prints
    it and stops the build."""


def compute_set(args, resolver):
    """The trusted set for the trusted-set parameters in
    args: the set of host paths (each resolved file under its
    own path, plus the realpath of a file reached through a
    symlink, which the manifest check matches the same way).
    Raises BuildError on every named failure the header
    describes; there is no partial set."""

    # The roots: the one entrypoint program the manifest runs,
    # and every shared library packaged in the app directory
    # (the business library and the dependency libraries the
    # packaging copies next to it, which the host loads by full
    # path). Any other file in the directory is not a root:
    # a program nothing executes or loads is not a runtime
    # dependency.
    app_dir = args.app_dir
    roots = []
    program = os.path.join(app_dir, args.program)
    if not os.path.isfile(program):
        raise BuildError(
            "the designated main program %s does not exist in %s; "
            "the payload set must carry the main program its "
            "parameter channel designates (PROGRAM=%s)"
            % (program, app_dir, args.program))
    roots.append(program)
    for name in sorted(os.listdir(app_dir)):
        path = os.path.join(app_dir, name)
        if not os.path.isfile(path):
            continue
        if name.endswith(".so") or ".so." in name:
            roots.append(path)
    if not roots:
        raise BuildError("no shipped programs found in %s" % app_dir)
    # The runtime's own by-name files (see RUNTIME_BY_NAME):
    # a member the runtime directory carries joins the set as
    # a walk root, so its own needs are covered like any other
    # member's; a member it does not carry is a candidate this
    # runtime does not have and is omitted.
    for name in RUNTIME_BY_NAME:
        path = os.path.join(args.runtime_dir, name)
        if os.path.isfile(path):
            roots.append(path)

    # Resolution follows the search the header lays out, and
    # only the resolved copy is included. For the ELF
    # interpreter, Gramine's LibOS searches by basename in /lib
    # (the runtime directory) and then /lib64. Directories are
    # image host paths.
    interp_dirs = [args.runtime_dir, "/lib64"]

    trusted = set()       # paths as printed (image host paths)
    walked = set()        # (realpath, RPATH chain) pairs walked
    unresolved = []

    def add(path):
        trusted.add(path)
        real = os.path.realpath(path)
        if real != path:
            trusted.add(real)
        return real

    def resolve_interp(basename):
        """The one interpreter file Gramine's LibOS opens: the
        first hit of the basename in /lib, then /lib64."""
        for d in interp_dirs:
            cand = os.path.join(d, basename)
            if os.path.isfile(cand):
                return cand
        return None

    def visit(path, chain):
        real = os.path.realpath(path)
        key = (real, chain)
        if key in walked:
            return
        walked.add(key)
        needed, interp, _rpath, _runpath = parse_elf(real)
        if needed is None:
            return
        own_rpath, own_runpath = _path_lists(real)
        full_chain = ((own_rpath,) if own_rpath is not None else ()) + chain
        for name in needed:
            hit = resolver.resolve(name, full_chain, own_runpath)
            if hit is None:
                unresolved.append((name, path))
                continue
            add(hit)
            visit(hit, full_chain)
        if interp:
            hit = resolve_interp(os.path.basename(interp))
            if hit is None:
                unresolved.append((interp, path))
            else:
                add(hit)
                visit(hit, full_chain)

    for path in roots:
        add(path)
    # The CA root bundle: trusted, but not an ELF root, so it
    # is added to the set without entering the closure walk.
    if args.ca_bundle is not None:
        if not os.path.isfile(args.ca_bundle):
            raise BuildError(
                "CA bundle %s does not exist; without it the "
                "node's TLS verification has no roots"
                % args.ca_bundle)
        add(args.ca_bundle)
    for extra in args.extra or []:
        if not os.path.isfile(extra):
            raise BuildError("--extra %s does not exist" % extra)
        add(extra)
        roots.append(extra)

    try:
        for path in roots:
            visit(path, ())
    except MalformedELF as e:
        raise BuildError(str(e))
    except RecursionError:
        raise BuildError(
            "the dependency closure of the set in %s does not "
            "terminate" % app_dir)

    if unresolved:
        raise BuildError("; ".join(
            "%s required by %s cannot be resolved to any file "
            "in this image" % (name, requirer)
            for name, requirer in unresolved))
    return trusted


def _canonical_spellings(app_dir, runtime_dir, paths):
    """Group paths by the file they name (its realpath) and
    pick, per file, the spelling the mount derivation and the
    coverage judgement use: the spelling under the app
    directory as passed first, then under the runtime
    directory as passed, then the first spelling in sorted
    order. Returns {realpath: spelling}."""
    app = os.path.normpath(app_dir)
    rt = os.path.normpath(runtime_dir)

    def rank(p):
        if p == app or p.startswith(app + "/"):
            return (0, p)
        if p == rt or p.startswith(rt + "/"):
            return (1, p)
        return (2, p)

    groups = {}
    for p in paths:
        groups.setdefault(os.path.realpath(p), []).append(p)
    return {real: sorted(spellings, key=rank)[0]
            for real, spellings in groups.items()}


def file_mounts(args, trusted):
    """The --file-mounts mode's lines: one single-file mount
    per distinct file of the trusted set that no directory
    mount covers, in inside-path order. A runtime directory
    file mounts at its /lib path, every other file at its own
    path (which is its inside path as well), and a file the
    caller declares an alias for mounts at the declared
    inside path. The payload directory's files get no line:
    the /app mount covers them."""
    aliases = {}
    for item in args.file_mount_alias or []:
        host, sep, inside = item.partition("=")
        if not sep or not host or not inside:
            raise BuildError(
                "--file-mount-alias %s is not of the form "
                "HOST=INSIDE" % item)
        aliases[os.path.realpath(host)] = inside
    app = os.path.normpath(args.app_dir)
    rt = os.path.normpath(args.runtime_dir)
    by_inside = {}
    for real, canon in _canonical_spellings(
            args.app_dir, args.runtime_dir, trusted).items():
        if real in aliases:
            inside = aliases[real]
        elif canon == app or canon.startswith(app + "/"):
            continue
        elif canon.startswith(rt + "/"):
            inside = "/lib/" + canon[len(rt) + 1:]
        else:
            inside = canon
        if inside in by_inside and by_inside[inside] != canon:
            raise BuildError(
                "two set members claim the inside path %s: %s "
                "and %s; the render cannot mount both"
                % (inside, by_inside[inside], canon))
        by_inside[inside] = canon
    return ['  { path = "%s", uri = "file:%s" },'
            % (inside, by_inside[inside])
            for inside in sorted(by_inside)]


def check_manifest(args):
    """The --check-manifest mode: verify a rendered manifest
    against the per-file mount rule, over its final trusted
    and allowed lists and its final mounts. Returns 0 with a
    one-line verdict, or 1 with every violation named. The
    rule, and its exceptions, are the header's: entries name
    specific existing files, each covered by a mount naming
    that exact file or by an excepted directory mount (the
    payload directory, the enclave-produced data area, the
    enclave-produced CA area, the /qcnl control channel and
    the issuer publish area, the two runtime-exchanged
    areas the verdict names); no other host directory is
    mounted whole."""
    path = args.check_manifest
    try:
        with open(path) as f:
            text = f.read()
    except OSError as e:
        print("gen-trusted-files: cannot read the rendered "
              "manifest %s: %s" % (path, e), file=sys.stderr)
        return 1

    # The mounts, in either shape a manifest carries them:
    # the [[fs.mounts]] blocks gramine-manifest renders, or
    # single-line inline tables.
    mounts = []  # (inside path, uri or None, type or None)

    def mount_of(block):
        pm = re.search(r'path\s*=\s*"([^"]+)"', block)
        if pm is None:
            return
        um = re.search(r'uri\s*=\s*"([^"]+)"', block)
        tm = re.search(r'type\s*=\s*"([^"]+)"', block)
        mounts.append((pm.group(1),
                       um.group(1) if um else None,
                       tm.group(1) if tm else None))

    for block in re.split(r"\[\[fs\.mounts\]\]", text)[1:]:
        mount_of(block.split("[[", 1)[0].split("\n[", 1)[0])
    for block in re.findall(r"\{([^{}]*)\}", text):
        mount_of(block)

    def entries(key):
        # The list form (a plain or sgx.-prefixed key holding
        # "file:..." strings) and the [[...]] table form
        # gramine-manifest renders, with a uri line per entry.
        short = key.split(".", 1)[1] if "." in key else key
        out = []
        m = re.search(r"(?:^|\n)\s*(?:" + re.escape(key) + "|" +
                      re.escape(short) + r")\s*=\s*\[(.*?)\]",
                      text, re.S)
        if m:
            out.extend(re.findall(r'"file:([^"]+)"', m.group(1)))
        out.extend(re.findall(
            r"\[\[" + re.escape(key) +
            r'\]\]\s*uri\s*=\s*"file:([^"]+)"', text))
        return out

    trusted = entries("sgx.trusted_files")
    allowed = entries("sgx.allowed_files")

    # The directory mounts, and which of them the rule
    # excepts. A mount is the data area when it is the /data
    # mount or an encrypted mount (an encrypted mount's host
    # directory holds only what the enclave itself sealed
    # there); the CA area is the /etc/ssl/certs mount, its
    # own area outside the data volume, and a directory
    # mounted from inside an excepted area shares that
    # area's exception.
    dir_mounts = []
    file_mount_hosts = set()  # realpaths of the file mounts' hosts
    for inside, uri, mtype in mounts:
        if uri is None or not uri.startswith("file:"):
            continue
        host = uri[len("file:"):]
        if os.path.isdir(host):
            dir_mounts.append((inside, host, mtype))
        elif os.path.exists(host):
            file_mount_hosts.add(os.path.realpath(host))
    permitted = []  # (inside, host, reason)
    for inside, host, mtype in dir_mounts:
        if inside == "/app":
            permitted.append((inside, host, "the payload directory"))
        elif inside == "/etc/ssl/certs":
            permitted.append((inside, host,
                              "the enclave-produced CA area"))
        elif inside == "/config":
            permitted.append((inside, host,
                              "the enclave-produced config "
                              "cache area"))
        elif inside == "/data" or mtype == "encrypted":
            permitted.append((inside, host,
                              "the enclave-produced data area"))
        elif inside == "/qcnl":
            permitted.append((inside, host,
                              "the /qcnl control channel"))
        elif inside == "/config/oidc-publish":
            permitted.append((inside, host,
                              "the issuer publish area"))
    for inside, host, mtype in dir_mounts:
        if any(inside == p[0] and host == p[1] for p in permitted):
            continue
        if any(host.startswith(p[1] + "/") for p in permitted):
            permitted.append((inside, host,
                              "a directory on the data area"))
    # The same extension for an excepted area's directory
    # that does not exist yet at render time (an area's
    # backing directory is created by the start logic, not
    # by the preparation): the CA area's mount is an area
    # mount by its inside path, and a mount whose host path
    # sits inside an already-permitted directory and does
    # not name an existing file is an area mount of that
    # area, not a file mount.
    for inside, uri, mtype in mounts:
        if uri is None or not uri.startswith("file:"):
            continue
        host = uri[len("file:"):]
        if os.path.isfile(host):
            continue
        if any(inside == p[0] and host == p[1] for p in permitted):
            continue
        if inside == "/etc/ssl/certs":
            permitted.append((inside, host,
                              "the enclave-produced CA area"))
        elif inside == "/config":
            permitted.append((inside, host,
                              "the enclave-produced config "
                              "cache area"))
        elif any(host == p[1] or host.startswith(p[1] + "/")
                 for p in permitted):
            permitted.append((inside, host,
                              "a directory inside an excepted area"))
    perm_hosts = [p[1] for p in permitted]
    perm_reals = [os.path.realpath(h) for h in perm_hosts]

    def under_permitted(real):
        return any(real == h or real.startswith(h + "/")
                   for h in perm_reals)

    violations = []
    for inside, host, mtype in dir_mounts:
        if not any(inside == p[0] and host == p[1]
                   for p in permitted):
            violations.append(
                "the directory %s is mounted whole at %s; only "
                "the files a set needs may be mounted, each by "
                "a mount naming that exact file" % (host, inside))
    for inside, uri, mtype in mounts:
        if uri is None or not uri.startswith("file:"):
            continue
        host = uri[len("file:"):]
        if os.path.isdir(host):
            continue
        if any(inside == p[0] and host == p[1] for p in permitted):
            # An excepted area mount whose directory the
            # deployment itself creates; its existence is the
            # preparation's own business, not this check's.
            continue
        if not os.path.exists(host):
            violations.append(
                "the mount at %s names %s, which does not "
                "exist in this environment; a mount is emitted "
                "only for a file that exists" % (inside, host))

    def check_entries(names, kind):
        groups = {}
        for name in names:
            if name.endswith("/") or os.path.isdir(name):
                if os.path.realpath(name.rstrip("/")) in perm_reals:
                    continue
                violations.append(
                    "the %s entry %s names a directory; the "
                    "lists name specific files only"
                    % (kind, name))
                continue
            groups.setdefault(os.path.realpath(name), []).append(name)
        canon = _canonical_spellings(args.app_dir,
                                     args.runtime_dir,
                                     [n for g in groups.values()
                                      for n in g])
        for real, spellings in groups.items():
            host = canon[real]
            if not os.path.isfile(real):
                if kind == "trusted" or not under_permitted(real):
                    violations.append(
                        "the %s entry %s does not name an "
                        "existing file in this environment; an "
                        "entry is emitted only for a file that "
                        "exists" % (kind, host))
                continue
            if real in file_mount_hosts or under_permitted(real):
                continue
            violations.append(
                "the %s entry %s has no covering mount; a "
                "listed file is present through a mount naming "
                "that exact file, or under an excepted "
                "directory mount" % (kind, host))
        return len(groups)

    n_trusted = check_entries(trusted, "trusted")
    n_allowed = check_entries(allowed, "allowed")
    if violations:
        for v in violations:
            print("gen-trusted-files: manifest check: %s" % v,
                  file=sys.stderr)
        return 1
    notes = sorted({p[2] for p in permitted
                    if p[2] != "the payload directory"})
    verdict = ("gen-trusted-files: manifest check: %d trusted "
               "files, %d allowed files, %d single-file mounts; "
               "every listed file is covered by its own mount "
               "or by the payload directory mount"
               % (n_trusted, n_allowed, len(file_mount_hosts)))
    if notes:
        verdict += "; excepted directory mounts present: " \
            + ", ".join(notes)
    print(verdict, file=sys.stderr)
    return 0


def plugin_deps(args, resolver):
    """The --plugin-deps mode: the named packaged library's
    dependency closure that the enclave loader cannot reach by
    its own search, dependencies before the libraries that need
    them. See the header for the print format."""
    app_dir = args.app_dir
    plugin_path = os.path.join(app_dir, args.plugin_deps)
    if not os.path.isfile(plugin_path):
        print("gen-trusted-files: plugin %s does not exist"
              % plugin_path, file=sys.stderr)
        return 1
    runtime_real = os.path.realpath(args.runtime_dir)
    app_real = os.path.realpath(app_dir)
    plugin_real = os.path.realpath(plugin_path)
    deps = []
    seen = set()
    unresolved = []

    def visit(path, chain):
        real = os.path.realpath(path)
        needed, _interp, _rpath, _runpath = parse_elf(real)
        if needed is None:
            return
        own_rpath, own_runpath = _path_lists(real)
        full_chain = ((own_rpath,) if own_rpath is not None else ()) + chain
        for name in needed:
            hit = resolver.resolve(name, full_chain, own_runpath)
            if hit is None:
                unresolved.append((name, path))
                continue
            hit_real = os.path.realpath(hit)
            if os.path.dirname(hit_real) == runtime_real:
                # The enclave loader reaches this copy by its
                # own search; the host does not load it.
                continue
            if hit_real == plugin_real:
                continue
            if os.path.dirname(hit_real) == app_real:
                printed = os.path.basename(hit)
            else:
                printed = hit
            if printed in seen:
                continue
            seen.add(printed)
            visit(hit, full_chain)
            deps.append(printed)

    try:
        visit(plugin_path, ())
    except MalformedELF as e:
        print("gen-trusted-files: %s" % e, file=sys.stderr)
        return 1
    except RecursionError:
        print("gen-trusted-files: the dependency closure of %s "
              "does not terminate" % plugin_path, file=sys.stderr)
        return 1
    if unresolved:
        for name, requirer in unresolved:
            print("gen-trusted-files: %s required by %s cannot be "
                  "resolved to any file in this image" % (name, requirer),
                  file=sys.stderr)
        return 1
    print(",".join(deps))
    return 0


if __name__ == "__main__":
    sys.exit(main())
