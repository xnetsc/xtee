#!/usr/bin/env python3
# gen-trusted-files.py -- compute the exact sgx.trusted_files set
# for the combined node image and print it as manifest entries,
# one `"file:<path>",` line per file, on stdout.
#
# The set is, by the deployment's protected-set rule, exactly
# the files the delivered runtime depends on, and nothing else:
#   * the programs the node actually runs: the entrypoint the
#     manifest names, and the shared libraries packaged with it
#     (the business library and any dependency libraries packaged
#     next to it, which the host loads by full path). Programs
#     that are built but never executed or loaded by the
#     delivered node are not in the image and not in the set.
#   * the full transitive DT_NEEDED closure of those programs,
#     with each needed library resolved the way the enclave's
#     own loader resolves it, and only the resolved copy
#     included: the runtime's dynamic linker carries exactly
#     one compiled-in default directory, its own Gramine
#     runtime directory, so a needed library is the copy in
#     that directory (a library packaged in the app directory
#     is already a root, loaded by path, and satisfies the
#     name itself). Copies at other paths are never opened
#     and are not included; a name that resolves nowhere fails
#     the build, it does not widen the set.
#   * the ELF interpreter of each shipped executable, resolved
#     the way Gramine's LibOS resolves it: by basename in the
#     library paths, whose defaults are /lib (the Gramine
#     runtime directory) and then /lib64, first hit only (see
#     find_interp in the LibOS runtime linker),
#   * any extra files named with --extra, which exist only for
#     files the runtime is measured to open beyond the dependency
#     closure (each such addition is justified by a diagnostic
#     run, never by guesswork).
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
# closure, restricted to the copies packaged in the app
# directory. Those are the libraries the enclave's loader
# cannot find on its own (it does not search the app directory
# for a DT_NEEDED name), so the host loads them by path first
# and the library's needs resolve against them. A name that
# resolves only in the runtime directory is found by the
# loader itself and is not printed; a name that resolves
# nowhere fails, as in the trusted-set walk. The output is one
# comma-separated line of basenames, each dependency before
# the library that needs it. A library merely present in the
# app directory is not a dependency and is never printed:
# presence is not dependence, and loading such a library
# would start whatever it carries inside the enclave.
#
# Only the Python standard library is used, so the script runs in
# the packaging image, which carries python3 for Gramine's own
# tooling but no binutils.

import argparse
import os
import struct
import sys


def parse_elf(path):
    """Return (needed, interp): the DT_NEEDED names and the
    PT_INTERP string of a 64-bit little-endian ELF file, or
    (None, None) when the file is not one."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return None, None
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None, None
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
    if dynamic is not None:
        dyn_off, dyn_size = dynamic
        strtab_addr = None
        needed_offs = []
        for j in range(dyn_size // 16):
            d_tag, d_val = struct.unpack_from("<qQ", data, dyn_off + j * 16)
            if d_tag == 0:  # DT_NULL
                break
            if d_tag == 1:  # DT_NEEDED
                needed_offs.append(d_val)
            elif d_tag == 5:  # DT_STRTAB
                strtab_addr = d_val
        if strtab_addr is not None:
            strtab_off = vaddr_to_offset(strtab_addr)
            if strtab_off is not None:
                for o in needed_offs:
                    end = data.index(b"\0", strtab_off + o)
                    needed.append(data[strtab_off + o:end].decode("utf-8", "replace"))
    return needed, interp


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
                         "dependency closure inside the app "
                         "directory (one comma-separated line of "
                         "basenames, dependencies first) instead "
                         "of the trusted set; see the header")
    args = ap.parse_args()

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
    # The roots: the one entrypoint program the manifest runs,
    # and every shared library packaged in the app directory
    # (the business library and the dependency libraries the
    # packaging copies next to it, which the host loads by full
    # path). Any other file in the directory is not a root:
    # a program nothing executes or loads is not a runtime
    # dependency.
    roots = []
    if args.plugin_deps is None:
        program = os.path.join(app_dir, args.program)
        if not os.path.isfile(program):
            print("gen-trusted-files: the designated main program %s "
                  "does not exist in %s; the payload set must carry the "
                  "main program its parameter channel designates "
                  "(PROGRAM=%s)" % (program, app_dir, args.program),
                  file=sys.stderr)
            return 1
        roots.append(program)
        for name in sorted(os.listdir(app_dir)):
            path = os.path.join(app_dir, name)
            if not os.path.isfile(path):
                continue
            if name.endswith(".so") or ".so." in name:
                roots.append(path)
        if not roots:
            print("gen-trusted-files: no shipped programs found in %s" % app_dir,
                  file=sys.stderr)
            return 1

    # Resolution follows the enclave's own loader, and only the
    # resolved copy is included. For a DT_NEEDED name, the
    # runtime's dynamic linker consults its one compiled-in
    # default directory, the Gramine runtime directory; a name
    # matching a library packaged in the app directory is
    # satisfied by that root (the host loads it by path before
    # the business library). For the ELF interpreter, Gramine's
    # LibOS searches by basename in /lib (the runtime directory)
    # and then /lib64. Directories are image host paths.
    interp_dirs = [args.runtime_dir, "/lib64"]

    trusted = set()       # paths as printed (image host paths)
    walked = set()        # realpaths whose DT_NEEDED were walked
    unresolved = []

    def add(path):
        trusted.add(path)
        real = os.path.realpath(path)
        if real != path:
            trusted.add(real)
        return real

    def resolve_needed(name):
        """The one file the enclave's loader opens for a
        DT_NEEDED name, or None when it resolves nowhere."""
        if "/" in name:
            return name if os.path.isfile(name) else None
        packaged = os.path.join(app_dir, name)
        if os.path.isfile(packaged):
            return packaged
        in_runtime = os.path.join(args.runtime_dir, name)
        if os.path.isfile(in_runtime):
            return in_runtime
        return None

    def resolve_interp(basename):
        """The one interpreter file Gramine's LibOS opens: the
        first hit of the basename in /lib, then /lib64."""
        for d in interp_dirs:
            cand = os.path.join(d, basename)
            if os.path.isfile(cand):
                return cand
        return None

    if args.plugin_deps is not None:
        plugin_path = os.path.join(app_dir, args.plugin_deps)
        if not os.path.isfile(plugin_path):
            print("gen-trusted-files: plugin %s does not exist"
                  % plugin_path, file=sys.stderr)
            return 1
        app_real = os.path.realpath(app_dir)
        deps = []
        seen = set()

        def visit(path):
            needed, _interp = parse_elf(os.path.realpath(path))
            if needed is None:
                return
            for name in needed:
                hit = resolve_needed(name)
                if hit is None:
                    unresolved.append((name, path))
                    continue
                if os.path.dirname(os.path.realpath(hit)) != app_real:
                    # Resolved outside the app directory: the
                    # enclave's loader finds it on its own paths,
                    # so the host does not load it as a dependency.
                    continue
                base = os.path.basename(hit)
                if base == args.plugin_deps or base in seen:
                    continue
                seen.add(base)
                visit(hit)
                deps.append(base)

        visit(plugin_path)
        if unresolved:
            for name, requirer in unresolved:
                print("gen-trusted-files: %s required by %s cannot be "
                      "resolved to any file in this image" % (name, requirer),
                      file=sys.stderr)
            return 1
        print(",".join(deps))
        return 0

    queue = list(roots)
    for path in roots:
        add(path)
    # The CA root bundle, when one is named: trusted, but not
    # an ELF root, so it is added to the set without entering
    # the closure walk.
    if args.ca_bundle is not None:
        if not os.path.isfile(args.ca_bundle):
            print("gen-trusted-files: CA bundle %s does not exist; "
                  "without it the node's TLS verification has no "
                  "roots" % args.ca_bundle, file=sys.stderr)
            return 1
        add(args.ca_bundle)
    for extra in args.extra or []:
        if not os.path.isfile(extra):
            print("gen-trusted-files: --extra %s does not exist" % extra,
                  file=sys.stderr)
            return 1
        add(extra)
        queue.append(extra)

    while queue:
        path = queue.pop()
        real = os.path.realpath(path)
        if real in walked:
            continue
        walked.add(real)
        needed, interp = parse_elf(real)
        if needed is None:
            continue
        for name in needed:
            hit = resolve_needed(name)
            if hit is None:
                unresolved.append((name, path))
                continue
            add(hit)
            queue.append(hit)
        if interp:
            hit = resolve_interp(os.path.basename(interp))
            if hit is None:
                unresolved.append((interp, path))
                continue
            add(hit)
            queue.append(hit)

    if unresolved:
        for name, requirer in unresolved:
            print("gen-trusted-files: %s required by %s cannot be "
                  "resolved to any file in this image" % (name, requirer),
                  file=sys.stderr)
        return 1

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


if __name__ == "__main__":
    sys.exit(main())
