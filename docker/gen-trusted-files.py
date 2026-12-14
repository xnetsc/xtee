#!/usr/bin/env python3
# gen-trusted-files.py -- compute the exact sgx.trusted_files set
# for the combined node image and print it as manifest entries,
# one `"file:<path>",` line per file, on stdout.
#
# The set is, by the deployment's protected-set rule:
#   * the shipped programs themselves (the node entrypoint, the
#     database, the framework host, the business library, and any
#     dependency libraries packaged next to the business library),
#   * the full transitive DT_NEEDED closure of those programs,
#     resolved against every directory the enclave's loader can
#     consult, with every existing copy of a needed library
#     included (the loader's search order decides which copy is
#     opened; the set must cover the opened one, and the surplus
#     copies cost nothing next to a directory-wide trust entry),
#   * the ELF interpreter of each shipped executable, likewise
#     with every existing copy included (Gramine's LibOS searches
#     for the interpreter by basename in the library paths, see
#     find_interp in the LibOS runtime linker),
#   * any extra files named with --extra, which exist only for
#     files the runtime is measured to open beyond the dependency
#     closure (each such addition is justified by a diagnostic
#     run, never by guesswork).
#
# Paths are printed as image host paths, because the trusted-file
# check matches a file's host URI after mount translation; for
# the Gramine runtime directory (mounted at /lib in the enclave)
# the caller passes the image path of that directory.
#
# Usage:
#   gen-trusted-files.py --runtime-dir DIR --app-dir DIR \
#       [--extra PATH ...]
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
    ap.add_argument("--app-dir", default="/app",
                    help="directory holding the shipped programs")
    ap.add_argument("--extra", action="append", default=[],
                    help="extra file to trust (repeatable); only for "
                         "files a diagnostic run measured the "
                         "runtime opening beyond the closure")
    args = ap.parse_args()

    app_dir = args.app_dir
    # The shipped programs: the three framework binaries and the
    # business library are named; every other shared library in
    # the directory is a packaged dependency of the business
    # library (the packaging copies exactly those there).
    roots = []
    for name in sorted(os.listdir(app_dir)):
        path = os.path.join(app_dir, name)
        if not os.path.isfile(path):
            continue
        if name in ("ratls-node", "rqlited", "ratls-host", "business.so") \
                or name.endswith(".so") or ".so." in name:
            roots.append(path)
    if not roots:
        print("gen-trusted-files: no shipped programs found in %s" % app_dir,
              file=sys.stderr)
        return 1

    # Directories the enclave's loader can consult, as image host
    # paths, in the order the packaging wants them considered.
    # Every existing copy of a needed library is included, so the
    # exact search order does not decide correctness.
    search_dirs = [
        app_dir,
        args.runtime_dir,
        "/lib64",
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/usr/lib",
        "/usr/local/lib",
        "/usr/local/lib/x86_64-linux-gnu",
    ]

    trusted = set()       # paths as printed (image host paths)
    walked = set()        # realpaths whose DT_NEEDED were walked
    unresolved = []

    def add(path):
        trusted.add(path)
        real = os.path.realpath(path)
        if real != path:
            trusted.add(real)
        return real

    def candidates(name):
        if "/" in name:
            return [name] if os.path.isfile(name) else []
        found = []
        for d in search_dirs:
            cand = os.path.join(d, name)
            if os.path.isfile(cand):
                found.append(cand)
        return found

    queue = list(roots)
    for path in roots:
        add(path)
    for extra in args.extra:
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
        names = list(needed)
        if interp:
            # The interpreter is searched by basename in the
            # library paths; include it by its basename.
            names.append(os.path.basename(interp))
        for name in names:
            found = candidates(name)
            if not found:
                unresolved.append((name, path))
                continue
            for cand in found:
                add(cand)
                queue.append(cand)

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
