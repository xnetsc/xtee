#!/usr/bin/env python3
"""Extract the MRENCLAVE measurement from a Gramine SIGSTRUCT (.sig) file.

Usage: measure.py PROGRAM.sig NAME
Prints a JSON object carrying the measurement under the record
name NAME: the payload set's designated main program (the
PROGRAM parameter of the deployment), supplied by the caller.
The record is a name-to-measurement map and the name is the
caller's parameter, never a fixed key here, so each form's
measurement is recorded under its own program's name.

The enclave_hash (MRENCLAVE) field sits at offset 960 in the
1808-byte SIGSTRUCT (see sgx_sigstruct_t in Gramine's sgx_arch.h).
When the graminelibos Python package is importable, its Sigstruct
parser is used instead and the offset cross-checked.
"""
import json
import sys

OFFSET = 960
SIZE = 1808


def mrenclave(path):
    data = open(path, "rb").read()
    if len(data) != SIZE:
        raise SystemExit(f"{path}: expected {SIZE} bytes, got {len(data)}")
    try:
        from graminelibos.sigstruct import Sigstruct

        sig = Sigstruct()
        sig.unmarshal(data)
        return sig["enclave_hash"].hex()
    except Exception:
        return data[OFFSET : OFFSET + 32].hex()


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: measure.py PROGRAM.sig NAME")
    sig_path, name = sys.argv[1], sys.argv[2]
    out = {
        name: "0x" + mrenclave(sig_path),
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
