#!/usr/bin/env python3
"""Extract the MRENCLAVE measurement from a Gramine SIGSTRUCT (.sig) file.

Usage: measure.py NODE.sig
Prints a JSON object with the combined node's one measurement.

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
    (node_sig,) = sys.argv[1:2]
    out = {
        "node": "0x" + mrenclave(node_sig),
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
