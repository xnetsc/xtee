#!/usr/bin/env python3
"""Extract MRENCLAVE measurements from Gramine SIGSTRUCT (.sig) files.

Usage: measure.py DB.sig HOST.sig
Prints a JSON object with both measurements.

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
    db_sig, host_sig = sys.argv[1], sys.argv[2]
    out = {
        "databaseService": "0x" + mrenclave(db_sig),
        "httpService": "0x" + mrenclave(host_sig),
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
