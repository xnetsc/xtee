#!/usr/bin/env python3
"""Generate the proof bundle of a proof-carrying deployment.

This is the generator the packaging paths run: the two
container builds' artifacts stages, and the two host
single-file entries (which carry this file as an embedded
part). The Go generator (tools/proof-bundle, over
internal/proofbundle) implements the same definitions for
the Go-side flows and tests; a conformance test keeps the
two producing identical bytes.

Modes:

  corehash   print the bundle core hash for the given
             packaging inputs: the SHA-256 of the canonical
             core form (the bundle object without its
             measurement and signature). A finalize computes
             it before the manifest is rendered and passes
             it to the render, so the signed manifest binds
             it.
  sign       write the finished bundle: the core inputs
             plus the measurement the finalize's signing
             produced, signed with the enclave signing key.
  evidence   print the capability evidence extracted from
             the named artifacts, as JSON.
  verify     verify a written bundle's signature under its
             carried signer key; prints OK.

Canonical JSON, the form every hash and signature here is
computed over: object keys sorted, no whitespace, arrays in
order, strings minimally escaped, non-ASCII as raw UTF-8,
integer numbers only. A string carrying a control character
cannot be canonicalised; the generator refuses it.
"""

import argparse
import base64
import hashlib
import json
import sys

EGRESS_PRIMITIVES = {"socket", "connect", "sendto", "sendmsg", "sendmmsg"}

FORMS = {
    "first": ("RatlsPluginStart", "github.com/rqlite/rqlite/v10/pluginapi"),
    "second": ("RatlsInit", "github.com/rqlite/rqlite/v10/initapi"),
}


def fail(msg):
    raise SystemExit(f"proof-bundle: {msg}")


def check_text(s, what):
    if not isinstance(s, str):
        fail(f"{what} is not a string")
    for ch in s:
        if ord(ch) < 0x20:
            fail(f"{what} carries a control character; canonical JSON refuses it")


def canonical(obj):
    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                check_text(k, "a key")
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
        elif isinstance(o, str):
            check_text(o, "a string")
        elif isinstance(o, float):
            fail("canonical JSON carries integers only")
    walk(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def load_spec(path):
    raw = open(path, "rb").read()
    # The host single-file forms install this file from a
    # heredoc, which terminates its last line: an installed
    # copy carries exactly one trailing newline the published
    # canonical bytes do not have. That one byte is a fact of
    # the installation channel, not of the spec; the spec
    # bytes are the canonical bytes without it, and the hash
    # is taken over those.
    if raw.endswith(b"\n") and not raw.endswith(b"\n\n"):
        raw = raw[:-1]
    try:
        obj = json.loads(raw)
    except Exception as e:
        fail(f"parse the spec {path}: {e}")
    if canonical(obj) != raw:
        fail(f"the spec {path} is not in canonical form; package the published canonical bytes")
    return obj, hashlib.sha256(raw).hexdigest()


def load_declassification(text):
    if text is None or text.strip() == "":
        return []
    try:
        obj = json.loads(text)
    except Exception as e:
        fail(f"parse the declassification declaration: {e}")
    if not isinstance(obj, list):
        fail("the declassification declaration is not a JSON array")
    out = []
    for entry in obj:
        if not isinstance(entry, dict) or set(entry) != {"data", "recipient", "trigger"}:
            fail("a declassification entry states exactly three fields: data, recipient, trigger")
        for field in ("data", "recipient", "trigger"):
            check_text(entry[field], f"declassification entry {field}")
            if entry[field] == "":
                fail(f"a declassification entry carries an empty {field}; an entry states what data, to whom, and on what trigger")
        out.append({"data": entry["data"], "recipient": entry["recipient"],
                    "trigger": entry["trigger"]})
    return out


def extract_evidence(path, entry_symbol, contract_pkg):
    from elftools.elf.elffile import ELFFile
    import os
    try:
        f = ELFFile(open(path, "rb"))
    except Exception as e:
        fail(f"inspect the business artifact {path}: {e}")
    ev = {"artifact": os.path.basename(path), "contractLinked": False,
          "egressPrimitives": [], "entryExported": False, "undefinedSymbols": []}
    undefined = set()
    dynsym = f.get_section_by_name(".dynsym")
    if dynsym is not None:
        for s in dynsym.iter_symbols():
            if not s.name:
                continue
            if s["st_shndx"] == "SHN_UNDEF":
                undefined.add(s.name)
            elif s.name == entry_symbol or s.name.endswith("." + entry_symbol):
                ev["entryExported"] = True
    symtab = f.get_section_by_name(".symtab")
    if symtab is not None:
        for s in symtab.iter_symbols():
            if not s.name:
                continue
            if s.name == entry_symbol or s.name.endswith("." + entry_symbol):
                ev["entryExported"] = True
            if s.name == "go:link.pkghash." + contract_pkg:
                ev["contractLinked"] = True
    ev["undefinedSymbols"] = sorted(undefined)
    ev["egressPrimitives"] = sorted(undefined & EGRESS_PRIMITIVES)
    return ev


def cross_check(evidence, declass):
    shown = [f"{ev['artifact']} imports {p}" for ev in evidence for p in ev["egressPrimitives"]]
    if shown and not declass:
        fail("the packaging declares no declassification entry, but the capability "
             "evidence shows direct network egress in the business artifact "
             f"({'; '.join(shown)}): declare the egress in the packaging "
             "configuration, or remove it from the artifact")


def load_key(path):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    try:
        return load_pem_private_key(open(path, "rb").read(), password=None)
    except Exception as e:
        fail(f"read the enclave signing key {path}: {e}")


def public_der_b64(key):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return base64.b64encode(
        key.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    ).decode()


def build_core(args):
    spec, spec_hash = load_spec(args.spec)
    declass = load_declassification(args.declassification)
    entry_symbol, contract_pkg = FORMS[args.form]
    evidence = [extract_evidence(p, entry_symbol, contract_pkg) for p in args.artifact]
    cross_check(evidence, declass)
    key = load_key(args.signer_key)
    core = {
        "businessProofHash": args.business_proof_sha256 or "",
        "capabilityEvidence": evidence,
        "declassification": declass,
        "form": args.form,
        "framework": {"commit": args.framework_commit or ""},
        "mechanism": args.mechanism or "",
        "signerPublicKey": public_der_b64(key),
        "specHash": spec_hash,
        "specId": spec["specId"],
        "specVersion": spec["specVersion"],
    }
    return core, key


def main():
    ap = argparse.ArgumentParser(prog="proof-bundle.py")
    ap.add_argument("mode", choices=["corehash", "sign", "evidence", "verify"])
    ap.add_argument("--spec")
    ap.add_argument("--declassification", default="")
    ap.add_argument("--artifact", action="append", default=[])
    ap.add_argument("--form", choices=["first", "second"])
    ap.add_argument("--mechanism", default="")
    ap.add_argument("--framework-commit", default="")
    ap.add_argument("--business-proof-sha256", default="")
    ap.add_argument("--signer-key")
    ap.add_argument("--measurement")
    ap.add_argument("--bundle")
    ap.add_argument("--out")
    args = ap.parse_args()

    if args.mode == "evidence":
        if not args.form or not args.artifact:
            fail("evidence mode needs --form and at least one --artifact")
        entry_symbol, contract_pkg = FORMS[args.form]
        out = [extract_evidence(p, entry_symbol, contract_pkg) for p in args.artifact]
        print(json.dumps(out, indent=2, sort_keys=True))
        return

    if args.mode == "verify":
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        raw = open(args.bundle, "rb").read()
        try:
            obj = json.loads(raw)
        except Exception as e:
            fail(f"parse the bundle: {e}")
        if canonical(obj) != raw:
            fail("the bundle is not in canonical form")
        sig = base64.b64decode(obj.pop("signature"))
        pub = load_der_public_key(base64.b64decode(obj["signerPublicKey"]))
        try:
            pub.verify(sig, canonical(obj), padding.PKCS1v15(), hashes.SHA256())
        except Exception:
            fail("the bundle's signature does not verify under its signer key")
        print("OK")
        return

    if not args.spec or not args.form or not args.artifact or not args.signer_key:
        fail(f"{args.mode} mode needs --spec, --form, --signer-key and at least one --artifact")
    core, key = build_core(args)

    if args.mode == "corehash":
        print(hashlib.sha256(canonical(core)).hexdigest())
        return

    # sign mode
    from cryptography.hazmat.primitives.asymmetric import padding, utils
    from cryptography.hazmat.primitives import hashes
    if not args.measurement or not args.out:
        fail("sign mode needs --measurement and --out")
    bundle = dict(core)
    bundle["measurement"] = args.measurement
    digest = hashlib.sha256(canonical(bundle)).digest()
    sig = key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    bundle["signature"] = base64.b64encode(sig).decode()
    with open(args.out, "wb") as fh:
        fh.write(canonical(bundle))
    print(f"proof-bundle: wrote {args.out}")


if __name__ == "__main__":
    main()
