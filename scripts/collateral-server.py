#!/usr/bin/env python3
"""Serve the software authority's pre-constructed collateral documents.

Usage: collateral-server.py DOCS_DIR PORT LOG_FILE [BIND_HOST]

ratls-softauth constructs the platform's collateral document set
(TCB info, QE identity, issuer chain, root CA and PCK CA
revocation lists) as plain files. This server hands those files
out verbatim at the PCS v4 paths the collateral provider calls,
with the issuer chain in the response header the provider reads.
It contains no document logic: nothing is constructed, signed or
decided here. Every request path is appended to LOG_FILE so a
test script can assert the documents were actually fetched.

Unlike Intel's PCS, this server sends CORS headers
(Access-Control-Allow-Origin: *, and the issuer-chain headers in
Access-Control-Expose-Headers, without which a browser hides
them from the page), so a browser client can fetch the documents
directly. BIND_HOST defaults to 127.0.0.1; the demo environment
passes 0.0.0.0 so its collateral is reachable from browsers.
"""

import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

DOCS = Path(sys.argv[1])
PORT = int(sys.argv[2])
LOG = Path(sys.argv[3])
BIND = sys.argv[4] if len(sys.argv) > 4 else "127.0.0.1"

EXPOSE_HEADERS = ", ".join([
    "SGX-TCB-Info-Issuer-Chain",
    "TCB-Info-Issuer-Chain",
    "SGX-QE-Identity-Issuer-Chain",
    "SGX-Enclave-Identity-Issuer-Chain",
])

CHAIN = urllib.parse.quote((DOCS / "issuer-chain.pem").read_text(), safe="")
FILES = {
    "/sgx/certification/v4/tcb": (
        DOCS / "tcb-info.json",
        {"SGX-TCB-Info-Issuer-Chain": CHAIN},
        "application/json",
    ),
    "/sgx/certification/v4/qe/identity": (
        DOCS / "qe-identity.json",
        {"SGX-QE-Identity-Issuer-Chain": CHAIN},
        "application/json",
    ),
    "/sgx/certification/v4/rootcacrl": (
        DOCS / "root-ca-crl.der",
        {},
        "application/octet-stream",
    ),
    "/sgx/certification/v4/pckcrl": (
        DOCS / "pck-crl.der",
        {},
        "application/octet-stream",
    ),
}


class Handler(BaseHTTPRequestHandler):
    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Expose-Headers", EXPOSE_HEADERS)

    def do_OPTIONS(self):
        with LOG.open("a") as f:
            f.write(f"OPTIONS {self.path}\n")
        self.send_response(204)
        self._cors()
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        requested = self.headers.get("Access-Control-Request-Headers")
        if requested:
            self.send_header("Access-Control-Allow-Headers", requested)
        self.send_header("Access-Control-Max-Age", "600")
        self.end_headers()

    def do_GET(self):
        with LOG.open("a") as f:
            f.write(f"GET {self.path}\n")
        path = urllib.parse.urlparse(self.path).path
        entry = FILES.get(path)
        if entry is None:
            self.send_response(404)
            self._cors()
            self.end_headers()
            return
        file, headers, content_type = entry
        body = file.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        for name, value in headers.items():
            self.send_header(name, value)
        self._cors()
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    HTTPServer((BIND, PORT), Handler).serve_forever()
