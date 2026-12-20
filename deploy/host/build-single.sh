#!/usr/bin/env bash
# Build the host form's single-file deliverable,
# deploy/host/xtee.sh, from its parts:
#
#   deploy/host/single/glue.sh        the orchestration (the
#                                     header, the kernel
#                                     step's invocation, the
#                                     preparation, the
#                                     configuration assembly,
#                                     the payload resolution,
#                                     the self-check, the
#                                     start), with one
#                                     @@CONTENT:<id>@@ line
#                                     per embedded file
#   deploy/kernel/update-kernel.sh    embedded as: update-kernel
#   deploy/host/xtee                  embedded as: entry
#   deploy/host/xtee-start            embedded as: entry-start
#   deploy/host/node.manifest.template  embedded as: template
#   deploy/host/program.manifest.template  embedded as:
#                                     program-template
#   docker/gen-trusted-files.py       embedded as: gen-trusted
#
# The generated file is what operations receives, and the
# only host-form artifact: it embeds everything else it
# needs and downloads the rest from the project's releases
# with SHA-256 verification. Regenerate it after changing
# any part, and commit the regenerated file with the part's
# change.
set -euo pipefail
cd "$(dirname "$0")/../.."
REPO=$PWD
GLUE=deploy/host/single/glue.sh
OUT=deploy/host/xtee.sh

python3 - "$REPO" "$GLUE" "$OUT" <<'PYEOF'
import sys

repo, glue_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
parts = {
    "update-kernel": ("deploy/kernel/update-kernel.sh", "RATLS_EOF_UPDATE_KERNEL"),
    "entry": ("deploy/host/xtee", "RATLS_EOF_ENTRY"),
    "entry-start": ("deploy/host/xtee-start", "RATLS_EOF_ENTRY_START"),
    "template": ("deploy/host/node.manifest.template", "RATLS_EOF_TEMPLATE"),
    "program-template": ("deploy/host/program.manifest.template", "RATLS_EOF_PROGRAM_TEMPLATE"),
    "gen-trusted": ("docker/gen-trusted-files.py", "RATLS_EOF_GEN_TRUSTED"),
}

glue = open(f"{repo}/{glue_path}").read()
for ident, (rel, delim) in parts.items():
    content = open(f"{repo}/{rel}", "rb").read().decode()
    if delim in content:
        sys.exit(f"build-single: heredoc delimiter {delim} occurs in {rel}; pick another")
    if not content.endswith("\n"):
        content += "\n"
    marker = f"@@CONTENT:{ident}@@"
    if glue.count(marker) != 1:
        sys.exit(f"build-single: marker {marker} occurs {glue.count(marker)} times in the glue")
    glue = glue.replace(marker, content.rstrip("\n"))

open(f"{repo}/{out_path}", "w").write(glue)
print(f"build-single: wrote {out_path} ({len(glue)} bytes)")
PYEOF
chmod +x "$OUT"
bash -n "$OUT"
echo "build-single: $OUT passes bash -n"
