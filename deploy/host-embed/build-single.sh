#!/usr/bin/env bash
# Build the embedded form's host-mode single-file deliverable,
# deploy/host-embed/ratls-embed-host.sh, from its parts:
#
#   deploy/host-embed/single/glue.sh    the orchestration (the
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
#   deploy/host-embed/ratls-embed-host  embedded as: entry
#   docker/manifests/embed.manifest.template
#                                     embedded as: template
#   docker/gen-trusted-files.py       embedded as: gen-trusted
#   docker/proof-bundle.py            embedded as: proof-bundle
#   docs/proof-spec.json              embedded as: spec
#
# The entry's framework-commit stamp (@@FRAMEWORK_COMMIT@@)
# is replaced with this tree's commit at generation time:
# the identity the generated deployment's proof bundles
# carry.
#
# The kernel step and the trusted-file generator are the
# product's shared parts, embedded unchanged; the entry and
# the template are this form's own. The generated file is
# what operations receives, and the only host-mode artifact
# of this form: it embeds everything else it needs and
# downloads the rest from the project's releases with SHA-256
# verification. Regenerate it after changing any part, and
# commit the regenerated file with the part's change.
set -euo pipefail
cd "$(dirname "$0")/../.."
REPO=$PWD
GLUE=deploy/host-embed/single/glue.sh
OUT=deploy/host-embed/ratls-embed-host.sh

python3 - "$REPO" "$GLUE" "$OUT" <<'PYEOF'
import subprocess
import sys

repo, glue_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
parts = {
    "update-kernel": ("deploy/kernel/update-kernel.sh", "RATLS_EOF_UPDATE_KERNEL"),
    "entry": ("deploy/host-embed/ratls-embed-host", "RATLS_EOF_ENTRY"),
    "template": ("docker/manifests/embed.manifest.template", "RATLS_EOF_TEMPLATE"),
    "gen-trusted": ("docker/gen-trusted-files.py", "RATLS_EOF_GEN_TRUSTED"),
    "proof-bundle": ("docker/proof-bundle.py", "RATLS_EOF_PROOF_BUNDLE"),
    "spec": ("docs/proof-spec.json", "RATLS_EOF_SPEC"),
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

try:
    commit = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"],
                            capture_output=True, text=True, check=True).stdout.strip()
except Exception:
    commit = "unknown"
if glue.count("@@FRAMEWORK_COMMIT@@") != 1:
    sys.exit(f"build-single: the framework-commit stamp occurs {glue.count('@@FRAMEWORK_COMMIT@@')} times, want 1")
glue = glue.replace("@@FRAMEWORK_COMMIT@@", commit)

open(f"{repo}/{out_path}", "w").write(glue)
print(f"build-single: wrote {out_path} ({len(glue)} bytes)")
PYEOF
chmod +x "$OUT"
bash -n "$OUT"
echo "build-single: $OUT passes bash -n"
