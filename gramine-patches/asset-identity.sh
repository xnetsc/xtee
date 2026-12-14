#!/bin/sh
# Print the identity of the patched-Gramine Release asset that
# corresponds to this directory's current contents. The identity
# is computed from repository state alone (see README.md):
#
#   version  the pinned upstream Gramine version, line 1 of
#            gramine-version.txt
#   commit   the pinned upstream commit, line 2 of
#            gramine-version.txt
#   tag      gramine-<version>-<hash12>
#   asset    gramine-<version>-<hash12>.tar.gz
#
# where <hash12> is the first 12 hex characters of the SHA-256
# of the concatenation of every *.patch file in this directory,
# taken in lexicographic file-name order.
#
# Output is key=value lines, suitable for appending to
# $GITHUB_OUTPUT and for parsing by docker/build.sh.
set -eu
cd "$(dirname "$0")"
version=$(sed -n '1p' gramine-version.txt)
commit=$(sed -n '2p' gramine-version.txt)
hash=$(for f in ./*.patch; do cat "$f"; done | sha256sum | cut -d' ' -f1)
short=$(printf '%s' "$hash" | cut -c1-12)
echo "version=$version"
echo "commit=$commit"
echo "patch_sha256=$hash"
echo "tag=gramine-$version-$short"
echo "asset=gramine-$version-$short.tar.gz"
