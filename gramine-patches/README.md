# Patched Gramine

The node image does not use the distribution build of Gramine.
It uses upstream Gramine at a pinned version with the patches
in this directory applied, because the SGX PAL's pipe handshake
wait in the pinned release can spin forever when a pipe
handshake never resolves: the wait sites looped on a
completion flag that only the handshake helper sets, with no
failure state and no bound. The patches here add the failure
state and bound the wait at 500 ms, after which the wait
returns an error like any other failed handshake.

There is no Gramine fork. This directory is the whole
arrangement:

- `gramine-version.txt` declares the pin: line 1 is the
  upstream version, line 2 is the upstream commit the patches
  are written against.
- `*.patch` are the patches, applied to the pinned tree in
  lexicographic file-name order.
- `asset-identity.sh` computes the Release asset identity
  from this directory's contents alone.

## Asset identity, naming and tag rules

The compiled patched Gramine tree is published as a GitHub
Release asset of this repository. Its identity is:

- tag: `gramine-<version>-<hash12>`
- asset: `gramine-<version>-<hash12>.tar.gz`
- checksum asset: `gramine-<version>-<hash12>.tar.gz.sha256`

where `<version>` is the pinned version from
`gramine-version.txt` and `<hash12>` is the first 12 hex
characters of the SHA-256 of the concatenation of every
`*.patch` file in this directory, in lexicographic file-name
order. Anyone can compute the expected tag and asset name
from the repository state alone, and `asset-identity.sh`
prints them.

The tarball contains the installed Gramine tree with the
`/usr` prefix layout at its root (the `usr/...` hierarchy
produced by installing the patched build with prefix `/usr`).
The `.sha256` asset is the output of `sha256sum` over the
tarball, under the tarball's own file name.

## Who publishes, and when

The `gramine-release` GitHub Actions workflow runs only when
this directory or the workflow itself changes (and on manual
dispatch). It fetches the pinned upstream source, verifies
the checkout is exactly the declared commit, applies the
patches, compiles, installs with prefix `/usr`, packages the
tree, and creates the Release under the computed tag with
the tarball and its checksum. If a Release under the
computed tag already exists, the asset for the current patch
state is already published and the workflow does nothing.

Changing any patch or the pin changes the identity, so a
changed patch state is published under a new tag and never
overwrites an earlier asset.

## Who consumes, and how

`docker/build.sh` computes the same identity, downloads the
tarball and its checksum from this repository's Releases,
verifies the checksum, and stages the tree at
`docker/.gramine/`, which the Dockerfile's `gramine-base`
stage copies into the image. The product build contains no
patch handling and never compiles Gramine.

If the asset for the current patch state is not published,
the build stops with an error naming the exact asset and
release that are missing. Publish first (merge the patch
change so the workflow runs, or dispatch it manually), then
build.
