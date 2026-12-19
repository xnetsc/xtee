#!/usr/bin/env bash
# Run from the repository root, after the signed measurement is final.
set -euo pipefail

pins=releaseproof/wire/trust.json
if [ "$(cat "$pins")" = null ]; then
  if [ -n "${XTEE_RELEASE_DIR:-}" ]; then
    echo "release proofs requested but the build has no pinned trust file" >&2
    exit 1
  fi
  exit 0
fi

if [ -z "${XTEE_RELEASE_DIR:-}" ]; then
  echo "Release mode requires a reviewed certificate before starting the node."
  echo "Use tools/releaseproof with $1 on the offline build machine."
  exit 0
fi

work=$(cd "$XTEE_RELEASE_DIR" && pwd -P)
measurements=$(realpath "$1")
trust=$(realpath "$pins")
prover=("$work/releaseproof")
if [ ! -x "${prover[0]}" ]; then
  prover=(go -C tools/releaseproof run -mod=readonly .)
fi
args=(-policy "$work/policy.json" -model "$work/model.json" -measurements "$measurements" -trust "$trust")
unsigned="$work/unsigned.json"
if [ -e "$unsigned" ]; then
  "${prover[@]}" "${args[@]}" -evidence "$unsigned" check
  echo "Existing release proof matches the measured image, policy and model."
else
  "${prover[@]}" "${args[@]}" -pk "$work/proving.key" -vk "$work/verifying.key" -out "$unsigned" prove
  echo "Release proof prepared. Both reviews are required before publishing the contract record."
fi
