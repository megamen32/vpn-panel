#!/bin/bash
# Export the runtime from the actual .pkg without retaining its expanded tree.
# The destination must be new and its parent must belong to this build.
set -euo pipefail
if [[ $# != 2 || -e $2 || -L $2 ]]; then
  echo "Usage: bash export-macos-installer-runtime.sh PACKAGE NEW_RUNTIME_DIR" >&2
  exit 64
fi
parent=$(dirname -- "$2")
work=$(mktemp -d "$parent/.bez-pkg-runtime.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
pkgutil --expand-full "$1" "$work/expanded"
runtime=$(find "$work/expanded" -type d -path '*/Library/Application Support/BezVPN/runtime' -print)
if [[ ! -d $runtime || ! -f $runtime/runtime-manifest.json ]]; then
  echo "Expected exactly one BezVPN runtime in the package" >&2
  exit 1
fi
mv -- "$runtime" "$2"
