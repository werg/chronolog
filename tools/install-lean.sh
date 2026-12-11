#!/usr/bin/env bash
# Official Lean release for Linux x86-64. Includes leanexport.
set -euo pipefail
prefix="${1:?usage: bash tools/install-lean.sh <tool-directory>}"
mkdir -p "$prefix"
cd "$prefix"
archive=lean-4.36.0-linux.tar.zst
curl --fail --location --retry 3 "https://github.com/leanprover/lean4/releases/download/v4.36.0/$archive" --output "$archive"
echo "2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb  $archive" | sha256sum --check
tar --zstd -xf "$archive" --strip-components=1
./bin/lean --version
