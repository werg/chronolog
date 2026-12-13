#!/usr/bin/env bash
# RUSTC_WRAPPER for proofs/wasi: the shared proofs/common wrapper (path remapping, metadata
# normalization for the shared proof crates), plus the same metadata normalization for this
# workspace's own crates (chronolog-wasi-*), whose absolute path dependency IDs Cargo would
# otherwise hash into the reference and jet images. The shared script is hashed into the pinned
# sequence images' build inputs, so this workspace extends it here rather than editing it.
set -euo pipefail
wasi_rustc="$1"
shift
if [[ "${CARGO_PKG_NAME:-}" == chronolog-wasi-* ]]; then
  wasi_args=()
  while (( $# )); do
    if [[ "$1" == '-C' && "${2:-}" == metadata=* ]]; then shift 2
    elif [[ "$1" == -Cmetadata=* ]]; then shift
    else wasi_args+=("$1"); shift
    fi
  done
  set -- "${wasi_args[@]}" "-Cmetadata=${CARGO_PKG_NAME}-${CARGO_PKG_VERSION:-0}"
fi
exec "$(dirname "${BASH_SOURCE[0]}")/../../common/scripts/rustc-reproducible.sh" "$wasi_rustc" "$@"
