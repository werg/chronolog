#!/usr/bin/env bash
# RUSTC_WRAPPER for proofs/wasi. Paths are remapped, so none reaches a panic message. Cargo also
# hashes the absolute path of a path dependency into -C metadata: this workspace's own crates get
# metadata from their name and version instead, or the images would differ per checkout.
set -euo pipefail
rustc="$1"
shift
flags=("--remap-path-prefix=${CARGO_HOME:-${HOME}/.cargo}=/chronolog/cargo")
if [[ -n "${CARGO_MANIFEST_DIR:-}" && -n "${CARGO_PKG_NAME:-}" ]]; then
  flags+=("--remap-path-prefix=${CARGO_MANIFEST_DIR}=/chronolog/rust/${CARGO_PKG_NAME}-${CARGO_PKG_VERSION:-0}")
fi
if [[ "${CARGO_PKG_NAME:-}" == chronolog-wasi-* || "${CARGO_PKG_NAME:-}" == chronolog-wasm-compiler || "${CARGO_MANIFEST_DIR:-}" == */proofs/wasi/sp1/sha2-sp1 ]]; then
  # Unlike many rustc flags, metadata values accumulate rather than override.
  args=()
  while (( $# )); do
    if [[ "$1" == '-C' && "${2:-}" == metadata=* ]]; then shift 2
    elif [[ "$1" == -Cmetadata=* ]]; then shift
    else args+=("$1"); shift
    fi
  done
  set -- "${args[@]}" "-Cmetadata=${CARGO_PKG_NAME}-${CARGO_PKG_VERSION:-0}"
fi
exec "$rustc" "$@" "${flags[@]}"
