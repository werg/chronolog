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
own=
if [[ -n "${CHRONOLOG_EVERY_CRATE:-}" && -n "${CARGO_PKG_NAME:-}" ]]; then
  # The SP1 guests: Cargo's metadata also has the host and the standard library's place in it, and functions are laid out by
  # name. A crate may be there twice, for the host and the guest or with other features.
  own="$(printf '%s\n' "$@" | sed -nE '/^(feature=|--target$)/p' | sort -u | sha256sum | cut -c1-16)"
elif [[ "${CARGO_PKG_NAME:-}" == chronolog-wasi-* || "${CARGO_PKG_NAME:-}" == chronolog-wasm-compiler || "${CARGO_MANIFEST_DIR:-}" == */proofs/wasi/sp1/sha2-sp1 ]]; then
  own=0
fi
if [[ -n "$own" ]]; then
  # Unlike many rustc flags, metadata values accumulate rather than override.
  args=()
  while (( $# )); do
    if [[ "$1" == '-C' && "${2:-}" == metadata=* ]]; then shift 2
    elif [[ "$1" == -Cmetadata=* ]]; then shift
    else args+=("$1"); shift
    fi
  done
  [[ "$own" == 0 ]] && own= || own="-$own"
  set -- "${args[@]}" "-Cmetadata=${CARGO_PKG_NAME}-${CARGO_PKG_VERSION:-0}$own"
fi
exec "$rustc" "$@" "${flags[@]}"
