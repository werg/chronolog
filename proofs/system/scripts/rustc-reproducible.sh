#!/usr/bin/env bash
# RUSTC_WRAPPER for the programs that are pinned by their bytes. Paths are remapped, so none reaches a panic message. Cargo's
# metadata also has the host, the absolute path of a path dependency and the standard library's place in it, and functions are
# laid out by name: every crate gets metadata from its name and version instead, or the bytes would differ per checkout.
set -euo pipefail
rustc="$1"
shift
flags=("--remap-path-prefix=${CARGO_HOME:-${HOME}/.cargo}=/chronolog/cargo")
if [[ -n "${CARGO_MANIFEST_DIR:-}" && -n "${CARGO_PKG_NAME:-}" ]]; then
  flags+=("--remap-path-prefix=${CARGO_MANIFEST_DIR}=/chronolog/rust/${CARGO_PKG_NAME}-${CARGO_PKG_VERSION:-0}")
fi
if [[ -n "${CARGO_PKG_NAME:-}" ]]; then
  # A crate may be there twice, for the host and the target or with other features
  own="$(printf '%s\n' "$@" | sed -nE '/^(feature=|--target$)/p' | sort -u | sha256sum | cut -c1-16)"
  # Unlike many rustc flags, metadata values accumulate rather than override.
  args=()
  while (( $# )); do
    if [[ "$1" == '-C' && "${2:-}" == metadata=* ]]; then shift 2
    elif [[ "$1" == -Cmetadata=* ]]; then shift
    else args+=("$1"); shift
    fi
  done
  set -- "${args[@]}" "-Cmetadata=${CARGO_PKG_NAME}-${CARGO_PKG_VERSION:-0}-$own"
fi
exec "$rustc" "$@" "${flags[@]}"
