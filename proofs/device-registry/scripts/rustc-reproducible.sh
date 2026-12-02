#!/usr/bin/env bash
set -euo pipefail
proof_rustc="$1"
shift
proof_cargo_root="${CARGO_HOME:-${HOME}/.cargo}"
proof_flags=("--remap-path-prefix=${proof_cargo_root}=/chronolog/cargo")
if [[ -n "${CARGO_MANIFEST_DIR:-}" && -n "${CARGO_PKG_NAME:-}" ]]; then
  proof_flags+=("--remap-path-prefix=${CARGO_MANIFEST_DIR}=/chronolog/rust/${CARGO_PKG_NAME}-${CARGO_PKG_VERSION:-0}")
fi
# Cargo hashes absolute path dependency IDs into -C metadata. Normalize our own
# unpublished crates too; panic-path remapping alone cannot stabilize guest code.
if [[ "${CARGO_PKG_NAME:-}" == chronolog-device-registry-* ]]; then
  # Unlike many rustc flags, metadata values accumulate rather than override.
  proof_args=()
  while (( $# )); do
    if [[ "$1" == '-C' && "${2:-}" == metadata=* ]]; then shift 2
    elif [[ "$1" == -Cmetadata=* ]]; then shift
    else proof_args+=("$1"); shift
    fi
  done
  set -- "${proof_args[@]}"
  proof_flags+=("-Cmetadata=${CARGO_PKG_NAME}-${CARGO_PKG_VERSION:-0}")
fi
exec "$proof_rustc" "$@" "${proof_flags[@]}"
