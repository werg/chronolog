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
# unpublished crates and the local Keccak adapter; panic-path remapping alone
# cannot stabilize guest code. Cargo also propagates that path into SHAKE and
# ML-DSA metadata, so normalize these exact guest-side reverse dependencies.
# Other registry crates and native crypto retain Cargo's normal metadata.
proof_local_keccak=false
if [[ "${CARGO_PKG_NAME:-}" == keccak && "${CARGO_PKG_VERSION:-}" == 0.2.2 && "${CARGO_MANIFEST_DIR:-}" == */vendor/keccak ]]; then
  proof_local_keccak=true
fi
proof_keccak_dependent=false
if [[ "${CARGO_PKG_NAME:-}:${CARGO_PKG_VERSION:-}" == shake:0.1.0 || "${CARGO_PKG_NAME:-}:${CARGO_PKG_VERSION:-}" == ml-dsa:0.1.2 ]]; then
  for proof_arg in "$@"; do
    if [[ "$proof_arg" == riscv32im-risc0-zkvm-elf ]]; then proof_keccak_dependent=true; fi
  done
fi
if [[ "${CARGO_PKG_NAME:-}" == chronolog-proof-* || "${CARGO_PKG_NAME:-}" == chronolog-sequence-* || "${CARGO_PKG_NAME:-}" == chronolog-page-replay || "${CARGO_PKG_NAME:-}" == chronolog-mldsa-plan || "$proof_local_keccak" == true || "$proof_keccak_dependent" == true ]]; then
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
