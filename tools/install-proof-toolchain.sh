#!/usr/bin/env bash
# Pinned official release archives; no moving installer or local default changes.
set -euo pipefail
proof_root="${1:?usage: install-proof-toolchain.sh <absolute-cache-directory> [all|prover]}"
proof_mode="${2:-all}"
[[ "$proof_root" = /* && "$(uname -s)" = Linux && "$(uname -m)" = x86_64 ]] || {
  echo 'The qualified proof toolchain requires an absolute cache path and Linux x86_64.' >&2
  exit 1
}
[[ "$proof_mode" = all || "$proof_mode" = prover ]] || exit 1
mkdir -p "$proof_root/downloads"

proof_install_archive() {
  local url="$1" checksum="$2" destination="$3" archive="$proof_root/downloads/$2.tar.gz"
  if [[ -f "$destination/.chronolog-sha256" ]] && [[ "$(cat "$destination/.chronolog-sha256")" = "$checksum" ]]; then return; fi
  if [[ ! -f "$archive" ]]; then
    curl --fail --location --retry 3 --proto '=https' --tlsv1.2 "$url" -o "$archive.partial"
    printf '%s  %s\n' "$checksum" "$archive.partial" | sha256sum --check --status
    mv "$archive.partial" "$archive"
  fi
  printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check --status
  mkdir -p "$destination"
  tar -xzf "$archive" -C "$destination"
  printf '%s\n' "$checksum" > "$destination/.chronolog-sha256"
}

# Digests supplied by the official GitHub release assets, checked before extraction.
proof_extension="$proof_root/extensions/v3.1.0-cargo-risczero-x86_64-unknown-linux-gnu"
proof_install_archive \
  'https://github.com/risc0/risc0/releases/download/v3.1.0/cargo-risczero-x86_64-unknown-linux-gnu.tgz' \
  '415ca205d4408f5d768b9e4d623f2aac6b869329a6cf965f0c57a88a6dbb5871' "$proof_extension"
if [[ "$proof_mode" = all ]]; then
  rustup toolchain install 1.93.1 --profile minimal --target wasm32-unknown-unknown --target wasm32-wasip1
  proof_cargo_proxy="$(command -v cargo)"
  proof_host_bin="$(dirname "$(rustup which --toolchain 1.93.1 cargo)")"
  proof_install_archive \
    'https://github.com/risc0/rust/releases/download/r0.1.97.0/rust-toolchain-x86_64-unknown-linux-gnu.tar.gz' \
    '100b597d605b706bec94e1d32bfaaf5851df8d75173f986d4b56a3e90916be53' \
    "$proof_root/toolchains/v1.97.0-rust-x86_64-unknown-linux-gnu"
fi
cat > "$proof_root/settings.toml" <<'SETTINGS'
[default_versions]
rust = "1.97.0"
r0vm = "3.1.0"
cargo-risczero = "3.1.0"
SETTINGS
{
  printf 'export RISC0_HOME=%q\n' "$proof_root"
  printf 'export RISC0_SERVER_PATH=%q\n' "$proof_extension/r0vm"
  if [[ "$proof_mode" = all ]]; then
    # risc0-build sanitizes RUSTUP_TOOLCHAIN before launching the guest's Cargo.
    # Keep that nested Cargo pinned without modifying the developer's defaults.
    printf 'export CHRONOLOG_PROOF_CARGO=%q\n' "$proof_cargo_proxy"
    printf 'export PATH=%q:"$PATH"\n' "$proof_host_bin"
  fi
  printf 'export PATH=%q:"$PATH"\n' "$proof_extension"
  printf 'export RISC0_PROVER=ipc\n'
} > "$proof_root/env.sh"
"$proof_extension/r0vm" --version
echo "Pinned proof tools installed; source $proof_root/env.sh in the build shell."
