#!/usr/bin/env bash
# Pinned official release archives; no moving installer or local default changes.
set -euo pipefail
# prover: what proves and checks. all: also what builds the guests. jets: also what translates a program to a guest of its own.
proof_root="${1:?usage: install-proof-toolchain.sh <absolute-cache-directory> [prover|all|jets]}"
proof_mode="${2:-all}"
[[ "$proof_root" = /* && "$(uname -s)" = Linux && "$(uname -m)" = x86_64 ]] || {
  echo 'The qualified proof toolchain requires an absolute cache path and Linux x86_64.' >&2
  exit 1
}
[[ "$proof_mode" = all || "$proof_mode" = prover || "$proof_mode" = jets ]] || exit 1
mkdir -p "$proof_root/downloads"

# A release host refuses now and then (403, 5xx), and hours of proofs wait for these files
proof_fetch() { curl --fail --location --retry 8 --retry-all-errors --retry-max-time 900 --proto '=https' --tlsv1.2 -o "$2" "$1"; }

proof_install_archive() {
  local url="$1" checksum="$2" destination="$3" archive="$proof_root/downloads/$2.tar.gz"
  if [[ -f "$destination/.chronolog-sha256" ]] && [[ "$(cat "$destination/.chronolog-sha256")" = "$checksum" ]]; then return; fi
  if [[ ! -f "$archive" ]]; then
    proof_fetch "$url" "$archive.partial"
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
if [[ "$proof_mode" != prover ]]; then
  rustup toolchain install 1.93.1 --profile minimal --target wasm32-unknown-unknown --target wasm32-wasip1
  proof_cargo_proxy="$(command -v cargo)"
  proof_host_bin="$(dirname "$(rustup which --toolchain 1.93.1 cargo)")"
  proof_install_archive \
    'https://github.com/risc0/rust/releases/download/r0.1.97.0/rust-toolchain-x86_64-unknown-linux-gnu.tar.gz' \
    '100b597d605b706bec94e1d32bfaaf5851df8d75173f986d4b56a3e90916be53' \
    "$proof_root/toolchains/v1.97.0-rust-x86_64-unknown-linux-gnu"
fi
# The translator pin names these programs by their digests (proofs/wasi/host/src/jet.rs), so they are checked themselves.
proof_jets="$proof_root/jets"
if [[ "$proof_mode" = jets ]]; then
  proof_check_jets() {
    sha256sum --check --status <<SUMS
76f924742e86ddcb600f5b6060f25128d2730c60ee04494ab9d288197df87ac7  $proof_jets/usr/bin/wasm2c
c57e2928bc629e58da157867bb9af550edfc1195e7b003edfcfecd57faf2b71b  $proof_jets/llvm/bin/clang-19
a233c2666123ae2678bf4f4387fbde11ac080614e3e9e1d757f28ff20f15836c  $proof_jets/llvm/bin/llvm-ar
SUMS
  }
  if ! proof_check_jets 2>/dev/null; then
    mkdir -p "$proof_jets/llvm"
    proof_fetch 'https://launchpad.net/ubuntu/+archive/primary/+files/wabt_1.0.36+dfsg+~cs1.0.36-2ubuntu1_amd64.deb' "$proof_root/downloads/wabt.deb"
    dpkg-deb --extract "$proof_root/downloads/wabt.deb" "$proof_jets"
    # 1.6 GB, of which the compiler and its own headers are needed
    proof_fetch 'https://github.com/llvm/llvm-project/releases/download/llvmorg-19.1.7/LLVM-19.1.7-Linux-X64.tar.xz' "$proof_root/downloads/llvm.tar.xz"
    tar -xJf "$proof_root/downloads/llvm.tar.xz" -C "$proof_jets/llvm" --strip-components=1 --wildcards '*/bin/clang' '*/bin/clang-19' '*/bin/llvm-ar' '*/lib/clang/19/include/*'
    rm "$proof_root/downloads/llvm.tar.xz"
    proof_check_jets
  fi
  "$proof_jets/usr/bin/wasm2c" --version
  "$proof_jets/llvm/bin/clang" --version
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
  if [[ "$proof_mode" = jets ]]; then
    printf 'export CHRONOLOG_WASI_JET_WASM2C=%q\n' "$proof_jets/usr/bin/wasm2c"
    printf 'export CHRONOLOG_WASI_JET_CC=%q\n' "$proof_jets/llvm/bin/clang"
    printf 'export CHRONOLOG_WASI_JET_AR=%q\n' "$proof_jets/llvm/bin/llvm-ar"
  fi
  if [[ "$proof_mode" != prover ]]; then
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
