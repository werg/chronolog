#!/usr/bin/env bash
# Pinned official Linux x86-64 tools; requires curl, unzip, tar, make and a C compiler.
set -euo pipefail

mkdir -p "${1:?Usage: install-crypto-provers.sh /absolute/tool-directory}"
crypto_tools_dir="$(cd "$1" && pwd)"
cd "$crypto_tools_dir"
mkdir -p tmp

download() {
  local url="$1" archive="$2" digest="$3" mirror="${4:-}"
  if curl --fail --location --retry 3 "$url" --output "$archive"; then
    :
  else
    local status=$?
    [[ -n "$mirror" ]] || return "$status"
    printf 'Download failed; trying pinned archive mirror: %s\n' "$mirror" >&2
    curl --fail --location --retry 3 "$mirror" --output "$archive" || return $?
  fi
  # A successful download with the wrong digest must fail without a mirror retry.
  printf '%s  %s\n' "$digest" "$archive" | sha256sum --check --status
}

download \
  https://github.com/tamarin-prover/tamarin-prover/releases/download/1.12.0/tamarin-prover-1.12.0-linux64-ubuntu.tar.gz \
  tamarin.tar.gz 201be06f469e47cff554df6ca93db8366fc2c69d70c61fcbd1370a1074b469c6
tar -xzf tamarin.tar.gz

download \
  https://github.com/maude-lang/Maude/releases/download/Maude3.5.1/Maude-3.5.1-linux-x86_64.zip \
  maude.zip 72ed1ca87e3b3d0dfc6ee1436baf154bf04c45ff97d521bec040c5e8dfc8f92c
mkdir -p maude
unzip -q -o maude.zip -d maude

download \
  https://github.com/ocaml/ocaml/archive/refs/tags/4.14.2.tar.gz \
  ocaml.tar.gz c2d706432f93ba85bd3383fa451d74543c32a4e84a1afaf3e8ace18f7f097b43
tar -xzf ocaml.tar.gz
(
  cd ocaml-4.14.2
  export TMPDIR="$crypto_tools_dir/tmp"
  ./configure --prefix="$crypto_tools_dir/ocaml-install" --disable-native-compiler --disable-ocamldoc
  make -j2 world
  make install
)

# ProVerif recommends OPAM; its official cache serves the identical pinned source.
# https://opam.ocaml.org/packages/proverif/proverif.2.05/
download \
  https://bblanche.gitlabpages.inria.fr/proverif/proverif2.05.tar.gz \
  proverif.tar.gz 4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4 \
  https://opam.ocaml.org/cache/sha256/48/4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4
tar -xzf proverif.tar.gz
(
  cd proverif2.05
  export PATH="$crypto_tools_dir/ocaml-install/bin:$PATH"
  export TMPDIR="$crypto_tools_dir/tmp"
  ./build -nointeract byte
)

printf 'Installed ProVerif 2.05, Tamarin 1.12.0 and Maude 3.5.1 in %s\n' "$crypto_tools_dir"
