#!/bin/sh
# proofs/system/fixtures/process-state.wasm and process-calls.wasm, and with `--linux` what the same program says on this Linux, as process-state.txt beside it, and what
# it makes of the first lines of scripts, as script-lines.json.
set -eu
cd "$(dirname "$0")"
to=$PWD/../../proofs/system/fixtures rust=$(sed -n 's/^channel *= *"\(.*\)"/\1/p' ../../rust-toolchain.toml)
mkdir -p "$to"
for program in main:process-state calls:process-calls; do
  rustc "+$rust" --edition 2021 --target wasm32-unknown-unknown -C opt-level=s -C lto -C panic=abort -C link-arg=-zstack-size=65536 -C strip=symbols -o "$to/${program#*:}.wasm" "${program%:*}.rs"
done
if [ "${1:-}" = --linux ]; then
  own=$(mktemp -d)
  trap 'rm -rf "$own"' EXIT
  rustc "+$rust" --edition 2021 -o "$own/process-state" main.rs
  mkdir /tmp/process-state && rmdir /tmp/process-state # nobody else is at it
  (cd / && umask 022 && env -i PWD=/given "$own/process-state" "$own/process-state" 3<&- >"$own/said")
  rm -r /tmp/process-state
  cp "$own/said" "$to/process-state.txt"
  printf 'use std::os::unix::ffi::OsStrExt;\nfn main() { for a in std::env::args_os() { println!("{}", a.as_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>()); } }\n' >"$own/show.rs"
  rustc "+$rust" --edition 2021 -o "$own/show" "$own/show.rs"
  python3 script-lines.py "$own/show" "$to/script-lines.json"
fi
