#!/usr/bin/env bash
# break.sh: the fuel test has to fail when one of its rules is taken out. Works on a copy.
cd "$(dirname "$0")"; rm -rf out/broken; mkdir -p out/broken
for what in lacking steps; do
  cp -r wasm out/broken/wasm
  case $what in
    lacking) sed -i 's/let done = if nodes::lacking() { Err(End::Lack) } else if/let done = if/' wasm/kit/src/kernel.rs; sed -i 's/if nodes::lacking() || nodes::over()/if nodes::over()/' wasm/root/src/lib.rs ;;
    steps) sed -i 's/(|| text(content(k.row))), k.steps)/(|| text(content(k.row))), 0)/' wasm/kit/src/nodes.rs ;;
  esac
  diff -rq wasm out/broken/wasm; ./run.sh fuel 2>&1 | grep -m1 "Error:\|alike"; rm -rf wasm; mv out/broken/wasm wasm
done
