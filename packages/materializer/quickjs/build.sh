#!/usr/bin/env bash
# Builds the JavaScript engine of the reducers, ../wasm/quickjs.wasm: quickjs-ng 0.19.0 with engine.patch, behind the interface of quickjs-emscripten 0.32.0
# (interface.patch), so that the glue of @jitl/quickjs-ng-wasmfile-release-sync 0.32.0 runs it. Everything is pinned by commit; the compiler is Emscripten
# 5.0.1. It takes x86-64 Linux with git, make, patch and Node, some minutes and 2 GB. How another engine gets in: docs/SOVEREIGN_DOMAINS.md §4.
#   build.sh <work folder> <out folder> [plain]
# `plain` builds that package's own sources instead (quickjs-ng 0.12.1): the result is then, byte for byte, the engine that npm has (PLAIN below), which is how
# the recipe is checked.
set -euo pipefail
export LC_ALL=C SOURCE_DATE_EPOCH=0
HERE=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1" "$2"; W=$(cd "$1" && pwd) OUT=$(cd "$2" && pwd)
INTERFACE=df4efb9ef2cb25c417ecb57986da462d11b244ed EMSDK=14c18b569f55138fe4963924162244251f454fb0
PLAIN=b56fe5094b8751c47b8c32fb5ed4d75afe2dbb43412d3d983ac5d1156af456da
ENGINE=1be9d97be830a174ac53ff64fa3d819d264c62df
rm -f "$OUT/quickjs.wasm"
at() { [ -d "$3" ] || { git init -q "$3"; git -C "$3" remote add origin "$1"; git -C "$3" fetch -q --depth 1 origin "$2"; git -C "$3" checkout -q FETCH_HEAD; }; [ "$(git -C "$3" rev-parse HEAD)" = "$2" ]; }
at https://github.com/emscripten-core/emsdk "$EMSDK" "$W/emsdk"
at https://github.com/quickjs-ng/quickjs "$ENGINE" "$W/engine"
at https://github.com/justjake/quickjs-emscripten "$INTERFACE" "$W/src"
"$W/emsdk/emsdk" install 5.0.1 > "$W/emsdk.log" 2>&1 && "$W/emsdk/emsdk" activate 5.0.1 >> "$W/emsdk.log" 2>&1
source "$W/emsdk/emsdk_env.sh" 2> /dev/null
cd "$W/src"; git checkout -q -- vendor c packages
if [ "${3:-}" != plain ]; then
  git -C "$W/engine" checkout -q -- .; patch -d "$W/engine" -p1 --no-backup-if-mismatch < "$HERE/engine.patch"; patch -p1 --no-backup-if-mismatch < "$HERE/interface.patch"
  # quickjs-ng's own amalgam.js, which its qjs runs, run in Node
  node --input-type=module - "$W/engine" vendor/quickjs-ng/quickjs-amalgam.c <<'JS'
import { readFileSync, writeFileSync } from 'node:fs'
const [from, to] = process.argv.slice(2), text = readFileSync(`${from}/amalgam.js`, 'utf8'), head = 'import {loadFile, writeFile} from "qjs:std"\n'
if (!text.startsWith(head)) throw new Error('amalgam.js begins otherwise')
new Function('loadFile', 'writeFile', 'execArgv', text.slice(head.length))(name => readFileSync(`${from}/${name}`, 'utf8'), writeFileSync, [, , to])
JS
  # Whether a text is a module is for a function that the project adds to the engine's source: taken from its own copy
  { echo '/*'; git show HEAD:vendor/quickjs-ng/quickjs-amalgam.c | sed -n '/^ \* QTS_DetectModule - /,/^uintptr_t js_std_cmd/p' | sed '$d'; } >> vendor/quickjs-ng/quickjs-amalgam.c
  # Each call begins with a memory of its own, whose size costs time: a stack of 1 MiB (a sandbox may use 80 KiB of it, by the engine's own count) in 4 MiB at the start
  M=packages/variant-quickjs-ng-wasmfile-release-sync/Makefile; grep -q -- '-s STACK_SIZE=5MB$' $M; sed -i 's/-s STACK_SIZE=5MB$/-s STACK_SIZE=1MB -s INITIAL_MEMORY=4MB/' $M
  cp "$W"/engine/{quickjs.h,quickjs-libc.h,LICENSE} vendor/quickjs-ng/
fi
V=packages/variant-quickjs-ng-wasmfile-release-sync; cd $V; rm -rf build dist; mkdir -p build/wrapper
# What the generator of the project (scripts/generate.ts) writes: the functions of c/interface.c, in their order
node --input-type=module - ../../c/interface.c > build/wrapper/symbols.json <<'JS'
import { readFileSync } from 'node:fs'
const found = [...readFileSync(process.argv[2], 'utf8').matchAll(/^([\w()* ]+[\s*]+)(QTS_\w+)(\((.*?)\)) ?{$/gm)]
process.stdout.write(JSON.stringify([...found.filter(([, type]) => !/AsyncifyOnly|DebugOnly/.test(type)).map(([, , name]) => '_' + name), '_malloc', '_free']))
JS
echo '[]' > build/wrapper/asyncify-remove.json; echo '[]' > build/wrapper/asyncify-imports.json
make dist/emscripten-module.browser.mjs dist/emscripten-module.mjs > "$W/make.log" 2>&1 || { tail -30 "$W/make.log"; exit 1; }
cp dist/emscripten-module.wasm "$OUT/quickjs.wasm"
cat ../../LICENSE ../../vendor/quickjs-ng/LICENSE > "$OUT/LICENSE"
sum=$(sha256sum < "$OUT/quickjs.wasm" | cut -d' ' -f1); echo "$sum $(stat -c %s "$OUT/quickjs.wasm") bytes"
[ "${3:-}" != plain ] || [ "$sum" = "$PLAIN" ] || { echo "not the engine of npm ($PLAIN)" >&2; exit 1; }
