#!/bin/sh
# Rebuild main.wasm with wasi-sdk 34 (clang 23): WASI_SDK=/path/to/wasi-sdk-34.0 ./build.sh
# -fwasm-exceptions makes standard Wasm exceptions; the sysroot's eh/ libraries add the legacy
# form, so the result has both, as every C++ program built this way does.
set -eu
cd "$(dirname "$0")"
"$WASI_SDK/bin/clang++" --target=wasm32-wasip1 -fwasm-exceptions -Oz -s -o main.wasm main.cpp -lunwind
