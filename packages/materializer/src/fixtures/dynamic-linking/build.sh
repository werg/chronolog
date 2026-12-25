#!/bin/sh
# Rebuild the dynamic main and its side modules with wasi-sdk 34 (clang 23):
#   WASI_SDK=/path/to/wasi-sdk-34.0 ./build.sh
# The flags are those of docs/WASI_DYNAMIC_LINKING.md. The main is small: instead of
# --whole-archive it keeps (-u) only the library functions the side modules call.
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
CC="$WASI_SDK/bin/clang --target=wasm32-wasip1"
CXX="$WASI_SDK/bin/clang++ --target=wasm32-wasip1"
keep=""
for symbol in malloc strcpy strlen printf aligned_alloc __cxa_allocate_exception __cxa_throw \
    __cxa_begin_catch __cxa_end_catch _Unwind_CallPersonality _ZTIi __wasm_lpad_context; do
  keep="$keep -Wl,-u,$symbol"
done
$CXX -fwasm-exceptions -Oz -s -o main.wasm main.cpp -lunwind \
  -Wl,--export-all -Wl,--export-table -Wl,--growable-table \
  -Wl,--allow-undefined-file=chronolog-dl.syms $keep
side="-shared -nostdlib -Wl,--no-entry -Wl,--unresolved-symbols=import-dynamic -Wl,--export=__wasm_call_ctors"
$CC -fPIC -fvisibility=default -Oz -c liba.c -o "$tmp/liba.o"
$CC $side -o liba.so "$tmp/liba.o"
$CC -fPIC -fvisibility=default -Oz -c libb.c -o "$tmp/libb.o"
$CC $side -o libb.so "$tmp/libb.o" liba.so
$CXX -fPIC -fvisibility=default -fwasm-exceptions -Oz -c libthrow.cpp -o "$tmp/libthrow.o"
$CXX $side -o libthrow.so "$tmp/libthrow.o"
$CC -fPIC -fvisibility=default -Oz -c libunresolved.c -o "$tmp/libunresolved.o"
$CC $side -o libunresolved.so "$tmp/libunresolved.o"
$CC -fPIC -fvisibility=default -Oz -c libloader.c -o "$tmp/libloader.o"
$CC $side -o libloader.so "$tmp/libloader.o"

# A program with threads. Its libraries have atomic instructions and the program's memory, which is not shared for them.
CC="$WASI_SDK/bin/clang --target=wasm32-wasip1-threads -pthread"
keep=""
for symbol in aligned_alloc pthread_mutex_lock pthread_mutex_unlock sched_yield; do keep="$keep -Wl,-u,$symbol"; done
$CC -Oz -s -o threads-main.wasm threads-main.c -Wl,--import-memory,--export-memory,--max-memory=67108864 \
  -Wl,--export-all -Wl,--export-table -Wl,--growable-table -Wl,--allow-undefined-file=chronolog-dl.syms $keep
for library in libthreads libwaits; do
  $CC -fPIC -fvisibility=default -Oz -c $library.c -o "$tmp/$library.o"
  $WASI_SDK/bin/clang --target=wasm32-wasip1 $side -o $library.so "$tmp/$library.o"
done
