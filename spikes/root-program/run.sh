#!/usr/bin/env bash
# run.sh <same|measure|parallel> [arguments]: build the modules, bundle the host's side, run it under plain Node. On a build machine, from this folder.
set -e; cd "$(dirname "$0")"; ./build.sh
what=$1; shift
../../node_modules/.bin/esbuild host/$what.ts --bundle --platform=node --format=esm --outdir=out --out-extension:.js=.mjs --log-level=warning \
  --banner:js='import { createRequire as __r } from "node:module"; const require = __r(import.meta.url);'
echo "node $(node -v), $(nproc) processors, load $(cut -d' ' -f1-3 /proc/loadavg)"
OUT=$PWD/out node --expose-gc out/$what.mjs "$@"
echo "load after $(cut -d' ' -f1-3 /proc/loadavg)"
