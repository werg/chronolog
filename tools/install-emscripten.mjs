#!/usr/bin/env node
// Installs the pinned Emscripten toolchain (tools/lib/emscripten-toolchain.mjs) into a cache
// directory: `node tools/install-emscripten.mjs [<absolute-cache-directory>]`. The default is
// $CHRONOLOG_EMSCRIPTEN_CACHE, else ~/.cache/chronolog/emscripten. `pnpm build:sqlite-cas`
// installs it on demand too; this entry point lets CI fetch and cache it as a separate step.
import console from 'node:console'
import process from 'node:process'
import { EMSCRIPTEN_TOOLCHAIN, defaultEmscriptenCache, installEmscripten } from './lib/emscripten-toolchain.mjs'

const toolchain = await installEmscripten(process.argv[2] ?? defaultEmscriptenCache())
console.log(`Emscripten ${EMSCRIPTEN_TOOLCHAIN.emscripten} (${EMSCRIPTEN_TOOLCHAIN.releasesCommit}) at ${toolchain.root}`)
