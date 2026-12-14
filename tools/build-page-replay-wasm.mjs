#!/usr/bin/env node
// Builds the replay form of the page-fact sequence statement (docs/VERIFIABLE_SHARING.md, Tier R):
// proofs/sequence/page/core's `replay_projection` as a zero-import wasm module (rust/page-replay),
// pinned as PAGE_REPLAY_CAS_REF in packages/materializer. `--check` (default) rebuilds and compares;
// `--update` replaces the committed outputs (tools/lib/pinned-program-wasm.mjs).
import { buildPinnedProgram } from './lib/pinned-program-wasm.mjs'

await buildPinnedProgram({
  tool: 'tools/build-page-replay-wasm.mjs', name: 'page-replay', crate: 'rust/page-replay', artifact: 'chronolog_page_replay.wasm',
  sources: ['rust/page-replay', 'proofs/sequence/page/core', 'proofs/mldsa-air/plan'],
  // 8,192 facts of about 5.5 KB each, parsed, with room to spare
  maxMemory: 512 * 1024 * 1024,
  pkg: 'packages/materializer', constPrefix: 'PAGE_REPLAY',
  refDoc: 'The replay form of the page-fact sequence statement: page-replay.wasm\'s CAS ref (packages/materializer/wasm).',
  manifest: { format: 'chronolog-page-replay-wasm/v1', statement: 'chronolog_sequence_page_core::replay_projection' },
})
