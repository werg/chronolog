#!/usr/bin/env node
// Builds the standard proof verifier `chronolog/attest/quorum` (docs/VERIFIABLE_SHARING.md, Tier A;
// docs/SOVEREIGN_DOMAINS.md §4) from rust/proof-verifiers as a zero-import wasm module, pinned as
// ATTEST_QUORUM_CAS_REF in packages/materializer. `--check` (default) rebuilds and compares;
// `--update` replaces the committed outputs (tools/lib/pinned-program-wasm.mjs).
import { buildPinnedProgram } from './lib/pinned-program-wasm.mjs'

await buildPinnedProgram({
  tool: 'tools/build-attest-quorum-wasm.mjs', name: 'attest-quorum', crate: 'rust/proof-verifiers', artifact: 'chronolog_proof_verifiers.wasm',
  sources: ['rust/proof-verifiers'],
  maxMemory: 64 * 1024 * 1024,
  pkg: 'packages/materializer', constPrefix: 'ATTEST_QUORUM',
  refDoc: 'The standard proof verifier chronolog/attest/quorum: attest-quorum.wasm\'s CAS ref (packages/materializer/wasm).',
  manifest: { format: 'chronolog-attest-quorum-wasm/v1', verifier: 'chronolog/attest/quorum' },
})
