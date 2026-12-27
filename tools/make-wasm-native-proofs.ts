// Makes the proofs in proofs/wasm-native/fixtures again: after whatever changes a proof (chips, sizes, the closing module, rates, hashes) the old ones hold no longer. Then raise the version in
// proofs/wasm-native/checker/src/wire.rs and in the profile's name, and run tools/build-wasm-native-checker.ts.
//
//   node tools/make-wasm-native-proofs.ts     takes 3 GB and, once built, about a minute
import { spawnSync } from 'node:child_process'
import { fileURLToPath, URL } from 'node:url'
import process from 'node:process'

const root = fileURLToPath(new URL('../', import.meta.url))
const made = spawnSync(process.env.CHRONOLOG_PROOF_CARGO ?? 'cargo', ['run', '--locked', '--release', '--example', 'fixtures', '--', `${root}proofs/wasm-native/fixtures`], { cwd: `${root}proofs/wasm-native/checker`, stdio: 'inherit' })
process.exitCode = made.status ?? 1
