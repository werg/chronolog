// After any change to proofs/wasm-native, or to what its modules are made of in proofs/system: builds the modules inside of proofs, the checker with its pins, the prover of a session and the example proofs, in the order in which
// they depend on each other, then runs the tests that take these proofs. Commit all that it changed together with the change itself.
//
//   node tools/build-wasm-native.ts     x86-64, up to 10 GB, some 20 minutes on 16 cores with nothing built
//
// GitHub does the same for whatever is pushed to the branch `build/wasm-native` (.github/workflows/wasm-native-build.yml).
//
// `CHRONOLOG_PROOF_CARGO` names another cargo.
import { spawn } from 'node:child_process'
import { fileURLToPath, URL } from 'node:url'
import process from 'node:process'

const root = fileURLToPath(new URL('../', import.meta.url)), cargo = process.env.CHRONOLOG_PROOF_CARGO ?? 'cargo'
const run = (what: string, command: string, args: readonly string[], cwd = root) => new Promise<void>((done, fail) => {
  console.log(`== ${what}`)
  spawn(command, args, { cwd, stdio: 'inherit' }).on('error', fail).on('close', code => { if (code === 0) done(); else fail(new Error(`${what}: failed`)) })
})

await run('seal.wasm, translate.wasm, system.wasm and slices.wasm', 'bash', ['proofs/wasm-native/seal/build.sh'])
await run('the hash of the system\'s open file', cargo, ['run', '--locked', '--release', '--example', 'system_open'], `${root}proofs/wasm-native`)
await run('the roots of these modules', cargo, ['run', '--locked', '--release', '--example', 'own_roots'], `${root}proofs/wasm-native`)
await run('the list of circuits that check folded proofs', cargo, ['run', '--locked', '--release', '--example', 'folded'], `${root}proofs/wasm-native`)
await run('the checker and its pins', process.execPath, ['tools/build-wasm-native-checker.ts'])
await run('the prover of a session', process.execPath, ['tools/build-wasm-native-prover.ts'])
await run('the example proofs', process.execPath, ['tools/make-wasm-native-proofs.ts'])
await run('every example is checked in the memory that a device gives', process.execPath, ['tools/test-wasm-native-checker-memory.ts'])
await run('nothing near these proofs is taken', cargo, ['test', '--locked', '--release', '--test', 'refusals'], `${root}proofs/wasm-native/checker`)
await run('certificates, logs and pins', 'npx', [
  'vitest', 'run', 'packages/materializer/src/wasi-process-wasm-native.test.ts', 'packages/peer-session/src/log-wasm-native-proofs.test.ts', 'packages/peer-session/src/proofs.test.ts',
  'packages/peer-session/src/private-steps.test.ts', 'packages/verify/src/wasm-native-checker-pins.test.ts',
])
await run('the checker in Node, Chromium and workerd', process.execPath, ['tools/test-process-proofs.ts'])
await run('the prover in Chromium', process.execPath, ['tools/test-wasm-native-prover.ts'])
console.log('all built, and all tests passed')
