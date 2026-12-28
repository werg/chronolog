// Proves recorded runs with the machine's prover (proofs/wasm-native/native) and checks each certificate as a device does: a run that reads a file, and one that starts another program.
//
//   node --import tsx tools/test-wasm-native-native-prover.ts     builds the prover first. Some GB of memory and some minutes
//
// First: this run's temporary files (its tools' included) live in an owned run directory
import './lib/contain-tmp.ts'
import { ownedTempDir } from './lib/owned-temp.ts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFile } from 'node:fs/promises'
import { fileURLToPath, URL } from 'node:url'
import console from 'node:console'
import process from 'node:process'
import { CASES, scenarioStore, type Case } from '../packages/materializer/src/wasi-process-proof-fixture.js'
import { adoptWasiProcessProof, putWasiProcessProof, runWasiProcessForProof, type WasiProcessProof } from '../packages/materializer/src/wasi-process-proof.js'
import { checkWasmNativeWith, proveWasmNativeWith } from '../packages/materializer/src/native-process-prover.js'

const root = fileURLToPath(new URL('../', import.meta.url)), crate = `${root}proofs/wasm-native/native`
assert.equal(spawnSync(process.env.CHRONOLOG_PROOF_CARGO ?? 'cargo', ['build', '--locked', '--release'], { cwd: crate, stdio: 'inherit' }).status, 0, 'the prover was not built')
const prover = `${crate}/target/release/chronolog-wasm-native-prover`, work = { workDir: ownedTempDir('chronolog-native-prover-') }
const cases = JSON.parse(await readFile(CASES, 'utf8')) as Case[]
const asked = (name: string) => { const { saltHex: _salt, placeHex: _place, ...rest } = cases.find(c => c.name === name)!.scenario; return rest }

/** A case in a store of its own, run as whoever wants it proved runs it. */
async function ran(name: string) {
  const st = await scenarioStore(asked(name))
  return { st, recorded: await runWasiProcessForProof({ cas: st.cas, partition: 'public', descriptor: st.descriptor, inputs: st.inputs, context: st.context }) }
}

for (const name of ['drive-cat', 'pipe', 'spawn-program']) {
  const { st, recorded } = await ran(name)
  const would = await checkWasmNativeWith(prover, recorded, work)
  let start = performance.now()
  const made = await proveWasmNativeWith(prover, recorded, st.cas, work)
  console.log(`${name}: proved in ${Math.round(performance.now() - start)} ms, ${made.proof.length} bytes, ${made.modules.length} modules beside the program`)
  assert.deepEqual(made.modules, would.modules)
  const proof = await putWasiProcessProof(st.cas, { proof: made.proof, modules: made.modules, run: recorded })
  const adopt = (certificate: WasiProcessProof) => adoptWasiProcessProof(st.cas, 'public', st.descriptor, st.inputs, certificate)
  start = performance.now()
  // As JSON: what was adopted was read from the run's bytes, and its objects are other ones
  assert.equal(JSON.stringify((await adopt(proof)).output), JSON.stringify(recorded.output))
  console.log(`${name}: checked in ${Math.round(performance.now() - start)} ms`)
  // The nearest ones that are wrong: a module more, one less, and a changed proof
  const others = (modules: typeof made.modules) => ({ ...proof, proof: { ...proof.proof, modules } })
  await assert.rejects(adopt(others([...made.modules, { module: recorded.module }])), /WASI_PROCESS_PROOF_INVALID/u)
  if (made.modules.length > 0) await assert.rejects(adopt(others(made.modules.slice(1))), /WASI_PROCESS_PROOF_INVALID/u)
  const changed = await putWasiProcessProof(st.cas, { proof: made.proof.with(made.proof.length >> 1, made.proof[made.proof.length >> 1]! ^ 1), modules: made.modules, run: recorded })
  await assert.rejects(adopt(changed), /WASI_PROCESS_PROOF_INVALID/u)
}

// What has no proof says why, before anything is proved: more programs than there are places
const { recorded: many } = await ran('pipe')
const [first] = many.input.executables
assert(first !== undefined)
const module = Buffer.from(first.module.slice('base64:'.length), 'base64')
const executables = Array.from({ length: 20 }, (_, i) => {
  // The same program with a section of its own, which makes it another module
  const marked = Buffer.concat([module, Buffer.from([0, 3, 1, 0x78, i])])
  return { ...first, bin: `other-${i}`, module: `base64:${marked.toString('base64')}` }
})
await assert.rejects(checkWasmNativeWith(prover, { ...many, input: { ...many.input, executables } }, work), /WASM_NATIVE_TOO_LARGE: too many modules/u)
await assert.rejects(checkWasmNativeWith(prover, { ...many, input: { ...many.input, format: 'nothing' as typeof many.input.format } }, work), /WASM_NATIVE_NO_PROOF/u)
console.log('the prover of this machine: all passed')
