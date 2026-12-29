// Proves recorded runs with the machine's prover (proofs/wasm-native/native) and checks each certificate as a device does: a run that reads a file, and one that starts another program. Then the steps of
// recorded jobs, which make files on the drive, read one of their package and work on a mounted drive: a device that runs nothing takes each step by its proof, and all of them by one.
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
import { adoptWasiProcessProof, jobContent, putWasiProcessProof, runWasiProcessForProof, type WasiProcessProof } from '../packages/materializer/src/wasi-process-proof.js'
import { checkJobSlicesWith, checkWasmNativeWith, proveJobSlicesWith, proveWasmNativeWith } from '../packages/materializer/src/native-process-prover.js'
import { followJobSliceChain, followJobSlices, type JobState, type StepAt, openFiles, putJobState, readJobState, type SlicedJob, slicesHold } from '../packages/materializer/src/job-slices.js'
import { driveOf, MOUNTED_FILES, stepAt } from '../packages/materializer/src/job-slices-drive.fixture.js'
import { compileWasmContinuation } from '../packages/materializer/src/wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from '../packages/materializer/src/wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../packages/materializer/src/wasi-proc-v3.js'
import binaryen from 'binaryen'
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, putPackageDag } from '@chronolog/records'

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
const executables = Array.from({ length: 40 }, (_, i) => {
  // The same program with a section of its own, which makes it another module
  const marked = Buffer.concat([module, Buffer.from([0, 3, 1, 0x78, i])])
  return { ...first, bin: `other-${i}`, module: `base64:${marked.toString('base64')}` }
})
await assert.rejects(checkWasmNativeWith(prover, { ...many, input: { ...many.input, executables } }, work), /WASM_NATIVE_TOO_LARGE: too many modules/u)
await assert.rejects(checkWasmNativeWith(prover, { ...many, input: { ...many.input, format: 'nothing' as typeof many.input.format } }, work), /WASM_NATIVE_NO_PROOF/u)
// Long jobs, recorded on the runtime step by step: one that makes files on the drive, and one that reads a file of its package
const QUANTUM = 16_000, MEMORY = 1 << 20, MAX_FUEL = 1 << 24

/** A job of the program in `proofs/wasm-native/tests/<name>.wat`, run step by step as whoever wants it proved runs it: with a package of `files`, or on a drive that holds `mounted`. */
async function recordedJob(name: string, { files, mounted }: { readonly files?: Readonly<Record<string, Uint8Array>>; readonly mounted?: Readonly<Record<string, string>> } = {}) {
  const bytes = binaryen.parseText(await readFile(`${root}proofs/wasm-native/tests/${name}.wat`, 'utf8')).emitBinary()
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), content = jobContent(cas)
  const drive = mounted === undefined ? undefined : await driveOf(cas, mounted)
  const compiled = await compileWasmContinuation(bytes, { maxMemoryBytes: MEMORY, allowWasi: true, polls: 'io+fuel', residency: true })
  const packages: Record<string, string> = files === undefined ? {} : { data: (await putPackageDag(cas, { runtime: 'wasi-proc-v3', files: { ...files } })).ref }
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: MEMORY, maxFuel: MAX_FUEL, program: await putWasmContinuationProgram(cas, compiled, 'public'), packages }
  const checkpoints: string[] = [], steps: { quantumFuel: number; at: StepAt; drive?: ReturnType<typeof content.drive> }[] = [], roots: string[] = []
  const of = { args: ['job'], env: {}, stdin: utf8(''), maxFuel: MAX_FUEL, maxMemoryBytes: MEMORY, salt: new Uint8Array(32), packageInodes: false, queriesLog: false, packages, executables: [], writes: [] }
  let job: SlicedJob | undefined, open: string[] = []
  for (let at: string | undefined; ;) {
    const quantum = { entry: '_start', quantumFuel: QUANTUM, save: true, ...(at === undefined ? { argv: ['job'], stdin: '' } : { checkpointRoot: at }) }
    const context = drive?.context() ?? {}, now = stepAt(steps.length)
    const step = await executeWasiProcV3({ cas: content.cas, descriptor, partition: 'public', context, inputs: { quantum, ...now } })
    const { checkpointRoot, commands = [] } = step.output as { checkpointRoot?: string; commands?: readonly JsonValue[] }
    steps.push({ quantumFuel: QUANTUM, at: now, ...(drive === undefined ? {} : { drive: content.drive(context, step.reads, packages, open) }) })
    await drive?.wrote(commands)
    roots.push(drive?.root() ?? '')
    at = checkpointRoot
    if (at === undefined) break
    checkpoints.push(at)
    if (job === undefined) {
      const header = JSON.parse(decodeUtf8((await cas.get(parseCasRef(at), 'public'))!.bytes)) as { commitment: string }
      job = { module: casRef((await putBlobDag(cas, bytes, 'public')).hash), commitment: header.commitment, of }
    }
    if (drive !== undefined) open = openFiles((await readJobState(cas, job, at))!)
  }
  assert(job !== undefined && checkpoints.length >= 2, 'a job of some steps')
  return { cas, content, job, checkpoints, steps, roots }
}

/** Proves the job, and follows it as a device that runs nothing: step by step, and by its chain. */
async function provedJob(name: string, given: Parameters<typeof recordedJob>[1] = {}) {
  const { cas, content, job, checkpoints, steps, roots } = await recordedJob(name, given)
  const would = await checkJobSlicesWith(prover, job, steps, cas, { ...work, content })
  let start = performance.now()
  const proved = await proveJobSlicesWith(prover, job, steps, cas, { ...work, content })
  console.log(`${name}: a job of ${steps.length} steps proved in ${Math.round(performance.now() - start)} ms, a chain of ${proved.chain.length} bytes, size ${proved.size}`)
  assert.deepEqual([proved.size, proved.modules], [would.size, would.modules])
  // A device's own drive: what a step states that it read has to be there, and what it wrote is applied to it
  const ownDrive = async () => {
    if (given.mounted === undefined) return undefined
    const drive = await driveOf(cas, given.mounted)
    return { drive, told: { cas, context: () => drive.context(), wrote: async (_index: number, commands: readonly JsonValue[]) => drive.wrote(commands) } }
  }
  // Each step by its proof: the checkpoint of the runtime after each, and its drive
  const other = new ContentAddressedStore({ store: new MemoryBytesStore() }), device = await ownDrive()
  let state: JobState | null = null
  for (const [i, told] of proved.slices.entries()) {
    state = await followJobSlices(job, state, [told], slicesHold(cas, job, [proved.proofs[i]!]), device?.told)
    if (i < checkpoints.length) assert.equal(await putJobState(other, job, state!, QUANTUM), checkpoints[i], `the checkpoint after step ${i}`)
    else assert.equal(state, null, 'the job ended')
    assert.equal(device?.drive.root() ?? '', roots[i], `the drive after step ${i}`)
  }
  const last = await ownDrive()
  start = performance.now()
  assert.equal(await followJobSliceChain(cas, job, null, proved.slices, proved.chain, proved.size, { ...(last === undefined ? {} : { drive: last.told }) }), null)
  console.log(`${name}: its chain checked in ${Math.round(performance.now() - start)} ms`)
  assert.equal(last?.drive.root() ?? '', roots.at(-1))
  return { cas, job, steps, proved }
}

const { cas, job, steps, proved } = await provedJob('driven')
// What is not what happened has no proof
const last = proved.slices.at(-1)!, lie = [...proved.slices.slice(0, -1), { ...last, stdout: utf8('a lie') }]
await assert.rejects(followJobSlices(job, null, lie, slicesHold(cas, job, proved.proofs)), /WASI_PROCESS_PROOF_INVALID/u)
await assert.rejects(followJobSliceChain(cas, job, null, lie, proved.chain, proved.size), /WASI_PROCESS_PROOF_INVALID/u)
await assert.rejects(followJobSliceChain(cas, job, null, proved.slices.slice(0, -1), proved.chain, proved.size), /WASI_PROCESS_PROOF_INVALID/u)
await assert.rejects(followJobSliceChain(cas, { ...job, of: { ...job.of, args: ['job', 'other'] } }, null, proved.slices, proved.chain, proved.size), /WASI_PROCESS_PROOF_INVALID/u)
await assert.rejects(proveJobSlicesWith(prover, job, [...steps, { quantumFuel: QUANTUM, at: stepAt(steps.length) }], cas, work), /WASM_NATIVE_NO_PROOF: the job ended in step/u)

const note = utf8('a file of the package that is longer than what one step of this job reads of it, which is eight bytes\n')
const packaged = await provedJob('packaged', { files: { note } })
assert.equal(decodeUtf8(Buffer.concat(packaged.proved.slices.map(s => s.stdout))), decodeUtf8(note))
// Without what the job read, the prover has no bytes of its package
await assert.rejects(proveJobSlicesWith(prover, packaged.job, packaged.steps, packaged.cas, work), /WASM_NATIVE_NO_PROOF/u)
await provedJob('mounted', { mounted: MOUNTED_FILES })
console.log('the prover of this machine: all passed')
