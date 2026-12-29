/**
 * Runs the shared cases of the process proofs (proofs/system/cases.json) on the job engine as a device runs it
 * (docs/JOB_ENGINE.md) and compares each run's name with the runtime's:
 *
 *   cargo build --release --target wasm32-unknown-unknown -p chronolog-job-device   (in proofs/system)
 *   node --import tsx tools/compare-job-device.ts <chronolog_job_device.wasm> [part of a case's name]
 *   node --import tsx tools/compare-job-device.ts <chronolog_job_device.wasm> <run.bundle.json> ...
 *
 * With `STEP_FUEL=<n>` each job is made in steps of so much, each by an engine that begins with what the last one saved.
 *
 * The second compares runs that a log recorded (Chronolog OS's `chronolog-run-bundle/v1`), of real programs.
 */
import { readFile } from 'node:fs/promises'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import process from 'node:process'
import console from 'node:console'
import { base64ToBytes, bytesToHex } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { CASES, FIXTURES, type Case } from '../packages/materializer/src/wasi-process-proof-fixture.js'
import { runWasiProcessForProof } from '../packages/materializer/src/wasi-process-run.js'
import { readWasiProcV3Descriptor } from '../packages/materializer/src/wasi-proc-v3.js'
import { runJobOnDevice, type KeptPrograms } from '../packages/materializer/src/job-device.js'
import type { WasiProcessProofInput } from '../packages/materializer/src/wasi-process-run.js'

/** What this reads of a `chronolog-run-bundle/v1`. */
interface Bundle {
  readonly record: { readonly fn: string; readonly inputs: JsonValue; readonly context: JsonValue; readonly answers: readonly ({ readonly topic: string; readonly query: JsonValue; readonly value?: JsonValue; readonly error?: string })[] }
  readonly nodes: readonly { readonly links: readonly string[]; readonly base64: string }[]
}

async function compareBundle(file: string): Promise<boolean> {
  const { record, nodes } = JSON.parse(await readFile(file, 'utf8')) as Bundle
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  for (const { links, base64 } of nodes) await cas.put(base64ToBytes(base64), [...links], 'public')
  const answers = new Map(record.answers.map(a => [canonicalJson([a.topic, a.query]), a.error === undefined ? { value: a.value } : { error: a.error }]))
  const mat = cas
  const started = performance.now()
  const run = await runWasiProcessForProof({
    cas: mat, descriptor: await readWasiProcV3Descriptor(mat, record.fn, 'any'), inputs: record.inputs, context: record.context, partition: 'public',
    queryTopic: (topic, query) => Promise.resolve(answers.get(canonicalJson([topic, query])) as never),
  })
  const between = performance.now(), none = (name: string): never => { throw new Error(`no module by the name ${name}`) }, kept: KeptPrograms = new Map()
  const result = await runJobOnDevice(module, run.input, none, { kept, ...(stepFuel === undefined ? {} : { stepFuel }) })
  const built = performance.now()
  // Again, with the programs built, as a device's next step finds them
  await runJobOnDevice(module, run.input, none, { kept })
  const ended = performance.now(), expected = bytesToHex(run.stated.run)
  const same = !('error' in result) && result.run === expected
  console.log(`${file}: ${same ? 'same run' : 'error' in result ? result.error.slice(0, 300) : `another run: ${result.output.slice(0, 300)} where the runtime says ${JSON.stringify(run.output).slice(0, 300)}`}`)
  console.log(`  the runtime ${Math.round(between - started)} ms, the engine ${Math.round(built - between)} ms at first and ${Math.round(ended - built)} ms then, ${result.calls} calls in ${result.steps} steps`)
  return same
}

const [engine, only = ''] = process.argv.slice(2)
if (engine === undefined) throw new Error('which engine: chronolog_job_device.wasm')
const module = await WebAssembly.compile(await readFile(engine))
const stepFuel = process.env.STEP_FUEL === undefined ? undefined : Number(process.env.STEP_FUEL)
if (only.endsWith('.json')) {
  let failed = false
  for (const file of process.argv.slice(3)) {
    failed = !await compareBundle(file).catch((error: unknown) => { console.log(`${file}: ${(error as Error).message.slice(0, 300)}\n${process.env.TRACE === undefined ? "" : String((error as Error).stack)}`); return false }) || failed
  }
  process.exit(failed ? 1 : 0)
}
const cases = (JSON.parse(await readFile(CASES, 'utf8')) as Case[]).filter(c => c.run !== undefined && c.input !== undefined && c.refused === undefined && c.name.includes(only))
const said = new Map<string, string[]>()
let same = 0, took = 0, calls = 0, steps = 0
for (const c of cases) {
  const started = performance.now()
  let why: string
  try {
    const result = await runJobOnDevice(module, c.input as unknown as WasiProcessProofInput, name => new Uint8Array(readFileSync(resolve(FIXTURES, name))), stepFuel === undefined ? {} : { stepFuel })
    calls += result.calls
    steps += result.steps
    why = 'error' in result ? result.error : result.run === c.run ? '' : `another run: ${result.output.slice(0, 160)}`
  } catch (error) { why = `threw: ${(error as Error).stack?.split('\n').slice(0, 3).join(' | ')}` }
  took += performance.now() - started
  if (why === '') same++
  else said.set(why.slice(0, 200), [...said.get(why.slice(0, 200)) ?? [], c.name])
}
console.log(`${same} of ${cases.length} cases name the run as the runtime does, in ${Math.round(took)} ms with ${calls} calls in ${steps} steps`)
for (const [why, names] of [...said].sort((a, b) => b[1].length - a[1].length).slice(0, 30)) console.log(`${names.length}  ${names.slice(0, 3).join(', ')}: ${why}`)
process.exit(same === cases.length ? 0 : 1)
