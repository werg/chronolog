/**
 * Runs jobs in slices on the runtime and writes what it saves after each, for `proofs/wasm-native/tests/slices.rs` to compare with.
 *   npx tsx bench/pausing/slices.ts <random programs> [first seed] > proofs/wasm-native/tests/slices.txt
 * First the job of `tests/slices.wat`, then that of `tests/driven.wat`, which looks at the inodes of files that it makes on the drive, then that of `tests/stepped.wat`, which reads clocks and draws numbers, then that of `tests/begins.wat`, which begins as a C program of the OS does,
 * then random programs. A line `= name module input quantum`, then one for each slice: how it ended, its fuel, and in base64 what it wrote, the frames and the globals,
 * then the memory's bytes, the hash of its tree, and the state's name as a device makes it (`job-slices.ts`). Of a job of more than 50 slices the first 50.
 */
import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { jobStateName, openFiles, readJobState } from '../../packages/materializer/src/job-slices.js'
import { driveOf, MOUNTED_FILES, stepAt } from '../../packages/materializer/src/job-slices-drive.fixture.js'
import { jobContent } from '../../packages/materializer/src/wasi-process-run.js'
import { stableJson } from '../../packages/materializer/src/wasi-process-statement.js'
import { compileWasmContinuation } from '../../packages/materializer/src/wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from '../../packages/materializer/src/wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../../packages/materializer/src/wasi-proc-v3.js'
import { randomModule } from '../../packages/materializer/src/wasm-pausing-programs.fixture.js'

const MEMORY = 1 << 20, MAX_FUEL = 1 << 24, base64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64') || '-'
interface Output { readonly commands?: readonly JsonValue[]; readonly status?: string; readonly rejected?: string; readonly exitCode?: number; readonly waitReason?: string; readonly checkpointRoot?: string; readonly stdout?: string; readonly quantumFuelUsed?: number }

async function job(name: string, module: Uint8Array, stdin: string, quantumFuel: number, files?: Readonly<Record<string, string>>): Promise<void> {
  const content = jobContent(new ContentAddressedStore({ store: new MemoryBytesStore() })), { cas } = content
  const on = files === undefined ? undefined : await driveOf(cas, files)
  let open: readonly string[] = []
  const read = async (ref: string): Promise<Uint8Array> => (await cas.get(ref.slice('cas:sha256-'.length), 'public'))!.bytes
  const program = await compileWasmContinuation(module, { maxMemoryBytes: MEMORY, allowWasi: true, polls: 'io+fuel', residency: true })
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: MEMORY, maxFuel: MAX_FUEL, program: await putWasmContinuationProgram(cas, program, 'public') }
  const lines = [`= ${name} ${base64(module)} ${base64(Buffer.from(stdin))} ${quantumFuel}`]
  for (let at: string | undefined, n = 0; n === 0 || at !== undefined && n < 50; n++) {
    const quantum: Record<string, JsonValue> = { entry: '_start', quantumFuel, save: true, ...(at === undefined ? { argv: ['job'], stdin } : { checkpointRoot: at }) }
    const context = on?.context() ?? {}, now = stepAt(n)
    const step = await executeWasiProcV3({ cas, descriptor, partition: 'public', context, inputs: { quantum, ...now } })
    const out = step.output as Output
    // Of a mounted drive: what the prover has to have of it for this step, and what a proof states of what the step read and wrote there
    const onDrive: string[] = []
    if (on !== undefined) {
      const { pure: _pure, ...seen } = step.reads, commands = out.commands ?? []
      const said = (value: unknown) => base64(utf8(stableJson(value as JsonValue)))
      onDrive.push(`drive:${said(content.drive(context, step.reads, {}, open))}`, `reads:${said({ ...seen, mountedDrive: true })}`, `effects:${commands.length === 0 ? '-' : said({ commands })}`)
      await on.wrote(commands)
    }
    onDrive.push(`at:${now.timeMs},${now.elapsedMs},${now.intentId}`)
    const head = [out.rejected ?? `${out.status}${out.waitReason === undefined ? '' : `:${out.waitReason}`}`, out.quantumFuelUsed ?? 0, base64(Buffer.from(out.stdout ?? ''))]
    at = out.status === 'suspended' ? out.checkpointRoot : undefined
    if (at === undefined) { lines.push([...head, ...onDrive].join(' ')); break }
    const header = JSON.parse(new TextDecoder().decode(await read(at))) as { commitment: string; memoryRoot: string; memoryBytes: number; stackRoot: string; globalsBase64: string }
    const state = await readJobState(cas, {
      module: descriptor.program, commitment: header.commitment,
      of: { args: ['job'], env: {}, stdin: utf8(stdin), maxFuel: MAX_FUEL, maxMemoryBytes: MEMORY, salt: new Uint8Array(32), packageInodes: false, queriesLog: false, packages: {}, executables: [], writes: [] },
    }, at)
    if (state === null) throw new Error('a checkpoint that is no state of such a job')
    open = openFiles(state)
    lines.push([...head, base64(await read(header.stackRoot)), header.globalsBase64 || '-', header.memoryBytes, header.memoryRoot.slice('cas:sha256-'.length), bytesToHex(jobStateName(state)), ...onDrive].join(' '))
  }
  console.log(lines.join('\n'))
}
const wat = readFileSync(new URL('../../proofs/wasm-native/tests/slices.wat', import.meta.url), 'utf8'), own = binaryen.parseText(wat)
for (const quantum of [5000, 1000, 170]) await job('job', own.emitBinary(), 'some input for it', quantum)
const driven = binaryen.parseText(readFileSync(new URL('../../proofs/wasm-native/tests/driven.wat', import.meta.url), 'utf8'))
for (const quantum of [3000, 700]) await job('driven', driven.emitBinary(), '', quantum)
const begun = binaryen.parseText(readFileSync(new URL('../../proofs/wasm-native/tests/begins.wat', import.meta.url), 'utf8'))
begun.setFeatures(binaryen.Features.BulkMemory)
for (const quantum of [3000, 40]) await job('begins', begun.emitBinary(), '', quantum)
const stepped = binaryen.parseText(readFileSync(new URL('../../proofs/wasm-native/tests/stepped.wat', import.meta.url), 'utf8'))
for (const quantum of [3000, 500]) await job('stepped', stepped.emitBinary(), '', quantum)
const moved = binaryen.parseText(readFileSync(new URL('../../proofs/wasm-native/tests/moved.wat', import.meta.url), 'utf8'))
await job('moved', moved.emitBinary(), '', 3000)

/** With a function that calls the one to run, as its beginning. */
function begins(seed: number): Uint8Array {
  const { bytes, entry, args } = randomModule(seed), m = binaryen.readBinary(bytes), of = m.getExport(entry)
  // What it calls outside is a function here
  for (let i = 0; i < m.getNumFunctions(); i++) {
    const { name, module, params, results } = binaryen.getFunctionInfo(m.getFunctionByIndex(i))
    if (module === '') continue
    m.removeFunction(name)
    m.addFunction(name, params, results, [], m.i32.add(m.local.get(0, params), m.i32.const(1)))
    break
  }
  const f = binaryen.getFunctionInfo(m.getFunction(binaryen.getExportInfo(of).value)), types = binaryen.expandType(f.params)
  const given = args.map((a, i) => typeof a === 'bigint' ? m.i64.const(Number(BigInt.asIntN(32, a)), Number(a >> 32n)) : types[i] === binaryen.i32 ? m.i32.const(a) : types[i] === binaryen.f32 ? m.f32.const(a) : m.f64.const(a))
  const call = m.call(f.name, given, f.results)
  m.addFunction('_start', binaryen.none, binaryen.none, [], f.results === binaryen.none ? call : m.drop(call))
  m.addFunctionExport('_start', '_start')
  return m.emitBinary()
}
const mounted = binaryen.parseText(readFileSync(new URL('../../proofs/wasm-native/tests/mounted.wat', import.meta.url), 'utf8'))
for (const quantum of [3000, 900]) await job('mounted', mounted.emitBinary(), '', quantum, MOUNTED_FILES)
const [count = '0', from = '0'] = process.argv.slice(2)
for (let seed = Number(from); seed < Number(from) + Number(count); seed++) {
  // One quantum for each, from a few instructions to some thousand
  const quantum = 1 + (Math.imul(seed + 7, 0x9e37_79b1) >>> 0) % [40, 400, 4000][seed % 3]!
  try { await job(`random-${seed}`, begins(seed), '', quantum) } catch (error) { console.error(seed, String(error).slice(0, 200)) }
}
