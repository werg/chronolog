/**
 * Differential fixtures for `wasi-proc-v3` process proofs (`proofs/wasi`, docs/WASI_PROCESS_PROOFS.md).
 *
 *   node --import tsx tools/wasi-process-proof.ts fixtures          regenerate proofs/system/cases.json
 *   node --import tsx tools/wasi-process-proof.ts run <scenario.json> print the journal, output and witness
 *   node --import tsx tools/wasi-process-proof.ts input <case> <out.json>  write a case's witness (absolute module paths)
 *   node --import tsx tools/wasi-process-proof.ts folded <proofs-dir> <out.json>
 *       the witness of a `private-history` run that checks the receipt of `private-balance-jet`, so that its proof has that one in it
 *   node --import tsx tools/wasi-process-proof.ts witness <program.wasm> <run.json> <out.json>
 *       the witness of a program's run (`{ inputs, maxFuel, maxMemoryBytes }`), of the module this runtime makes of it, and in `<out.json>.run` what the run is said to be
 *   node --import tsx tools/wasi-process-proof.ts certify <input.json> <prove-dir> <bundle.json>
 *       certificate and `zk verify` bundle from `witness` and the output of `chronolog-wasi-prover prove` or `wasi-sp1-prover prove`
 *   node --import tsx tools/wasi-process-proof.ts sp1-inputs <out-dir> [<proved notes>]
 *       the witnesses of the SP1 receipts that are of no shared case, and those of the runs that check another receipt once `notes` is proved (`proofs/wasi/scripts/sp1-receipts.sh`)
 *   node --import tsx tools/wasi-process-proof.ts jet-differential <prover> <work-dir> [case...]
 *       execute every proven case in the zkVM (at nice 15), on the reference image and on a jet built for
 *       its module: each commits the runtime's journal, or the jet refuses what only the reference image proves
 */
import { execFile } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync } from 'node:fs'
import { mkdir, readdir, readFile, writeFile } from 'node:fs/promises'
import { promisify } from 'node:util'
import { dirname, relative, resolve } from 'node:path'
import { Buffer } from 'node:buffer'
import process from 'node:process'
import console from 'node:console'
import binaryen from 'binaryen'
import { bytesToBase64, bytesToHex, concatBytes } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { DESCRIPTOR_PASSING } from '../packages/materializer/src/wasi-descriptor-passing-fixture.js'
import { CASES, FIXTURES, generateCases, runScenario, type Case, type Scenario } from '../packages/materializer/src/wasi-process-proof-fixture.js'
import { putShownWasiProcessProof, runWasiProcessForProof, showWasiProcessRun, wasiProcessProofBundle, type WasiProcessEngine, type WasiProcessProofInput } from '../packages/materializer/src/wasi-process-proof.js'
import { createSp1ProverClient } from '../packages/materializer/src/sp1-prover-client.js'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../packages/materializer/src/wasi-proc-v3.js'
import { WASI_PROCESS_REFERENCE_IMAGE_ID } from '../packages/materializer/src/wasi-process-proof-artifact.js'
import { foldedCase } from '../packages/peer-session/src/folded-fixture.js'
import { callParams, declaredCalls } from '../packages/materializer/src/wasm-call-types.js'
import { lowerWasmThreads } from '../packages/materializer/src/wasm-threads-lowering.js'
import type { JsonValue } from '@chronolog/protocol'

/** What the provers say of a proof, without what is no part of its certificate. */
const engineOf = (proof: WasiProcessEngine): WasiProcessEngine => proof.engine === 'reference' ? { profile: proof.profile, engine: proof.engine, image: proof.image }
  : proof.engine === 'jet' ? { profile: proof.profile, engine: proof.engine, image: proof.image, jet: proof.jet }
    : proof.engine === 'aot' ? { profile: proof.profile, engine: proof.engine, image: proof.image, sp1: proof.sp1 }
      : proof.engine === 'program' && proof.modules !== undefined ? { profile: proof.profile, engine: proof.engine, image: proof.image, modules: proof.modules }
        : { profile: proof.profile, engine: proof.engine, image: proof.image }

function assembled(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  try {
    module.setFeatures(binaryen.Features.All)
    if (module.validate() !== 1) throw new Error('a program of the fixtures is not valid')
    return module.emitBinary()
  } finally { module.dispose() }
}

/** The calls of `wasi_ext` that got arguments which were not there before, and how many they had. */
const BEFORE: Readonly<Record<string, number>> = { pipe: 1, dup2: 2, sock_accept: 2, sig_catch: 2 }
/** A program of the older guests' fixtures that makes the calls as they are now, with 0 for what is new. Null: it makes none that changed. */
function withFlags(program: Uint8Array): Uint8Array | null {
  const changed = declaredCalls(program, '_start').imports.filter(call => call.module === 'wasi_ext' && BEFORE[call.name] === call.params.length)
  if (changed.length === 0) return null
  const module = binaryen.readBinary(program)
  let text = module.emitText()
  module.dispose()
  const calls = changed.map(({ name, params }) => {
    const was = new RegExp(`\\(import "wasi_ext" "${name}" \\(func (\\S+) \\(param[ i32]+\\) \\(result i32\\)\\)\\)`, 'u').exec(text)
    if (was === null) throw new Error(`${name} is not found in its text`)
    const now = callParams('wasi_ext', name)!.length, param = (n: number) => `(param${' i32'.repeat(n)})`
    text = text.replace(was[0], `(import "wasi_ext" "${name}" (func $now_${name} ${param(now)} (result i32)))`)
    return `(func ${was[1]} ${param(params.length)} (result i32) (call $now_${name} ${Array.from({ length: now }, (_, i) => i < params.length ? `(local.get ${i})` : '(i32.const 0)').join(' ')}))`
  })
  return assembled(`${text.slice(0, text.lastIndexOf(')'))}${calls.join('\n')})`)
}

if (process.argv[2] === 'fixtures') {
  const path = CASES
  for (const name of ['threads', 'long-threads']) {
    const threads = binaryen.parseText(await readFile(resolve(FIXTURES, `${name}.wat`), 'utf8'))
    threads.setFeatures(binaryen.Features.All)
    if (threads.validate() !== 1) throw new Error(`${name}.wat`)
    await writeFile(resolve(FIXTURES, `${name}.wasm`), lowerWasmThreads(threads.emitBinary()))
  }
  const posix = resolve(FIXTURES, 'posix-v1')
  for (const name of await readdir(posix)) if (name.endsWith('.wat')) {
    const program = binaryen.parseText(await readFile(resolve(posix, name), 'utf8'))
    program.setFeatures(binaryen.Features.All)
    if (program.validate() !== 1) throw new Error(name)
    const bytes = program.emitBinary()
    // A library begins with what it needs (`dylink.0`): 16 bytes of memory, aligned to 4
    const about = [...new TextEncoder().encode('\x08dylink.0'), 1, 4, 16, 2, 0, 0]
    await writeFile(resolve(posix, name.replace(/wat$/u, 'wasm')), !name.startsWith('library-') ? bytes
      : new Uint8Array([...bytes.subarray(0, 8), 0, about.length, ...about, ...bytes.subarray(8)]))
  }
  // What this kernel alone runs. The programs beside the cases of the older guests stay as those take them
  const own = resolve(CASES, '../fixtures')
  await mkdir(resolve(own, 'posix-v1'), { recursive: true })
  for (const { file, program } of DESCRIPTOR_PASSING) await writeFile(resolve(own, `posix-v1/${file}.wasm`), program())
  for (const name of await readdir(FIXTURES, { recursive: true })) if (name.endsWith('.wasm') && !DESCRIPTOR_PASSING.some(({ file }) => name === `posix-v1/${file}.wasm`)) {
    const program = withFlags(new Uint8Array(await readFile(resolve(FIXTURES, name))))
    if (program === null) continue
    await mkdir(dirname(resolve(own, name)), { recursive: true })
    await writeFile(resolve(own, name), program)
  }
  for (const name of await readdir(own)) if (name.endsWith('.wat')) await writeFile(resolve(own, name.replace(/wat$/u, 'wasm')), assembled(await readFile(resolve(own, name), 'utf8')))
  const cases = JSON.parse(await readFile(path, 'utf8')) as Case[]
  const next = await generateCases(cases)
  await writeFile(path, `${JSON.stringify(next, null, 1)}\n`)
  console.log(`${next.length} cases written to ${relative(process.cwd(), path)}`)
} else if (process.argv[2] === 'run' && process.argv[3] !== undefined) {
  const run = await runScenario(JSON.parse(await readFile(process.argv[3], 'utf8')) as Scenario)
  console.log(JSON.stringify({ journal: bytesToHex(run.journal), output: run.output, input: run.input }))
} else if (process.argv[2] === 'input' && process.argv[4] !== undefined) {
  const cases = JSON.parse(await readFile(resolve(FIXTURES, 'cases.json'), 'utf8')) as Case[]
  const input = structuredClone(cases.find(c => c.name === process.argv[3])?.input) as Record<string, unknown> & { module: string; byHex: string; executables: { module: string }[] }
  if (input === undefined) throw new Error(`no proven case ${process.argv[3]}`)
  const abs = (m: string) => (m.startsWith('base64:') ? m : resolve(FIXTURES, m))
  input.module = abs(input.module)
  // The fixtures' own journals name no image that exists
  if (/[^0]/u.test(input.byHex)) input.byHex = WASI_PROCESS_REFERENCE_IMAGE_ID
  for (const e of input.executables) e.module = abs(e.module)
  await writeFile(process.argv[4], JSON.stringify(input))
} else if (process.argv[2] === 'sp1-inputs' && process.argv[3] !== undefined) {
  const [out, notes] = process.argv.slice(3) as [string, string?], bytes = async (path: string) => new Uint8Array(await readFile(path))
  const lengths = (...parts: readonly Uint8Array[]) => { const n = new DataView(new ArrayBuffer(4 * parts.length)); parts.forEach((part, i) => { n.setUint32(4 * i, part.length, true) }); return new Uint8Array(n.buffer) }
  const wanted: { readonly name: string; readonly limits: { readonly maxFuel: number; readonly maxMemoryBytes: number }; readonly stdin?: Uint8Array }[] = notes === undefined ? [
    { name: 'cxx-exceptions', limits: { maxFuel: 100_000_000, maxMemoryBytes: 16 * 1024 * 1024 } },
  ] : await (async () => {
    const receipt = await bytes(resolve(notes, 'receipt.bin')), journal = await bytes(resolve(notes, 'journal.bin')), key = await bytes(resolve(notes, 'vk.bin'))
    return [
      { name: 'zk-verify-smoke', limits: { maxFuel: 100_000_000, maxMemoryBytes: 2 * 1024 * 1024 }, stdin: concatBytes(lengths(receipt, journal), key, receipt, journal) },
    ]
  })()
  await mkdir(out, { recursive: true })
  for (const { name, limits, stdin } of wanted) {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const module = name === 'cxx-exceptions' ? resolve(FIXTURES, '../../../packages/materializer/src/fixtures/cxx-exceptions/main.wasm') : resolve(FIXTURES, `sp1-ext/${name}.wasm`)
    const run = await runWasiProcessForProof({
      cas, partition: 'public', allowSp1HostImports: true, context: {},
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef((await putBlobDag(cas, await bytes(module), 'public')).hash), ...limits },
      inputs: { args: [name === 'cxx-exceptions' ? 'cxx' : name], stdinBase64: bytesToBase64(stdin ?? new Uint8Array()), timeMs: 0, intentId: '0'.repeat(64) },
    })
    await writeFile(resolve(out, `${name}.json`), JSON.stringify(run.input))
    console.log(name, bytesToHex(run.journal), JSON.stringify(run.output).slice(0, 200))
  }
} else if (process.argv[2] === 'folded' && process.argv[4] !== undefined) {
  const [proofs, out] = process.argv.slice(3) as [string, string]
  await writeFile(out, JSON.stringify((await foldedCase(resolve(proofs, 'private-balance-jet'))).run.input))
} else if (process.argv[2] === 'witness' && process.argv[5] !== undefined) {
  const [program, request, out] = process.argv.slice(3) as [string, string, string]
  const { inputs, ...limits } = JSON.parse(await readFile(request, 'utf8')) as { inputs: Record<string, JsonValue>; maxFuel: number; maxMemoryBytes: number }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const ref = casRef((await putBlobDag(cas, new Uint8Array(await readFile(program)), 'public')).hash)
  const run = await runWasiProcessForProof({
    cas, partition: 'public', context: {}, inputs, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: ref, ...limits },
  })
  await writeFile(out, JSON.stringify(run.input))
  await writeFile(`${out}.run`, showWasiProcessRun(run))
  console.log(JSON.stringify(run.output))
} else if (process.argv[2] === 'certify' && process.argv[5] !== undefined) {
  const [inputPath, dir, out] = process.argv.slice(3) as [string, string, string]
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), bytes = async (path: string) => new Uint8Array(await readFile(path))
  const certificate = await putShownWasiProcessProof(cas, {
    ...engineOf(JSON.parse(await readFile(resolve(dir, 'proof.json'), 'utf8')) as WasiProcessEngine),
    receipt: await bytes(resolve(dir, 'receipt.bin')), journal: await bytes(resolve(dir, 'journal.bin')), shown: await bytes(`${inputPath}.run`),
  })
  await writeFile(out, `${JSON.stringify(await wasiProcessProofBundle(cas, certificate))}\n`)
  console.log(JSON.stringify(certificate))
} else if (process.argv[2] === 'sp1-prove' && process.argv[5] !== undefined) {
  const [url, inputPath, out] = process.argv.slice(3) as [string, string, string]
  const proved = await createSp1ProverClient(url).prove(JSON.parse(await readFile(inputPath, 'utf8')) as WasiProcessProofInput)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const certificate = await putShownWasiProcessProof(cas, {
    ...engineOf(proved.proof), receipt: proved.receipt, journal: proved.journal, shown: new Uint8Array(await readFile(`${inputPath}.run`)),
  })
  await writeFile(out, `${JSON.stringify(await wasiProcessProofBundle(cas, certificate))}\n`)
  console.log(JSON.stringify(certificate))
} else if (process.argv[2] === 'jet-differential' && process.argv[4] !== undefined) {
  const [prover, work, ...only] = process.argv.slice(3) as [string, string, ...string[]]
  const run = promisify(execFile)
  const nice = (args: string[]) => run('nice', ['-n', '15', resolve(prover), ...args], { maxBuffer: 64 * 1024 * 1024, env: { RISC0_PROVER: 'ipc', ...process.env } })
  const cases = (JSON.parse(await readFile(resolve(FIXTURES, 'cases.json'), 'utf8')) as Case[])
    .filter(c => c.journal !== undefined && c.refused === undefined && (only.length === 0 || only.includes(c.name)))
  await mkdir(resolve(work, 'inputs'), { recursive: true })
  const failures: string[] = [], refused: string[] = [], matched: string[] = [], unbuilt: string[] = []
  const jets = new Map<string, string | null>()
  for (const c of cases) {
    const input = structuredClone(c.input) as Record<string, unknown> & { module: string; maxMemoryBytes: number; executables: { module: string }[] }
    const abs = (m: string) => (m.startsWith('base64:') ? m : resolve(FIXTURES, m))
    input.module = abs(input.module)
    for (const e of input.executables) e.module = abs(e.module)
    const inputPath = resolve(work, 'inputs', `${c.name}.json`)
    await writeFile(inputPath, JSON.stringify(input))
    // The engine that matches, with its cycles
    const compare = async (engine: string, jet: readonly string[]): Promise<void> => {
      const { stdout } = await nice(['execute', inputPath, ...jet])
      const out = JSON.parse(stdout.trim().split('\n').at(-1)!) as { journal: string; userCycles: number }
      if (out.journal === c.journal) matched.push(`${c.name} (${engine}, ${out.userCycles} cycles)`)
      else failures.push(`${c.name}:\n  runtime ${c.journal!}\n  ${engine} ${out.journal}`)
    }
    try { await compare('reference', []) } catch (error) {
      failures.push(`${c.name} (reference): ${((error as { stderr?: string }).stderr ?? String(error)).trim()}`)
    }
    const bytes = input.module.startsWith('base64:') ? Buffer.from(input.module.slice(7), 'base64') : await readFile(input.module)
    const key = `${createHash('sha256').update(bytes).digest('hex').slice(0, 16)}-${input.maxMemoryBytes}`
    if (!jets.has(key)) {
      const dir = resolve(work, 'jets', key)
      const modulePath = resolve(work, 'jets', `${key}.wasm`)
      await mkdir(dirname(modulePath), { recursive: true })
      await writeFile(modulePath, bytes)
      try {
        if (!existsSync(resolve(dir, 'jet.json'))) await nice(['jet-build', modulePath, String(input.maxMemoryBytes), dir])
        jets.set(key, dir)
      } catch (error) {
        // A module no engine runs has no translation; the reference proves that.
        jets.set(key, null)
        const said = (error as { stderr?: string }).stderr?.trim().split('\n') ?? [String(error)]
        // The program refuses a module in one line; a tool that failed says why in those before it
        console.log(`jet-build ${c.scenario.module}: ${said.slice(said.at(-1)!.startsWith('JET_MODULE_REJECTED') ? -1 : -15).join('\n  ')}`)
      }
    }
    const dir = jets.get(key)
    if (dir === null || dir === undefined) {
      const { rejected } = (await runScenario(c.scenario)).output as { rejected?: string }
      if (rejected === undefined || !['wasi:module_rejected', 'wasi:trapped'].includes(rejected)) failures.push(`${c.name}: no jet for an accepted module`)
      unbuilt.push(c.name)
      continue
    }
    try { await compare('jet', ['--jet', dir]) } catch (error) {
      const message = (error as { stderr?: string }).stderr ?? String(error)
      // Programs of other modules, with threads or that load libraries are the reference engine's
      if (/a child process in a jet|wasi_ext\.thread_start|dynamic_linking/u.test(message)) refused.push(c.name)
      else failures.push(`${c.name}: ${message.trim().split('\n').slice(-3).join(' | ')}`)
    }
  }
  console.log(JSON.stringify({ matched, refused, noJet: unbuilt, failures }, null, 1))
  if (failures.length > 0) process.exitCode = 1
} else if (import.meta.url === `file://${process.argv[1]}`) {
  console.error('usage: wasi-process-proof.ts fixtures | run <scenario.json> | input <case> <out.json> | folded <proofs-dir> <out.json> | certify <input.json> <prove-dir> <bundle.json> | jet-differential <prover> <work-dir> [case...]')
  process.exitCode = 2
}
