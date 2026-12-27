/**
 * Differential fixtures for `wasi-proc-v3` process proofs (`proofs/wasi`, docs/WASI_PROCESS_PROOFS.md).
 *
 *   node --import tsx tools/wasi-process-proof.ts fixtures          regenerate proofs/wasi/fixtures/cases.json
 *   node --import tsx tools/wasi-process-proof.ts run <scenario.json> print the journal, output and witness
 *   node --import tsx tools/wasi-process-proof.ts input <case> <out.json>  write a case's witness (absolute module paths)
 *   node --import tsx tools/wasi-process-proof.ts folded <proofs-dir> <out.json>
 *       the witness of a `private-history` run that checks the receipt of `private-balance-jet`, so that its proof has that one in it
 *   node --import tsx tools/wasi-process-proof.ts witness <program.wasm> <run.json> <out.json>
 *       the witness of a program's run (`{ inputs, maxFuel, maxMemoryBytes }`), of the module this runtime makes of it
 *   node --import tsx tools/wasi-process-proof.ts certify <input.json> <prove-dir> <bundle.json>
 *       certificate and `zk verify` bundle from `chronolog-wasi-prover prove` output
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
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag, type ChronologProgramLimits } from '@chronolog/records'
import { DESCRIPTOR_PASSING } from '../packages/materializer/src/wasi-descriptor-passing-fixture.js'
import { FIXTURES, generateCases, runScenario, type Case, type Scenario } from '../packages/materializer/src/wasi-process-proof-fixture.js'
import { putWasiProcessProof, runWasiProcessForProof, wasiProcessProofBundle, type WasiProcessJetBuild, type WasiProcessProofInput, type WasiProcessSp1Build } from '../packages/materializer/src/wasi-process-proof.js'
import { createSp1ProverClient } from '../packages/materializer/src/sp1-prover-client.js'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, type WasiProcV3Reads } from '../packages/materializer/src/wasi-proc-v3.js'
import { WASI_PROCESS_REFERENCE_IMAGE_ID } from '../packages/materializer/src/wasi-process-proof-artifact.js'
import { foldedCase } from '../packages/peer-session/src/folded-fixture.js'
import { lowerWasmThreads } from '../packages/materializer/src/wasm-threads-lowering.js'
import type { JsonValue } from '@chronolog/protocol'

if (process.argv[2] === 'fixtures') {
  const path = resolve(FIXTURES, 'cases.json'), threads = binaryen.parseText(await readFile(resolve(FIXTURES, 'threads.wat'), 'utf8'))
  threads.setFeatures(binaryen.Features.All)
  if (threads.validate() !== 1) throw new Error('threads.wat')
  await writeFile(resolve(FIXTURES, 'threads.wasm'), lowerWasmThreads(threads.emitBinary()))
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
  for (const { file, program } of DESCRIPTOR_PASSING) await writeFile(resolve(posix, `${file}.wasm`), program())
  const cases = JSON.parse(await readFile(path, 'utf8')) as Case[]
  const next = await generateCases(cases)
  await writeFile(path, `${JSON.stringify(next, null, 1)}\n`)
  console.log(`${next.length} cases written to ${relative(process.cwd(), path)}`)
} else if (process.argv[2] === 'run' && process.argv[3] !== undefined) {
  const run = await runScenario(JSON.parse(await readFile(process.argv[3], 'utf8')) as Scenario)
  console.log(JSON.stringify({ journal: run.journal, output: run.output, input: run.input }))
} else if (process.argv[2] === 'input' && process.argv[4] !== undefined) {
  const cases = JSON.parse(await readFile(resolve(FIXTURES, 'cases.json'), 'utf8')) as Case[]
  const input = structuredClone(cases.find(c => c.name === process.argv[3])?.input) as Record<string, unknown> & { module: string; referenceHex: string; executables: { module: string }[] }
  if (input === undefined) throw new Error(`no proven case ${process.argv[3]}`)
  const abs = (m: string) => (m.startsWith('base64:') ? m : resolve(FIXTURES, m))
  input.module = abs(input.module)
  // The fixtures' own journals name no image that exists
  if (/[^0]/u.test(input.referenceHex)) input.referenceHex = WASI_PROCESS_REFERENCE_IMAGE_ID
  for (const e of input.executables) e.module = abs(e.module)
  await writeFile(process.argv[4], JSON.stringify(input))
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
  // The prover takes modules as they run. What was lowered to one is for the certificate to say.
  const lowerings = run.invocation.executables.map(e => (e.lowering === undefined ? {} : { lowering: e.lowering }))
  await writeFile(out, JSON.stringify({ ...run.input, executables: run.input.executables.map((e, i) => ({ ...e, ...lowerings[i] })) }))
  console.log(JSON.stringify(run.output))
} else if (process.argv[2] === 'certify' && process.argv[5] !== undefined) {
  const [inputPath, dir, out] = process.argv.slice(3) as [string, string, string]
  const input = JSON.parse(await readFile(inputPath, 'utf8')) as {
    executables: { package: string; bin: string; module: string; env: Record<string, string>; limits?: ChronologProgramLimits; lowering?: string }[]
  }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const ref = async (m: string) => {
    const bytes = m.startsWith('base64:') ? Buffer.from(m.slice(7), 'base64') : await readFile(resolve(dirname(inputPath), m))
    return casRef((await putBlobDag(cas, new Uint8Array(bytes), 'public')).hash)
  }
  const executables = await Promise.all(input.executables.map(async e => ({
    package: e.package, bin: e.bin, module: await ref(e.module), ...(e.lowering === undefined ? {} : { lowering: e.lowering }), env: e.env, ...(e.limits === undefined ? {} : { limits: e.limits }),
  })))
  const proof = JSON.parse(await readFile(resolve(dir, 'proof.json'), 'utf8')) as
    | { profile?: 'risc0-wasi/v1'; engine: 'reference' | 'jet'; image: string; jet?: WasiProcessJetBuild }
    | { profile: 'sp1-rv64-wasi/v1'; engine: 'reference'; image: string }
    | { profile: 'sp1-rv64-wasi/v1'; engine: 'aot'; image: string; sp1: WasiProcessSp1Build }
  const certificate = proof.profile === 'sp1-rv64-wasi/v1'
    ? proof.engine === 'reference'
      ? await putWasiProcessProof(cas, {
          profile: 'sp1-rv64-wasi/v1', engine: 'reference', image: proof.image,
          receipt: new Uint8Array(await readFile(resolve(dir, 'receipt.bin'))),
          journal: await readFile(resolve(dir, 'journal.json'), 'utf8'), executables,
          output: JSON.parse(await readFile(resolve(dir, 'output.json'), 'utf8')) as JsonValue,
          reads: JSON.parse(await readFile(resolve(dir, 'reads.json'), 'utf8')) as WasiProcV3Reads,
        })
      : await putWasiProcessProof(cas, {
          profile: 'sp1-rv64-wasi/v1', engine: 'aot', image: proof.image, sp1: proof.sp1,
          receipt: new Uint8Array(await readFile(resolve(dir, 'receipt.bin'))),
          journal: await readFile(resolve(dir, 'journal.json'), 'utf8'), executables,
          output: JSON.parse(await readFile(resolve(dir, 'output.json'), 'utf8')) as JsonValue,
          reads: JSON.parse(await readFile(resolve(dir, 'reads.json'), 'utf8')) as WasiProcV3Reads,
        })
    : await putWasiProcessProof(cas, {
        engine: proof.engine, image: proof.image, receipt: new Uint8Array(await readFile(resolve(dir, 'receipt.bin'))),
        journal: await readFile(resolve(dir, 'journal.json'), 'utf8'), executables,
        output: JSON.parse(await readFile(resolve(dir, 'output.json'), 'utf8')) as JsonValue,
        reads: JSON.parse(await readFile(resolve(dir, 'reads.json'), 'utf8')) as WasiProcV3Reads,
        ...(proof.jet === undefined ? {} : { jet: proof.jet }),
      })
  await writeFile(out, `${JSON.stringify(await wasiProcessProofBundle(cas, certificate))}\n`)
  console.log(JSON.stringify(certificate))
} else if (process.argv[2] === 'sp1-prove' && process.argv[5] !== undefined) {
  const [url, inputPath, out] = process.argv.slice(3) as [string, string, string]
  const input = JSON.parse(await readFile(inputPath, 'utf8')) as Omit<WasiProcessProofInput, 'executables'> & {
    readonly executables: readonly { readonly package: string; readonly bin: string; readonly module: string; readonly env: Readonly<Record<string, string>>; readonly limits?: ChronologProgramLimits; readonly lowering?: string }[]
  }
  const client = createSp1ProverClient(url)
  const proved = await client.prove(input)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const ref = async (m: string) => {
    const bytes = m.startsWith('base64:') ? Buffer.from(m.slice(7), 'base64') : await readFile(resolve(dirname(inputPath), m))
    return casRef((await putBlobDag(cas, new Uint8Array(bytes), 'public')).hash)
  }
  const executables = await Promise.all(input.executables.map(async e => ({
    package: e.package, bin: e.bin, module: await ref(e.module), ...(e.lowering === undefined ? {} : { lowering: e.lowering }), env: e.env, ...(e.limits === undefined ? {} : { limits: e.limits }),
  })))
  const certificate = await putWasiProcessProof(cas, {
    profile: 'sp1-rv64-wasi/v1', engine: 'aot', image: proved.vkHex, sp1: proved.proof.sp1,
    receipt: proved.receipt, journal: proved.journal, executables,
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
      if (!c.journal!.includes('"outcome":"module_rejected"') && !c.journal!.includes('"outcome":"trapped"')) failures.push(`${c.name}: no jet for an accepted module`)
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
