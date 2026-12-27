import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { ownedTempDir } from '../../../tools/lib/owned-temp.js'
import { FuelMeter } from './fuel.js'
import { wat } from './wasi-proc-v3-test-fixture.js'
import { ZK_VERIFY_FUEL } from './wasi-process-verifier.js'
import { executeWasiProcV3, putWasiProcV3Descriptor, resolveExecutableIdentity, resolveExecutableWasm, validateWasiProcV3Reads, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { CAS_BLOB_CHUNK_BYTES, casRef, computeBlobDagHash, putBlobDag, putPackageDag } from '@chronolog/records'
import binaryen from 'binaryen'
import { describe, expect, it, vi } from 'vitest'
import { bytesToBase64, bytesToHex, PUBLIC_RUN, RUN_ENDS, RUN_FIELDS, type RunField, runJournal, runOutcome, sha256Sync, stateRun, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { FoldInterruptedError } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import { DerivationTable, type DerivationTableOptions } from './derivation-table.js'
import { type Case, caseHiddenName, runScenario, type Scenario, scenarioStore, type ScenarioStore, seedDrive } from './wasi-process-proof-fixture.js'
import { WASI_PROCESS_ZK_COMMAND_SHA256 } from './receipt-verifier-artifact.js'
import { WASI_PROCESS_JET_TRANSLATOR, WASI_PROCESS_REFERENCE_IMAGE_ID } from './wasi-process-proof-artifact.js'
import { lowerWasmExceptions, WASM_EXCEPTION_LOWERING } from './wasm-exception-lowering.js'
import { lowerWasmThreads, WASM_THREADS_LOWERING } from './wasm-threads-lowering.js'
import {
  adoptWasiProcessProof, checkProvedPrograms, putWasiProcessProof, runWasiProcessForProof, showWasiProcessRun, verifyWasiProcessProof, wasiProcessOutput, wasiProcessProofBundle, wasiProcessReads,
  type WasiProcessJetBuild, type WasiProcessProof, type WasiProcessRun,
} from './wasi-process-proof.js'

/**
 * Differential fixtures shared with `proofs/wasi` (the reference engine's test of the same name): each case pins the leaves and
 * the name of the runtime's run and the witness the guest opens. Every proving engine must state the run alike.
 */
const cases = JSON.parse(readFileSync(new URL('../../../proofs/wasi/fixtures/cases.json', import.meta.url), 'utf8')) as Case[]
/** How a run ended. */
const ended = (run: WasiProcessRun) => RUN_ENDS[run.fields.outcome[0]!]
/** The run that would have been, had it other bytes in some fields. */
function restated(run: WasiProcessRun, change: Partial<Record<RunField, Uint8Array>>): WasiProcessRun {
  const fields = { ...run.fields, ...change }, stated = stateRun(run.invocation.salt, fields)
  return { ...run, fields, stated, journal: runJournal(stated.run) }
}
const REFERENCE = { profile: 'risc0-wasi/v1', engine: 'reference', image: WASI_PROCESS_REFERENCE_IMAGE_ID } as const
const scenario = (name: string): Scenario => cases.find(c => c.name === name)!.scenario

function assembled(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

describe('wasi-proc-v3 process proof statements', () => {
  it('covers every outcome and the drive, pipe, spawn and recorded-read profile', () => {
    const of = RUN_FIELDS.indexOf('outcome')
    for (const end of ['exit', 'fuel_exhausted', 'stack_exhausted', 'trapped', 'module_rejected', 'deadlock'] as const) {
      const leaf = bytesToHex(stateRun(PUBLIC_RUN, { outcome: runOutcome(end) }).leaves[of]!)
      expect(cases.filter(c => c.leaves?.[of] === leaf).length, end).toBeGreaterThan(0)
    }
    expect(cases.some(c => c.unprovable !== undefined)).toBe(true)
    const input = (name: string) => cases.find(c => c.name === name)!.input as { drive: { nodes: unknown[] }; executables: unknown[]; answers: unknown[]; users: unknown[] }
    expect(input('drive-write').drive.nodes.length).toBeGreaterThan(0)
    expect(input('pipe').executables).toHaveLength(2)
    expect(input('reads-log-sql-user').answers).toHaveLength(3)
    expect(input('reads-log-sql-user').users).toHaveLength(4)
  })

  for (const c of cases) {
    it(`states the run and its witness as the reference does for ${c.name}`, async () => {
      if (c.unprovable !== undefined) {
        await expect(runScenario(c.scenario)).rejects.toThrow(c.unprovable)
        return
      }
      const result = await runScenario(c.scenario)
      expect(result.stated.leaves.map(bytesToHex)).toEqual(c.leaves)
      expect(bytesToHex(result.journal)).toBe(c.journal)
      expect(caseHiddenName(result)).toBe(c.hidden)
      expect(result.input).toEqual(c.input)
      if (c.output !== undefined) expect(result.output).toMatchObject(c.output)
      // Whoever has the fields has the run's answer: the output that the runtime gave, and what a replica checks the reads against
      expect(wasiProcessOutput(result.fields)).toEqual(result.output)
      expect(wasiProcessReads(result.fields)).toEqual(result.observed)
    }, 60_000)
  }

  it('proves no run over a drive file that is stored by reference', async () => {
    const cat = { ...scenario('drive-cat'), args: ['tool', 'cat', '/mnt/f'] }
    expect(ended(await runScenario({ ...cat, drive: { files: { '/f': 'text' } } }))).toBe('exit')
    await expect(runScenario({ ...cat, drive: { files: {}, refs: { '/f': 'text' } } })).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:file_by_reference')
  })

  it('proves no run over a drive file whose time a program set, nor one with an unknown processes profile', async () => {
    const cat = { ...scenario('drive-cat'), args: ['tool', 'cat', '/mnt/f'] }
    await expect(runScenario({ ...cat, drive: { files: { '/f': 'text' }, mtimeNs: '1765584000000000000' } })).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:drive_entry')
    const st = await scenarioStore(cat)
    const run = (descriptor: typeof st.descriptor) => runWasiProcessForProof({ cas: st.cas, descriptor, inputs: st.inputs, context: st.context, partition: 'public' })
    await expect(run(st.descriptor)).resolves.toBeDefined()
    await expect(run({ ...st.descriptor, processes: 'posix-processes-v1' })).resolves.toBeDefined()
    await expect(run({ ...st.descriptor, processes: 'unsupported-profile' as 'posix-processes-v1' })).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:processes')
  })

  it('names a program that throws or catches by the plain module this runtime makes of it, as the command or as a child', async () => {
    const st = await scenarioStore(scenario('pipe-no-package'))
    const source = new Uint8Array(readFileSync(new URL('./fixtures/cxx-exceptions/main.wasm', import.meta.url)))
    const cxx = casRef((await putBlobDag(st.cas, source, 'public')).hash)
    const lowered = lowerWasmExceptions(source), module = casRef(computeBlobDagHash(lowered))
    // What `WASM_EXCEPTION_LOWERING` makes, to the byte: proofs name it
    expect([WASM_EXCEPTION_LOWERING, module]).toEqual(['chronolog-wasm-exception-lowering/v1', 'cas:sha256-f7be60dc558cf25e4e8307bcb7e3295ed21263bb9ad8ae0fae75027bff407d81'])
    const descriptor = { ...st.descriptor, program: cxx }
    const run = (d: typeof st.descriptor, args: string[]) =>
      runWasiProcessForProof({ cas: st.cas, descriptor: d, inputs: { ...st.inputs, args, stdin: 'abc' }, context: st.context, partition: 'public' })
    const command = await run(descriptor, ['cxx'])
    expect([ended(command), command.module]).toEqual(['exit', module])
    expect(command.input.module).toBe(`base64:${bytesToBase64(lowered)}`)
    expect(command.invocation.executables).toEqual([{ package: cxx, bin: 'cxx', module, lowering: WASM_EXCEPTION_LOWERING, env: {} }])
    const child = await run({ ...st.descriptor, packages: { tool: cxx } }, ['tool', 'pipe', 'x'])
    expect(child.input.executables.find(e => e.package === cxx)?.module).toBe(`base64:${bytesToBase64(lowered)}`)
    expect(child.module).toBe(st.descriptor.program)
    expect(child.invocation.executables.filter(e => e.lowering !== undefined).map(e => e.package)).toEqual([cxx])
  }, 60_000)

  it('names a program with threads by its plain module too, and one that also throws by both lowerings', async () => {
    const st = await scenarioStore(scenario('threads-order')), text = readFileSync(new URL('../../../proofs/wasi/fixtures/threads.wat', import.meta.url), 'utf8')
    const threads = assembled(text), lowered = lowerWasmThreads(threads)
    // What `WASM_THREADS_LOWERING` makes, to the byte: proofs name it
    expect([WASM_THREADS_LOWERING, bytesToBase64(lowered)]).toEqual(['chronolog-wasm-threads-lowering/v1', readFileSync(new URL('../../../proofs/wasi/fixtures/threads.wasm', import.meta.url)).toString('base64')])
    const run = async (bytes: Uint8Array) => {
      const program = casRef((await putBlobDag(st.cas, bytes, 'public')).hash)
      return runWasiProcessForProof({ cas: st.cas, descriptor: { ...st.descriptor, program }, inputs: st.inputs, context: st.context, partition: 'public' })
    }
    const plain = await runScenario(scenario('threads-order')), named = await run(threads)
    // The same module does the same work, whatever the program is called by
    expect([ended(named), named.module]).toEqual([ended(plain), plain.module])
    expect(named.output).toEqual(plain.output)
    expect(named.invocation.executables).toMatchObject([{ module: casRef(computeBlobDagHash(lowered)), lowering: WASM_THREADS_LOWERING }])
    const throwing = assembled(text.replace('(func $done ', '(tag $thrown) (func $caught (try (do (throw $thrown)) (catch $thrown)))\n  (func $done (call $caught) '))
    const both = await run(throwing)
    expect(both.output).toMatchObject({ stdout: ';1 09 10 20 30 02 12 23 07 01 34 01 ', exitCode: 0 })
    expect(both.invocation.executables).toMatchObject([{ lowering: `${WASM_EXCEPTION_LOWERING}+${WASM_THREADS_LOWERING}` }])
  }, 60_000)

  it('proves that a cut-off program is refused, with exceptions or without', async () => {
    const st = await scenarioStore(scenario('pipe-no-package'))
    for (const file of ['./fixtures/cxx-exceptions/main.wasm', '../../../proofs/wasi/fixtures/tool.wasm']) {
      const whole = new Uint8Array(readFileSync(new URL(file, import.meta.url)))
      const run = async (bytes: Uint8Array, args: string[], asChild = false) => {
        const ref = casRef((await putBlobDag(st.cas, bytes, 'public')).hash)
        const descriptor = { ...st.descriptor, ...(asChild ? { packages: { tool: ref } } : { program: ref }) }
        return { ref, ...await runWasiProcessForProof({ cas: st.cas, descriptor, inputs: { ...st.inputs, args, stdin: 'abc' }, context: st.context, partition: 'public' }) }
      }
      // In the header of a section, within its size, and within the code
      for (const length of [9, 40, whole.length >> 1]) {
        const cut = whole.subarray(0, length)
        const root = await run(cut, ['x'])
        expect([ended(root), root.module, root.fuelUsed]).toEqual(['module_rejected', root.ref, 0])
        expect(root.input.module).toBe(`base64:${bytesToBase64(cut)}`)
        // As a child, it is a program that does not start
        const child = await run(cut, ['tool', 'pipe', 'x'], true)
        expect(child.invocation.executables.find(e => e.package === child.ref)).toMatchObject({ module: child.ref })
      }
    }
  }, 60_000)

  it('proves no run of a program whose exceptions cannot be lowered, and proves dynamic linking with byte-identical Rust ZK reference parity', async () => {
    const st = await scenarioStore(scenario('pipe-no-package'))
    const run = async (source: string) => {
      const program = casRef((await putBlobDag(st.cas, wat(source), 'public')).hash)
      return runWasiProcessForProof({ cas: st.cas, descriptor: { ...st.descriptor, program }, inputs: { ...st.inputs, args: ['x'] }, context: st.context, partition: 'public' })
    }
    await expect(run('(module (import "env" "t" (tag $t)) (memory (export "memory") 1) (func (export "_start") (throw $t)))'))
      .rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:exceptions')

    // Build a real LLVM dylink.0 side module (.so) and dynamic main that exercises
    // dlopen -> deduplication -> dlsym -> call_indirect -> dl_param_counts -> dlclose -> dlerror
    // and assert byte-identical journals, outputs, reads, and fuel against `chronolog-wasi-prover run`!
    const sideRaw = assembled(`(module
      (import "env" "memory" (memory 0))
      (import "env" "__indirect_function_table" (table 0 funcref))
      (import "env" "__memory_base" (global $mb i32))
      (import "env" "__table_base" (global $tb i32))
      (import "env" "main_base" (func $main_base (result i32)))
      (data (global.get $mb) "\\07\\00\\00\\00")
      (func (export "__wasm_call_ctors")
        (i32.store (global.get $mb) (i32.add (i32.load (global.get $mb)) (i32.const 1))))
      (func (export "add_and_bump") (param $a i32) (param $b i32) (result i32)
        (i32.add (i32.add (i32.add (local.get $a) (local.get $b)) (call $main_base)) (i32.load (global.get $mb))))
    )`)
    const dylinkName = [...utf8('dylink.0')]
    const dylinkBody = [dylinkName.length, ...dylinkName, 1, 4, 16, 2, 0, 0]
    const sideSo = new Uint8Array([...sideRaw.subarray(0, 8), 0, dylinkBody.length, ...dylinkBody, ...sideRaw.subarray(8)])

    const mainWasm = assembled(`(module
      (import "env" "dlopen" (func $dlopen (param i32 i32) (result i32)))
      (import "env" "dlsym" (func $dlsym (param i32 i32) (result i32)))
      (import "env" "dlclose" (func $dlclose (param i32) (result i32)))
      (import "env" "dlerror" (func $dlerror (result i32)))
      (import "env" "dl_param_counts" (func $dl_param_counts (param i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
      (type $add_ty (func (param i32 i32) (result i32)))
      (memory (export "memory") 1 4)
      (table (export "__indirect_function_table") 1 funcref)
      (global $heap (mut i32) (i32.const 4096))
      (data (i32.const 16) "/mnt/libcalc.so\\00")
      (data (i32.const 64) "add_and_bump\\00")
      (data (i32.const 128) "/mnt/missing.so\\00")
      (func (export "aligned_alloc") (param $align i32) (param $size i32) (result i32)
        (local $ptr i32)
        (local.set $ptr (i32.and (i32.add (global.get $heap) (i32.sub (local.get $align) (i32.const 1))) (i32.xor (i32.sub (local.get $align) (i32.const 1)) (i32.const -1))))
        (global.set $heap (i32.add (local.get $ptr) (local.get $size)))
        (local.get $ptr))
      (func (export "main_base") (result i32) (i32.const 100))
      (func (export "_start")
        (local $h1 i32) (local $h2 i32) (local $slot i32) (local $sum i32) (local $n i32)
        (local.set $h1 (call $dlopen (i32.const 16) (i32.const 258)))
        (local.set $h2 (call $dlopen (i32.const 16) (i32.const 2)))
        (local.set $slot (call $dlsym (local.get $h1) (i32.const 64)))
        (local.set $sum (call_indirect (type $add_ty) (i32.const 19) (i32.const 23) (local.get $slot)))
        (local.set $n (call $dl_param_counts (i32.const 0) (i32.const 4) (i32.const 512)))
        ;; Verify handle dedup, symbol lookup, call_indirect, dl_param_counts, dlclose refcount, and dlerror
        (if (i32.ne (local.get $h1) (i32.const 2)) (then (call $proc_exit (i32.const 10))))
        (if (i32.ne (local.get $h2) (i32.const 2)) (then (call $proc_exit (i32.const 11))))
        (if (i32.ne (local.get $slot) (i32.const 1)) (then (call $proc_exit (i32.const 12))))
        (if (i32.ne (local.get $sum) (i32.const 150)) (then (call $proc_exit (i32.const 13))))
        (if (i32.ne (local.get $n) (i32.const 2)) (then (call $proc_exit (i32.const 14))))
        (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 255)) (then (call $proc_exit (i32.const 15))))
        (if (i32.ne (i32.load8_u (i32.const 513)) (i32.const 2)) (then (call $proc_exit (i32.const 16))))
        (if (i32.ne (call $dlclose (local.get $h1)) (i32.const 0)) (then (call $proc_exit (i32.const 17))))
        (if (i32.ne (call $dlclose (local.get $h2)) (i32.const 0)) (then (call $proc_exit (i32.const 18))))
        (if (i32.ne (call $dlclose (local.get $h1)) (i32.const 1)) (then (call $proc_exit (i32.const 19))))
        (if (i32.eqz (call $dlerror)) (then (call $proc_exit (i32.const 20))))
        (if (i32.ne (call $dlerror) (i32.const 0)) (then (call $proc_exit (i32.const 21))))
        (if (i32.ne (call $dlopen (i32.const 128) (i32.const 2)) (i32.const 0)) (then (call $proc_exit (i32.const 22))))
        (if (i32.eqz (call $dlerror)) (then (call $proc_exit (i32.const 23))))
        (i32.store (i32.const 600) (i32.const 0x4b4f6c64)) ;; "dlOK"
        (i32.store8 (i32.const 604) (i32.const 10))
        (i32.store (i32.const 608) (i32.const 600))
        (i32.store (i32.const 612) (i32.const 5))
        (drop (call $fd_write (i32.const 1) (i32.const 608) (i32.const 1) (i32.const 616)))
        (call $proc_exit (i32.const 0)))
    )`)

    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const treeRoot = await seedDrive(cas, { files: { '/libcalc.so': sideSo } })
    const program = casRef((await putBlobDag(cas, mainWasm, 'public')).hash)
    const dynRun = await runWasiProcessForProof({
      cas,
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 20_000_000, maxMemoryBytes: 16 * 1024 * 1024 },
      inputs: { args: ['dyn-parity'], cwd: '/mnt', timeMs: 1_765_584_000_000, intentId: '0'.repeat(64) },
      context: { drive: { treeRoot } },
      partition: 'public',
    })
    expect(ended(dynRun)).toBe('exit')
    expect(dynRun.output).toMatchObject({ exitCode: 0, stdout: 'dlOK\n' })
    expect(Object.keys(dynRun.observed.entries)).toContain('/libcalc.so')
    expect(Object.keys(dynRun.observed.entries)).toContain('/missing.so')

    // Differential parity against native Rust ZK prover (`chronolog-wasi-prover run`)!
    const proverCandidates = [
      new URL('../../../proofs/wasi/target/debug/chronolog-wasi-prover', import.meta.url).pathname,
      new URL('../../../proofs/wasi/target/release/chronolog-wasi-prover', import.meta.url).pathname,
    ]
    // The one that was built last: an older one goes by older rules
    const proverBin = proverCandidates.filter(p => existsSync(p)).sort((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs)[0]
    if (proverBin !== undefined) {
      const dir = ownedTempDir('chronolog-dylink-')
      try {
        const reqPath = join(dir, 'request.json')
        writeFileSync(reqPath, JSON.stringify(dynRun.input))
        const rustJournal = execFileSync(proverBin, ['run', reqPath], { encoding: 'utf8' }).trim()
        expect(rustJournal).toBe(bytesToHex(dynRun.journal))
      } finally {
        rmSync(dir, { recursive: true, force: true })
      }
    }
  })

  it('charges the exact fuel the runtime meter consumed, across query restarts', async () => {
    for (const name of ['filter-count', 'reads-log-sql-user', 'pipe']) {
      const s = scenario(name)
      const full = await runScenario(s)
      expect(ended(full)).toBe('exit')
      const used = full.fuelUsed
      // One unit less than the run needs is exhausted at the limit; the exact amount still exits.
      const exact = await runScenario({ ...s, maxFuel: used })
      expect([ended(exact), exact.fuelUsed]).toEqual(['exit', used])
      const short = await runScenario({ ...s, maxFuel: used - 1 })
      expect([ended(short), short.fuelUsed]).toEqual(['fuel_exhausted', used - 1])
    }
  }, 120_000)

  it('commits drive metadata, listings and delete lookups in the read set', async () => {
    const base = scenario('drive-ls-stat')
    const run = await runScenario(base)
    // A changed mtime is a changed read: the run is another one although the bytes are equal.
    const touched = await runScenario({ ...base, drive: { ...base.drive!, updatedAtMs: base.drive!.updatedAtMs! + 1 } })
    expect(touched.fields.reads).not.toEqual(run.fields.reads)
    // Listings record their children, so an added sibling is a changed read.
    const sibling = await runScenario({ ...base, drive: { ...base.drive!, files: { ...base.drive!.files, '/notes/z.txt': 'z' } } })
    expect(sibling.fields.reads).not.toEqual(run.fields.reads)
    expect(Object.keys(run.observed.entries)).toEqual(expect.arrayContaining(['/notes/a.txt', '/notes/b.txt', '/other.txt']))
    // A listing shows each child's kind and inode, so every listed child is a recorded entry,
    // also when the run stops (here: out of fuel) before it stats any of them.
    for (const name of ['drive-ls-stat', 'drive-fuel']) {
      const { input } = await runScenario(scenario(name))
      const listed = Object.entries(input.drive.dirs).flatMap(([dir, names]) => names.map(n => `${dir === '/' ? '' : dir}/${n}`))
      expect(listed.length).toBeGreaterThan(0)
      expect(Object.keys(input.drive.entries)).toEqual(expect.arrayContaining(listed))
    }
    // Deleting a committed file reads it: the delete commits only against that version.
    const write = await runScenario(scenario('drive-write'))
    expect(write.observed.entries['/other.txt']).toBeTypeOf('string')
  }, 60_000)

  it('binds a certificate to its run, its place, what is expected of it and a trusted image, before it checks the receipt', async () => {
    const run = await runScenario(scenario('spawn-json')), cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), receipt = new Uint8Array([1, 0, 0, 0])
    const proof = await putWasiProcessProof(cas, { ...REFERENCE, receipt, run })
    const reject = (p: WasiProcessProof, options: Parameters<typeof verifyWasiProcessProof>[2], code: string) => expect(verifyWasiProcessProof(cas, p, options)).rejects.toThrow(code)
    // All of it holds but the receipt; the input too, which the certificate doesn't show
    await reject(proof, {}, 'WASI_PROCESS_PROOF_INVALID')
    await reject(proof, { expect: run.fields }, 'WASI_PROCESS_PROOF_INVALID')
    for (const field of RUN_FIELDS.filter(f => f !== 'place')) await reject(proof, { expect: { [field]: utf8('other') } }, 'WASI_PROCESS_RUN_MISMATCH')
    await reject(proof, { place: utf8('there') }, 'WASI_PROCESS_PLACE_MISMATCH')
    const there = await putWasiProcessProof(cas, { ...REFERENCE, receipt, run: restated(run, { place: utf8('there') }) })
    await reject(there, {}, 'WASI_PROCESS_PLACE_MISMATCH')
    await reject(there, { place: utf8('there') }, 'WASI_PROCESS_PROOF_INVALID')
    // A field in it that isn't the run's, and a journal of another run
    const shown = showWasiProcessRun(run)
    const forged = casRef((await putBlobDag(cas, shown.with(-1, shown.at(-1)! ^ 1), 'public')).hash)
    await reject({ ...proof, runRef: forged }, {}, 'WASI_PROCESS_RUN_INVALID')
    await expect(putWasiProcessProof(cas, { ...REFERENCE, receipt, run: { ...run, journal: run.journal.with(0, run.journal[0]! ^ 1) } })).rejects.toThrow('WASI_PROCESS_RUN_INVALID')
    // By another image than the pinned one, by one that nobody here trusts, or one that is another program's
    await reject({ ...proof, proof: { ...proof.proof, image: '11'.repeat(32) } }, {}, 'WASI_PROCESS_IMAGE_MISMATCH')
    await reject({ ...proof, by: '11'.repeat(32) }, {}, 'WASI_PROCESS_REFERENCE_MISMATCH')
    await reject({ ...proof, proof: { ...proof.proof, verifierRef: `cas:sha256-${'0'.repeat(64)}` } }, {}, 'WASI_PROCESS_PROOF_FORMAT')
    const jet: WasiProcessJetBuild = { format: 'chronolog-wasi-jet-build/v2', modules: [run.module], maxMemoryBytes: run.invocation.maxMemoryBytes, translator: WASI_PROCESS_JET_TRANSLATOR, imageId: '22'.repeat(32) }
    const by = (o: Partial<WasiProcessJetBuild>): WasiProcessProof => ({ ...proof, proof: { profile: 'risc0-wasi/v1', engine: 'jet', image: jet.imageId, jet: { ...jet, ...o }, verifierRef: proof.proof.verifierRef, receiptRef: proof.proof.receiptRef } })
    const trusted = { trustedJetImages: new Set([jet.imageId]) }
    await reject(by({}), {}, 'WASI_PROCESS_JET_UNTRUSTED')
    await reject(by({}), trusted, 'WASI_PROCESS_PROOF_INVALID')
    for (const other of [{ translator: 'sha256:other' }, { imageId: '33'.repeat(32) }, { modules: [`cas:sha256-${'0'.repeat(64)}`] }, { maxMemoryBytes: jet.maxMemoryBytes + 65536 }]) await reject(by(other), trusted, 'WASI_PROCESS_JET_MISMATCH')
  }, 60_000)
})

/** A certificate for a scenario's run, in the scenario's own store (receipt bytes supplied). */
async function certify(st: ScenarioStore, receipt: Uint8Array, as = (run: WasiProcessRun) => run): Promise<WasiProcessProof> {
  const run = await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public', queryTopic: st.queryTopic })
  return putWasiProcessProof(st.cas, { ...REFERENCE, receipt, run: as(run) })
}

function table(st: ScenarioStore, proofs: readonly WasiProcessProof[], options: Partial<DerivationTableOptions> = {}) {
  const rejected: string[] = []
  const t = new DerivationTable({
    cas: st.cas, sandbox: { invoke: () => Promise.reject(new Error('no reducer sandbox')) }, allowed: new Set([st.fn]),
    policy: { mode: 'execute' }, proofs: () => proofs, onProofRejected: (_drv, error) => { rejected.push((error as Error).message) },
    ...options,
  })
  return { t, rejected }
}

describe('process proofs as derivation answers', () => {
  it('runs instead when a proof does not bind or verify, and a claims-only replica waits', async () => {
    const st = await scenarioStore(scenario('drive-cat'))
    const request = { fn: st.fn, inputs: st.inputs, context: st.context }
    const unverified = await certify(st, new Uint8Array([1, 0, 0, 0]))
    const other = await certify(await scenarioStore(scenario('drive-ls-stat'), st.cas), new Uint8Array([1, 0, 0, 0]))
    const forged = await certify(st, new Uint8Array([1, 0, 0, 0]), run => restated(run, { environment: run.fields.environment.with(-1, 0x21) }))
    const { t, rejected } = table(st, [other, forged, unverified])
    await t.resolve(request)
    expect(t.known(request)).toMatchObject({ basis: 'executed' })
    // Another drive program, another environment, a receipt that proves nothing: none is taken.
    expect(rejected).toEqual(['WASI_PROCESS_INVOCATION_MISMATCH', 'WASI_PROCESS_INVOCATION_MISMATCH', 'WASI_PROCESS_PROOF_INVALID'])
    const executed = t.known(request)!
    const waiting = table(st, [unverified], { policy: { mode: 'claims-only', trustedSigners: new Set(), threshold: 1 } })
    await expect(waiting.t.resolve(request)).rejects.toThrow(FoldInterruptedError)
    expect(executed.output).toMatchObject({ exitCode: 0, stdout: 'alpha\nbeta\n' })
  }, 60_000)
})

/**
 * A real receipt (`proofs/wasi/fixtures/proofs/pipeline`, proved by the pinned reference image):
 * the `pipeline` case reads a drive file, pipes it through a `/pkg` child and writes a drive file.
 */
const proved = new URL('../../../proofs/wasi/fixtures/proofs/pipeline/', import.meta.url)
const read = (name: string) => new Uint8Array(readFileSync(new URL(name, proved)))

describe('a proof of a program that throws or catches', () => {
  it('stands for the program only with the module this runtime makes of it', async () => {
    const st = await scenarioStore(scenario('pipe-no-package'))
    const source = new Uint8Array(readFileSync(new URL('./fixtures/cxx-exceptions/main.wasm', import.meta.url)))
    const cxx = casRef((await putBlobDag(st.cas, source, 'public')).hash)
    const lowered = lowerWasmExceptions(source), descriptor = { ...st.descriptor, program: cxx }
    const inputs = { ...st.inputs, args: ['cxx'], stdin: 'abc' }
    const run = (program: string) => runWasiProcessForProof({ cas: st.cas, descriptor: { ...descriptor, program }, inputs, context: st.context, partition: 'public' })
    const command = await run(cxx), named = command.invocation.executables
    const adopt = async (of: WasiProcessRun) => adoptWasiProcessProof(st.cas, 'public', descriptor, inputs, await putWasiProcessProof(st.cas, { ...REFERENCE, receipt: new Uint8Array([1]), run: of }))
    // Bound to the run: the receipt, which is none, is refused before any program is loaded
    const get = vi.spyOn(st.cas, 'get')
    await expect(adopt(command)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    // Nor does a run stand in for the program that took other proofs: nothing shows that these are what the program had in its hands
    await expect(adopt(restated(command, { given: new Uint8Array(64).fill(7) }))).rejects.toThrow('WASI_PROCESS_TAKES_PROOFS')
    expect(get.mock.calls.map(([hash]) => casRef(hash))).not.toContain(cxx)
    const check = (executables: typeof named) => checkProvedPrograms(st.cas, 'public', executables)
    await expect(check(named)).resolves.toBeUndefined()
    expect(get.mock.calls.map(([hash]) => casRef(hash))).toContain(cxx)
    get.mockRestore()
    // A run of another module, given as what the lowering made: one text of the program is changed
    const at = Buffer.from(lowered).indexOf('caught:'), other = lowered.slice()
    other.set(utf8('CAUGHT:'), at)
    const otherRef = casRef((await putBlobDag(st.cas, other, 'public')).hash)
    const forged = await run(otherRef)
    expect(forged.output).toMatchObject({ exitCode: 0, stdout: expect.stringContaining('CAUGHT:') as string })
    await expect(check(named.map(e => ({ ...e, module: otherRef })))).rejects.toThrow('WASI_PROCESS_EXECUTABLE_MISMATCH')
    // The program said to be proved as it is: only the bytes show that it throws and catches
    await expect(check(named.map(({ lowering: _, ...e }) => ({ ...e, module: cxx })))).rejects.toThrow('WASI_PROCESS_EXECUTABLE_MISMATCH')
  }, 60_000)
})

it('a run whose directory could not move, for there was no drive, says nothing of one where there is a drive, nor the other way round', async () => {
  const [moved, kept] = await Promise.all(['own-dir-moved', 'own-dir-kept'].map(async name => {
    const st = await scenarioStore(scenario(name))
    const run = await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public' })
    return { st, reads: wasiProcessReads(run.fields) as unknown as JsonValue, output: run.output }
  })) as [{ st: ScenarioStore; reads: JsonValue; output: JsonValue }, { st: ScenarioStore; reads: JsonValue; output: JsonValue }]
  expect(moved.output).not.toEqual(kept.output)
  const holds = ({ st }: typeof moved, reads: JsonValue) => validateWasiProcV3Reads(st.cas, 'public', st.context, reads)
  expect(await Promise.all([holds(moved, moved.reads), holds(kept, kept.reads)])).toEqual([true, true])
  expect(await Promise.all([holds(moved, kept.reads), holds(kept, moved.reads)])).toEqual([false, false])
})

/** `of`: the folder that holds the case's receipt. */
async function provedCertificate(st: ScenarioStore, receipt = read('receipt.bin'), of = '.'): Promise<WasiProcessProof> {
  const run = await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public' })
  expect(bytesToHex(read(`${of}/journal.bin`))).toBe(bytesToHex(run.journal))
  return putWasiProcessProof(st.cas, { ...REFERENCE, receipt, run })
}

describe('a proved drive, pipe and child-process run', () => {
  it.todo('is not adopted, though its receipt holds, by a device that cannot load the program [receipt proofs/pipeline]', async () => {
    const st = await scenarioStore(scenario('pipeline')), proof = await provedCertificate(st)
    const adopt = () => adoptWasiProcessProof(st.cas, 'public', st.descriptor, st.inputs, proof)
    await expect(adopt()).resolves.toMatchObject({ output: { exitCode: 0 } })
    const program = resolveExecutableIdentity(st.cas, st.descriptor.program, 'public', undefined).wasmHash, get = st.cas.get.bind(st.cas)
    const without = vi.spyOn(st.cas, 'get').mockImplementation((hash, ...rest) => hash === program ? Promise.resolve(null) : get(hash, ...rest))
    await expect(adopt()).rejects.toThrow('WASI_PROCESS_PROGRAM_MISSING')
    without.mockRestore()
  })

  it.todo('verifies with the pinned verifier and rejects a changed receipt [receipt proofs/pipeline]', async () => {
    const st = await scenarioStore(scenario('pipeline'))
    const proof = await provedCertificate(st)
    const verdict = await verifyWasiProcessProof(st.cas, proof)
    // The caller's fuel limits it
    await expect(verifyWasiProcessProof(st.cas, proof, { fuel: new FuelMeter(20_000) })).rejects.toThrow(/fuel/iu)
    expect(bytesToHex(verdict.run.run)).toBe(cases.find(c => c.name === 'pipeline')!.journal)
    expect(wasiProcessOutput(verdict.open)).toMatchObject({ exitCode: 0, stdout: 'ALPHA\nBETA GAMMA\nchild status 0\n', commands: [{ command: 'writeFile', arguments: { path: '/notes/log.txt' } }] })
    const receipt = read('receipt.bin')
    receipt[receipt.length - 9]! ^= 1
    await expect(verifyWasiProcessProof(st.cas, await provedCertificate(st, receipt))).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
  }, 120_000)

  /** `notes-jet`: a genuine receipt of what the pinned guest would say too, by a guest that is not the pinned one. */
  it('is refused when another guest than the pinned one proved it, whichever image it names', async () => {
    const st = await scenarioStore(scenario('notes'))
    const proof = await provedCertificate(st, read('../notes-jet/receipt.bin'), '../notes-jet')
    const { image, jet } = JSON.parse(new TextDecoder().decode(read('../notes-jet/proof.json'))) as { image: string; jet: WasiProcessJetBuild }
    const own = { ...proof, proof: { ...proof.proof, image } }
    await expect(verifyWasiProcessProof(st.cas, proof)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    await expect(verifyWasiProcessProof(st.cas, own)).rejects.toThrow('WASI_PROCESS_IMAGE_MISMATCH')
    // Only the image is at fault: a replica that trusts that image by name accepts the receipt
    const { verifierRef, receiptRef } = proof.proof, named: WasiProcessProof = { ...proof, proof: { profile: 'risc0-wasi/v1', engine: 'jet', image, jet, verifierRef, receiptRef } }
    const { run } = await verifyWasiProcessProof(st.cas, named, { trustedJetImages: new Set([image]) })
    expect(bytesToHex(run.run)).toBe(cases.find(c => c.name === 'notes')!.journal)
    // A replica that is offered it runs the step itself
    const request = { fn: st.fn, inputs: st.inputs, context: st.context }
    const replica = table(st, [proof])
    await replica.t.resolve(request)
    expect(replica.rejected).toEqual(['WASI_PROCESS_PROOF_INVALID'])
    expect(replica.t.known(request)?.basis).toBe('executed')
  }, 120_000)

  it.todo('is adopted as a derivation answer while its reads hold, and run again when they do not [receipt proofs/pipeline]', async () => {
    const s = scenario('pipeline')
    const st = await scenarioStore(s)
    const proof = await provedCertificate(st)
    const request = { fn: st.fn, inputs: st.inputs, context: st.context }
    const claimsOnly = { policy: { mode: 'claims-only' as const, trustedSigners: new Set<string>(), threshold: 1 } }
    const held = [proof]
    const proven = table(st, held, claimsOnly)
    await proven.t.resolve(request)
    expect(proven.rejected).toEqual([])
    const answer = proven.t.known(request)!
    expect(answer.basis).toBe('proven')
    // Its badge names the receipt, and checking it again on demand adopts it again
    expect(proven.t.step(answer.keys.execKey)).toEqual({ drvHash: answer.keys.drvHash, basis: 'proven', claimers: [], proofRef: proof.proof.receiptRef })
    expect(await proven.t.recheckProofs()).toEqual({ checked: 1, failed: 0 })
    expect(proven.t.known(request)).toBe(answer)
    // A proof no longer to be had fails the check: the answer is dropped, to be answered another way
    held.length = 0
    expect(await proven.t.recheckProofs()).toEqual({ checked: 1, failed: 1 })
    expect(proven.t.known(request)).toBeUndefined()
    // The same answer, output and read-set roots as running it.
    const executed = table(st, [])
    await executed.t.resolve(request)
    expect(answer).toMatchObject({ outputRoot: executed.t.known(request)!.outputRoot, readsRoot: executed.t.known(request)!.readsRoot })
    // An unread file changed: the proof still holds. The input changed: it no longer does.
    for (const [file, holds] of [['/notes/b.txt', true], ['/notes/a.txt', false]] as const) {
      const changed = await scenarioStore({ ...s, drive: { ...s.drive!, files: { ...s.drive!.files, [file]: 'changed\n' } } }, st.cas)
      const other = { fn: st.fn, inputs: st.inputs, context: changed.context }
      const replica = table(st, [proof], claimsOnly)
      if (holds) {
        await replica.t.resolve(other)
        expect(replica.t.known(other)).toMatchObject({ basis: 'proven', outputRoot: answer.outputRoot })
      } else {
        await expect(replica.t.resolve(other)).rejects.toThrow(FoldInterruptedError)
        expect(replica.rejected).toEqual(['WASI_PROCESS_READS_STALE'])
      }
    }
  }, 120_000)

  it('names a program\'s module hash from its package node alone, and reads at most a raw module\'s first chunk', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    // The package names a module this replica does not hold
    const absent = 'ab'.repeat(32)
    const pkg = await putPackageDag(cas, { runtime: 'wasi-proc-v3', fileRefs: { 'bin/tool.wasm': casRef(absent) }, tool: { bin: { tool: 'bin/tool.wasm' }, env: { MODE: 'x' } } }, 'public')
    expect(() => resolveExecutableIdentity(cas, pkg.ref, 'public', 'tool')).not.toThrow()
    expect(resolveExecutableIdentity(cas, pkg.ref, 'public', 'tool')).toEqual({ wasmHash: absent, toolEnv: { MODE: 'x' } })
    expect(() => resolveExecutableWasm(cas, pkg.ref, 'public', 'tool')).toThrow()
    // A raw module of three chunks with only its root and first chunk here
    const wasm = new Uint8Array(3 * CAS_BLOB_CHUNK_BYTES)
    wasm.set([0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0])
    const blob = await putBlobDag(cas, wasm, 'public')
    const root = (await cas.get(blob.hash, 'public'))!
    const partial = new ContentAddressedStore({ store: new MemoryBytesStore() })
    partial.putSync(root.bytes, root.links, 'public')
    const first = (await cas.get(root.links[0]!, 'public'))!
    partial.putSync(first.bytes, first.links, 'public')
    expect(resolveExecutableIdentity(partial, casRef(blob.hash), 'public')).toEqual({ wasmHash: blob.hash })
    expect(() => resolveExecutableWasm(partial, casRef(blob.hash), 'public')).toThrow()
    // Not Wasm: refused, as running it would refuse it
    const text = await putBlobDag(cas, utf8('not wasm'), 'public')
    expect(() => resolveExecutableIdentity(cas, casRef(text.hash), 'public')).toThrow('PKG_NODE_INVALID')
  })

  it.todo('answers a derivation that verifies a proof in-process with the same verdict on every replica [receipt proofs/pipeline]', async () => {
    const st = await scenarioStore(scenario('pipeline'))
    const bundle = JSON.stringify(await wasiProcessProofBundle(st.cas, await provedCertificate(st)))
    const zk = new Uint8Array(readFileSync(new URL('../assets/wasi-process-zk.wasm', import.meta.url)))
    // Each replica has its own store holding the `zk` command and its descriptor.
    const replica = async () => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const program = casRef((await putBlobDag(cas, zk, 'public')).hash)
      const fn = await putWasiProcV3Descriptor(cas, {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 500_000_000,
      }, 'public')
      const t = new DerivationTable({
        cas, sandbox: { invoke: () => Promise.reject(new Error('no reducer sandbox')) }, allowed: new Set([fn]), policy: { mode: 'execute' },
      })
      // The bundle is a drive file, as a shell user keeps it (too large for a request's inputs).
      const context = { drive: { format: 'chronolog-vfs/v2', treeRoot: await seedDrive(cas, { files: { '/proof.json': bundle } }) } }
      const request = { fn, inputs: { args: ['zk', 'verify', '/mnt/proof.json', '--print'] }, context }
      return { t, request }
    }
    const answers = []
    for (const r of [await replica(), await replica()]) {
      const outcome = await r.t.resolve(r.request).then(() => 'answered', (err: unknown) => String(err))
      expect(outcome, 'any replica answers, without an option').toBe('answered')
      answers.push(r.t.known(r.request)!)
    }
    expect(answers[0]!.basis).toBe('executed')
    expect(answers[0]!.output).toMatchObject({ exitCode: 0 })
    const stdout = (answers[0]!.output as { stdout: string }).stdout
    expect(stdout).toContain(`verified ${cases.find(c => c.name === 'pipeline')!.journal!}\n`)
    expect(stdout).toContain('ALPHA\nBETA GAMMA\nchild status 0\n')
    expect(answers[1]).toMatchObject({ outputRoot: answers[0]!.outputRoot, readsRoot: answers[0]!.readsRoot })
  }, 300_000)

  it.todo('verifies inside a process within the default fuel through chronolog_proc.zk_verify [receipt proofs/pipeline]', async () => {
    const st = await scenarioStore(scenario('pipeline'))
    const bundle = JSON.stringify(await wasiProcessProofBundle(st.cas, await provedCertificate(st)))
    const zk = new Uint8Array(readFileSync(new URL('../assets/wasi-process-zk.wasm', import.meta.url)))
    expect(bytesToHex(sha256Sync(zk))).toBe(WASI_PROCESS_ZK_COMMAND_SHA256)
    const program = casRef((await putBlobDag(st.cas, zk, 'public')).hash)
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 500_000_000 } as const
    const zkRun = (args: string[]) => executeWasiProcV3({
      cas: st.cas, descriptor, inputs: { args: ['zk', 'verify', '-', ...args], stdin: bundle }, context: {}, partition: 'public',
    })
    const verification = zkRun(['--print'])
    await expect(verification).resolves.toMatchObject({ output: { exitCode: 0 } })
    const native = await verification
    const out = native.output as { exitCode: number; stdout: string }
    expect(out.exitCode).toBe(0)
    expect(out.stdout).toContain(`verified ${cases.find(c => c.name === 'pipeline')!.journal!}\n`)
    expect(out.stdout).toContain('ALPHA\nBETA GAMMA\n')
    // About 70 M in all (the fixed 20 M charge, the rest decoding and hashing the bundle).
    const lean = await executeWasiProcV3({
      cas: st.cas, descriptor: { ...descriptor, maxFuel: 100_000_000 }, inputs: { args: ['zk', 'verify', '-'], stdin: bundle }, context: {}, partition: 'public',
    })
    expect(lean.output).toMatchObject({ exitCode: 0 })
    // A changed receipt is a deterministic "no", not a fault.
    const receipt = read('receipt.bin')
    receipt[receipt.length - 9]! ^= 1
    const forged = JSON.stringify(await wasiProcessProofBundle(st.cas, await provedCertificate(st, receipt)))
    const rejected = await executeWasiProcV3({
      cas: st.cas, descriptor, inputs: { args: ['zk', 'verify', '-'], stdin: forged }, context: {}, partition: 'public',
    })
    expect(rejected.output).toMatchObject({ exitCode: 1, stderr: 'zk: receipt does not verify\n' })
    // A program that hands over a receipt and a journal it holds, and exits with the answer plus 10
    const data = (bytes: Uint8Array) => [...bytes].map(b => `\\${b.toString(16).padStart(2, '0')}`).join('')
    const answer = async (receipt: Uint8Array, journal: Uint8Array) => {
      const at = Math.ceil(receipt.length / 8) * 8
      const module = casRef((await putBlobDag(st.cas, wat(`(module
        (import "chronolog_proc" "zk_verify" (func $verify (param i32 i32 i32 i32 i32) (result i32)))
        (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
        (memory (export "memory") 32)
        (data (i32.const 0) "${data(receipt)}") (data (i32.const ${at}) "${data(journal)}")
        (func (export "_start") (call $exit (i32.add (i32.const 10)
          (call $verify (i32.const 0) (i32.const ${receipt.length}) (i32.const ${at}) (i32.const ${journal.length}) (i32.const 0))))))`), 'public')).hash)
      const run = await executeWasiProcV3({ cas: st.cas, descriptor: { ...descriptor, program: module }, inputs: { args: ['v'] }, context: {}, partition: 'public' })
      return (run.output as { exitCode: number }).exitCode - 10
    }
    expect(await answer(read('receipt.bin'), read('journal.bin'))).toBe(1)
    // Neither another run's name nor a text is what this receipt shows
    for (const other of [read('journal.bin').with(0, read('journal.bin')[0]! ^ 1), utf8('{"format":"chronolog-page-auth/v2",}')]) expect(await answer(read('receipt.bin'), other)).toBe(0)
    // One call costs the fixed charge (fuel, not a usage counter): a module that only calls it
    // (with a 1-byte "receipt", invalid) needs just over ZK_VERIFY_FUEL.
    const caller = casRef((await putBlobDag(st.cas, new Uint8Array(readFileSync(new URL('../../../proofs/wasi/fixtures/wat/verify.wasm', import.meta.url))), 'public')).hash)
    const call = (maxFuel: number) => executeWasiProcV3({
      cas: st.cas, descriptor: { ...descriptor, program: caller, maxFuel }, inputs: { args: ['verify'] }, context: {}, partition: 'public',
    })
    expect((await call(ZK_VERIFY_FUEL)).output).toEqual({ rejected: 'wasi:fuel_exhausted' })
    expect((await call(ZK_VERIFY_FUEL + 1000)).output).toMatchObject({ exitCode: 0 })
    // Interpreting the verifier in the process exceeds the default budget.
    expect((await zkRun(['--portable'])).output).toEqual({ rejected: 'wasi:fuel_exhausted' })
  }, 300_000)
})

/**
 * A jet receipt (`proofs/wasi/fixtures/proofs/notes-jet`): the single-module `notes` case (drive
 * read and write) proved on the jet built from `notes.wasm`, which states the run as the reference does.
 */
describe('a proved run on a jet', () => {
  const jetDir = new URL('../../../proofs/wasi/fixtures/proofs/notes-jet/', import.meta.url)
  const jetFile = (name: string) => new Uint8Array(readFileSync(new URL(name, jetDir)))
  const built = JSON.parse(new TextDecoder().decode(jetFile('proof.json'))) as { image: string; jet: WasiProcessJetBuild }

  async function jetCertificate(st: ScenarioStore): Promise<WasiProcessProof> {
    const run = await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public' })
    expect(bytesToHex(jetFile('journal.bin'))).toBe(bytesToHex(run.journal))
    return putWasiProcessProof(st.cas, { profile: 'risc0-wasi/v1', engine: 'jet', image: built.image, jet: built.jet, receipt: jetFile('receipt.bin'), run })
  }

  it('verifies only for a trusted jet build that names the module, and is adopted like a reference proof', async () => {
    const st = await scenarioStore(scenario('notes'))
    const proof = await jetCertificate(st)
    expect(built.jet).toMatchObject({ translator: WASI_PROCESS_JET_TRANSLATOR, maxMemoryBytes: 1048576, imageId: built.image })
    await expect(verifyWasiProcessProof(st.cas, proof)).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    const trustedJetImages = new Set([built.image])
    const verdict = await verifyWasiProcessProof(st.cas, proof, { trustedJetImages })
    expect(wasiProcessOutput(verdict.open)).toMatchObject({ exitCode: 0, stdout: 'ALPHA\nBETA GAMMA\nnotes: 017 bytes\n' })
    // The jet image does not verify as the reference, and a record naming another module is refused.
    const asReference: WasiProcessProof = { ...proof, proof: { ...REFERENCE, verifierRef: proof.proof.verifierRef, receiptRef: proof.proof.receiptRef } }
    await expect(verifyWasiProcessProof(st.cas, asReference)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    const modules = [`cas:sha256-${'0'.repeat(64)}`], other = { ...proof, proof: { ...proof.proof, jet: { ...built.jet, modules } } } as WasiProcessProof
    await expect(verifyWasiProcessProof(st.cas, other, { trustedJetImages })).rejects.toThrow('WASI_PROCESS_JET_MISMATCH')
    const request = { fn: st.fn, inputs: st.inputs, context: st.context }
    const replica = table(st, [proof], { policy: { mode: 'claims-only', trustedSigners: new Set<string>(), threshold: 1 }, processProofs: { trustedJetImages } })
    await replica.t.resolve(request)
    expect(replica.rejected).toEqual([])
    expect(replica.t.known(request)?.basis).toBe('proven')
  }, 120_000)
})

/**
 * A by-reference directory move, proved (`proofs/wasi/fixtures/proofs/drive-mv-dir-jet`): the
 * `drive-mv-dir` case (`mv /mnt/notes /mnt/archive`, then `cat /mnt/archive/b.txt`) on the jet
 * built from `tool.wasm`. The run is stated as the runtime does, and its output stages the one `move` the
 * one-shot run stages, not a copy of the files.
 */
describe('a proved by-reference directory move', () => {
  const dir = new URL('../../../proofs/wasi/fixtures/proofs/drive-mv-dir-jet/', import.meta.url)
  const file = (name: string) => new Uint8Array(readFileSync(new URL(name, dir)))
  const built = JSON.parse(new TextDecoder().decode(file('proof.json'))) as { image: string; jet: WasiProcessJetBuild }

  async function certificate(st: ScenarioStore, receipt = file('receipt.bin')): Promise<WasiProcessProof> {
    const run = await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public' })
    expect(bytesToHex(file('journal.bin'))).toBe(bytesToHex(run.journal))
    return putWasiProcessProof(st.cas, { profile: 'risc0-wasi/v1', engine: 'jet', image: built.image, jet: built.jet, receipt, run })
  }

  it('verifies on its trusted jet and proves the move staged by reference; untrusted or changed, it is refused', async () => {
    const st = await scenarioStore(scenario('drive-mv-dir'))
    const proof = await certificate(st)
    expect(built.jet).toMatchObject({ translator: WASI_PROCESS_JET_TRANSLATOR, maxMemoryBytes: 16777216, imageId: built.image })
    const trustedJetImages = new Set([built.image])
    const verdict = await verifyWasiProcessProof(st.cas, proof, { trustedJetImages })
    const output = wasiProcessOutput(verdict.open)
    expect(bytesToHex(verdict.run.run)).toBe(cases.find(c => c.name === 'drive-mv-dir')!.journal)
    expect(output).toMatchObject({ exitCode: 0, stdout: 'beta\n', commands: [{ command: 'move', arguments: { from: '/notes', to: '/archive' } }] })
    expect((output as { commands: unknown[] }).commands).toHaveLength(1)
    await expect(verifyWasiProcessProof(st.cas, proof)).rejects.toThrow('WASI_PROCESS_JET_UNTRUSTED')
    const receipt = file('receipt.bin')
    receipt[receipt.length - 9]! ^= 1
    await expect(verifyWasiProcessProof(st.cas, await certificate(st, receipt), { trustedJetImages })).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
  }, 120_000)
})
