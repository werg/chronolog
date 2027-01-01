import { readFileSync } from 'node:fs'
import { wat } from './wasi-proc-v3-test-fixture.js'
import { resolveExecutableIdentity, resolveExecutableWasm, validateWasiProcV3Reads, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { CAS_BLOB_CHUNK_BYTES, casRef, computeBlobDagHash, putBlobDag, putPackageDag } from '@chronolog/records'
import binaryen from 'binaryen'
import { describe, expect, it, vi } from 'vitest'
import { bytesToBase64, bytesToHex, PUBLIC_RUN, RUN_ENDS, RUN_FIELDS, runOutcome, SLICE_ENDS, sliceOutcome, stateRun, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { FoldInterruptedError } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import { DerivationTable, type DerivationTableOptions } from './derivation-table.js'
import { type Case, caseHiddenName, restated, runScenario, type Scenario, scenarioStore, type ScenarioStore, seedDrive } from './wasi-process-proof-fixture.js'
import { lowerWasmExceptions, WASM_EXCEPTION_LOWERING } from './wasm-exception-lowering.js'
import { lowerWasmThreads, WASM_THREADS_LOWERING } from './wasm-threads-lowering.js'
import {
  adoptWasiProcessProof, checkProvedPrograms, putWasiProcessProof, runWasiProcessForProof, showWasiProcessRun, verifyWasiProcessProof, wasiProcessOutput, wasiProcessReads,
  verifyHandedWasiProcessProofSync, wasiProcessProofBundle, type WasiProcessProof, type WasiProcessRun,
} from './wasi-process-proof.js'
import type { ProcessProofVerifier } from './process-proof-verifier.js'
import { FuelExhaustedError, FuelMeter } from './fuel.js'
import { HostFaultError } from './sandbox-errors.js'
import { jobsOnlySandbox } from './sandbox.fixture.js'

/**
 * Differential fixtures shared with `proofs/system` (the reference engine's test of the same name): each case pins the leaves and
 * the name of the runtime's run and the witness the guest opens. Every proving engine must state the run alike.
 */
const cases = JSON.parse(readFileSync(new URL('../../../proofs/system/cases.json', import.meta.url), 'utf8')) as Case[]
/** How a run ended. */
const ended = (run: WasiProcessRun) => RUN_ENDS[run.fields.outcome[0]!]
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
      expect(bytesToHex(result.stated.run)).toBe(c.run)
      expect(caseHiddenName(result)).toBe(c.hidden)
      expect(result.input).toEqual(c.input)
      if (c.output !== undefined) expect(result.output).toMatchObject(c.output)
      // Whoever has the fields has the run's answer: the output that the runtime gave, and what a replica checks the reads against
      expect(wasiProcessOutput(result.fields)).toEqual(result.output)
      expect(wasiProcessReads(result.fields)).toEqual(result.observed)
    }, 60_000)
  }

  it('takes an answer of more than 64 KiB, and none that the log gives in another order', async () => {
    const asks = scenario('asks-300'), run = (value: JsonValue) => runScenario({ ...asks, args: ['asks', '1'], answers: [{ topic: 't', query: { n: 10000 }, value }] })
    const { input } = await run('x'.repeat(100_000))
    expect(input.answers.map(a => a.answerJson.length)).toEqual([100_012])
    await expect(run({ b: 1, a: 'x'.repeat(100_000) })).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:answer_order')
  }, 60_000)

  it('proves no run whose input chooses what the folders of the log show', async () => {
    const st = await scenarioStore(scenario('log-source'))
    const run = (inputs: JsonValue) => runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs, context: st.context, partition: 'public', queryTopic: st.queryTopic, moduleName: st.moduleName })
    await expect(run(st.inputs)).resolves.toMatchObject({ output: { exitCode: 0 } })
    const inputs = { ...st.inputs, chronologFs: { sourceTopic: 'source' } }
    await expect(run(inputs)).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:chronologFs')
    // Nor is a proof of the run without them an answer to whoever asked with them
    const proof = await putWasiProcessProof(st.cas, { proof: new Uint8Array([1]), run: await run(st.inputs) })
    await expect(adoptWasiProcessProof(st.cas, 'public', st.descriptor, inputs, proof)).rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:chronologFs')
  }, 60_000)

  it('a program is told of a handed run only if that went by nothing else, and of no fault of the device', async () => {
    const st = await scenarioStore(scenario('filter-count'))
    const run = await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public' })
    const place = new Uint8Array(32).fill(7), empty = new Uint8Array()
    const handed = async (change: Parameters<typeof restated>[1]) =>
      await wasiProcessProofBundle(st.cas, await putWasiProcessProof(st.cas, { proof: new Uint8Array(32).fill(0xff), run: restated(run, { grants: empty, reads: empty, given: empty, place, ...change }) }))
    // A checker that believes everything: what is refused here is refused for what the run says
    const checker = (verify: ProcessProofVerifier['verify']): ProcessProofVerifier => ({
      verify, verifyBatch: () => undefined, verifySliceChain: () => undefined, knownBy: () => new Uint8Array(32), root: () => new Uint8Array(32),
    })
    const check = (bundle: unknown, verify: ProcessProofVerifier['verify'] = () => undefined, fuel?: FuelMeter) =>
      verifyHandedWasiProcessProofSync(checker(verify), utf8(JSON.stringify(bundle)), { place, ...(fuel === undefined ? {} : { fuel }) })
    const good = await handed({})
    expect(check(good)).toMatchObject({ exitCode: 0, place })
    // It went by another proof, by a grant or by what it read, or is for somebody else
    for (const change of [{ given: utf8('x') }, { grants: utf8('x') }, { reads: utf8('{}') }, { place: new Uint8Array(32) }]) expect(check(await handed(change))).toBeNull()

    expect(check(good, () => { throw new Error('WASI_PROCESS_PROOF_INVALID') })).toBeNull()
    expect(() => check(good, () => { throw new HostFaultError('no memory') })).toThrow(HostFaultError)
    const work = new FuelMeter(10)
    expect(() => check(good, (_, fuel) => { fuel!.charge(11) }, work)).toThrow(FuelExhaustedError)

    const more = (n: number) => ({ ...good, blobs: { ...good.blobs, ...Object.fromEntries(Array.from({ length: n }, (_, i) => [casRef(computeBlobDagHash(new Uint8Array([i]))), bytesToBase64(new Uint8Array([i]))])) } })
    expect(Object.keys(good.blobs)).toHaveLength(3)
    expect(check(more(1))).not.toBeNull()
    expect(check(more(2))).toBeNull()
  }, 60_000)

  it('proves no run with an unknown processes profile', async () => {
    const cat = { ...scenario('drive-cat'), args: ['tool', 'cat', '/mnt/f'] }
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
    const st = await scenarioStore(scenario('threads-order')), text = readFileSync(new URL('../../../proofs/system/fixtures/threads.wat', import.meta.url), 'utf8')
    const threads = assembled(text), lowered = lowerWasmThreads(threads)
    // What `WASM_THREADS_LOWERING` makes, to the byte: proofs name it
    expect([WASM_THREADS_LOWERING, bytesToBase64(lowered)]).toEqual(['chronolog-wasm-threads-lowering/v1', readFileSync(new URL('../../../proofs/system/fixtures/threads.wasm', import.meta.url)).toString('base64')])
    const run = async (bytes: Uint8Array) => {
      const program = casRef((await putBlobDag(st.cas, bytes, 'public')).hash)
      return runWasiProcessForProof({ cas: st.cas, descriptor: { ...st.descriptor, program }, inputs: st.inputs, context: st.context, partition: 'public' })
    }
    const plain = await run(lowered), named = await run(threads)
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
    for (const file of ['./fixtures/cxx-exceptions/main.wasm', '../../../proofs/system/fixtures/tool.wasm']) {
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

  it('proves no run of a program whose exceptions cannot be lowered, and runs dynamic linking with what it read in its statement', async () => {
    const st = await scenarioStore(scenario('pipe-no-package'))
    const run = async (source: string) => {
      const program = casRef((await putBlobDag(st.cas, wat(source), 'public')).hash)
      return runWasiProcessForProof({ cas: st.cas, descriptor: { ...st.descriptor, program }, inputs: { ...st.inputs, args: ['x'] }, context: st.context, partition: 'public' })
    }
    await expect(run('(module (import "env" "t" (tag $t)) (memory (export "memory") 1) (func (export "_start") (throw $t)))'))
      .rejects.toThrow('WASI_PROCESS_NOT_PROVABLE:exceptions')

    // Build a real LLVM dylink.0 side module (.so) and dynamic main that exercises
    // dlopen -> deduplication -> dlsym -> call_indirect -> dl_param_counts -> dlclose -> dlerror
    // The reference does the same: proofs/system/core/tests/dylink.rs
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
      inputs: { args: ['dyn-parity'], timeMs: 1_765_584_000_000, intentId: '0'.repeat(64) },
      context: { drive: { treeRoot } },
      partition: 'public',
    })
    expect(ended(dynRun)).toBe('exit')
    expect(dynRun.output).toMatchObject({ exitCode: 0, stdout: 'dlOK\n' })
    expect(Object.keys(dynRun.observed.entries)).toContain('/libcalc.so')
    expect(Object.keys(dynRun.observed.entries)).toContain('/missing.so')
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

  it('says what the run made and its output names, and not what it only names or only made', async () => {
    const { output, made } = await runScenario(cases.find(c => c.name === 'content-own-written')!.scenario)
    const { mine, other } = (output as { writes: { t: [{ arguments: Record<string, string> }] } }).writes.t[0].arguments
    expect(made).toEqual([mine])
    expect(other).not.toBe(mine)
  })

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

  it('binds a certificate to its run, its place, what is expected of it and a trusted image, before it checks the proof', async () => {
    const { cas } = await scenarioStore(scenario('spawn-json')), run = await runScenario(scenario('spawn-json')), none = new Uint8Array([1, 0, 0, 0])
    const proof = await putWasiProcessProof(cas, { proof: none, run })
    const reject = (p: WasiProcessProof, options: Parameters<typeof verifyWasiProcessProof>[2], code: string) => expect(verifyWasiProcessProof(cas, p, options)).rejects.toThrow(code)
    // All of it holds but the proof; the input too, which the certificate doesn't show
    await reject(proof, {}, 'WASI_PROCESS_PROOF_INVALID')
    await reject(proof, { expect: run.fields }, 'WASI_PROCESS_PROOF_INVALID')
    for (const field of RUN_FIELDS.filter(f => f !== 'place')) await reject(proof, { expect: { [field]: utf8('other') } }, 'WASI_PROCESS_RUN_MISMATCH')
    await reject(proof, { place: utf8('there') }, 'WASI_PROCESS_PLACE_MISMATCH')
    const there = await putWasiProcessProof(cas, { proof: none, run: restated(run, { place: utf8('there') }) })
    await reject(there, {}, 'WASI_PROCESS_PLACE_MISMATCH')
    await reject(there, { place: utf8('there') }, 'WASI_PROCESS_PROOF_INVALID')
    // A field in it that isn't the run's
    const shown = showWasiProcessRun(run)
    const forged = casRef((await putBlobDag(cas, shown.with(-1, shown.at(-1)! ^ 1), 'public')).hash)
    await reject({ ...proof, runRef: forged }, {}, 'WASI_PROCESS_RUN_INVALID')
    // By another program, another verifier, or a hidden program that nobody here trusts
    await reject({ ...proof, proof: { ...proof.proof, image: '11'.repeat(32) } }, {}, 'WASI_PROCESS_IMAGE_MISMATCH')
    await reject({ ...proof, proof: { ...proof.proof, verifierRef: `cas:sha256-${'0'.repeat(64)}` } }, {}, 'WASI_PROCESS_PROOF_FORMAT')
    const hidden: WasiProcessProof = { ...proof, proof: { ...proof.proof, engine: 'hidden-program', image: '22'.repeat(32) } }
    await reject(hidden, {}, 'WASI_PROCESS_PROGRAM_UNTRUSTED')
    await reject(hidden, { hiddenPrograms: new Set(['22'.repeat(32)]) }, 'WASI_PROCESS_PROOF_INVALID')
  }, 60_000)
})

/** A certificate for a scenario's run, in the scenario's own store (`none`: what stands in it for a proof). */
async function certify(st: ScenarioStore, none: Uint8Array, as = (run: WasiProcessRun) => run): Promise<WasiProcessProof> {
  const run = await runWasiProcessForProof({ cas: st.cas, descriptor: st.descriptor, inputs: st.inputs, context: st.context, partition: 'public', queryTopic: st.queryTopic })
  return putWasiProcessProof(st.cas, { proof: none, run: as(run) })
}

function table(st: ScenarioStore, proofs: readonly WasiProcessProof[], options: Partial<DerivationTableOptions> = {}) {
  const rejected: string[] = []
  const t = new DerivationTable({
    cas: st.cas, sandbox: jobsOnlySandbox('no reducer sandbox'), allowed: new Set([st.fn]),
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
    // Another drive program, another environment, a proof of nothing: none is taken.
    expect(rejected).toEqual(['WASI_PROCESS_INVOCATION_MISMATCH', 'WASI_PROCESS_INVOCATION_MISMATCH', 'WASI_PROCESS_PROOF_INVALID'])
    const executed = t.known(request)!
    const waiting = table(st, [unverified], { policy: { mode: 'claims-only', trustedSigners: new Set(), threshold: 1 } })
    await expect(waiting.t.resolve(request)).rejects.toThrow(FoldInterruptedError)
    expect(executed.output).toMatchObject({ exitCode: 0, stdout: 'alpha\nbeta\n' })
  }, 60_000)
})

it('a certificate or a note of a proof system that this device doesn\'t know gives no answer', async () => {
  const st = await scenarioStore(scenario('drive-cat')), request = { fn: st.fn, inputs: st.inputs, context: st.context }, known = await certify(st, new Uint8Array([1, 0, 0, 0]))
  const others = [
    { ...known, format: 'chronolog-wasi-process-proof/v2' }, { ...known, proof: { ...known.proof, profile: 'risc0-wasi/v1', engine: 'reference' } },
    { ...known, proof: { ...known.proof, profile: 'sp1-rv64-wasi/v1' } }, { ...known, proof: { ...known.proof, engine: 'jet' } },
  ] as unknown as WasiProcessProof[]
  const { t, rejected } = table(st, others)
  await t.resolve(request)
  expect(t.known(request)).toMatchObject({ basis: 'executed' })
  expect(rejected).toEqual(others.map(() => 'WASI_PROCESS_PROOF_FORMAT'))
}, 60_000)

describe('a proof of a program that throws or catches', () => {
  it('stands for the program only with the module this runtime makes of it', async () => {
    const st = await scenarioStore(scenario('pipe-no-package'))
    const source = new Uint8Array(readFileSync(new URL('./fixtures/cxx-exceptions/main.wasm', import.meta.url)))
    const cxx = casRef((await putBlobDag(st.cas, source, 'public')).hash)
    const lowered = lowerWasmExceptions(source), descriptor = { ...st.descriptor, program: cxx }
    const inputs = { ...st.inputs, args: ['cxx'], stdin: 'abc' }
    const run = (program: string) => runWasiProcessForProof({ cas: st.cas, descriptor: { ...descriptor, program }, inputs, context: st.context, partition: 'public' })
    const command = await run(cxx), named = command.invocation.executables
    const adopt = async (of: WasiProcessRun) => adoptWasiProcessProof(st.cas, 'public', descriptor, inputs, await putWasiProcessProof(st.cas, { proof: new Uint8Array([1]), run: of }))
    // The module that was proved comes with the proof, as the device can't have it from the package
    await expect(adopt(command)).rejects.toThrow('MISSING_DEPENDENCY')
    await putBlobDag(st.cas, lowered, 'public')
    // Bound to the run: the proof, which is none, is refused before any program is loaded
    const get = vi.spyOn(st.cas, 'get')
    await expect(adopt(command)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
    // Nor does a run stand in for the program that took other proofs: nothing shows that these are what the program had in its hands
    await expect(adopt(restated(command, { given: new Uint8Array(64).fill(7) }))).rejects.toThrow('WASI_PROCESS_TAKES_PROOFS')
    // Nor does a slice of a job, from whatever state it began, however it ended: neither as an answer nor as a refusal, which would be one too
    for (const end of SLICE_ENDS) await expect(adopt(restated(command, { outcome: sliceOutcome(end) }))).rejects.toThrow(`WASI_PROCESS_SLICE:${end}`)
    await expect(adopt(restated(command, { outcome: new Uint8Array([7, 0, 0, 0, 0, 0]) }))).rejects.toThrow('WASI_PROCESS_OUTCOME_INVALID')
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

describe('a proved drive, pipe and child-process run', () => {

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
})
