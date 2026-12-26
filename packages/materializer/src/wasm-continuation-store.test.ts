import { createHash } from 'node:crypto'
import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag } from '@chronolog/records'
import { continuationBuildKey, type ProgramBuilds } from './program-builds.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { HostFaultError } from './sandbox-errors.js'
import { WASM_CONTINUATION_COMPILER, type ContinuationEntry, type WasmContinuationProgram } from './wasm-continuation-prototype.js'
import {
  buildContinuationProgram, continuationEntries, MAX_CONTINUATION_ENTRIES, putWasmContinuationProgram, WASM_CONTINUATION_CAS_FORMAT,
} from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

/** Sums 0..999 and prints `sum=` with the last digit. */
const SOURCE = (() => {
  const m = binaryen.parseText(`(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 100) "sum=")
  (func (export "_start") (local $i i32) (local $s i32)
    (loop $l (local.set $s (i32.add (local.get $s) (local.get $i))) (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 1000))))
    (i32.store8 (i32.const 104) (i32.add (i32.const 48) (i32.rem_u (local.get $s) (i32.const 10))))
    (i32.store (i32.const 0) (i32.const 100)) (i32.store (i32.const 4) (i32.const 5))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)
  const bytes = m.emitBinary()
  m.dispose()
  return bytes
})()
const COMPILE = { maxMemoryBytes: 1 << 20, allowWasi: true } as const
const store = () => new ContentAddressedStore({ store: new MemoryBytesStore() })
const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes)
const bytes = (s: string) => new TextEncoder().encode(s)

/** A dynamic main exports every function: more entries than one manifest node may hold (8,192 JSON values). */
const MANY: ContinuationEntry[] = Array.from({ length: 10_000 }, (_, i) => ({ name: `f${i}`, params: i % 2 ? ['i32', 'f64'] : [], results: i % 3 ? ['i64'] : [] }))

/** `builds` that hand out `ref` for the source's key, and record what was built instead. */
function buildsGiving(ref: string): ProgramBuilds & { readonly made: string[] } {
  const key = continuationBuildKey(createHash('sha256').update(SOURCE).digest('hex'), COMPILE)
  const made: string[] = []
  return { made, find: k => (k === key ? parseCasRef(ref) : undefined), built: (_k, programRef) => { made.push(programRef) }, claims: () => [] }
}

describe('a stored continuation program', () => {
  it('runs to a pinned outcome, memory and fuel', async () => {
    const program = await compileWasmContinuation(SOURCE, COMPILE)
    const cas = store()
    const ref = await putWasmContinuationProgram(cas, program, 'public')
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: ref, maxMemoryBytes: 1 << 20, maxFuel: 10_000_000 }
    const { output } = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start' } } })
    expect(output).toEqual({
      status: 'exited', exitCode: 0, value: null, memoryRoot: 'cas:sha256-fbb540b9b5e5d2f057ba7a7960a1a396f5baab3c5e4890b69cabf3d9d052f7c8',
      stepIndex: 1, cumulativeFuelUsed: '12023', quantumFuelUsed: 12023, stdout: 'sum=0', stdoutDelta: 'sum=0', stderr: '', commands: [], remainingInbox: 0,
      usage: { wasmOps: 12023, jsTicks: 0, sqlSteps: 0, pageReads: 0, pageWrites: 16, casBytes: 65536, bytesHashed: 0, sigVerifies: 0 },
    })
  })

  it('of another compiler is no outcome but a fault of the device, which names both', async () => {
    const program = await compileWasmContinuation(SOURCE, COMPILE), cas = store()
    const ref = await putWasmContinuationProgram(cas, { ...program, profile: { ...program.profile!, compiler: 'chronolog-pausing-compiler/v4' } }, 'public')
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: ref, maxMemoryBytes: 1 << 20, maxFuel: 10_000_000 }
    const run = executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start' } } })
    await expect(run).rejects.toThrow(HostFaultError)
    await expect(run).rejects.toThrow(`WASM_CONTINUATION_OTHER_COMPILER:chronolog-pausing-compiler/v4: this device has ${WASM_CONTINUATION_COMPILER}`)
  })

  it('is not hashed and written again while the store has it, and is where the store or its partition lacks it', async () => {
    const program = await compileWasmContinuation(SOURCE, COMPILE), cas = store()
    let puts = 0
    const put = cas.put.bind(cas)
    cas.put = (...args) => { puts++; return put(...args) }
    const ref = await putWasmContinuationProgram(cas, program, 'public'), first = puts
    expect(first).toBeGreaterThan(3)
    // Noted as written by whoever asks, as if it had been
    const again = cas.recordWrites()
    expect(await putWasmContinuationProgram(cas, program, 'public')).toBe(ref)
    again.stop()
    expect([puts, again.hashes]).toEqual([first, await cas.reachable([parseCasRef(ref)])])
    // Private content is not what public content is
    expect(await putWasmContinuationProgram(cas, program, 'private')).toBe(ref)
    expect(puts).toBe(2 * first)
    // Nothing names it: a collection drops it, and it is written whole
    await cas.collectGarbage([])
    expect(await cas.get(parseCasRef(ref), 'public')).toBeNull()
    expect(await putWasmContinuationProgram(cas, program, 'public')).toBe(ref)
    expect(puts).toBe(3 * first)
    for (const hash of again.hashes) expect(await cas.get(hash, 'public')).not.toBeNull()
  })

  it('is spared by a collection that spares what was written since the last one, also stored again', async () => {
    const program = await compileWasmContinuation(SOURCE, COMPILE), cas = store()
    cas.trackRecentWrites()
    const ref = parseCasRef(await putWasmContinuationProgram(cas, program, 'public')), other = await cas.put(bytes('other'), [], 'public')
    // The first collection ends the time in which it counts as written; storing it again begins another
    await cas.collectGarbage([other], { spareRecent: true })
    await putWasmContinuationProgram(cas, program, 'public')
    await cas.collectGarbage([other], { spareRecent: true })
    expect(await cas.get(ref, 'public')).not.toBeNull()
    await cas.collectGarbage([other], { spareRecent: true })
    expect(await cas.get(ref, 'public')).toBeNull()
  })

  it('keeps an entries table past one JSON node in its own linked blob, and reads it back whole', async () => {
    const compiled = await compileWasmContinuation(SOURCE, COMPILE)
    const program: WasmContinuationProgram = { ...compiled, entries: MANY }
    const cas = store()
    const ref = await putWasmContinuationProgram(cas, program, 'public')
    const manifest = (await cas.get(parseCasRef(ref), 'public'))!
    const parsed = JSON.parse(text(manifest.bytes)) as { format: string; entriesRef: string; entries?: unknown }
    expect(parsed.format).toBe(WASM_CONTINUATION_CAS_FORMAT)
    expect(parsed.entries).toBeUndefined()
    expect(manifest.bytes.length).toBeLessThan(4096)
    expect(manifest.links).toContain(parseCasRef(parsed.entriesRef))
    const builds = buildsGiving(ref)
    const taken = await buildContinuationProgram({ cas, partition: 'public', source: SOURCE, compile: COMPILE, builds })
    expect(taken.compiled).toBe(false)
    expect(taken.programRef).toBe(ref)
    expect(taken.program.entries).toEqual(MANY)
    expect(builds.made).toEqual([])
  })

  it('refuses a manifest whose blobs are not its own, or that does not link them, and compiles instead', async () => {
    const compiled = await compileWasmContinuation(SOURCE, COMPILE)
    const cas = store()
    const ref = await putWasmContinuationProgram(cas, compiled, 'public')
    const node = (await cas.get(parseCasRef(ref), 'public'))!
    const manifest = JSON.parse(text(node.bytes)) as Record<string, JsonValue>
    const moduleHash = parseCasRef(manifest.moduleRef as string), prepared = parseCasRef(manifest.preparedRef as string)
    const blob = async (s: string) => (await putBlobDag(cas, bytes(s), 'public')).hash
    const entries = compiled.entries as unknown as JsonValue
    const forged = async (entriesHash: string, links: readonly string[]) =>
      casRef(await cas.put(bytes(canonicalJson({ ...manifest, entriesRef: casRef(entriesHash) })), links, 'public'))
    const pretty = await blob(JSON.stringify(entries, null, 1))
    const extra = await blob(canonicalJson([{ name: '_start', params: [], results: [], extra: 1 }]))
    const wrongType = await blob(canonicalJson([{ name: '_start', params: ['v128'], results: [] }]))
    const good = await blob(canonicalJson(entries))
    const otherSource = casRef(await cas.put(bytes(canonicalJson({ ...manifest, preparedRef: casRef(good) })), [moduleHash, good], 'public'))
    for (const bad of [await forged(pretty, [moduleHash, prepared, pretty]), await forged(extra, [moduleHash, prepared, extra]),
      await forged(wrongType, [moduleHash, prepared, wrongType]), await forged(good, [moduleHash, prepared]), await forged(good, [moduleHash, good]), otherSource]) {
      const builds = buildsGiving(bad)
      const taken = await buildContinuationProgram({ cas, partition: 'public', source: SOURCE, compile: COMPILE, builds })
      expect(taken.compiled).toBe(true)
      expect(taken.programRef).toBe(ref)
    }
    // The same table, canonical and linked, is taken
    const taken = await buildContinuationProgram({ cas, partition: 'public', source: SOURCE, compile: COMPILE, builds: buildsGiving(await forged(good, [moduleHash, prepared, good])) })
    expect(taken.compiled).toBe(false)
  })

  it('reads an entries table only within its bounds', () => {
    const one = { name: 'f', params: [], results: [] }
    expect(continuationEntries(bytes(canonicalJson([one])))).toEqual([one])
    const tooMany = bytes(`[${Array.from({ length: MAX_CONTINUATION_ENTRIES + 1 }, () => '{"name":"f","params":[],"results":[]}').join(',')}]`)
    expect(() => continuationEntries(tooMany)).toThrow('WASI_PROC_V3_CONTINUATION_PROGRAM_INVALID')
    expect(() => continuationEntries(bytes('{"name":"f"}'))).toThrow('WASI_PROC_V3_CONTINUATION_PROGRAM_INVALID')
    expect(() => continuationEntries(bytes('[{"name":1,"params":[],"results":[]}]'))).toThrow('WASI_PROC_V3_CONTINUATION_PROGRAM_INVALID')
    expect(() => continuationEntries(bytes('not json'))).toThrow('WASI_PROC_V3_CONTINUATION_PROGRAM_INVALID')
  })
})
