import { bytesToHex, hexToBytes, sha256Sync } from '@chronolog/canonical'
import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { compileWasmContinuation, compileWasmContinuationSync } from './wasm-continuation-compiler.js'
import { WasmReader } from './wasm-instrumentation.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import type { WasmContinuationProgram } from './wasm-continuation-prototype.js'

function wasmFromText(wat: string): Uint8Array {
  const module = binaryen.parseText(wat)
  module.setFeatures(binaryen.Features.All)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

/**
 * Echoes stdin until `q` or end of input. Its read must never answer EAGAIN: under `polls: 'io'`
 * a read that would block waits instead. EINTR prints `I`; `raise` prints `!` and the signal.
 */
const ECHO = wasmFromText(`(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 96) "I!")
  (func $out (param $p i32) (param $n i32)
    (i32.store (i32.const 16) (local.get $p)) (i32.store (i32.const 20) (local.get $n))
    (drop (call $write (i32.const 1) (i32.const 16) (i32.const 1) (i32.const 24))))
  (func (export "raise") (param $sig i32) (result i32)
    (i32.store8 (i32.const 98) (i32.add (i32.const 48) (local.get $sig)))
    (call $out (i32.const 97) (i32.const 2))
    (i32.const 0))
  (func $getc (result i32) (local $rc i32)
    (i32.store (i32.const 32) (i32.const 100)) (i32.store (i32.const 36) (i32.const 1))
    (local.set $rc (call $read (i32.const 0) (i32.const 32) (i32.const 1) (i32.const 40)))
    (if (i32.eq (local.get $rc) (i32.const 27)) (then (return (i32.const -2))))
    (if (local.get $rc) (then (unreachable)))
    (if (i32.eqz (i32.load (i32.const 40))) (then (return (i32.const -1))))
    (i32.load8_u (i32.const 100)))
  (func (export "_start") (local $c i32)
    (loop $l
      (local.set $c (call $getc))
      (if (i32.eq (local.get $c) (i32.const -2)) (then (call $out (i32.const 96) (i32.const 1)) (br $l)))
      (if (i32.lt_s (local.get $c) (i32.const 0)) (then (return)))
      (if (i32.eq (local.get $c) (i32.const 113)) (then (return)))
      (call $out (i32.const 100) (i32.const 1))
      (br $l))))`)

const limits = { maxMemoryBytes: 1 << 20, allowWasi: true } as const

async function processOf(program: WasmContinuationProgram) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program: await putWasmContinuationProgram(cas, program, 'public'), maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 10_000_000,
  }
  interface Output { status?: string; waitReason?: string; stdout?: string; checkpointRoot?: string; rejected?: string }
  return async (quantum: Record<string, JsonValue>) => (await executeWasiProcV3({
    cas, descriptor, partition: 'public', context: {},
    inputs: { quantum: { entry: '_start', tty: { raw: true }, ...quantum } },
  })).output as Output
}

/** The most locals any function of a program declares: its frame on the engine's stack. */
function maxLocals(program: WasmContinuationProgram): number {
  const r = new WasmReader(program.bytes)
  let max = 0
  for (r.pos = 8; r.pos < program.bytes.length;) {
    const id = r.byte(), end = r.u32() + r.pos
    if (id === 10) for (let functions = r.u32(); functions > 0; functions--) {
      const next = r.u32() + r.pos
      let locals = 0
      for (let groups = r.u32(); groups > 0; groups--) { locals += r.u32(); r.byte() }
      max = Math.max(max, locals)
      r.pos = next
    }
    r.pos = end
  }
  return max
}

describe('resumable compiler', () => {
  it('preserves both values of a numeric tuple temporary and still rejects a reference local', async () => {
    // A block returns (7, 8n). Save the i64 and trap if either value differs.
    // Binaryen represents the stack across local.set as a tuple temporary.
    const bytes = hexToBytes('0061736d010000000109026000006000027f7e03020100070a01065f737461727400000a1f011d01017e0201410742080b21004107470440000b20004208520440000b0b')
    const options = { ...limits, polls: 'io+fuel' } as const
    const run = compileWasmContinuation(bytes, options).then(processOf).then(step => step({}))
    await expect(run).resolves.toMatchObject({ status: 'exited' })
    const ref = wasmFromText('(module (func (export "_start") (local externref) (drop (local.get 0))))')
    await expect(compileWasmContinuation(ref, options)).rejects.toThrow('reference_or_vector_value')
  })

  it('stops a polls:io program only where a read would block, and makes the read again once resumed', async () => {
    const io = await compileWasmContinuation(ECHO, { ...limits, polls: 'io' })
    expect(io.profile).toMatchObject({ polls: 'io' })
    const run = await processOf(io)
    // Input already there: no stop at all.
    expect(await run({ stdin: 'abq' })).toMatchObject({ status: 'exited', stdout: 'ab' })
    // Input that comes later: one stop for each read that finds none.
    let state = await run({})
    expect(state).toMatchObject({ status: 'suspended', waitReason: 'stdin', stdout: '' })
    state = await run({ checkpointRoot: state.checkpointRoot!, deliveries: [{ kind: 'stdin', data: 'a' }] })
    expect(state).toMatchObject({ status: 'suspended', waitReason: 'stdin', stdout: 'a' })
    state = await run({ checkpointRoot: state.checkpointRoot!, deliveries: [{ kind: 'stdin', data: 'bq' }] })
    expect(state).toMatchObject({ status: 'exited', stdout: 'ab' })
  })

  it('raises a queued signal where the program waits, and the interrupted read answers EINTR', async () => {
    // The same where it also stops at fuel slices (wasm-continuation-slices.test.ts).
    for (const polls of ['io', 'io+fuel'] as const) {
      const io = await compileWasmContinuation(ECHO, { ...limits, polls })
      expect(io.entries.map(entry => entry.name)).not.toContain('raise')
      const run = await processOf(io)
      const waiting = await run({})
      // A signal while it waits: the handler runs, the read answers EINTR, and the program waits again.
      const interrupted = await run({ checkpointRoot: waiting.checkpointRoot!, deliveries: [{ kind: 'signal', signal: 'SIGINT' }] })
      expect(interrupted).toMatchObject({ status: 'suspended', waitReason: 'stdin', stdout: '!2I' })
      // A signal that comes with input: the read that has input is not interrupted; the next wait is.
      const both = await run({ checkpointRoot: waiting.checkpointRoot!, deliveries: [{ kind: 'stdin', data: 'a' }, { kind: 'signal', signal: 'SIGINT' }] })
      expect(both).toMatchObject({ status: 'suspended', waitReason: 'stdin', stdout: 'a!2I' })
    }
  })

  it('keeps every function frame small on a program with thousands of call sites that may stop', async () => {
    // 2,000 calls that may stop in one function
    const calls = Array.from({ length: 2_000 }, (_, i) => `(local.set $s (i32.add (local.get $s) (i32.mul (call $getc) (i32.const ${i + 1}))))`)
    const many = wasmFromText(`(module
      (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (func $getc (result i32) (drop (call $read (i32.const 0) (i32.const 32) (i32.const 1) (i32.const 40))) (i32.load8_u (i32.const 100)))
      (func (export "_start") (local $s i32) ${calls.join(' ')} (i32.store (i32.const 0) (local.get $s))))`)
    for (const polls of ['io', 'io+fuel'] as const) {
      expect(maxLocals(await compileWasmContinuation(many, { ...limits, polls }))).toBeLessThanOrEqual(16)
    }
  }, 120_000)

  it('names the same hashes whether it hashes at once or by WebCrypto', async () => {
    const options = { ...limits, polls: 'io' as const }
    const atOnce = compileWasmContinuationSync(ECHO, options), waited = await compileWasmContinuation(ECHO, options)
    expect(waited).toEqual(atOnce)
    expect(waited.sourceHash).toBe(bytesToHex(sha256Sync(ECHO)))
    expect(waited.moduleHash).toBe(bytesToHex(sha256Sync(waited.bytes)))
    expect(waited.preparedHash).toBe(bytesToHex(sha256Sync(waited.prepared)))
  })

  it('builds the same program for the same options', async () => {
    for (const polls of ['io', 'io+fuel'] as const) {
      const options = { ...limits, polls }
      const first = await compileWasmContinuation(ECHO, options)
      expect((await compileWasmContinuation(ECHO, options)).moduleHash).toBe(first.moduleHash)
      expect(await (await processOf(first))({ stdin: 'xyq' })).toMatchObject({ status: 'exited', stdout: 'xy' })
    }
  })
})
