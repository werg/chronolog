import binaryen from 'binaryen'
import { afterEach, describe, expect, it } from 'vitest'
import { decodeUtf8, perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag } from '@chronolog/records'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly/sync'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { clearWarmContinuationInstances, putWasmContinuationProgram, type WasiProcV3QuantumOutput } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { freeWarmContinuations, setWarmContinuationBytes, warmContinuationInstances } from './wasm-continuation-prototype.js'
import { readReplayCheckpoint, replayQuantumFuel, REPLAY_FUEL_PER_BYTE, REPLAY_MAX_PROCESSES, REPLAY_MAX_QUANTUM_FUEL, REPLAY_MOST_QUANTUM_FUEL } from './wasm-replay-checkpoint.js'
import { WASM_MERKLE_CHECKPOINT_FORMAT } from './wasm-checkpoint-parts.js'

// Part A tests (docs/FASTER_STARTS.md): `waitReason: 'quantum'` steps of a job are noted, including
// drive reads, staged drive commands and `/tmp`, saving memory only on outside waits, exits, explicit
// `save: true`, or the bounds on fuel, steps, processes and memory.

function wasm(wat: string): Uint8Array {
  const m = binaryen.parseText(wat)
  const out = m.emitBinary()
  m.dispose()
  return out
}

async function makeDriveTree(cas: ContentAddressedStore, files: Readonly<Record<string, Uint8Array>>): Promise<string> {
  const entries: Record<string, JsonValue>[] = [{ path: '/', kind: 'dir' }]
  for (const [name, bytes] of Object.entries(files)) {
    const ref = casRef((await putBlobDag(cas, bytes, 'public')).hash)
    entries.push({ path: `/${name}`, kind: 'file', mode: 0o644, size: bytes.byteLength, ref })
  }
  const empty = createEmptyProllyTreeSync(cas, { partition: 'public', keyMode: 'order-keyed' })
  return casRef(mutateProllyTreeSync(cas, empty, entries.map(entry => ({
    type: 'set' as const, key: utf8(entry.path as string), value: utf8(JSON.stringify({ version: 1, updatedAtMs: 0, ...entry })),
  })), { partition: 'public' }))
}

const DRIVE_AND_WORK_WAT = `(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (memory (export "memory") 2 4)
  (data (i32.const 100) "mnt/in.txt")
  (data (i32.const 120) "mnt/out.txt")
  (data (i32.const 140) "tmp/scratch.txt")
  (func (export "_start") (local $fd i32) (local $n i32) (local $i i32) (local $acc i32)
    ;; Read /mnt/in.txt
    (drop (call $open (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 10) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 16)))
    (local.set $fd (i32.load (i32.const 16)))
    (i32.store (i32.const 0) (i32.const 200))
    (i32.store (i32.const 4) (i32.const 32))
    (drop (call $read (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
    (local.set $n (i32.load (i32.const 8)))
    (drop (call $close (local.get $fd)))
    ;; Write /mnt/out.txt (stages a drive command!)
    (drop (call $open (i32.const 3) (i32.const 0) (i32.const 120) (i32.const 11) (i32.const 9) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 16)))
    (local.set $fd (i32.load (i32.const 16)))
    (i32.store (i32.const 0) (i32.const 200))
    (i32.store (i32.const 4) (local.get $n))
    (drop (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
    (drop (call $close (local.get $fd)))
    ;; Write /tmp/scratch.txt
    (drop (call $open (i32.const 3) (i32.const 0) (i32.const 140) (i32.const 15) (i32.const 9) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 16)))
    (local.set $fd (i32.load (i32.const 16)))
    (drop (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
    (drop (call $close (local.get $fd)))
    ;; Do compute across several quantum steps
    (local.set $acc (i32.load8_u (i32.const 200)))
    (loop $work
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (local.set $acc (i32.add (local.get $acc) (i32.and (local.get $i) (i32.const 7))))
      (i32.store (i32.const 4096) (local.get $acc))
      (br_if $work (i32.lt_u (local.get $i) (i32.const 300))))
    ;; Wait for 1 byte on stdin (outside wait -> saves memory!), then print byte + acc%10
    (i32.store (i32.const 0) (i32.const 300))
    (i32.store (i32.const 4) (i32.const 1))
    (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
    (i32.store8 (i32.const 301) (i32.add (i32.const 48) (i32.rem_u (local.get $acc) (i32.const 10))))
    (i32.store (i32.const 0) (i32.const 300))
    (i32.store (i32.const 4) (i32.const 2))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`

afterEach(() => { clearWarmContinuationInstances(); setWarmContinuationBytes(undefined) })

describe('noted quantum steps (Part A)', () => {
  it('notes quantum steps with drive reads, drive commands, and /tmp, saves on outside wait, and repeats identically on a cold device with zero intermediate memory saves', async () => {
    const store = new MemoryBytesStore()
    const freshCas = () => new ContentAddressedStore({ store })
    const cas = freshCas()
    const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm(DRIVE_AND_WORK_WAT), {
      allowWasi: true, maxMemoryBytes: 4 * 65_536, residency: true,
    }), 'public')
    const treeRoot = await makeDriveTree(cas, { 'in.txt': utf8('hello-drive') })
    const context = { drive: { treeRoot } }
    const descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program, maxMemoryBytes: 4 * 65_536, maxFuel: 100_000_000,
    } as const

    const runSteps = async (on: () => ContentAddressedStore, memory?: 'eager') => {
      const outs: WasiProcV3QuantumOutput[] = []
      let stepNo = 1
      for (;;) {
        const prev = outs.at(-1)
        const { output } = await executeWasiProcV3({
          cas: on(), descriptor, partition: 'public', context,
          ...(memory === undefined ? {} : { memory }),
          inputs: {
            timeMs: 1000 + stepNo, elapsedMs: stepNo,
            intentId: String(stepNo).padStart(64, '0'),
            quantum: {
              entry: '_start', tty: { cols: 80, rows: 24, raw: true }, quantumFuel: 400,
              ...(prev === undefined ? {} : { checkpointRoot: prev.checkpointRoot! }),
            },
          },
        })
        const out = output as unknown as WasiProcV3QuantumOutput
        outs.push(out)
        stepNo++
        if (out.waitReason !== 'quantum') break
      }
      return outs
    }

    const warm = await runSteps(() => cas)
    expect(warm.length).toBeGreaterThan(4)
    // All quantum steps are noted (no memoryRoot), and the final stdin-waiting step saves memory!
    for (const step of warm.slice(0, -1)) {
      expect(step.waitReason).toBe('quantum')
      expect(step.memoryRoot).toBeUndefined()
    }
    const stdinWait = warm.at(-1)!
    expect(stdinWait.waitReason).toBe('stdin')
    expect(stdinWait.memoryRoot).toMatch(/^cas:sha256-/u)
    // Verify the first step staged the drive writeFile command and recorded effectsHash in its note
    expect(warm[0]!.commands?.length).toBeGreaterThan(0)
    const firstNoteNode = (await cas.get(parseCasRef(warm[0]!.checkpointRoot!), 'public'))!
    const firstNote = readReplayCheckpoint(firstNoteNode)
    expect(firstNote?.base).toBeNull()
    expect(firstNote?.steps[0]?.effectsHash).toMatch(/^[0-9a-f]{64}$/u)
    expect(firstNote?.steps[0]?.quantumStep).toBe(true)
    expect(firstNoteNode.links).toContain(parseCasRef(treeRoot))

    // Cold device repeating from the penultimate noted step reaches the exact same saved stdin checkpoint!
    const coldStore = new MemoryBytesStore()
    for (const key of await store.keys()) await coldStore.put(key, (await store.get(key))!)
    const coldCas = new ContentAddressedStore({ store: coldStore })
    const keysBefore = new Set(await coldStore.keys())
    clearWarmContinuationInstances()
    resetPerfCounters()
    const penultimate = warm.at(-2)!
    const coldSaved = (await executeWasiProcV3({
      cas: coldCas, descriptor, partition: 'public', context,
      inputs: {
        timeMs: 1000 + warm.length, elapsedMs: warm.length,
        intentId: String(warm.length).padStart(64, '0'),
        quantum: { entry: '_start', tty: { cols: 80, rows: 24, raw: true }, quantumFuel: 400, checkpointRoot: penultimate.checkpointRoot! },
      },
    })).output as unknown as WasiProcV3QuantumOutput
    expect(coldSaved).toEqual(stdinWait)
    expect(perfCounters()['wasi-proc-v3.step-repeated']).toBe(warm.length - 1)
    // Intermediate repeated steps skipped Merkle memory saves: only the final repeated step + this saving step wrote Merkle checkpoints!
    let merkleCheckpointsWritten = 0
    for (const key of await coldStore.keys()) {
      if (keysBefore.has(key)) continue
      const node = await coldCas.get(key.slice(-64), 'public')
      if (node !== null && node.bytes[0] === 0x7b) {
        try {
          if ((JSON.parse(decodeUtf8(node.bytes)) as { format?: string }).format === WASM_MERKLE_CHECKPOINT_FORMAT) merkleCheckpointsWritten++
        } catch { /* ignore */ }
      }
    }
    // 1 for the final repeated base (penultimate) + 0 for stdinWait (already in coldStore from warm run)
    expect(merkleCheckpointsWritten).toBe(1)

    // Cold-every-step and eager-every-step produce bit-for-bit identical outputs to warm!
    expect(await runSteps(() => { clearWarmContinuationInstances(); return freshCas() })).toEqual(warm)
    expect(await runSteps(() => { clearWarmContinuationInstances(); return freshCas() }, 'eager')).toEqual(warm)
  })

  it('resumes cleanly when interrupted between saves (signal or device loss) and forks noted checkpoints cleanly', async () => {
    const store = new MemoryBytesStore()
    const freshCas = () => new ContentAddressedStore({ store })
    const cas = freshCas()
    const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm(DRIVE_AND_WORK_WAT), {
      allowWasi: true, maxMemoryBytes: 4 * 65_536, residency: true,
    }), 'public')
    const treeRoot = await makeDriveTree(cas, { 'in.txt': utf8('fork-me') })
    const context = { drive: { treeRoot } }
    const descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program, maxMemoryBytes: 4 * 65_536, maxFuel: 100_000_000,
    } as const

    // Run 3 noted quantum steps on device 1, then lose warm memory (device crash / handoff)
    let root: string | undefined
    for (let i = 1; i <= 3; i++) {
      const out = (await executeWasiProcV3({
        cas, descriptor, partition: 'public', context,
        inputs: { timeMs: 1000 + i, elapsedMs: i, intentId: String(i).padStart(64, '0'), quantum: { entry: '_start', tty: { cols: 80, rows: 24, raw: true }, quantumFuel: 400, ...(root === undefined ? {} : { checkpointRoot: root }) } },
      })).output as unknown as WasiProcV3QuantumOutput
      expect(out.waitReason).toBe('quantum')
      expect(out.memoryRoot).toBeUndefined()
      root = out.checkpointRoot!
    }

    // Interruption 1: SIGINT delivered on a cold device between saves terminates cleanly with 130
    clearWarmContinuationInstances()
    const interrupted = (await executeWasiProcV3({
      cas: freshCas(), descriptor, partition: 'public', context,
      inputs: {
        timeMs: 2000, elapsedMs: 10, intentId: '9'.repeat(64),
        quantum: { entry: '_start', tty: { cols: 80, rows: 24, raw: true }, quantumFuel: 400, checkpointRoot: root!, deliveries: [{ kind: 'signal', signo: 2 }] },
      },
    })).output as unknown as WasiProcV3QuantumOutput
    expect(interrupted).toMatchObject({ status: 'exited', exitCode: 130, signal: 2 })

    // Forking the noted checkpoint on two cold devices with different stdin inputs diverges cleanly!
    const finishFrom = async (startRoot: string, byte: string) => {
      clearWarmContinuationInstances()
      const on = freshCas()
      let cur = startRoot, stepNo = 4
      let out: WasiProcV3QuantumOutput
      for (;;) {
        out = (await executeWasiProcV3({
          cas: on, descriptor, partition: 'public', context,
          inputs: {
            timeMs: 1000 + stepNo, elapsedMs: stepNo, intentId: String(stepNo).padStart(64, '0'),
            quantum: { entry: '_start', tty: { cols: 80, rows: 24, raw: true }, quantumFuel: 400, checkpointRoot: cur, ...(stepNo > 4 ? {} : {}) },
          },
        })).output as unknown as WasiProcV3QuantumOutput
        stepNo++
        if (out.waitReason === 'stdin') break
        cur = out.checkpointRoot!
      }
      return (await executeWasiProcV3({
        cas: on, descriptor, partition: 'public', context,
        inputs: {
          timeMs: 1000 + stepNo, elapsedMs: stepNo, intentId: String(stepNo).padStart(64, '0'),
          quantum: { entry: '_start', tty: { cols: 80, rows: 24, raw: true }, quantumFuel: 100_000, checkpointRoot: out.checkpointRoot!, deliveries: [{ kind: 'stdin', data: byte }] },
        },
      })).output as unknown as WasiProcV3QuantumOutput
    }

    const branchA = await finishFrom(root!, 'A')
    const branchB = await finishFrom(root!, 'B')
    expect(branchA.status).toBe('exited')
    expect(branchB.status).toBe('exited')
    expect(branchA.stdout?.[0]).toBe('A')
    expect(branchB.stdout?.[0]).toBe('B')
    // Same computed accumulator digit, different stdin byte!
    expect(branchA.stdout?.[1]).toBe(branchB.stdout?.[1])
  })

  it('refuses tampered quantum notes (changed effectsHash, used, q flag, or missing links)', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm(DRIVE_AND_WORK_WAT), {
      allowWasi: true, maxMemoryBytes: 4 * 65_536, residency: true,
    }), 'public')
    const treeRoot = await makeDriveTree(cas, { 'in.txt': utf8('tamper-test') })
    const context = { drive: { treeRoot } }
    const descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program, maxMemoryBytes: 4 * 65_536, maxFuel: 100_000_000,
    } as const

    const step1 = (await executeWasiProcV3({
      cas, descriptor, partition: 'public', context,
      inputs: { timeMs: 1001, elapsedMs: 1, intentId: '1'.repeat(64), quantum: { entry: '_start', tty: { cols: 80, rows: 24, raw: true }, quantumFuel: 400 } },
    })).output as unknown as WasiProcV3QuantumOutput
    expect(step1.waitReason).toBe('quantum')
    const node = (await cas.get(parseCasRef(step1.checkpointRoot!), 'public'))!
    const parsed = JSON.parse(decodeUtf8(node.bytes)) as { format: string; base: null; steps: Record<string, JsonValue>[] }

    const tryNote = async (obj: unknown, links = node.links) => {
      clearWarmContinuationInstances()
      const forged = casRef(await cas.put(utf8(canonicalJson(obj as JsonValue)), links, 'public'))
      return (await executeWasiProcV3({
        cas: new ContentAddressedStore({ store }), descriptor, partition: 'public', context,
        inputs: { timeMs: 1002, elapsedMs: 2, intentId: '2'.repeat(64), quantum: { entry: '_start', tty: { cols: 80, rows: 24, raw: true }, quantumFuel: 400, checkpointRoot: forged } },
      })).output
    }

    const s0 = parsed.steps[0]!
    // Valid note works
    expect(await tryNote(parsed)).toMatchObject({ status: 'suspended', waitReason: 'quantum' })
    // Tampered effectsHash is refused
    expect(await tryNote({ ...parsed, steps: [{ ...s0, effects: '0'.repeat(64) }] })).toEqual({ rejected: 'wasi:invalid_checkpoint' })
    // Dropped effectsHash when step produced commands is refused
    const { effects: _dropEffects, ...withoutEffects } = s0
    expect(await tryNote({ ...parsed, steps: [withoutEffects] })).toEqual({ rejected: 'wasi:invalid_checkpoint' })
    // Tampered fuel `used` is refused
    expect(await tryNote({ ...parsed, steps: [{ ...s0, used: (s0.used as number) + 1 }] })).toEqual({ rejected: 'wasi:invalid_checkpoint' })
    // Missing `q` flag on quantum step is refused
    const { q: _dropQ, ...withoutQ } = s0
    expect(await tryNote({ ...parsed, steps: [withoutQ] })).toEqual({ rejected: 'wasi:invalid_checkpoint' })
    // Missing drive treeRoot link on note node is refused
    expect(await tryNote(parsed, [])).toEqual({ rejected: 'wasi:invalid_checkpoint' })
  })
})

/** Adds 300 to the count at 4096: several quanta of 400 fuel. */
const WORK = `(func $work (local $i i32)
  (loop $w
    (i32.store (i32.const 4096) (i32.add (i32.load (i32.const 4096)) (i32.const 1)))
    (local.set $i (i32.add (local.get $i) (i32.const 1)))
    (br_if $w (i32.lt_u (local.get $i) (i32.const 300)))))`
/** Waits for a byte of standard input. */
const WAIT = `(func $wait
  (i32.store (i32.const 0) (i32.const 200)) (i32.store (i32.const 4) (i32.const 1))
  (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8))))`
const READ = '(import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))'
const EXIT = '(import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))'

/** Its end is the count in memory, so memory that is older than the program's place in it shows. */
const COUNTER_WAT = `(module ${EXIT} (memory (export "memory") 2 4) ${WORK}
  (func (export "_start") (call $work) (call $work) (call $exit (i32.rem_u (i32.load (i32.const 4096)) (i32.const 251)))))`

const FORK_LATE_WAT = `(module ${READ} ${EXIT}
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (memory (export "memory") 2 4) ${WORK} ${WAIT}
  (func (export "_start")
    (call $work)
    (drop (call $fork (i32.const 0) (i32.const 32)))
    (if (i32.eqz (i32.load (i32.const 32))) (then (call $work) (call $wait) (call $exit (i32.const 0))))
    (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
    (call $work) (call $wait)))`

const EXEC_LATE_WAT = `(module
  (import "wasi_ext" "proc_exec" (func $exec (param i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 2 4) (data (i32.const 96) "/pkg/b") ${WORK}
  (func (export "_start")
    (call $work)
    (drop (call $exec (i32.const 96) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))))`
const EXECED_WAT = `(module ${READ} (memory (export "memory") 2 4) ${WORK} ${WAIT}
  (func (export "_start") (call $work) (call $wait)))`

/** Lets go of the instance that was kept longest ago, and no other: that of one process of a job. */
const evictOldest = (): void => freeWarmContinuations(warmContinuationInstances().bytes - 1)
/** A store after whose `left`-th next read or write this device lets go of instances it keeps (`lose`). */
class Evicting extends ContentAddressedStore {
  left = 0
  lose = (): void => freeWarmContinuations(0)
  private tick(): void { if (this.left > 0 && --this.left === 0) this.lose() }
  override async get(...args: Parameters<ContentAddressedStore['get']>): ReturnType<ContentAddressedStore['get']> {
    const found = await super.get(...args)
    this.tick()
    return found
  }
  override async put(...args: Parameters<ContentAddressedStore['put']>): Promise<string> {
    const hash = await super.put(...args)
    this.tick()
    return hash
  }
}

interface MachineOptions {
  readonly maxMemoryBytes?: number
  readonly packages?: Readonly<Record<string, string>>
  /** Files of the drive. */
  readonly files?: Readonly<Record<string, Uint8Array>>
  /** Of each step. */
  readonly quantumFuel?: number
}
async function machine(wat: string, { maxMemoryBytes = 4 * 65_536, packages = {}, files, quantumFuel = 400 }: MachineOptions = {}) {
  const store = new MemoryBytesStore(), fresh = () => new ContentAddressedStore({ store }), cas = new Evicting({ store })
  const context: Record<string, JsonValue> = files === undefined ? {} : { drive: { treeRoot: await makeDriveTree(cas, files) } }
  const refs = Object.fromEntries(await Promise.all(Object.entries(packages).map(async ([name, source]) => [name, casRef(await cas.put(wasm(source), [], 'public'))] as const)))
  const descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes, maxFuel: 100_000_000, packages: refs,
    program: await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm(wat), { allowWasi: true, maxMemoryBytes, residency: true }), 'public'),
  } as const
  const step = async (on: ContentAddressedStore, n: number, quantum: Record<string, JsonValue>) => (await executeWasiProcV3({
    cas: on, descriptor, partition: 'public', context,
    inputs: { timeMs: 1000 + n, elapsedMs: n, intentId: String(n).padStart(64, '0'), quantum: { entry: '_start', tty: { cols: 80, rows: 24, raw: true }, quantumFuel, ...quantum } },
  })).output as unknown as WasiProcV3QuantumOutput
  /** Every step to the end, typing a byte whenever it is waited for. `before` gives the store of each step. */
  const run = async (before: (n: number) => ContentAddressedStore = () => cas, first: Record<string, JsonValue> = {}) => {
    const outputs = [await step(before(1), 1, first)]
    for (let n = 2; n < 100 && outputs.at(-1)!.status === 'suspended'; n++) {
      const last = outputs.at(-1)!
      const waits = last.waitReason === 'stdin' || last.waitReason === 'input'
      outputs.push(await step(before(n), n, { checkpointRoot: last.checkpointRoot!, ...(waits ? { deliveries: [{ kind: 'stdin', data: 'x' }] } : {}) }))
    }
    expect(outputs.at(-1)!.status).toBe('exited')
    return outputs
  }
  const cold = () => { clearWarmContinuationInstances(); return fresh() }
  /** Whether the step that gave `out` saved no memory. */
  const noted = async (out: WasiProcV3QuantumOutput) => readReplayCheckpoint((await cas.get(parseCasRef(out.checkpointRoot!), 'public'))!) !== null
  return { cas, fresh, cold, step, run, noted }
}

describe('a noted step whose kept instance is gone', () => {
  it.each([
    // Older memory is saved: going on from it would be silently wrong
    ['after a saved checkpoint', COUNTER_WAT, { save: true }, {}],
    // No memory is saved at all: nothing to go on from
    ['with no saved checkpoint', DRIVE_AND_WORK_WAT, {}, { files: { 'in.txt': utf8('evict-me') } }],
  ] as const)('makes the steps again wherever in a step it is lost, %s', async (_name, wat, first, options) => {
    const m = await machine(wat, options), warm = await m.run(undefined, first)
    expect(warm.length).toBeGreaterThan(5)
    expect(warm[2]!.memoryRoot).toBeUndefined()
    resetPerfCounters()
    let fired = true
    for (let after = 1; fired && after < 200; after++) {
      clearWarmContinuationInstances()
      const lost = await m.run(n => {
        if (n === 4) m.cas.left = after
        if (n === 5) { fired = m.cas.left === 0; m.cas.left = 0 }
        return m.cas
      }, first)
      expect(lost, `evicted after ${after} store operations of step 4`).toEqual(warm)
    }
    expect(fired).toBe(false)
    expect(perfCounters()['wasi-proc-v3.kept-lost-restart']).toBeGreaterThan(0)
  })

  it('ends alike on a device that can keep no program at all', async () => {
    const m = await machine(COUNTER_WAT), warm = await m.run(undefined, { save: true })
    setWarmContinuationBytes(1)
    expect(await m.run(undefined, { save: true })).toEqual(warm)
    expect(await m.run(() => m.fresh(), { save: true })).toEqual(warm)
  })
})

describe('what a step saves after noted ones', () => {
  it.each([
    ['forks', FORK_LATE_WAT, {}],
    ['execs', EXEC_LATE_WAT, { packages: { b: EXECED_WAT } }],
  ] as const)('costs the same on a cold device where a process %s', async (_name, wat, options) => {
    const m = await machine(wat, options), warm = await m.run(undefined, { save: true })
    // Noted before, so the fork or exec goes on from memory that no checkpoint has
    expect(warm[1]).toMatchObject({ waitReason: 'quantum' })
    expect(warm[1]!.memoryRoot).toBeUndefined()
    expect(warm[1]!.processes).toBeUndefined()
    expect(warm.some(o => o.processes !== undefined)).toBe(true)
    clearWarmContinuationInstances()
    expect(await m.run(() => m.cold(), { save: true })).toEqual(warm)
  })
})

/** Adds 300 to the count at `$at`. */
const TALLY = `(func $tally (param $at i32) (local $i i32)
  (loop $w
    (i32.store (local.get $at) (i32.add (i32.load (local.get $at)) (i32.const 1)))
    (local.set $i (i32.add (local.get $i) (i32.const 1)))
    (br_if $w (i32.lt_u (local.get $i) (i32.const 300)))))`
const tally = (at: number, times = 1): string => `(call $tally (i32.const ${at}))`.repeat(times)
const JOB = `${READ} ${EXIT}
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "pipe" (func $pipe (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "proc_exec" (func $exec (param i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 2 4) (data (i32.const 96) "/pkg/c") ${TALLY} ${WAIT}
  ;; The PID (0 in the child) goes to 32
  (func $dofork (result i32) (drop (call $fork (i32.const 0) (i32.const 32))) (i32.load (i32.const 32)))
  (func $reap (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0))))
  ;; Ends with a sum of what the memory has, so memory that is older than the program's place in it shows
  (func $end (call $exit (i32.rem_u (i32.add (i32.add (i32.load (i32.const 4096)) (i32.load (i32.const 8192)))
    (i32.add (i32.load (i32.const 12288)) (i32.add (i32.load (i32.const 600)) (i32.shr_u (i32.load (i32.const 36)) (i32.const 8))))) (i32.const 251))))`

// A count made before the fork, which the copy reads only later; a pipe between the two; and each waits for input
// while the other is at rest
const PIPED_FORK_WAT = `(module ${JOB}
  (func (export "_start")
    ${tally(4096, 2)}
    (drop (call $pipe (i32.const 16) (i32.const 0)))
    (if (i32.eqz (call $dofork)) (then
      ${tally(8192, 2)}
      (i32.store (i32.const 0) (i32.const 4096)) (i32.store (i32.const 4) (i32.const 4))
      (drop (call $write (i32.load (i32.const 20)) (i32.const 0) (i32.const 1) (i32.const 8)))
      ${tally(8192, 2)}
      (call $wait)
      (call $end)))
    (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 4))
    (drop (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8)))
    ${tally(12288, 3)}
    (call $wait)
    (call $reap)
    (call $end)))`
const SPAWN_WAT = `(module ${JOB}
  (func (export "_start")
    ${tally(4096, 2)}
    (drop (call $spawn (i32.const 96) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))
    ${tally(4096, 2)}
    (call $wait)
    (call $reap)
    (call $end)))`
// As a shell runs a command: a copy that puts another program in its place, while the shell waits for it
const SHELL_WAT = `(module ${JOB}
  (func (export "_start")
    ${tally(4096, 2)}
    (if (i32.eqz (call $dofork)) (then
      ${tally(8192, 2)}
      (drop (call $exec (i32.const 96) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))
      (call $exit (i32.const 9))))
    (call $reap)
    ${tally(4096, 2)}
    (call $wait)
    (call $end)))`
const CHILD_WAT = `(module ${JOB}
  (func (export "_start") ${tally(8192, 4)} (call $wait) ${tally(8192, 2)} (call $end)))`
// The first process itself: its program's place is taken while its memory is in no checkpoint
const EXEC_WAT = `(module ${JOB}
  (func (export "_start")
    ${tally(4096, 2)}
    (drop (call $exec (i32.const 96) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0)))))`

// A count in the second page, which the copy reads only after steps in which it has been at rest
const LENT_WAT = `(module ${JOB}
  (func (export "_start")
    ${tally(70_000, 4)}
    (if (i32.eqz (call $dofork)) (then
      ${tally(8192, 6)}
      (call $exit (i32.rem_u (i32.load (i32.const 70000)) (i32.const 251)))))
    (call $reap)
    (call $exit (i32.shr_u (i32.load (i32.const 36)) (i32.const 8)))))`

const JOBS = [
  ['forks and pipes', PIPED_FORK_WAT, {}, 2],
  ['spawns', SPAWN_WAT, { packages: { c: CHILD_WAT } }, 2],
  ['runs a command as a shell does', SHELL_WAT, { packages: { c: CHILD_WAT } }, 2],
  ['execs', EXEC_WAT, { packages: { c: CHILD_WAT } }, 1],
] as const
/** The first step saves, so that what later ones note goes on from a checkpoint with memory. */
const SAVE = { save: true }

describe('the noted steps of a job of several processes, or of one after proc_exec', () => {
  it.each(JOBS)('save no memory, and cost the same wherever a later step is made, of a job that %s', async (_name, wat, options, processes) => {
    const m = await machine(wat, { ...options, quantumFuel: 1500 }), warm = await m.run(undefined, SAVE)
    const kinds = await Promise.all(warm.slice(0, -1).map(async out => [await m.noted(out), out.processes?.length ?? 0, out] as const))
    // Several noted steps of the job in a row, and a save after them that counts what they wrote
    const first = kinds.findIndex(([noted, count]) => noted && count === processes)
    expect(first).toBeGreaterThan(0)
    expect(kinds[first + 1]?.[0]).toBe(true)
    const save = kinds.findIndex(([noted], i) => i > first && !noted)
    expect(save).toBeGreaterThan(first)
    expect(kinds[save]![2].usage.pageWrites).toBeGreaterThan(0)
    for (const [noted, , out] of kinds) if (noted) expect(out).toMatchObject({ usage: { pageWrites: 0 } })

    expect(await m.run(() => m.cold(), SAVE)).toEqual(warm)
    // Cold for one step alone, each in turn: what was made again is gone on with where it was kept before, and the other way
    for (let at = 2; at <= warm.length; at++) expect(await m.run(n => n === at ? m.cold() : m.cas, SAVE), `cold at step ${at}`).toEqual(warm)
    for (const phase of [0, 1, 2]) expect(await m.run(n => n % 3 === phase ? m.cold() : m.cas, SAVE), `cold at every third, ${phase}`).toEqual(warm)
  }, 120_000)

  it.each(JOBS)('make the steps again when the instance of one process is lost, of a job that %s', async (_name, wat, options, processes) => {
    const m = await machine(wat, { ...options, quantumFuel: 1500 }), warm = await m.run(undefined, SAVE)
    const noted = await Promise.all(warm.map(async out => out.status === 'suspended' && m.noted(out)))
    // A noted step of the job with its predecessor noted, and each step that saves after a noted one
    const middle = warm.findIndex((out, i) => noted[i] && noted[i - 1] && (out.processes?.length ?? 0) === processes) + 1
    const saving = warm.flatMap((_, i) => noted[i - 1] && !noted[i] ? [i + 1] : [])
    expect(middle).toBeGreaterThan(1)
    expect(saving.length).toBeGreaterThan(0)
    m.cas.lose = evictOldest
    resetPerfCounters()
    for (const step of [middle, ...saving]) {
      let fired = true
      for (let after = 1; fired && after < 300; after++) {
        clearWarmContinuationInstances()
        const lost = await m.run(n => {
          if (n === step) m.cas.left = after
          if (n === step + 1) { fired = m.cas.left === 0; m.cas.left = 0 }
          return m.cas
        }, SAVE)
        if (step === warm.length) { fired = m.cas.left === 0; m.cas.left = 0 }
        expect(lost, `evicted after ${after} store operations of step ${step}`).toEqual(warm)
      }
      // And between two steps
      clearWarmContinuationInstances()
      expect(await m.run(n => { if (n === step) evictOldest(); return m.cas }, SAVE), `evicted before step ${step}`).toEqual(warm)
    }
    expect(perfCounters()['wasi-proc-v3.step-repeated']).toBeGreaterThan(0)
  }, 300_000)

  it('give a copy the pages that it has not read yet as they were when it was made', async () => {
    const m = await machine(LENT_WAT, { quantumFuel: 1500 }), warm = await m.run(undefined, SAVE)
    const noted = await Promise.all(warm.map(async out => out.status === 'suspended' && await m.noted(out) && out.processes?.length === 2))
    expect(noted.filter(Boolean).length).toBeGreaterThan(1)
    expect(warm.at(-1)).toMatchObject({ status: 'exited', exitCode: 1200 % 251 })
    expect(await m.run(() => m.cold(), SAVE)).toEqual(warm)
  }, 120_000)

  it('end alike on a device that can keep no program, or too few for all of them', async () => {
    const m = await machine(PIPED_FORK_WAT, { quantumFuel: 1500 }), warm = await m.run(undefined, SAVE)
    for (const bytes of [1, 3 * 65_536]) {
      clearWarmContinuationInstances()
      setWarmContinuationBytes(bytes)
      expect(await m.run(undefined, SAVE), `${bytes} bytes`).toEqual(warm)
    }
  }, 120_000)

  /** `children` copies, which each wait for input while their parent computes. */
  const many = (children: number): string => `(module ${JOB}
    (func (export "_start") (local $i i32)
      (loop $next
        (if (i32.eqz (call $dofork)) (then (call $wait) (call $exit (i32.const 0))))
        (br_if $next (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${children}))))
      (loop $on (br $on))))`

  it.each([[0, true], [1, false]] as const)('are of at most the protocol limit of processes (%i over it: noted %s)', async (over, noted) => {
    const m = await machine(many(REPLAY_MAX_PROCESSES - 1 + over), { quantumFuel: 20_000_000 })
    const out = await m.step(m.cas, 1, {})
    expect(out).toMatchObject({ waitReason: 'quantum' })
    expect(out.processes).toHaveLength(REPLAY_MAX_PROCESSES + over)
    expect(await m.noted(out)).toBe(noted)
    const next = await m.step(m.cas, 2, { checkpointRoot: out.checkpointRoot! })
    expect(await m.step(m.cold(), 2, { checkpointRoot: out.checkpointRoot! })).toEqual(next)
  }, 120_000)
})

describe('how much is repeated instead of saving', () => {
  it('follows the memory that would be saved, within bounds', () => {
    expect(replayQuantumFuel(0)).toBe(REPLAY_MAX_QUANTUM_FUEL)
    expect(replayQuantumFuel(512 << 20)).toBe((512 << 20) * REPLAY_FUEL_PER_BYTE)
    expect(replayQuantumFuel(2 ** 32)).toBe(REPLAY_MOST_QUANTUM_FUEL)
  })
})

// Threads of one process, each with a count of its own, taking turns by yielding; the first waits for the others
const THREADS = `(import "env" "memory" (memory 2 4 shared))
  (import "wasi" "thread-spawn" (func $start (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  ${TALLY}
  (func $work (param $at i32) (param $times i32)
    (loop $on (call $tally (local.get $at)) (drop (call $yield))
      (br_if $on (local.tee $times (i32.sub (local.get $times) (i32.const 1))))))
  (func $done (drop (i32.atomic.rmw.add (i32.const 48) (i32.const 1))) (drop (memory.atomic.notify (i32.const 48) (i32.const -1))))
  (func $join (param $threads i32) (local $n i32)
    (loop $on (local.set $n (i32.atomic.load (i32.const 48)))
      (if (i32.lt_u (local.get $n) (local.get $threads)) (then
        (drop (memory.atomic.wait32 (i32.const 48) (local.get $n) (i64.const -1))) (br $on)))))
  (func $end (call $exit (i32.rem_u (i32.add (i32.load (i32.const 4096)) (i32.add (i32.load (i32.const 8192)) (i32.load (i32.const 12288)))) (i32.const 251))))`

const THREADED = [
  ['several threads', `(module ${THREADS}
    (func (export "wasi_thread_start") (param i32) (param $at i32) (call $work (local.get $at) (i32.const 8)) (call $done))
    (func (export "_start")
      (drop (call $start (i32.const 4096))) (drop (call $start (i32.const 8192)))
      (call $work (i32.const 12288) (i32.const 8))
      (call $join (i32.const 2))
      (call $end)))`, 24 * 300 % 251],
  // The threads rest, saved nowhere, while the copy runs: a save then writes them from where they are kept
  ['threads that rest while a copy runs', `(module ${THREADS}
    (func (export "wasi_thread_start") (param i32) (param $at i32)
      (call $work (local.get $at) (i32.const 2))
      (loop $on (if (i32.eqz (i32.atomic.load (i32.const 60))) (then
        (drop (memory.atomic.wait32 (i32.const 60) (i32.const 0) (i64.const -1))) (br $on))))
      (call $work (local.get $at) (i32.const 2)) (call $done))
    (func (export "_start")
      (drop (call $start (i32.const 4096)))
      (call $work (i32.const 8192) (i32.const 4))
      (drop (call $fork (i32.const 0) (i32.const 32)))
      (if (i32.eqz (i32.load (i32.const 32))) (then (call $work (i32.const 12288) (i32.const 20)) (call $exit (i32.const 0))))
      (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
      (i32.atomic.store (i32.const 60) (i32.const 1)) (drop (memory.atomic.notify (i32.const 60) (i32.const -1)))
      (call $join (i32.const 1))
      (call $end)))`, 8 * 300 % 251],
] as const

describe('the noted steps of a job with threads', () => {
  it.each(THREADED)('save no memory and go on alike wherever they are made or saved, of %s', async (_name, wat, exitCode) => {
    const m = await machine(wat, { quantumFuel: 1500 }), warm = await m.run(undefined, SAVE)
    expect(warm.at(-1)).toMatchObject({ exitCode })
    const noted = await Promise.all(warm.slice(0, -1).map(out => m.noted(out)))
    expect(noted.filter(Boolean).length).toBeGreaterThan(4)
    for (const [i, out] of warm.slice(0, -1).entries()) if (noted[i]) expect(out.usage.pageWrites).toBe(0)

    expect(await m.run(() => m.cold(), SAVE)).toEqual(warm)
    for (let at = 2; at <= warm.length; at++) expect(await m.run(n => n === at ? m.cold() : m.cas, SAVE), `cold at step ${at}`).toEqual(warm)

    // A save asked for after noted steps writes each thread's stack, and a device that has nothing kept goes on from it
    for (let at = 2; at < warm.length; at++) {
      clearWarmContinuationInstances()
      let out = await m.step(m.cas, 1, SAVE)
      for (let n = 2; n < 100 && out.status === 'suspended'; n++) {
        out = await m.step(n === at + 1 ? m.cold() : m.cas, n, { checkpointRoot: out.checkpointRoot!, ...(n === at ? { save: true } : {}) })
      }
      expect(out, `saved at step ${at}`).toMatchObject({ status: 'exited', exitCode })
    }
  }, 120_000)
})
