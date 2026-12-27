import binaryen from 'binaryen'
import { describe, expect, it, type TestContext } from 'vitest'
import {
  clearPureWasiProcV3Memo, putWasiProcV3Descriptor, putWasmContinuationProgram,
  seedStandardModules, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
} from '@chronolog/materializer'
import { createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import type { JsonValue } from '@chronolog/protocol'
import { MemoryBytesStore, putPackageDag } from '@chronolog/records'
import { compileWasmContinuation } from '../../materializer/src/wasm-continuation-compiler.js'

// A row of the process tree is a job (docs/WASI_PROCESSES.md, "A long-running job"): its first process and all that
// come of it, which take turns within its steps. Every replica folds the same tree.

const SLACK_MS = 2_500
/** Enough to start a process and run a little of it. */
const QUANTUM = 2_000_000
const MEMORY = { maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024 }

interface ProcessRow {
  readonly pid: string
  readonly status: string
  readonly exitCode: number | null
  readonly fuelUsed: string
  readonly step: number
  readonly waitReason: string | null
  readonly signal?: number
  readonly processes?: readonly { readonly pid: number; readonly ppid: number; readonly state: string }[]
}

function wasm(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  module.setFeatures(binaryen.Features.All)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

// Spawns `/pkg/<command>`, waits for it and exits with its exit code, or 64 + the signal that
// ended it. With `ignore`, it exports a `raise` that ignores every signal. With `maxFuel`, the child
// may use no more than that.
function parent(command: string, handler: 'none' | 'ignore', maxFuel?: number): Uint8Array {
  const path = `/pkg/${command}`
  return wasm(`(module
    (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (memory (export "memory") 1)
    (data (i32.const 64) "${path}")
    ${handler === 'ignore' ? '(func (export "raise") (param $sig i32) (result i32) (i32.const 0))' : ''}
    (func (export "_start") (local $rc i32) (local $status i32)
      (i32.store (i32.const 32) (i32.const 5)) (i32.store (i32.const 36) (i32.const ${maxFuel ?? 0}))
      (local.set $rc (call $spawn (i32.const 64) (i32.const ${path.length}) (i32.const 0) (i32.const 0) (i32.const 32) (i32.const ${maxFuel === undefined ? 0 : 1}) (i32.const 16)))
      (if (local.get $rc) (then (call $exit (i32.add (i32.const 100) (local.get $rc)))))
      (local.set $rc (call $wait (i32.load (i32.const 16)) (i32.const 20) (i32.const 0)))
      (if (local.get $rc) (then (call $exit (i32.add (i32.const 200) (local.get $rc)))))
      (local.set $status (i32.load (i32.const 20)))
      (if (i32.and (local.get $status) (i32.const 127))
        (then (call $exit (i32.add (i32.const 64) (i32.and (local.get $status) (i32.const 127))))))
      (call $exit (i32.shr_u (local.get $status) (i32.const 8)))))`)
}

const HELLO = wasm(`(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 64) "hi\\n")
  (func (export "_start")
    (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 3))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
    (call $exit (i32.const 3))))`)

const LOOP = wasm(`(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "_start") (local $i i32) (loop $l (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $l))))`)

// Counts to 2,000,000, more than one step of a desktop's terminal may use, and exits with 5.
const COUNT = wasm(`(module
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (func (export "_start") (local $i i32)
    (loop $l (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 2000000))))
    (call $exit (i32.const 5))))`)

// Exits with ten times its PID plus its parent's, as `proc_ids` gives them.
const WHO = wasm(`(module
  (import "wasi_ext" "proc_ids" (func $ids (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (func (export "_start")
    (drop (call $ids (i32.const 0)))
    (call $exit (i32.add (i32.mul (i32.load (i32.const 0)) (i32.const 10)) (i32.load (i32.const 4))))))`)

// Spawns and reaps 130 children, then spawns children without reaping them
// until a spawn fails: exits with how many it spawned then, or 99 if none failed or not with EAGAIN.
const MANY = wasm(`(module
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 64) "/pkg/whoin")
  (func (export "_start") (local $i i32) (local $rc i32)
    (loop $reaped
      (local.set $rc (call $spawn (i32.const 64) (i32.const 10) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 16)))
      (if (local.get $rc) (then (call $exit (i32.add (i32.const 100) (local.get $rc)))))
      (local.set $rc (call $wait (i32.load (i32.const 16)) (i32.const 20) (i32.const 0)))
      (if (local.get $rc) (then (call $exit (i32.add (i32.const 150) (local.get $rc)))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $reaped (i32.lt_u (local.get $i) (i32.const 130))))
    (local.set $i (i32.const 0))
    (block $full (loop $kept
      (local.set $rc (call $spawn (i32.const 64) (i32.const 10) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 16)))
      (br_if $full (local.get $rc))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $kept (i32.lt_u (local.get $i) (i32.const 200)))))
    (if (i32.ne (local.get $rc) (i32.const 6)) (then (call $exit (i32.const 99))))
    (call $exit (local.get $i))))`)

async function fixture(context: TestContext) {
  clearPureWasiProcV3Memo()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const identity = createLogIdentity()
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK_MS, intervalMs: 0 }),
    creator: identity, creatorAccountId: 'owner', domains: [{ domain: 'os', isDefaultDomain: true, topics: ['procs', 'vfs'] }],
  })
  const app = await LogApplicationSession.open({
    genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
    derive: { policy: { mode: 'execute' }, attest: 'all' },
  })
  context.onTestFinished(() => app.close())
  await app.sync()
  const std = await seedStandardModules(app.cas)
  const stoppable = async (bytes: Uint8Array) =>
    putWasmContinuationProgram(app.cas, await compileWasmContinuation(bytes, { ...MEMORY, allowWasi: true, polls: 'io+fuel' }))
  // A package command with a stoppable build ready, and one without, which whoever runs it makes
  const pkg = async (name: string, bytes: Uint8Array, options: { readonly build?: boolean; readonly maxFuel?: number } = {}) =>
    (await putPackageDag(app.cas, {
      name, runtime: 'wasi-proc-v3', files: { [`bin/${name}.wasm`]: bytes },
      tool: {
        bin: { [name]: `bin/${name}.wasm` },
        ...(options.build !== false ? { continuation: { [name]: await stoppable(bytes) } } : {}),
        ...(options.maxFuel !== undefined ? { limits: { maxFuel: options.maxFuel } } : {}),
      },
    })).ref
  const packages: Record<string, string> = {
    hello: await pkg('hello', HELLO),
    inline: await pkg('inline', HELLO, { build: false }),
    loop: await pkg('loop', LOOP),
    short: await pkg('short', LOOP, { maxFuel: 3 * QUANTUM }),
    count: await pkg('count', COUNT),
    who: await pkg('who', WHO),
    whoin: await pkg('whoin', WHO, { build: false }),
    mid: await pkg('mid', parent('who', 'none')),
  }
  const descriptors: Record<string, string> = {}
  for (const [name, bytes] of Object.entries({
    hello: parent('hello', 'none'), inline: parent('inline', 'none'), loop: parent('loop', 'none'),
    deaf: parent('loop', 'ignore'), count: parent('count', 'none'), short: parent('short', 'ignore'), given: parent('loop', 'none', 3 * QUANTUM),
    who: parent('who', 'none'), mid: parent('mid', 'none'), whoin: parent('whoin', 'none'), many: MANY,
  })) {
    descriptors[name] = await putWasiProcV3Descriptor(app.cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: await stoppable(bytes), maxMemoryBytes: MEMORY.maxMemoryBytes, maxFuel: 1_000_000_000,
    })
  }
  expect((await app.session.bindTopic({
    domain: 'os', topic: 'procs', module: std['chronolog/proc-tree']!, imports: std,
    config: { derive: { descriptors: Object.values(descriptors) } },
  })).ok).toBe(true)
  await app.sync()
  const tree = (session = app) => session.query<ProcessRow[]>('procs', { query: 'tree', arguments: {} })
  const row = async (pid: string) => (await tree()).find(p => p.pid === pid)
  const get = (pid: string) => app.query<Record<string, JsonValue>>('procs', { query: 'get', arguments: { pid } })
  async function send(command: string, args: Record<string, JsonValue>) {
    const op = await app.submit({ updates: [{ topic: 'procs', input: { command, arguments: args } }] })
    await app.sync()
    return op.materialized()
  }
  /** Steps of `pid` while it is busy, `most` at most. */
  const stepped = async (pid: string, most: number) => {
    for (let i = 0; i < most && (await row(pid))?.status === 'yielded'; i++) expect(await send('step', { pid })).toMatchObject({ outcome: 'accepted' })
    return row(pid)
  }
  const spawn = (pid: string, program: string, halt: Record<string, JsonValue> = {}, extra: Record<string, JsonValue> = {}) => send('spawn', {
    pid, descriptorRef: descriptors[program]!, argv: [pid], packages, tty: { cols: 80, rows: 24 },
    halt: { mode: 'quantum', fuelPolicy: 'per-transition', maxFuel: 1_000_000_000, quantumFuel: QUANTUM, ...halt }, ...extra,
  })
  async function reopen(mode: 'execute' | 'trust') {
    const replica = await LogApplicationSession.open({
      genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: { policy: mode === 'execute' ? { mode } : { mode, trustedSigners: '*', threshold: 1 }, attest: false },
    })
    context.onTestFinished(() => replica.close())
    await replica.sync()
    expect(replica.session.interruptedFolds.size).toBe(0)
    return replica
  }
  /** Every replica that reads the log from its start has the same tree. */
  const agrees = async () => {
    const final = await tree()
    for (const mode of ['execute', 'trust'] as const) expect(await tree(await reopen(mode))).toEqual(final)
  }
  return { tree, row, get, send, spawn, stepped, agrees }
}

describe('a job of several processes', () => {
  it('runs a child beside its parent in one step, and has one row for what both did', async context => {
    const { tree, get, spawn, agrees } = await fixture(context)
    for (const [pid, program] of [['run', 'hello'], ['made', 'inline']] as const) {
      expect(await spawn(pid, program)).toMatchObject({ outcome: 'accepted' })
      const job = await get(pid)
      expect(job).toMatchObject({ status: 'exited', exitCode: 3, step: 1, stdout: 'hi\r\n', stdoutDelta: 'hi\r\n' })
      expect(job).not.toHaveProperty('processes')
      // It paid for the start of the child
      expect(Number(job.fuelUsed)).toBeGreaterThan(1_000_000)
    }
    expect((await tree()).map(({ pid }) => pid).sort()).toEqual(['made', 'run'])
    await agrees()
  })

  it("numbers a job's processes as one tree: each sees its own PID and its parent's, and no two share one", async context => {
    const { row, spawn, stepped, agrees } = await fixture(context)
    // The job is PID 1; its child has the PID its posix_spawn returned, and its own child the next one
    for (const [pid, program, exitCode] of [['one', 'who', 21], ['two', 'mid', 32], ['three', 'whoin', 21]] as const) {
      expect(await spawn(pid, program)).toMatchObject({ outcome: 'accepted' })
      expect(await stepped(pid, 4)).toMatchObject({ status: 'exited', exitCode })
    }
    // PIDs go on past 129; the nearest refusal: the 129th child not yet reaped fails with EAGAIN.
    expect(await spawn('many', 'many', { quantumFuel: 400_000_000 })).toMatchObject({ outcome: 'accepted' })
    expect(await row('many')).toMatchObject({ status: 'exited', exitCode: 128 })
    await agrees()
  })

  it('gives Ctrl-C to all processes at the terminal: the child stops, and its parent decides for itself', async context => {
    const { row, send, spawn, agrees } = await fixture(context)
    expect(await spawn('job', 'loop')).toMatchObject({ outcome: 'accepted' })
    expect(await send('step', { pid: 'job' })).toMatchObject({ outcome: 'accepted' })
    // The child is still in its first turn, which is longer than these steps: its parent has yet to come to its `waitpid`
    expect(await row('job')).toMatchObject({ status: 'yielded', waitReason: 'quantum', processes: [{ pid: 1, ppid: 0, state: 'ready' }, { pid: 2, ppid: 1, state: 'ready' }] })
    // Both end by SIGINT's default action
    expect(await send('deliver', { pid: 'job', kind: 'stdin', data: '\x03', step: true })).toMatchObject({ outcome: 'accepted' })
    expect(await row('job')).toMatchObject({ status: 'exited', exitCode: 130, signal: 2, step: 3 })
    // A parent whose handler ignores SIGINT hears how its child ended (WIFSIGNALED), and goes on
    expect(await spawn('deaf', 'deaf')).toMatchObject({ outcome: 'accepted' })
    expect(await send('signal', { pid: 'deaf', signal: 'SIGINT', step: true })).toMatchObject({ outcome: 'accepted' })
    expect(await row('deaf')).toMatchObject({ status: 'exited', exitCode: 66 })
    // SIGKILL ends the job with all in it
    expect(await spawn('gone', 'loop')).toMatchObject({ outcome: 'accepted' })
    expect(await send('signal', { pid: 'gone', signal: 'SIGKILL' })).toMatchObject({ outcome: 'accepted' })
    expect(await row('gone')).toMatchObject({ status: 'killed', exitCode: 137 })
    expect(await row('gone')).not.toHaveProperty('processes')
    // The nearest refusal: a signal to a job that has ended.
    expect(await send('signal', { pid: 'gone', signal: 'SIGINT' })).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:already_terminated' })
    await agrees()
  })

  it('stops a child at its budget with SIGXCPU, and its parent goes on; what they share ends the job', async context => {
    const { get, send, spawn, stepped, agrees } = await fixture(context)
    const budget = { capabilities: { fuelBudget: 100 * QUANTUM } }
    // Its package's budget, and the one its parent started it with
    for (const [pid, program] of [['own', 'short'], ['given', 'given']] as const) {
      expect(await spawn(pid, program, {}, budget)).toMatchObject({ outcome: 'accepted' })
      expect(await stepped(pid, 6)).toMatchObject({ status: 'exited', exitCode: 64 + 24 })
      expect(Number((await get(pid)).fuelUsed)).toBeGreaterThan(3 * QUANTUM)
      expect(Number((await get(pid)).fuelUsed)).toBeLessThan(4 * QUANTUM)
    }
    // The nearest refusal: the job's own budget is less, and there is nothing left to go on with
    expect(await spawn('shared', 'short', {}, { capabilities: { fuelBudget: 2 * QUANTUM } })).toMatchObject({ outcome: 'accepted' })
    expect(await send('step', { pid: 'shared' })).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:wasi:wasm_continuation_fuel_exhausted' })
    await agrees()
  })

  it('goes on for any number of steps where each renews what it may use, but for a child with a budget for its life', async context => {
    const { row, get, send, spawn, stepped, agrees } = await fixture(context)
    expect(await spawn('build', 'count', { maxFuel: 12_000_000, quantumFuel: 6_000_000 })).toMatchObject({ outcome: 'accepted' })
    expect(await stepped('build', 8)).toMatchObject({ status: 'exited', exitCode: 5 })
    expect(Number((await get('build')).fuelUsed)).toBeGreaterThan(12_000_000)
    // One that never ends goes on past that too, until Ctrl-C
    expect(await spawn('endless', 'deaf', { maxFuel: 2 * QUANTUM })).toMatchObject({ outcome: 'accepted' })
    expect(await stepped('endless', 4)).toMatchObject({ status: 'yielded', step: 5 })
    expect(await send('signal', { pid: 'endless', signal: 'SIGINT', step: true })).toMatchObject({ outcome: 'accepted' })
    expect(await row('endless')).toMatchObject({ status: 'exited', exitCode: 66 })
    expect(await spawn('limited', 'short', { maxFuel: 2 * QUANTUM })).toMatchObject({ outcome: 'accepted' })
    expect(await stepped('limited', 6)).toMatchObject({ status: 'exited', exitCode: 64 + 24 })
    await agrees()
  })
})
