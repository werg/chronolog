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

// A job's children are processes of its own group (docs/WASI_PROCESSES.md): a job compiled with
// `polls: 'io+fuel'` that spawns a package command with a stoppable build gets a child process,
// sliced like the job. The job's `waitpid` waits for it, Ctrl-C reaches the job's foreground chain,
// and the child's budget comes out of what the job has left. Every replica folds the same tree.

const SLACK_MS = 2_500
const QUANTUM = 200_000
const MEMORY = { maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024 }

interface ProcessRow {
  readonly pid: string
  readonly status: string
  readonly exitCode: number | null
  readonly fuelUsed: string
  readonly step: number
  readonly waitReason: string | null
  readonly command?: string
  readonly signal?: number
}

function wasm(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  module.setFeatures(binaryen.Features.All)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

// Spawns `/pkg/<command>`, waits for it and exits with its exit code, or 64 + the signal that
// ended it. With `ignore`, it exports a `raise` that ignores every signal.
function parent(command: string, handler: 'none' | 'ignore'): Uint8Array {
  const path = `/pkg/${command}`
  return wasm(`(module
    (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (memory (export "memory") 1)
    (data (i32.const 64) "${path}")
    ${handler === 'ignore' ? '(func (export "raise") (param $sig i32) (result i32) (i32.const 0))' : ''}
    (func (export "_start") (local $rc i32) (local $status i32)
      (local.set $rc (call $spawn (i32.const 64) (i32.const ${path.length}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 16)))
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

async function fixture(context: TestContext) {
  clearPureWasiProcV3Memo()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const identity = createLogIdentity({ accountId: 'owner' })
  const genesis = await createLog(host, { settlement: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
    creator: identity, domains: [{ domain: 'os', label: 'public', isDefaultDomain: true, topics: ['procs', 'vfs'] }],
  })
  const app = await LogApplicationSession.open({
    genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
    derive: { policy: { mode: 'execute' }, attest: true },
  })
  context.onTestFinished(() => app.close())
  await app.sync()
  const std = await seedStandardModules(app.cas)
  const stoppable = async (bytes: Uint8Array) =>
    putWasmContinuationProgram(app.cas, await compileWasmContinuation(bytes, { ...MEMORY, allowWasi: true, polls: 'io+fuel' }))
  // A package command with a stoppable build, and one without (it runs inside its parent's step).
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
  }
  const descriptors: Record<string, string> = {}
  for (const [name, bytes] of Object.entries({
    hello: parent('hello', 'none'), inline: parent('inline', 'none'), loop: parent('loop', 'none'),
    deaf: parent('loop', 'ignore'), short: parent('short', 'ignore'),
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
  return { tree, row, get, send, spawn, reopen }
}

describe("a job's children are processes", () => {
  it('runs a child as a process its parent waits for, in the same fact, and keeps a child without a stoppable build inline', async context => {
    const { tree, row, get, spawn, reopen } = await fixture(context)
    expect(await spawn('run', 'hello')).toMatchObject({ outcome: 'accepted' })
    // The parent spawned, waited, and went on when the child ended: one fact.
    expect(await row('run.2')).toMatchObject({ pid: 'run.2', command: 'hello', status: 'exited', exitCode: 3, step: 1 })
    expect(await row('run')).toMatchObject({ pid: 'run', status: 'exited', exitCode: 3, step: 2 })
    const job = await get('run')
    // The child's output joins the parent's; the parent paid what the child used.
    expect(job).toMatchObject({ stdout: 'hi\r\n', stdoutDelta: 'hi\r\n', reserved: '0' })
    const child = await get('run.2')
    expect(BigInt(job.fuelUsed as string)).toBeGreaterThan(BigInt(child.fuelUsed as string))
    // The nearest refusal: a command without a stoppable build runs inside the step, as before.
    expect(await spawn('old', 'inline')).toMatchObject({ outcome: 'accepted' })
    expect(await row('old')).toMatchObject({ status: 'exited', exitCode: 3, step: 1 })
    expect(await row('old.2')).toBeUndefined()
    const final = await tree()
    for (const mode of ['execute', 'trust'] as const) expect(await tree(await reopen(mode))).toEqual(final)
  })

  it("sends Ctrl-C to the job's foreground chain: the child stops at its next slice, and the parent decides", async context => {
    const { tree, row, send, spawn, reopen } = await fixture(context)
    expect(await spawn('job', 'loop')).toMatchObject({ outcome: 'accepted' })
    expect(await row('job')).toMatchObject({ status: 'waiting', waitReason: 'child', step: 1 })
    expect(await row('job.2')).toMatchObject({ command: 'loop', status: 'yielded', step: 1 })
    expect(await send('step', { pid: 'job.2' })).toMatchObject({ outcome: 'accepted' })
    expect(await row('job.2')).toMatchObject({ status: 'yielded', step: 2 })
    // Ctrl-C at the job's terminal reaches the child that reads it; both end by SIGINT's default action.
    expect(await send('deliver', { pid: 'job', kind: 'stdin', data: '\x03', step: true })).toMatchObject({ outcome: 'accepted' })
    expect(await row('job.2')).toMatchObject({ status: 'exited', exitCode: 130, signal: 2, step: 3 })
    expect(await row('job')).toMatchObject({ status: 'exited', exitCode: 130, signal: 2, step: 2 })
    // A parent whose handler ignores SIGINT sees its child stopped by it (WIFSIGNALED) and goes on.
    expect(await spawn('deaf', 'deaf')).toMatchObject({ outcome: 'accepted' })
    expect(await send('signal', { pid: 'deaf', signal: 'SIGINT', step: true })).toMatchObject({ outcome: 'accepted' })
    expect(await row('deaf.2')).toMatchObject({ status: 'exited', exitCode: 130, signal: 2 })
    expect(await row('deaf')).toMatchObject({ status: 'exited', exitCode: 66 })
    // SIGKILL ends a job and the children it started.
    expect(await spawn('gone', 'loop')).toMatchObject({ outcome: 'accepted' })
    expect(await send('signal', { pid: 'gone', signal: 'SIGKILL' })).toMatchObject({ outcome: 'accepted' })
    expect(await row('gone')).toMatchObject({ status: 'killed', exitCode: 137 })
    expect(await row('gone.2')).toMatchObject({ status: 'killed', exitCode: 137 })
    // The nearest refusal: a signal to a child that has ended.
    expect(await send('signal', { pid: 'job.2', signal: 'SIGINT' })).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:already_terminated' })
    const final = await tree()
    for (const mode of ['execute', 'trust'] as const) expect(await tree(await reopen(mode))).toEqual(final)
  })

  it("takes a child's budget out of what its parent has left, and stops a child at it with SIGXCPU", async context => {
    const { tree, row, get, send, spawn, reopen } = await fixture(context)
    const budget = { capabilities: { fuelBudget: 100 * QUANTUM } }
    // Its package's budget is less than the parent's rest: the parent sets it aside while it runs.
    expect(await spawn('own', 'short', {}, budget)).toMatchObject({ outcome: 'accepted' })
    expect(await get('own')).toMatchObject({ reserved: String(3 * QUANTUM), waitReason: 'child' })
    // Its budget is used up in a few slices: it ends with SIGXCPU, and the parent learns it and goes on.
    for (let i = 0; i < 4 && (await row('own.2'))?.status === 'yielded'; i++) {
      expect(await send('step', { pid: 'own.2' })).toMatchObject({ outcome: 'accepted' })
    }
    expect(await row('own.2')).toMatchObject({ status: 'killed', signal: 24, exitCode: 152 })
    expect(await row('own')).toMatchObject({ status: 'exited', exitCode: 88 })
    const job = await get('own')
    expect(job).toMatchObject({ reserved: '0' })
    expect(BigInt(job.fuelUsed as string)).toBeGreaterThanOrEqual(BigInt((await get('own.2')).fuelUsed as string))
    // The nearest refusal: a child given the rest of its parent's budget that uses it ends the parent too.
    expect(await spawn('shared', 'short', {}, { capabilities: { fuelBudget: 2 * QUANTUM } })).toMatchObject({ outcome: 'accepted' })
    for (let i = 0; i < 3 && (await row('shared.2'))?.status === 'yielded'; i++) {
      expect(await send('step', { pid: 'shared.2' })).toMatchObject({ outcome: 'accepted' })
    }
    expect(await row('shared.2')).toMatchObject({ status: 'killed', signal: 24 })
    expect(await row('shared')).toMatchObject({ status: 'killed', signal: 24 })
    const final = await tree()
    for (const mode of ['execute', 'trust'] as const) expect(await tree(await reopen(mode))).toEqual(final)
  })
})
