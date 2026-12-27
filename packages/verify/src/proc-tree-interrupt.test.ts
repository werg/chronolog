import binaryen from 'binaryen'
import { describe, expect, it, vi, type TestContext } from 'vitest'
import * as authoring from '../../peer-session/src/log-session-authoring.js'
import {
  clearPureWasiProcV3Memo, putWasiProcV3Descriptor, putWasmContinuationProgram,
  seedStandardModules, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
} from '@chronolog/materializer'
import { createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy, stateRootOf } from '@chronolog/peer-session'
import { connectLogApplication, serveLogApplication } from '@chronolog/peer-session/log-service'
import type { JsonValue } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { compileWasmContinuation } from '../../materializer/src/wasm-continuation-compiler.js'

// Every runaway program is stoppable: a job compiled to stop where it waits and at fuel slices
// (`polls: 'io+fuel'`) runs in bounded steps, and Ctrl-C (a queued SIGINT) lands at the next step's
// boundary. The boundary is a fuel count and the signal a recorded input, so the executing replica,
// a replica that trusts the claims and a replica reopened from its store all agree on where it landed.

const SLACK_MS = 2_500
const QUANTUM = 200_000

interface ProcessRow {
  readonly pid: string
  readonly status: string
  readonly exitCode: number | null
  readonly fuelUsed: string
  readonly step: number
  readonly stdout: string
  readonly stateRoot: string
}

type Program = 'none' | 'ignore' | 'deep' | 'bottomless'

/** `deep` counts in the 3,000th nested call and exits with 7 if every call returned to its caller; `bottomless` counts first, then nests for ever. */
const nesting = (program: 'deep' | 'bottomless'): string => `(module
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32))) (memory (export "memory") 1)
  (func $down (param $n i32) (result i32) (local $i i32)
    (if (i32.eqz (local.get $n)) (then (loop $l (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 400000)))) (return (i32.const 0))))
    (i32.add (i32.const 1) (call $down ${program === 'deep' ? '(i32.sub (local.get $n) (i32.const 1))' : '(local.get $n)'})))
  (func (export "_start") ${program === 'deep' ? '' : '(drop (call $down (i32.const 0)))'} (if (i32.eq (call $down (i32.const 3000)) (i32.const 3000)) (then (call $exit (i32.const 7))))))`

function spin(raise: Program): Uint8Array {
  const module = binaryen.parseText(raise === 'deep' || raise === 'bottomless' ? nesting(raise) : `(module
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    ${raise === 'ignore' ? '(func (export "raise") (param $sig i32) (result i32) (i32.const 0))' : ''}
    (func (export "_start") (local $i i32) (loop $l (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $l))))`)
  module.setFeatures(binaryen.Features.All)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

async function fixture(context: TestContext) {
  clearPureWasiProcV3Memo()
  const memory = { maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024 }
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
  const descriptors: Record<string, string> = {}
  for (const raise of ['none', 'ignore', 'deep', 'bottomless'] as const) {
    const program = await compileWasmContinuation(spin(raise), { ...memory, allowWasi: true, polls: 'io+fuel' })
    descriptors[raise] = await putWasiProcV3Descriptor(app.cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: await putWasmContinuationProgram(app.cas, program), maxMemoryBytes: memory.maxMemoryBytes, maxFuel: 1_000_000_000,
    })
  }
  expect((await app.session.bindTopic({
    domain: 'os', topic: 'procs', module: std['chronolog/proc-tree']!, imports: std,
    config: { derive: { descriptors: Object.values(descriptors) } },
  })).ok).toBe(true)
  await app.sync()
  const tree = (session = app) => session.query<ProcessRow[]>('procs', { query: 'tree', arguments: {} })
  const row = async (pid: string) => (await tree()).find(p => p.pid === pid)
  async function send(command: string, args: Record<string, JsonValue>) {
    const op = await app.submit({ updates: [{ topic: 'procs', input: { command, arguments: args } }] })
    await app.sync()
    return op.materialized()
  }
  const spawnArgs = (pid: string, raise: Program): Record<string, JsonValue> => ({
    pid, descriptorRef: descriptors[raise]!, argv: [pid],
    halt: { mode: 'quantum', fuelPolicy: 'per-transition', maxFuel: 1_000_000_000, quantumFuel: QUANTUM },
  })
  const spawn = (pid: string, raise: Program) => send('spawn', spawnArgs(pid, raise))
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
  return { app, tree, row, send, spawn, spawnArgs, reopen }
}

it('reuses speculative work across process intents without changing fuel or trusted and executing replay', async context => {
  const { app, tree, spawn, reopen } = await fixture(context)
  const pid = 'speculative'
  expect(await spawn(pid, 'none')).toMatchObject({ outcome: 'accepted' })
  const updates = [{ topic: 'procs', input: { command: 'deliver', arguments: { pid, kind: 'stdin', data: 'a', step: true } } }]
  const before = await tree()
  const preview = await app.simulate({ operationId: 'draft', updates })
  expect(preview.outcomes[0]?.outcome).toBe('accepted')
  expect(await tree()).toEqual(before)
  const runs = app.costs().instantiations
  const op = await app.submit({ operationId: 'commit', updates, attest: true })
  expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
  expect(app.costs().instantiations).toBe(runs)
  await app.sync()
  const result = await tree()
  expect(result[0]!.step).toBe(before[0]!.step + 1)
  expect(BigInt(result[0]!.fuelUsed)).toBeGreaterThan(BigInt(before[0]!.fuelUsed))
  const engine = app.session.getEngine('os')
  for (const mode of ['execute', 'trust'] as const) {
    clearPureWasiProcV3Memo()
    const reader = await reopen(mode)
    expect(await tree(reader)).toEqual(result)
    const replay = reader.session.getEngine('os')
    expect(stateRootOf(replay)).toBe(stateRootOf(engine))
    expect(replay.listOutcomes()).toEqual(engine.listOutcomes())
    if (mode === 'trust') expect(reader.costs().trustedSteps).toBeGreaterThan(0)
  }
})

describe('stopping a runaway job', () => {
  it('rejects a stale interrupt before a quantum and accepts the current process across unrelated work', async context => {
    const { app, send, spawn, reopen } = await fixture(context)
    const pid = 'target'
    const read = (reader = app) => reader.query<{ stateRoot: string; incarnation: number; step: number; status: string }>('procs', { query: 'get', arguments: { pid } })
    expect(await app.query('procs', { query: 'describe', arguments: {} })).toMatchObject({ supportsExpectedProcess: true })
    expect(await spawn(pid, 'none')).toMatchObject({ outcome: 'accepted' })
    const before = await read()
    expect(await send('step', { pid })).toMatchObject({ outcome: 'accepted' })
    const current = await read()
    const interrupt = ({ stateRoot, incarnation }: typeof current) =>
      send('signal', { pid, signal: 'SIGINT', step: true, expectedProcess: { stateRoot, incarnation } })
    expect(await interrupt(before)).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:state_moved' })
    expect(await read()).toEqual(current)
    expect(await spawn('unrelated', 'ignore')).toMatchObject({ outcome: 'accepted' })
    expect(await interrupt(current)).toMatchObject({ outcome: 'accepted' })
    const ended = await read()
    expect(ended).toMatchObject({ status: 'exited', step: current.step + 1 })
    for (const mode of ['execute', 'trust'] as const) expect(await read(await reopen(mode))).toEqual(ended)
  })

  it('lands a SIGINT at the next fuel boundary of a never-waiting job, identically on every replica', async context => {
    const { tree, row, send, spawn, reopen } = await fixture(context)
    // Spawning runs the first slice: the job is still busy, but the step ended.
    expect(await spawn('loop', 'none')).toMatchObject({ outcome: 'accepted' })
    expect(await spawn('deaf', 'ignore')).toMatchObject({ outcome: 'accepted' })
    expect(await send('step', { pid: 'loop' })).toMatchObject({ outcome: 'accepted' })
    const busy = await row('loop')
    expect(busy).toMatchObject({ pid: 'loop', status: 'yielded', step: 2 })
    expect(Number(busy!.fuelUsed)).toBeGreaterThanOrEqual(2 * QUANTUM)
    expect(Number(busy!.fuelUsed)).toBeLessThan(2 * QUANTUM + 128)
    // Ctrl-C: the job has no handler, so SIGINT's default action ends it where it resumes.
    expect(await send('signal', { pid: 'loop', signal: 'SIGINT', step: true })).toMatchObject({ outcome: 'accepted' })
    const ended = await row('loop')
    expect(ended).toMatchObject({ pid: 'loop', status: 'exited', exitCode: 130, step: 3, fuelUsed: busy!.fuelUsed })
    // The nearest refusals: a signal to a finished process, and a job whose handler ignores SIGINT.
    expect(await send('signal', { pid: 'loop', signal: 'SIGINT', step: true })).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:already_terminated' })
    expect(await send('signal', { pid: 'deaf', signal: 'SIGINT', step: true })).toMatchObject({ outcome: 'accepted' })
    expect(await row('deaf')).toMatchObject({ pid: 'deaf', status: 'yielded', exitCode: null, step: 2 })
    // SIGKILL always ends it.
    expect(await send('signal', { pid: 'deaf', signal: 'SIGKILL' })).toMatchObject({ outcome: 'accepted' })
    const final = await tree()
    expect(await row('deaf')).toMatchObject({ pid: 'deaf', status: 'killed', exitCode: 137 })
    // A replica that executes every step and one that trusts the signed claims, both from their own stores.
    for (const mode of ['execute', 'trust'] as const) expect(await tree(await reopen(mode))).toEqual(final)
  })

  it('goes on 3,000 calls deep in a job and its fork, alike on every replica, and ends a job that nests for ever', async context => {
    const { tree, row, send, spawn, reopen } = await fixture(context)
    expect(await spawn('deep', 'deep')).toMatchObject({ outcome: 'accepted' })
    // In the loop of the deepest call by now
    for (let i = 0; i < 5; i++) expect(await send('step', { pid: 'deep' })).toMatchObject({ outcome: 'accepted' })
    expect(await row('deep')).toMatchObject({ status: 'yielded' })
    expect(await send('fork', { pid: 'deep', childPid: 'fork' })).toMatchObject({ outcome: 'accepted' })
    for (const pid of ['deep', 'fork']) {
      for (let i = 0; i < 40 && (await row(pid))!.status === 'yielded'; i++) expect(await send('step', { pid })).toMatchObject({ outcome: 'accepted' })
      expect(await row(pid)).toMatchObject({ status: 'exited', exitCode: 7 })
    }
    expect((await row('fork'))!.fuelUsed).toBe((await row('deep'))!.fuelUsed)
    // The nearest refusal: the step in which the frames outgrow their memory is refused, and the job stays before it
    expect(await spawn('bottomless', 'bottomless')).toMatchObject({ outcome: 'accepted' })
    let before = await row('bottomless'), step = await send('step', { pid: 'bottomless' })
    for (let i = 0; i < 100 && step.outcome === 'accepted'; i++) {
      before = await row('bottomless')
      step = await send('step', { pid: 'bottomless' })
    }
    expect(step).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:wasi:wasm_continuation_depth_exhausted' })
    expect(await row('bottomless')).toEqual(before)
    const final = await tree()
    for (const mode of ['execute', 'trust'] as const) {
      const replica = await reopen(mode)
      expect(await tree(replica)).toEqual(final)
      if (mode === 'trust') expect(replica.costs().trustedSteps).toBeGreaterThan(0)
    }
  }, 60_000)

  it('aborts a write while this device runs it: no fact and no claim, and an unaborted write is unchanged', async context => {
    const { app, tree, row, spawnArgs, reopen } = await fixture(context)
    const updates = (pid: string) => [{ topic: 'procs', input: { command: 'spawn', arguments: spawnArgs(pid, 'none') } }]
    // Aborted while its first slice runs here (attested before signing): it rejects with the reason.
    const controller = new AbortController()
    const write = app.submit({ updates: updates('gone'), attest: true, signal: controller.signal })
    controller.abort()
    await expect(write).rejects.toMatchObject({ name: 'AbortError' })
    // A preview aborted while it runs.
    const preview = new AbortController()
    const previewing = app.simulate({ updates: updates('gone'), signal: preview.signal })
    preview.abort()
    await expect(previewing).rejects.toMatchObject({ name: 'AbortError' })
    // Cancel after preparation has returned, at the last boundary before storage or delivery.
    const prepared = new AbortController()
    const author = authoring.authorCommand
    const hook = vi.spyOn(authoring, 'authorCommand').mockImplementationOnce((session, params) =>
      author({ ...session, inDomain(domain, fn) {
        prepared.abort()
        return session.inDomain(domain, fn)
      } }, params))
    try {
      await expect(app.submit({ updates: updates('prepared'), attest: false, signal: prepared.signal })).rejects.toMatchObject({ name: 'AbortError' })
      expect(prepared.signal.aborted).toBe(true)
    } finally { hook.mockRestore() }
    const simulated = new AbortController()
    const simulate = app.session.simulateCommand.bind(app.session)
    const previewHook = vi.spyOn(app.session, 'simulateCommand').mockImplementationOnce(async params => {
      const result = await simulate(params)
      simulated.abort()
      return result
    })
    try {
      await expect(app.simulate({ updates: updates('simulated'), signal: simulated.signal })).rejects.toMatchObject({ name: 'AbortError' })
      expect(simulated.signal.aborted).toBe(true)
    } finally { previewHook.mockRestore() }
    // Through a page's owner port, as a notebook or terminal in another context calls it. The owner
    // here gets to the write a task later, as a busy owner does, so the abort reaches it first.
    const channel = new MessageChannel()
    const later = new Proxy(app, {
      get(target, key) {
        if (key === 'submit') return async (submission: Parameters<typeof app.submit>[0]) => { await new Promise(resolve => setTimeout(resolve, 0)); return target.submit(submission) }
        const value: unknown = Reflect.get(target, key, target)
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
      },
    })
    context.onTestFinished(serveLogApplication(later, channel.port1, { access: 'write' }))
    context.onTestFinished(() => { channel.port1.close(); channel.port2.close() })
    const client = await connectLogApplication(channel.port2)
    const remote = new AbortController()
    const remoteWrite = client.submit({ updates: updates('gone'), attest: true, signal: remote.signal })
    remote.abort()
    await expect(remoteWrite).rejects.toMatchObject({ name: 'AbortError' })
    await app.sync()
    expect(await tree()).toEqual([])
    // A signal that never aborts changes nothing: the same run as without one.
    const kept = new AbortController()
    expect(await (await app.submit({ updates: updates('kept'), attest: true, signal: kept.signal })).materialized()).toMatchObject({ outcome: 'accepted' })
    expect(await (await client.submit({ updates: updates('plain'), attest: true })).materialized()).toMatchObject({ outcome: 'accepted' })
    await app.sync()
    const [withSignal, without] = [await row('kept'), await row('plain')]
    expect(withSignal).toMatchObject({ status: 'yielded', step: 1 })
    expect([withSignal!.fuelUsed, withSignal!.stdout]).toEqual([without!.fuelUsed, without!.stdout])
    kept.abort()
    // No other replica ever saw the aborted write.
    expect((await tree(await reopen('execute'))).map(p => p.pid).sort()).toEqual(['kept', 'plain'])
  })
})
