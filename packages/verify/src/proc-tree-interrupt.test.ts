import binaryen from 'binaryen'
import { describe, expect, it, type TestContext } from 'vitest'
import {
  clearPureWasiProcV3Memo, putWasiProcV3Descriptor, putWasmContinuationProgram,
  seedStandardModules, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
} from '@chronolog/materializer'
import { createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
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

function spin(raise: 'none' | 'ignore'): Uint8Array {
  const module = binaryen.parseText(`(module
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
  const descriptors: Record<string, string> = {}
  for (const raise of ['none', 'ignore'] as const) {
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
  const spawn = (pid: string, raise: 'none' | 'ignore') => send('spawn', {
    pid, descriptorRef: descriptors[raise]!, argv: [pid],
    halt: { mode: 'quantum', fuelPolicy: 'per-transition', maxFuel: 1_000_000_000, quantumFuel: QUANTUM },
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
  return { app, tree, row, send, spawn, reopen }
}

describe('stopping a runaway job', () => {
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
})
