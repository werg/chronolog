import { describe, expect, it } from 'vitest'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { seedStandardModules } from './std-modules.js'

const ROOT = (n: number) => casRef(n.toString(16).padStart(64, '0'))
const LOG = 'a'.repeat(64)

async function harness(context: { onTestFinished(fn: () => void): void }, capabilities?: JsonValue) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
  const sandbox = new QuickJsSandbox()
  context.onTestFinished(() => sandbox.dispose())
  let state: JsonValue = null
  let invocations = 0
  let time = 0
  let commands: JsonValue = []
  let fuel: { readonly cumulative: number; readonly quantum: number } | undefined
  const run = async (command: string, args: Record<string, JsonValue>, author = 'b'.repeat(64)) => {
    time++
    const opId = time.toString(16).padStart(64, '0')
    const out = await sandbox.invoke({
      imports, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'chronolog/proc-tree', exportName: 'default',
      method: 'reduce', state, logId: LOG, publicOnly: false, executionState: null, topics: {}, cas, casPartition: 'public',
      config: { derive: { descriptors: [ROOT(500)] }, ...(capabilities === undefined ? {} : { capabilities }) },
      tx: { logId: LOG, author, authorTimestampMs: time, opId, operationId: opId },
      authorityGrants: { ['b'.repeat(64)]: ['writer'], ['c'.repeat(64)]: ['writer'] },
      payload: { command, arguments: args }, maxFuel: 1_000_000, maxMemoryBytes: 16 * 1024 * 1024, readOnly: false,
      derive: {
        answer() {
          invocations++
          return { output: { status: 'suspended', checkpointRoot: ROOT(time), memoryRoot: ROOT(time + 100),
            commands, cumulativeFuelUsed: String(fuel?.cumulative ?? time), quantumFuelUsed: fuel?.quantum ?? 1, frame: { n: time }, waitReason: 'quantum' } }
        },
        resolve: () => Promise.reject(new Error('unexpected pending derivation')),
      },
    })
    if (!out.ok) throw new Error(out.code)
    const result = out.value as { ok: boolean; code?: string; state: JsonValue }
    if (result.ok) state = result.state
    return result
  }
  const proc = (pid: string) => (state as unknown as { procs: Record<string, { step: number; stepHistory: { step: number }[] }> }).procs[pid]!
  return { run, proc, executions: () => invocations, commands(next: JsonValue) { commands = next },
    fuel(cumulative: number, quantum: number) { fuel = { cumulative, quantum } },
  }
}

describe('chronolog/proc-tree checkpoint history and staged writes', () => {
  it('forks the recorded checkpoint in constant space and spawns from roots without running a quantum', async context => {
    const { run, proc, executions } = await harness(context)
    expect(await run('spawn', { pid: 'parent' })).toMatchObject({ ok: true })
    expect(await run('step', { pid: 'parent' })).toMatchObject({ ok: true })
    expect(proc('parent')).toMatchObject({ step: 2, checkpointRoot: ROOT(2), ramRoot: ROOT(102), frame: { n: 2 } })
    expect(await run('fork', { pid: 'parent', childPid: 'forged', fromStep: 1, fromCheckpointRoot: ROOT(2) })).toMatchObject({ code: 'proc:unknown_checkpoint' })
    expect(await run('fork', { pid: 'parent', childPid: 'other', fromStep: 1 }, 'c'.repeat(64))).toMatchObject({ code: 'proc:fork_denied' })
    expect(await run('fork', { pid: 'parent', childPid: 'old', fromStep: 1 })).toMatchObject({ ok: true })
    expect(await run('fork', { pid: 'parent', childPid: 'byroot', fromCheckpointRoot: ROOT(1) })).toMatchObject({ ok: true })
    for (const child of ['old', 'byroot']) expect(proc(child)).toMatchObject({ step: 1, checkpointRoot: ROOT(1), ramRoot: ROOT(101), frame: { n: 1 } })
    expect(await run('spawn', { pid: 'promote', initialCheckpointRoot: ROOT(1), initialRamRoot: ROOT(101), initialFrame: { n: 1 }, runFirstQuantum: false })).toMatchObject({ ok: true })
    expect(proc('promote')).toMatchObject({ step: 0, checkpointRoot: ROOT(1), ramRoot: ROOT(101), frame: { n: 1 } })
    expect(await run('spawn', { pid: 'bad-root', initialRamRoot: 'not-a-cas-ref', runFirstQuantum: false })).toMatchObject({ code: 'proc:invalid_initial_root' })
    expect(await run('fork', { pid: 'parent', childPid: 'bad-selector', fromStep: -1 })).toMatchObject({ code: 'proc:invalid_checkpoint_selector' })
    expect(executions()).toBe(2)
    expect(proc('parent').step).toBe(2)
  })

  it('evicts old step history while retaining exactly the most recent 64 snapshots', async context => {
    const { run, proc } = await harness(context)
    expect(await run('spawn', { pid: 'parent' })).toMatchObject({ ok: true })
    for (let step = 2; step <= 66; step++) expect(await run('step', { pid: 'parent' })).toMatchObject({ ok: true })
    expect(proc('parent').stepHistory.map(record => record.step)).toEqual(Array.from({ length: 64 }, (_, i) => i + 3))
    expect(await run('fork', { pid: 'parent', childPid: 'expired', fromStep: 2 })).toMatchObject({ code: 'proc:unknown_checkpoint' })
    expect(await run('fork', { pid: 'parent', childPid: 'oldest', fromCheckpointRoot: ROOT(3) })).toMatchObject({ ok: true })
  })

  it('cannot replenish a narrowed fuelBudget by resuming an old process checkpoint', async context => {
    const h = await harness(context, { fuelBudget: 100 })
    h.fuel(4, 4)
    expect(await h.run('spawn', { pid: 'parent' })).toMatchObject({ ok: true })
    h.fuel(9, 5)
    expect(await h.run('step', { pid: 'parent' })).toMatchObject({ ok: true })
    expect(await h.run('fork', { pid: 'parent', childPid: 'child', fromStep: 1, capabilities: { fuelBudget: 12 } })).toMatchObject({ ok: true })
    h.fuel(6, 2) // the checkpoint knows 4 + 2; the child has actually spent 9 + 2
    expect(await h.run('step', { pid: 'child' })).toMatchObject({ ok: true })
    expect(h.proc('child')).toMatchObject({ fuelUsed: '11' })
    h.fuel(8, 2)
    expect(await h.run('step', { pid: 'child' })).toMatchObject({ code: 'proc:fuel_budget' })
    h.fuel(4, -1)
    expect(await h.run('step', { pid: 'child' })).toMatchObject({ code: 'proc:invalid_fuel' })
    expect(h.proc('child')).toMatchObject({ fuelUsed: '11' })
  })

  it('rejects malformed or out-of-scope drive writes even without a vfsAllow ceiling', async context => {
    const unbounded = await harness(context)
    for (const [command, path] of [['writeFile', 'relative'], ['mkdir', '/a/../b'], ['delete', '/a/./b'],
      ['writeFile', '/a//b'], ['writeFile', '/a\\b'], ['move', '/a']]) {
      unbounded.commands([{ command: command!, arguments: { path: path! } }])
      expect(await unbounded.run('spawn', { pid: 'sandboxed' })).toMatchObject({ code: 'proc:path_denied' })
    }
    const bounded = await harness(context, { vfsAllow: ['/mnt/bot'] })
    bounded.commands([{ command: 'writeFile', arguments: { path: '/bot-2/p' } }])
    expect(await bounded.run('spawn', { pid: 'sandboxed' })).toMatchObject({ code: 'proc:path_denied' })
    expect(await bounded.run('spawn', { pid: 'sandboxed', capabilities: { vfsAllow: ['/mnt'] } })).toMatchObject({ code: 'proc:invalid_capabilities' })
    bounded.commands([{ command: 'writeFile', arguments: { path: '/bot/p' } }])
    expect(await bounded.run('spawn', { pid: 'sandboxed' })).toMatchObject({ ok: true })
  })
})
