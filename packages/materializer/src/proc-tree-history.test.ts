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
  let stdoutFn: ((stepTime: number) => string) | undefined
  let request: { readonly inputs: JsonValue } | undefined
  let once: Record<string, JsonValue> = {}
  const run = async (command: string, args: Record<string, JsonValue>, author = 'b'.repeat(64), guest?: { readonly account: string | null }) => {
    time++
    const opId = time.toString(16).padStart(64, '0')
    const out = await sandbox.invoke({
      imports, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'chronolog/proc-tree', exportName: 'default',
      method: 'reduce', state, logId: LOG, publicOnly: false, executionState: null, topics: {}, cas, casPartition: 'public',
      config: { derive: { descriptors: [ROOT(500)] }, ...(capabilities === undefined ? {} : { capabilities }) },
      tx: { logId: LOG, author, authorTimestampMs: time, opId, operationId: opId, ...(guest !== undefined ? { guest } : {}) },
      authorityGrants: { ['a'.repeat(64)]: ['administrator', 'writer'], ['b'.repeat(64)]: ['writer'], ['c'.repeat(64)]: ['writer'] },
      payload: { command, arguments: args }, maxFuel: 1_000_000, maxMemoryBytes: 16 * 1024 * 1024, readOnly: false,
      derive: {
        answer(asked: { readonly inputs: JsonValue }) {
          invocations++
          request = asked
          const extra = once
          once = {}
          return { output: { status: 'suspended', checkpointRoot: ROOT(time), memoryRoot: ROOT(time + 100),
            commands, cumulativeFuelUsed: String(fuel?.cumulative ?? time), quantumFuelUsed: fuel?.quantum ?? 1, frame: { n: time },
            ...(stdoutFn ? { stdout: stdoutFn(time) } : {}), waitReason: 'quantum', ...extra } }
        },
        resolve: () => Promise.reject(new Error('unexpected pending derivation')),
      },
    })
    if (!out.ok) throw new Error(out.code)
    const result = out.value as { ok: boolean; code?: string; state: JsonValue }
    if (result.ok) state = result.state
    return result
  }
  const proc = (pid: string) => (state as unknown as { procs: Record<string, { stateRoot: string; incarnation: number; step: number; stdout: string; stepHistory: { step: number; stdout: string }[] }> }).procs[pid]!
  return { run, proc, executions: () => invocations, request: () => request as { readonly inputs: Record<string, JsonValue> } | undefined, commands(next: JsonValue) { commands = next },
    fuel(cumulative: number, quantum: number) { fuel = { cumulative, quantum } },
    stdout(fn: (stepTime: number) => string) { stdoutFn = fn },
    /** Fields the next quantum's output also carries (a child it spawns). */
    next: (extra: Record<string, JsonValue>) => { once = extra },
    state: () => state as unknown as { procs: Record<string, { permissions: Record<string, JsonValue> }> },
  }
}

describe('chronolog/proc-tree checkpoint history and staged writes', () => {
  it('stages what a step sends with that step, and tells the first step of a fork that it is one', async context => {
    const { run, state, next, request } = await harness(context, { topicWrites: ['db'] })
    const writes = { db: [{ command: 'exec', arguments: { statements: [] } }] }
    const staged = () => (state() as unknown as { staged?: { topics: JsonValue } }).staged?.topics
    const forked = () => (request()!.inputs.quantum as { forked?: boolean }).forked
    const forks = () => (request()!.inputs.quantum as { forks?: object }).forks
    next({ writes })
    expect(await run('spawn', { pid: 'a' })).toMatchObject({ ok: true })
    expect(staged()).toEqual(writes)
    // The nearest refusal: a topic it may not write to
    next({ writes: { other: writes.db } })
    expect(await run('step', { pid: 'a' })).toMatchObject({ code: 'proc:topic_denied' })
    expect(await run('fork', { pid: 'a', childPid: 'b' })).toMatchObject({ ok: true })
    for (const [pid, expected, its] of [['b', true], ['b', undefined], ['a', undefined, { here: true }], ['a', undefined]] as const) {
      expect(await run('step', { pid })).toMatchObject({ ok: true })
      expect(forked()).toBe(expected)
      expect(forks()).toEqual(its)
    }
    // A step given up is still to come
    expect(await run('fork', { pid: 'a', childPid: 'c' })).toMatchObject({ ok: true })
    next({ rewound: true, waitReason: 'pipe', checkpointRoot: (state().procs.a as unknown as { checkpointRoot: string }).checkpointRoot })
    for (const expected of [true, true, undefined]) {
      expect(await run('deliver', { pid: 'c', kind: 'message', data: 'go', step: true })).toMatchObject({ ok: true })
      expect(forked()).toBe(expected)
    }
  })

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

  it('gives a process its spawn packages as step inputs and keeps them in its identity and its forks', async context => {
    const { run, proc, request } = await harness(context)
    const packages = { python3: ROOT(7), lua: ROOT(8) }
    expect(await run('spawn', { pid: 'py', packages })).toMatchObject({ ok: true })
    const spawned = proc('py') as unknown as { packages: JsonValue; stateRoot: string }
    expect(spawned.packages).toEqual(packages)
    expect(request()!.inputs.packages).toEqual(packages)
    expect(await run('fork', { pid: 'py', childPid: 'py-fork' })).toMatchObject({ ok: true })
    expect((proc('py-fork') as unknown as { packages: JsonValue }).packages).toEqual(packages)
    expect(await run('step', { pid: 'py-fork' })).toMatchObject({ ok: true })
    expect(request()!.inputs.packages).toEqual(packages)
    // The package set is part of the process's state root: the same spawn in the same operation
    // with other packages, or none, has another root.
    const roots = [spawned.stateRoot]
    for (const other of [undefined, { python3: ROOT(9), lua: ROOT(8) }]) {
      const replica = await harness(context)
      expect(await replica.run('spawn', { pid: 'py', ...(other !== undefined ? { packages: other } : {}) })).toMatchObject({ ok: true })
      expect(replica.request()!.inputs.packages).toEqual(other)
      roots.push((replica.proc('py') as unknown as { stateRoot: string }).stateRoot)
    }
    expect(new Set(roots).size).toBe(3)
    for (const invalid of [{ 'no/slash': ROOT(7) }, { python3: 'python3' }, [ROOT(7)], 'python3']) {
      expect(await run('spawn', { pid: 'bad', packages: invalid })).toMatchObject({ code: 'proc:invalid_packages' })
    }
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
    // A move's both ends are in scope
    for (const [from, to] of [['/bot/p', '/bot-2/p'], ['/elsewhere', '/bot/q']]) {
      bounded.commands([{ command: 'move', arguments: { from: from!, to: to! } }])
      expect(await bounded.run('spawn', { pid: 'mover' })).toMatchObject({ code: 'proc:path_denied' })
    }
    bounded.commands([{ command: 'move', arguments: { from: '/bot/p', to: '/bot/q' } }])
    expect(await bounded.run('spawn', { pid: 'mover' })).toMatchObject({ ok: true })
  })

  it('stages a tree at the root of the drive only where all of the drive is allowed', async context => {
    const tree = { command: 'writeTree', arguments: { path: '/', tree: ROOT(1) } }
    for (const [vfsAllow, ok] of [[undefined, true], [['/mnt'], true], [['/mnt/bot', '/mnt'], true], [['/mnt/bot'], false], [[], false]] as const) {
      const h = await harness(context, vfsAllow === undefined ? {} : { vfsAllow: [...vfsAllow] })
      h.commands([tree])
      expect(await h.run('spawn', { pid: 'p' }), JSON.stringify(vfsAllow)).toMatchObject(ok ? { ok } : { code: 'proc:path_denied' })
    }
    const h = await harness(context, { vfsAllow: ['/mnt'] })
    h.commands([tree])
    expect(await h.run('spawn', { pid: 'narrowed', capabilities: { vfsAllow: ['/mnt/bot'] } })).toMatchObject({ code: 'proc:path_denied' })
    // Nothing else goes to the root itself
    for (const command of [{ command: 'writeFile', arguments: { path: '/' } }, { command: 'mkdir', arguments: { path: '/' } }, { command: 'delete', arguments: { path: '/' } },
      { command: 'move', arguments: { from: '/', to: '/a' } }, { command: 'move', arguments: { from: '/a', to: '/' } }]) {
      h.commands([command])
      expect(await h.run('spawn', { pid: 'p' }), JSON.stringify(command)).toMatchObject({ code: 'proc:path_denied' })
    }
  })

  it('records bounded ANSI stdout per step, restores it on historical fork, and accepts bounded initialStdout on spawn', async context => {
    const longScreen = 'A'.repeat(10000) + '\x1b[2JSTEP2_TAIL'
    const h = await harness(context)
    h.stdout(t => t === 1 ? '\x1b[2JSTEP1' : longScreen)
    expect(await h.run('spawn', { pid: 'tui' })).toMatchObject({ ok: true })
    expect(await h.run('step', { pid: 'tui' })).toMatchObject({ ok: true })
    const hist = h.proc('tui').stepHistory
    expect(hist.at(-2)?.stdout).toBe('\x1b[2JSTEP1')
    expect(hist.at(-1)?.stdout.length).toBe(8192)
    expect(hist.at(-1)?.stdout.endsWith('\x1b[2JSTEP2_TAIL')).toBe(true)
    expect(await h.run('fork', { pid: 'tui', childPid: 'rewound', fromStep: 1 })).toMatchObject({ ok: true })
    expect(h.proc('rewound').stdout).toBe('\x1b[2JSTEP1')
    expect(await h.run('spawn', { pid: 'bad-stdout', runFirstQuantum: false, initialCheckpointRoot: ROOT(1), initialStdout: 'X'.repeat(8193) }))
      .toMatchObject({ code: 'proc:invalid_initial_stdout' })
    expect(await h.run('spawn', { pid: 'promoted', runFirstQuantum: false, initialCheckpointRoot: ROOT(1), initialRamRoot: ROOT(101), initialStdout: '\x1b[2JPROMOTED' }))
      .toMatchObject({ ok: true })
    expect(h.proc('promoted')).toMatchObject({ stdout: '\x1b[2JPROMOTED', checkpointRoot: ROOT(1), ramRoot: ROOT(101) })
    expect(h.proc('promoted').stepHistory.at(-1)?.stdout).toBe('\x1b[2JPROMOTED')
  })
})

describe('chronolog/proc-tree permissions on a running process', () => {
  const OWNER = 'b'.repeat(64), MEMBER = 'c'.repeat(64), ADMIN = 'a'.repeat(64), GUEST = 'd'.repeat(64)
  const anonymous = { account: null }

  it('lets its owner or an administrator change who may type into a terminal, so members keep it and guests do not; its child processes follow', async context => {
    const { run, next, state } = await harness(context)
    expect(await run('spawn', { pid: 'term', permissions: { deliver: 'writers', signal: 'writers' } })).toMatchObject({ ok: true })
    // A child process it started (a job), which takes its permissions
    next({ spawned: [{ pid: 2, command: 'sh', argv: ['sh'], cwd: '/mnt', env: {} }] })
    expect(await run('step', { pid: 'term' })).toMatchObject({ ok: true })
    expect(state().procs['term.2']?.permissions).toMatchObject({ deliver: 'writers' })
    // Where guests write, `writers` lets a guest type
    expect(await run('deliver', { pid: 'term', kind: 'stdin', data: 'x' }, GUEST, anonymous)).toMatchObject({ ok: true })
    // Only its owner or an administrator changes it: a member that may write may not
    expect(await run('setPermissions', { pid: 'term', permissions: { deliver: 'members' } }, MEMBER)).toMatchObject({ ok: false, code: 'proc:permissions_denied' })
    expect(await run('setPermissions', { pid: 'term', permissions: { deliver: 'members' } }, GUEST, anonymous)).toMatchObject({ ok: false, code: 'proc:permissions_denied' })
    expect(await run('setPermissions', { pid: 'term', permissions: { deliver: 'nobody' } })).toMatchObject({ ok: false, code: 'proc:invalid_permissions' })
    expect(await run('setPermissions', { pid: 'term', permissions: { read: 'members' } })).toMatchObject({ ok: false, code: 'proc:invalid_permissions' })
    expect(await run('setPermissions', { pid: 'term', permissions: { deliver: 'members', signal: 'members' } })).toMatchObject({ ok: true })
    expect(state().procs['term']?.permissions).toMatchObject({ compute: 'writers', deliver: 'members', signal: 'members', fork: 'owner' })
    expect(state().procs['term.2']?.permissions).toMatchObject({ deliver: 'members', signal: 'members' })
    // Read-only for guests, the job included; a member still types
    expect(await run('deliver', { pid: 'term', kind: 'stdin', data: 'x' }, GUEST, anonymous)).toMatchObject({ ok: false, code: 'proc:deliver_denied' })
    expect(await run('deliver', { pid: 'term.2', kind: 'stdin', data: 'x' }, GUEST, anonymous)).toMatchObject({ ok: false, code: 'proc:deliver_denied' })
    expect(await run('signal', { pid: 'term', signal: 'SIGINT' }, GUEST, anonymous)).toMatchObject({ ok: false, code: 'proc:signal_denied' })
    expect(await run('deliver', { pid: 'term', kind: 'stdin', data: 'y' }, MEMBER)).toMatchObject({ ok: true })
    // An administrator opens it again
    expect(await run('setPermissions', { pid: 'term', permissions: { deliver: 'writers' } }, ADMIN)).toMatchObject({ ok: true })
    expect(await run('deliver', { pid: 'term', kind: 'stdin', data: 'z' }, GUEST, anonymous)).toMatchObject({ ok: true })
    // An ended process keeps its permissions
    expect(await run('signal', { pid: 'term', signal: 'SIGKILL' })).toMatchObject({ ok: true })
    expect(await run('setPermissions', { pid: 'term', permissions: { deliver: 'members' } })).toMatchObject({ ok: false, code: 'proc:terminated' })
  })

  it('lets whoever may type into a terminal press its interrupt keys, while ending a process from outside stays with the signal rule', async context => {
    const { run, state } = await harness(context)
    // A room where guests type and fork, and only a process's owner ends it (Tendriller's roomProcessPermissions)
    expect(await run('spawn', { pid: 'term', permissions: { compute: 'anyone', deliver: 'anyone', signal: 'owner', fork: 'anyone' } })).toMatchObject({ ok: true })
    // ^C and ^\ are typed input a tty turns into a signal
    expect(await run('signal', { pid: 'term', signal: 'SIGINT' }, GUEST, anonymous), 'a guest who may type interrupts').toMatchObject({ ok: true })
    expect(await run('signal', { pid: 'term', signal: 'SIGQUIT' }, GUEST, anonymous)).toMatchObject({ ok: true })
    // Ending it is not typing: SIGTERM, SIGKILL, an unnamed signal and an immediate interrupt stay with its owner
    for (const args of [{ signal: 'SIGTERM' }, { signal: 'SIGKILL' }, { signal: 'SIGSTOP' }, { signal: 'SIGINT', immediate: true }, { signal: 'SIGHUP' }]) {
      expect(await run('signal', { pid: 'term', ...args }, GUEST, anonymous), `a guest cannot send ${JSON.stringify(args)}`).toMatchObject({ ok: false, code: 'proc:signal_denied' })
    }
    expect(state().procs['term']?.permissions).toMatchObject({ signal: 'owner' })
    expect(await run('signal', { pid: 'term', signal: 'SIGKILL' })).toMatchObject({ ok: true })
  })

  it('guards process input against its own state and incarnation before any effects', async context => {
    const { run, proc, executions } = await harness(context)
    const pid = 'term'
    const position = () => ({ stateRoot: proc(pid).stateRoot, incarnation: proc(pid).incarnation })
    expect(await run('spawn', { pid })).toMatchObject({ ok: true })
    const expectedProcess = position()
    expect(await run('spawn', { pid: 'other' })).toMatchObject({ ok: true })
    expect(await run('deliver', { pid: 'other', data: 'elsewhere', step: true })).toMatchObject({ ok: true })
    expect(await run('deliver', { pid, data: 'a', expectedProcess, inputAfter: null, step: true })).toMatchObject({ ok: true })
    const after = structuredClone(proc(pid))
    const steps = executions()
    for (const [command, args] of [
      ['deliver', { kind: 'stdin', data: 'yes' }], ['deliver', { kind: 'message', data: 'ok' }],
      ['resize', { cols: 81, rows: 35 }], ['signal', { signal: 'SIGINT' }], ['signal', { signal: 'SIGKILL' }],
    ] as const) {
      expect(await run(command, { pid, ...args, expectedProcess, step: true }), command + ' against a stale state').toMatchObject({ ok: false, code: 'proc:state_moved' })
      expect(await run(command, { pid, ...args, expectedProcess: { ...position(), incarnation: 2 } }), command + ' against another incarnation').toMatchObject({ ok: false, code: 'proc:state_moved' })
    }
    for (const bad of [null, false, 1, [], {}, { incarnation: 1 }, { stateRoot: after.stateRoot }, { ...position(), incarnation: 0 }, { ...position(), stateRoot: 'bad' }] as JsonValue[]) {
      expect(await run('deliver', { pid, expectedProcess: bad, data: 'x' })).toMatchObject({ ok: false, code: 'proc:invalid_process_expectation' })
    }
    expect(await run('deliver', { pid, expectedProcess: position(), inputAfter: null })).toMatchObject({ ok: false, code: 'proc:input_moved' })
    expect(proc(pid)).toEqual(after)
    expect(executions()).toBe(steps)
    expect(await run('resize', { pid, cols: 90, rows: 24, expectedProcess: position() })).toMatchObject({ ok: true })
    expect(await run('signal', { pid, signal: 'SIGINT', expectedProcess: position() })).toMatchObject({ ok: true })
    expect(await run('deliver', { pid, kind: 'message', data: 'ok', expectedProcess: position() })).toMatchObject({ ok: true })
  })

  it('takes one of two equal steps that name the process they expect, and the fence of a step besides', async context => {
    const { run, state, executions } = await harness(context), pid = 'job'
    const at = () => state().procs[pid] as unknown as { stateRoot: string; incarnation: number; step: number; checkpointRoot: string; pendingContinuation: { stepId: string } }
    expect(await run('spawn', { pid, permissions: { compute: 'anyone' } })).toMatchObject({ ok: true })
    const seen = at(), expectedProcess = { stateRoot: seen.stateRoot, incarnation: seen.incarnation }
    expect(await run('step', { pid, expectedProcess })).toMatchObject({ ok: true })
    const moved = structuredClone(at()), ran = executions()
    expect(await run('step', { pid, expectedProcess }, 'c'.repeat(64))).toMatchObject({ ok: false, code: 'proc:state_moved' })
    expect(await run('step', { pid, expectedProcess: null })).toMatchObject({ ok: false, code: 'proc:invalid_process_expectation' })
    const now = { stateRoot: moved.stateRoot, incarnation: moved.incarnation }
    const fence = { incarnation: moved.incarnation, expectedCheckpointRoot: moved.checkpointRoot, consumedStepId: moved.pendingContinuation.stepId }
    const stale = { ...fence, expectedCheckpointRoot: seen.checkpointRoot, consumedStepId: seen.pendingContinuation.stepId }
    expect(await run('step', { pid, expectedProcess, fence })).toMatchObject({ ok: false, code: 'proc:state_moved' })
    expect(await run('step', { pid, expectedProcess: now, fence: stale })).toMatchObject({ ok: false, code: 'proc:continuation_fenced' })
    expect(at()).toEqual(moved)
    expect([moved.step, executions()]).toEqual([seen.step + 1, ran])
    expect(await run('step', { pid, expectedProcess: now, fence })).toMatchObject({ ok: true })
    expect(at().step).toBe(seen.step + 2)
  })

  it('appends typed input from every tab, and lands input naming the one it follows only right after it; resizes, steps and other processes move nothing', async context => {
    const { run, state } = await harness(context)
    const room = { compute: 'anyone', deliver: 'anyone', signal: 'owner', fork: 'anyone' }
    const last = (pid: string) => (state().procs[pid] as unknown as { lastInput?: string }).lastInput ?? null
    const inbox = (pid: string) => (state().procs[pid] as unknown as { inbox: { data?: string }[] }).inbox.map(item => item.data)
    expect(await run('spawn', { pid: 'term', permissions: room })).toMatchObject({ ok: true })
    expect(await run('spawn', { pid: 'other', permissions: room })).toMatchObject({ ok: true })
    // Two people typing into one terminal at once: each key is an append, none refuses the other
    expect(await run('deliver', { pid: 'term', kind: 'stdin', data: 'l' }, MEMBER)).toMatchObject({ ok: true })
    expect(await run('deliver', { pid: 'term', kind: 'stdin', data: 'p' }, GUEST, anonymous)).toMatchObject({ ok: true })
    expect(await run('deliver', { pid: 'term', kind: 'stdin', data: 's\r' }, MEMBER)).toMatchObject({ ok: true })
    expect(inbox('term')).toEqual(['l', 'p', 's\r'])
    const typed = last('term')
    expect(typeof typed === 'string' && /^[0-9a-f]{64}$/u.test(typed), 'the last input is named in the stream').toBe(true)
    // Another tab resizes the terminal and steps it, and someone types into another process
    expect(await run('resize', { pid: 'term', cols: 83, rows: 32, step: true })).toMatchObject({ ok: true })
    expect(await run('deliver', { pid: 'other', kind: 'stdin', data: 'elsewhere\r' }, GUEST, anonymous)).toMatchObject({ ok: true })
    expect(last('term'), 'a resize, a step and another process move no prompt').toBe(typed)
    expect(await run('deliver', { pid: 'term', kind: 'stdin', data: 'make\r', inputAfter: typed }, GUEST, anonymous)).toMatchObject({ ok: true })
    // Input naming the one it follows never runs where someone else's input has come in between
    expect(await run('deliver', { pid: 'term', kind: 'stdin', data: 'rm -rf *\r', inputAfter: typed }, OWNER)).toMatchObject({ ok: false, code: 'proc:input_moved' })
    expect(await run('deliver', { pid: 'term', kind: 'stdin', data: 'rm -rf *\r', inputAfter: null }, OWNER), 'nor at an empty stream it no longer is').toMatchObject({ ok: false, code: 'proc:input_moved' })
    expect(inbox('term')).not.toContain('rm -rf *\r')
    // An interrupt key moves the prompt as a line does
    const made = last('term')
    expect(await run('signal', { pid: 'term', signal: 'SIGINT' }, GUEST, anonymous)).toMatchObject({ ok: true })
    expect(await run('deliver', { pid: 'term', kind: 'stdin', data: 'ls\r', inputAfter: made }, OWNER)).toMatchObject({ ok: false, code: 'proc:input_moved' })
    expect(await run('deliver', { pid: 'term', kind: 'stdin', data: 'ls\r', inputAfter: last('term') }, OWNER)).toMatchObject({ ok: true })
    for (const inputAfter of [1, false, { opId: made }]) {
      expect(await run('deliver', { pid: 'term', kind: 'stdin', data: 'x', inputAfter })).toMatchObject({ ok: false, code: 'proc:invalid_input_position' })
    }
    expect(await run('deliver', { pid: 'other', kind: 'stdin', data: 'first\r', inputAfter: null }, GUEST, anonymous), 'null names an empty stream').toMatchObject({ ok: false, code: 'proc:input_moved' })
    // A fork's stream starts where its parent's stood
    expect(await run('fork', { pid: 'term', childPid: 'copy' }, GUEST, anonymous)).toMatchObject({ ok: true })
    expect(await run('deliver', { pid: 'copy', kind: 'stdin', data: 'mine\r', inputAfter: last('term') }, GUEST, anonymous)).toMatchObject({ ok: true })
    expect(last('copy')).not.toBe(last('term'))
  })

  it('takes members at spawn: a guest is refused even with a writer grant, a member is not', async context => {
    const { run } = await harness(context)
    expect(await run('spawn', { pid: 'p', permissions: { deliver: 'members' } })).toMatchObject({ ok: true })
    expect(await run('deliver', { pid: 'p', kind: 'stdin', data: 'g' }, MEMBER, anonymous)).toMatchObject({ ok: false, code: 'proc:deliver_denied' })
    expect(await run('deliver', { pid: 'p', kind: 'stdin', data: 'm' }, MEMBER)).toMatchObject({ ok: true })
    expect(await run('deliver', { pid: 'p', kind: 'stdin', data: 'o' }, OWNER)).toMatchObject({ ok: true })
  })
})
