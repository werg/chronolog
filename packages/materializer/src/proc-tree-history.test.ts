import { describe, expect, it } from 'vitest'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, contentResourceHashes, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { seedStandardModules } from './std-modules.js'

const ROOT = (n: number) => casRef(n.toString(16).padStart(64, '0'))
const LOG = 'a'.repeat(64)
/** As a fence names a checkpoint: a reference would bring the memory along with the command. */
const bare = parseCasRef

async function harness(context: { onTestFinished(fn: () => void): void }, capabilities?: JsonValue) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
  const sandbox = new QuickJsSandbox()
  context.onTestFinished(() => sandbox.dispose())
  let state: JsonValue = null
  let invocations = 0
  let time = 0, clock: number | undefined
  let commands: JsonValue = []
  let fuel: { readonly cumulative: number; readonly quantum: number } | undefined
  let request: { readonly inputs: JsonValue } | undefined
  let once: Record<string, JsonValue> = {}
  const run = async (command: string, args: Record<string, JsonValue>, author = 'b'.repeat(64), guest?: { readonly account: string | null }) => {
    time++
    const opId = time.toString(16).padStart(64, '0')
    const out = await sandbox.invoke({
      imports, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'chronolog/proc-tree', exportName: 'default',
      method: 'reduce', state, logId: LOG, topics: {}, cas, casPartition: 'public',
      config: { derive: { descriptors: [ROOT(500)] }, ...(capabilities === undefined ? {} : { capabilities }) },
      tx: { logId: LOG, author, authorTimestampMs: time, ...(clock !== undefined ? { clockMs: clock } : {}), opId, operationId: opId, ...(guest !== undefined ? { guest } : {}) },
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
            waitReason: 'quantum', ...extra } }
        },
        resolve: () => Promise.reject(new Error('unexpected pending derivation')),
      },
    })
    if (!out.ok) throw new Error(out.code)
    const result = out.value as { ok: boolean; code?: string; state: JsonValue; applies?: JsonValue }
    if (result.ok) state = result.state
    return result
  }
  const proc = (pid: string) => (state as unknown as { procs: Record<string, { stateRoot: string; incarnation: number; step: number }> }).procs[pid]!
  return { run, proc, executions: () => invocations, request: () => request as { readonly inputs: Record<string, JsonValue> } | undefined, commands(next: JsonValue) { commands = next },
    /** The next entry is dated `date`, and its author's clock said `saw`. */
    dated: (date: number, saw: number): void => { time = date - 1; clock = saw },
    fuel(cumulative: number, quantum: number) { fuel = { cumulative, quantum } },
    /** Fields the next quantum's output also carries (a child it spawns). */
    next: (extra: Record<string, JsonValue>) => { once = extra },
    state: () => state as unknown as { procs: Record<string, { permissions: Record<string, JsonValue> }> },
  }
}

describe('chronolog/proc-tree checkpoints and what it sends', () => {
  it('asks for a start without the time and the id, and with them only for a program that looks at one', async context => {
    const { run, next, request, executions, dated, state } = await harness(context)
    const asked = () => { const { timeMs, intentId, elapsedMs } = request()!.inputs; return { timeMs, intentId, elapsedMs } }
    dated(50, 50)
    expect(await run('spawn', { pid: 'a' })).toMatchObject({ ok: true })
    expect([asked(), executions()]).toEqual([{}, 1])
    const { quantum } = request()!.inputs
    expect(quantum).toMatchObject({ shared: true })
    dated(70, 70)
    expect(await run('spawn', { pid: 'b' })).toMatchObject({ ok: true })
    expect([asked(), request()!.inputs.quantum]).toEqual([{}, { ...quantum as object, argv: ['b'] }])
    // Its later steps have both, and how long ago it started; so do those of its fork, which has waited as long as it
    dated(90, 90)
    await run('step', { pid: 'a' })
    expect(asked()).toEqual({ timeMs: 90, intentId: (90).toString(16).padStart(64, '0'), elapsedMs: 40 })
    await run('fork', { pid: 'a', childPid: 'c' })
    dated(100, 100)
    await run('step', { pid: 'c' })
    expect(asked()).toMatchObject({ timeMs: 100, elapsedMs: 50 })
    // One that looks runs with its own; any other refusal is one
    const before = executions()
    next({ rejected: 'wasi:needs_time_and_id' })
    dated(110, 110)
    expect(await run('spawn', { pid: 'd' })).toMatchObject({ ok: true })
    expect(request()!.inputs.quantum).not.toHaveProperty('shared')
    expect([asked(), executions() - before]).toEqual([{ timeMs: 110, intentId: (110).toString(16).padStart(64, '0'), elapsedMs: 0 }, 2])
    next({ rejected: 'wasi:run_failed' })
    expect(await run('spawn', { pid: 'e' })).toMatchObject({ code: 'proc:wasi:run_failed' })
    expect([executions() - before, state().procs.e]).toEqual([3, undefined])
  })

  it('goes on from the checkpoint of a job that had run for a while', async context => {
    const { run, request, dated } = await harness(context)
    dated(1000, 1000)
    expect(await run('spawn', { pid: 'a', initialCheckpointRoot: ROOT(7), initialElapsedMs: 300 })).toMatchObject({ ok: true })
    expect(request()!.inputs).toMatchObject({ timeMs: 1000, elapsedMs: 300, quantum: { checkpointRoot: ROOT(7) } })
    expect(await run('spawn', { pid: 'b', initialCheckpointRoot: ROOT(7), initialElapsedMs: -1 })).toMatchObject({ code: 'proc:invalid_initial_elapsed' })
  })

  it('sends what a step writes with that step, and tells the first step of a fork that it is one', async context => {
    const { run, state, next, request } = await harness(context, { topicWrites: ['db'] })
    const writes = { db: [{ command: 'exec', arguments: { statements: [] } }] }
    const forked = () => (request()!.inputs.quantum as { forked?: boolean }).forked
    const forks = () => (request()!.inputs.quantum as { forks?: object }).forks
    next({ writes })
    // Handed over with this command, and nothing of it stays in the state for a later one to find
    expect(await run('spawn', { pid: 'a' })).toMatchObject({ ok: true, applies: [{ topic: 'db', commands: writes.db }] })
    expect(JSON.stringify(state())).not.toContain('statements')
    expect(await run('step', { pid: 'a' })).not.toHaveProperty('applies')
    // The nearest refusal: a topic it may not write to
    next({ writes: { other: writes.db } })
    expect(await run('step', { pid: 'a' })).toMatchObject({ code: 'proc:topic_denied' })
    expect(await run('fork', { pid: 'a', childPid: 'b' })).toMatchObject({ ok: true })
    for (const [pid, expected, its] of [['b', true], ['b', undefined], ['a', undefined, { here: true }], ['a', undefined]] as const) {
      expect(await run('step', { pid })).toMatchObject({ ok: true })
      expect(forked()).toBe(expected)
      expect(forks()).toEqual(its)
    }
  })

  it('goes by the clock of whoever runs it, never back behind its last step, and wakes by that clock and not by the date', async context => {
    const { run, dated, next, request, state } = await harness(context), saw = () => (request()!.inputs as { timeMs: number }).timeMs
    const fence = (): JsonValue => {
      const p = state().procs.p as unknown as { incarnation: number; checkpointRoot: string; pendingContinuation: { stepId: string } }
      return { incarnation: p.incarnation, checkpoint: bare(p.checkpointRoot), consumedStepId: p.pendingContinuation.stepId }
    }
    const waits = () => (state().procs.p as unknown as { nextDeadlineMs: number | null }).nextDeadlineMs
    dated(5_000, 1_000)
    next({ waitReason: 'input', waitTimeoutMs: 500 })
    expect(await run('spawn', { pid: 'p' })).toMatchObject({ ok: true })
    expect(waits()).toBe(1_500)
    // By the date its time is long up, by its clock it isn't: it would find that out and sleep again
    dated(9_000, 1_400)
    expect(await run('step', { pid: 'p', deadlineMs: 1_500, fence: fence() })).toMatchObject({ ok: false, code: 'proc:deadline_not_due' })
    dated(9_100, 1_500)
    expect(await run('step', { pid: 'p', deadlineMs: 1_500, fence: fence() })).toMatchObject({ ok: true })
    expect(saw()).toBe(1_500)
    // Somebody else's clock is behind: no process sees time go back
    dated(9_200, 900)
    expect(await run('step', { pid: 'p' })).toMatchObject({ ok: true })
    expect(saw()).toBe(1_500)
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

  it('keeps the last 64 step records, each with a bounded end of stdout, and takes no longer initial stdout', async context => {
    const { run, next, state } = await harness(context)
    await run('spawn', { pid: 'p' })
    for (let step = 2; step <= 64; step++) await run('step', { pid: 'p' })
    next({ stdout: 'A'.repeat(10_000) })
    await run('step', { pid: 'p' })
    const { stepHistory } = (state() as unknown as { procs: { p: { stepHistory: { stdout: string }[] } } }).procs.p
    expect([stepHistory.length, stepHistory.at(-1)!.stdout.length]).toEqual([64, 8192])
    expect(await run('fork', { pid: 'p', childPid: 'expired', fromStep: 1 })).toMatchObject({ code: 'proc:unknown_checkpoint' })
    expect(await run('spawn', { pid: 'long', runFirstQuantum: false, initialCheckpointRoot: ROOT(1), initialStdout: 'X'.repeat(8193) })).toMatchObject({ code: 'proc:invalid_initial_stdout' })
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
      ['writeFile', '/a//b'], ['writeFile', '/a\\b'], ['symlink', '/a/../b'], ['move', '/a']]) {
      unbounded.commands([{ command: command!, arguments: { path: path! } }])
      expect(await unbounded.run('spawn', { pid: 'sandboxed' })).toMatchObject({ code: 'proc:path_denied' })
    }
    const bounded = await harness(context, { vfsAllow: ['/mnt/bot'] })
    bounded.commands([{ command: 'writeFile', arguments: { path: '/bot-2/p' } }])
    expect(await bounded.run('spawn', { pid: 'sandboxed' })).toMatchObject({ code: 'proc:path_denied' })
    expect(await bounded.run('spawn', { pid: 'sandboxed', capabilities: { vfsAllow: ['/mnt'] } })).toMatchObject({ code: 'proc:invalid_capabilities' })
    bounded.commands([{ command: 'writeFile', arguments: { path: '/bot/p' } }])
    expect(await bounded.run('spawn', { pid: 'sandboxed' })).toMatchObject({ ok: true })
    // A link is where it is made: where it leads is asked of whoever follows it
    const link = (path: string) => ({ command: 'symlink', arguments: { path, target: '/elsewhere' } })
    bounded.commands([link('/bot-2/l')])
    expect(await bounded.run('spawn', { pid: 'links' })).toMatchObject({ code: 'proc:path_denied' })
    bounded.commands([link('/bot/l')])
    expect(await bounded.run('spawn', { pid: 'links' })).toMatchObject({ ok: true, applies: [{ commands: [link('/bot/l')] }] })
    // A move's both ends are in scope
    for (const [from, to] of [['/bot/p', '/bot-2/p'], ['/elsewhere', '/bot/q']]) {
      bounded.commands([{ command: 'move', arguments: { from: from!, to: to! } }])
      expect(await bounded.run('spawn', { pid: 'mover' })).toMatchObject({ code: 'proc:path_denied' })
    }
    bounded.commands([{ command: 'move', arguments: { from: '/bot/p', to: '/bot/q' } }])
    expect(await bounded.run('spawn', { pid: 'mover' })).toMatchObject({ ok: true })
  })

  it('stages the modes and times a process sets, each of them only where it may write', async context => {
    const h = await harness(context, { vfsAllow: ['/mnt/bot'] })
    const mode = (path: string) => ({ command: 'chmod', arguments: { path, mode: 0o755 } })
    const times = (...paths: string[]) => ({ command: 'utimes', arguments: { times: Object.fromEntries(paths.map(path => [path, '7'])) } })
    for (const [i, command] of [mode('/bot/p'), times('/bot/p', '/bot/q')].entries()) {
      h.commands([command])
      expect(await h.run('spawn', { pid: `sets${i}` })).toMatchObject({ ok: true, applies: [{ commands: [command] }] })
    }
    for (const command of [mode('/bot-2/p'), mode('/'), times('/bot/p', '/elsewhere'), times('/bot/../p')]) {
      h.commands([command])
      expect(await h.run('spawn', { pid: 'refused' }), JSON.stringify(command)).toMatchObject({ code: 'proc:path_denied' })
    }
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

})

describe('chronolog/proc-tree permissions on a running process', () => {
  const OWNER = 'b'.repeat(64), MEMBER = 'c'.repeat(64), ADMIN = 'a'.repeat(64), GUEST = 'd'.repeat(64)
  const anonymous = { account: null }

  it('shows the processes of a job where there are several, and goes on with it while a request of one waits', async context => {
    const { run, next, state } = await harness(context)
    const processes = [{ pid: 1, ppid: 0, name: 'sh', state: 'waiting', fuelUsed: '5' }, { pid: 2, ppid: 1, name: 'fetch', state: 'waiting', fuelUsed: '3' }]
    const httpRequest = { id: 'r', method: 'GET', url: 'https://example.com/' }
    next({ processes, httpRequest, waitReason: 'stdin' })
    expect(await run('spawn', { pid: 'p' })).toMatchObject({ ok: true })
    expect(state().procs.p).toMatchObject({ status: 'waiting', waitReason: 'stdin', httpRequest, processes })
    // Its prompt takes input all the same; then only the request is left to wait for
    next({ processes, leader: { exitCode: 3 }, httpRequest, waitReason: 'http:r' })
    expect(await run('deliver', { pid: 'p', kind: 'stdin', data: 'x', step: true })).toMatchObject({ ok: true })
    expect(state().procs.p).toMatchObject({ waitReason: 'http:r', httpRequest, leader: { exitCode: 3 } })
    expect(await run('deliver', { pid: 'p', kind: 'stdin', data: 'x', step: true })).toMatchObject({ ok: false, code: 'proc:http_pending' })
    // A signal ends that wait too
    next({ waitReason: 'stdin' })
    expect(await run('signal', { pid: 'p', signal: 'SIGINT', step: true })).toMatchObject({ ok: true })
    expect(state().procs.p).toMatchObject({ waitReason: 'stdin', httpRequest: null })
    for (const key of ['processes', 'leader']) expect(state().procs.p).not.toHaveProperty(key)
  })

  it('lets its owner or an administrator change who may type into a terminal, so members keep it and guests do not', async context => {
    const { run, state } = await harness(context)
    expect(await run('spawn', { pid: 'term', permissions: { deliver: 'writers', signal: 'writers' } })).toMatchObject({ ok: true })
    // Where guests write, `writers` lets a guest type
    expect(await run('deliver', { pid: 'term', kind: 'stdin', data: 'x' }, GUEST, anonymous)).toMatchObject({ ok: true })
    // Only its owner or an administrator changes it: a member that may write may not
    expect(await run('setPermissions', { pid: 'term', permissions: { deliver: 'members' } }, MEMBER)).toMatchObject({ ok: false, code: 'proc:permissions_denied' })
    expect(await run('setPermissions', { pid: 'term', permissions: { deliver: 'members' } }, GUEST, anonymous)).toMatchObject({ ok: false, code: 'proc:permissions_denied' })
    expect(await run('setPermissions', { pid: 'term', permissions: { deliver: 'nobody' } })).toMatchObject({ ok: false, code: 'proc:invalid_permissions' })
    expect(await run('setPermissions', { pid: 'term', permissions: { read: 'members' } })).toMatchObject({ ok: false, code: 'proc:invalid_permissions' })
    expect(await run('setPermissions', { pid: 'term', permissions: { deliver: 'members', signal: 'members' } })).toMatchObject({ ok: true })
    expect(state().procs['term']?.permissions).toMatchObject({ compute: 'writers', deliver: 'members', signal: 'members', fork: 'owner' })
    // Read-only for guests; a member still types
    expect(await run('deliver', { pid: 'term', kind: 'stdin', data: 'x' }, GUEST, anonymous)).toMatchObject({ ok: false, code: 'proc:deliver_denied' })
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
    const fence = { incarnation: moved.incarnation, checkpoint: bare(moved.checkpointRoot), consumedStepId: moved.pendingContinuation.stepId }
    const stale = { ...fence, checkpoint: bare(seen.checkpointRoot), consumedStepId: seen.pendingContinuation.stepId }
    expect(await run('step', { pid, expectedProcess, fence })).toMatchObject({ ok: false, code: 'proc:state_moved' })
    expect(await run('step', { pid, expectedProcess: now, fence: stale })).toMatchObject({ ok: false, code: 'proc:continuation_fenced' })
    // The right checkpoint of the wrong step, the wrong one of the right step, and a reference, which would bring its content along
    for (const wrong of [{ consumedStepId: stale.consumedStepId }, { checkpoint: stale.checkpoint === fence.checkpoint ? '0'.repeat(64) : stale.checkpoint }, { checkpoint: moved.checkpointRoot }, { checkpoint: null }]) {
      expect(await run('step', { pid, fence: { ...fence, ...wrong } })).toMatchObject({ ok: false, code: 'proc:continuation_fenced' })
    }
    expect(contentResourceHashes([fence])).toEqual([])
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

})
