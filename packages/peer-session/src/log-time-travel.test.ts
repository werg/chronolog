import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { computeFactId } from '@chronolog/kernel'
import {
  MACHINE_BUILTIN_ID, MACHINE_DESCRIPTOR_FORMAT, MACHINE_PROFILE, putMachineDescriptor,
  type ReducerInvocationInput, type ReducerSandbox,
} from '@chronolog/materializer'
import {
  putWasiProcessDescriptor, seedStandardModules, WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE,
} from '@chronolog/materializer'
import { MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { LogApplicationSession, type LogOperation } from './log-application.js'
import { admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService, LogSession } from './log-session.js'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore } from '@chronolog/records'
import { notaryPolicy } from './log-anchors.js'
import { connectLogApplication, serveLogApplication, type LogOwnerPort } from './log-owner.js'

// A process step: the reducer derives a bounded WASI run (`echo` of its stdin)
const PROCESS = `
import { derive } from 'chronolog:derive';
import { put, get } from 'chronolog:cas';
export default {
  reduce(state, tx, ctx) {
    const stdin = 'cas:sha256-' + put(tx.payload.stdin);
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: {
      inputs: { stdin }, params: { args: ['echo'], env: {}, intentId: tx.opId, authorTimestampMs: tx.authorTimestampMs, pageRoots: [] },
    }, context: null });
    if (out.rejected) return { ok: false, code: out.rejected };
    const node = JSON.parse(get(out.stdoutRef));
    let text = '';
    for (let i = 0; i < node.bytesHex.length; i += 2) text += String.fromCharCode(parseInt(node.bytesHex.slice(i, i + 2), 16));
    return { ok: true, state: { runs: (state?.runs ?? 0) + 1, text } };
  },
  query(state) { return state; },
};
`

function portPair(): readonly [LogOwnerPort, LogOwnerPort] {
  const a = new Set<(event: MessageEvent) => void>()
  const b = new Set<(event: MessageEvent) => void>()
  const port = (to: Set<(event: MessageEvent) => void>, own: Set<(event: MessageEvent) => void>): LogOwnerPort => ({
    postMessage: data => { const ev = { data: structuredClone(data) } as MessageEvent; queueMicrotask(() => { for (const fn of to) fn(ev) }) },
    addEventListener: (_type, fn) => { own.add(fn) },
    removeEventListener: (_type, fn) => { own.delete(fn) },
  })
  return [port(b, a), port(a, b)]
}

const COUNTER = `export default { reduce(state) { return { ok: true, state: { n: (state?.n ?? 0) + 1 } } }, query(state) { return state } }`

const names = (list: unknown) => ((list as { entries: { path: string }[] }).entries).map(e => e.path).sort()

describe('reading the machine at a past moment', () => {
  it('shows each moment as the live view showed it, before and after an rm -rf, without running a step', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const alice = createLogIdentity({ accountId: 'alice' })
    const bob = createLogIdentity({ accountId: 'bob' })
    const genesis = await createLog(host, { creator: alice, domains: [{ domain: 'os', isDefaultDomain: true, topics: ['vfs', 'process'] }] })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.publicKeyHex, role: 'reader', accountId: 'bob' })
    type Policy = { readonly mode: 'execute' } | { readonly mode: 'claims-only'; readonly trustedSigners: ReadonlySet<string>; readonly threshold: number }
    const open = async (identity: typeof alice, policy: Policy, store = new MemoryBytesStore()) => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0, derive: { policy, attest: true } })
      context.onTestFinished(() => app.close())
      await app.sync()
      return app
    }
    const writerStore = new MemoryBytesStore()
    const writer = await open(alice, { mode: 'execute' }, writerStore)
    const std = await seedStandardModules(writer.cas)
    const wasm = await putBlobDag(writer.cas, buildInvocationWasiProcWasm(), 'public')
    const descriptor = await putWasiProcessDescriptor(writer.cas, {
      format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE, program: casRef(wasm.hash), maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000,
    })
    const module = await putPackageDag(writer.cas, {
      name: 'test/process', version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': PROCESS }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive', 'chronolog:cas'],
    }, 'public')
    expect((await writer.session.bindTopic({ domain: 'os', topic: 'vfs', module: std['chronolog/vfs']!, imports: std })).ok).toBe(true)
    expect((await writer.session.bindTopic({ domain: 'os', topic: 'process', module: module.ref, imports: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
    await writer.sync()

    // The live view just after each write: what a replica that folded exactly up to it shows
    const moments: { id: string; root: string; files: string[]; process: unknown }[] = []
    const record = async (op: LogOperation) => {
      expect((await op.materialized()).outcome).toBe('accepted')
      const view = await writer.readView()
      moments.push({ id: op.id, root: view.stateRoot, files: names(await view.query('vfs', { query: 'list', arguments: { path: '/proj' } })), process: view.topic('process') ?? null })
      view.release()
    }
    await record(await writer.write('vfs', 'writeFile', { command: 'writeFile', arguments: { path: '/proj/a.txt', text: 'a' } }))
    await record(await writer.write('vfs', 'writeFile', { command: 'writeFile', arguments: { path: '/proj/b.txt', text: 'b' } }))
    await record(await writer.write('process', 'run', { stdin: 'hello' }))
    // rm -rf /proj
    await record(await writer.write('vfs', 'delete', { command: 'delete', arguments: { path: '/proj' } }))
    await writer.sync()
    expect(moments.map(m => m.files)).toEqual([['/proj/a.txt'], ['/proj/a.txt', '/proj/b.txt'], ['/proj/a.txt', '/proj/b.txt'], []])
    expect(moments[2]!.process).toMatchObject({ runs: 1, text: 'echo\0hello' })

    const expectMoments = async (app: LogApplicationSession | Awaited<ReturnType<typeof connectLogApplication>>) => {
      for (const m of moments) {
        const view = await app.readViewAt({ factId: m.id })
        expect(view.at).toMatchObject({ factId: m.id, pending: [], withheld: [] })
        expect(names(await view.query('vfs', { query: 'list', arguments: { path: '/proj' } }))).toEqual(m.files)
        expect(view.topic('process') ?? null).toEqual(m.process)
        expect(view.stateRoot).toBe(m.root)
        view.release()
      }
    }
    await expectMoments(writer)
    // The latest moment goes on from the live fold; the first folds one write again
    const costsBefore = writer.costs()
    expect((await writer.readViewAt({ factId: moments[3]!.id })).cost).toEqual({ reused: 4, folded: 0 })
    expect((await writer.readViewAt({ factId: moments[0]!.id })).cost).toEqual({ reused: 0, folded: 1 })
    // The session's costs count them too: two reads, what each took and what each folded again
    expect(writer.costs().since(costsBefore)).toMatchObject({ pastReads: 2, pastReusedFacts: 4, pastFoldedFacts: 1 })
    // A time between writes shows the last write at or before it
    const t1 = (await writer.readViewAt({ factId: moments[1]!.id })).at.authorTimeMs
    const between = await writer.readViewAt({ atMs: t1 })
    const k = moments.findIndex(m => m.id === between.at.factId)
    expect(k).toBeGreaterThanOrEqual(1)
    expect(between.stateRoot).toBe(moments[k]!.root)

    await expect(writer.readViewAt({ factId: 'ab'.repeat(32) })).rejects.toMatchObject({ code: 'TIME_TRAVEL_UNKNOWN_FACT' })
    await expect(writer.readViewAt({ atMs: genesis.createdAtMs - 1 })).rejects.toMatchObject({ code: 'TIME_TRAVEL_BEFORE_HISTORY' })

    // Over the owner port, with the same refusals
    const [serverPort, clientPort] = portPair()
    const stop = serveLogApplication(writer, serverPort)
    const remote = await connectLogApplication(clientPort)
    try {
      await expectMoments(remote)
      await expect(remote.readViewAt({ factId: 'ab'.repeat(32) })).rejects.toMatchObject({ code: 'TIME_TRAVEL_UNKNOWN_FACT' })
    } finally { remote.close(); stop() }

    // A branch from before the rm -rf: the files are there, and the log goes on without it
    const branch = await writer.branch({ at: { factId: moments[2]!.id } })
    expect(names(await branch.query('vfs', { query: 'list', arguments: { path: '/proj' } }))).toEqual(['/proj/a.txt', '/proj/b.txt'])
    expect((await branch.submit({ updates: [{ topic: 'vfs', command: 'writeFile', input: { command: 'writeFile', arguments: { path: '/proj/c.txt', text: 'c' } } }] })).accepted).toBe(true)
    expect(names(await branch.query('vfs', { query: 'list', arguments: { path: '/proj' } }))).toEqual(['/proj/a.txt', '/proj/b.txt', '/proj/c.txt'])
    expect(names(await writer.query('vfs', { query: 'list', arguments: { path: '/proj' } }))).toEqual([])
    await branch.close()
    await expect(writer.branch({ at: { factId: moments[2]!.id }, follow: true })).rejects.toMatchObject({ code: 'BRANCH_AT_FOLLOW_UNSUPPORTED' })

    // After reopening, and on a cold replica that takes the writer's claims: the same moments
    await writer.close()
    await expectMoments(await open(alice, { mode: 'execute' }, writerStore))
    await expectMoments(await open(bob, { mode: 'claims-only', trustedSigners: new Set([alice.publicKeyHex]), threshold: 1 }))

    // A replica that trusts no claim of this step never runs it: the step shows as pending, the
    // moment before it as it was
    const stranger = createLogIdentity({ accountId: 'stranger' }).publicKeyHex
    const doubter = await open(bob, { mode: 'claims-only', trustedSigners: new Set([stranger]), threshold: 1 })
    const before = await doubter.readViewAt({ factId: moments[1]!.id })
    expect(before.at.pending).toEqual([])
    expect(before.stateRoot).toBe(moments[1]!.root)
    const step = await doubter.readViewAt({ factId: moments[2]!.id })
    expect(step.at.pending).toEqual([{ domain: 'os', factId: moments[2]!.id, reason: expect.stringMatching(/^DERIVATION_AWAITING_ATTESTATION:/u) }])
    expect(step.at.final).toBe(false)
    expect(step.topic('process') ?? null).toEqual(moments[1]!.process)
    expect(names(await step.query('vfs', { query: 'list', arguments: { path: '/proj' } }))).toEqual(['/proj/a.txt', '/proj/b.txt'])
    await expect(doubter.branch({ at: { factId: moments[2]!.id } })).rejects.toMatchObject({ code: 'BRANCH_AT_PENDING' })
  })

  it('refuses a private write this device could not read then or cannot now, and leaves out the domains it cannot read', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity({ accountId: 'owner' })
    const bob = createLogIdentity({ accountId: 'bob' })
    const group = 'b2'.repeat(32)
    const key = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'pub', isDefaultDomain: true, topics: ['open'] }, { domain: 'team', privacy: { content: { group } }, isDefaultDomain: false, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, key)],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sandbox = new QuickJsSandbox()
    context.onTestFinished(() => sandbox.dispose())
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'pub', topic: 'open', module, initialState: null })).ok).toBe(true)
    expect((await setup.bindTopic({ domain: 'team', topic: 'notes', module, initialState: null })).ok).toBe(true)
    const open = async (identity: typeof owner) => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      context.onTestFinished(() => app.close())
      app.session.setGroupKey(group, 1, key)
      await app.sync()
      return app
    }
    const writer = await open(owner)
    const write = async (topic: string) => {
      const op = await writer.write(topic, 'add', {})
      expect((await op.materialized()).outcome).toBe('accepted')
      await writer.sync()
      return op.id
    }
    const before = await write('notes')
    const publicBefore = await write('open')
    // Bob reads the log only from here on
    await new Promise(resolve => setTimeout(resolve, 5))
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: bob.publicKeyHex, role: 'reader', accountId: 'bob' })
    await new Promise(resolve => setTimeout(resolve, 5))
    const after = await write('notes')
    const reader = await open(bob)
    expect(reader.topic('notes')).toEqual({ n: 2 })

    await expect(reader.readViewAt({ factId: before })).rejects.toMatchObject({ code: 'TIME_TRAVEL_NO_ACCESS', access: 'then', domain: 'team' })
    const early = await reader.readViewAt({ factId: publicBefore })
    expect(early.at.withheld).toEqual([{ domain: 'team', access: 'then' }])
    expect(early.topics).not.toContain('notes')
    expect(early.topic('open')).toEqual({ n: 1 })
    const later = await reader.readViewAt({ factId: after })
    expect(later.at.withheld).toEqual([])
    expect(later.topic('notes')).toEqual({ n: 2 })
    // The writer was a reader all along
    expect((await writer.readViewAt({ factId: before })).topic('notes')).toEqual({ n: 1 })

    // Removed, Bob still holds the facts and keys, and reads none of the private domain's past
    await writer.removeMember(bob.publicKeyHex)
    await reader.caughtUp()
    await expect(reader.readViewAt({ factId: after })).rejects.toMatchObject({ code: 'TIME_TRAVEL_NO_ACCESS', access: 'now', domain: 'team' })
    expect((await reader.readViewAt({ factId: publicBefore })).at.withheld).toEqual([{ domain: 'team', access: 'now' }])
  })

  it('folds a step after a kept copy of the live fold with the past programs, so it waits instead of running', async context => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const quickjs = new QuickJsSandbox()
    context.onTestFinished(() => quickjs.dispose())
    // Counts derivation runs; while `failing`, a run fails on this device (an interruption, never an outcome)
    const runs = { count: 0, failing: false }
    const sandbox = new Proxy(quickjs, {
      get(target, key) {
        if (key === 'invoke') return (input: ReducerInvocationInput) => {
          if (input.method !== 'derive') return target.invoke(input)
          runs.count++
          return runs.failing ? Promise.resolve({ ok: false, code: 'vm:prelude_failed' }) : target.invoke(input)
        }
        const v = (target as unknown as Record<string | symbol, unknown>)[key]
        return typeof v === 'function' ? (v as (...a: unknown[]) => unknown).bind(target) : v
      },
    }) as unknown as ReducerSandbox
    const pkg = async (name: string, source: string, builtins: readonly ('chronolog:machine' | 'chronolog:derive')[]) =>
      (await putPackageDag(cas, { name, version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': source }, exports: { '.': 'index.mjs' }, builtins }, 'public')).ref
    const emulator = await cas.put(new Uint8Array(readFileSync(new URL('../../materializer/assets/machine/riscv-reactor.wasm', import.meta.url))), [], 'public')
    const descriptor = await putMachineDescriptor(cas, {
      format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, emulator: `cas:sha256-${emulator}`, builtin: MACHINE_BUILTIN_ID,
      host: { module: await pkg('test/host', `export default { derive({ inputs }) { return { output: { twice: inputs.a * 2 }, reads: {} }; }, query() { return true; } };`, ['chronolog:machine']), imports: {} },
      maxRamBytes: 1 << 20, maxFuel: 1_000_000,
    })
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const alice = createLogIdentity({ accountId: 'alice' })
    const genesis = await createLog(host, { creator: alice, domains: [{ domain: 'd', isDefaultDomain: true, topics: ['kv', 'calc'] }] })
    const session = new LogSession({ logId: genesis.logId, identity: alice, host, domains: genesis.domains, modules: { cas, sandbox, derive: { policy: { mode: 'execute' } } } })
    await session.bootFromHost()
    expect((await session.bindTopic({ domain: 'd', topic: 'kv', module: await pkg('test/kv', COUNTER, []), imports: {} })).ok).toBe(true)
    const calc = `import { derive } from 'chronolog:derive';
export default { reduce(state, tx, ctx) { return { ok: true, state: derive({ fn: ctx.config.derive.descriptors[0], inputs: { a: tx.payload.a }, context: null }) }; }, query(state) { return state; } };`
    expect((await session.bindTopic({ domain: 'd', topic: 'calc', module: await pkg('test/calc', calc, ['chronolog:derive']), imports: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
    for (let i = 0; i < 64; i++) await session.authorCommand({ domain: 'd', topic: 'kv', command: 'add', input: {} })
    // The step's run fails here: the live fold keeps its 64 facts (and a copy of them) and waits before it
    runs.failing = true
    const step = computeFactId((await session.authorCommand({ domain: 'd', topic: 'calc', command: 'calc', input: { a: 21 } })).fact)
    await session.syncWithHost()
    expect(session.interruptedFolds.get('d')?.message).toMatch(/vm:prelude_failed/u)
    runs.failing = false
    const before = runs.count
    // The read of the past goes on from the live fold's engines, but with programs that never run:
    // the step was never answered here, so it waits
    const at = await session.snapshotAt({ factId: step })
    expect(at.cost).toEqual({ reused: 64, folded: 0 })
    expect(at.at.pending).toEqual([{ domain: 'd', factId: step, reason: expect.stringMatching(/^DERIVATION_AWAITING_ATTESTATION:/u) }])
    expect(runs.count).toBe(before)
    expect(at.snapshot.domains.get('d')!.states.get('kv')).toEqual({ n: 64 })
  })

  it('starts a read of the past from a published checkpoint, and serves a checkpoint\'s own cut before this device\'s history', async context => {
    const clock = { offsetMs: 0 }
    const now = () => Date.now() + clock.offsetMs
    const notary = createLogIdentity()
    const host = new LogService({ identity: notary, store: new MemoryBytesStore(), now, autoAnchor: false })
    const owner = createLogIdentity({ accountId: 'owner' })
    const genesis = await createLog(host, {
      creator: owner, finality: notaryPolicy(notary.publicKeyHex, { slackMs: 1_000, intervalMs: 0 }),
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sandbox = new QuickJsSandbox()
    context.onTestFinished(() => sandbox.dispose())
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox }, now })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: null })).ok).toBe(true)
    const open = async (options: { readonly store?: MemoryBytesStore; readonly identity?: typeof owner; readonly trust?: 'none' } = {}) => {
      const app = await LogApplicationSession.open({ genesis, identity: options.identity ?? createLogIdentity(), host, store: options.store ?? new MemoryBytesStore(), syncIntervalMs: 0, now, ...(options.trust ? { checkpoints: { trust: options.trust } } : {}) })
      context.onTestFinished(() => app.close())
      await app.caughtUp()
      return app
    }
    const writer = await open({ identity: owner })
    const settle = async () => {
      await writer.sync()
      await host.anchor()
      clock.offsetMs += 1_001
      await host.anchor()
      await writer.sync()
      await writer.sync()
    }
    const ids: string[] = []
    const add = async (count: number) => {
      for (let i = 0; i < count; i++) ids.push((await writer.write('counter', 'add', {})).id)
      await settle()
    }
    await add(3)
    const [first] = await writer.publishCheckpoint('app')
    await add(2)
    const [second] = await writer.publishCheckpoint('app')
    await add(2)
    expect(second!.throughMs).toBeGreaterThan(first!.throughMs)
    const seen = async (app: LogApplicationSession, target: { readonly atMs: number } | { readonly factId: string }) => {
      const view = await app.readViewAt(target)
      try { return { n: view.topic('counter'), root: view.stateRoot, cost: view.cost } } finally { view.release() }
    }
    const atFirst = await seen(writer, { atMs: first!.throughMs })
    const atSecond = await seen(writer, { atMs: second!.throughMs })
    expect([atFirst.n, atSecond.n]).toEqual([{ n: 3 }, { n: 5 }])

    // A device with the whole history starts at a checkpoint it kept, not at the genesis, and sees the same
    const replay = await open({ trust: 'none' })
    expect(replay.session.checkpointBaseOf('app')).toBeUndefined()
    const sixth = await seen(replay, { factId: ids[5]! })
    expect(sixth).toMatchObject({ n: { n: 6 }, cost: { reused: 0, folded: 6 } })
    expect(await replay.keepPastCheckpoints([second!])).toEqual({ kept: ['app'], refused: [] })
    expect(await seen(replay, { factId: ids[5]! })).toEqual({ ...sixth, cost: { reused: 5, folded: 1 } })

    // A device that started from the newest checkpoint holds no history before it: it serves the
    // checkpoint's own cut, and an earlier published checkpoint's cut once it keeps that one
    const store = new MemoryBytesStore()
    const reader = await open({ store })
    expect(reader.session.checkpointBaseOf('app')?.throughMs).toBe(second!.throughMs)
    expect(await seen(reader, { atMs: second!.throughMs })).toEqual({ ...atSecond, cost: { reused: 0, folded: 0 } })
    await expect(reader.readViewAt({ atMs: first!.throughMs })).rejects.toMatchObject({ code: 'TIME_TRAVEL_BEFORE_HISTORY' })
    await expect(reader.readViewAt({ atMs: second!.throughMs - 1 })).rejects.toMatchObject({ code: 'TIME_TRAVEL_BEFORE_HISTORY' })
    // A page keeps the older checkpoint through its owner port
    const [serverPort, clientPort] = portPair()
    const stop = serveLogApplication(reader, serverPort)
    const remote = await connectLogApplication(clientPort)
    try {
      const forged = { ...first!, claim: { ...first!.claim, throughMs: first!.throughMs + 1 } }
      expect(await remote.keepPastCheckpoints([forged])).toEqual({ kept: [], refused: [{ domain: 'app', reason: 'CHECKPOINT_CLAIM_INVALID' }] })
      expect(await remote.keepPastCheckpoints([first!])).toEqual({ kept: ['app'], refused: [] })
      const view = await remote.readViewAt({ atMs: first!.throughMs })
      try { expect({ n: view.topic('counter'), root: view.stateRoot, cost: view.cost }).toEqual({ ...atFirst, cost: { reused: 0, folded: 0 } }) } finally { view.release() }
    } finally { remote.close(); stop() }
    expect(await seen(reader, { atMs: first!.throughMs })).toEqual({ ...atFirst, cost: { reused: 0, folded: 0 } })
    if (first!.throughMs + 1 < second!.throughMs) {
      await expect(reader.readViewAt({ atMs: first!.throughMs + 1 })).rejects.toMatchObject({ code: 'TIME_TRAVEL_BEFORE_HISTORY' })
    }
    await reader.close()
    const reopened = await open({ store })
    expect(reopened.session.pastCheckpointsOf('app').map(c => c.throughMs)).toEqual([first!.throughMs])
    expect(await seen(reopened, { atMs: first!.throughMs })).toEqual({ ...atFirst, cost: { reused: 0, folded: 0 } })

    // A withdrawal after a checkpoint outdates it: the read folds from the genesis, and the fact counts for nothing
    await writer.withdraw([ids[0]!])
    await settle()
    await replay.caughtUp()
    expect(await seen(replay, { factId: ids[5]! })).toMatchObject({ n: { n: 5 }, cost: { reused: 0, folded: 6 } })
  })
})
