import { describe, expect, it } from 'vitest'
import {
  putWasiProcessDescriptor, seedStandardModules, WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE,
} from '@chronolog/materializer'
import { MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { LogApplicationSession, type LogOperation } from './log-application.js'
import { admitPrincipal, createLog, createLogIdentity, LogService } from './log-session.js'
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

const names = (list: unknown) => ((list as { entries: { path: string }[] }).entries).map(e => e.path).sort()

describe('reading the machine at a past moment', () => {
  it('shows each moment as the live view showed it, before and after an rm -rf, without running a step', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const alice = createLogIdentity({ accountId: 'alice' })
    const bob = createLogIdentity({ accountId: 'bob' })
    const genesis = await createLog(host, { creator: alice, domains: [{ domain: 'os', label: 'public', isDefaultDomain: true, topics: ['vfs', 'process'] }] })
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
})
