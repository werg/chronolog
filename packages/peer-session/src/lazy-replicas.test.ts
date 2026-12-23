import { describe, expect, it, vi, type TestContext } from 'vitest'
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import {
  MACHINE_BUILTIN_ID, MACHINE_DESCRIPTOR_FORMAT, MACHINE_PROFILE, QuickJsSandbox,
  WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE, putMachineDescriptor, putWasiProcessDescriptor,
} from '@chronolog/materializer'
import { MemoryBytesStore, casRef, putBlobDag, putPackageDag, readBlobDag, type BytesStore } from '@chronolog/records'
import * as persistence from './log-session-persistence.js'
import { DerivationTable } from '../../materializer/src/derivation-table.js'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { compareLazyEager, digestReplica, digestMismatch, heldFactIds } from './lazy-replica-harness.js'
import { IDLE_CONTENT_LIMIT } from './idle-prefetch.js'
import { createLiveView } from './live-view.js'
import { PREVIEW_MAX_BYTES, previewsOf, previewsOfWrites } from './log-previews.js'
import { computeFactId, computeIntentId, decodeFactBatchProof, signFact, type FactPart, type SignedFact, type UnsignedFact } from '@chronolog/kernel'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'
import { connectLogService, createLogServiceHandler, type LogServiceApi } from './log-service.js'

// Lazy against eager (docs/LAZY_REPLICAS.md#verification): a replica that trusts claims and
// observes nothing pays for none of the steps others ran, and once forced reaches exactly the state
// of a replica that ran everything, before and after both reopen.

const SLACK_MS = 2_500
/** A fresh unsigned fact shaped as `fact` (its author, time, target and label), to hand-write a companion. */
const companionOf = (fact: SignedFact): UnsignedFact => ({ v: 1, author: fact.author, authorTime: fact.authorTime, target: fact.target, label: fact.label, parts: [], nonce: globalThis.crypto.getRandomValues(new Uint8Array(12)) })
const TRUST = { policy: { mode: 'trust' as const, trustedSigners: '*' as const, threshold: 1 } }
const EXECUTE = { policy: { mode: 'execute' as const } }

const WASI_REDUCER = `
import { derive } from 'chronolog:derive';
import { put, get } from 'chronolog:cas';
export default {
  reduce(state, tx, ctx) {
    // Input the submitter uploaded is named, not carried: a replica holds it only once a run reads it
    const stdin = tx.payload.stdinRef ?? 'cas:sha256-' + put(tx.payload.stdin);
    const result = derive({ fn: ctx.config.derive.descriptors[0], inputs: {
      inputs: { stdin }, params: { args: ['echo'], env: {}, intentId: tx.opId, authorTimestampMs: tx.authorTimestampMs, pageRoots: [] },
    }, context: null });
    if (result.rejected) return { ok: false, code: result.rejected };
    const node = JSON.parse(get(result.stdoutRef));
    return { ok: true, state: { runs: [...(state?.runs ?? []), node.bytesHex] } };
  },
  query(state) { return state; },
};
`

const MACHINE_REDUCER = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { n: tx.payload.n }, context: null });
    return { ok: true, state: [...(state ?? []), out] };
  },
  query(state) { return state; },
};
`

/** A log with one public domain whose `process` topic runs `reducer`, and an owner writing to it. */
async function pageLog(context: TestContext, reducer: string, descriptorOf: (app: LogApplicationSession) => Promise<string>, ownerSandbox?: QuickJsSandbox) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }), creator: owner, creatorAccountId: 'owner', domains: [
    { domain: 'os', isDefaultDomain: true, topics: ['process'] },
  ] })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
    derive: { ...EXECUTE, attest: true }, ...(ownerSandbox === undefined ? {} : { sandbox: ownerSandbox }) })
  context.onTestFinished(() => app.close())
  await app.sync()
  const descriptor = await descriptorOf(app)
  const module = await putPackageDag(app.cas, {
    name: 'test/lazy-replicas', version: '1.0.0', runtime: 'esm-quickjs',
    files: { 'index.mjs': reducer }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive', 'chronolog:cas'],
  }, 'public')
  expect((await app.session.bindTopic({ domain: 'os', topic: 'process', module: module.ref, imports: {},
    config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  await app.sync()
  const open = (derive: typeof TRUST | typeof EXECUTE, identity = createLogIdentity()) => async (store: BytesStore) => {
    const replica = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0, prefetch: false, derive })
    await replica.sync()
    return replica
  }
  return { app, owner, open, genesis, host }
}

/** A host whose next content request waits for `release` once `arm` was called (an idle fetch caught in flight). */
function gatedHost(host: LogService) {
  let armed = false
  let held = false
  let release: () => void = () => {}
  const gated = new Proxy(host, {
    get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (key !== 'getContent') return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
      return async (...args: Parameters<LogService['getContent']>) => {
        if (armed) {
          armed = false
          held = true
          await new Promise<void>(resolve => { release = resolve })
        }
        return target.getContent(...args)
      }
    },
  })
  return { host: gated, arm: () => { armed = true }, get held() { return held }, release: () => release() }
}

/**
 * A host over a slow line: a content answer takes 400 ms, a pack comes in pieces of 256 KiB, one in
 * 100 ms. `sent` counts the bytes of large answers that went out, also of those cancelled on the way.
 */
function slowHost(host: LogService) {
  const counts = { sent: 0, cancelled: 0, packs: 0 }
  const wait = (ms: number) => new Promise(resolve => setTimeout(resolve, ms))
  const handle = createLogServiceHandler({ call: async (method, args) => (host[method] as (...a: unknown[]) => unknown).apply(host, [...args]) })
  const client = connectLogService('https://example.test/log', { signals: false, fetch: async (input, init) => (await handle(new Request(input, init)))! })
  const fetchBlob: NonNullable<LogServiceApi['fetchBlob']> = async (logId, root, options) => {
    const { signal, ...rest } = options ?? {}
    const response = await client.fetchBlob!(logId, root, rest)
    if (response === null) return null
    const pack = new Uint8Array(await response.arrayBuffer())
    let at = 0
    counts.packs++
    const body = new ReadableStream<Uint8Array>({
      async pull(controller) {
        await wait(100)
        if (signal?.aborted === true) { counts.cancelled++; controller.error(signal.reason); return }
        const piece = pack.slice(at, at += 256 * 1024)
        counts.sent += piece.byteLength
        controller.enqueue(piece)
        if (at >= pack.byteLength) controller.close()
      },
    }, { highWaterMark: 0 })
    return new Response(body, { headers: response.headers })
  }
  const slow = new Proxy(host, {
    get(target, key) {
      if (key === 'fetchBlob') return fetchBlob
      const value = Reflect.get(target, key) as unknown
      if (key !== 'getContent') return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
      return async (logId: string, hashes: readonly string[], options?: Parameters<LogService['getContent']>[2]) => {
        const { signal, ...rest } = options ?? {}
        const answer = await target.getContent(logId, hashes, rest)
        counts.sent += answer.nodes.reduce((sum, node) => sum + node.encoded.byteLength, 0)
        await wait(400)
        if (signal?.aborted === true) { counts.cancelled++; throw signal.reason }
        return answer
      }
    },
  })
  return { host: slow, counts }
}

describe('lazy against eager replicas', () => {
  it('a lazy replica takes the submitter\'s claims without running or fetching the program, and once forced matches an eager replica, also after reopening', async context => {
    resetPerfCounters()
    let programHash = ''
    const { app, owner, open } = await pageLog(context, WASI_REDUCER, async a => {
      const wasm = await putBlobDag(a.cas, buildInvocationWasiProcWasm(), 'public')
      programHash = wasm.hash
      return putWasiProcessDescriptor(a.cas, {
        format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE, program: casRef(wasm.hash),
        maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000,
      })
    })
    const inputs: string[] = []
    for (const stdin of ['one', 'two', 'three']) {
      const stdinRef = casRef((await putBlobDag(app.cas, utf8(stdin), 'public')).hash)
      inputs.push(stdinRef)
      expect(await (await app.submit({ updates: [{ topic: 'process', command: 'run', input: { stdinRef } }], attest: true })).finalized()).toMatchObject({ outcome: 'accepted' })
    }
    await app.sync()
    // A write that took longer than its window to arrive is written again, and its step runs again
    expect(app.costs().executedSteps).toBe(3 + (perfCounters()['session.ownWrite.rewritten:late'] ?? 0))

    const lazyIdentity = createLogIdentity(), eagerIdentity = createLogIdentity()
    const heldProgram: boolean[] = []
    const heldInputs: boolean[] = []
    const lazyOpen = open(TRUST, lazyIdentity)
    const comparison = compareLazyEager({
      eager: open(EXECUTE, eagerIdentity),
      lazy: async store => {
        const replica = await lazyOpen(store)
        heldProgram.push(await replica.cas.get(programHash, 'public') !== null)
        heldInputs.push(await replica.cas.get(inputs[0]!.slice('cas:sha256-'.length), 'public') !== null)
        return replica
      },
      budget: { instantiations: 0, executedSteps: 0, verifiedSteps: 0 },
      stores: { eager: new MemoryBytesStore(), lazy: new MemoryBytesStore() },
    })
    await expect(comparison).resolves.toMatchObject({ forced: { verified: 3, overturned: 0 } })
    const run = await comparison
    expect(run.overBudget).toEqual({})
    expect(run.background.trustedSteps).toBe(3)
    // Folding the log cost the lazy replica the claims' small JSON nodes, never the program
    expect(heldProgram[0]).toBe(false)
    // nor the input its steps read: forcing them fetches it, as content the run reaches for
    expect(heldInputs[0]).toBe(false)
    expect(run.lazyAttestation).toMatchObject({ claimed: 3, executed: 0, verified: 0, claimers: [owner.publicKeyHex] })
    expect(run.forced).toMatchObject({ verified: 3, overturned: 0 })
    expect(run.forced.fuel).toBeGreaterThan(0)
    expect(run.mismatch).toBeNull()
    expect(run.reopened.lazyBackground.instantiations).toBe(0)
  }, 60_000)

  it('a lazy replica shows a false claim until forced, then overturns it and reaches the eager state, also after reopening', async context => {
    const lying = new QuickJsSandbox()
    context.onTestFinished(() => lying.dispose?.())
    const honest = lying.invoke.bind(lying)
    let derives = 0
    // The owner's device answers its first derivation falsely and claims that answer
    vi.spyOn(lying, 'invoke').mockImplementation(async input =>
      input.method === 'derive' && ++derives === 1 ? { ok: true, value: { output: 99, reads: {} } } : honest(input))
    const { app, open } = await pageLog(context, MACHINE_REDUCER, async a => putMachineDescriptor(a.cas, {
      format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, builtin: MACHINE_BUILTIN_ID,
      emulator: casRef(await a.cas.put(utf8('unused'), [], 'public')),
      host: { module: casRef(await a.cas.put(utf8(`export default {
        derive({ inputs }) { return { output: inputs.n, reads: {} }; },
        query() { return true; }
      };`), [], 'public')), imports: {} }, maxRamBytes: 65_536, maxFuel: 1_000_000,
    }), lying)
    for (const n of [1, 2]) {
      expect(await (await app.submit({ updates: [{ topic: 'process', command: 'run', input: { n } }], attest: true })).finalized()).toMatchObject({ outcome: 'accepted' })
    }
    await app.sync()
    expect(await app.query('process', null)).toEqual([99, 2])

    const shown: unknown[] = []
    const lazyOpen = open(TRUST)
    const run = await compareLazyEager({
      eager: open(EXECUTE),
      lazy: async store => {
        const replica = await lazyOpen(store)
        shown.push(await replica.query('process', null))
        return replica
      },
      budget: { instantiations: 0, executedSteps: 0 },
      stores: { eager: new MemoryBytesStore(), lazy: new MemoryBytesStore() },
    })
    // Before it is forced the lazy replica shows what the claims say, and says it took them on trust
    expect(shown[0]).toEqual([99, 2])
    expect(run.lazyAttestation).toMatchObject({ claimed: 2, executed: 0 })
    expect(run.overBudget).toEqual({})
    expect(run.forced).toMatchObject({ verified: 2, overturned: 1 })
    expect(run.mismatch).toBeNull()
    expect(JSON.parse(run.lazy.domains['os']!)).toMatchObject({ topics: [['process', expect.any(String), [1, 2]]] })
  }, 60_000)

  it('a lazy replica that overturned a claim keeps the disproof, so neither a sibling tab nor a reopened replica shows the false answer again', async context => {
    const lying = new QuickJsSandbox()
    context.onTestFinished(() => lying.dispose?.())
    const honest = lying.invoke.bind(lying)
    let derives = 0
    // The owner's device answers its first derivation falsely and claims that answer
    vi.spyOn(lying, 'invoke').mockImplementation(async input =>
      input.method === 'derive' && ++derives === 1 ? { ok: true, value: { output: 99, reads: {} } } : honest(input))
    const { app, open } = await pageLog(context, MACHINE_REDUCER, async a => putMachineDescriptor(a.cas, {
      format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, builtin: MACHINE_BUILTIN_ID,
      emulator: casRef(await a.cas.put(utf8('unused'), [], 'public')),
      host: { module: casRef(await a.cas.put(utf8(`export default {
        derive({ inputs }) { return { output: inputs.n, reads: {} }; },
        query() { return true; }
      };`), [], 'public')), imports: {} }, maxRamBytes: 65_536, maxFuel: 1_000_000,
    }), lying)
    for (const n of [1, 2]) {
      expect(await (await app.submit({ updates: [{ topic: 'process', command: 'run', input: { n } }], attest: true })).finalized()).toMatchObject({ outcome: 'accepted' })
    }
    await app.sync()
    expect(await app.query('process', null)).toEqual([99, 2])

    const store = new MemoryBytesStore()
    const lazy = await open(TRUST)(store)
    // A sibling tab over the same store, open while the first verifies
    const decisions = vi.spyOn(DerivationTable.prototype, 'answer')
    const sibling = await open(TRUST)(store)
    const held = decisions.mock.calls.map(([request], i) => ({ request, table: decisions.mock.contexts[i] as DerivationTable }))
      .find(({ request, table }) => table.known(request)?.output === 99)
    decisions.mockRestore()
    context.onTestFinished(() => sibling.close())
    expect(await lazy.query('process', null)).toEqual([99, 2])
    expect(await sibling.query('process', null)).toEqual([99, 2])
    expect(await lazy.session.verify()).toMatchObject({ verified: 2, overturned: 1 })
    expect(await lazy.query('process', null)).toEqual([1, 2])
    await lazy.close()
    // The sibling takes the disproof from the store and stops showing the claim, without verifying
    // Observe the cached decision after importing the disproof but before
    // refolding replaces the answer with the locally executed result.
    expect(held).toBeDefined()
    const sync = persistence.syncFromStore
    const observed: unknown[] = []
    const importing = vi.spyOn(persistence, 'syncFromStore').mockImplementationOnce(session =>
      sync({ ...session, dropFolds(domain) {
        if (domain === 'os') observed.push(held!.table.answer(held!.request))
        session.dropFolds(domain)
      } }))
    try { expect(await sibling.session.syncFromStore()).toContain('os') } finally { importing.mockRestore() }
    expect(observed).toEqual([undefined])
    expect(await sibling.query('process', null)).toEqual([1, 2])
    // Discard the optional fold cache so recovery must read the persisted disproof.
    await sibling.close()
    for (const key of await store.keys()) if (key.endsWith('/fs/os')) await store.delete(key)
    // Reopened from its store: the disproved claim is not taken again, so the step runs here
    const reopened = await open(TRUST)(store)
    context.onTestFinished(() => reopened.close())
    expect(await reopened.query('process', null)).toEqual([1, 2])
    // The true claim taken (or, from the fold it kept, checked), the false one run here (or kept as
    // overturned): a warm reopen keeps the fold and its badges, a refold takes the claims again
    const badges = reopened.attestation()
    expect(badges.claimed + badges.verified).toBe(1)
    expect(badges.executed + badges.overturned).toBe(1)
    // A replica with another store still takes the claim until it verifies
    const fresh = await open(TRUST)(new MemoryBytesStore())
    context.onTestFinished(() => fresh.close())
    expect(await fresh.query('process', null)).toEqual([99, 2])
  }, 60_000)

  it('a replica reads a header of a large file for a few nodes, asks whether content exists for its root only, and reads the same bytes as a full read', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }), creator: owner, creatorAccountId: 'owner', domains: [
      { domain: 'os', isDefaultDomain: true, topics: ['files'] },
    ] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    // 5 MiB: 80 chunks of 64 KiB under a root and two branches
    const file = new Uint8Array(5 * 1024 * 1024)
    for (let i = 0; i < file.length; i++) file[i] = (i * 31 + (i >>> 16)) & 0xff
    const ref = await app.content.put(file, { visibility: 'public' })
    const other = await app.content.put(file.subarray(0, 3 * 65_536), { visibility: 'public' })
    await app.sync()

    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false })
    context.onTestFinished(() => reader.close())
    await reader.sync()
    const before = reader.costs()
    expect(await reader.content.get(ref, { offset: 0, length: 258 })).toEqual(file.subarray(0, 258))
    const header = reader.costs().since(before)
    expect(header.nodes).toBe(3)
    expect(header.bytes).toBeLessThan(2 * 65_536)
    // Across a chunk boundary and in the second branch; past the end it returns what there is
    expect(await reader.content.get(ref, { offset: 65_530, length: 20 })).toEqual(file.subarray(65_530, 65_550))
    expect(await reader.content.get(ref, { offset: 70 * 65_536 + 5, length: 9 })).toEqual(file.subarray(70 * 65_536 + 5, 70 * 65_536 + 14))
    expect(await reader.content.get(ref, { offset: file.length - 4, length: 100 })).toEqual(file.subarray(file.length - 4))
    expect(await reader.content.get(ref, { offset: file.length + 1, length: 1 })).toEqual(new Uint8Array(0))
    await expect(reader.content.get('0'.repeat(64), { offset: 0, length: 1 })).rejects.toThrow('CONTENT_MISSING')

    const beforeHas = reader.costs()
    expect(await reader.content.has(other)).toBe(true)
    expect(reader.costs().since(beforeHas).nodes).toBe(1)
    expect(await reader.content.has('1'.repeat(64))).toBe(false)
    // A full read afterwards is the same file
    expect(Buffer.from((await reader.content.get(ref))!).equals(file)).toBe(true)
  }, 60_000)

  it('a feed reads its tail and then only what is new, wakes for its own topics, rests while paused, and a change hashes no state nobody reads', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }), creator: owner, creatorAccountId: 'owner', domains: [
      { domain: 'os', isDefaultDomain: true, topics: ['chat', 'pipe'] },
      { domain: 'misc', isDefaultDomain: false, topics: ['other'] },
    ] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    await app.sync()
    const module = `cas:sha256-${await app.cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } }, query(s) { return s ?? [] } }'), [], 'public')}`
    for (const [domain, topic] of [['os', 'chat'], ['os', 'pipe'], ['misc', 'other']] as const) {
      expect((await app.session.bindTopic({ domain, topic, module, initialState: [] })).ok).toBe(true)
    }
    await app.sync()
    const write = async (topic: string, n: number) => {
      expect(await (await app.submit({ updates: [{ topic, command: 'add', input: { n } }] })).materialized()).toMatchObject({ outcome: 'accepted' })
    }
    for (let n = 1; n <= 5; n++) { await write('chat', n); await write('pipe', n); await write('other', n) }

    // The tail: the last three chat messages, whatever else shares their domain
    const tail = await app.history({ topics: ['chat'], tail: true, limit: 3 })
    expect(tail.commands.map(c => (c.parts[0]!.input as { n: number }).n)).toEqual([3, 4, 5])
    expect(tail.more).toBe(true)
    expect(await app.history({ topics: ['chat'], tail: true, limit: 50 })).toMatchObject({ more: false, commands: { length: 5 } })
    expect((await app.history({ topics: ['chat'], cursor: tail.next })).commands).toEqual([])
    // Final commands are found by bisection: a page past a place, before one, or the last few
    await app.whenFinal('os')
    const finals = app.session.finalCommands('os', { limit: 100 })
    expect(finals).toHaveLength(10)
    const place = (i: number) => ({ authorTimeMs: finals[i]!.authorTimeMs ?? 0, factId: finals[i]!.factId })
    const ids = (commands: readonly { readonly factId: string }[]) => commands.map(c => c.factId)
    expect(ids(app.session.finalCommands('os', { last: true, limit: 2 }))).toEqual(ids(finals.slice(8)))
    expect(ids(app.session.finalCommands('os', { after: place(3), limit: 2 }))).toEqual(ids(finals.slice(4, 6)))
    expect(ids(app.session.finalCommands('os', { after: place(3), before: place(7), last: true, limit: 2 }))).toEqual(ids(finals.slice(5, 7)))
    expect(ids(app.session.finalCommands('os', { after: place(9) }))).toEqual([])

    // A change wakes a listener for its own topics only, and hashes the state only when read
    const woke: string[][] = []
    const stopChat = app.onChange(change => woke.push([...change.changedTopics]), { topics: ['chat'] })
    const roots = vi.spyOn(app.session, 'computeStateRoot')
    const atChange: number[] = []
    let read: unknown = null
    const stopAll = app.onChange(change => { atChange.push(roots.mock.calls.length); if (atChange.length === 1) read = change.revision })
    const live = createLiveView(app, view => view.topic<unknown[]>('chat')?.length ?? 0, { watchTopics: ['chat'] })
    context.onTestFinished(() => live.close())
    expect((await live.ready()).value).toBe(5)
    const derived = vi.fn()
    live.subscribe(derived)
    derived.mockClear()

    await write('other', 6)
    expect(woke).toEqual([])
    expect(atChange[0]).toBe(0)
    expect(read).toMatchObject({ stateRoot: app.session.computeStateRoot() })
    expect(roots.mock.calls.length).toBeGreaterThanOrEqual(2)

    live.pause()
    expect(live.paused).toBe(true)
    await new Promise(resolve => setTimeout(resolve, 50))
    derived.mockClear()
    const shown = live.snapshot?.value
    await write('chat', 6)
    await write('chat', 7)
    expect(woke.length).toBe(2)
    expect(woke[0]).toContain('chat')
    expect(derived).not.toHaveBeenCalled()
    expect(shown).toBe(5)
    expect(live.snapshot?.value).toBe(5)
    // Only what is new since the tail's cursor
    const fresh = await app.history({ topics: ['chat'], cursor: tail.next })
    expect(fresh.commands.map(c => (c.parts[0]!.input as { n: number }).n)).toEqual([6, 7])
    expect((await app.history({ topics: ['chat'], cursor: fresh.next })).commands).toEqual([])

    live.resume()
    await vi.waitFor(() => expect(live.snapshot?.value).toBe(7))
    // Resuming rederives once, straight to the newest state (later calls are settlement moving on)
    expect(derived.mock.calls[0]![0]).toMatchObject({ value: 7 })
    stopChat(); stopAll()
  }, 60_000)

  it('a write carries a signed preview that readers list for nothing and fetch alone when they show it, and that is never state', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }), creator: owner, creatorAccountId: 'owner', domains: [
      { domain: 'os', isDefaultDomain: true, topics: ['windows'] },
    ] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    await app.sync()
    const module = `cas:sha256-${await app.cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } }, query(s) { return s ?? [] } }'), [], 'public')}`
    expect((await app.session.bindTopic({ domain: 'os', topic: 'windows', module, initialState: [] })).ok).toBe(true)
    await app.sync()
    const thumbnail = new Uint8Array(1000).map((_, i) => i & 0xff)
    await (await app.submit({ updates: [{ topic: 'windows', command: 'open', input: { title: 'notes' } }], preview: { bytes: thumbnail, mediaType: 'image/webp' } })).materialized()
    await app.submit({ updates: [{ topic: 'windows', command: 'open', input: { title: 'plain' } }] })
    await expect(app.submit({ updates: [{ topic: 'windows', command: 'open', input: {} }], preview: { bytes: new Uint8Array(PREVIEW_MAX_BYTES + 1), mediaType: 'image/webp' } }))
      .rejects.toThrow('PREVIEW_TOO_LARGE')
    await expect(app.session.authorCommand({ domain: 'os', topic: 'windows', command: 'open', input: {}, previews: [{ topic: 'other', ref: `cas:sha256-${'a'.repeat(64)}`, bytes: 1, mediaType: 'image/png' }] }))
      .rejects.toThrow('PREVIEW_TOPIC_NOT_WRITTEN')
    // A preview that names something other than a leaf of its declared size reads as nothing
    const wrong = await app.cas.put(utf8('twelve bytes'), [], 'public')
    await app.session.publishContent([wrong])
    await app.session.authorCommand({ domain: 'os', topic: 'windows', command: 'open', input: { title: 'forged' }, previews: [{ topic: 'windows', ref: `cas:sha256-${wrong}`, bytes: 99, mediaType: 'image/png' }] })
    await app.sync()

    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false })
    context.onTestFinished(() => reader.close())
    await reader.sync()
    // Folding and listing fetch none of it
    const before = reader.costs()
    const listed = reader.previews.list('windows')
    expect(listed.map(p => p.bytes)).toEqual([1000, 99])
    const latest = reader.previews.list('windows', { author: owner.publicKeyHex })[0]!
    expect(latest).toMatchObject({ topic: 'windows', mediaType: 'image/webp', bytes: 1000, authorHex: owner.publicKeyHex, domain: 'os' })
    expect(await reader.cas.get(latest.ref.slice('cas:sha256-'.length), 'public')).toBeNull()
    expect(reader.costs().since(before).nodes).toBe(0)
    // Shown: one node, fetched alone
    expect(await reader.previews.read(latest)).toEqual(thumbnail)
    expect(reader.costs().since(before).nodes).toBe(1)
    expect(await reader.previews.read(reader.previews.latest('windows')!)).toBeNull()
    // Never state: the topic holds the commands alone, as on a replica that never read a preview
    expect(await reader.query('windows', null)).toEqual([{ title: 'notes' }, { title: 'plain' }, { title: 'forged' }])
    expect(reader.session.computeStateRoot()).toBe(app.session.computeStateRoot())
    // A reader takes at most one well-formed preview per topic the fact writes, and ignores the rest
    const ref = `cas:sha256-${'b'.repeat(64)}`
    const part = (tuple: unknown[]) => ({ kind: 'assertion', relation: 'preview', tuple })
    expect(previewsOf({ parts: [
      { kind: 'command', topic: 'windows', command: 'open', input: {} },
      part(['v1', 'elsewhere', ref, 10, 'image/png']),
      part(['v2', 'windows', ref, 10, 'image/png']),
      part(['v1', 'windows', ref, PREVIEW_MAX_BYTES + 1, 'image/png']),
      part(['v1', 'windows', ref, 10, 'image/png']),
      part(['v1', 'windows', ref, 11, 'image/png']),
    ] } as unknown as SignedFact)).toEqual([{ topic: 'windows', ref, bytes: 10, mediaType: 'image/png' }])
  }, 60_000)

  it('a write for the fork family takes its preview in a log-targeted companion, signed in the same batch, that readers list under the write', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }), creator: owner, creatorAccountId: 'owner', domains: [
      { domain: 'os', isDefaultDomain: true, topics: ['windows', 'other', 'third'] },
    ] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, writeTarget: 'family' })
    context.onTestFinished(() => app.close())
    await app.sync()
    const module = `cas:sha256-${await app.cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } }, query(s) { return s ?? [] } }'), [], 'public')}`
    for (const topic of ['windows', 'other', 'third']) expect((await app.session.bindTopic({ domain: 'os', topic, module, initialState: [] })).ok).toBe(true)
    await app.sync()
    const thumbnail = new Uint8Array(900).map((_, i) => (i * 7) & 0xff)
    const pushes = vi.spyOn(host, 'submitEntries')
    const pending = app.submit({ updates: [{ topic: 'windows', command: 'open', input: { title: 'notes' } }, { topic: 'other', command: 'open', input: { title: 'side' } }],
      preview: { bytes: thumbnail, mediaType: 'image/webp' } })
    await expect(pending).resolves.toBeDefined()
    const op = await pending
    expect((await op.materialized()).outcome).toBe('accepted')
    await app.sync()
    // Both facts went out in one delivery
    expect(pushes.mock.calls.filter(([, p]) => p.domain === 'os').map(([, p]) => p.items.length)).toEqual([2])
    pushes.mockRestore()

    const held = app.session.heldFacts('os')!
    const write = held.find(f => f.parts.some(p => p.kind === 'command' && p.topic === 'windows'))!
    const companion = held.find(f => f.parts.every(p => p.kind === 'assertion' && p.relation === 'preview'))!
    // The write stays on its family, clean of assertions; the companion is the log's, bound to its intent id
    expect(write.target.kind).toBe('family')
    expect(write.parts.some(p => p.kind === 'assertion')).toBe(false)
    expect(companion.target).toEqual({ kind: 'log', logId: app.session.logId })
    expect(companion.authorTime).toBe(write.authorTime)
    expect(companion.parts).toEqual([{ kind: 'assertion', relation: 'preview', tuple: ['v1-of', computeIntentId(write), 'windows', expect.stringMatching(/^cas:sha256-/u), 900, 'image/webp'] }])
    // One signature covers both: a batch of two
    expect(decodeFactBatchProof(write.signature)).toMatchObject({ count: 2 })
    expect(decodeFactBatchProof(companion.signature)!.signature).toEqual(decodeFactBatchProof(write.signature)!.signature)
    // A companion naming a write the author never wrote, or a topic the write does not command, shows nothing
    const ref = previewsOfWrites(companion)[0]!.ref
    const forged = await host.submitEntries(app.session.logId, { domain: 'os', items: [
      { kind: 'assertion', relation: 'preview', tuple: ['v1-of', 'c'.repeat(64), 'other', ref, 900, 'image/webp'] },
      { kind: 'assertion', relation: 'preview', tuple: ['v1-of', computeIntentId(write), 'third', ref, 900, 'image/webp'] },
    ].map(part => ({ publicFact: signFact({ ...companionOf(companion), parts: [part as FactPart] }, owner.signingSeed) })) })
    expect(forged.map(r => r.ok)).toEqual([true, true])

    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false })
    context.onTestFinished(() => reader.close())
    await reader.sync()
    const before = reader.costs()
    expect(reader.previews.list('other')).toEqual([])
    expect(reader.previews.list('third')).toEqual([])
    const listed = reader.previews.list('windows')
    expect(listed).toEqual([{ topic: 'windows', ref, bytes: 900, mediaType: 'image/webp', domain: 'os', factId: computeFactId(write), authorHex: owner.publicKeyHex, authorTimeMs: write.authorTime }])
    expect(reader.costs().since(before).nodes).toBe(0)
    expect(await reader.previews.read(listed[0]!)).toEqual(thumbnail)
    // Never state
    expect(await reader.query('windows', null)).toEqual([{ title: 'notes' }])
    expect(reader.session.computeStateRoot()).toBe(app.session.computeStateRoot())
  }, 60_000)

  it('writes a late edit again beside newer writes to other records, and before a newer one of its own to the same record', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }), creator: owner, domains: [
      { domain: 'os', isDefaultDomain: true, topics: ['notes'] },
    ] })
    const store = new MemoryBytesStore()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0, writeTarget: 'family' })
    const other = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, writeTarget: 'family' })
    context.onTestFinished(async () => { await app.close(); await other.close() })
    await app.sync()
    const module = `cas:sha256-${await app.cas.put(utf8(`export default { reduce(s, tx) {
      const { id, text } = tx.payload, notes = { ...(s ?? {}) }
      if (text === null) { if (!(id in notes)) return { ok: false, code: 'unknown_note' }; delete notes[id] } else notes[id] = text
      return { ok: true, state: notes }
    }, query(s) { return s ?? {} } }`), [], 'public')}`
    expect((await app.session.bindTopic({ domain: 'os', topic: 'notes', module, initialState: {} })).ok).toBe(true)
    await app.sync()
    await other.sync()
    const put = (from: LogApplicationSession, id: string, text: string | null) => from.submit({ updates: [{ topic: 'notes', command: 'put', input: { id, text } }] })
    // Written offline, delivered after the owner's other device closed its window
    app.setOnline(false)
    const free = await put(app, 'free', 'late'), taken = await put(app, 'taken', 'late'), gone = await put(app, 'gone', 'late')
    await new Promise(resolve => setTimeout(resolve, SLACK_MS + 200))
    expect((await (await put(other, 'barrier', 'x')).finalized()).outcome).toBe('accepted')
    // In time: other notes, then the newer text of one the late edits also wrote, and one deleted since
    const recent = [await put(app, 'recent', 'new'), await put(app, 'taken', 'new'), await put(app, 'gone', 'new'), await put(app, 'gone', null)]
    app.setOnline(true)
    await app.caughtUp()
    for (const op of recent) expect((await op.finalized()).outcome).toBe('accepted')
    expect(await free.finalized()).toMatchObject({ outcome: 'accepted' })
    // The newer ones were written again after them
    expect(await taken.finalized()).toMatchObject({ outcome: 'accepted' })
    expect(await gone.finalized()).toMatchObject({ outcome: 'accepted' })
    const notes = { barrier: 'x', free: 'late', recent: 'new', taken: 'new' }
    expect(await app.query('notes', null)).toEqual(notes)
    await other.caughtUp()
    expect(await other.query('notes', null)).toEqual(notes)
    await app.close()
    const reopened = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0, writeTarget: 'family' })
    context.onTestFinished(() => reopened.close())
    await reopened.caughtUp()
    await reopened.session.requeueQuotaWrites()
    expect(await reopened.query('notes', null)).toEqual(notes)
  }, 60_000)

  it('an older offline edit comes before a newer write of its own that was in time, on the same topic', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }), creator: owner, creatorAccountId: 'owner', domains: [
      { domain: 'os', isDefaultDomain: true, topics: ['windows', 'notes'] },
    ] })
    const store = new MemoryBytesStore()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0, writeTarget: 'family' })
    const other = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, writeTarget: 'family' })
    context.onTestFinished(async () => { await app.close(); await other.close() })
    await app.sync()
    const module = `cas:sha256-${await app.cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } }, query(s) { return s ?? [] } }'), [], 'public')}`
    expect((await app.session.bindTopic({ domain: 'os', topic: 'windows', module, initialState: [] })).ok).toBe(true)
    expect((await app.session.bindTopic({ domain: 'os', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    await app.sync()
    await other.sync()
    // Written offline, delivered after the owner's other device closed its window
    app.setOnline(false)
    const old = await app.submit({ updates: [{ topic: 'windows', command: 'open', input: { title: 'old' } }] })
    const note = await app.submit({ updates: [{ topic: 'notes', command: 'add', input: { text: 'keep' } }] })
    await new Promise(resolve => setTimeout(resolve, SLACK_MS + 200))
    const barrier = await other.submit({ updates: [{ topic: 'windows', command: 'open', input: { title: 'barrier' } }] })
    expect((await barrier.finalized()).outcome).toBe('accepted')
    const recent = await app.submit({ updates: [{ topic: 'windows', command: 'open', input: { title: 'new' } }] })
    app.setOnline(true)
    await app.caughtUp()
    expect((await recent.finalized()).outcome).toBe('accepted')
    const result = await old.finalized()
    expect((await note.finalized()).outcome).toBe('accepted')
    expect(await app.query('windows', null)).toEqual([{ title: 'barrier' }, { title: 'old' }, { title: 'new' }])
    expect(result).toMatchObject({ outcome: 'accepted' })
    await app.close()
    const reopened = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0, writeTarget: 'family' })
    context.onTestFinished(() => reopened.close())
    await reopened.caughtUp()
    expect(await reopened.query('windows', null)).toEqual([{ title: 'barrier' }, { title: 'old' }, { title: 'new' }])
    expect(await reopened.query('notes', null)).toEqual([{ text: 'keep' }])
  }, 60_000)

  it('rewrites late offline commands in author order after reopening a hash-keyed store', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }), creator: owner, creatorAccountId: 'owner', domains: [
      { domain: 'os', isDefaultDomain: true, topics: ['windows'] },
    ] })
    const store = new MemoryBytesStore()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0, writeTarget: 'family' })
    const other = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, writeTarget: 'family' })
    context.onTestFinished(async () => { await app.close(); await other.close() })
    await app.sync()
    const module = `cas:sha256-${await app.cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } }, query(s) { return s ?? [] } }'), [], 'public')}`
    expect((await app.session.bindTopic({ domain: 'os', topic: 'windows', module, initialState: [] })).ok).toBe(true)
    await app.sync()
    await other.sync()
    // Written offline, delivered after the owner's other device closed its window
    app.setOnline(false)
    const writes = []
    for (let title = 0; title < 10; title++) {
      writes.push(await app.submit({ updates: [{ topic: 'windows', command: 'open', input: { title } }] }))
    }
    await app.close()
    await new Promise(resolve => setTimeout(resolve, SLACK_MS + 200))
    const barrier = await other.submit({ updates: [{ topic: 'windows', command: 'open', input: { title: 'barrier' } }] })
    expect((await barrier.finalized()).outcome).toBe('accepted')
    const reopened = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0, writeTarget: 'family' })
    context.onTestFinished(() => reopened.close())
    for (const write of writes) {
      const recovered = await reopened.operations.get(write.id)
      expect((await recovered!.finalized()).outcome).toBe('accepted')
    }
    const expected = [{ title: 'barrier' }, ...writes.map((_, title) => ({ title }))]
    expect(await reopened.query('windows', null)).toEqual(expected)
    await other.caughtUp()
    expect(await other.query('windows', null)).toEqual(expected)
  }, 60_000)

  it('a write for the fork family refused as late is written again with its preview: a new companion names the new write', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }), creator: owner, creatorAccountId: 'owner', domains: [
      { domain: 'os', isDefaultDomain: true, topics: ['windows'] },
    ] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, writeTarget: 'family' })
    const other = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, writeTarget: 'family' })
    context.onTestFinished(async () => { await app.close(); await other.close() })
    await app.sync()
    const module = `cas:sha256-${await app.cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } }, query(s) { return s ?? [] } }'), [], 'public')}`
    expect((await app.session.bindTopic({ domain: 'os', topic: 'windows', module, initialState: [] })).ok).toBe(true)
    await app.sync()
    await other.sync()
    // Written offline, delivered after the owner's other device closed its window
    app.setOnline(false)
    const pending = app.submit({ updates: [{ topic: 'windows', command: 'open', input: { title: 'away' } }], preview: { bytes: new Uint8Array(700).fill(3), mediaType: 'image/webp' } })
    await expect(pending).resolves.toBeDefined()
    const op = await pending
    await new Promise(resolve => setTimeout(resolve, SLACK_MS + 200))
    expect((await (await other.submit({ updates: [{ topic: 'windows', command: 'open', input: { title: 'later' } }] })).finalized()).outcome).toBe('accepted')
    app.setOnline(true)
    expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
    const inspected = await op.inspect()
    expect(inspected.revisions).toEqual([{ factId: op.id, code: 'late' }])
    const held = app.session.heldFacts('os')!
    const again = held.find(f => computeFactId(f) !== op.id && f.parts.some(p => p.kind === 'command' && (p as { input: { title?: string } }).input.title === 'away'))!
    expect(again.target.kind).toBe('family')
    // Its own companion, naming the new write's intent id, with the same preview
    const companions = held.filter(f => f.authorTime === again.authorTime && previewsOfWrites(f).some(p => p.intentId === computeIntentId(again)))
    expect(companions.map(f => previewsOfWrites(f).map(({ topic, bytes, mediaType }) => ({ topic, bytes, mediaType })))).toEqual([[{ topic: 'windows', bytes: 700, mediaType: 'image/webp' }]])
    expect(await app.query('windows', null)).toEqual([{ title: 'later' }, { title: 'away' }])
  }, 60_000)

  it('serves the trust calls through the page client: badges, Verify with its fuel, costs, evidence, previews and leases released with the client', async context => {
    const lying = new QuickJsSandbox()
    context.onTestFinished(() => lying.dispose?.())
    const honest = lying.invoke.bind(lying)
    let derives = 0
    vi.spyOn(lying, 'invoke').mockImplementation(async input =>
      input.method === 'derive' && ++derives === 1 ? { ok: true, value: { output: 99, reads: {} } } : honest(input))
    const { app, open } = await pageLog(context, MACHINE_REDUCER, async a => putMachineDescriptor(a.cas, {
      format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, builtin: MACHINE_BUILTIN_ID,
      emulator: casRef(await a.cas.put(utf8('unused'), [], 'public')),
      host: { module: casRef(await a.cas.put(utf8(`export default {
        derive({ inputs }) { return { output: inputs.n, reads: {} }; },
        query() { return true; }
      };`), [], 'public')), imports: {} }, maxRamBytes: 65_536, maxFuel: 1_000_000,
    }), lying)
    const ids: string[] = []
    for (const n of [1, 2]) {
      const op = await app.submit({ updates: [{ topic: 'process', command: 'run', input: { n } }], attest: true, preview: { bytes: new Uint8Array([n, n, n]), mediaType: 'image/png' } })
      expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
      ids.push(op.id)
    }
    await app.sync()
    const lazy = await open(TRUST)(new MemoryBytesStore())
    const { serveLogApplication, connectLogApplication } = await import('./log-owner.js')
    const { port1, port2 } = new MessageChannel()
    const stop = serveLogApplication(lazy, port1, { access: 'read' })
    context.onTestFinished(() => { stop(); port1.close(); port2.close(); return lazy.close() })
    const remote = await connectLogApplication(port2)
    expect(await remote.attestation({ factId: ids[0]! })).toMatchObject({ basis: 'claimed', claimers: [app.publicKeyHex] })
    expect(await remote.attestation('process')).toMatchObject({ claimed: 2, pending: 0 })
    // One fact's Verify, through the client: it overturns the false claim, and reports its fuel
    const before = await remote.costs()
    const run = await remote.demand.verify({ factId: ids[0]! })
    expect(run).toMatchObject({ verified: 1, overturned: 1 })
    expect(run.fuel).toBeGreaterThan(0)
    expect((await remote.costs()).since(before)).toMatchObject({ fuel: run.fuel, overturnedSteps: 1 })
    expect(await remote.attestation({ factId: ids[0]! })).toMatchObject({ basis: 'overturned' })
    expect(await remote.attestation({ factId: ids[1]! })).toMatchObject({ basis: 'claimed' })
    expect(await remote.derivationEvidence()).toMatchObject([{ kind: 'overturn', topic: 'process', claimers: [app.publicKeyHex] }])
    expect(await remote.query('process', null)).toEqual([1, 2])
    expect(await remote.demand.checkProof({ topic: 'process' })).toEqual({ checked: 0, failed: 0 })
    // Previews: listed for nothing, read while shown
    const shown = await remote.previews.latest('process')
    expect(shown).toMatchObject({ bytes: 3, mediaType: 'image/png', authorHex: app.publicKeyHex })
    expect(await remote.previews.read(shown!)).toEqual(new Uint8Array([2, 2, 2]))
    // Leases live in the owner while the client holds them, and go with it
    const observing = await remote.demand.observe({ topic: 'process' })
    const acting = await remote.demand.act({ domain: 'os' })
    expect(acting.acting).toBe(true)
    expect(lazy.demand.held()).toEqual([{ domain: 'os', topic: 'process', acting: false }, { domain: 'os', topic: undefined, acting: true }])
    await observing.release()
    expect(lazy.demand.held()).toEqual([{ domain: 'os', topic: undefined, acting: true }])
    await expect(remote.demand.observe({ topic: 'nope' })).rejects.toThrow('DEMAND_UNKNOWN_TARGET')
    // Idle prefetch through the client: a handle, cancelled with it (this replica prefetches nothing)
    const prefetching = remote.prefetch({ topic: 'process' }, { priority: 'idle' })
    expect((await remote.costs()).idleFetchedBytes).toBe(0)
    prefetching.cancel()
    stop()
    expect(lazy.demand.held()).toEqual([])
    remote.close()
  }, 60_000)
})

describe('idle prefetch (docs/LAZY_MEMORY.md#idle-prefetch)', () => {
  /** `padding`: random bytes the program carries in a custom section. */
  async function processLog(context: TestContext, padding = 0) {
    let programHash = ''
    const log = await pageLog(context, WASI_REDUCER, async a => {
      const size = padding + 1, section = new Uint8Array(padding === 0 ? 0 : 5 + size)
      if (padding > 0) section.set([0, 0x80 | (size & 127), 0x80 | ((size >> 7) & 127), 0x80 | ((size >> 14) & 127), size >> 21])
      for (let at = 6; at < section.length; at += 65_536) crypto.getRandomValues(section.subarray(at, at + 65_536))
      const wasm = await putBlobDag(a.cas, new Uint8Array(Buffer.concat([buildInvocationWasiProcWasm(), section])), 'public')
      programHash = wasm.hash
      return putWasiProcessDescriptor(a.cas, {
        format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE, program: casRef(wasm.hash),
        maxMemoryBytes: 1024 * 1024 + 2 * padding, maxFuel: 1_000_000,
      })
    })
    // A fact naming content beside its input: what a replica following the topic may read next
    const attachment = await putBlobDag(log.app.cas, new Uint8Array(20_000).map((_, i) => i * 7), 'public')
    for (const stdin of ['one', 'two']) {
      expect(await (await log.app.submit({ updates: [{ topic: 'process', command: 'run', input: { stdin, attachment: casRef(attachment.hash) } }], attest: true })).finalized()).toMatchObject({ outcome: 'accepted' })
    }
    await log.app.sync()
    return { ...log, programHash, attachmentHash: attachment.hash }
  }

  it('a trusting replica fetches the program and the content its topic names while idle, and folds, verifies and reopens to exactly what one without prefetch reaches', async context => {
    const { genesis, host, programHash, attachmentHash } = await processLog(context)
    const open = async (store: MemoryBytesStore, idle: boolean, derive: typeof TRUST | typeof EXECUTE = TRUST) => {
      const replica = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store, syncIntervalMs: 0, derive,
        ...(idle ? { idlePrefetch: { schedule: (work: () => void) => { setTimeout(work, 0) }, saveData: false } } : { prefetch: false }) })
      context.onTestFinished(() => replica.close())
      await replica.sync()
      return replica
    }
    const stores = { idle: new MemoryBytesStore(), plain: new MemoryBytesStore() }
    const idle = await open(stores.idle, true)
    const plain = await open(stores.plain, false)
    // Idle: the program behind the claims and the attachment come, at the lowest priority
    await vi.waitFor(async () => {
      expect(await idle.cas.get(programHash, 'public')).not.toBeNull()
      expect(await idle.cas.get(attachmentHash, 'public')).not.toBeNull()
    }, { timeout: 10_000, interval: 50 })
    expect(idle.costs().idleFetchedBytes).toBeGreaterThan(20_000)
    expect(await plain.cas.get(programHash, 'public')).toBeNull()
    expect(plain.costs().idleFetchedBytes).toBe(0)
    // Only the store differs: the same claims, then the same verified outputs and fuel
    expect(idle.attestation()).toEqual(plain.attestation())
    const forced = { idle: await idle.session.verify(), plain: await plain.session.verify() }
    expect(forced.idle).toMatchObject({ verified: 2, overturned: 0 })
    expect(forced.idle).toEqual(forced.plain)
    const facts = heldFactIds(plain)
    expect(digestMismatch(digestReplica(plain, facts), digestReplica(idle, facts))).toBeNull()
    await idle.close()
    const reopened = await open(stores.idle, true)
    expect(digestMismatch(digestReplica(plain, facts), digestReplica(reopened, facts))).toBeNull()
    // Executing replicas run the same steps with the same fuel either way
    const executing = { idle: await open(new MemoryBytesStore(), true, EXECUTE), plain: await open(new MemoryBytesStore(), false, EXECUTE) }
    expect(executing.idle.costs().fuel).toBe(executing.plain.costs().fuel)
    expect(executing.idle.costs().executedSteps).toBe(2)
    expect(digestMismatch(digestReplica(executing.plain, facts), digestReplica(executing.idle, facts))).toBeNull()
  }, 60_000)

  it('an idle replica takes only the start of large content a fact names, and a read of it still brings all', async context => {
    const { app, genesis, host } = await processLog(context)
    const bytes = new Uint8Array(12 * 1024 * 1024)
    for (let at = 0; at < bytes.length; at += 65_536) crypto.getRandomValues(bytes.subarray(at, at + 65_536))
    const { hash } = await putBlobDag(app.cas, bytes, 'public')
    expect(await (await app.submit({ updates: [{ topic: 'process', command: 'run', input: { stdin: 'three', attachment: casRef(hash) } }], attest: true })).finalized()).toMatchObject({ outcome: 'accepted' })
    await app.sync()
    const replica = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, derive: TRUST,
      idlePrefetch: { schedule: work => { setTimeout(work, 0) }, saveData: false } })
    context.onTestFinished(() => replica.close())
    await replica.sync()
    let fetched = -1
    await vi.waitFor(() => {
      const last = fetched
      fetched = replica.costs().idleFetchedBytes
      expect(fetched).toBeGreaterThan(IDLE_CONTENT_LIMIT)
      expect(fetched).toBe(last)
    }, { timeout: 20_000, interval: 500 })
    expect(fetched).toBeLessThan(2 * IDLE_CONTENT_LIMIT)
    await replica.session.fetchContent([hash])
    expect(Buffer.compare((await readBlobDag(replica.cas, hash, 'public'))!, bytes)).toBe(0)
  }, 60_000)

  it.for(['content', 'program'] as const)('a download in flight (%s) goes on across syncs: its bytes come once, also when it takes longer than the time between them', { timeout: 60_000 }, async (way, context) => {
    // What a fact names comes by content requests, a large program as one pack
    const size = (way === 'program' ? 12 : 3) * 1024 * 1024
    const { app, genesis, host, programHash } = await processLog(context, way === 'program' ? size : 0)
    let hash = programHash
    if (way === 'content') {
      const bytes = new Uint8Array(size)
      for (let at = 0; at < size; at += 65_536) crypto.getRandomValues(bytes.subarray(at, at + 65_536))
      hash = (await putBlobDag(app.cas, bytes, 'public')).hash
      expect(await (await app.submit({ updates: [{ topic: 'process', command: 'run', input: { stdin: 'three', attachment: casRef(hash) } }], attest: true })).finalized()).toMatchObject({ outcome: 'accepted' })
      await app.sync()
    }
    const slow = slowHost(host)
    const replica = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: slow.host, store: new MemoryBytesStore(), syncIntervalMs: 0, derive: TRUST,
      idlePrefetch: { schedule: work => { setTimeout(work, 0) }, saveData: false } })
    context.onTestFinished(() => replica.close())
    let syncs = 0
    const whole = async () => (await readBlobDag(replica.cas, hash, 'public').catch(() => null)) !== null
    for (const end = Date.now() + 20_000; !(await whole()) && Date.now() < end; syncs++) {
      await replica.sync()
      await new Promise(resolve => setTimeout(resolve, 150))
    }
    expect(await whole()).toBe(true)
    expect(syncs).toBeGreaterThan(3)
    expect(slow.counts.packs).toBe(way === 'program' ? 1 : 0)
    expect(slow.counts.cancelled).toBe(0)
    expect(slow.counts.sent).toBeLessThan(1.5 * size)
  })

  it('what the store holds of large content counts towards its limit: a page opened three times takes its start once', async context => {
    const { app, genesis, host } = await processLog(context)
    const bytes = new Uint8Array(24 * 1024 * 1024)
    for (let at = 0; at < bytes.length; at += 65_536) crypto.getRandomValues(bytes.subarray(at, at + 65_536))
    const { hash } = await putBlobDag(app.cas, bytes, 'public')
    const run = async (stdin: string) => {
      expect(await (await app.submit({ updates: [{ topic: 'process', command: 'run', input: { stdin, attachment: casRef(hash) } }], attest: true })).finalized()).toMatchObject({ outcome: 'accepted' })
      await app.sync()
    }
    const store = new MemoryBytesStore(), identity = createLogIdentity(), fetched: number[] = []
    for (const stdin of ['three', 'four', 'five']) {
      // Each time a new write names the content again
      await run(stdin)
      const replica = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0, derive: TRUST,
        idlePrefetch: { schedule: work => { setTimeout(work, 0) }, saveData: false } })
      await replica.sync()
      let last = -1
      await vi.waitFor(() => {
        const now = replica.costs().idleFetchedBytes, before = last
        last = now
        expect(now).toBe(before)
      }, { timeout: 20_000, interval: 700 })
      fetched.push(last)
      await replica.close()
    }
    expect(fetched[0]).toBeGreaterThan(IDLE_CONTENT_LIMIT)
    expect(fetched.reduce((sum, n) => sum + n, 0)).toBeLessThan(2 * IDLE_CONTENT_LIMIT)
  }, 90_000)

  it('a demand read stops the idle fetch in flight, which goes on once the session is idle again; data saver, a hidden page and prefetch: false fetch nothing', async context => {
    const { genesis, host, programHash, attachmentHash } = await processLog(context)
    const tasks: (() => void)[] = []
    const gate = gatedHost(host)
    const replica = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: gate.host, store: new MemoryBytesStore(),
      syncIntervalMs: 0, derive: TRUST, idlePrefetch: { schedule: work => { tasks.push(work) }, saveData: false } })
    context.onTestFinished(() => replica.close())
    await replica.sync()
    expect(tasks.length).toBeGreaterThan(0)
    // The first idle request goes out and waits; a read the page needs comes meanwhile
    gate.arm()
    for (const task of tasks.splice(0)) task()
    await vi.waitFor(() => expect(gate.held).toBe(true))
    const before = replica.costs()
    const read = replica.session.fetchContent([attachmentHash])
    await vi.waitFor(() => expect(replica.costs().since(before).idlePreempted).toBe(1))
    gate.release()
    await read
    expect(await replica.cas.get(attachmentHash, 'public')).not.toBeNull()
    // Idle again: the stopped job runs from its start and the program comes
    await vi.waitFor(async () => {
      for (const task of tasks.splice(0)) task()
      expect(await replica.cas.get(programHash, 'public')).not.toBeNull()
    }, { timeout: 10_000, interval: 50 })
    expect(replica.costs().idleFetchedBytes).toBeGreaterThan(0)
    // The demand read was the one stop: idle prefetch's own requests never stop it
    expect(replica.costs().idlePreempted).toBe(1)

    // Data saver, a hidden page or prefetch: false: nothing comes, whether followed or asked for
    const soon = (work: () => void) => { setTimeout(work, 0) }
    for (const options of [
      { idlePrefetch: { schedule: soon, saveData: true } },
      { idlePrefetch: { schedule: soon, saveData: false, visible: () => false } },
      { prefetch: false as const, idlePrefetch: { schedule: soon, saveData: false } },
    ]) {
      const saving = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, derive: TRUST, ...options })
      context.onTestFinished(() => saving.close())
      await saving.sync()
      const handle = saving.prefetch([casRef(programHash)], { priority: 'idle' })
      await new Promise(resolve => setTimeout(resolve, 300))
      expect(saving.costs().idleFetchedBytes).toBe(0)
      expect(await saving.cas.get(programHash, 'public')).toBeNull()
      handle.cancel()
    }
  }, 60_000)

  it('idle prefetch runs serial (concurrency 1) and yields to syncWithHost/publishPending before starting its next request', async context => {
    const { genesis, host } = await processLog(context)
    const tasks: (() => void)[] = []
    let armed = false
    let activeIdle = 0
    let maxActiveIdle = 0
    let idleCalls = 0
    let releaseIdleGate: (() => void) | null = null
    const wrappedHost = new Proxy(host, {
      get(target, prop) {
        if (prop === 'getContent') {
          return async (...args: Parameters<LogService['getContent']>) => {
            if (armed) {
              idleCalls++
              activeIdle++
              maxActiveIdle = Math.max(maxActiveIdle, activeIdle)
              try {
                await new Promise<void>(resolve => { releaseIdleGate = resolve })
                return await target.getContent(...args)
              } finally {
                activeIdle--
              }
            }
            return target.getContent(...args)
          }
        }
        const value = Reflect.get(target, prop, target)
        return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
      },
    })
    const replica = await LogApplicationSession.open({
      genesis, identity: createLogIdentity(), host: wrappedHost, store: new MemoryBytesStore(),
      syncIntervalMs: 0, derive: TRUST, idlePrefetch: { schedule: work => { tasks.push(work) }, saveData: false },
    })
    context.onTestFinished(() => replica.close())
    await replica.sync()
    // Arm AFTER initial sync & hint scan so we specifically gate IdlePrefetcher's own fetch
    armed = true
    for (const task of tasks.splice(0)) task()
    await vi.waitFor(() => expect(releaseIdleGate).not.toBeNull())
    expect(maxActiveIdle).toBe(1)
    // A foreground sync immediately preempts idle prefetch so it stops after the one in-flight request
    await replica.sync()
    expect(replica.costs().idlePreempted).toBeGreaterThanOrEqual(1)
    const beforeRelease = idleCalls
    releaseIdleGate!()
    await new Promise(resolve => setTimeout(resolve, 100))
    expect(idleCalls).toBe(beforeRelease)
  }, 60_000)
})
