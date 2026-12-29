// A lazy replica runs only what it needs. Trusting the page's signers, it takes their claims
// instead of running steps. Another device's step nobody has claimed yet stays pending: the fold
// stops before it (the reducer never sees it) and goes on from that fact when a claim arrives, when
// the grace passes, when this device writes, or before a final read. A final read verifies claimed
// results by default, a checkpoint does not, and the policy can say otherwise per topic. A public
// checkpoint carries content by reference, and concurrent reads of one node fetch it once. Every
// replica, lazy or executing, retained or reopened, ends in the same state.
import type { ReducerSandbox } from '../../materializer/src/reducer-host.js'
import { utf8 } from '@chronolog/canonical'
import { HOST_DESCRIPTOR_FORMAT, HOST_PROFILE, putHostDescriptor } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, casRef, putPackageDag, type BytesStore } from '@chronolog/records'
import { describe, expect, it, vi, type TestContext } from 'vitest'
import type * as ClaimsNeeded from './claims-needed.js'
import { notaryPolicy } from './log-anchors.js'
import { rowsIn } from './checkpoint-state-fixture.js'
import { LogSession, admitPrincipal, createLog, createLogIdentity, type VerifySetting } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { sampled } from './log-session-derivations.js'
import { createInProcessSandbox } from '@chronolog/materializer'

const SLACK_MS = 1_000

const REDUCER = `import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const s = state ?? {};
    const { key, n } = tx.payload;
    const request = { fn: ctx.config.derive.descriptors[0], inputs: { n, prev: s[key] ?? 0 }, context: null };
    return { ok: true, state: { ...s, [key]: derive(request) } };
  },
  query(state) { return state ?? null; }
};`

// A drive in miniature: the state names files by reference, and a read reads one
const FILES = `import { get } from 'chronolog:cas';
export default {
  reduce(state, tx) { return { ok: true, state: { ...(state ?? {}), [tx.payload.name]: tx.payload.ref } }; },
  query(state, name) { return name === null ? state : get(state[name]); }
};`

/** How long a device waits for a claim of an author who is there: what the device itself says of that is in claims-needed.test.ts. */
const wait = vi.hoisted(() => ({ ms: 0 }))
vi.mock('./claims-needed.js', async original => ({ ...await original<typeof ClaimsNeeded>(), waitsForClaim: () => wait.ms }))

/** `waitsMs`: it sees every writer, and waits so long for what they claim. */
type Derive = { policy: { mode: 'execute' } | { mode: 'trust'; trustedSigners: '*'; threshold: 1 }; verify?: VerifySetting; waitsMs?: number }
const TRUST = { mode: 'trust', trustedSigners: '*', threshold: 1 } as const

/** The input of a run that lasts until its page's `finish`. */
const LONG = 99

/** `claims`: its first device claims what it writes. */
async function page(context: TestContext, claims = false) {
  let finish!: () => void
  const long = new Promise<void>(resolve => { finish = resolve })
  let ms = Date.now()
  const now = () => ms
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, creatorAccountId: 'owner', finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK_MS, intervalMs: 0 }) }), { logId } = genesis
  const sandboxes: ReducerSandbox[] = [], there = new Set([owner.id])
  context.onTestFinished(() => { for (const s of sandboxes) s.dispose() })
  /** A device: its own content store, sandbox (its machine runs counted) and, optionally, local store. */
  const device = async (identity: ReturnType<typeof createLogIdentity>, { waitsMs = 0, ...derive }: Derive, store?: { bytes: BytesStore; cas: ContentAddressedStore }) => {
    const sandbox = createInProcessSandbox()
    sandboxes.push(sandbox)
    const run = sandbox.invoke.bind(sandbox)
    const runs: string[] = []
    /** The facts each reducer call folded, in order */
    const reduced: string[] = []
    vi.spyOn(sandbox, 'invoke').mockImplementation(async input => {
      if (input.method === 'derive') {
        runs.push(JSON.stringify(input.payload))
        if ((input.payload as { inputs: { n: number } }).inputs.n === LONG) await long
      }
      if (input.method === 'reduce' && input.tx?.factId !== undefined) reduced.push(input.tx.factId)
      return run(input)
    })
    const cas = store?.cas ?? new ContentAddressedStore({ store: new MemoryBytesStore() })
    const session = await LogSession.open({ logId, genesis, identity, host, now, modules: { cas, sandbox, derive },
      ...(store !== undefined ? { store: store.bytes } : {}) })
    if (waitsMs > 0) {
      wait.ms = waitsMs
      session.claimPeers = { online: () => there, ask: () => undefined }
    }
    await session.bootFromHost()
    await session.syncWithHost()
    return { session, cas, runs, reduced }
  }
  const writer = async () => {
    const identity = createLogIdentity()
    await admitPrincipal(host, logId, { admitter: owner, principalHex: identity.id, role: 'writer' })
    there.add(identity.id)
    return identity
  }
  const a = await device(owner, { policy: { mode: 'execute' } })
  const descriptor = await putHostDescriptor(a.cas, {
    format: HOST_DESCRIPTOR_FORMAT, profile: HOST_PROFILE,
    host: { module: casRef(await a.cas.put(utf8(`export default {
      derive({ inputs }) { return { output: inputs.prev * 10 + inputs.n, reads: {} }; },
      query() { return true; }
    };`), [], 'public')), imports: {} }, maxFuel: 1_000_000,
  })
  const reducer = await putPackageDag(a.cas, { name: 'test/lazy', version: '1.0.0', runtime: 'esm-quickjs', exports: { '.': 'index.mjs' },
    files: { 'index.mjs': REDUCER }, builtins: ['chronolog:derive'] }, 'public')
  // Two programs (their configs differ), so each topic has its own derivation table
  for (const topic of ['calc', 'plain']) {
    expect((await a.session.bindTopic({ topic, module: reducer.ref, imports: {}, config: { topic, derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  }
  const files = await putPackageDag(a.cas, { name: 'test/lazy-files', version: '1.0.0', runtime: 'esm-quickjs', exports: { '.': 'index.mjs' },
    files: { 'index.mjs': FILES }, builtins: ['chronolog:cas'] }, 'public')
  expect((await a.session.bindTopic({ topic: 'files', module: files.ref, imports: {} })).ok).toBe(true)
  await a.session.syncWithHost()
  const write = async (s: LogSession, topic: string, key: string, n: number) => {
    const { factId } = await s.authorCommand({ topic, command: 'run', input: { key, n } })
    if (claims || s !== a.session) await s.publishAttestations()
    await s.syncWithHost()
    return factId
  }
  /** The service closes its window: what it holds turns final. */
  const settle = async (...sessions: LogSession[]) => {
    await host.vote(logId)
    ms += SLACK_MS + 1_000
    await host.vote(logId)
    for (const s of sessions) await s.syncWithHost()
  }
  const states = async (s: LogSession) => [await s.query('calc', null), await s.query('plain', null)]
  const advance = (byMs: number) => { ms += byMs }
  return { host, logId, a, device, writer, write, settle, states, advance, descriptor, finish }
}

const run = (n: number, prev: number) => ({ n, prev })
const inputs = (runs: readonly string[]) => runs.map(r => (JSON.parse(r) as { inputs: unknown }).inputs)

describe('lazy replicas', () => {
  it('writes and syncs go on while a long run of another topic lasts, and it runs once', async context => {
    const { a, device, writer, write, states, finish, advance } = await page(context, true)
    // It joins the log while the run lasts, as far as the first device knows, and waits for what that claims
    const b = await device(await writer(), { policy: TRUST, waitsMs: 10_000 })
    const plain = (s: LogSession) => s.query('plain', null)
    let done = false
    const long = write(a.session, 'calc', 'x', LONG).then(id => { done = true; return id })
    await vi.waitFor(() => expect(inputs(a.runs)).toContainEqual(run(LONG, 0)))
    // This device's own writes, claimed runs of another topic among them, and another device's
    await write(a.session, 'plain', 'k1', 1)
    await write(a.session, 'plain', 'k1', 2)
    await write(b.session, 'plain', 'k2', 3)
    await a.session.syncWithHost()
    expect(await plain(a.session)).toEqual({ k1: 12, k2: 3 })
    // The run is known to everybody, and nobody else runs it
    await b.session.syncWithHost()
    expect(b.session.pendingDerivations().length).toBeGreaterThan(0)
    expect(inputs(b.runs)).not.toContainEqual(run(LONG, 0))
    expect(done).toBe(false)
    finish()
    await long
    expect(inputs(a.runs).filter(i => (i as { n: number }).n === LONG)).toHaveLength(1)
    // It is at its place in the log, before the writes made meanwhile, and claimed. What nobody claims b runs once it waited
    advance(60_000)
    await b.session.syncWithHost()
    expect(inputs(b.runs)).not.toContainEqual(run(LONG, 0))
    expect(await states(a.session)).toEqual([{ x: LONG }, { k1: 12, k2: 3 }])
    expect(await states(b.session)).toEqual(await states(a.session))
    const trusting = await device(createLogIdentity(), { policy: TRUST })
    expect(inputs(trusting.runs)).not.toContainEqual(run(LONG, 0))
    expect(await states(trusting.session)).toEqual(await states(a.session))
  }, 30_000)

  it('acting on one topic runs none of another device\'s steps on other topics, which stay pending', async context => {
    const { a, device, writer, write, states, finish, advance } = await page(context)
    const slow = write(a.session, 'calc', 'x', LONG)
    await vi.waitFor(() => expect(inputs(a.runs)).toContainEqual(run(LONG, 0)))
    finish()
    await slow
    const b = await device(await writer(), { policy: TRUST, waitsMs: Infinity })
    expect(b.session.pendingDerivations()).toHaveLength(1)
    // Two writes, and a simulation of one
    await write(b.session, 'plain', 'y', 4)
    await write(b.session, 'plain', 'y', 5)
    advance(100)
    await b.session.simulateCommand({ parts: [{ topic: 'plain', command: 'run', input: { key: 'y', n: 6 } }] })
    // (The first runs twice: once more with the program it fetched)
    expect(inputs(b.runs)).toEqual([run(4, 0), run(4, 0), run(5, 4), run(6, 45)])
    expect(await states(b.session)).toEqual([null, { y: 45 }])
    expect(b.session.pendingDerivations()).toHaveLength(1)
    // Acting on the other topic runs its step
    await write(b.session, 'calc', 'x', 1)
    expect(inputs(b.runs)).toContainEqual(run(LONG, 0))
    expect(await states(b.session)).toEqual([{ x: LONG * 10 + 1 }, { y: 45 }])
    await a.session.syncWithHost()
    expect(await states(a.session)).toEqual(await states(b.session))
  }, 30_000)

  it('a write or simulation whose program reads a topic where a step waits runs that step', async context => {
    const { a, device, writer, write, advance } = await page(context)
    const reads = await putPackageDag(a.cas, { name: 'test/lazy-reads', version: '1.0.0', runtime: 'esm-quickjs', exports: { '.': 'index.mjs' }, builtins: [],
      files: { 'index.mjs': `export default { reduce(state, tx, ctx) { return { ok: true, state: { ...(state ?? {}), [tx.payload.key]: ctx.topic('calc') } }; } };` } }, 'public')
    expect((await a.session.bindTopic({ topic: 'files', module: reads.ref, imports: {} })).ok).toBe(true)
    await write(a.session, 'calc', 'x', 7)
    const open = async () => device(await writer(), { policy: TRUST, waitsMs: Infinity })
    const [writes, simulates] = [await open(), await open()]
    for (const d of [writes, simulates]) expect([d.session.pendingDerivations().length, d.runs.length]).toEqual([1, 0])
    const written = await writes.session.authorCommand({ topic: 'files', command: 'copy', input: { key: 'c' } })
    expect(written.provisionalOutcome).toMatchObject({ status: 'accepted' })
    expect(writes.session.getEngine().getTopicState('files')).toEqual({ c: { x: 7 } })
    advance(100)
    const { topicStates } = await simulates.session.simulateCommand({ parts: [{ topic: 'files', command: 'copy', input: { key: 'c' } }], states: ['files'] })
    expect(topicStates).toEqual({ files: { c: { x: 7 } } })
    for (const d of [writes, simulates]) expect(inputs(d.runs)).toEqual([run(7, 0)])
  }, 30_000)

  it('stops before another device\'s unclaimed step, goes on from it when a claim arrives, and runs it when its own write needs it', async context => {
    const { a, device, writer, write, states, advance } = await page(context)
    const x1 = await write(a.session, 'calc', 'x', 1)
    await write(a.session, 'calc', 'x', 2)
    await write(a.session, 'plain', 'y', 5)
    expect(await states(a.session)).toEqual([{ x: 12 }, { y: 5 }])

    // B trusts the page's signers and leaves unclaimed steps pending: the fold stops before the
    // first, shown as pending, and nothing runs
    const bStore = { bytes: new MemoryBytesStore(), cas: new ContentAddressedStore({ store: new MemoryBytesStore() }) }
    const bob = await writer()
    const b = await device(bob, { policy: TRUST, waitsMs: Infinity }, bStore)
    expect(b.runs).toEqual([])
    expect(await states(b.session)).toEqual([null, null])
    const stop = b.session.interruptedFolds.get('/')
    expect(stop).toMatchObject({ reason: 'derivation-pending', factId: x1, missing: [] })
    // The other topic's step waits for nothing but its own claim
    expect(b.session.pendingDerivations()).toHaveLength(2)
    expect(b.session.pendingDerivations()).toContain(stop!.derivation)

    // C executes everything and claims it: B takes the claims and folds on, running nothing
    const c = await device(await writer(), { policy: { mode: 'execute' } })
    await c.session.publishAttestations()
    await c.session.syncWithHost()
    await b.session.syncWithHost()
    await vi.waitFor(async () => expect(await states(b.session)).toEqual([{ x: 12 }, { y: 5 }]))
    expect(b.runs).toEqual([])
    expect(b.session.interruptedFolds.has('/')).toBe(false)
    expect(b.session.pendingDerivations()).toEqual([])

    // A later unclaimed step: B stops before it; the claim that arrives folds on from that fact,
    // never again from the start of the domain
    advance(100)
    const y2 = await write(a.session, 'plain', 'y', 6)
    await b.session.syncWithHost()
    expect(b.session.interruptedFolds.get('/')).toMatchObject({ reason: 'derivation-pending', factId: y2 })
    const before = b.reduced.length
    advance(100) // C's claims come after the step they claim (a device's clock runs ahead of `ms` by its own writes)
    await c.session.syncWithHost()
    await c.session.publishAttestations()
    await c.session.syncWithHost()
    await b.session.syncWithHost()
    await vi.waitFor(async () => expect(await b.session.query('plain', null)).toEqual({ y: 56 }))
    expect(b.runs).toEqual([])
    expect(b.reduced.slice(before).filter(id => id !== y2)).toEqual([])

    // B acts on the topic (a simulation, as before a write): the step it waits on runs first
    await write(a.session, 'calc', 'x', 3)
    await b.session.syncWithHost()
    expect(b.session.interruptedFolds.get('/')?.reason).toBe('derivation-pending')
    const simulation = b.session.simulateCommand({ parts: [{ topic: 'calc', command: 'run', input: { key: 'w', n: 9 } }], states: ['calc'] })
    await expect(simulation.then(r => r.topicStates)).resolves.toEqual({ calc: { x: 123, w: 9 } })
    expect(inputs(b.runs)).toEqual([run(3, 12), run(9, 0)])
    expect(b.session.interruptedFolds.has('/')).toBe(false)

    // A later step again, and B's own write: it runs that step first, then its own
    await write(a.session, 'calc', 'x', 5)
    await b.session.syncWithHost()
    expect(b.session.interruptedFolds.get('/')?.reason).toBe('derivation-pending')
    await expect(write(b.session, 'calc', 'z', 4)).resolves.toEqual(expect.any(String))
    expect(inputs(b.runs)).toEqual([run(3, 12), run(9, 0), run(5, 123), run(4, 0)])
    expect(await states(b.session)).toEqual([{ x: 1235, z: 4 }, { y: 56 }])
    expect(b.session.interruptedFolds.has('/')).toBe(false)

    // Every replica ends in one state: the author, the lazy one, the attesting one, a fresh executing
    // one, and the lazy one reopened from its own store
    await c.session.syncWithHost()
    await a.session.syncWithHost()
    const final = await states(a.session)
    expect(final).toEqual([{ x: 1235, z: 4 }, { y: 56 }])
    expect(await states(b.session)).toEqual(final)
    expect(await states(c.session)).toEqual(final)
    const d = await device(createLogIdentity(), { policy: { mode: 'execute' } })
    expect(await states(d.session)).toEqual(final)
    await b.session.flush()
    const reopened = await device(bob, { policy: TRUST, waitsMs: Infinity }, bStore)
    expect(await states(reopened.session)).toEqual(final)
    expect(reopened.runs).toEqual([])
  }, 60_000)

  it('runs a step still unclaimed when its grace passes, or before a final read', async context => {
    const { a, device, writer, write, settle, states, advance } = await page(context)
    await write(a.session, 'plain', 'y', 5)
    await write(a.session, 'plain', 'z', 7)
    const b = await device(await writer(), { policy: TRUST, waitsMs: 60_000 })
    expect(b.runs).toEqual([])
    // A final read leaves the replica: what it rests on runs first
    await settle(a.session, b.session)
    expect(b.runs).toEqual([])
    expect(await b.session.queryFinal('plain', null)).toMatchObject({ kind: 'final', value: { y: 5, z: 7 } })
    expect(inputs(b.runs)).toEqual([run(5, 0), run(7, 0)])
    expect(b.session.pendingDerivations()).toEqual([])
    expect(await states(b.session)).toEqual(await states(a.session))

    // Without a release, each step waits so long from when it was written, then a sync runs it
    const c = await device(await writer(), { policy: TRUST, waitsMs: 10_000 })
    expect(c.runs).toEqual([])
    advance(5_000)
    await c.session.syncWithHost()
    expect(c.runs).toEqual([])
    advance(5_000)
    await c.session.syncWithHost()
    expect(inputs(c.runs)).toEqual([run(5, 0), run(7, 0)])
    expect(await states(c.session)).toEqual(await states(a.session))
  }, 60_000)

  it('verifies claimed results before a final read by default, not before a checkpoint, and as the policy says per topic', async context => {
    const { a, device, writer, write, settle, states } = await page(context)
    const attester = await device(await writer(), { policy: { mode: 'execute' } })
    for (let n = 1; n <= 6; n++) await write(attester.session, 'plain', `k${n}`, n)
    await settle(a.session, attester.session)
    const expected = await a.session.queryFinal('plain', null)
    expect(expected).toMatchObject({ kind: 'final' })
    const value = (expected as { value: unknown }).value

    // A checkpoint is lazy; a final read (what effects are released from) runs every claimed answer
    const lazy = await device(createLogIdentity(), { policy: TRUST })
    expect((await rowsIn((await lazy.session.exportCheckpoint('/'))!)).states.get('plain')).toEqual(value)
    expect(lazy.runs).toEqual([])
    expect(await lazy.session.queryFinal('plain', null)).toEqual(expected)
    expect(lazy.runs).toHaveLength(6)

    const trusting = await device(createLogIdentity(), { policy: TRUST, verify: 'never' })
    expect(await trusting.session.queryFinal('plain', null)).toEqual(expected)
    expect(trusting.runs).toEqual([])

    const thisTopic = await device(createLogIdentity(), { policy: TRUST, verify: { default: 'never', domains: { '/': 'never' }, topics: { plain: 'always' } } })
    expect(await thisTopic.session.queryFinal('plain', null)).toEqual(expected)
    expect(thisTopic.runs).toHaveLength(6)
    const checked = await device(createLogIdentity(), { policy: TRUST, verify: { domains: { '/': 'always' } } })
    expect(await checked.session.exportCheckpoint('/')).not.toBeNull()
    expect(checked.runs).toHaveLength(6)

    const sampling = await device(createLogIdentity(), { policy: TRUST, verify: { sample: 2, seed: 'audit' } })
    expect(await sampling.session.queryFinal('plain', null)).toEqual(expected)
    const drvHashes = sampling.session.derivationAnswers().map(answer => answer.keys.drvHash)
    expect(drvHashes).toHaveLength(6)
    expect(sampling.runs).toHaveLength(drvHashes.filter(h => sampled('audit', h, 2)).length)
    expect(sampling.session.derivationAnswers().filter(answer => answer.basis === 'executed').map(answer => answer.keys.drvHash).sort())
      .toEqual(drvHashes.filter(h => sampled('audit', h, 2)).sort())
    expect(await states(sampling.session)).toEqual(await states(a.session))
  }, 60_000)

  it('fetches content a read reaches for when it reads it, and nothing else', async context => {
    const { a, device } = await page(context)
    const one = await a.cas.put(utf8('one'.repeat(2000)), [], 'public')
    const two = await a.cas.put(utf8('two'.repeat(2000)), [], 'public')
    await a.session.publishContent([one, two])
    for (const [name, hash] of [['one', one], ['two', two]] as const) {
      await a.session.authorCommand({ topic: 'files', command: 'put', input: { name, ref: casRef(hash) } })
    }
    await a.session.syncWithHost()
    const b = await device(createLogIdentity(), { policy: TRUST })
    expect(await b.session.query('files', null)).toEqual({ one: casRef(one), two: casRef(two) })
    expect([await b.cas.get(one, 'public'), await b.cas.get(two, 'public')]).toEqual([null, null])
    const result = b.session.query('files', 'one')
    await expect(result).resolves.toEqual(expect.any(String))
    const read = JSON.parse(await result as string) as { bytesHex: string }
    expect(read.bytesHex).toBe(Buffer.from('one'.repeat(2000)).toString('hex'))
    expect(await b.cas.get(one, 'public')).not.toBeNull()
    expect(await b.cas.get(two, 'public')).toBeNull()
  }, 60_000)

  it('keeps a pending step pending when running it stops for content, and fetches a lone descriptor\'s nodes before its run', async context => {
    const { host, a, device, writer, write, states, descriptor } = await page(context)
    await write(a.session, 'plain', 'y', 5)
    // The log withholds what the descriptor names (the machine's host module) until told otherwise
    const named = (await a.cas.get(descriptor.slice('cas:sha256-'.length), 'public'))!.links
    const getContent = host.getContent.bind(host)
    let withhold = true
    const spy = vi.spyOn(host, 'getContent').mockImplementation(async (logId, hashes, options) => {
      const answer = await getContent(logId, hashes, options)
      return withhold ? { nodes: answer.nodes.filter(n => !named.includes(n.hash)), absent: [...answer.absent, ...hashes.filter(h => named.includes(h))] } : answer
    })
    context.onTestFinished(() => spy.mockRestore())
    const b = await device(await writer(), { policy: TRUST, waitsMs: Infinity })
    const pending = b.session.pendingDerivations()
    expect(pending).toHaveLength(1)
    // The run stops for the missing module: the step stays pending, to be asked again
    await expect(b.session.resolvePending('/')).rejects.toThrow()
    expect(b.session.pendingDerivations()).toEqual(pending)
    withhold = false
    const before = b.runs.length
    expect(await b.session.resolvePending('/')).toBe(1)
    // One run: the descriptor's nodes came before it, so it did not restart to fault them in
    expect(b.runs.length - before).toBe(1)
    expect(b.session.pendingDerivations()).toEqual([])
    expect(await states(b.session)).toEqual(await states(a.session))
  }, 60_000)

  it('answers a reader that joined another request in flight with only the nodes it asked for', async context => {
    const { host, a, device, writer } = await page(context)
    const leaves = await Promise.all([1, 2, 3].map(i => a.cas.put(utf8(`leaf ${i}`), [], 'public')))
    const root = await a.cas.put(utf8('root'), [...leaves].sort(), 'public')
    await a.session.publishContent([root])
    const b = await device(await writer(), { policy: TRUST })
    const requests = vi.spyOn(host, 'getContent')
    context.onTestFinished(() => requests.mockRestore())
    // A closure fetch of the tree and a fetch of the root alone, at once: the second joins the first,
    // whose answer carries the leaves too, which the second did not ask for and must not be handed
    await expect(Promise.all([b.session.fetchContent([root]), b.session.fetchContent([root], undefined, { links: false })])).resolves.toEqual([4, 1])
    expect(requests).toHaveBeenCalledTimes(1)
    for (const hash of [root, ...leaves]) expect(await b.cas.get(hash, 'public')).not.toBeNull()
  }, 60_000)

  it('runs the steps a topic rests on when its user acts on it, and later ones as they fold, until the lease is released', async context => {
    const { a, device, writer, write, states } = await page(context)
    await write(a.session, 'plain', 'y', 5)
    const b = await device(await writer(), { policy: TRUST, waitsMs: Infinity })
    expect(b.session.pendingDerivations()).toHaveLength(1)
    // Observing runs nothing
    const lease = b.session.demand.observe({ topic: 'plain' })
    await b.session.syncWithHost()
    expect(b.runs).toEqual([])
    expect(lease.acting).toBe(false)
    // Acting runs what the topic rests on now
    await lease.act()
    expect(inputs(b.runs)).toEqual([run(5, 0)])
    expect(b.session.pendingDerivations()).toEqual([])
    // While it acts, a new step on the topic runs at once, ahead of an earlier step of another
    // topic, which goes on waiting
    const acting = b.session.costs()
    await write(a.session, 'calc', 'x', 1)
    await write(a.session, 'plain', 'y', 6)
    await b.session.syncWithHost()
    expect(inputs(b.runs)).toEqual([run(5, 0), run(6, 5)])
    // Only the other topic's step was ever left pending; the acted-on topic's ran as it folded
    expect(b.session.costs().since(acting).pendingSteps).toBe(1)
    expect(await states(b.session)).toEqual([null, (await states(a.session))[1]])
    // Back to observing, then released: the next step waits for a claim again
    lease.observe()
    await write(a.session, 'plain', 'z', 7)
    await b.session.syncWithHost()
    expect(b.runs).toHaveLength(2)
    expect(b.session.pendingDerivations()).toHaveLength(2)
    lease.release()
    expect(b.session.demand.held()).toEqual([])
    // Acting through `demand.act` on the domain answers what waits there, topic by topic, the one that ran first here first
    const domainLease = await b.session.demand.act({ domain: '/' })
    expect(inputs(b.runs)).toEqual([run(5, 0), run(6, 5), run(7, 0), run(1, 0)])
    expect(await states(b.session)).toEqual(await states(a.session))
    domainLease.release()
  }, 60_000)

  it('badges each fact by how its result was obtained, verifies one fact alone with the fuel it used, and counts pending steps', async context => {
    const { a, device, writer, write, settle, states } = await page(context)
    const carol = await writer()
    const attester = await device(carol, { policy: { mode: 'execute' } })
    const first = await write(attester.session, 'plain', 'k1', 1)
    const second = await write(attester.session, 'plain', 'k2', 2)
    await settle(a.session, attester.session)
    const unclaimed = await write(a.session, 'plain', 'k3', 3)
    // (Written by a device that claims nothing; the attester does not sync again, so claims none of them)
    const after = await write(a.session, 'calc', 'k4', 4)
    const b = await device(createLogIdentity(), { policy: TRUST, waitsMs: Infinity })
    expect(b.runs).toEqual([])
    expect(b.session.factAttestation(first)).toMatchObject({ factId: first, domain: '/', basis: 'claimed', claimers: [carol.id], steps: [{ basis: 'claimed' }] })
    expect(b.session.factAttestation(second)?.basis).toBe('claimed')
    expect(b.session.factAttestation(unclaimed)).toMatchObject({ basis: 'pending', claimers: [], steps: [{ basis: 'pending' }] })
    // So does one of another topic behind it, for its own step
    expect(b.session.factAttestation(after)).toMatchObject({ basis: 'pending', steps: [{ basis: 'pending' }] })
    expect(b.session.attestation({ topic: 'plain' })).toMatchObject({ claimed: 2, pending: 1, executed: 0 })
    // One fact's Verify runs the claimed step its fold used, and no other, for the fuel it reports
    const before = b.session.costs()
    const verified = await b.session.demand.verify({ factId: first })
    expect(verified).toMatchObject({ verified: 1, overturned: 0 })
    expect(b.runs).toHaveLength(1)
    expect(verified.fuel).toBeGreaterThan(0)
    expect(b.session.costs().since(before).fuel).toBe(verified.fuel)
    expect(b.session.factAttestation(first)?.basis).toBe('verified')
    expect(b.session.factAttestation(second)?.basis).toBe('claimed')
    // Acting answers the pending step here, and the fold goes on
    const lease = await b.session.demand.act({ topic: 'plain' })
    lease.release()
    expect(b.session.factAttestation(unclaimed)?.basis).toBe('executed')
    expect(b.session.factAttestation(after)?.basis).toBe('pending')
    ;(await b.session.demand.act({ topic: 'calc' })).release()
    expect(b.session.factAttestation(after)?.basis).toBe('executed')
    expect(b.session.attestation({ topic: 'plain' })).toMatchObject({ claimed: 1, verified: 1, executed: 1, pending: 0 })
    expect(await states(b.session)).toEqual(await states(a.session))
  }, 60_000)

  it('keeps each fact\'s badge with the fold across a reopen, and folds again to verify one of them', async context => {
    const { device, writer, write } = await page(context)
    const carol = await writer()
    const attester = await device(carol, { policy: { mode: 'execute' } })
    const facts: string[] = []
    for (let n = 1; n <= 33; n++) facts.push(await write(attester.session, 'plain', `k${n}`, n))
    const store = { bytes: new MemoryBytesStore(), cas: new ContentAddressedStore({ store: new MemoryBytesStore() }) }
    const reader = createLogIdentity()
    const b = await device(reader, { policy: TRUST }, store)
    expect(b.session.factAttestation(facts[0]!)).toMatchObject({ basis: 'claimed', claimers: [carol.id] })
    await b.session.flush()
    // Reopened, the kept fold is restored rather than folded again; its badges come with it
    const again = await device(reader, { policy: TRUST }, store)
    expect(again.reduced).toEqual([])
    expect(again.session.factAttestation(facts[0]!)).toMatchObject({ basis: 'claimed', claimers: [carol.id], steps: [{ basis: 'claimed' }] })
    expect(again.session.factAttestation(facts[32]!)?.basis).toBe('claimed')
    // Verifying one folds the domain again, so its answer is held here to run, and runs it alone
    expect(await again.session.demand.verify({ factId: facts[5]! })).toMatchObject({ verified: 1, overturned: 0 })
    expect(again.runs).toHaveLength(1)
    expect(again.session.factAttestation(facts[5]!)?.basis).toBe('verified')
    expect(again.session.factAttestation(facts[6]!)?.basis).toBe('claimed')
  }, 120_000)
})
