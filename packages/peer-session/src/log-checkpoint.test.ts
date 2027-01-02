import { CLOCK_NOISE_MS } from './vote-due.js'
import { give } from './entries.fixture.js'
import { decodeAnyEntry } from '@chronolog/kernel'
import { bytesToHex, perfCounters, resetPerfCounters, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { clearMLDSA65Memo } from '@chronolog/protocol/primitives'
import { decodeStateNode, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, decodeCasNode, hashCasNode, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi, type TestContext } from 'vitest'
import { handedOver, lyingAbout, offerSaid, saidBy } from './checkpoint-state-fixture.js'
import { stateRootOf } from './domain-tree.js'
import * as checkpointInstaller from './log-session-checkpoints.js'
import { CHECKPOINT_RENEW_MS, DEFAULT_CHECKPOINT_QUIET_MS, LogApplicationSession } from './log-application.js'
import type { StoredLogEntry } from './log-session-types.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'
import { checkpointWhole, rootNamed } from './signed-root.js'
import { notaryPolicy } from './log-anchors.js'
import { deviceSubjectOf } from './authority-values.js'
import { LogSession, admitPrincipal, buildLogGenesis, createLog, createLogIdentity, encodeCheckpointBundle, groupEpoch, generateEpochKey, type DomainLogGenesis, type LogPrincipalIdentity, type LogServiceApi } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { createInProcessSandbox } from '@chronolog/materializer'

const COUNTER = 'export default { reduce(state, tx) { const n = (state && state.n) || 0; return { ok: true, state: { n: n + 1, last: tx.payload } } }, query(state) { return state } }'

const SLACK = 1_000

/**
 * A service that anchors its logs only when told to (docs/FINALITY.md), on a clock it shares with
 * the test's devices: `settle` lets the open windows pass and closes them, so what the service
 * holds turns final, and syncs the given sessions.
 */
function anchoringService(time = Date.now) {
  const identity = createLogIdentity()
  const clock = { offsetMs: 0 }
  const now = () => time() + clock.offsetMs
  const host = new LogService({ identity, store: new MemoryBytesStore(), now, autoVote: false })
  // Devices here share `host`'s clock: omit the service's clock hint so a slow `submitEntries`
  // under load never teaches a session a positive clock lead (`noteVoterClock`).
  const submit = host.submitEntries.bind(host)
  host.submitEntries = async (...args) => (await submit(...args)).map(r => {
    if (!r.ok || r.clock === undefined) return r
    const { clock: _, ...rest } = r
    return rest
  })
  const settlement = notaryPolicy(identity.publicKeyHex, { quietMs: SLACK, intervalMs: 0 })
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (const app of apps) await app.caughtUp()
    // A burst of writes faster than 1 ms each advances `#lastAuthored` ahead of `now()`: catch up before closing.
    let newest = now()
    for (const app of apps) {
      for (const domain of [AUTHORITY_DOMAIN, ...app.session.domains.map(d => d.domain)]) {
        for (const item of app.session.peerItems(domain)) if (item.timestamp > newest) newest = item.timestamp
      }
    }
    if (newest > now()) clock.offsetMs += newest - now()
    await host.vote()
    clock.offsetMs += SLACK + 1
    await host.vote()
    for (const app of apps) { await app.caughtUp(); await app.caughtUp() }
  }
  return { host, now, settlement, settle, clock }
}

async function publicPage(options: { readonly sql?: boolean; readonly extraDomains?: readonly string[] } = {}) {
  const { host, now, settlement, settle } = anchoringService()
  const owner = createLogIdentity()
  const writer = createLogIdentity()
  const genesis = await createLog(host, {
    creator: owner,
    finality: settlement,
    settings: Object.fromEntries((options.extraDomains ?? []).map(domain => [domain, { readers: 'public' }])),
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.id, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
  expect((await setup.bindTopic({ topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
  for (const domain of options.extraDomains ?? []) {
    expect((await setup.bindTopic({ topic: domain, module, initialState: { n: 0 } })).ok).toBe(true)
  }
  if (options.sql === true) {
    const imports = await seedStandardModules(cas)
    expect((await setup.bindTopic({ topic: 'tasks', module: imports['chronolog/sql']!, imports })).ok).toBe(true)
  }
  return { host, owner, writer, genesis, now, settle }
}

const verifies = () => perfCounters()['mldsa65.verify'] ?? 0
const reduces = () => perfCounters()['vm.reduce'] ?? 0

/** The content that a state's parts lead to, where all of them come along. */
const contentOf = (bundle: { readonly first: readonly Uint8Array[] }): readonly string[] => bundle.first.flatMap(encoded => decodeStateNode(decodeCasNode(encoded))!.content).sort()

describe('checkpoints: a reader starts from the newest signed checkpoint, not from the genesis', () => {
  it('reads a cold index ahead in parallel requests, into a scratchpad\'s own overlay, and retries only the required node on failed read-ahead', async context => {
    const { host, owner, writer, genesis, now } = await publicPage()
    const open = async (identity: typeof owner) => {
      const session = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
      context.onTestFinished(() => session.close())
      await session.caughtUp()
      return session
    }
    const app = await open(owner)
    // 28 leaves of 24 KiB: one fault reads the other 27 ahead, in two parallel requests (24 + 4)
    const leaves = await Promise.all(Array.from({ length: 28 }, (_, i) => app.cas.put(new Uint8Array(24 * 1024).fill(i), [], 'public')))
    // Reading the small index must not walk its large, cold descendants.
    const ballast = await Promise.all(Array.from({ length: 512 }, (_, i) => app.cas.put(new TextEncoder().encode('cold-' + i), [], 'public')))
    const index = await app.cas.put(new Uint8Array([0]), leaves, 'public')
    const root = await app.cas.put(new Uint8Array([0]), [index, ...ballast], 'public')
    const code = `import { get } from 'chronolog:cas';
      export default {
        reduce(state) {
          get(state.root)
          const hashes = JSON.parse(get('cas:sha256-' + state.index)).links
          const sum = hashes.reduce((s,h) => s + parseInt(JSON.parse(get('cas:sha256-'+h)).bytesHex.slice(0,2),16), 0)
          return { ok: true, state: { sum } }
        },
        query(state) { return state }
      }`
    const module = 'cas:sha256-' + await app.cas.put(new TextEncoder().encode(code), [], 'public')
    const initialState = { root: 'cas:sha256-' + root, index }
    expect((await app.session.bindTopic({ topic: 'tasks', module, initialState })).ok).toBe(true)
    await app.caughtUp()
    for (const scratch of [true, false]) for (const fail of [false, true]) {
      const cold = await open(writer)
      await cold.session.fetchContent([root, index], undefined, { links: false })
      const get = host.getContent.bind(host)
      const batches: number[] = []
      const spy = vi.spyOn(host, 'getContent').mockImplementation(async (id, hashes, options) => {
        batches.push(hashes.length)
        if (fail && hashes.length > 1) throw Error('read ahead unavailable')
        return get(id, hashes, options)
      })
      try {
        const local = scratch ? await cold.branch({ scratchpad: true, follow: false }) : cold
        const run = await local.simulate({ updates: [{ topic: 'tasks', command: 'sum', input: {} }], states: ['tasks'] })
        expect(run.states.tasks, JSON.stringify(run.outcomes)).toEqual({ sum: 378 })
        // Read again: everything is held (in the overlay for a scratchpad), nothing is asked for
        const warm = await local.simulate({ updates: [{ topic: 'tasks', command: 'sum', input: {} }], states: ['tasks'] })
        expect(warm.states.tasks).toEqual(run.states.tasks)
        expect(warm.outcomes).toEqual(run.outcomes)
        if (scratch) {
          // The scratchpad's reads, read-ahead included, stayed in its overlay
          expect(await cold.cas.get(leaves[0]!, 'public')).toBeNull()
          await local.close()
        }
        // The two read-ahead requests run in parallel: their order is the network's
        expect([...batches.slice(0, 2).sort((a, b) => a - b), ...batches.slice(2)]).toEqual(fail ? [4, 24, ...Array(28).fill(1)] : [4, 24])
      } finally { spy.mockRestore() }
    }
  })

  it('carries public content by reference: a cold reader fetches none of it until it reads it', async context => {
    const { host, owner, writer, genesis, now, settle } = await publicPage()
    const open = async (identity: typeof owner) => {
      const session = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
      context.onTestFinished(() => session.close())
      await session.caughtUp()
      return session
    }
    const app = await open(owner)
    const put = (size: number, tag: number, links: string[] = []) => app.cas.put(new Uint8Array(size).fill(tag), links, 'public')
    const blobs = await Promise.all(Array.from({ length: 72 }, (_, i) => put(60 * 1024, i)))
    const pages = await Promise.all(Array.from({ length: 32 }, (_, i) => put(8192, i)))
    const index = await put(300, 0, pages)
    const code = `import { get } from 'chronolog:cas';
      export default {
        reduce(state) { return { ok: true, state } },
        query(state, key) { return key === null ? state : JSON.parse(get(state.roots[key])).bytesHex.slice(0, 2) }
      }`
    const module = 'cas:sha256-' + await app.cas.put(new TextEncoder().encode(code), [], 'public')
    const initialState = { roots: [...blobs, index].map(hash => 'cas:sha256-' + hash) }
    expect((await app.session.bindTopic({ topic: 'tasks', module, initialState })).ok).toBe(true)
    await app.caughtUp()
    { const op = await app.write('counter', 'inc', {}); await settle(app); await op.finalized() }
    const bundle = (await app.session.exportCheckpoint('/'))!
    // Only the programs come along: none of the state's content
    const along = bundle.programs.map(hashCasNode)
    expect(along).toContain(module.slice('cas:sha256-'.length))
    expect(along.filter(hash => [index, ...pages, ...blobs].includes(hash))).toEqual([])
    expect(contentOf(bundle)).toEqual([...blobs, index].sort())
    await app.publishCheckpoint('/')
    const cold = await open(writer)
    expect(cold.session.checkpointBaseOf('/')).toBeDefined()
    expect(await cold.query('tasks', null)).toEqual(initialState)
    for (const hash of [index, ...pages, ...blobs]) expect(await cold.cas.get(hash, 'public')).toBeNull()
    const view = await cold.readView()
    try {
      await expect(view.query('tasks', 1)).resolves.toBe('01')
      expect(await cold.query('tasks', 1)).toBe('01')
      await expect(view.query('tasks', 1)).resolves.toBe('01')
      expect(await cold.cas.get(blobs[2]!, 'public')).toBeNull()
    } finally { view.release() }
    await expect(view.query('tasks', 2)).rejects.toThrow('READ_VIEW_RELEASED')
    // Reading it fetches it: the index and its 32 pages
    expect(await cold.session.fetchContent([index])).toBe(33)
  })

  it('hydrates a matching checkpoint binding whose program is missing on this device', async context => {
    const { host, owner, writer, genesis, now, settle } = await publicPage()
    const open = async (identity: typeof owner) => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
      context.onTestFinished(() => app.close())
      await app.caughtUp()
      return app
    }
    const publisher = await open(owner)
    { const op = await publisher.write('counter', 'inc', {}); await settle(publisher); await op.finalized() }
    await publisher.publishCheckpoint('/')
    // A cold device restored the binding hash but did not preload its program.
    const { DomainFoldEngine } = await import('@chronolog/kernel')
    const registration = vi.spyOn(DomainFoldEngine.prototype, 'registerProgram').mockImplementation(() => {})
    try {
      const reader = await open(writer)
      expect(reader.session.checkpointBaseOf('/')).toBeDefined()
      registration.mockRestore()
      // Its bindings were never brought to the log's, as after a restore
      reader.session.getEngine().broughtTo = undefined
      await reader.simulate({updates:[{topic:'counter',command:'inc',input:{}}]})
      const op = await reader.write('counter', 'inc', {})
      await settle(reader)
      await op.finalized()
      expect(await reader.query('counter', null)).toMatchObject({ n: 2 })
    } finally { registration.mockRestore() }
  })

  it('the programs (module, imports, config) come along with a checkpoint: a reader asks for none of them, and for one that came wrong', async context => {
    const { host, owner, writer, genesis, now, settle } = await publicPage()
    const open = async (identity: typeof owner, store = new MemoryBytesStore()) => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
      context.onTestFinished(() => app.close())
      await app.caughtUp()
      return app
    }
    const publisher = await open(owner)
    const child = await publisher.cas.put(new Uint8Array([19]), [], 'public')
    const configRoot = await publisher.cas.put(new Uint8Array([31]), [child], 'public')
    const dependency = await publisher.cas.put(new TextEncoder().encode('export const answer = 42'), [], 'public')
    const code = `import { answer } from 'answer';
      export default { reduce() { return { ok: true, state: answer } }, query(state) { return state } }`
    const module = await publisher.cas.put(new TextEncoder().encode(code), [], 'public')
    const workingSet = [module, dependency, configRoot, child]
    expect((await publisher.session.bindTopic({
      topic: 'tasks', module: 'cas:sha256-' + module,
      imports: { answer: 'cas:sha256-' + dependency }, config: { root: 'cas:sha256-' + configRoot },
    })).ok).toBe(true)
    await publisher.caughtUp()
    { const op = await publisher.write('tasks', 'read-answer', {}); await settle(publisher); await op.finalized() }
    const bundle = (await publisher.session.exportCheckpoint('/'))!
    expect(bundle.programs.map(hashCasNode)).toEqual(expect.arrayContaining(workingSet))
    await publisher.publishCheckpoint('/')

    const content = vi.spyOn(host, 'getContent')
    const store = new MemoryBytesStore()
    try {
      const cold = await open(writer, store)
      expect(cold.session.checkpointBaseOf('/')).toBeDefined()
      expect(await cold.query('tasks', null)).toBe(42)
      await cold.close()
      const reopened = await open(writer, store)
      expect(await reopened.query('tasks', null)).toBe(42)
      // Nothing of the programs was asked of the service: they came along, checked by hash
      const asked = content.mock.calls.flatMap(([, hashes]) => hashes)
      expect(asked.filter(hash => workingSet.includes(hash))).toEqual([])
    } finally { content.mockRestore() }

    // One of them comes altered: the reader starts from the checkpoint all the same, and asks for what didn't come
    const boot = host.boot.bind(host)
    const spy = vi.spyOn(host, 'boot').mockImplementation(async request => {
      const response = await boot(request)
      return { ...response, content: response.content.map(node => (node.hash === module ? { ...node, encoded: new Uint8Array([0]) } : node)) }
    })
    try {
      const other = await open(writer)
      expect(other.session.checkpointBaseOf('/')).toBeDefined()
      expect(await other.query('tasks', null)).toBe(42)
    } finally { spy.mockRestore() }
  })

  it('publishes the omitted public subtree before signing a lean checkpoint', async context => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    context.onTestFinished(() => app.close())
    await app.caughtUp()
    // Like a directory generated by a reducer, this tree is local to the
    // publisher. Neither its hash nor its contents came from a signed input.
    const root = await app.cas.put(new TextEncoder().encode('A'.repeat(70000)), [], 'public')
    const code = "import { put } from 'chronolog:cas';" + COUNTER.replace('last: tx.payload', "last: 'cas:sha256-' + put('A'.repeat(70000))")
    const module = `cas:sha256-${await app.cas.put(new TextEncoder().encode(code), [], 'public')}`
    expect((await app.session.bindTopic({ topic: 'tasks', module, initialState: {n:0} })).ok).toBe(true)
    await app.caughtUp()
    { const op = await app.write('tasks', 'inc', {}); await settle(app); await op.finalized() }
    await app.caughtUp()
    expect(await app.query('tasks', null)).toMatchObject({ last: 'cas:sha256-' + root })
    const bundle = await app.session.exportCheckpoint('/')
    expect(contentOf(bundle!)).toContain(root)
    expect((await host.getContent(genesis.logId, [root])).absent).toHaveLength(1)
    const put = host.putContent.bind(host)
    vi.spyOn(host, 'putContent').mockImplementationOnce(async request => {
      if (request.body.nodes.some(node => node.hash === root)) throw Error('upload interrupted')
      return put(request)
    })
    await expect(app.publishCheckpoint('/')).rejects.toThrow('upload interrupted')
    expect(await host.getLatestCheckpoint(genesis.logId, '/')).toBeNull()
    await app.publishCheckpoint('/')
    expect((await host.getContent(genesis.logId, [root])).absent).toEqual([])
  })

  it('starts from a signed root and refuses an altered one', async context => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const open = async (identity = createLogIdentity()) => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
      context.onTestFinished(() => app.close())
      await app.caughtUp()
      return app
    }
    const app = await open(owner)
    const written = await app.write('counter', 'inc', {})
    await settle(app)
    await app.publishCheckpoint('/')
    const boot = await host.boot({ logId: genesis.logId })
    const cp = boot.bestCheckpoints['/']!
    const whole = checkpointWhole(cp, boot.votes['/']!), reader = await open()
    expect(reader.session.checkpointBaseOf('/')?.throughMs).toBe(cp.throughMs)
    // A fact under the checkpoint is not held here: no badge (the checkpoint's attestation is the topic's)
    expect(reader.attestation({ factId: written.id })).toBeNull()
    vi.spyOn(host,'boot').mockResolvedValueOnce({...boot,bestCheckpoints:{'/':{...whole,votes:whole.votes.map(v=>({...v,head:{...v.head,at:v.head.at!+1}}))}}})
    const refused = await open()
    expect(refused.checkpointNotes.get('/')).toMatch(/^PATH_ENTRY/u)
    expect(refused.session.checkpointBaseOf('/')).toBeUndefined()
    expect(await refused.query('counter',null)).toMatchObject({n:1})
    // Replayed instead: folded here, with no derivation step
    expect(refused.attestation({ factId: written.id })).toMatchObject({ basis: 'executed', steps: [] })
  })

  it('skips only verified boot tips, pulls incomplete domains together and checks again on the next sync', async context => {
    const { host, owner, genesis, now } = await publicPage({ extraDomains: ['a', 'b'] })
    const writer = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    context.onTestFinished(() => writer.close())
    await writer.caughtUp()
    for (const topic of ['counter', 'a', 'b']) await writer.write(topic, 'inc', {})
    await writer.caughtUp()
    // The answer lost the entries of 'a' and of 'b'
    const boot = await host.boot({ logId: genesis.logId })
    vi.spyOn(host, 'boot').mockResolvedValueOnce({ ...boot, deltaEntries: { ...boot.deltaEntries, a: [], b: [] }, cursors: { ...boot.cursors, a: '', b: '' } })
    const pull = host.pullAfter.bind(host)
    const active = new Set<string>()
    let peak = 0
    const pulls = vi.spyOn(host, 'pullAfter').mockImplementation(async (...args) => {
      active.add(args[1])
      peak = Math.max(peak, active.size)
      try { return await pull(...args) } finally { active.delete(args[1]) }
    })
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    context.onTestFinished(() => reader.close())
    await reader.caughtUp()
    expect(new Set(pulls.mock.calls.map(args => args[1]))).toEqual(new Set(['a', 'b']))
    expect(peak).toBeGreaterThanOrEqual(2)
    for (const topic of ['counter', 'a', 'b']) expect(await reader.query(topic, null)).toMatchObject({ n: 1 })
    await writer.write('counter', 'inc', {})
    await writer.caughtUp()
    await reader.caughtUp()
    expect(await reader.query('counter', null)).toMatchObject({ n: 2 })
  })

  it('installs a checkpoint\'s parts in their order despite a slow first part', async context => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    context.onTestFinished(() => app.close())
    await app.write('counter', 'inc', { i: 1 })
    await settle(app)
    const bundle = (await app.session.exportCheckpoint('/'))!
    const { encodeCheckpointBundle } = await import('./log-session.js')
    const bytes = encodeCheckpointBundle(bundle)
    const size = Math.ceil(bytes.length / 7)
    const refs = []
    for (let at = 0; at < bytes.length; at += size) refs.push(await app.content.put(bytes.subarray(at, at + size), { visibility: 'public' }))
    const roots = refs.map(ref => 'hash' in ref ? ref.hash : ref.id)
    await app.session.publishState('/', bundle.base.state!.hash)
    expect(await app.session.publishCheckpoint(bundle, { roots, refs })).not.toBeNull()
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    context.onTestFinished(() => reader.close())
    const get = reader.content.get.bind(reader.content)
    let started = 0
    const finished: number[] = []
    vi.spyOn(reader.content, 'get').mockImplementation(async (...args) => {
      const index = started++
      if (index === 0) await new Promise(resolve => setTimeout(resolve, 0))
      const part = await get(...args)
      finished.push(index)
      return part
    })
    await reader.caughtUp()
    expect(finished[0]).not.toBe(0)
    expect([...reader.checkpointNotes]).toEqual([])
    expect(reader.session.checkpointBaseOf('/')).toBeDefined()
    expect(await reader.query('counter', null)).toMatchObject({ n: 1 })
  })

  it('an admin device publishes checkpoints as facts settle; a signed-out reader folds only what came after', async () => {
    const { host, owner, genesis, now, settle } = await publicPage({ sql: true })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 100 } })
    await app.caughtUp()
    { const op = await app.write('tasks', 'migrate', { command: 'migrate', arguments: { statements: ['CREATE TABLE tasks (id TEXT PRIMARY KEY, n INTEGER)'] } }); await settle(app); await op.finalized() }
    for (let i = 0; i < 330; i++) {
      await app.write('counter', 'inc', { i })
      if (i % 10 === 0) await app.write('tasks', 'exec', { command: 'exec', arguments: { statements: [{ sql: 'INSERT INTO tasks(id, n) VALUES (?, ?)', params: [`t${i}`, i] }] } })
      if ((i + 1) % 50 === 0) await settle(app)
    }
    await settle(app)
    expect(app.checkpointNotes.size).toBe(0)
    const latest = await host.getLatestCheckpoint(genesis.logId, '/')
    expect(latest?.bundle?.roots.length).toBeGreaterThan(0)
    // The entries authored after the checkpoint's cut
    let tail = 0
    for (let cursor = '';;) {
      const page = await host.pullAfter(genesis.logId, '/', cursor)
      tail += page.entries.filter(e => e.at > latest!.throughMs).length
      if (!page.more) break
      cursor = page.next
    }
    expect(tail).toBeLessThan(100)
    await app.close()

    // A device with no state, that never joins (a signed-out visitor of a public page)
    clearMLDSA65Memo()
    resetPerfCounters()
    const store = new MemoryBytesStore()
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store, syncIntervalMs: 0, now })
    await reader.caughtUp()
    expect([...reader.checkpointNotes]).toEqual([])
    expect(reader.session.checkpointBaseOf('/')).toBeDefined()
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(330)
    const rows = await reader.query<{ rows: { id: string }[] }>('tasks', { query: 'sql', arguments: { sql: 'SELECT count(*) AS c FROM tasks', format: 'objects' } })
    expect(rows.rows[0]).toEqual({ c: 33 })
    // The work is the tail's, not the history's (about 370 facts). A SQL reducer runs again after
    // faulting in a page it needs, so a few calls beyond one per fact.
    expect(reduces()).toBeLessThanOrEqual(tail + 10)
    // Every tail entry has its author's signature; the service's anchor statements add some more.
    expect(verifies()).toBeLessThanOrEqual(2 * tail + 40)
    await reader.close()

    // Reopened from its own store: the checkpoint is local, nothing before it is folded again
    resetPerfCounters()
    const again = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store, syncIntervalMs: 0, now })
    expect((await again.query<{ n: number }>('counter', null)).n).toBe(330)
    const again2 = await again.query<{ rows: { c: number }[] }>('tasks', { query: 'sql', arguments: { sql: 'SELECT count(*) AS c FROM tasks', format: 'objects' } })
    expect(again2.rows[0]).toEqual({ c: 33 })
    expect(reduces()).toBeLessThanOrEqual(tail + 10)
    await again.close()
  }, 300_000)

  it('a fold below the checkpoint interval checks each fact once, however many authority facts came after it', async () => {
    const { host, owner, genesis, now } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    for (let i = 0; i < 60; i++) await app.write('counter', 'inc', { i })
    await app.caughtUp()
    await app.close()
    // Devices admitted after the data: each data fact links an older authority height than the latest
    for (let i = 0; i < 12; i++) await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'reader' })

    clearMLDSA65Memo()
    resetPerfCounters()
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await reader.caughtUp()
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(60)
    expect(reduces()).toBeLessThanOrEqual(60 + 5)
    // Each author signature is verified once (no receipts any more); authority facts also run
    // through admission. Checks remain linear rather than replaying authority for every command.
    const checks = verifies() + (perfCounters()['mldsa65.memo'] ?? 0)
    expect(checks).toBeLessThanOrEqual(60 + 5 * 14)
    await reader.close()
  }, 120_000)

  it('a new device\'s first sync does not wait for the checkpoint: it writes while the bundle is still read, and its data still comes from the checkpoint', async context => {
    const { host, owner, writer, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 20 } })
    context.onTestFinished(() => app.close())
    for (let i = 0; i < 45; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    const bundle = (await host.getLatestCheckpoint(genesis.logId, '/'))!.bundle!.refs[0]
    const device = await LogApplicationSession.open({ genesis, identity: writer, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    context.onTestFinished(() => device.close())
    // The domain's bundle comes through the device's content store: every read of it waits
    let release!: () => void
    const held = new Promise<void>(resolve => { release = resolve })
    const get = device.content.get.bind(device.content)
    let reads = 0
    // Release even on a failed assertion so close() can drain the checkpoint task.
    context.onTestFinished(release)
    let reading!: () => void
    const started = new Promise<void>(resolve => { reading = resolve })
    vi.spyOn(device.content, 'get').mockImplementation(async (...args) => {
      if (JSON.stringify(args[0]) === JSON.stringify(bundle)) { reads++; reading(); await held }
      return get(...args)
    })
    resetPerfCounters()
    // The in-memory host answers what else the sync asks at once: one that awaits the held bundle never ends
    const sync = device.sync()
    await Promise.race([started, sync])
    const first = await Promise.race([sync.then(() => 'synced'), new Promise<string>(resolve => setTimeout(() => resolve('blocked'), 5_000))])
    expect(first).toBe('synced')
    // The read began with the boot answer; the domain waits for it, holding nothing yet
    expect(reads).toBeGreaterThan(0)
    expect(device.session.heldForCheckpoint('/')).toBe(true)
    // An empty answer is not an empty topic yet, and the status says so until the data is here
    expect(device.status.arriving).toEqual(['/'])
    const arriving: (readonly string[])[] = []
    device.onStatus(status => arriving.push(status.arriving))
    expect(device.session.checkpointBaseOf('/')).toBeUndefined()
    expect(device.session.holdsFacts()).toBe(false)
    // The log is current: the device writes, and the service takes the write
    const op = await device.write('counter', 'inc', { mine: true })
    await device.sync()
    const served = await host.pullAfter(genesis.logId, '/', '', { limit: 1000 })
    expect(served.entries.some(entry => entry.id === op.id)).toBe(true)
    // Syncing again while the bundle is read asks for no new boot answer and starts no second read
    const readsBefore = reads
    const boots = vi.spyOn(host, 'boot')
    await device.sync()
    expect(boots).not.toHaveBeenCalled()
    boots.mockRestore()
    expect(reads).toBe(readsBefore)
    expect(device.status.arriving).toEqual(['/'])
    release()
    await device.caughtUp()
    expect(device.status.arriving).toEqual([])
    expect(arriving.at(-1)).toEqual([])
    expect([...device.checkpointNotes]).toEqual([])
    expect(device.session.heldForCheckpoint('/')).toBe(false)
    expect(device.session.checkpointBaseOf('/')).toBeDefined()
    expect((await device.query<{ n: number }>('counter', null)).n).toBe(46)
    // From the checkpoint, not the genesis: one read, and the fold is the tail's
    expect(perfCounters()['session.checkpoint.read']).toBe(1)
    expect(perfCounters()['session.checkpoint.replayFromGenesis'] ?? 0).toBe(0)
    expect(reduces()).toBeLessThan(15)
  }, 120_000)

  describe('what a new device is asked while its checkpoint is still coming', () => {
    /** A log of 45 commands with a checkpoint, and a new device that has synced. The bundle is held back until `goOn`; `lost`: then it doesn't come. */
    async function coming(context: Pick<TestContext, 'onTestFinished'>, lost = false) {
      const { host, owner, writer, genesis, now, settle } = await publicPage()
      const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 20 } })
      context.onTestFinished(() => app.close())
      for (let i = 0; i < 45; i++) await app.write('counter', 'inc', { i })
      await settle(app)
      const bundle = JSON.stringify((await host.getLatestCheckpoint(genesis.logId, '/'))!.bundle!.refs[0])
      const device = await LogApplicationSession.open({ genesis, identity: writer, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
      let goOn!: () => void
      const held = new Promise<void>(resolve => { goOn = resolve }), get = device.content.get.bind(device.content)
      vi.spyOn(device.content, 'get').mockImplementation(async (...args) => {
        if (JSON.stringify(args[0]) !== bundle) return get(...args)
        await held
        return lost ? null : get(...args)
      })
      context.onTestFinished(async () => { goOn(); await device.close() })
      await device.sync()
      expect(device.status.arriving).toEqual(['/'])
      return { app, device, goOn }
    }
    type Count = { n: number }

    for (const lost of [false, true]) it(`is answered by what the log says, once the checkpoint ${lost ? 'is lost, and it reads every entry' : 'comes'}`, async context => {
      const { app, device, goOn } = await coming(context, lost)
      const { port1, port2 } = new MessageChannel(), stop = serveLogApplication(device, port1), remote = await connectLogApplication(port2)
      context.onTestFinished(() => { remote.close(); stop(); port1.close(); port2.close() })
      const one = { updates: [{ topic: 'counter', command: 'inc', input: {} }], states: ['counter'] }, ended: string[] = []
      const ask = async <T>(name: string, answer: Promise<T>): Promise<T> => { const found = await answer; ended.push(name); return found }
      const asked = Promise.all([
        ask('query', device.query<Count>('counter', null)),
        ask('from a page', remote.query<Count>('counter', null)),
        ask('view', device.readView({ topics: ['counter'] }).then(view => view.query<Count>('counter', null))),
        ask('view from a page', remote.readView({ topics: ['counter'] }).then(view => view.query<Count>('counter', null))),
        ask('trial', device.simulate(one).then(({ states }) => ({ n: (states['counter'] as Count).n - 1 }))),
        ask('branch', device.branch({ follow: false }).then(branch => branch.query<Count>('counter', null))),
      ])
      // A view that names nothing shows what is there
      const now = await device.readView()
      expect(now.topics).not.toContain('counter')
      await new Promise(done => setTimeout(done, 50))
      expect(ended).toEqual([])
      goOn()
      expect((await asked).map(({ n }) => n)).toEqual([45, 45, 45, 45, 45, 45])
      expect(await app.query('counter', null)).toEqual(await device.query('counter', null))
    }, 120_000)

    it('a write is sent at once, and what it came to is said when that is known', async context => {
      const { app, device, goOn } = await coming(context), op = await device.write('counter', 'inc', { mine: true }), stop = new AbortController()
      let outcome: string | undefined
      const came = op.materialized().then(found => { outcome = found.outcome }), left = op.materialized({ signal: stop.signal })
      await device.sync()
      await app.sync()
      expect(await app.query<Count>('counter', null)).toMatchObject({ n: 46 })
      expect(outcome).toBeUndefined()
      stop.abort(new Error('NOT_ANY_MORE'))
      await expect(left).rejects.toThrow('NOT_ANY_MORE')
      // The device's own write is no state to answer by
      const asked = device.query<Count>('counter', null)
      goOn()
      expect((await asked).n).toBe(46)
      await came
      expect(outcome).toBe('accepted')
    }, 120_000)

    it('hears that the session is closed, if it is before', async context => {
      const { device, goOn } = await coming(context), asked = device.query('counter', null).catch((error: Error) => error.message), closing = device.session.close()
      expect(await asked).toContain('SESSION_CLOSED')
      goOn()
      await closing
    }, 120_000)
  })

  it('a sync that runs while a new device takes up the checkpoint never reads what lies under it', async context => {
    const { host, owner, writer, genesis, now, settle } = await publicPage()
    const open = async (identity: LogPrincipalIdentity, given: LogServiceApi = host, publishEvery = 0) => {
      const app = await LogApplicationSession.open({ genesis, identity, host: given, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery } })
      context.onTestFinished(() => app.close())
      return app
    }
    const app = await open(owner, host, 20)
    for (let i = 0; i < 45; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    const { throughMs } = (await host.getLatestCheckpoint(genesis.logId, '/'))!
    await app.close()
    const other = await open(writer)
    for (let i = 0; i < 10; i++) await other.write('counter', 'inc', { i })
    await other.caughtUp()
    const given: number[] = []
    const watched: LogServiceApi = new Proxy(host, { get: (target, name) => {
      const value = Reflect.get(target, name, target) as unknown
      if (typeof value !== 'function') return value
      return async (...args: unknown[]) => {
        const answer = await (value as (...args: unknown[]) => unknown).apply(target, args)
        if (name === 'pullAfter' && args[1] === '/') given.push(...(answer as { entries: readonly { at?: number }[] }).entries.map(e => e.at!))
        return answer
      }
    } })
    const device = await open(createLogIdentity(), watched)
    // The state is in place, and what the boot's answer brought after it not yet taken
    const catchUp = device.session.catchUpFromBoot.bind(device.session)
    const between = vi.spyOn(device.session, 'catchUpFromBoot').mockImplementation(async (...args) => { await device.session.syncWithHost(); await catchUp(...args) })
    await device.caughtUp()
    expect(between).toHaveBeenCalled()
    expect((await device.query<{ n: number }>('counter', null)).n).toBe(55)
    expect(device.session.checkpointBaseOf('/')?.throughMs).toBe(throughMs)
    expect(given.filter(at => at <= throughMs)).toEqual([])
  }, 120_000)

  it('a role ends between two entries: a device that was there all along and one that starts after it fold the same', async () => {
    const { host, now, settlement, settle, clock } = anchoringService()
    const owner = createLogIdentity(), member = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, finality: settlement })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: member.publicKeyHex, role: 'writer' })
    const open = (identity: LogPrincipalIdentity, checkpoints?: { readonly publishEvery?: number, readonly trust?: 'none' }) =>
      LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, ...(checkpoints !== undefined ? { checkpoints } : {}) })
    const there = await open(owner, { publishEvery: 5 })
    const program = 'export default { reduce(state, tx, ctx) { return { ok: true, state: [...(state ?? []), ctx.can("bind")] } }, query(state) { return state } }'
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
    await setup.bootFromHost()
    expect((await setup.bindTopic({ topic: 'who', module: `cas:sha256-${await cas.put(new TextEncoder().encode(program), [], 'public')}`, initialState: [] })).ok).toBe(true)
    const endsAtMs = now() + 3_600_000
    expect((await setup.submitAuthority([{ relation: 'power', who: deviceSubjectOf(member.publicKeyHex), may: ['role:admin'], at: '/', until: endsAtMs }])).ok).toBe(true)
    const writer = await open(member)
    for (let i = 0; i < 6; i++) await writer.write('who', 'ask', { i })
    await settle(writer, there)
    clock.offsetMs += 3_600_001
    await writer.write('who', 'ask', { i: 6 })
    // Starts at the checkpoint, so the entry after the end is the first it folds
    const later = await open(createLogIdentity())
    const replaying = await open(createLogIdentity(), { trust: 'none' })
    await settle(writer, there, later, replaying)
    expect(later.session.checkpointBaseOf('/')?.entryCount).toBe(6)
    expect(replaying.session.checkpointBaseOf('/')).toBeUndefined()
    const states = await Promise.all([there, writer, later, replaying].map(app => app.query('who', {})))
    const expected = [true, true, true, true, true, true, false]
    expect(states).toEqual([expected, expected, expected, expected])
    expect(new Set([there, writer, later, replaying].map(app => stateRootOf(app.session.getEngine()))).size).toBe(1)
    for (const app of [there, writer, later, replaying]) await app.close()
    await setup.close()
  }, 120_000)

  it('read evidence: a reader started from a checkpoint reads checkpoint-trusted computation and checkpoint availability, one that trusts none replays the whole history, and all count the same final facts, across reopen', async () => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 20 } })
    for (let i = 0; i < 45; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    const store = new MemoryBytesStore()
    const id = createLogIdentity()
    const trusting = await LogApplicationSession.open({ genesis, identity: id, host, store, syncIntervalMs: 0, now, checkpoints: { checkEntries: 0 } })
    const replaying = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { trust: 'none' } })
    await trusting.caughtUp()
    // Three more past the checkpoint, final too: the trusting reader folds only these
    for (let i = 0; i < 3; i++) await app.write('counter', 'inc', { tail: i })
    await settle(app)
    await app.caughtUp()
    await trusting.caughtUp()
    await replaying.caughtUp()
    const evidenceOf = async (reader: LogApplicationSession) => {
      const view = await reader.readView()
      try { return { evidence: view.evidenceForDomain()!, topic: view.evidenceForDomain('counter'), authority: view.evidenceForDomain('authority'), revision: view.revision.evidence } } finally { view.release() }
    }
    const base = trusting.session.checkpointBaseOf('/')!
    expect(base).toBeDefined()
    const read = await evidenceOf(trusting)
    expect(read.topic).toEqual(read.evidence)
    expect(read.authority).toBeUndefined()
    expect(read.evidence).toEqual({
      domain: '/',
      ordering: { state: 'final', finalThroughMs: trusting.session.finality().finalThroughMs, final: 48, provisional: 0, refused: 0 },
      computation: { kind: 'checkpoint-trusted', throughMs: base.throughMs, stateRoot: rootNamed((await host.getLatestCheckpoint(genesis.logId, '/'))!.votes)!.stateRoot, entryCount: 45 },
      availability: { kind: 'checkpoint', throughMs: base.throughMs },
    })
    expect(read.evidence.ordering.final).toBe(trusting.session.finality().finalCount)
    expect(base.entryCount).toBe(45)
    expect(replaying.session.checkpointBaseOf('/')).toBeUndefined()
    for (const executing of [replaying, app]) {
      const { evidence } = await evidenceOf(executing)
      expect(evidence.computation).toEqual({ kind: 'local-replay' })
      expect(evidence.availability).toEqual({ kind: 'history-complete' })
      expect(evidence.ordering).toEqual({ ...read.evidence.ordering, finalThroughMs: executing.session.finality().finalThroughMs })
      expect(evidence.ordering.final).toBe(executing.session.finality().finalCount)
    }
    await trusting.close()
    // Reopened from its store: the same evidence, warm
    const reopened = await LogApplicationSession.open({ genesis, identity: id, host, store, syncIntervalMs: 0, now, checkpoints: { checkEntries: 0 } })
    expect((await evidenceOf(reopened)).evidence).toEqual(read.evidence)
    await reopened.close()
    await replaying.close()
    await app.close()
  }, 120_000)

  it('a reader starting from a checkpoint takes each voter\'s votes from the one the checkpoint names on: none before it comes, and it decides as a replica of the whole history, across reopen', async () => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 20 } })
    // Each settle has the service sign two votes: the history's chain grows with the page's age
    for (let round = 0; round < 6; round++) {
      for (let i = 0; i < 8; i++) await app.write('counter', 'inc', { round, i })
      await settle(app)
    }
    await settle(app)
    const latest = (await host.getLatestCheckpoint(genesis.logId, '/'))!
    // Every vote the readers below are handed, as they are handed it
    const handed: StoredLogEntry[] = []
    const watched = new Proxy(host, { get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (typeof value !== 'function') return value
      if (key === 'pullAfter') return async (...args: Parameters<LogService['pullAfter']>) => { const r = await target.pullAfter(...args); if (args[1] === '/') handed.push(...r.votes); return r }
      if (key === 'boot') return async (...args: Parameters<LogService['boot']>) => { const r = await target.boot(...args); handed.push(...(r.votes['/'] ?? [])); return r }
      return (value as (...a: unknown[]) => unknown).bind(target)
    } })
    const chain = async () => (await host.pullAfter(genesis.logId, '/', '', { votesAfter: '', limit: 1000 })).votes
    const store = new MemoryBytesStore()
    const id = createLogIdentity()
    resetPerfCounters()
    const reader = await LogApplicationSession.open({ genesis, identity: id, host: watched, store, syncIntervalMs: 0, now, checkpoints: { checkEntries: 0 } })
    await reader.caughtUp()
    const base = reader.session.checkpointBaseOf('/')!
    expect(base.throughMs).toBe(latest.throughMs)
    // The service's chain, signed through the history, and where the checkpoint has it start
    const all = await chain(), before = new Set(latest.before.map(([, copy]) => copy)), needed = (votes: readonly StoredLogEntry[]) => votes.filter(v => v.at > base.throughMs || before.has(v.copy))
    // The service's, and the owner's, who signs the roots
    expect(before.size).toBe(2)
    expect(all.filter(v => v.at <= base.throughMs).length).toBeGreaterThanOrEqual(5)
    // None of the votes before that one came
    expect(handed.length).toBeGreaterThan(0)
    expect(needed(handed)).toEqual(handed)
    expect(reader.session.votesOn('/')).toHaveLength(needed(all).length)
    // A replica of the whole history (no checkpoint) links the chain from its first vote and decides alike
    const whole = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { trust: 'none' } })
    await whole.caughtUp()
    expect(whole.session.checkpointBaseOf('/')).toBeUndefined()
    expect(whole.session.votesOn('/')).toHaveLength(all.length)
    const agree = async (decidedPastCut: boolean) => {
      const [r, w] = [reader.session.finality(), whole.session.finality()]
      expect(r.finalThroughMs).toBe(w.finalThroughMs)
      expect(r.finalCount).toBe(w.finalCount)
      const decided = whole.session.finalityRecord().decisions
      const mine = reader.session.finalityRecord().decisions
      expect(mine.size > 0).toBe(decidedPastCut)
      for (const [fact, d] of mine) expect(decided.get(fact)).toBe(d)
      expect(await reader.query('counter', null)).toEqual(await whole.query('counter', null))
    }
    await agree(false)
    for (let i = 0; i < 5; i++) await app.write('counter', 'inc', { after: i })
    await settle(app, reader, whole)
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(53)
    await agree(true)
    await reader.close()

    // Reopened from its own store: its chain still starts there, and goes on
    handed.length = 0
    const reopened = await LogApplicationSession.open({ genesis, identity: id, host: watched, store, syncIntervalMs: 0, now })
    await reopened.caughtUp()
    expect(reopened.session.votesOn('/')).toHaveLength(needed(await chain()).length)
    for (let i = 0; i < 3; i++) await app.write('counter', 'inc', { reopened: i })
    await settle(app, reopened, whole)
    expect(needed(handed)).toEqual(handed)
    expect(reopened.session.finality().finalThroughMs).toBe(whole.session.finality().finalThroughMs)
    expect(reopened.session.finality().finalCount).toBe(56)
    expect(whole.session.finality().finalCount).toBe(56)
    await reopened.close()
    await whole.close()
    await app.close()
  }, 300_000)

  it('opening costs the same however long the page was written to: a checkpoint is renewed for the votes on a quiet domain too, cold and warm', async context => {
    const notary = createLogIdentity(), owner = createLogIdentity(), clock = { t: 1_000_000 }, now = () => clock.t, intervalMs = 10_000, quietMs = 500
    const host = new LogService({ identity: notary, store: new MemoryBytesStore(), now, autoVote: false })
    const genesis = await createLog(host, { creator: owner, createdAtMs: clock.t, finality: notaryPolicy(notary.publicKeyHex, { quietMs, intervalMs }) })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
    expect((await setup.bindTopic({ topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 32, minIntervalMs: 60_000 } })
    context.onTestFinished(() => app.close())
    let writes = 0
    // As a host with an alarm of its own, and an owner's device that hears of each vote
    const until = async (end: number) => {
      for (let at = await host.nextVoteAt(genesis.logId); at !== null && at <= end; at = await host.nextVoteAt(genesis.logId)) { clock.t = at; await host.vote(genesis.logId); await app.caughtUp() }
      if (end < Number.MAX_SAFE_INTEGER) clock.t = end
    }
    const busy = async (intervals: number) => {
      for (let i = 0; i < 2 * intervals; i++) { await until(clock.t + intervalMs / 2); await app.write('counter', 'inc', { i }); writes++; await app.caughtUp(); await host.vote(genesis.logId) }
      await until(Number.MAX_SAFE_INTEGER)
      clock.t += 60_000
      await app.caughtUp()
      // No two votes of a key have the same date
      clock.t++
      // The app's domain up to the last write; the authority's is whatever the device renewed by itself
      await app.publishCheckpoint('/')
      expect(app.checkpointedCount()).toBe(writes)
    }
    const checked = () => perfCounters()['mldsa65.verify:mu'] ?? 0
    const visit = async () => {
      const store = new MemoryBytesStore(), identity = createLogIdentity(), cost: number[] = []
      for (const _ of ['cold', 'warm']) {
        clearMLDSA65Memo()
        resetPerfCounters()
        const reader = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0, now })
        await reader.caughtUp()
        expect((await reader.query<{ n: number }>('counter', null)).n).toBe(writes)
        expect(reader.session.finality().finalCount).toBe(writes)
        cost.push(checked(), perfCounters()['finality.verifierCalls'] ?? 0, perfCounters()['cbor.encode'] ?? 0, perfCounters()['cbor.decode'] ?? 0)
        await reader.close()
      }
      return cost
    }
    for (const intervals of [20, 200]) for (const quiet of [false, true]) {
      if (!quiet) await busy(intervals)
      // Left alone, the owner's device renews both checkpoints once more
      else for (let i = 0; i < 2; i++) { clock.t += CHECKPOINT_RENEW_MS + DEFAULT_CHECKPOINT_QUIET_MS; await app.caughtUp() }
      const cost = await visit(), [coldChecked, coldCalls, coldEncodes, coldDecodes, warmChecked, warmCalls, warmEncodes, warmDecodes] = cost
      const at = `after ${intervals} intervals${quiet ? ', and quiet since' : ''}: ${cost.join()}`
      expect(coldChecked, at).toBeLessThanOrEqual(24)
      expect(coldCalls, at).toBeLessThanOrEqual(40)
      expect(warmChecked, at).toBe(0)
      expect(warmCalls, at).toBeLessThanOrEqual(40)
      if (!quiet) continue
      expect(Math.max(coldEncodes!, warmEncodes!), at).toBeLessThanOrEqual(170)
      expect(Math.max(coldDecodes!, warmDecodes!), at).toBeLessThanOrEqual(48)
    }
    // The authority domain, where nothing was written, was closed at most once per interval
    const quiet = (await host.pullAfter(genesis.logId, AUTHORITY_DOMAIN, '', { votesAfter: '', limit: 1000 })).votes.filter(v => bytesToHex(decodeAnyEntry(v.entry!).head.by) === notary.id)
    expect(quiet.length).toBeGreaterThan(0)
    expect(quiet.every((v, i) => i === 0 || v.at - quiet[i - 1]!.at >= intervalMs)).toBe(true)
  }, 300_000)

  it('a new reader decides as one that replays while the authority\'s checkpoint is renewed after a permission change', async context => {
    const { host, owner, writer, genesis, now, settle } = await publicPage({ extraDomains: ['quiet'] })
    const open = async (identity: LogPrincipalIdentity, checkpoints: NonNullable<Parameters<typeof LogApplicationSession.open>[0]['checkpoints']>) => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints })
      context.onTestFinished(() => app.close())
      return app
    }
    const app = await open(owner, { publishEvery: 20 }), member = await open(writer, { publishEvery: 0 })
    for (let i = 0; i < 20; i++) await app.write('counter', 'inc', { i })
    await settle(app, member)
    const first = (await host.getLatestCheckpoint(genesis.logId, '/'))!
    // The member's writes and then its removal, all past the domain's checkpoint
    for (let i = 0; i < 3; i++) await member.write('counter', 'inc', { member: i })
    await settle(app, member)
    await app.removeDevice(writer.publicKeyHex)
    await settle(app)
    // Others write on: the quiet authority's votes pile up until its checkpoint is owed
    let renewed = false
    for (let round = 0; round < 40 && !renewed; round++) {
      await app.write('counter', 'inc', { round })
      await settle(app)
      const authority = await host.getLatestCheckpoint(genesis.logId, AUTHORITY_DOMAIN)
      renewed = authority !== null && (await host.getLatestCheckpoint(genesis.logId, '/'))!.throughMs > first.throughMs
      if (round % 8 === 7 || renewed) {
        const cold = await open(createLogIdentity(), {}), whole = await open(createLogIdentity(), { trust: 'none' })
        await cold.caughtUp()
        await whole.caughtUp()
        expect(await cold.query('counter', null), `round ${round}`).toEqual(await whole.query('counter', null))
        expect((await whole.query<{ n: number }>('counter', null)).n).toBe(24 + round)
      }
    }
    expect(renewed).toBe(true)
  }, 300_000)

  it('reopens a domain started from a checkpoint with its kept fold, and installing that checkpoint again keeps the live fold', async context => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    context.onTestFinished(() => app.close())
    for (let i = 0; i < 5; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    const [cp] = await app.publishCheckpoint('/')
    const store = new MemoryBytesStore()
    const id = createLogIdentity()
    const open = async () => {
      const reader = await LogApplicationSession.open({ genesis, identity: id, host, store, syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
      context.onTestFinished(() => reader.close())
      await reader.caughtUp()
      return reader
    }
    const first = await open()
    expect(first.session.checkpointBaseOf('/')?.throughMs).toBe(cp!.throughMs)
    for (let i = 0; i < 40; i++) await app.write('counter', 'inc', { more: i })
    await settle(app)
    await first.caughtUp()
    // and three not yet final, which only its live fold holds
    for (let i = 0; i < 3; i++) await app.write('counter', 'inc', { open: i })
    await app.caughtUp()
    await first.caughtUp()
    expect((await first.query<{ n: number }>('counter', null)).n).toBe(48)
    await first.close()

    // Reopened, it goes on from the fold it kept over its checkpoint: no fact folds again
    resetPerfCounters()
    const reader = await open()
    expect(perfCounters()['session.fold-snapshot.restored']).toBe(1)
    expect(reduces()).toBe(0)
    expect(reader.session.checkpointBaseOf('/')).toEqual({ throughMs: cp!.throughMs, entryCount: 5, withdrawn: 0 })
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(48)
    // The same checkpoint again changes no base: it is refused, and the live fold stays as it was
    const parts = await Promise.all(cp!.bundle!.refs.map(async ref => (await reader.content.get(ref as never))!))
    const bundle = new Uint8Array(parts.reduce((n, p) => n + p.byteLength, 0))
    parts.reduce((at, p) => { bundle.set(p, at); return at + p.byteLength }, 0)
    expect(await reader.session.installCheckpoints([{ checkpoint: cp!, bundle }])).toEqual({ installed: [], refused: [{ domain: '/', reason: 'CHECKPOINT_DOMAIN_NOT_EMPTY' }] })
    const view = await reader.readViewAt({ atMs: now() })
    try { expect([view.topic('counter'), view.cost]).toEqual([expect.objectContaining({ n: 48 }), { reused: 43, folded: 0 }]) } finally { view.release() }
    expect(reduces()).toBe(0)
  })

  it('a fact backdated behind a checkpoint is refused as late: the reader keeps its checkpoint', async context => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const open = async (identity: typeof owner) => {
      const app = await LogApplicationSession.open({genesis,identity,host,store:new MemoryBytesStore(),syncIntervalMs:0,now,checkpoints:{publishEvery:0}})
      context.onTestFinished(() => app.close())
      await app.caughtUp()
      return app
    }
    const writer = await open(owner)
    await writer.write('counter', 'inc', {})
    await settle(writer)
    const [cp] = await writer.publishCheckpoint('/')
    expect(cp).toBeDefined()
    const reader = await open(createLogIdentity())
    expect(reader.session.checkpointBaseOf('/')).toBeDefined()
    // Signed with an author time inside the final prefix: its covering window closed long ago
    const { factId } = await writer.session.authorCommand({ topic: 'counter', command: 'inc', input: { backdated: true }, authorTimeMs: cp!.throughMs - 1 })
    await settle(writer, reader)
    expect(writer.session.refusalOf(factId)).toMatchObject({ code: 'late' })
    expect(reader.session.factStatus('/', factId)).not.toBe('final')
    expect(reader.session.checkpointBaseOf('/')).toBeDefined()
    expect((await reader.query<{n:number}>('counter',null)).n).toBe(1)
    expect(await reader.query('counter',null)).toEqual(await writer.query('counter',null))
  })

  it('only who signs roots offers checkpoints, a tampered bundle is refused, and a refused checkpoint means replay', async () => {
    const { host, owner, writer, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    for (let i = 0; i < 12; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    const bundle = (await app.session.exportCheckpoint('/'))!
    await expect(offerSaid(host, bundle.base, await saidBy(writer, bundle.base), writer, now())).rejects.toThrow('CHECKPOINT_UNAUTHORIZED')
    // Nor does it get in with the owner's request around it
    await app.session.publishState('/', bundle.base.state!.hash)
    await expect(offerSaid(host, bundle.base, await saidBy(writer, bundle.base), owner, now())).rejects.toThrow('PATH_VOTE')

    // A root of a state the bundle does not have: readers refuse it and replay instead
    const { encodeCheckpointBundle } = await import('./log-session.js')
    const bytes = encodeCheckpointBundle(await lyingAbout(bundle, 'counter', { n: 1000 }))
    const ref = await app.content.put(bytes, { visibility: 'public' })
    const root = (ref as { hash: string }).hash
    await app.session.publishContent([root])
    // Signed over the honest root, pointing at the lying bundle
    expect(await app.session.publishCheckpoint(bundle, { roots: [root], refs: [ref] })).not.toBeNull()
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await reader.caughtUp()
    expect(reader.checkpointNotes.get('/')).toBe('CHECKPOINT_STATE_INVALID')
    expect(reader.session.checkpointBaseOf('/')).toBeUndefined()
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(12)
    await reader.close()

    // A reader that starts from no signed root replays
    const paranoid = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { trust: 'none' } })
    await paranoid.caughtUp()
    expect(paranoid.session.checkpointBaseOf('/')).toBeUndefined()
    expect((await paranoid.query<{ n: number }>('counter', null)).n).toBe(12)
    await paranoid.close()
    await app.close()
  }, 120_000)

  it('a reader that started from a checkpoint fetches the family facts before it on demand (following, merging)', async () => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, writeTarget: 'family', checkpoints: { publishEvery: 20 } })
    for (let i = 0; i < 45; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await reader.caughtUp()
    expect(reader.session.checkpointBaseOf('/')).toBeDefined()
    // What it holds is the tail; fetching pages through the rest, in order, ending at the tip
    expect(reader.familyFacts({}, 1000).facts.length).toBeLessThan(45)
    const seen: unknown[] = []
    let place = {}
    for (;;) {
      const { facts, next } = await reader.fetchFamilyFacts(place, 7)
      seen.push(...facts.map(f => f.factId))
      place = next
      if (facts.length < 7) break
    }
    expect(seen.length).toBe(45)
    expect(new Set(seen).size).toBe(45)
    const original = host.pullAfter.bind(host)
    const calls: string[] = []
    vi.spyOn(host, 'pullAfter').mockImplementation(async (id, domain, cursor, options) => {
      if (domain !== '/') return original(id, domain, cursor, options)
      calls.push(options?.votesAfter ?? '')
      if (calls.length === 1) return { entries: [], next: cursor, votes: [], nextVotes: 'progress', keys: [], more: true }
      return original(id, domain, cursor)
    })
    const history = reader.fetchFamilyFacts({}, 1000)
    await expect(history).resolves.toHaveProperty('facts.length', 45)
    const all = await history
    expect(calls.slice(0, 2)).toEqual(['', 'progress'])
    expect(all.facts.map(f => f.factId)).toEqual(app.familyFacts({}, 1000).facts.map(f => f.factId))
    await reader.close()
    await app.close()
  }, 120_000)

  it('a Paranoid log (every join approved) has no checkpoints: its readers replay', async () => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 5 } })
    for (let i = 0; i < 12; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    expect(await host.getLatestCheckpoint(genesis.logId, '/')).not.toBeNull()
    await app.approveNewcomers('every')
    for (let i = 0; i < 12; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await reader.caughtUp()
    expect(reader.session.checkpointBaseOf('/')).toBeUndefined()
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(24)
    await reader.close()
    await app.close()
  }, 120_000)

  it('a private domain: the bundle is encrypted under the group, and a member starts from it', async () => {
    const { host, now, settlement, settle } = anchoringService()
    const owner = createLogIdentity()
    const member = createLogIdentity()
    const groupId = 'a1'.repeat(32)
    const key = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner,
      finality: settlement,
      settings: { '/': { readers: { group: groupId } } },
      initialGroups: [groupEpoch(groupId, key)],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
    expect((await setup.bindTopic({ topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 10 } })
    app.session.setGroupKey(groupId, key)
    await app.caughtUp()
    await app.admit({ key: member.id, gives: [{ may: ['role:reader'] }] })
    for (let i = 0; i < 25; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    expect([...app.checkpointNotes]).toEqual([])
    const latest = await host.getLatestCheckpoint(genesis.logId, '/', app.session.reader('/'))
    expect(latest?.bundle).toBeDefined()

    // A signed-out reader of a private page has no key: it cannot open the bundle (nor the facts)
    const outsider = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await outsider.caughtUp()
    expect(outsider.session.lastBootResponse?.bestCheckpoints['/']).toBeUndefined()
    expect(outsider.session.checkpointBaseOf('/')).toBeUndefined()
    await outsider.close()

    // The member gets the key (its first sync publishes its wrap key, the owner's seals the key to it)
    const m = await LogApplicationSession.open({ genesis, identity: member, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await m.caughtUp()
    await settle(app, m)
    resetPerfCounters()
    const m2 = await LogApplicationSession.open({ genesis, identity: member, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await m2.caughtUp()
    expect([...m2.checkpointNotes]).toEqual([])
    expect(m2.session.lastBootResponse?.bestCheckpoints['/']?.domain).toBe('/')
    expect(m2.session.checkpointBaseOf('/')).toBeDefined()
    expect((await m2.query<{ n: number }>('counter', null)).n).toBe(25)
    expect(reduces()).toBeLessThan(10)
    for (const s of [m, m2, app]) await s.close()
  }, 120_000)

  it('a private domain: a key that comes while the bundle is being read does not make a new member replay from the genesis', async context => {
    const { host, now, settlement, settle } = anchoringService()
    const owner = createLogIdentity(), member = createLogIdentity()
    const groupId = 'a1'.repeat(32), key = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner, finality: settlement,
      settings: { '/': { readers: { group: groupId } } },
      initialGroups: [groupEpoch(groupId, key)],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
    expect((await setup.bindTopic({ topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
    const open = async (identity: LogPrincipalIdentity, publishEvery = 0) => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery } })
      context.onTestFinished(() => app.close())
      return app
    }
    const app = await open(owner, 10)
    app.session.setGroupKey(groupId, key)
    await app.caughtUp()
    await app.admit({ key: member.id, gives: [{ may: ['role:reader'] }] })
    for (let i = 0; i < 25; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    const bundle = (await host.getLatestCheckpoint(genesis.logId, '/', app.session.reader('/')))!.bundle!.refs[0]

    // The member holds no key yet: nothing is sealed to it. The key comes while its first read is under way
    const device = await open(member)
    const get = device.content.get.bind(device.content)
    let reads = 0
    vi.spyOn(device.content, 'get').mockImplementation(async (...args) => {
      if (JSON.stringify(args[0]) !== JSON.stringify(bundle) || reads++ > 0) return get(...args)
      try { return await get(...args) } finally { device.session.setGroupKey(groupId, key) }
    })
    resetPerfCounters()
    await device.caughtUp()
    await settle(device)
    expect(reads).toBeGreaterThan(0)
    expect(perfCounters()['session.checkpoint.replayFromGenesis'] ?? 0).toBe(0)
    expect(device.session.checkpointBaseOf('/')).toBeDefined()
    expect((await device.query<{ n: number }>('counter', null)).n).toBe(25)
    expect(reduces()).toBeLessThan(10)
    expect([...device.checkpointNotes]).toEqual([])
  }, 120_000)

  it('a private domain: open content that its state names is not sealed again; content the host lost is refused by name', async context => {
    const { host, now, settlement, settle } = anchoringService()
    const owner = createLogIdentity()
    const groupId = 'a1'.repeat(32), key = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner, finality: settlement,
      settings: { '/': { readers: { group: groupId } } },
      initialGroups: [groupEpoch(groupId, key)],
    })
    const open = async () => {
      const session = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
      context.onTestFinished(() => session.close())
      session.session.setGroupKey(groupId, key)
      await session.caughtUp()
      return session
    }
    const author = await open()
    const put = (words: string, links: string[] = []) => author.cas.put(new TextEncoder().encode(words), links, 'public')
    const module = `cas:sha256-${await put(COUNTER)}`
    const leaf = await put('a tool\'s bytes'), tool = await put('a tool', [leaf]), second = await put('another')
    const bind = async (topic: string, hashes: readonly string[]) => {
      expect((await author.session.bindTopic({ topic, module, initialState: { roots: hashes.map(hash => `cas:sha256-${hash}`) } })).ok).toBe(true)
      await author.caughtUp()
      await author.write('counter', 'inc', {})
    }
    await author.session.publishContent([tool, second])
    await bind('counter', [])
    await bind('files', [tool, second])
    await settle(author)

    // Another device of the owner folded that and read none of the content the state names
    const other = await open()
    await settle(other)
    for (const hash of [tool, leaf, second]) expect(await other.cas.get(hash, 'public')).toBeNull()
    const bundle = (await other.session.exportCheckpoint('/'))!
    // It was published open, and the service gives it to every member: nothing of it is sealed again
    expect(contentOf(bundle)).toEqual([second, tool].sort())

    const get = host.getContent.bind(host)
    vi.spyOn(host, 'getContent').mockImplementation(async (id, hashes, options) => {
      const answer = await get(id, hashes, options)
      return { nodes: answer.nodes.filter(node => node.hash !== leaf), absent: hashes.includes(leaf) ? [leaf] : answer.absent }
    })
    vi.spyOn(host, 'holdsContent').mockImplementation(async () => ({ held: [second] }))
    const third = await open()
    await settle(third)
    await expect(third.session.exportCheckpoint('/')).rejects.toThrow(`CONTENT_MISSING:${leaf}`)
  }, 60_000)

  it('a private domain: what its programs wrote lies sealed at the service, and whoever starts from a checkpoint reads it', async context => {
    const { host, now, settlement, settle } = anchoringService()
    const owner = createLogIdentity(), second = createLogIdentity(), groupId = 'a1'.repeat(32), key = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner, finality: settlement, signers: { roots: { keys: [owner.id, second.id], quorum: 'any' } },
      settings: { '/': { readers: { group: groupId } } },
      initialGroups: [groupEpoch(groupId, key)],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: second.id, role: 'writer' })
    const open = async (identity: LogPrincipalIdentity) => {
      const session = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
      context.onTestFinished(() => session.close())
      session.session.setGroupKey(groupId, key)
      await session.caughtUp()
      return session
    }
    const author = await open(owner)
    // A tree of two levels, of which the state names the top
    const code = `import { get, put } from 'chronolog:cas';
      export default {
        reduce(state, tx) { return { ok: true, state: { files: [...state.files, 'cas:sha256-' + put(tx.payload.repeat(300000))] } } },
        query(state, n) { return n === null ? state : JSON.parse(get(state.files[n])).links.length }
      }`
    const module = `cas:sha256-${await author.cas.put(new TextEncoder().encode(code), [], 'public')}`
    expect((await author.session.bindTopic({ topic: 'files', module, initialState: { files: [] } })).ok).toBe(true)
    await author.caughtUp()
    await author.write('files', 'add', 'a')
    await author.write('files', 'add', 'b')
    await settle(author)
    const { files } = await author.query<{ files: string[] }>('files', null), hashes = files.map(ref => ref.slice('cas:sha256-'.length))
    const bundle = (await author.session.exportCheckpoint('/'))!
    const top = contentOf(bundle)
    expect(top).toHaveLength(2)
    for (const hash of hashes) expect(top).not.toContain(hash)
    expect(await author.publishCheckpoint('/')).toHaveLength(1)
    // The service has them under other names, and nothing that says which
    expect((await host.getContent(genesis.logId, hashes)).absent).toHaveLength(2)
    const { nodes } = await host.getContent(genesis.logId, top)
    expect(nodes.map(node => node.hash)).toEqual(expect.arrayContaining([...top]))
    for (const node of nodes) expect(new TextDecoder().decode(node.encoded)).not.toContain('aaaaaaaa')

    const reader = await open(second)
    expect(reader.session.checkpointBaseOf('/')).toBeDefined()
    expect(await reader.query('files', null)).toEqual({ files })
    // Nothing of it is loaded before somebody reads it
    for (const hash of hashes) expect(await reader.cas.get(hash, 'private')).toBeNull()
    expect(await reader.query('files', 1)).toBe(await author.query('files', 1))
    expect(await reader.cas.get(hashes[1]!, 'private')).not.toBeNull()
    expect(await reader.cas.get(hashes[0]!, 'private')).toBeNull()
    // One who came from a checkpoint publishes the next
    await reader.write('files', 'add', 'c')
    await settle(reader)
    expect(await reader.publishCheckpoint('/')).toHaveLength(1)
    const next = await open(owner)
    for (const n of [0, 2]) expect(await next.query('files', n)).toBe(await author.query('files', 0))
  }, 60_000)

  it('a domain with sealed author times and one notary: a reader that started from a checkpoint takes the facts it names settled, and finalizes on as the publisher does', async () => {
    let listingTime: number | undefined
    // It lists in the vote that closes, so later than what that closes
    const { host, now, settle, clock } = anchoringService(() => listingTime ?? Date.now()), settlement = notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK, intervalMs: SLACK })
    const { createPseudonym } = await import('./log-session-identity.js')
    const owner = createLogIdentity()
    const member = createLogIdentity()
    const groupId = 'b2'.repeat(32)
    const key = generateEpochKey()
    const pseudonym = createPseudonym()
    const genesis = await createLog(host, {
      creator: owner,
      finality: settlement,
      settings: { '/': { readers: { group: groupId }, authorTime: 'sealed' } },
      initialGroups: [groupEpoch(groupId, key, [pseudonym.publicKey])],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
    setup.setGroupKey(groupId, key, pseudonym.seed)
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
    expect((await setup.bindTopic({ topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    app.session.setGroupKey(groupId, key, pseudonym.seed)
    await app.caughtUp()
    await app.admit({ key: member.id, gives: [{ may: ['role:reader'] }] })
    const m = await LogApplicationSession.open({ genesis, identity: member, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await m.caughtUp()
    await settle(app, m)
    await m.close()
    for (let i = 0; i < 6; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    // A write the notary lists after the cut a checkpoint takes: it notes the write, and lists it in the vote that
    // closes past it a second later
    await app.write('counter', 'inc', { late: true })
    await app.caughtUp()
    listingTime = Date.now()
    clock.offsetMs += 800
    await host.vote()
    clock.offsetMs += SLACK + CLOCK_NOISE_MS - 20
    await app.write('counter', 'inc', { next: true })
    // (and an admission, so the authority domain, which bounds the application domain's cut, has a vote then too)
    await app.admit({ key: createLogIdentity().publicKeyHex, gives: [{ may: ['role:reader'] }] })
    clock.offsetMs += 20 // After both the command and admission author times.
    await app.caughtUp()
    await host.vote()
    listingTime = undefined
    await app.caughtUp()
    await app.caughtUp()
    const published = app.session.finality().finalCount
    expect(published).toBe(7)
    const cutAt = app.session.finality().finalThroughMs!
    expect(app.session.votesOn('/').some(({ head, parts }) => head.at! > cutAt && head.at! <= cutAt + SLACK && parts.some(([name]) => name.startsWith('list/')))).toBe(true)
    expect((await app.publishCheckpoint('/')).length).toBe(1)

    const follow = async (reader: LogApplicationSession) => {
      for (let i = 0; i < 3; i++) await app.write('counter', 'inc', { after: i })
      await settle(app, reader)
      return { cut: reader.session.finality().finalThroughMs, count: reader.session.finality().finalCount }
    }
    const store = new MemoryBytesStore()
    const reader = await LogApplicationSession.open({ genesis, identity: member, host, store, syncIntervalMs: 0, now })
    await reader.caughtUp()
    expect(reader.session.checkpointBaseOf('/')).toBeDefined()
    // The state names the late write (its every alias) settled
    expect(await follow(reader)).toEqual({ cut: app.session.finality().finalThroughMs, count: app.session.finality().finalCount })
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(11)
    for (const s of [reader, app]) await s.close()
  }, 180_000)

  it('a reopened device reads its stored content ahead: one fault brings the faulted node\'s neighbours', async () => {
    const { host, now, settlement } = anchoringService()
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, finality: settlement })
    const store = new MemoryBytesStore()
    const first = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0, now })
    // A state's page tree, as a large query reads it: a root over many pages
    const pages: string[] = []
    for (let i = 0; i < 64; i++) pages.push(await first.cas.put(new TextEncoder().encode(`page ${i}`), [], 'private'))
    const root = await first.cas.put(new TextEncoder().encode('root'), pages, 'private')
    await first.close()
    // Reopened: nothing is in memory until read, and opening lists nothing
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0, now })
    expect(app.cas.getSyncView(pages[0]!, 'private')).toBeNull()
    // A read faults on the root: its pages come in with it, so the read runs again once, not once per page
    resetPerfCounters()
    expect(await app.cas.ensureLoaded(root, 'private')).toBe(true)
    expect(pages.filter(h => app.cas.getSyncView(h, 'private') === null)).toEqual([])
    expect(perfCounters()['cas.fault']).toBe(1)
    await app.close()
  })
})

describe('checkpoints with no service: peers only', () => {
  const clock = { t: 10_000 }
  /** The owner device signs finality itself (docs/FINALITY.md): no service anywhere. */
  const POLICY = { signers: { holders: ['govern'] }, quietMs: SLACK, intervalMs: 0 } as const

  /** An owner device with no host: it binds a topic, folds `n` writes and makes them final, all on this device. */
  async function hostlessOwner(n: number) {
    const owner = createLogIdentity()
    const { genesis, entries: facts } = buildLogGenesis({ creator: owner, createdAtMs: clock.t, finality: POLICY })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const session = new LogSession({ logId: genesis.logId, genesis, identity: owner, modules: { cas, sandbox: createInProcessSandbox() }, now: () => clock.t })
    expect(session.host).toBeNull()
    await give(session, AUTHORITY_DOMAIN, facts)
    clock.t += 10
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
    // A refusal as a value, so a guard that throws fails this assertion
    expect(await session.bindTopic({ topic: 'counter', module, initialState: { n: 0 } }).catch((e: Error) => e.message)).toMatchObject({ ok: true })
    for (let i = 0; i < n; i++) expect((await session.authorCommand({ topic: 'counter', command: 'inc', input: { i } })).provisionalOutcome?.status).toBe('accepted')
    for (const ms of [0, SLACK + 60]) { clock.t += ms; await session.publishVotes() }
    expect(session.finality().finalThroughMs).not.toBeNull()
    return { owner, genesis, session }
  }
  /** Another device with no host: it took the authority's facts and votes from a peer, and no domain history. */
  async function hostlessPeer(genesis: DomainLogGenesis, identity: LogPrincipalIdentity, from: LogSession, cas = new ContentAddressedStore({ store: new MemoryBytesStore() })) {
    const session = new LogSession({ logId: genesis.logId, genesis, identity, modules: { cas, sandbox: createInProcessSandbox() }, now: () => clock.t })
    expect((await give(session, AUTHORITY_DOMAIN, from.heldEntries(AUTHORITY_DOMAIN)!)).rejected).toBe(0)
    expect((await session.ingestPeerVotes(AUTHORITY_DOMAIN, from.peerVotes(AUTHORITY_DOMAIN, from.peerVoteItems(AUTHORITY_DOMAIN).map(item => item.id)))).rejected).toBe(0)
    expect(session.heldEntries('/') ?? []).toHaveLength(0)
    return session
  }

  it('binds a topic and installs a checkpoint a peer handed it, with no host; an untrusted or altered one is still refused', async () => {
    const { owner, genesis, session: a } = await hostlessOwner(3)
    expect(a.getEngine().getTopicState('counter')).toEqual({ n: 3, last: { i: 2 } })
    const bundle = (await a.exportCheckpoint('/'))!
    expect(bundle).not.toBeNull()
    const authority = a.heldEntries(AUTHORITY_DOMAIN)!
    const sign = (signer: LogPrincipalIdentity) => saidBy(signer, bundle.base)
    const bytes = encodeCheckpointBundle(bundle)

    // Refused with no host as with one: a root by a key that signs none for the log,
    // and a state that does not hash to the signed one
    const refusing = await hostlessPeer(genesis, owner, a)
    const altered = encodeCheckpointBundle(await lyingAbout(bundle, 'counter', { n: 4 }))
    expect(await refusing.installCheckpoints([{ checkpoint: await sign(createLogIdentity()), bundle: bytes }, { checkpoint: await sign(owner), bundle: altered }])).toMatchObject({
      installed: [], refused: [{ domain: '/', reason: expect.stringMatching(/^PATH_VOTE/u) as string }, { domain: '/', reason: 'CHECKPOINT_STATE_INVALID' }],
    })
    expect(refusing.checkpointBaseOf('/')).toBeUndefined()

    // Exercise the resume guard independently of the installer's eager eviction.
    // Even if an empty fold is retained, it cannot stand for this checkpoint.
    const retained = await hostlessPeer(genesis, owner, a)
    const install = checkpointInstaller.installCheckpoints
    const spy = vi.spyOn(checkpointInstaller, 'installCheckpoints').mockImplementationOnce((session, candidates, options) =>
      install({ ...session, forgetFolds() {} }, candidates, options))
    try {
      expect(await retained.installCheckpoints([handedOver(retained, await sign(owner), bundle)])).toEqual({ installed: ['/'], refused: [] })
      expect(spy).toHaveBeenCalledOnce()
      expect(stateRootOf(retained.getEngine())).toBe(stateRootOf(a.getEngine()))
    } finally { spy.mockRestore() }

    // The root the owner signed installs: the peer starts from the state, folding none of the history
    const bCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const b = await hostlessPeer(genesis, owner, a, bCas)
    expect(await b.installCheckpoints([handedOver(b, await sign(owner), bundle)])).toEqual({ installed: ['/'], refused: [] })
    expect(b.checkpointBaseOf('/')).toEqual({ throughMs: bundle.base.throughMs, entryCount: 3, withdrawn: 0 })
    expect(b.getEngine().getTopicState('counter')).toEqual({ n: 3, last: { i: 2 } })
    expect(stateRootOf(b.getEngine())).toBe(stateRootOf(a.getEngine()))
    // And binds a topic with no host: a takes the bind fact from b as a peer
    const module = `cas:sha256-${await bCas.put(new TextEncoder().encode(COUNTER.replace('n + 1', 'n + 2')), [], 'public')}`
    expect(await b.bindTopic({ topic: 'counter', module, initialState: { n: 100 } }).catch((e: Error) => e.message)).toMatchObject({ ok: true })
    expect(b.bindings().find(x => x.topics.includes('counter'))?.module).toBe(module)
    const fresh = b.heldEntries(AUTHORITY_DOMAIN)!.filter(f => !authority.some(had => had.said.id === f.said.id))
    expect(fresh).toHaveLength(1)
    expect((await give(a, AUTHORITY_DOMAIN, fresh)).added).toHaveLength(1)
    expect(a.bindings().find(x => x.topics.includes('counter'))?.module).toBe(module)
  }, 120_000)
})

it('accepts progress on the cursor of the votes alone and rejects a double stall', async context => {
  const { host, owner, genesis, now } = await publicPage()
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, now, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  context.onTestFinished(() => app.close())
  await app.caughtUp()
  const pull = host.pullAfter.bind(host)
  const cursors: string[] = []
  let stall = false
  vi.spyOn(host, 'pullAfter').mockImplementation(async (id, domain, cursor, options) => {
    if (domain !== '/') return pull(id, domain, cursor, options)
    cursors.push(options?.votesAfter ?? '')
    if (cursors.length > 3) throw Error('repeated a stalled page')
    return { entries: [], next: cursor, votes: [], nextVotes: 'advanced', keys: [], more: stall || cursors.length === 1 }
  })
  await expect(app.session.syncWithHost()).resolves.toMatchObject({ pulledCount: 0 })
  expect(cursors).toEqual([expect.any(String), 'advanced'])
  stall = true
  await expect(app.session.syncWithHost()).rejects.toThrow('LOG_PAGE_STALLED')
})

it('keeps the topics a template made queryable across its upgrade and authority and domain checkpoints', async context => {
  const { host, owner, writer, genesis, now, settle } = await publicPage()
  const open = async (identity: typeof owner) => {
    const app = await LogApplicationSession.open({
      genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 },
    })
    context.onTestFinished(() => app.close())
    await app.caughtUp()
    return app
  }
  const ownerApp = await open(owner)
  const putJobMod = async (version: string) => {
    const code = `export default {
      reduce(state, tx) {
        const items = Array.isArray(state?.items) ? state.items : []
        if (tx.payload?.id) return { ok: true, state: { items: [...items, tx.payload.id], ver: ${JSON.stringify(version)} } }
        return { ok: false, code: 'UNKNOWN' }
      },
      query(state) { return state ?? { items: [], ver: ${JSON.stringify(version)} } },
    }`
    return 'cas:sha256-' + await ownerApp.cas.put(new TextEncoder().encode(code), [], 'public')
  }

  // 1. Bind `jobs/*` to v1, and let a command make `jobs/tpl-1`.
  const modV1 = await putJobMod('1.0.0')
  expect((await ownerApp.session.bindTopic({
    topic: 'jobs/*', module: modV1, config: { instanceCommands: ['spawn'] },
  })).ok).toBe(true)
  await settle(ownerApp)
  const op = await ownerApp.submit({
    updates: [{ topic: 'jobs/tpl-1', command: 'spawn', input: { id: 'tpl-1' } }],
  })
  await settle(ownerApp)
  expect((await op.finalized()).outcome).toBe('accepted')

  // 2. Checkpoint `app` while `jobs/tpl-1` is on v1.
  expect(await ownerApp.publishCheckpoint('/')).not.toBeNull()

  // 3. Upgrade `jobs/*` to v2 and checkpoint `authority` (dropping v1 from authority checkpoint).
  const modV2 = await putJobMod('2.0.0')
  expect((await ownerApp.session.bindTopic({
    topic: 'jobs/*', module: modV2, config: { instanceCommands: ['spawn'] },
  })).ok).toBe(true)
  await settle(ownerApp)
  expect(await ownerApp.publishCheckpoint(AUTHORITY_DOMAIN)).not.toBeNull()

  // 4. Cold-boot a new reader from both checkpoints; both session.query and branch.query on `jobs/tpl-1`
  // must succeed (rebound from v1 -> v2 with `jobs/*`) and match ownerApp's stateRoot.
  const cold = await open(writer)
  expect(cold.session.checkpointBaseOf('/')).toBeDefined()
  expect(await cold.query('jobs/tpl-1', null)).toEqual({ items: ['tpl-1'], ver: '1.0.0' })
  const branch = await cold.branch({ persist: 'cold-upg' })
  context.onTestFinished(() => branch.close())
  expect(await branch.query('jobs/tpl-1', null)).toEqual({ items: ['tpl-1'], ver: '1.0.0' })
  const branchWrite = await branch.submit({
    updates: [{ topic: 'jobs/tpl-1', command: 'spawn', input: { id: 'child-write' } }],
  })
  expect(branchWrite.accepted, JSON.stringify(branchWrite.outcomes)).toBe(true)
  expect(await branch.query('jobs/tpl-1', null)).toEqual({ items: ['tpl-1', 'child-write'], ver: '2.0.0' })
  expect(cold.session.captureSnapshot().domains.get('/')?.stateRoot).toBe(ownerApp.session.captureSnapshot().domains.get('/')?.stateRoot)
}, 30_000)
