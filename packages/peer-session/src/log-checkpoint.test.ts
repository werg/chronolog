import { hexToBytes, perfCounters, principalIdHexSync, resetPerfCounters } from '@chronolog/canonical'
import { authorHeadKey } from '@chronolog/kernel'
import { clearMLDSA65Memo } from '@chronolog/protocol/primitives'
import { decodeStateNode, QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, decodeCasNode, hashCasNode, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { lyingAbout, rowsIn } from './checkpoint-state-fixture.js'
import { stateRootOf } from './domain-tree.js'
import * as checkpointInstaller from './log-session-checkpoints.js'
import { LogApplicationSession } from './log-application.js'
import { notaryPolicy, type AnchorStatement } from './log-anchors.js'
import { AUTHORITY_DOMAIN, deviceSubjectOf } from './datalog-authority.js'
import { signCheckpointClaim } from './log-signatures.js'
import {
  LogService, LogSession, admitPrincipal, buildLogGenesis, createLog, createLogIdentity, encodeCheckpointBundle, groupEpoch, generateEpochKey, publishCheckpointClaim, publishExportedView,
  type DomainLogGenesis, type LogPrincipalIdentity,
} from './log-session.js'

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
  const host = new LogService({ identity, store: new MemoryBytesStore(), now, autoAnchor: false })
  const settlement = notaryPolicy(identity.publicKeyHex, { slackMs: SLACK, intervalMs: 0 })
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (const app of apps) await app.caughtUp()
    await host.anchor()
    clock.offsetMs += SLACK + 1
    await host.anchor()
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
    domains: [
      { domain: 'app', isDefaultDomain: true, topics: ['counter', 'tasks'] },
      ...(options.extraDomains ?? []).map(domain => ({ domain, isDefaultDomain: false, topics: [domain] })),
    ],
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
  for (const domain of options.extraDomains ?? []) {
    expect((await setup.bindTopic({ domain, topic: domain, module, initialState: { n: 0 } })).ok).toBe(true)
  }
  if (options.sql === true) {
    const imports = await seedStandardModules(cas)
    expect((await setup.bindTopic({ domain: 'app', topic: 'tasks', module: imports['chronolog/sql']!, imports })).ok).toBe(true)
  }
  return { host, owner, writer, genesis, now, settle }
}

const verifies = () => perfCounters()['mldsa65.verify'] ?? 0
const reduces = () => perfCounters()['vm.reduce'] ?? 0

/** The content that a state's parts lead to, where all of them come along. */
const contentOf = (bundle: { readonly first: readonly Uint8Array[] }): readonly string[] => bundle.first.flatMap(encoded => decodeStateNode(decodeCasNode(encoded))!.content).sort()

describe('checkpoints: a reader starts from the newest trusted checkpoint, not from the genesis', () => {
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
    expect((await app.session.bindTopic({ domain: 'app', topic: 'tasks', module, initialState })).ok).toBe(true)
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
        const local = scratch ? await cold.branch({ domain: 'app', scratchpad: true, follow: false }) : cold
        const run = await local.simulate({ updates: [{ topic: 'tasks', command: 'sum', input: {} }] })
        expect(run.states.tasks, JSON.stringify(run.outcomes)).toEqual({ sum: 378 })
        // Read again: everything is held (in the overlay for a scratchpad), nothing is asked for
        const warm = await local.simulate({ updates: [{ topic: 'tasks', command: 'sum', input: {} }] })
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

  it('keeps reading ahead across multi-megabyte 64-ary trees even when sibling topics hold thousands of leaves', async context => {
    const { host, owner, writer, genesis, now } = await publicPage()
    const open = async (identity: typeof owner) => {
      const session = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
      context.onTestFinished(() => session.close())
      await session.caughtUp()
      return session
    }
    const app = await open(owner)
    // Simulate a large unrelated VFS topic (>5000 leaf hashes) plus a 64-ary process RAM tree
    // spanning 8 interior buckets (512 leaves > old 16-window cap of 384 nodes and >4096 leaf BFS cap).
    const vfsLeaves = await Promise.all(Array.from({ length: 5000 }, (_, i) => app.cas.put(new TextEncoder().encode(`vfs-${i}`), [], 'public')))
    const vfsBuckets = await Promise.all(Array.from({ length: 80 }, (_, b) =>
      app.cas.put(new Uint8Array([b]), vfsLeaves.slice(b * 64, (b + 1) * 64), 'public')))
    const vfsRoot = await app.cas.put(new Uint8Array([0]), vfsBuckets, 'public')

    const ramLeaves = await Promise.all(Array.from({ length: 512 }, (_, i) => app.cas.put(new Uint8Array(64).fill(i & 0xff), [], 'public')))
    const ramBuckets = await Promise.all(Array.from({ length: 8 }, (_, b) =>
      app.cas.put(new Uint8Array([b]), ramLeaves.slice(b * 64, (b + 1) * 64), 'public')))
    const ramRoot = await app.cas.put(new Uint8Array([1]), ramBuckets, 'public')

    const code = `import { get } from 'chronolog:cas';
      export default {
        reduce(state) {
          const buckets = JSON.parse(get(state.ramRoot)).links
          let total = 0
          for (const bucket of buckets) {
            const pages = JSON.parse(get('cas:sha256-' + bucket)).links
            for (const page of pages) total += parseInt(JSON.parse(get('cas:sha256-' + page)).bytesHex.slice(0, 2), 16)
          }
          return { ok: true, state: { total } }
        },
        query(state) { return state }
      }`
    const module = 'cas:sha256-' + await app.cas.put(new TextEncoder().encode(code), [], 'public')
    expect((await app.session.bindTopic({ domain: 'app', topic: 'aaa-vfs', module, initialState: { root: 'cas:sha256-' + vfsRoot } })).ok).toBe(true)
    expect((await app.session.bindTopic({ domain: 'app', topic: 'zzz-proc', module, initialState: { ramRoot: 'cas:sha256-' + ramRoot } })).ok).toBe(true)
    await app.caughtUp()

    const cold = await open(writer)
    // Pre-seed the VFS tree + process interior nodes (mirroring a peer whose idle prefetch loaded headers)
    await cold.session.fetchContent([vfsRoot, ...vfsBuckets], undefined, { links: false })
    await cold.session.fetchContent([ramRoot, ...ramBuckets], undefined, { links: false })
    const get = host.getContent.bind(host)
    const batches: number[] = []
    const spy = vi.spyOn(host, 'getContent').mockImplementation(async (id, hashes, options) => {
      batches.push(hashes.length)
      return get(id, hashes, options)
    })
    try {
      const run = await cold.simulate({ updates: [{ topic: 'zzz-proc', command: 'scan', input: {} }] })
      expect(run.outcomes[0]?.outcome).toBe('accepted')
      // All 8 buckets (512 leaves) must be fetched in parallel multi-node read-ahead batches, never 1-by-1!
      const singletons = batches.filter(n => n === 1).length
      expect(singletons).toBe(0)
      expect(batches.length).toBeLessThanOrEqual(24)
    } finally { spy.mockRestore() }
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
    expect((await app.session.bindTopic({ domain: 'app', topic: 'tasks', module, initialState })).ok).toBe(true)
    await app.caughtUp()
    { const op = await app.write('counter', 'inc', {}); await settle(app); await op.finalized() }
    const bundle = (await app.session.exportCheckpoint('app'))!
    // Only the programs come along: none of the state's content
    const along = bundle.programs.map(hashCasNode)
    expect(along).toContain(module.slice('cas:sha256-'.length))
    expect(along.filter(hash => [index, ...pages, ...blobs].includes(hash))).toEqual([])
    expect(contentOf(bundle)).toEqual([...blobs, index].sort())
    await app.publishCheckpoint('app')
    const cold = await open(writer)
    expect(cold.session.checkpointBaseOf('app')).toBeDefined()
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
    await publisher.publishCheckpoint('app')
    // A cold device restored the binding hash but did not preload its program.
    const { DomainFoldEngine } = await import('@chronolog/kernel')
    const registration = vi.spyOn(DomainFoldEngine.prototype, 'registerProgram').mockImplementation(() => {})
    try {
      const reader = await open(writer)
      expect(reader.session.checkpointBaseOf('app')).toBeDefined()
      registration.mockRestore()
      // Its bindings were never brought to the log's, as after a restore
      reader.session.getEngine('app').broughtTo = undefined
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
      domain: 'app', topic: 'tasks', module: 'cas:sha256-' + module,
      imports: { answer: 'cas:sha256-' + dependency }, config: { root: 'cas:sha256-' + configRoot },
    })).ok).toBe(true)
    await publisher.caughtUp()
    { const op = await publisher.write('tasks', 'read-answer', {}); await settle(publisher); await op.finalized() }
    const bundle = (await publisher.session.exportCheckpoint('app'))!
    expect(bundle.programs.map(hashCasNode)).toEqual(expect.arrayContaining(workingSet))
    await publisher.publishCheckpoint('app')

    const content = vi.spyOn(host, 'getContent')
    const store = new MemoryBytesStore()
    try {
      const cold = await open(writer, store)
      expect(cold.session.checkpointBaseOf('app')).toBeDefined()
      expect(await cold.query('tasks', null)).toBe(42)
      await cold.close()
      const reopened = await open(writer, store)
      expect(await reopened.query('tasks', null)).toBe(42)
      // Nothing of the programs was asked of the service: they came along, checked by hash
      const asked = content.mock.calls.flatMap(([, hashes]) => hashes)
      expect(asked.filter(hash => workingSet.includes(hash))).toEqual([])
    } finally { content.mockRestore() }

    // The same claim over a bundle with one of them altered: the reader starts from it all the same, and asks for that one
    const { encodeCheckpointBundle } = await import('./log-session.js')
    const corrupt = await publisher.content.put(encodeCheckpointBundle({
      ...bundle, programs: bundle.programs.map(encoded => (hashCasNode(encoded) === module ? new Uint8Array([0]) : encoded)),
    }), { visibility: 'public' })
    const corruptRoot = (corrupt as { hash: string }).hash
    await publisher.session.publishContent([corruptRoot])
    const boot = host.boot.bind(host)
    const spy = vi.spyOn(host, 'boot').mockImplementation(async request => {
      const response = await boot(request)
      const cp = response.bestCheckpoints['app']
      return cp ? { ...response, bestCheckpoints: { ...response.bestCheckpoints, app: { ...cp, bundle: { roots: [corruptRoot], refs: [corrupt] } } } } : response
    })
    try {
      const other = await open(writer)
      expect(other.session.checkpointBaseOf('app')).toBeDefined()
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
    expect((await app.session.bindTopic({ domain: 'app', topic: 'tasks', module, initialState: {n:0} })).ok).toBe(true)
    await app.caughtUp()
    { const op = await app.write('tasks', 'inc', {}); await settle(app); await op.finalized() }
    await app.caughtUp()
    expect(await app.query('tasks', null)).toMatchObject({ last: 'cas:sha256-' + root })
    const bundle = await app.session.exportCheckpoint('app')
    expect(contentOf(bundle!)).toContain(root)
    expect((await host.getContent(genesis.logId, [root])).absent).toHaveLength(1)
    const put = host.putContent.bind(host)
    vi.spyOn(host, 'putContent').mockImplementationOnce(async request => {
      if (request.body.nodes.some(node => node.hash === root)) throw Error('upload interrupted')
      return put(request)
    })
    await expect(app.publishCheckpoint('app')).rejects.toThrow('upload interrupted')
    expect(await host.getLatestCheckpoint(genesis.logId, 'app')).toBeNull()
    await app.publishCheckpoint('app')
    expect((await host.getContent(genesis.logId, [root])).absent).toEqual([])
  })

  it('installs a signed checkpoint claim and refuses an altered one', async context => {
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
    await app.publishCheckpoint('app')
    const boot = await host.boot({ logId: genesis.logId })
    const cp = boot.bestCheckpoints.app!
    const reader = await open()
    expect(reader.session.checkpointBaseOf('app')?.throughMs).toBe(cp.throughMs)
    // A fact under the checkpoint is not held here: no badge (the checkpoint's attestation is the topic's)
    expect(reader.attestation({ factId: written.id })).toBeNull()
    vi.spyOn(host,'boot').mockResolvedValueOnce({...boot,bestCheckpoints:{app:{...cp,claim:{...cp.claim,throughMs:cp.throughMs+1}}}})
    const refused = await open()
    expect(refused.checkpointNotes.get('app')).toBe('CHECKPOINT_CLAIM_INVALID')
    expect(refused.session.checkpointBaseOf('app')).toBeUndefined()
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
    // The answer lost the entries of 'a', which has an exported view, and of 'b'
    await publishExportedView(host, genesis.logId, owner, { domain: 'a', viewName: 'items', entries: [] }, { nowMs: now })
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

  it('hydrates checkpoint parts six at a time and installs them in claim order despite a slow first part', async context => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    context.onTestFinished(() => app.close())
    await app.write('counter', 'inc', { i: 1 })
    await settle(app)
    const bundle = (await app.session.exportCheckpoint('app'))!
    const { encodeCheckpointBundle } = await import('./log-session.js')
    const bytes = encodeCheckpointBundle(bundle)
    const size = Math.ceil(bytes.length / 7)
    const refs = []
    for (let at = 0; at < bytes.length; at += size) refs.push(await app.content.put(bytes.subarray(at, at + size), { visibility: 'public' }))
    const roots = refs.map(ref => 'hash' in ref ? ref.hash : ref.id)
    await app.session.publishState('app', bundle.header.state!.hash)
    await publishCheckpointClaim(host, genesis.logId, { ...bundle.header, state: bundle.header.state?.hash ?? null, stateRoot: bundle.stateRoot, signer: owner, bundle: { roots, refs } })
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    context.onTestFinished(() => reader.close())
    const get = reader.content.get.bind(reader.content)
    let active = 0, peak = 0, started = 0
    const finished: number[] = []
    vi.spyOn(reader.content, 'get').mockImplementation(async (...args) => {
      const index = started++
      peak = Math.max(peak, ++active)
      if (index === 0) await new Promise(resolve => setTimeout(resolve, 0))
      const part = await get(...args)
      active--
      finished.push(index)
      return part
    })
    await reader.caughtUp()
    expect(peak).toBe(6)
    expect(finished[0]).not.toBe(0)
    expect([...reader.checkpointNotes]).toEqual([])
    expect(reader.session.checkpointBaseOf('app')).toBeDefined()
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
    const latest = await host.getLatestCheckpoint(genesis.logId, 'app')
    expect(latest?.bundle?.roots.length).toBeGreaterThan(0)
    // The entries authored after the checkpoint's cut
    let tail = 0
    for (let cursor = '';;) {
      const page = await host.pullAfter(genesis.logId, 'app', cursor)
      tail += page.entries.filter(e => e.authorTime > latest!.throughMs).length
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
    expect(reader.session.checkpointBaseOf('app')).toBeDefined()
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
    const bundle = (await host.getLatestCheckpoint(genesis.logId, 'app'))!.bundle!.refs[0]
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
    expect(device.session.heldForCheckpoint('app')).toBe(true)
    expect(device.session.checkpointBaseOf('app')).toBeUndefined()
    expect(device.session.holdsFacts('app')).toBe(false)
    // The log is current: the device writes, and the service takes the write
    const op = await device.write('counter', 'inc', { mine: true })
    await device.sync()
    const served = await host.pullAfter(genesis.logId, 'app', '', { limit: 1000 })
    expect(served.entries.some(entry => entry.factId === op.id)).toBe(true)
    // Syncing again while the bundle is read asks for no new boot answer and starts no second read
    const readsBefore = reads
    const boots = vi.spyOn(host, 'boot')
    await device.sync()
    expect(boots).not.toHaveBeenCalled()
    boots.mockRestore()
    expect(reads).toBe(readsBefore)
    release()
    await device.caughtUp()
    expect([...device.checkpointNotes]).toEqual([])
    expect(device.session.heldForCheckpoint('app')).toBe(false)
    expect(device.session.checkpointBaseOf('app')).toBeDefined()
    expect((await device.query<{ n: number }>('counter', null)).n).toBe(46)
    // From the checkpoint, not the genesis: one read, and the fold is the tail's
    expect(perfCounters()['session.checkpoint.read']).toBe(1)
    expect(perfCounters()['session.checkpoint.replayFromGenesis'] ?? 0).toBe(0)
    expect(reduces()).toBeLessThan(15)
  }, 120_000)

  it('follows new facts after starting from a checkpoint, and keeps following across reopen', async () => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 20 } })
    for (let i = 0; i < 45; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    const store = new MemoryBytesStore()
    const id = createLogIdentity()
    const reader = await LogApplicationSession.open({ genesis, identity: id, host, store, syncIntervalMs: 0, now })
    await reader.caughtUp()
    expect([...reader.checkpointNotes]).toEqual([])
    expect(reader.session.checkpointBaseOf('app')).toBeDefined()
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(45)
    for (let i = 0; i < 7; i++) await app.write('counter', 'inc', { more: i })
    await app.caughtUp()
    await reader.caughtUp()
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(52)
    await reader.close()
    const reopened = await LogApplicationSession.open({ genesis, identity: id, host, store, syncIntervalMs: 0, now })
    expect((await reopened.query<{ n: number }>('counter', null)).n).toBe(52)
    await app.write('counter', 'inc', { last: true })
    await app.caughtUp()
    await reopened.caughtUp()
    expect((await reopened.query<{ n: number }>('counter', null)).n).toBe(53)
    await reopened.close()
    await app.close()
  }, 120_000)

  it('a role ends between two entries: a device that was there all along and one that starts after it fold the same', async () => {
    const { host, now, settlement, settle, clock } = anchoringService()
    const owner = createLogIdentity(), member = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, finality: settlement, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['who'] }] })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: member.publicKeyHex, role: 'writer' })
    const open = (identity: LogPrincipalIdentity, checkpoints?: { readonly publishEvery?: number, readonly trust?: 'none' }) =>
      LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, ...(checkpoints !== undefined ? { checkpoints } : {}) })
    const there = await open(owner, { publishEvery: 5 })
    const program = 'export default { reduce(state, tx, ctx) { return { ok: true, state: [...(state ?? []), ctx.can("administrator", tx.author)] } }, query(state) { return state } }'
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
    await setup.bootFromHost()
    expect((await setup.bindTopic({ domain: 'app', topic: 'who', module: `cas:sha256-${await cas.put(new TextEncoder().encode(program), [], 'public')}`, initialState: [] })).ok).toBe(true)
    const endsAtMs = now() + 3_600_000
    expect((await setup.submitAuthority([{ relation: 'grant', subject: deviceSubjectOf(member.publicKeyHex), role: 'admin', target: 'page', untilMs: endsAtMs }])).ok).toBe(true)
    const writer = await open(member)
    for (let i = 0; i < 6; i++) await writer.write('who', 'ask', { i })
    await settle(writer, there)
    clock.offsetMs += 3_600_001
    await writer.write('who', 'ask', { i: 6 })
    // Starts at the checkpoint, so the entry after the end is the first it folds
    const later = await open(createLogIdentity())
    const replaying = await open(createLogIdentity(), { trust: 'none' })
    await settle(writer, there, later, replaying)
    expect(later.session.checkpointBaseOf('app')?.entryCount).toBe(6)
    expect(replaying.session.checkpointBaseOf('app')).toBeUndefined()
    const states = await Promise.all([there, writer, later, replaying].map(app => app.query('who', {})))
    const expected = [true, true, true, true, true, true, false]
    expect(states).toEqual([expected, expected, expected, expected])
    expect(new Set([there, writer, later, replaying].map(app => stateRootOf(app.session.getEngine('app')))).size).toBe(1)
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
    const trusting = await LogApplicationSession.open({ genesis, identity: id, host, store, syncIntervalMs: 0, now })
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
      try { return { evidence: view.evidenceForDomain('app')!, missing: view.evidenceForDomain('nope'), authority: view.evidenceForDomain('authority'), revision: view.revision.evidence } } finally { view.release() }
    }
    const base = trusting.session.checkpointBaseOf('app')!
    expect(base).toBeDefined()
    const read = await evidenceOf(trusting)
    expect(read.missing).toBeUndefined()
    expect(read.authority).toBeUndefined()
    expect(read.evidence).toEqual({
      domain: 'app',
      ordering: { state: 'final', finalThroughMs: trusting.session.finality('app').finalThroughMs, final: 48, provisional: 0, refused: 0 },
      computation: { kind: 'checkpoint-trusted', throughMs: base.throughMs, stateRoot: (await host.getLatestCheckpoint(genesis.logId, 'app'))!.stateRoot, entryCount: 45 },
      availability: { kind: 'checkpoint', throughMs: base.throughMs },
    })
    expect(read.evidence.ordering.final).toBe(trusting.session.finality('app').finalCount)
    expect(base.entryCount).toBe(45)
    expect(replaying.session.checkpointBaseOf('app')).toBeUndefined()
    for (const executing of [replaying, app]) {
      const { evidence } = await evidenceOf(executing)
      expect(evidence.computation).toEqual({ kind: 'local-replay' })
      expect(evidence.availability).toEqual({ kind: 'history-complete' })
      expect(evidence.ordering).toEqual({ ...read.evidence.ordering, finalThroughMs: executing.session.finality('app').finalThroughMs })
      expect(evidence.ordering.final).toBe(executing.session.finality('app').finalCount)
    }
    await trusting.close()
    // Reopened from its store: the same evidence, warm
    const reopened = await LogApplicationSession.open({ genesis, identity: id, host, store, syncIntervalMs: 0, now })
    expect((await evidenceOf(reopened)).evidence).toEqual(read.evidence)
    await reopened.close()
    await replaying.close()
    await app.close()
  }, 120_000)

  it('a reader starting from a checkpoint reads each signer\'s statements from the head the checkpoint names: none before it is fetched, and it decides as a replica of the whole history, across reopen', async () => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 20 } })
    // Each settle has the service sign two statements: the history's chain grows with the page's age
    for (let round = 0; round < 6; round++) {
      for (let i = 0; i < 8; i++) await app.write('counter', 'inc', { round, i })
      await settle(app)
    }
    await settle(app)
    const latest = (await host.getLatestCheckpoint(genesis.logId, 'app'))!
    // Every statement the readers below are handed, as they are handed it
    const handed: AnchorStatement[] = []
    const watched = new Proxy(host, { get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (typeof value !== 'function') return value
      if (key === 'pullAfter') return async (...args: Parameters<LogService['pullAfter']>) => { const r = await target.pullAfter(...args); handed.push(...r.anchors.filter(a => a.domain === 'app')); return r }
      if (key === 'boot') return async (...args: Parameters<LogService['boot']>) => { const r = await target.boot(...args); handed.push(...(r.anchors.app ?? [])); return r }
      return (value as (...a: unknown[]) => unknown).bind(target)
    } })
    const store = new MemoryBytesStore()
    const id = createLogIdentity()
    resetPerfCounters()
    const reader = await LogApplicationSession.open({ genesis, identity: id, host: watched, store, syncIntervalMs: 0, now })
    await reader.caughtUp()
    const base = reader.session.checkpointBaseOf('app')!
    expect(base.throughMs).toBe(latest.throughMs)
    const heads = reader.session.checkpointAnchorHeads('app')
    const [head] = heads
    expect(heads).toHaveLength(1)
    // The service's chain, signed through the history, and where the checkpoint has it start
    const chain = (await host.anchorsAfter(genesis.logId, 'app', '', { limit: 1000 })).anchors
    expect(head!.seq).toBeGreaterThanOrEqual(4)
    expect(chain.filter(a => a.seq <= head!.seq).every(a => a.atMs <= base.throughMs)).toBe(true)
    // None of the statements before the head was fetched: those after the cut and the head itself
    expect(handed.length).toBeGreaterThan(0)
    expect(handed.every(a => a.seq >= head!.seq)).toBe(true)
    expect(reader.session.anchorStatements('app').map(a => a.seq).sort((a, b) => a - b)).toEqual(chain.filter(a => a.seq >= head!.seq).map(a => a.seq).sort((a, b) => a - b))
    // The tail bound: the verifier is fed the head and the statements dated past the cut, no more
    expect(perfCounters()['finality.verifierCalls'] ?? 0).toBeLessThanOrEqual(chain.filter(a => a.seq >= head!.seq).length + (await host.anchorsAfter(genesis.logId, AUTHORITY_DOMAIN, '', { limit: 1000 })).anchors.length + 4)

    // A replica of the whole history (no checkpoint) links the chain from its first statement and decides alike
    const whole = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { trust: 'none' } })
    await whole.caughtUp()
    expect(whole.session.checkpointBaseOf('app')).toBeUndefined()
    expect(Math.min(...whole.session.anchorStatements('app').map(a => a.seq))).toBe(0)
    const agree = async (decidedPastCut: boolean) => {
      const [r, w] = [reader.session.finality('app'), whole.session.finality('app')]
      expect(r.finalThroughMs).toBe(w.finalThroughMs)
      expect(r.finalCount).toBe(w.finalCount)
      const decided = whole.session.finalityRecord('app').decisions
      const mine = reader.session.finalityRecord('app').decisions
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

    // Reopened from its own store: its chain still starts at the head, and goes on from there
    handed.length = 0
    const reopened = await LogApplicationSession.open({ genesis, identity: id, host: watched, store, syncIntervalMs: 0, now })
    await reopened.caughtUp()
    expect(Math.min(...reopened.session.anchorStatements('app').map(a => a.seq))).toBe(head!.seq)
    for (let i = 0; i < 3; i++) await app.write('counter', 'inc', { reopened: i })
    await settle(app, reopened, whole)
    expect(handed.every(a => a.seq >= head!.seq)).toBe(true)
    expect(reopened.session.finality('app').finalThroughMs).toBe(whole.session.finality('app').finalThroughMs)
    expect(reopened.session.finality('app').finalCount).toBe(56)
    expect(whole.session.finality('app').finalCount).toBe(56)
    await reopened.close()
    await whole.close()
    await app.close()
  }, 300_000)

  it('opening costs the same however long the page was written to: a checkpoint is renewed for the statements of a quiet domain too, cold and warm', async context => {
    const notary = createLogIdentity(), owner = createLogIdentity(), clock = { t: 1_000_000 }, now = () => clock.t, intervalMs = 5_000, slackMs = 10_000
    const host = new LogService({ identity: notary, store: new MemoryBytesStore(), now, autoAnchor: false })
    const genesis = await createLog(host, { creator: owner, createdAtMs: clock.t, finality: notaryPolicy(notary.publicKeyHex, { slackMs, intervalMs }), domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 32, minIntervalMs: 60_000 } })
    context.onTestFinished(() => app.close())
    let writes = 0
    // As a host with an alarm of its own, and an owner's device that hears of each statement
    const until = async (end: number) => {
      for (let at = await host.nextAnchorAt(genesis.logId); at !== null && at <= end; at = await host.nextAnchorAt(genesis.logId)) { clock.t = at; await host.anchor(genesis.logId); await app.caughtUp() }
      if (end < Number.MAX_SAFE_INTEGER) clock.t = end
    }
    const busy = async (intervals: number) => {
      for (let i = 0; i < 2 * intervals; i++) { await until(clock.t + intervalMs / 2); await app.write('counter', 'inc', { i }); writes++; await app.caughtUp(); await host.anchor(genesis.logId) }
      await until(Number.MAX_SAFE_INTEGER)
      clock.t += 60_000
      await app.caughtUp()
      // The app's domain up to the last write; the authority's is whatever the device renewed by itself
      await app.publishCheckpoint('app')
      expect(app.checkpointedCount('app')).toBe(writes)
    }
    const checked = () => perfCounters()['mldsa65.verify:chronolog/anchor/v2'] ?? 0
    const visit = async () => {
      const store = new MemoryBytesStore(), identity = createLogIdentity(), cost: number[] = []
      for (const _ of ['cold', 'warm']) {
        clearMLDSA65Memo()
        resetPerfCounters()
        const reader = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0, now })
        await reader.caughtUp()
        expect((await reader.query<{ n: number }>('counter', null)).n).toBe(writes)
        expect(reader.session.finality('app').finalCount).toBe(writes)
        cost.push(checked(), perfCounters()['finality.verifierCalls'] ?? 0, perfCounters()['cbor.encode'] ?? 0, perfCounters()['cbor.decode'] ?? 0)
        await reader.close()
      }
      return cost
    }
    for (const intervals of [20, 200]) {
      await busy(intervals)
      const cost = await visit(), [coldChecked, coldCalls, coldEncodes, coldDecodes, warmChecked, warmCalls, warmEncodes, warmDecodes] = cost
      const at = `after ${intervals} intervals: ${cost.join()}`
      expect(coldChecked, at).toBeLessThanOrEqual(24)
      expect(coldCalls, at).toBeLessThanOrEqual(40)
      expect(warmChecked, at).toBe(0)
      expect(warmCalls, at).toBeLessThanOrEqual(40)
      expect(Math.max(coldEncodes!, warmEncodes!), at).toBeLessThanOrEqual(240)
      expect(Math.max(coldDecodes!, warmDecodes!), at).toBeLessThanOrEqual(48)
    }
    // The authority domain, where nothing was written, was signed at most once per interval
    const quiet = (await host.anchorsAfter(genesis.logId, AUTHORITY_DOMAIN, '', { limit: 1000 })).anchors
    expect(quiet.every((a, i) => i === 0 || a.atMs - quiet[i - 1]!.atMs >= intervalMs)).toBe(true)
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
    const first = (await host.getLatestCheckpoint(genesis.logId, 'app'))!
    // The member's writes and then its removal, all past the domain's checkpoint
    for (let i = 0; i < 3; i++) await member.write('counter', 'inc', { member: i })
    await settle(app, member)
    await app.removeDevice(writer.publicKeyHex)
    await settle(app)
    // Others write on: the quiet authority's statements pile up until its checkpoint is owed
    let renewed = false
    for (let round = 0; round < 40 && !renewed; round++) {
      await app.write('counter', 'inc', { round })
      await settle(app)
      const authority = await host.getLatestCheckpoint(genesis.logId, AUTHORITY_DOMAIN)
      renewed = authority !== null && (await host.getLatestCheckpoint(genesis.logId, 'app'))!.throughMs > first.throughMs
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
    const [cp] = await app.publishCheckpoint('app')
    const store = new MemoryBytesStore()
    const id = createLogIdentity()
    const open = async () => {
      const reader = await LogApplicationSession.open({ genesis, identity: id, host, store, syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
      context.onTestFinished(() => reader.close())
      await reader.caughtUp()
      return reader
    }
    const first = await open()
    expect(first.session.checkpointBaseOf('app')?.throughMs).toBe(cp!.throughMs)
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
    expect(reader.session.checkpointBaseOf('app')).toEqual({ throughMs: cp!.throughMs, entryCount: 5, withdrawn: 0 })
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(48)
    // The same checkpoint again changes no base: it is refused, and the live fold stays as it was
    const parts = await Promise.all(cp!.bundle!.refs.map(async ref => (await reader.content.get(ref as never))!))
    const bundle = new Uint8Array(parts.reduce((n, p) => n + p.byteLength, 0))
    parts.reduce((at, p) => { bundle.set(p, at); return at + p.byteLength }, 0)
    expect(await reader.session.installCheckpoints([{ checkpoint: cp!, bundle }])).toEqual({ installed: [], refused: [{ domain: 'app', reason: 'CHECKPOINT_DOMAIN_NOT_EMPTY' }] })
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
    const [cp] = await writer.publishCheckpoint('app')
    expect(cp).toBeDefined()
    const reader = await open(createLogIdentity())
    expect(reader.session.checkpointBaseOf('app')).toBeDefined()
    // Signed with an author time inside the final prefix: its covering window closed long ago
    const { factId } = await writer.session.authorCommand({ domain: 'app', topic: 'counter', command: 'inc', input: { backdated: true }, authorTimeMs: cp!.throughMs - 1 })
    await settle(writer, reader)
    expect(writer.session.refusalOf(factId)).toMatchObject({ code: 'late' })
    expect(reader.session.factStatus('app', factId)).not.toBe('final')
    expect(reader.session.checkpointBaseOf('app')).toBeDefined()
    expect((await reader.query<{n:number}>('counter',null)).n).toBe(1)
    expect(await reader.query('counter',null)).toEqual(await writer.query('counter',null))
  })

  it('only owners and admins claim checkpoints, a tampered bundle is refused, and a refused checkpoint means replay', async () => {
    const { host, owner, writer, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    for (let i = 0; i < 12; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    const bundle = (await app.session.exportCheckpoint('app'))!
    await expect(publishCheckpointClaim(host, genesis.logId, { ...bundle.header, state: bundle.header.state?.hash ?? null, stateRoot: 'ab'.repeat(32), signer: writer })).rejects.toThrow(/CHECKPOINT_CLAIM_UNAUTHORIZED/u)

    // A claim over a state the bundle does not have: readers refuse it and replay instead
    const { encodeCheckpointBundle } = await import('./log-session.js')
    const bytes = encodeCheckpointBundle(await lyingAbout(bundle, 'counter', { n: 1000 }))
    const ref = await app.content.put(bytes, { visibility: 'public' })
    const root = (ref as { hash: string }).hash
    await app.session.publishContent([root])
    // Signed over the honest root, pointing at the lying bundle
    await app.session.publishState('app', bundle.header.state!.hash)
    await publishCheckpointClaim(host, genesis.logId, { ...bundle.header, state: bundle.header.state?.hash ?? null, stateRoot: bundle.stateRoot, signer: owner, bundle: { roots: [root], refs: [ref] } })
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await reader.caughtUp()
    expect(reader.checkpointNotes.get('app')).toBe('CHECKPOINT_CLAIM_INVALID')
    expect(reader.session.checkpointBaseOf('app')).toBeUndefined()
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(12)
    await reader.close()

    // A reader that trusts no claims replays
    const paranoid = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { trust: 'none' } })
    await paranoid.caughtUp()
    expect(paranoid.session.checkpointBaseOf('app')).toBeUndefined()
    expect((await paranoid.query<{ n: number }>('counter', null)).n).toBe(12)
    await paranoid.close()
    await app.close()
  }, 120_000)

  it('a checkpoint of another format is unreadable: the reader refuses it and replays', async () => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    for (let i = 0; i < 6; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    const bundle = (await app.session.exportCheckpoint('app'))!
    expect([...(await rowsIn(bundle)).authors]).toEqual([[principalIdHexSync(hexToBytes(owner.publicKeyHex)), { opId: app.session.topicLastOp('counter'), authorTimestampMs: expect.any(Number) as number }]])
    // An honest state, honestly claimed, in a format this reader does not read
    const other = { ...bundle.header, format: 'chronolog-checkpoint/v1' } as unknown as typeof bundle.header
    const { checkpointStateRoot, encodeCheckpointBundle } = await import('./log-session.js')
    const ref = await app.content.put(encodeCheckpointBundle({ ...bundle, header: other }), { visibility: 'public' })
    const root = (ref as { hash: string }).hash
    await app.session.publishContent([root])
    await app.session.publishState('app', bundle.header.state!.hash)
    await publishCheckpointClaim(host, genesis.logId, { ...bundle.header, state: bundle.header.state?.hash ?? null, stateRoot: checkpointStateRoot(other), signer: owner, bundle: { roots: [root], refs: [ref] } })
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await reader.caughtUp()
    expect(reader.checkpointNotes.get('app')).toBe('CHECKPOINT_NOT_THIS_LOG')
    expect(reader.session.checkpointBaseOf('app')).toBeUndefined()
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(6)
    expect(reader.session.getEngine('app').foldHeads().authors.get(authorHeadKey(owner.publicKeyHex)!)?.opId).toBe(app.session.topicLastOp('counter'))
    await reader.close()
    await app.close()
  }, 120_000)

  it('a stored base of another format is dropped: the device folds the domain again from the start', async () => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    for (let i = 0; i < 4; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    expect((await app.publishCheckpoint('app')).length).toBe(1)
    for (let i = 0; i < 2; i++) await app.write('counter', 'inc', { after: i })
    await app.caughtUp()

    const store = new MemoryBytesStore()
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store, syncIntervalMs: 0, now })
    await reader.caughtUp()
    expect(reader.session.checkpointBaseOf('app')).toBeDefined()
    await reader.close()
    // A base of another format, under a root of its own
    const { decodeKernelCbor, encodeKernelCbor } = await import('@chronolog/kernel')
    const { checkpointStateRoot } = await import('./log-session.js')
    const { decodeLogWire, encodeLogWire } = await import('./log-wire.js')
    const key = (await store.keys()).find(k => k.endsWith('/cb/app'))!
    const record = decodeKernelCbor((await store.get(key))!) as { stateRoot: string; header: string }
    const base = decodeLogWire(record.header) as { format?: string; state: Record<string, unknown> }
    delete base.format
    delete base.state.authorLastOps
    const header = encodeLogWire(base)
    await store.put(key, encodeKernelCbor({ stateRoot: checkpointStateRoot(header), header }))

    const again = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store, syncIntervalMs: 0, now })
    expect(again.session.checkpointBaseOf('app')).toBeUndefined()
    await again.session.flush()
    expect((await store.keys('ls/')).filter(k => /\/(cb|sc)\/app$/u.test(k))).toEqual([])
    await again.caughtUp()
    expect((await again.query<{ n: number }>('counter', null)).n).toBe(6)
    expect(stateRootOf(again.session.getEngine('app'))).toBe(stateRootOf(app.session.getEngine('app')))
    for (const s of [again, app]) await s.close()
  }, 120_000)

  it('a reader that started from a checkpoint fetches the family facts before it on demand (following, merging)', async () => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, writeTarget: 'family', checkpoints: { publishEvery: 20 } })
    for (let i = 0; i < 45; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await reader.caughtUp()
    expect(reader.session.checkpointBaseOf('app')).toBeDefined()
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
      if (domain !== 'app') return original(id, domain, cursor, options)
      calls.push(options?.anchorsAfter ?? '')
      if (calls.length === 1) return { entries: [], anchors: [], next: cursor, nextAnchors: 'progress', votes: [], nextVotes: '', more: true }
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
    expect(await host.getLatestCheckpoint(genesis.logId, 'app')).not.toBeNull()
    await app.setApprovalScope('every')
    for (let i = 0; i < 12; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await reader.caughtUp()
    expect(reader.session.checkpointBaseOf('app')).toBeUndefined()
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
      domains: [{ domain: 'app', privacy: { content: { group: groupId } }, isDefaultDomain: true, topics: ['counter'] }],
      initialGroups: [groupEpoch(groupId, key)],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 10 } })
    app.session.setGroupKey(groupId, 1, key)
    await app.caughtUp()
    await app.admitMember({ principalHex: member.publicKeyHex, role: 'reader' })
    for (let i = 0; i < 25; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    expect([...app.checkpointNotes]).toEqual([])
    const latest = await host.getLatestCheckpoint(genesis.logId, 'app', app.session.reader('app'))
    expect(latest?.bundle).toBeDefined()

    // A signed-out reader of a private page has no key: it cannot open the bundle (nor the facts)
    const outsider = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await outsider.caughtUp()
    expect(outsider.session.lastBootResponse?.bestCheckpoints.app).toBeUndefined()
    expect(outsider.session.checkpointBaseOf('app')).toBeUndefined()
    await outsider.close()

    // The member gets the key (its first sync publishes its wrap key, the owner's seals the key to it)
    const m = await LogApplicationSession.open({ genesis, identity: member, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await m.caughtUp()
    await settle(app, m)
    resetPerfCounters()
    const m2 = await LogApplicationSession.open({ genesis, identity: member, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await m2.caughtUp()
    expect([...m2.checkpointNotes]).toEqual([])
    expect(m2.session.lastBootResponse?.bestCheckpoints.app?.claim.domain).toBe('app')
    expect(m2.session.checkpointBaseOf('app')).toBeDefined()
    expect((await m2.query<{ n: number }>('counter', null)).n).toBe(25)
    expect(reduces()).toBeLessThan(10)
    for (const s of [m, m2, app]) await s.close()
  }, 120_000)

  it('a private domain: open content that its state names is not sealed again; content the host lost is refused by name', async context => {
    const { host, now, settlement, settle } = anchoringService()
    const owner = createLogIdentity()
    const groupId = 'a1'.repeat(32), key = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner, finality: settlement,
      domains: [{ domain: 'app', privacy: { content: { group: groupId } }, isDefaultDomain: true, topics: ['counter', 'files'] }],
      initialGroups: [groupEpoch(groupId, key)],
    })
    const open = async () => {
      const session = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
      context.onTestFinished(() => session.close())
      session.session.setGroupKey(groupId, 1, key)
      await session.caughtUp()
      return session
    }
    const author = await open()
    const put = (words: string, links: string[] = []) => author.cas.put(new TextEncoder().encode(words), links, 'public')
    const module = `cas:sha256-${await put(COUNTER)}`
    const leaf = await put('a tool\'s bytes'), tool = await put('a tool', [leaf]), second = await put('another')
    const bind = async (topic: string, hashes: readonly string[]) => {
      expect((await author.session.bindTopic({ domain: 'app', topic, module, initialState: { roots: hashes.map(hash => `cas:sha256-${hash}`) } })).ok).toBe(true)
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
    const bundle = (await other.session.exportCheckpoint('app'))!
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
    await expect(third.session.exportCheckpoint('app')).rejects.toThrow(`CONTENT_MISSING:${leaf}`)
  }, 60_000)

  it('a private domain: what its programs wrote lies sealed at the service, and whoever starts from a checkpoint reads it', async context => {
    const { host, now, settlement, settle } = anchoringService()
    const owner = createLogIdentity(), groupId = 'a1'.repeat(32), key = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner, finality: settlement,
      domains: [{ domain: 'app', privacy: { content: { group: groupId } }, isDefaultDomain: true, topics: ['files'] }],
      initialGroups: [groupEpoch(groupId, key)],
    })
    const open = async () => {
      const session = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
      context.onTestFinished(() => session.close())
      session.session.setGroupKey(groupId, 1, key)
      await session.caughtUp()
      return session
    }
    const author = await open()
    // A tree of two levels, of which the state names the top
    const code = `import { get, put } from 'chronolog:cas';
      export default {
        reduce(state, tx) { return { ok: true, state: { files: [...state.files, 'cas:sha256-' + put(tx.payload.repeat(300000))] } } },
        query(state, n) { return n === null ? state : JSON.parse(get(state.files[n])).links.length }
      }`
    const module = `cas:sha256-${await author.cas.put(new TextEncoder().encode(code), [], 'public')}`
    expect((await author.session.bindTopic({ domain: 'app', topic: 'files', module, initialState: { files: [] } })).ok).toBe(true)
    await author.caughtUp()
    await author.write('files', 'add', 'a')
    await author.write('files', 'add', 'b')
    await settle(author)
    const { files } = await author.query<{ files: string[] }>('files', null), hashes = files.map(ref => ref.slice('cas:sha256-'.length))
    const bundle = (await author.session.exportCheckpoint('app'))!
    const top = contentOf(bundle)
    expect(top).toHaveLength(2)
    for (const hash of hashes) expect(top).not.toContain(hash)
    expect(await author.publishCheckpoint('app')).toHaveLength(1)
    // The service has them under other names, and nothing that says which
    expect((await host.getContent(genesis.logId, hashes)).absent).toHaveLength(2)
    const { nodes } = await host.getContent(genesis.logId, top)
    expect(nodes.map(node => node.hash)).toEqual(expect.arrayContaining([...top]))
    for (const node of nodes) expect(new TextDecoder().decode(node.encoded)).not.toContain('aaaaaaaa')

    const reader = await open()
    expect(reader.session.checkpointBaseOf('app')).toBeDefined()
    expect(await reader.query('files', null)).toEqual({ files })
    // Nothing of it is loaded before somebody reads it
    for (const hash of hashes) expect(await reader.cas.get(hash, 'private')).toBeNull()
    expect(await reader.query('files', 1)).toBe(await author.query('files', 1))
    expect(await reader.cas.get(hashes[1]!, 'private')).not.toBeNull()
    expect(await reader.cas.get(hashes[0]!, 'private')).toBeNull()
    // One who came from a checkpoint publishes the next
    await reader.write('files', 'add', 'c')
    await settle(reader)
    expect(await reader.publishCheckpoint('app')).toHaveLength(1)
    const next = await open()
    for (const n of [0, 2]) expect(await next.query('files', n)).toBe(await author.query('files', 0))
  }, 60_000)

  it('a domain with sealed author times and one notary: a reader that started from a checkpoint takes the facts it names settled, and finalizes on as the publisher does; one whose base is from before that recovers from a newer checkpoint, on reopen and while running', async () => {
    let listingTime: number | undefined
    const { host, now, settlement, settle, clock } = anchoringService(() => listingTime ?? Date.now())
    const { createPseudonym } = await import('./log-session-identity.js')
    const { decodeKernelCbor } = await import('@chronolog/kernel')
    const { checkpointStateRoot } = await import('./log-session.js')
    const { decodeLogWire } = await import('./log-wire.js')
    const owner = createLogIdentity()
    const member = createLogIdentity()
    const groupId = 'b2'.repeat(32)
    const key = generateEpochKey()
    const pseudonym = createPseudonym()
    const genesis = await createLog(host, {
      creator: owner,
      finality: settlement,
      domains: [{ domain: 'app', privacy: { content: { group: groupId }, authorTime: 'sealed', author: 'pseudonym' }, isDefaultDomain: true, topics: ['counter'] }],
      initialGroups: [groupEpoch(groupId, key, 1, [pseudonym.publicKey])],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
    setup.setGroupKey(groupId, 1, key, pseudonym.seed)
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    app.session.setGroupKey(groupId, 1, key, pseudonym.seed)
    await app.caughtUp()
    await app.admitMember({ principalHex: member.publicKeyHex, role: 'reader' })
    const m = await LogApplicationSession.open({ genesis, identity: member, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await m.caughtUp()
    await settle(app, m)
    await m.close()
    for (let i = 0; i < 6; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    // A write the notary lists after the cut a checkpoint takes: listed (hidden) 800 ms on; the next
    // statements, listing what comes 900 ms later, close a window past the first write but not past
    // that listing (the blind notary closes its own windows a slack after its listings)
    await app.write('counter', 'inc', { late: true })
    await app.caughtUp()
    // Keep the listings exactly 900 ms apart. A slow admission must not spend
    // the remaining 100 ms of the notary window on wall time.
    listingTime = Date.now()
    clock.offsetMs += 800
    await host.anchor()
    clock.offsetMs += 880
    await app.write('counter', 'inc', { next: true })
    // (and an admission, so the authority domain, which bounds the application domain's cut, has a statement then too)
    await app.admitMember({ principalHex: createLogIdentity().publicKeyHex, role: 'reader' })
    clock.offsetMs += 20 // After both the command and admission author times.
    await app.caughtUp()
    await host.anchor()
    listingTime = undefined
    await app.caughtUp()
    await app.caughtUp()
    const published = app.session.finality('app').finalCount
    expect(published).toBe(7)
    const cutAt = app.session.finality('app').finalThroughMs!
    expect(app.session.anchorStatements('app').some(st => st.atMs > cutAt && st.covers.length > 0 && st.atMs < cutAt + SLACK)).toBe(true)
    expect((await app.publishCheckpoint('app')).length).toBe(1)

    const baseKey = async (store: MemoryBytesStore) => (await store.keys()).find(k => k.endsWith('/cb/app'))!
    const headerOf = async (store: MemoryBytesStore) => decodeLogWire((decodeKernelCbor((await store.get(await baseKey(store)))!) as { header: string }).header) as { settled?: string[]; throughMs: number }
    const follow = async (reader: LogApplicationSession) => {
      for (let i = 0; i < 3; i++) await app.write('counter', 'inc', { after: i })
      await settle(app, reader)
      return { cut: reader.session.finality('app').finalThroughMs, count: reader.session.finality('app').finalCount }
    }
    const store = new MemoryBytesStore()
    const reader = await LogApplicationSession.open({ genesis, identity: member, host, store, syncIntervalMs: 0, now })
    await reader.caughtUp()
    expect(reader.session.checkpointBaseOf('app')).toBeDefined()
    // The checkpoint names the late write (its every alias) settled
    const header = await headerOf(store)
    expect(header.settled?.length).toBeGreaterThan(0)
    expect(await follow(reader)).toEqual({ cut: app.session.finality('app').finalThroughMs, count: app.session.finality('app').finalCount })
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(11)
    // One that names none, where author times are hidden, is no checkpoint of this domain
    const { settled: _settled, ...bare } = (await app.session.exportCheckpoint('app'))!.header
    const stateRoot = checkpointStateRoot(bare), { throughMs } = bare
    const claim = signCheckpointClaim(owner, { picture: null, logId: genesis.logId, domain: 'app', throughMs, stateRoot })
    const bundle = encodeCheckpointBundle({ header: bare, first: [], programs: [] })
    expect(await reader.session.installCheckpoints([{ checkpoint: { throughMs, stateRoot, claim }, bundle }])).toMatchObject({ installed: [], refused: [{ domain: 'app', reason: 'CHECKPOINT_HEADS_INVALID' }] })
    for (const s of [reader, app]) await s.close()
  }, 180_000)

  it('a reopened device reads its stored content ahead: one fault brings the faulted node\'s neighbours', async () => {
    const { host, now, settlement } = anchoringService()
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, finality: settlement, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }] })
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
  const POLICY = { signers: { roles: ['owner'] }, slackMs: SLACK, intervalMs: 0 } as const

  /** An owner device with no host: it binds a topic, folds `n` writes and makes them final, all on this device. */
  async function hostlessOwner(n: number) {
    const owner = createLogIdentity()
    const { genesis, facts } = buildLogGenesis({ creator: owner, createdAtMs: clock.t, finality: POLICY, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const session = new LogSession({ logId: genesis.logId, genesis, identity: owner, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now: () => clock.t })
    expect(session.host).toBeNull()
    await session.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
    clock.t += 10
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
    // A refusal as a value, so a guard that throws fails this assertion
    expect(await session.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 0 } }).catch((e: Error) => e.message)).toMatchObject({ ok: true })
    for (let i = 0; i < n; i++) expect((await session.authorCommand({ domain: 'app', topic: 'counter', command: 'inc', input: { i } })).provisionalOutcome?.status).toBe('accepted')
    for (const ms of [0, SLACK + 10]) { clock.t += ms; await session.publishAnchors() }
    expect(session.finality('app').finalThroughMs).not.toBeNull()
    return { owner, genesis, session }
  }
  /** Another device with no host: it took the authority's facts and statements from a peer, and no domain history. */
  async function hostlessPeer(genesis: DomainLogGenesis, identity: LogPrincipalIdentity, from: LogSession, cas = new ContentAddressedStore({ store: new MemoryBytesStore() })) {
    const session = new LogSession({ logId: genesis.logId, genesis, identity, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now: () => clock.t })
    expect((await session.ingestPeerFacts(AUTHORITY_DOMAIN, from.heldFacts(AUTHORITY_DOMAIN)!)).rejected).toBe(0)
    expect((await session.ingestPeerAnchors(AUTHORITY_DOMAIN, from.peerAnchors(AUTHORITY_DOMAIN, from.peerAnchorItems(AUTHORITY_DOMAIN).map(item => item.id)))).rejected).toBe(0)
    expect(session.heldFacts('app') ?? []).toHaveLength(0)
    return session
  }

  it('binds a topic and installs a checkpoint a peer handed it, with no host; an untrusted or altered one is still refused', async () => {
    const { owner, genesis, session: a } = await hostlessOwner(3)
    expect(a.getEngine('app').getTopicState('counter')).toEqual({ n: 3, last: { i: 2 } })
    const bundle = (await a.exportCheckpoint('app'))!
    expect(bundle).not.toBeNull()
    const authority = a.heldFacts(AUTHORITY_DOMAIN)!
    const sign = (signer: LogPrincipalIdentity) => ({
      throughMs: bundle.header.throughMs, stateRoot: bundle.stateRoot,
      claim: signCheckpointClaim(signer, { picture: null, logId: genesis.logId, domain: 'app', stateRoot: bundle.stateRoot, throughMs: bundle.header.throughMs }),
    })
    const bytes = encodeCheckpointBundle(bundle)

    // Refused with no host as with one: a claim by a key the log does not hold as owner or admin,
    // and a bundle that does not hash to the claimed root
    const refusing = await hostlessPeer(genesis, owner, a)
    const altered = encodeCheckpointBundle({ ...bundle, header: { ...bundle.header, entryCount: bundle.header.entryCount + 1 } })
    expect(await refusing.installCheckpoints([{ checkpoint: sign(createLogIdentity()), bundle: bytes }, { checkpoint: sign(owner), bundle: altered }])).toEqual({
      installed: [], refused: [{ domain: 'app', reason: 'CHECKPOINT_CLAIMER_UNTRUSTED' }, { domain: 'app', reason: 'CHECKPOINT_CLAIM_INVALID' }],
    })
    expect(refusing.checkpointBaseOf('app')).toBeUndefined()

    // Exercise the resume guard independently of the installer's eager eviction.
    // Even if an empty fold is retained, it cannot stand for this checkpoint.
    const retained = await hostlessPeer(genesis, owner, a)
    const install = checkpointInstaller.installCheckpoints
    const spy = vi.spyOn(checkpointInstaller, 'installCheckpoints').mockImplementationOnce((session, candidates, options) =>
      install({ ...session, forgetFolds() {} }, candidates, options))
    try {
      expect(await retained.installCheckpoints([{ checkpoint: sign(owner), bundle: bytes }])).toEqual({ installed: ['app'], refused: [] })
      expect(spy).toHaveBeenCalledOnce()
      expect(stateRootOf(retained.getEngine('app'))).toBe(stateRootOf(a.getEngine('app')))
    } finally { spy.mockRestore() }

    // The owner's claim installs: the peer starts from the state, folding none of the history
    const bCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const b = await hostlessPeer(genesis, owner, a, bCas)
    expect(await b.installCheckpoints([{ checkpoint: sign(owner), bundle: bytes }])).toEqual({ installed: ['app'], refused: [] })
    expect(b.checkpointBaseOf('app')).toEqual({ throughMs: bundle.header.throughMs, entryCount: 3, withdrawn: 0 })
    expect(b.getEngine('app').getTopicState('counter')).toEqual({ n: 3, last: { i: 2 } })
    expect(stateRootOf(b.getEngine('app'))).toBe(stateRootOf(a.getEngine('app')))
    // And binds a topic with no host: a takes the bind fact from b as a peer
    const module = `cas:sha256-${await bCas.put(new TextEncoder().encode(COUNTER.replace('n + 1', 'n + 2')), [], 'public')}`
    expect(await b.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 100 } }).catch((e: Error) => e.message)).toMatchObject({ ok: true })
    expect(b.bindings().find(x => x.topics.includes('counter'))?.module).toBe(module)
    const fresh = b.heldFacts(AUTHORITY_DOMAIN)!.filter(f => !authority.includes(f))
    expect(fresh).toHaveLength(1)
    expect((await a.ingestPeerFacts(AUTHORITY_DOMAIN, fresh)).added).toHaveLength(1)
    expect(a.bindings().find(x => x.topics.includes('counter'))?.module).toBe(module)
  }, 120_000)
})

it('accepts progress on the statement cursor alone and rejects a double stall', async context => {
  const { host, owner, genesis, now } = await publicPage()
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, now, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  context.onTestFinished(() => app.close())
  await app.caughtUp()
  const pull = host.pullAfter.bind(host)
  const cursors: string[] = []
  let stall = false
  vi.spyOn(host, 'pullAfter').mockImplementation(async (id, domain, cursor, options) => {
    if (domain !== 'app') return pull(id, domain, cursor, options)
    cursors.push(options?.anchorsAfter ?? '')
    if (cursors.length > 3) throw Error('repeated a stalled page')
    return { entries: [], anchors: [], next: cursor, nextAnchors: 'advanced', votes: [], nextVotes: '', more: stall || cursors.length === 1 }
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
    domain: 'app', topic: 'jobs/*', module: modV1, config: { instanceCommands: ['spawn'] },
  })).ok).toBe(true)
  await settle(ownerApp)
  const op = await ownerApp.submit({
    updates: [{ topic: 'jobs/tpl-1', command: 'spawn', input: { id: 'tpl-1' } }],
  })
  await settle(ownerApp)
  expect((await op.finalized()).outcome).toBe('accepted')

  // 2. Checkpoint `app` while `jobs/tpl-1` is on v1.
  expect(await ownerApp.publishCheckpoint('app')).not.toBeNull()

  // 3. Upgrade `jobs/*` to v2 and checkpoint `authority` (dropping v1 from authority checkpoint).
  const modV2 = await putJobMod('2.0.0')
  expect((await ownerApp.session.bindTopic({
    domain: 'app', topic: 'jobs/*', module: modV2, config: { instanceCommands: ['spawn'] },
  })).ok).toBe(true)
  await settle(ownerApp)
  expect(await ownerApp.publishCheckpoint(AUTHORITY_DOMAIN)).not.toBeNull()

  // 4. Cold-boot a new reader from both checkpoints; both session.query and branch.query on `jobs/tpl-1`
  // must succeed (rebound from v1 -> v2 with `jobs/*`) and match ownerApp's stateRoot.
  const cold = await open(writer)
  expect(cold.session.checkpointBaseOf('app')).toBeDefined()
  expect(await cold.query('jobs/tpl-1', null)).toEqual({ items: ['tpl-1'], ver: '1.0.0' })
  const branch = await cold.branch({ domain: 'app', persist: 'cold-upg' })
  context.onTestFinished(() => branch.close())
  expect(await branch.query('jobs/tpl-1', null)).toEqual({ items: ['tpl-1'], ver: '1.0.0' })
  const branchWrite = await branch.submit({
    updates: [{ topic: 'jobs/tpl-1', command: 'spawn', input: { id: 'child-write' } }],
  })
  expect(branchWrite.accepted, JSON.stringify(branchWrite.outcomes)).toBe(true)
  expect(await branch.query('jobs/tpl-1', null)).toEqual({ items: ['tpl-1', 'child-write'], ver: '2.0.0' })
  expect(cold.session.captureSnapshot().domains.get('app')?.stateRoot).toBe(ownerApp.session.captureSnapshot().domains.get('app')?.stateRoot)
}, 30_000)
