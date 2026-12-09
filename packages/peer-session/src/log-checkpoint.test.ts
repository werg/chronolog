import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { clearMLDSA65Memo } from '@chronolog/protocol/primitives'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from 'chronolog-db'
import { describe, expect, it } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity, groupEpoch, generateEpochKey, publishCheckpointClaim } from './log-session.js'

const COUNTER = 'export default { reduce(state, tx) { const n = (state && state.n) || 0; return { ok: true, state: { n: n + 1, last: tx.payload } } }, query(state) { return state } }'

async function publicPage(options: { readonly sql?: boolean } = {}) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const writer = createLogIdentity()
  const genesis = await createLog(host, {
    creator: owner,
    domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['counter', 'tasks'], order: 'authored' }],
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
  if (options.sql === true) {
    const imports = await seedStandardModules(cas)
    expect((await setup.bindTopic({ domain: 'app', topic: 'tasks', module: imports['chronolog/sql']!, imports })).ok).toBe(true)
  }
  return { host, owner, writer, genesis }
}

const verifies = () => perfCounters()['mldsa65.verify'] ?? 0
const reduces = () => perfCounters()['vm.reduce'] ?? 0

describe('checkpoints: a reader starts from the newest trusted checkpoint, not from the genesis', () => {
  it('an admin device publishes checkpoints as facts settle; a signed-out reader folds only what came after', async () => {
    const { host, owner, genesis } = await publicPage({ sql: true })
    const sqliteDriver = await createSqliteCasDriver()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), sqliteDriver, syncIntervalMs: 0, checkpoints: { publishEvery: 100 } })
    await app.sync()
    await (await app.write('tasks', 'migrate', { command: 'migrate', arguments: { statements: ['CREATE TABLE tasks (id TEXT PRIMARY KEY, n INTEGER)'] } })).finalized()
    for (let i = 0; i < 330; i++) {
      await app.write('counter', 'inc', { i })
      if (i % 10 === 0) await app.write('tasks', 'exec', { command: 'exec', arguments: { statements: [{ sql: 'INSERT INTO tasks(id, n) VALUES (?, ?)', params: [`t${i}`, i] }] } })
      if ((i + 1) % 50 === 0) await app.sync()
    }
    await app.sync()
    expect(app.checkpointNotes.size).toBe(0)
    const latest = await host.getLatestCheckpoint(genesis.logId, 'app')
    expect(latest?.bundle?.roots.length).toBeGreaterThan(0)
    const tail = (app.session.chainTipOf('app')!.to) - (await host.getStatement(genesis.logId, 'app', latest!.height))!.to
    expect(tail).toBeLessThan(100)
    await app.close()

    // A device with no state, that never joins (a signed-out visitor of a public page)
    clearMLDSA65Memo()
    resetPerfCounters()
    const store = new MemoryBytesStore()
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store, sqliteDriver, syncIntervalMs: 0 })
    await reader.sync()
    expect([...reader.checkpointNotes]).toEqual([])
    expect(reader.session.checkpointBaseOf('app')).toBeDefined()
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(330)
    const rows = await reader.query<{ rows: { id: string }[] }>('tasks', { query: 'sql', arguments: { sql: 'SELECT count(*) AS c FROM tasks', format: 'objects' } })
    expect(rows.rows[0]).toEqual({ c: 33 })
    // The work is the tail's, not the history's (about 370 facts). A SQL reducer runs again after
    // faulting in a page it needs, so a few calls beyond one per fact.
    expect(reduces()).toBeLessThanOrEqual(tail + 10)
    expect(verifies()).toBeLessThanOrEqual(tail + 20)
    await reader.close()

    // Reopened from its own store: the checkpoint is local, nothing before it is folded again
    resetPerfCounters()
    const again = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store, sqliteDriver, syncIntervalMs: 0 })
    expect((await again.query<{ n: number }>('counter', null)).n).toBe(330)
    const again2 = await again.query<{ rows: { c: number }[] }>('tasks', { query: 'sql', arguments: { sql: 'SELECT count(*) AS c FROM tasks', format: 'objects' } })
    expect(again2.rows[0]).toEqual({ c: 33 })
    expect(reduces()).toBeLessThanOrEqual(tail + 10)
    await again.close()
  }, 300_000)

  it('a fold below the checkpoint interval checks each fact once, however many authority facts came after it', async () => {
    const { host, owner, genesis } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: { publishEvery: 0 } })
    for (let i = 0; i < 60; i++) await app.write('counter', 'inc', { i })
    await app.sync()
    await app.close()
    // Devices admitted after the data: each data fact links an older authority height than the latest
    for (let i = 0; i < 12; i++) await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'reader' })

    clearMLDSA65Memo()
    resetPerfCounters()
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await reader.sync()
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(60)
    expect(reduces()).toBeLessThanOrEqual(60 + 5)
    // Signature checks, fresh or remembered, stay linear in the 74 facts read (about 115): the
    // authority is not folded again for every command, which made it about 1,000
    const checks = verifies() + (perfCounters()['mldsa65.memo'] ?? 0)
    expect(checks).toBeLessThanOrEqual(2 * (60 + 14))
    await reader.close()
  }, 120_000)

  it('follows new facts after starting from a checkpoint, and keeps following across reopen', async () => {
    const { host, owner, genesis } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: { publishEvery: 20 } })
    for (let i = 0; i < 45; i++) await app.write('counter', 'inc', { i })
    await app.sync()
    await app.sync()
    const store = new MemoryBytesStore()
    const id = createLogIdentity()
    const reader = await LogApplicationSession.open({ genesis, identity: id, host, store, syncIntervalMs: 0 })
    await reader.sync()
    expect([...reader.checkpointNotes]).toEqual([])
    expect(reader.session.checkpointBaseOf('app')).toBeDefined()
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(45)
    for (let i = 0; i < 7; i++) await app.write('counter', 'inc', { more: i })
    await app.sync()
    await reader.sync()
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(52)
    await reader.close()
    const reopened = await LogApplicationSession.open({ genesis, identity: id, host, store, syncIntervalMs: 0 })
    expect((await reopened.query<{ n: number }>('counter', null)).n).toBe(52)
    await app.write('counter', 'inc', { last: true })
    await app.sync()
    await reopened.sync()
    expect((await reopened.query<{ n: number }>('counter', null)).n).toBe(53)
    await reopened.close()
    await app.close()
  }, 120_000)

  it('only owners and admins claim checkpoints, a tampered bundle is refused, and a refused checkpoint means replay', async () => {
    const { host, owner, writer, genesis } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: { publishEvery: 0 } })
    for (let i = 0; i < 12; i++) await app.write('counter', 'inc', { i })
    await app.sync()
    const height = app.session.chainTipOf('app')!.height
    await expect(publishCheckpointClaim(host, genesis.logId, { domain: 'app', height, stateRoot: 'ab'.repeat(32), signer: writer })).rejects.toThrow(/CHECKPOINT_CLAIM_UNAUTHORIZED/u)

    // A claim over a state the bundle does not have: readers refuse it and replay instead
    const bundle = (await app.session.exportCheckpoint('app'))!
    const lying = { ...bundle.header, state: { ...bundle.header.state, topics: bundle.header.state.topics.map(([t, b, v]) => [t, b, t === 'counter' ? { n: 1000 } : v] as const) } }
    const { checkpointStateRoot, encodeCheckpointBundle } = await import('./log-session.js')
    const bytes = encodeCheckpointBundle({ header: lying, stateRoot: checkpointStateRoot(lying), nodes: bundle.nodes })
    const ref = await app.content.put(bytes, { visibility: 'public' })
    const root = (ref as { hash: string }).hash
    await app.session.publishContent([root])
    // Signed over the honest root, pointing at the lying bundle
    await publishCheckpointClaim(host, genesis.logId, { domain: 'app', height, stateRoot: bundle.stateRoot, signer: owner, bundle: { roots: [root], refs: [ref] } })
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await reader.sync()
    expect(reader.checkpointNotes.get('app')).toBe('CHECKPOINT_ROOT_MISMATCH')
    expect(reader.session.checkpointBaseOf('app')).toBeUndefined()
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(12)
    await reader.close()

    // A reader that trusts no claims replays
    const paranoid = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: { trust: 'none' } })
    await paranoid.sync()
    expect(paranoid.session.checkpointBaseOf('app')).toBeUndefined()
    expect((await paranoid.query<{ n: number }>('counter', null)).n).toBe(12)
    await paranoid.close()
    await app.close()
  }, 120_000)

  it('refuses a v1 checkpoint (no author last writes) and replays, so it never starts without them', async () => {
    const { host, owner, genesis } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: { publishEvery: 0 } })
    for (let i = 0; i < 6; i++) await app.write('counter', 'inc', { i })
    await app.sync()
    const height = app.session.chainTipOf('app')!.height
    const bundle = (await app.session.exportCheckpoint('app'))!
    expect(bundle.header.format).toBe('chronolog-checkpoint/v2')
    expect(bundle.header.state.authorLastOps).toEqual([[owner.publicKeyHex, app.session.topicLastOp('counter'), expect.any(Number)]])
    // What a device before author heads published: an honest v1 state without them, honestly claimed
    const { authorLastOps: _dropped, ...v1State } = bundle.header.state
    const v1 = { ...bundle.header, format: 'chronolog-checkpoint/v1', state: v1State } as unknown as typeof bundle.header
    const { checkpointStateRoot, encodeCheckpointBundle } = await import('./log-session.js')
    const ref = await app.content.put(encodeCheckpointBundle({ header: v1, stateRoot: checkpointStateRoot(v1), nodes: bundle.nodes }), { visibility: 'public' })
    const root = (ref as { hash: string }).hash
    await app.session.publishContent([root])
    await publishCheckpointClaim(host, genesis.logId, { domain: 'app', height, stateRoot: checkpointStateRoot(v1), signer: owner, bundle: { roots: [root], refs: [ref] } })
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await reader.sync()
    expect(reader.checkpointNotes.get('app')).toBe('CHECKPOINT_FORMAT_OUTDATED')
    expect(reader.session.checkpointBaseOf('app')).toBeUndefined()
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(6)
    expect(reader.session.getEngine('app').foldHeads().authors.get(owner.publicKeyHex)?.opId).toBe(app.session.topicLastOp('counter'))
    await reader.close()
    await app.close()
  }, 120_000)

  it('a device whose stored checkpoint base predates author heads answers unknown authors with an error and never hands that state on', async () => {
    const { host, owner, writer, genesis } = await publicPage()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const probe = 'export default { reduce(state) { return { ok: true, state } }, query(state, input, ctx) { return ctx.authorLastOpId(input.who) } }'
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(probe), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'tasks', module, initialState: null })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: { publishEvery: 0 } })
    for (let i = 0; i < 4; i++) await app.write('counter', 'inc', { i })
    await app.sync()
    expect((await app.publishCheckpoint('app')).length).toBe(1)

    const store = new MemoryBytesStore()
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store, syncIntervalMs: 0 })
    await reader.sync()
    expect(reader.session.checkpointBaseOf('app')).toBeDefined()
    expect(await reader.query('tasks', { who: owner.publicKeyHex })).toBe(app.session.topicLastOp('counter'))
    await reader.close()
    // What a device before author heads stored: the same base without them
    const { decodeKernelCbor, encodeKernelCbor } = await import('@chronolog/kernel')
    const key = (await store.keys()).find(k => k.endsWith('/b/app'))!
    const base = decodeKernelCbor((await store.get(key))!) as { state: Record<string, unknown> }
    delete base.state.authorLastOps
    await store.put(key, encodeKernelCbor(base))

    const old = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store, syncIntervalMs: 0 })
    expect(old.session.checkpointStale('app')).toBe(true)
    expect(await old.session.exportCheckpoint('app')).toBeNull()
    await expect(old.query('tasks', { who: owner.publicKeyHex })).rejects.toThrow(/fold_heads:unknown/u)
    // An author that wrote since the base is known
    const w = await LogApplicationSession.open({ genesis, identity: writer, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await w.sync()
    await (await w.write('counter', 'inc', { by: 'writer' })).finalized()
    await old.sync()
    expect(await old.query('tasks', { who: writer.publicKeyHex })).toBe(w.session.topicLastOp('counter'))
    for (const s of [old, w, app]) await s.close()
  }, 120_000)

  it('a reader that started from a checkpoint fetches the family facts before it on demand (following, merging)', async () => {
    const { host, owner, genesis } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, writeTarget: 'family', checkpoints: { publishEvery: 20 } })
    for (let i = 0; i < 45; i++) await app.write('counter', 'inc', { i })
    await app.sync()
    await app.sync()
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await reader.sync()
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
    const all = await reader.fetchFamilyFacts({}, 1000)
    expect(all.facts.map(f => f.factId)).toEqual(app.familyFacts({}, 1000).facts.map(f => f.factId))
    await reader.close()
    await app.close()
  }, 120_000)

  it('a Paranoid log (every join approved) has no checkpoints: its readers replay', async () => {
    const { host, owner, genesis } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: { publishEvery: 5 } })
    for (let i = 0; i < 12; i++) await app.write('counter', 'inc', { i })
    await app.sync()
    await app.sync()
    expect(await host.getLatestCheckpoint(genesis.logId, 'app')).not.toBeNull()
    await app.setApprovalScope('every')
    for (let i = 0; i < 12; i++) await app.write('counter', 'inc', { i })
    await app.sync()
    await app.sync()
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await reader.sync()
    expect(reader.session.checkpointBaseOf('app')).toBeUndefined()
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(24)
    await reader.close()
    await app.close()
  }, 120_000)

  it('a private domain: the bundle is encrypted under the group, and a member starts from it', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const member = createLogIdentity()
    const groupId = 'a1'.repeat(32)
    const key = generateEpochKey()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'app', label: groupId, isDefaultDomain: true, topics: ['counter'], order: 'authored' }],
      initialGroups: [groupEpoch(groupId, key)],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: { publishEvery: 10 } })
    app.session.setGroupKey(groupId, 1, key)
    await app.sync()
    await app.admitMember({ principalHex: member.publicKeyHex, role: 'reader' })
    for (let i = 0; i < 25; i++) await app.write('counter', 'inc', { i })
    await app.sync()
    await app.sync()
    expect([...app.checkpointNotes]).toEqual([])
    const latest = await host.getLatestCheckpoint(genesis.logId, 'app')
    expect(latest?.bundle).toBeDefined()

    // A signed-out reader of a private page has no key: it cannot open the bundle (nor the facts)
    const outsider = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await outsider.sync()
    expect(outsider.session.checkpointBaseOf('app')).toBeUndefined()
    await outsider.close()

    // The member gets the key (its first sync publishes its wrap key, the owner's seals the key to it)
    const m = await LogApplicationSession.open({ genesis, identity: member, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await m.sync()
    await app.sync()
    resetPerfCounters()
    const m2 = await LogApplicationSession.open({ genesis, identity: member, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await m2.sync()
    expect([...m2.checkpointNotes]).toEqual([])
    expect(m2.session.checkpointBaseOf('app')).toBeDefined()
    expect((await m2.query<{ n: number }>('counter', null)).n).toBe(25)
    expect(reduces()).toBeLessThan(10)
    for (const s of [m, m2, app]) await s.close()
  }, 120_000)
})
