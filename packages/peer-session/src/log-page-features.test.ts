import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })

const NOTES = 'export default { reduce(state, tx) { return tx.payload === "refuse" ? { ok: false, code: "refused" } : { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'

/** A log with one public domain whose `notes` topic appends each write, an owner and a writer. */
async function notesLog(topics: readonly string[] = ['notes']) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const peer = createLogIdentity()
  const genesis = await createLog(host, { finality: quickFinality(host),
    creator: owner,
    domains: [{ domain: 'notes', isDefaultDomain: true, topics: [...topics] }],
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: peer.publicKeyHex, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(NOTES), [], 'public')}`
  for (const topic of topics) expect((await setup.bindTopic({ domain: 'notes', topic, module, initialState: [] })).ok).toBe(true)
  const a = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  const b = await LogApplicationSession.open({ genesis, identity: peer, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  await a.sync()
  await b.sync()
  return { host, genesis, owner, peer, a, b, module, cas }
}

describe('page-log writes assume the topic revision they were made from', () => {
  it('refuses a write whose topic moved since, provisionally and once settled, on every device', async () => {
    const { a, b } = await notesLog()
    const view = await a.readView()
    expect(view.topicLastOpId('notes')).toBeNull()
    expect(() => view.topicLastOpId('nope')).toThrow(/UNKNOWN_TOPIC/u)
    view.release()

    // A first write assuming no write yet
    const first = await a.submit({ updates: [{ topic: 'notes', input: 'one' }], assumes: [{ topic: 'notes', lastOpId: null }] })
    expect(await first.finalized()).toMatchObject({ outcome: 'accepted' })
    expect(a.topicLastOpId('notes')).toBe(first.id)
    await b.sync()
    const seen = await b.readView()
    const lastOpId = seen.topicLastOpId('notes')
    seen.release()
    expect(lastOpId).toBe(first.id)

    // The writer goes on from what it saw; the owner, offline, from the same revision
    a.setOnline(false)
    const fresh = await b.submit({ updates: [{ topic: 'notes', input: 'two' }], assumes: [{ topic: 'notes', lastOpId }] })
    expect(await fresh.finalized()).toMatchObject({ outcome: 'accepted' })
    const stale = await a.submit({ updates: [{ topic: 'notes', input: 'three' }], assumes: [{ topic: 'notes', lastOpId }] })
    // Locally it still holds (the owner did not see `two` yet)
    expect(await stale.materialized()).toMatchObject({ outcome: 'accepted' })
    a.setOnline(true)
    expect(await stale.finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'ASSUMPTION_FAILED:notes' })
    await b.sync()
    expect(await a.query('notes', null)).toEqual(['one', 'two'])
    expect(await b.query('notes', null)).toEqual(['one', 'two'])
    expect(a.topicLastOpId('notes')).toBe(fresh.id)
    expect(a.revision.stateRoot).toBe(b.revision.stateRoot)

    // A simulation says the same before anything is sent
    const sim = await a.simulate({ updates: [{ topic: 'notes', input: 'x' }], assumes: [{ topic: 'notes', lastOpId: first.id }] })
    expect(sim.outcomes[0]).toMatchObject({ outcome: 'rejected', reason: 'ASSUMPTION_FAILED:notes' })
    await a.close()
    await b.close()
  }, 120_000)

  it('names the part that refused a write, not the parts rolled back with it', async () => {
    const { a, b } = await notesLog(['notes', 'other'])
    const both = await a.submit({ updates: [
      { topic: 'other', input: 'kept back' },
      { topic: 'notes', input: 'refuse' },
    ] })
    expect(await both.finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'refused' })
    expect((await both.inspect()).materialized?.rejectionCode).toBe('refused')
    expect(await a.query('other', null)).toEqual([])
    await a.close()
    await b.close()
  }, 60_000)

  it('assumes only topics of the write\'s own domain', async () => {
    const { a, b } = await notesLog()
    await expect(a.submit({ updates: [{ topic: 'notes', input: 'x' }], assumes: [{ topic: 'elsewhere', lastOpId: null }] }))
      .rejects.toMatchObject({ code: 'ASSUMPTION_CROSS_DOMAIN' })
    await a.close()
    await b.close()
  }, 60_000)
})

describe('read views list the writes their revision folded', () => {
  it('pages events in fold order with fact ids, authors, outcomes and settlement', async () => {
    const { a, b } = await notesLog(['notes', 'other'])
    const one = await a.write('notes', 'add', 'one', { operationId: 'note-one' })
    await one.finalized()
    const two = await b.write('other', 'add', 'two')
    await two.finalized()
    await a.sync()
    a.setOnline(false)
    const pending = await a.write('notes', 'add', 'three')
    await pending.materialized()

    const view = await a.readView()
    const all = await view.readEvents()
    expect(all.hasMore).toBe(false)
    expect(all.cursor).toBeNull()
    expect(all.revision).toEqual(view.revision)
    expect(all.events.map(e => [e.opId, e.topic, e.payload, e.outcome, !e.final])).toEqual([
      [one.id, 'notes', 'one', 'accepted', false],
      [two.id, 'other', 'two', 'accepted', false],
      [pending.id, 'notes', 'three', 'accepted', true],
    ])
    expect(all.events[0]).toMatchObject({ id: `${one.id}:0`, operationId: 'note-one', author: a.publicKeyHex, command: 'add', partIndex: 0 })
    expect(all.events[1]).toMatchObject({ operationId: two.operationId, author: b.publicKeyHex })

    // A page at a time, and by topic
    const page1 = await view.readEvents({ limit: 1, topics: ['notes'] })
    expect(page1.events.map(e => e.opId)).toEqual([one.id])
    expect(page1.hasMore).toBe(true)
    const page2 = await view.readEvents({ limit: 1, topics: ['notes'], cursor: page1.cursor! })
    expect(page2.events.map(e => e.opId)).toEqual([pending.id])
    expect(page2.hasMore).toBe(false)
    await expect(view.readEvents({ cursor: 'x' })).rejects.toMatchObject({ code: 'EVENTS_CURSOR_INVALID' })

    // The view stays at its revision while the log moves on
    a.setOnline(true)
    await (await a.write('notes', 'add', 'four')).finalized()
    expect((await view.readEvents()).events).toHaveLength(3)
    view.release()
    await expect(view.readEvents()).rejects.toThrow('READ_VIEW_RELEASED')
    const later = await a.readView()
    expect((await later.readEvents({ topics: ['notes'] })).events.map(e => [e.payload, !e.final])).toEqual([
      ['one', false], ['three', false], ['four', false],
    ])
    later.release()
    await a.close()
    await b.close()
  }, 120_000)
})

describe('topics bound after the log was created', () => {
  it('show in every device\'s read views and take writes', async () => {
    const { a, b, module } = await notesLog()
    await expect(b.bindTopic({ topic: 'chat', module, initialState: [] })).rejects.toMatchObject({ code: 'AUTHORITY_UNAUTHORIZED' })
    await a.bindTopic({ topic: 'chat', module, initialState: [] })
    expect((await a.readView()).topics).toContain('chat')
    await b.sync()
    const view = await b.readView()
    expect(view.topics).toEqual(['chat', 'notes'])
    expect(view.topic('chat')).toEqual([])
    view.release()
    expect(await (await b.write('chat', 'say', 'hello')).finalized()).toMatchObject({ outcome: 'accepted' })
    await a.sync()
    expect(await a.query('chat', null)).toEqual(['hello'])
    await a.close()
    await b.close()
  }, 120_000)
})

describe('members name themselves', () => {
  it('shows each member\'s display name to every device, and only a member names itself', async () => {
    const { a, b } = await notesLog()
    await a.setDisplayName('Ada Lovelace')
    await b.setDisplayName('Grace')
    await expect(b.setDisplayName('\u0007bell')).rejects.toMatchObject({ code: 'DISPLAY_NAME_INVALID' })
    await expect(b.setDisplayName('x'.repeat(65))).rejects.toMatchObject({ code: 'DISPLAY_NAME_INVALID' })
    await a.sync()
    const names = (app: LogApplicationSession) => Object.fromEntries(app.members().map(m => [m.principalHex, m.displayName ?? null]))
    expect(names(a)).toEqual({ [a.publicKeyHex]: 'Ada Lovelace', [b.publicKeyHex]: 'Grace' })
    expect(names(b)).toEqual(names(a))
    await b.setDisplayName(null)
    await a.sync()
    expect(names(a)[b.publicKeyHex]).toBeNull()
    await a.close()
    await b.close()
  }, 120_000)

  it('names an account once for all its devices', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const laptop = createLogIdentity()
    const phone = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: laptop, creatorAccountId: 'user:ada',
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: laptop, principalHex: phone.publicKeyHex, role: 'writer', accountId: 'user:ada' })
    const a = await LogApplicationSession.open({ genesis, identity: laptop, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await a.sync()
    await a.setDisplayName('Ada')
    expect(a.members().map(m => [m.accountId, m.displayName])).toEqual([['user:ada', 'Ada'], ['user:ada', 'Ada']])
    await a.close()
  }, 60_000)

  it('carries the name its person confirmed in the join, and shows it with a join request until approved', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
      trustedIssuers: [host.identity.publicKeyHex],
    })
    const open = (identity: ReturnType<typeof createLogIdentity>) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const attested = (id: ReturnType<typeof createLogIdentity>, accountId: string) =>
      ({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: id.publicKeyHex, accountId, issuedAtMs: Date.now() }) })
    const a = await open(owner)
    await a.sync()
    const ada = createLogIdentity()
    const b = await open(ada)
    await expect(b.join({ ...attested(ada, 'user:ada'), displayName: '\u0007' })).rejects.toMatchObject({ code: 'DISPLAY_NAME_INVALID' })
    await b.join({ ...attested(ada, 'user:ada'), displayName: 'Ada' })
    await a.sync()
    expect(a.members().find(m => m.principalHex === ada.publicKeyHex)).toMatchObject({ accountId: 'user:ada', displayName: 'Ada' })
    // Under approval the request shows the name; approving makes it the member's
    await a.setAdmissionMode('approval')
    const grace = createLogIdentity()
    const c = await open(grace)
    await c.join({ ...attested(grace, 'user:grace'), displayName: 'Grace' })
    await a.sync()
    expect(a.joinRequests()).toMatchObject([{ principalHex: grace.publicKeyHex, displayName: 'Grace' }])
    await a.approveJoin(grace.publicKeyHex)
    await c.sync()
    expect(c.members().find(m => m.principalHex === grace.publicKeyHex)?.displayName).toBe('Grace')
    for (const s of [a, b, c]) await s.close()
  }, 120_000)
})

/** A public log whose `db` topic runs `chronolog/sql`, with a stamped `stock` table, an owner and a writer. */
export async function sqlLog() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const peer = createLogIdentity()
  const genesis = await createLog(host, { finality: quickFinality(host),
    creator: owner,
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['db'] }],
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: peer.publicKeyHex, role: 'writer' })
  const store = new MemoryBytesStore()
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
    modules: { cas: new ContentAddressedStore({ store }), sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const imports = await seedStandardModules(new ContentAddressedStore({ store }))
  expect((await setup.bindTopic({ domain: 'app', topic: 'db', module: imports['chronolog/sql']!, imports })).ok).toBe(true)
  const a = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  const b = await LogApplicationSession.open({ genesis, identity: peer, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  await a.sync()
  await b.sync()
  const migrate = await a.write('db', 'migrate', { command: 'migrate', arguments: {
    statements: ['CREATE TABLE stock (id TEXT PRIMARY KEY, qty INTEGER NOT NULL, _last_op_id TEXT)'], stampTables: ['stock'],
  } })
  expect(await migrate.finalized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
  const exec = (app: LogApplicationSession, sql: string, params: unknown[] = []) =>
    app.write('db', 'exec', { command: 'exec', arguments: { statements: [{ sql, params }] } })
  expect(await (await exec(a, "INSERT INTO stock(id, qty) VALUES ('one', 1), ('two', 2)")).finalized()).toMatchObject({ outcome: 'accepted' })
  await b.sync()
  const rows = async (app: LogApplicationSession) =>
    (await app.query<{ rows: [string, number][] }>('db', { query: 'sql', arguments: { sql: 'SELECT id, qty FROM stock ORDER BY id' } })).rows
  const dbRoot = (app: LogApplicationSession) => app.topic<{ dbRoot: string | null }>('db')!.dbRoot
  return { a, b, exec, rows, dbRoot }
}

describe('SQL branches of a page log', () => {
  it('drafts statements apart from the log, diffs them, and merges into exactly the branch\'s state', async () => {
    const { a, b, exec, rows, dbRoot } = await sqlLog()
    const before = dbRoot(a)
    const branch = await a.forkSql('db')
    expect(branch.baseRoot).toBe(before)
    expect(branch.baseLastOpId).toBe(a.topicLastOpId('db'))
    // Not awaited one by one: they still run in order
    void branch.exec('UPDATE stock SET qty = ? WHERE id = ?', [30, 'one'])
    await branch.exec("INSERT INTO stock(id, qty) VALUES ('three', 3)")
    await branch.exec("DELETE FROM stock WHERE id = 'two'")
    await expect(branch.exec("INSERT INTO stock(id, qty) VALUES ('one', 9)")).rejects.toMatchObject({ code: 'SQL_BRANCH_REFUSED' })
    expect(branch.statements).toHaveLength(3)
    expect((await branch.query('SELECT id, qty FROM stock ORDER BY id')).rows).toEqual([['one', 30], ['three', 3]])
    // The log did not move
    expect(dbRoot(a)).toBe(before)
    expect(await rows(a)).toEqual([['one', 1], ['two', 2]])

    const proposal = await branch.toProposal()
    expect(proposal.diff.tables).toHaveLength(1)
    const stock = proposal.diff.tables[0]!
    expect(stock.keyColumns).toEqual(['_rowid_'])
    expect(stock.inserted.map(r => r['id'])).toEqual(['three'])
    expect(stock.updated.map(u => [u.key, u.before['id'], u.before['qty'], u.after['qty']])).toEqual([[{ _rowid_: 1 }, 'one', 1, 30]])
    expect(stock.deleted.map(r => r['id'])).toEqual(['two'])
    expect(proposal.diff.merkle.totalChangedPages).toBeGreaterThan(0)
    expect(proposal.preconditions.map(p => (p as { kind: string }).kind)).toEqual(['based_on_row', 'based_on_row'])

    const merged = await branch.merge()
    expect(await merged.finalized()).toMatchObject({ outcome: 'accepted' })
    // The same command on the same state: the same rows (the row stamps name the merging write)
    const stamped = 'SELECT id, qty, _last_op_id FROM stock ORDER BY id'
    const seen = (await branch.query(stamped)).rows
    expect(await rows(a)).toEqual([['one', 30], ['three', 3]])
    const after = (await a.query<{ rows: unknown[][] }>('db', { query: 'sql', arguments: { sql: stamped } })).rows
    expect(after.map(r => r.slice(0, 2))).toEqual(seen.map(r => r.slice(0, 2)))
    expect(new Set(after.map(r => r[2]))).toEqual(new Set([after[0]![2]]))
    await b.sync()
    expect(dbRoot(b)).toBe(dbRoot(a))
    branch.close()
    await expect(branch.exec('SELECT 1')).rejects.toMatchObject({ code: 'SQL_BRANCH_CLOSED' })

    // A branch whose topic moved since does not merge; with row guards, it merges when its rows held
    const stale = await a.forkSql('db')
    await stale.exec("UPDATE stock SET qty = 31 WHERE id = 'one'")
    expect(await (await exec(b, "UPDATE stock SET qty = 4 WHERE id = 'three'")).finalized()).toMatchObject({ outcome: 'accepted' })
    await a.sync()
    expect(await (await stale.merge()).finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'ASSUMPTION_FAILED:db' })
    expect(await (await stale.merge({ guard: 'rows' })).finalized()).toMatchObject({ outcome: 'accepted' })
    expect(await rows(a)).toEqual([['one', 31], ['three', 4]])
    await a.close()
    await b.close()
  }, 180_000)

  it('drafts on a topic whose program is composed over chronolog/sql, through the module it imports', async () => {
    const { a, b, rows } = await sqlLog()
    // The topic's own program takes no raw SQL; it composes chronolog/sql
    const guarded = 'import sql from "chronolog/sql"; export default { ...sql, reduce(state, tx, ctx) { return tx.payload?.command === "exec" ? { ok: false, code: "no_raw_sql" } : sql.reduce(state, tx, ctx) } }'
    const imports = a.session.authority!.latest().registers.bindings.get('db')!.imports
    const module = `cas:sha256-${await a.cas.put(new TextEncoder().encode(guarded), [], 'public')}`
    await a.bindTopic({ topic: 'db', module, imports: { ...imports, 'app/guarded': module } })
    await a.sync()
    const branch = await a.forkSql('db')
    await branch.exec("UPDATE stock SET qty = 7 WHERE id = 'one'")
    expect((await branch.query('SELECT qty FROM stock WHERE id = ?', ['one'])).rows).toEqual([[7]])
    expect((await branch.toProposal()).diff.tables[0]!.updated).toHaveLength(1)
    // Applying it is the topic's own program's call
    expect(await (await branch.merge()).finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'no_raw_sql' })
    expect(await rows(a)).toEqual([['one', 1], ['two', 2]])
    await a.close()
    await b.close()
  }, 180_000)

  it('works the same from a client of the owner (a page talking to its worker)', async () => {
    const { serveLogApplication, connectLogApplication } = await import('./log-owner.js')
    const { a, b, rows, dbRoot } = await sqlLog()
    const { port1, port2 } = new MessageChannel()
    const stop = serveLogApplication(a, port1, { access: 'write' })
    const remote = await connectLogApplication(port2)
    const branch = await remote.forkSql('db')
    expect(branch.baseLastOpId).toBe(remote.topicLastOpId('db'))
    void branch.exec("INSERT INTO stock(id, qty) VALUES ('four', 4)")
    await branch.exec("UPDATE stock SET qty = qty + 1 WHERE id = 'one'")
    expect(branch.statements).toHaveLength(2)
    expect(branch.root).not.toBe(branch.baseRoot)
    expect((await branch.toProposal()).diff.tables[0]!.inserted.map(r => r['id'])).toEqual(['four'])
    expect(await (await branch.merge()).finalized()).toMatchObject({ outcome: 'accepted' })
    expect(await rows(a)).toEqual([['four', 4], ['one', 2], ['two', 2]])
    branch.close()
    await expect(branch.diff()).rejects.toMatchObject({ code: 'SQL_BRANCH_CLOSED' })
    await b.sync()
    expect(dbRoot(b)).toBe(dbRoot(a))
    remote.close()
    stop()
    port1.close()
    await a.close()
    await b.close()
  }, 180_000)
})

describe('what a program can read of another domain', () => {
  it('nothing, on a device that reads it: neither its topics by name nor what they answer, whatever they are called', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), owner = createLogIdentity()
    const group = 'e'.repeat(64), key = generateEpochKey(), hidden = ['secret', '$builders', '$keys']
    const genesis = await createLog(host, {
      creator: owner, finality: quickFinality(host), initialGroups: [groupEpoch(group, key, 1)],
      domains: [{ domain: 'open', isDefaultDomain: true, topics: ['spy', 'beside'] }, { domain: 'closed', topics: hidden, privacy: { content: { group } } }],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), put = async (source: string) => `cas:sha256-${await cas.put(new TextEncoder().encode(source), [], 'public')}`
    const session = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    session.setGroupKey(group, 1, key)
    await session.bootFromHost()
    const look = "const look = (ctx, names) => names.map(name => { const read = f => { try { return f() ?? null } catch (e) { return 'refused' } }; return [read(() => ctx.topic(name)), read(() => ctx.query(name, null)), read(() => ctx.topicLastOpId(name))] });"
    const spy = await put(`${look} export default { reduce(state, tx, ctx) { return { ok: true, state: look(ctx, tx.payload) } }, query(state, input, ctx) { return [state, look(ctx, input)] } }`), notes = await put(NOTES)
    expect((await session.bindTopic({ domain: 'open', topic: 'spy', module: spy, initialState: null })).ok).toBe(true)
    for (const [domain, topic] of [['open', 'beside'], ...hidden.map(name => ['closed', name])] as [string, string][]) {
      expect((await session.bindTopic({ domain, topic, module: notes, initialState: [] })).ok).toBe(true)
      await session.authorCommand({ domain, topic, command: 'add', input: `in ${topic}` })
    }
    // The device itself reads them all
    for (const topic of hidden) expect(await session.query('closed', topic, null)).toEqual([`in ${topic}`])
    await session.authorCommand({ domain: 'open', topic: 'spy', command: 'look', input: ['beside', ...hidden] })
    const [reduced, queried] = await session.query('open', 'spy', ['beside', ...hidden]) as unknown[][][]
    for (const seen of [reduced!, queried!]) {
      expect(seen[0]!.slice(0, 2)).toEqual([['in beside'], ['in beside']])
      for (const row of seen.slice(1)) for (const value of row) expect([null, 'refused']).toContain(value)
      expect(JSON.stringify(seen.slice(1))).not.toMatch(/in (secret|\$)/u)
    }
    await session.close()
  }, 60_000)
})
