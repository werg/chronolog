// A full-history fork that is a log has group keys of its own (docs/FORKS.md): who is let into the fork
// alone opens what is written there, and nothing that the parent seals.
import { bytesToHex, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore, decodeCasBody } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { signHostRequest } from './authority-fold.js'
import { openEntry, outerEntry } from './entry-log.js'
import { LogApplicationSession } from './log-application.js'
import { LogService } from './log-service-runtime.js'
import { LogSession, admitPrincipal, createLog, createLogIdentity, createPseudonym, generateEpochKey, groupEpoch, sealGroupLockbox, type DomainLogGenesis, type LogPrincipalIdentity } from './log-session.js'

const notes: DomainProgram = { hash: 'd'.repeat(64), reduce: (state, _command, input) => ({ state: [...(Array.isArray(state) ? state : []), input] }) }
const group = 'e'.repeat(64)
const LIST = 'export default { reduce(state, tx) { return { ok: true, state: [...(Array.isArray(state) ? state : []), tx.payload] } }, query(state) { return state } }'

/** All that a service keeps, as text: compressed nodes as what they hold. */
async function everything(store: MemoryBytesStore): Promise<Set<string>> {
  const out = new Set<string>()
  for (const { value } of await store.entries()) {
    out.add(Buffer.from(value).toString('latin1'))
    try { out.add(Buffer.from(decodeCasBody(value, 1 << 26)).toString('latin1')) } catch { /* not compressed */ }
  }
  return out
}

describe('the group keys of a fork', () => {
  it('lets a member of the fork alone open no write of the parent, and every one of the fork', async () => {
    const clock = { t: 1_700_000_000_000 }, now = () => clock.t++
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
    const [owner, guest] = [createLogIdentity(), createLogIdentity()], parentKey = generateEpochKey(), parentName = createPseudonym()
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'acct:owner', settings: { '/': { readers: { group } } },
      initialGroups: [groupEpoch(group, parentKey, [parentName.publicKey])],
    })
    const open = (log: DomainLogGenesis, identity: LogPrincipalIdentity, initialState: readonly unknown[]) =>
      LogSession.open({ logId: log.logId, identity, host, now, genesis: log, programs: [notes], initialBindings: [{ topic: 'notes', programHash: notes.hash, initialState: [...initialState] }] })
    const sealedRows = async (logId: string, signer: LogPrincipalIdentity) =>
      (await host.pullAfter(logId, '/', '', { reader: signHostRequest({ to: host.address, action: 'read', logId, body: null, issuedAtMs: clock.t, signer }) })).entries.map(row => outerEntry(row.entry!))

    const parent = await open(genesis, owner, [])
    parent.setGroupKey(group, parentKey, parentName.seed)
    await parent.authorCommand({ topic: 'notes', command: 'add', input: 'before' })
    await parent.syncWithHost()

    const forked = await parent.fork({ lifetime: 'persistent', forkMode: 'full-history' })
    const child = forked.childGenesis!, { key, pseudonymSeed } = forked.groupKeys!.get(group)!
    expect(child.origin!.inheritedGroups).toEqual([group])
    // What the fork starts from is there, in its engine
    expect(forked.engine.getTopicState('notes')).toEqual(['before'])
    // Nobody is known there by the name they hide behind in the parent
    expect(pseudonymSeed).toBeDefined()
    expect(pseudonymSeed).not.toEqual(parentName.seed)

    await admitPrincipal(host, child.logId, {
      admitter: owner, principalHex: guest.id, role: 'writer',
      lockboxes: [await sealGroupLockbox({ logId: child.logId, group, epochKey: key, recipientHex: guest.id, recipientWrapPublicKey: guest.wrapPublicKey })],
    })
    const mine = await open(child, owner, ['before']), theirs = await open(child, guest, ['before'])
    mine.setGroupKey(group, key, pseudonymSeed)
    await mine.authorCommand({ topic: 'notes', command: 'add', input: 'in the fork' })
    await mine.syncWithHost()
    await theirs.bootFromHost()
    expect(theirs.getEngine('notes').getTopicState('notes')).toEqual(['before', 'in the fork'])

    // The parent goes on under the key it had: no rotation is needed for these to be out of reach
    await parent.authorCommand({ topic: 'notes', command: 'add', input: 'after' })
    await parent.syncWithHost()
    const rows = await sealedRows(genesis.logId, owner)
    expect(rows).toHaveLength(2)
    const guestKey = (epoch: string) => Promise.resolve(theirs.getGroupKey(group, epoch)?.key ?? null)
    for (const row of rows) {
      expect(await openEntry(row, guestKey, parent.keyOf)).toBe('locked')
      expect(await openEntry(row, () => Promise.resolve(theirs.getGroupKey(group)!.key), parent.keyOf)).toBe('broken')
      expect(await openEntry(row, () => Promise.resolve(parentKey), parent.keyOf)).toMatchObject({ entry: { by: owner.id, head: { domain: '/' } } })
    }
    const inFork = await sealedRows(child.logId, guest)
    expect(inFork).toHaveLength(1)
    expect(await openEntry(inFork[0]!, guestKey, parent.keyOf)).toMatchObject({ entry: { by: owner.id, head: { domain: '/' } } })
    for (const s of [parent, mine, theirs]) await s.close()
  })

  it('opens a shared branch of a private domain: who was let in starts from its state, and the service has none of it in the clear', async context => {
    for (const isPrivate of [false, true]) {
      const store = new MemoryBytesStore(), host = new LogService({ identity: createLogIdentity(), store }), [owner, friend] = [createLogIdentity(), createLogIdentity()], key = generateEpochKey()
      // The topic `desk` has the name of a domain, as one may
      const readers = isPrivate ? { group } : 'public' as const
      const genesis = await createLog(host, { creator: owner, creatorAccountId: 'acct:owner', settings: { '/': { readers }, desk: { readers } }, ...(isPrivate ? { initialGroups: [groupEpoch(group, key)] } : {}) })
      const open = async (identity: LogPrincipalIdentity) => {
        const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
        context.onTestFinished(() => app.close())
        return app
      }
      const app = await open(owner)
      if (isPrivate) app.session.setGroupKey(group, key)
      await app.sync()
      await app.admit({ key: friend.id, gives: [{ may: ['role:writer'] }], wrapKeyHex: bytesToHex(friend.wrapPublicKey) })
      const module = `cas:sha256-${await app.cas.put(utf8(LIST), [], 'public')}`
      for (const topic of ['notes', 'notes/more', 'desk']) await app.bindTopic({ topic, module, initialState: [] })
      for (const topic of ['notes', 'desk']) await app.write(topic, 'add', `words of ${topic} before`)
      await app.sync()
      const other = await open(friend)
      await other.sync()
      expect(await other.query('notes', null)).toEqual(['words of notes before'])

      for (const topic of ['notes', 'desk']) {
        const shared = await app.branch({ shared: true, topic })
        context.onTestFinished(() => shared.close())
        expect([topic, await shared.query(topic)]).toEqual([topic, [`words of ${topic} before`]])
        await shared.admit!(friend.id)
        const theirs = await other.joinBranch(shared.genesis!, { topic })
        context.onTestFinished(() => theirs.close())
        expect(await theirs.query(topic)).toEqual([`words of ${topic} before`])
        expect((await theirs.write(topic, 'add', 'of the friend')).accepted).toBe(true)
        await theirs.rebase()
        await shared.rebase()
        expect(await shared.query(topic)).toEqual([`words of ${topic} before`, 'of the friend'])
        // Only what was done there goes back, not what the topics began with
        expect(await shared.publish()).toHaveLength(1)
        await app.sync()
        expect(await app.query(topic, null)).toEqual([`words of ${topic} before`, 'of the friend'])
      }
      // Of a public domain they stand in the rules of the branch and in its entries, so this finds them where they are
      const kept = [...await everything(store)].filter(value => value.includes('words of ') || value.includes('of the friend'))
      if (isPrivate) expect(kept).toEqual([])
      else expect(kept.length).toBeGreaterThan(0)
    }
  }, 120_000)

  it('takes along what members introduced and what a family made, as what they were', async context => {
    for (const isPrivate of [false, true]) {
      const store = new MemoryBytesStore(), host = new LogService({ identity: createLogIdentity(), store }), [owner, friend] = [createLogIdentity(), createLogIdentity()], key = generateEpochKey()
      const genesis = await createLog(host, { creator: owner, creatorAccountId: 'acct:owner', ...(isPrivate ? { settings: { '/': { readers: { group } } }, initialGroups: [groupEpoch(group, key)] } : {}) })
      const open = async (identity: LogPrincipalIdentity) => {
        const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
        context.onTestFinished(() => app.close())
        return app
      }
      const app = await open(owner)
      if (isPrivate) app.session.setGroupKey(group, key)
      await app.sync()
      await app.admit({ key: friend.id, gives: [{ may: ['role:writer'] }], wrapKeyHex: bytesToHex(friend.wrapPublicKey) })
      const module = `cas:sha256-${await app.cas.put(utf8(LIST), [], 'public')}`
      await app.bindTopic({ topic: 'account/*', module, initialState: null, config: { instanceCommands: ['add'] } })
      await app.write('account/1', 'add', 'of account 1')
      await app.sync()
      const other = await open(friend)
      await other.sync()
      await other.cas.put(utf8(LIST), [], 'public')
      await (await other.setReducer({ topic: 'club', module, state: ['of the club'], config: { takesFrom: ['club/room'] }, below: 'writers' })).materialized()
      await (await other.setReducer({ topic: 'club/room', module, state: ['of the room'], sealed: true })).materialized()
      await other.sync()
      await app.sync()
      const were = ['club', 'club/room'].map(topic => app.session.getEngine().ownTopic(topic)!)

      const shared = await app.branch({ shared: true })
      context.onTestFinished(() => shared.close())
      await shared.admit!(friend.id)
      const theirs = await other.joinBranch(shared.genesis!)
      context.onTestFinished(() => theirs.close())
      for (const branch of [shared, theirs]) {
        expect(await Promise.all(['account/1', 'club', 'club/room'].map(topic => branch.query(topic)))).toEqual([['of account 1'], ['of the club'], ['of the room']])
      }
      // Both an old one of the family and a new one
      for (const topic of ['account/1', 'account/2', 'club/room']) expect([topic, (await theirs.write(topic, 'add', 'in the branch')).accepted]).toEqual([topic, true])
      await theirs.rebase()
      await shared.rebase()
      expect(await shared.query('account/1')).toEqual(['of account 1', 'in the branch'])

      // Whose each is, as a device reads it that has only the branch's log: that of the family is nobody's own
      const child = await LogApplicationSession.open({ genesis: shared.genesis!, identity: friend, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      context.onTestFinished(() => child.close())
      await child.sync()
      await child.caughtUp()
      const engine = child.session.getEngine()
      expect([...engine.ownTopics().keys()].sort()).toEqual(['club', 'club/room'])
      expect(['club', 'club/room'].map(topic => engine.ownTopic(topic))).toEqual(were.map(own => ({ ...own, with: null })))
      expect(engine.programAt('account/1')).toBe(engine.programAt('account/2'))

      expect(await shared.publish()).toHaveLength(3)
      await app.sync()
      expect(await app.query('account/2', null)).toEqual(['in the branch'])
      expect(await app.query('club', null)).toEqual(['of the club'])
      const kept = [...await everything(store)].filter(value => ['of account', 'of the club', 'of the room', 'account/1'].some(word => value.includes(word)))
      if (isPrivate) expect(kept).toEqual([])
      else expect(kept.length).toBeGreaterThan(0)
    }
  }, 120_000)

  it('joins a branch whose topics begin with something else than the parent had as little as one without its key', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), owner = createLogIdentity(), key = generateEpochKey()
    const genesis = await createLog(host, { creator: owner, creatorAccountId: 'acct:owner', settings: { '/': { readers: { group } } }, initialGroups: [groupEpoch(group, key)] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    app.session.setGroupKey(group, key)
    await app.sync()
    const module = `cas:sha256-${await app.cas.put(utf8(LIST), [], 'public')}`
    await app.bindTopic({ topic: 'notes', module, initialState: [] })
    await app.write('notes', 'add', 'before')
    const friend = createLogIdentity(), admits = { key: friend.id, gives: [{ may: ['role:writer'] }], wrapKeyHex: bytesToHex(friend.wrapPublicKey) }
    await app.admit(admits)
    await app.sync()
    const other = await LogApplicationSession.open({ genesis, identity: friend, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => other.close())
    await other.sync()
    // By hand, as somebody would who says another state
    const { childGenesis, groupKeys } = await app.session.fork({ topic: 'notes', lifetime: 'ephemeral' }), fresh = groupKeys!.get(group)!.key
    await expect(app.joinBranch(childGenesis!)).rejects.toThrow('BRANCH_DOMAIN_LOCKED')
    const child = await LogApplicationSession.open({ genesis: childGenesis!, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => child.close())
    child.session.setGroupKey(group, fresh)
    await child.sync()
    await child.cas.put(utf8(LIST), [], 'public')
    expect((await (await child.setReducer({ topic: 'notes', module, state: ['forged'] })).materialized()).outcome).toBe('accepted')
    await child.bindTopic({ topic: 'notes', module, initialState: [] })
    await child.admit(admits)
    await child.sync()
    await expect(other.joinBranch(childGenesis!)).rejects.toThrow('BRANCH_BASE_MISMATCH:notes')
  }, 60_000)
})
