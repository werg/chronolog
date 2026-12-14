// Union merges across a fork family (REDESIGN §8.5): a command fact that targets the family is valid
// in every log of it, so following a parent and merging from a copy admit the original signed facts,
// with their authors and author times, under the destination's own rules.
import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { computeFactId } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import {
  LogService,
  LogSession,
  admitPrincipal,
  computeGenesisLogId,
  createLog,
  createLogIdentity,
  familyRootOf,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
} from './log-session.js'
import { LogApplicationSession } from './log-application.js'
import { notaryPolicy } from './log-anchors.js'

const BOARD = `export default {
  reduce(state, tx) {
    const s = Array.isArray(state) ? state : [];
    return { ok: true, state: [...s, { by: tx.author.slice(0, 8), text: String(tx.payload.text) }] };
  },
  query(state) { return Array.isArray(state) ? state : []; },
};`
const DOMAINS = [{ domain: 'board', isDefaultDomain: true, topics: ['board'] }]
const SLACK = 1_000

/** A service that anchors only when told to, on a clock the test moves (docs/FINALITY.md). */
function anchoringHost() {
  // Every reading moves the clock on, so no two facts share an author time
  const clock = { t: 1_000_000 }
  const now = () => clock.t++
  const identity = createLogIdentity()
  const host = new LogService({ identity, store: new MemoryBytesStore(), now, autoAnchor: false })
  const settlement = notaryPolicy(identity.publicKeyHex, { slackMs: SLACK, intervalMs: 0 })
  /** List what the service holds of `logId`, let the window pass, and close it: what it holds is final. */
  const finalize = async (logId: string) => {
    await host.anchor(logId)
    clock.t += SLACK + 1
    await host.anchor(logId)
  }
  return { host, now, settlement, finalize }
}
const copyOf = (parent: DomainLogGenesis) => ({
  parentLogId: parent.logId,
  ...(familyRootOf(parent) !== parent.logId ? { familyRootLogId: familyRootOf(parent) } : {}),
  parentThroughMs: 0,
  bootstrapDerivationHash: '00'.repeat(32),
  forkMode: 'clean-fork' as const,
})

async function device(host: LogService, genesis: DomainLogGenesis, who: LogPrincipalIdentity, now?: () => number) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const session = await LogSession.open({ logId: genesis.logId, identity: who, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, ...(now ? { now } : {}) })
  await session.bootFromHost()
  return { session, cas }
}

async function bound(host: LogService, genesis: DomainLogGenesis, owner: LogPrincipalIdentity, now?: () => number) {
  const d = await device(host, genesis, owner, now)
  const module = `cas:sha256-${await d.cas.put(utf8(BOARD), [], 'public')}`
  expect((await d.session.bindTopic({ domain: 'board', topic: 'board', module, initialState: [] })).ok).toBe(true)
  return d
}

const post = (session: LogSession, text: string, rootLogId?: string) =>
  session.authorCommand({ domain: 'board', topic: 'board', command: 'post', input: { text }, ...(rootLogId ? { target: { kind: 'family' as const, rootLogId } } : {}) })
const board = async (session: LogSession) => {
  await session.syncWithHost()
  return ((await session.query('board', 'board', null)) as { text: string; by: string }[]).map(p => `${p.by}:${p.text}`)
}

describe('fork families: following and merging with the original facts', () => {
  it('a copy follows its parent, a merge carries a copy back, and each log decides by its own rules', async () => {
    const { host, now, settlement, finalize } = anchoringHost()
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const parentGenesis = await createLog(host, { creator: owner, domains: DOMAINS, finality: settlement })
    await admitPrincipal(host, parentGenesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const parent = await bound(host, parentGenesis, owner, now)
    const root = await parent.session.familyRootLogId()
    expect(root).toBe(parentGenesis.logId)

    // The copy names its parent; its family is the parent's
    const childGenesis = await createLog(host, { creator: owner, domains: DOMAINS, finality: settlement, origin: copyOf(parentGenesis) })
    const child = await bound(host, childGenesis, owner, now)
    expect(await child.session.familyRootLogId()).toBe(root)

    // On the parent: the owner and a writer post to the family, and one post only to the parent
    await post(parent.session, 'from the owner', root)
    const w = await device(host, parentGenesis, writer, now)
    await post(w.session, 'from the writer', root)
    await w.session.syncWithHost()
    await post(parent.session, 'parent only')
    await parent.session.syncWithHost()
    // Only the parent is anchored: the copy's signer has not passed these posts' windows yet
    await finalize(parentGenesis.logId)
    await parent.session.syncWithHost()
    // In authored order; the owner's post first here
    const all = parent.session.familyFacts('board')
    expect(all).toHaveLength(2)
    const ownerHex = owner.publicKeyHex
    const byOwner = all.find(f => Buffer.from(f.fact.author).toString('hex') === ownerHex)!
    const family = [byOwner, all.find(f => f !== byOwner)!]

    // Following: the copy admits the family's facts under its own rules. The writer is no member of
    // the copy, so the copy refuses its post; the owner's post keeps its author and author time
    const followed = await child.session.importFamilyFacts('board', family.map(f => f.fact))
    expect(followed.map(r => r.ok)).toEqual([true, false])
    expect(followed[1]).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })
    expect(await board(child.session)).toEqual([`${owner.publicKeyHex.slice(0, 8)}:from the owner`])
    await finalize(childGenesis.logId)
    await child.session.syncWithHost()
    const final = child.session.finalCommands('board')
    expect(final[0]!.factId).toBe(family[0]!.factId)
    expect(final[0]!.authorTimeMs).toBe(family[0]!.fact.authorTime)
    // Again: the same fact, admitted once
    expect(await child.session.importFamilyFacts('board', [family[0]!.fact])).toEqual([{ factId: family[0]!.factId, ok: true, known: true }])

    // A post only for the parent is no family fact: it is not offered to the family
    const parentOnly = parent.session.finalCommands('board').filter(c => !family.some(f => f.factId === c.factId))
    expect(parentOnly).toHaveLength(1)

    // Merging: a post made on the copy for the family enters the parent with its original signature
    await post(child.session, 'made on the copy', root)
    await child.session.syncWithHost()
    await finalize(childGenesis.logId)
    await child.session.syncWithHost()
    const fromCopy = child.session.familyFacts('board').filter(f => !family.some(p => p.factId === f.factId))
    expect(fromCopy).toHaveLength(1)
    expect((await parent.session.importFamilyFacts('board', fromCopy.map(f => f.fact)))[0]).toMatchObject({ ok: true, known: false })
    expect(await board(parent.session)).toContain(`${owner.publicKeyHex.slice(0, 8)}:made on the copy`)

    // A copy of the copy is still in the family: it follows the root's facts too
    const grandGenesis = await createLog(host, { creator: owner, domains: DOMAINS, finality: settlement, origin: copyOf(childGenesis) })
    expect(grandGenesis.origin?.familyRootLogId).toBe(root)
    const grand = await bound(host, grandGenesis, owner, now)
    await post(parent.session, 'after the grand copy', root)
    await parent.session.syncWithHost()
    await finalize(parentGenesis.logId)
    await parent.session.syncWithHost()
    const newest = parent.session.familyFacts('board').find(f => f.fact.authorTime! >= grandGenesis.createdAtMs)!
    expect((await grand.session.importFamilyFacts('board', [newest.fact]))[0]).toMatchObject({ ok: true, known: false })
    // A family fact dated before the copy was created is no fact of the copy: refused, never pending
    expect((await grand.session.importFamilyFacts('board', [family[0]!.fact]))[0]).toMatchObject({ ok: false, code: 'BEFORE_GENESIS' })

    // A log outside the family refuses the facts, in the session and at the service
    const strangerGenesis = await createLog(host, { creator: owner, domains: DOMAINS, finality: settlement })
    const stranger = await bound(host, strangerGenesis, owner, now)
    expect((await stranger.session.importFamilyFacts('board', [family[0]!.fact]))[0]).toMatchObject({ ok: false, code: 'FAMILY_IMPORT_TARGET' })
    const [atService] = await host.submitEntries(strangerGenesis.logId, { domain: 'board', items: [{ publicFact: family[0]!.fact }] })
    expect(atService).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })
  }, 120_000)

  it('a copy keeping its parent\'s writers admits each refused author where its facts are authored', async () => {
    const { host, now, settlement, finalize } = anchoringHost()
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const parentGenesis = await createLog(host, { creator: owner, domains: DOMAINS, finality: settlement })
    await admitPrincipal(host, parentGenesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const parent = await bound(host, parentGenesis, owner, now)
    const root = await parent.session.familyRootLogId()
    const childGenesis = await createLog(host, { creator: owner, domains: DOMAINS, finality: settlement, origin: copyOf(parentGenesis) })
    const child = await bound(host, childGenesis, owner, now)
    const w = await device(host, parentGenesis, writer, now)
    await post(w.session, 'first by the writer', root)
    await post(w.session, 'second by the writer', root)
    await w.session.syncWithHost()
    await finalize(parentGenesis.logId)
    await parent.session.syncWithHost()
    const family = parent.session.familyFacts('board').map(f => f.fact)
    expect(family).toHaveLength(2)
    // The writer is no member of the copy: refused, until the copy's owner keeps it
    expect((await child.session.importFamilyFacts('board', family)).map(r => r.ok ? 'ok' : r.code)).toEqual(['UNAUTHORIZED', 'UNAUTHORIZED'])
    // A device of the copy that may not admit gets nowhere: the refusal stands
    const reader = createLogIdentity()
    await admitPrincipal(host, childGenesis.logId, { admitter: owner, principalHex: reader.publicKeyHex, role: 'reader' })
    const r = await device(host, childGenesis, reader, now)
    expect((await r.session.importFamilyFacts('board', family, { admitAuthors: 'writer' })).every(x => !x.ok)).toBe(true)
    const kept = await child.session.importFamilyFacts('board', family, { admitAuthors: 'writer' })
    expect(kept).toEqual(family.map(f => ({ factId: computeFactId(f), ok: true, known: false })))
    const by = writer.publicKeyHex.slice(0, 8)
    expect(await board(child.session)).toEqual([`${by}:first by the writer`, `${by}:second by the writer`])
    // Final on the copy, with the parent's fact ids and author times
    await finalize(childGenesis.logId)
    await child.session.syncWithHost()
    expect(child.session.finalCommands('board').map(c => [c.factId, c.authorTimeMs])).toEqual(family.map(f => [computeFactId(f), f.authorTime]))
    expect(child.session.finality('board').equivocations).toEqual([])
  }, 120_000)

  it('an application session writes to its family by default and imports another family log\'s facts', async () => {
    const { host, now, settlement, finalize } = anchoringHost()
    const owner = createLogIdentity()
    const parentGenesis = await createLog(host, { creator: owner, domains: DOMAINS, finality: settlement })
    const childGenesis = await createLog(host, { creator: owner, domains: DOMAINS, finality: settlement, origin: copyOf(parentGenesis) })
    const open = async (genesis: DomainLogGenesis, writeTarget?: 'family') => {
      const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, ...(writeTarget ? { writeTarget } : {}) })
      await app.sync()
      const module = `cas:sha256-${await app.cas.put(utf8(BOARD), [], 'public')}`
      expect((await app.session.bindTopic({ domain: 'board', topic: 'board', module, initialState: [] })).ok).toBe(true)
      await app.sync()
      return app
    }
    const parent = await open(parentGenesis, 'family')
    const child = await open(childGenesis)
    expect(child.familyRootLogId).toBe(parentGenesis.logId)
    const one = await parent.write('board', 'post', { text: 'one' })
    const two = await parent.write('board', 'post', { text: 'two' })
    await parent.sync()
    await finalize(parentGenesis.logId)
    await parent.sync()
    await one.finalized()
    await two.finalized()
    const first = parent.familyFacts()
    expect(first.facts).toHaveLength(2)
    expect(parent.familyFacts(first.next).facts).toHaveLength(0)
    expect((await child.importFamilyFacts(first.facts.map(f => f.fact))).map(r => r.ok)).toEqual([true, true])
    expect((child.topic('board') as { text: string }[]).map(p => p.text)).toEqual(['one', 'two'])
    // A session that writes to its log alone offers nothing to the family
    const local = await child.write('board', 'post', { text: 'local' })
    await child.sync()
    await finalize(childGenesis.logId)
    await child.sync()
    await local.finalized()
    // Imported facts keep their author times, so the copy lists them in the parent's order
    expect(child.familyFacts().facts.map(f => f.factId)).toEqual(first.facts.map(f => f.factId))
    await parent.close()
    await child.close()
  }, 120_000)
})

describe('a copy and the base facts its genesis names', () => {
  // The copy's base (`ForkBase`) folds a parent family fact into the copy's initial bindings. A
  // base fact dated at or after the copy's genesis (the same millisecond, or a parent clock ahead
  // of the service's) must not enter the copy again as an entry, by import or by direct delivery.
  for (const [name, aheadMs] of [['the same millisecond', 0], ['a parent clock ahead of the service', 30_000]] as const) {
    it(`a base fact dated at or after the copy's creation (${name}) is applied once`, async () => {
      // One clock for the service; the parent device reads it `aheadMs` ahead. It stands still
      // unless the test moves it, so a write and the copy's genesis can share a millisecond
      const clock = { t: 1_000_000 }
      const serviceNow = () => clock.t
      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: serviceNow, autoAnchor: false })
      const owner = createLogIdentity()
      const parentGenesis = await createLog(host, { creator: owner, domains: DOMAINS })
      clock.t += 10
      const parent = await bound(host, parentGenesis, owner, () => clock.t + aheadMs)
      const root = await parent.session.familyRootLogId()
      clock.t += 10
      await post(parent.session, 'in the base', root)
      await parent.session.syncWithHost()
      const [fact] = parent.session.heldFacts('board')!
      expect(fact).toBeDefined()
      expect(fact!.authorTime).toBe(clock.t + aheadMs)

      // The copy, at this same service millisecond: its base holds the post
      const forked = await parent.session.fork({ domain: 'board', scope: 'log', baseCut: 'current', lifetime: 'persistent', following: 'none' })
      const childGenesis = forked.childGenesis!
      expect(childGenesis.origin?.base?.tailCount).toBe(1)
      expect(childGenesis.origin?.base?.tailThrough?.factId).toBe(computeFactId(fact!))
      // Every base fact is dated before the copy's genesis, so the copy refuses it as any fact
      // dated before it (`BEFORE_GENESIS`)
      expect(childGenesis.createdAtMs).toBeGreaterThan(fact!.authorTime!)
      // A copy dated at its base's last fact is refused by its creator, the service and a session
      const at = fact!.authorTime!
      await expect(createLog(host, { creator: owner, domains: DOMAINS, createdAtMs: at, origin: childGenesis.origin! })).rejects.toThrow('FORK_BASE_AFTER_GENESIS')
      const { logId: _id, ...body } = { ...childGenesis, createdAtMs: at }
      const dated = { ...body, logId: computeGenesisLogId(body) }
      await expect(host.openLog({ genesis: dated })).rejects.toThrow('FORK_BASE_AFTER_GENESIS')
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      await expect(LogSession.open({ logId: dated.logId, genesis: dated, identity: owner, host, domains: dated.domains, modules: { cas, sandbox: new QuickJsSandbox() } })).rejects.toThrow('FORK_BASE_AFTER_GENESIS')
      const baseState = forked.engine.getTopicState('board')
      const by = owner.publicKeyHex.slice(0, 8)
      expect(baseState).toEqual([{ by, text: 'in the base' }])

      // A participant binds the copy at the base's state, as `branch({ shared: true })` does
      clock.t += 10
      const child = await device(host, childGenesis, owner, () => clock.t + aheadMs)
      const module = `cas:sha256-${await child.cas.put(utf8(BOARD), [], 'public')}`
      expect((await child.session.bindTopic({ domain: 'board', topic: 'board', module, initialState: baseState })).ok).toBe(true)
      expect(await board(child.session)).toEqual([`${by}:in the base`])

      // The base fact arrives again: by a family import, and straight to the copy's service
      clock.t += 10
      const again = await child.session.importFamilyFacts('board', [fact!])
      expect(again).toEqual([expect.objectContaining({ factId: computeFactId(fact!), ok: false, code: 'BEFORE_GENESIS' })])
      const [direct] = await host.submitEntries(childGenesis.logId, { domain: 'board', items: [{ publicFact: fact! }] })
      expect(direct).toMatchObject({ ok: false, code: 'BEFORE_GENESIS' })

      // Applied once: on this device, on a cold one, and on a device reopened from its store
      expect(await board(child.session)).toEqual([`${by}:in the base`])
      const cold = await device(host, childGenesis, createLogIdentity(), () => clock.t)
      expect(await board(cold.session)).toEqual([`${by}:in the base`])
      expect(child.session.heldFacts('board')).toEqual([])
      expect(cold.session.heldFacts('board')).toEqual([])
      const store = new MemoryBytesStore()
      const reopen = async () => {
        const session = await LogSession.open({ logId: childGenesis.logId, identity: owner, host, store, domains: childGenesis.domains, modules: { cas: child.cas, sandbox: new QuickJsSandbox() }, now: () => clock.t })
        await session.bootFromHost()
        return session
      }
      const stored = await reopen()
      expect(await board(stored)).toEqual([`${by}:in the base`])
      await stored.close()
      const reopened = await reopen()
      expect(await board(reopened)).toEqual([`${by}:in the base`])
      await reopened.close()
      // A later family fact of the parent still enters the copy, once
      clock.t += 10
      await post(parent.session, 'after the copy', root)
      await parent.session.syncWithHost()
      const later = parent.session.heldFacts('board')!.find(f => computeFactId(f) !== computeFactId(fact!))!
      expect((await child.session.importFamilyFacts('board', [later]))[0]).toMatchObject({ ok: true, known: false })
      expect((await child.session.importFamilyFacts('board', [later]))[0]).toMatchObject({ ok: true })
      expect(await board(child.session)).toEqual([`${by}:in the base`, `${by}:after the copy`])
      expect(await board(cold.session)).toEqual([`${by}:in the base`, `${by}:after the copy`])
      await Promise.all([parent.session.close(), child.session.close(), cold.session.close()])
    }, 120_000)
  }
})
