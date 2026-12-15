// Union merges across a fork family (REDESIGN §8.5): a command fact that targets the family is valid
// in every log of it, so following a parent and merging from a copy admit the original signed facts,
// with their authors and author times, under the destination's own rules.
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { QuickJsSandbox, type PageSequenceProgram } from '@chronolog/materializer'
import { computeFactId, DomainFoldEngine, signFact, type AuthorityOracle, type DomainProgram, type FactTarget, type SignedFact } from '@chronolog/kernel'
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
import { createPageSequenceReplayObservation, verifyPageObservation } from './page-observation.js'
import { notaryPolicy } from './log-anchors.js'
import { ANYONE } from '@chronolog/authority'

const BOARD = `export default {
  reduce(state, tx) {
    const s = Array.isArray(state) ? state : [];
    return { ok: true, state: [...s, { by: tx.author.slice(0, 8), text: String(tx.payload.text) + (tx.guest === undefined ? '' : ' (as a guest)') }] };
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
  return { host, now, settlement, finalize, clock }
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

    // Following: the copy imports the family's facts under its own rules. The writer is no member of
    // the copy, so the copy refuses its post; the owner's post keeps its author and signature, and
    // folds at the import's place
    const followed = await child.session.importFamilyFacts('board', family.map(f => f.fact))
    expect(followed.map(r => r.ok)).toEqual([true, false])
    expect(followed[1]).toMatchObject({ ok: false, code: 'UNAUTHORIZED' })
    expect(await board(child.session)).toEqual([`${owner.publicKeyHex.slice(0, 8)}:from the owner`])
    await finalize(childGenesis.logId)
    await child.session.syncWithHost()
    const final = child.session.finalCommands('board')
    expect(final[0]!.imported).toEqual({ factId: family[0]!.factId, authorTimeMs: family[0]!.fact.authorTime, importerHex: ownerHex })
    expect(final[0]!.factId).toBe(followed[0]!.ok ? followed[0]!.importId : null)
    expect(final[0]!.authorHex).toBe(ownerHex)
    expect(final[0]!.authorTimeMs).toBeGreaterThan(family[0]!.fact.authorTime!)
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
    // A page-sequence statement over the parent covers its four posts and counts the merged-back one,
    // by its author (the copy's write is no longer left out)
    const posts: PageSequenceProgram = { profile: { kind: 'signed-updates' }, filter: { op: 'eq', left: { op: 'field', path: ['input', 'text'] }, right: { op: 'literal', value: 'made on the copy' } }, output: { kind: 'tally', key: { op: 'field', path: ['author'] } } }
    const merged = await verifyPageObservation(await createPageSequenceReplayObservation({ genesis: parentGenesis, domain: 'board', program: posts, facts: parent.session.heldFacts('board')! }))
    expect([merged.coverage.count, merged.result.value]).toEqual([4, { [bytesToHex(sha256Sync(owner.publicKey))]: 1 }])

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

  it('a copy keeping its parent\'s writers admits each author before its imports', async () => {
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
    expect(kept).toEqual(family.map(f => ({ factId: computeFactId(f), ok: true, known: false, importId: expect.stringMatching(/^[0-9a-f]{64}$/u) })))
    const by = writer.publicKeyHex.slice(0, 8)
    expect(await board(child.session)).toEqual([`${by}:first by the writer`, `${by}:second by the writer`])
    // Final on the copy, naming the parent's fact ids and author times
    await finalize(childGenesis.logId)
    await child.session.syncWithHost()
    expect(child.session.finalCommands('board').map(c => [c.imported?.factId, c.imported?.authorTimeMs])).toEqual(family.map(f => [computeFactId(f), f.authorTime]))
    expect(child.session.finality('board').equivocations).toEqual([])
  }, 120_000)

  it('only a member writing the topic imports, and only a command its author may write here', async () => {
    const { host, now, settlement, finalize } = anchoringHost()
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const reader = createLogIdentity()
    const parentGenesis = await createLog(host, { creator: owner, domains: DOMAINS, finality: settlement })
    await admitPrincipal(host, parentGenesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const parent = await bound(host, parentGenesis, owner, now)
    const root = await parent.session.familyRootLogId()
    const childGenesis = await createLog(host, { creator: owner, domains: DOMAINS, finality: settlement, origin: copyOf(parentGenesis) })
    const child = await bound(host, childGenesis, owner, now)
    await admitPrincipal(host, childGenesis.logId, { admitter: owner, principalHex: reader.publicKeyHex, role: 'reader' })
    const w = await device(host, parentGenesis, writer, now)
    await post(w.session, 'by the writer', root)
    await post(parent.session, 'by the owner', root)
    await w.session.syncWithHost()
    await parent.session.syncWithHost()
    await finalize(parentGenesis.logId)
    await parent.session.syncWithHost()
    const of = (who: LogPrincipalIdentity) => parent.session.familyFacts('board').find(f => Buffer.from(f.fact.author).toString('hex') === who.publicKeyHex)!
    const importBy = (who: LogPrincipalIdentity, fact: ReturnType<typeof of>['fact']) => signFact({ v: 1, author: who.publicKey, authorTime: now(), target: { kind: 'log', logId: childGenesis.logId }, label: 'public', parts: [{ kind: 'import', fact }] }, who.signingSeed)
    // A reader of the copy imports the owner's command; the owner imports a command by a non-member
    const byReader = importBy(reader, of(owner).fact)
    const ofOutsider = importBy(owner, of(writer).fact)
    // The service refuses both
    expect(await host.submitEntries(childGenesis.logId, { domain: 'board', items: [{ publicFact: byReader }] })).toMatchObject([{ ok: false, code: 'UNAUTHORIZED' }])
    expect(await host.submitEntries(childGenesis.logId, { domain: 'board', items: [{ publicFact: ofOutsider }] })).toMatchObject([{ ok: false, code: 'UNAUTHORIZED' }])
    // A peer passing them on gets no further: the fold of every replica refuses them
    await child.session.ingestPeerFacts('board', [byReader, ofOutsider])
    const outcome = (fact: typeof byReader) => child.session.provisionalCommands('board').find(c => c.factId === computeFactId(fact))?.parts[0]
    expect(outcome(byReader)).toMatchObject({ outcome: 'rejected', reason: 'UNAUTHORIZED_IMPORT:board' })
    expect(outcome(ofOutsider)).toMatchObject({ outcome: 'rejected', reason: expect.stringMatching(/^UNAUTHORIZED_WRITE/u) })
    expect(await board(child.session)).toEqual([])
    // A command written in the copy is its own: never imported there, at the service or from a peer
    await post(child.session, 'on the copy', root)
    await child.session.syncWithHost()
    await finalize(childGenesis.logId)
    await child.session.syncWithHost()
    const own = child.session.familyFacts('board').find(f => f.fact.target.kind === 'family' && f.fact.target.logId === childGenesis.logId)!
    const ownAgain = importBy(owner, own.fact)
    expect(await host.submitEntries(childGenesis.logId, { domain: 'board', items: [{ publicFact: ownAgain }] })).toMatchObject([{ ok: false, code: 'FAMILY_IMPORT_OWN' }])
    expect((await child.session.ingestPeerFacts('board', [ownAgain])).rejected).toBe(1)
    expect(await board(child.session)).toEqual([`${owner.publicKeyHex.slice(0, 8)}:on the copy`])
    // A refused import takes nothing: the owner's own import of the command holds
    expect((await child.session.importFamilyFacts('board', [of(owner).fact]))[0]).toMatchObject({ ok: true, known: false })
    expect(await board(child.session)).toEqual([`${owner.publicKeyHex.slice(0, 8)}:on the copy`, `${owner.publicKeyHex.slice(0, 8)}:by the owner`])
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

      // The base fact arrives again: by a family import, and straight to the copy's service, as
      // itself (the root's command enters a copy only as an import) and in an import
      clock.t += 10
      const again = await child.session.importFamilyFacts('board', [fact!])
      expect(again).toEqual([expect.objectContaining({ factId: computeFactId(fact!), ok: false, code: 'BEFORE_GENESIS' })])
      const [direct] = await host.submitEntries(childGenesis.logId, { domain: 'board', items: [{ publicFact: fact! }] })
      expect(direct).toMatchObject({ ok: false, code: 'FAMILY_NOT_HOME' })
      const carried = signFact({ v: 1, author: owner.publicKey, authorTime: clock.t + aheadMs, target: { kind: 'log', logId: childGenesis.logId }, label: 'public', parts: [{ kind: 'import', fact: fact! }] }, owner.signingSeed)
      const [imported] = await host.submitEntries(childGenesis.logId, { domain: 'board', items: [{ publicFact: carried }] })
      expect(imported).toMatchObject({ ok: false, code: 'BEFORE_GENESIS' })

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

describe('following a parent after the copy has written', () => {
  // A parent offers its copies only final commands, so a followed command is always at least one
  // window old. The copy imports it at a place of its own (an import its device signs now), so its
  // signer having passed the command's original window never loses it
  async function parentAndCopy() {
    const { host, now, finalize, clock, settlement } = anchoringHost()
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const parentGenesis = await createLog(host, { creator: owner, domains: DOMAINS, finality: settlement })
    await admitPrincipal(host, parentGenesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const parent = await bound(host, parentGenesis, owner, now)
    const root = await parent.session.familyRootLogId()
    const childGenesis = await createLog(host, { creator: owner, domains: DOMAINS, finality: settlement, origin: copyOf(parentGenesis) })
    const child = await bound(host, childGenesis, owner, now)
    /** Final on both logs: each signer passed every window. */
    const settleBoth = async () => {
      await finalize(parentGenesis.logId)
      await finalize(childGenesis.logId)
      await parent.session.syncWithHost()
      await child.session.syncWithHost()
    }
    return { host, now, clock, finalize, settleBoth, owner, writer, parentGenesis, parent, root, childGenesis, child }
  }
  const reopened = async (host: LogService, genesis: DomainLogGenesis, who: LogPrincipalIdentity, store: MemoryBytesStore, cas: ContentAddressedStore, now: () => number) => {
    const session = await LogSession.open({ logId: genesis.logId, identity: who, host, store, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
    await session.bootFromHost()
    return session
  }

  it('a final parent write enters a copy that wrote after it, on every replica', async () => {
    const { host, now, finalize, settleBoth, owner, parent, root, childGenesis, child } = await parentAndCopy()
    await post(parent.session, 'A on the parent', root)
    await parent.session.syncWithHost()
    await post(child.session, 'B on the copy')
    await child.session.syncWithHost()
    await settleBoth()
    const [a] = parent.session.familyFacts('board')
    // A is final on the parent, and the copy's signer passed A's window (B, after it, is final)
    expect(parent.session.factStatus('board', a!.factId)).toBe('final')
    expect(child.session.finality('board').finalThroughMs).toBeGreaterThan(a!.authorTimeMs)
    const [imported] = await child.session.importFamilyFacts('board', [a!.fact])
    expect(imported).toMatchObject({ factId: a!.factId, ok: true, known: false })
    await finalize(childGenesis.logId)
    await child.session.syncWithHost()
    const by = owner.publicKeyHex.slice(0, 8)
    const expected = [`${by}:B on the copy`, `${by}:A on the parent`]
    expect(await board(child.session)).toEqual(expected)
    // Kept by an import of the copy's own, final there, naming the original
    expect(imported).toEqual({ factId: a!.factId, ok: true, known: false, importId: expect.stringMatching(/^[0-9a-f]{64}$/u) })
    const importId = imported!.ok ? imported!.importId! : ''
    expect(child.session.factStatus('board', importId)).toBe('final')
    const final = child.session.finalCommands('board').find(c => c.factId === importId)!
    expect(final).toMatchObject({ authorHex: owner.publicKeyHex, imported: { factId: a!.factId, authorTimeMs: a!.authorTimeMs }, parts: [{ outcome: 'accepted' }] })
    // Every replica folds it alike: a cold one, and one reopened from its store
    const cold = await device(host, childGenesis, createLogIdentity(), now)
    expect(await board(cold.session)).toEqual(expected)
    const store = new MemoryBytesStore()
    const stored = await reopened(host, childGenesis, owner, store, child.cas, now)
    expect(await board(stored)).toEqual(expected)
    await stored.close()
    const again = await reopened(host, childGenesis, owner, store, child.cas, now)
    expect(await board(again)).toEqual(expected)
    // Following again finds it held: once
    expect(await again.importFamilyFacts('board', [a!.fact])).toEqual([{ factId: a!.factId, ok: true, known: true }])
    await again.close()
    await Promise.all([parent.session.close(), child.session.close(), cold.session.close()])
  }, 120_000)

  it('an admission and the imports it lets in hold whatever the copy\'s signer closes between them', async () => {
    const { host, clock, settleBoth, writer, parentGenesis, root, childGenesis, child, now } = await parentAndCopy()
    const w = await device(host, parentGenesis, writer, now)
    await post(w.session, 'by the writer', root)
    await w.session.syncWithHost()
    await post(child.session, 'on the copy')
    await child.session.syncWithHost()
    await settleBoth()
    await w.session.syncWithHost()
    const family = w.session.familyFacts('board').map(f => f.fact)
    expect(family).toHaveLength(1)
    // The copy's signer lists the admission and closes its window before the imports are sent
    const submitAuthorityFact = host.submitAuthorityFact.bind(host)
    let anchoredBetween = 0
    host.submitAuthorityFact = async (...args) => {
      const res = await submitAuthorityFact(...args)
      await host.anchor(childGenesis.logId)
      clock.t += SLACK + 1
      await host.anchor(childGenesis.logId)
      anchoredBetween++
      return res
    }
    const kept = await child.session.importFamilyFacts('board', family, { admitAuthors: 'writer' })
    host.submitAuthorityFact = submitAuthorityFact
    expect(anchoredBetween).toBe(1)
    expect(kept).toMatchObject([{ factId: computeFactId(family[0]!), ok: true, known: false }])
    await settleBoth()
    const by = writer.publicKeyHex.slice(0, 8)
    expect(await board(child.session)).toEqual([`${child.session.identity.publicKeyHex.slice(0, 8)}:on the copy`, `${by}:by the writer`])
    expect(kept).toEqual([{ factId: computeFactId(family[0]!), ok: true, known: false, importId: expect.stringMatching(/^[0-9a-f]{64}$/u) }])
    expect(child.session.finalCommands('board').at(-1)).toMatchObject({ authorHex: writer.publicKeyHex, parts: [{ outcome: 'accepted' }] })
    // The admission held: the writer is a member of the copy from before its import
    expect(child.session.authority!.can(writer.publicKeyHex, 'write', 'board', Number.MAX_SAFE_INTEGER)).toBe(true)
    await Promise.all([w.session.close(), child.session.close()])
  }, 120_000)

  it('a command this log refuses is never reported imported', async () => {
    const { now, settleBoth, owner, parent, root, child } = await parentAndCopy()
    // A command of the parent's own, signed early but never sent, then the parent's signer passes its window
    const early = signFact({ v: 1, author: owner.publicKey, authorTime: now(), target: { kind: 'family', rootLogId: root }, label: 'public',
      parts: [{ kind: 'command', topic: 'board', command: 'post', input: { text: 'too late' } }], nonce: new Uint8Array(12) }, owner.signingSeed)
    await post(parent.session, 'after it', root)
    await parent.session.syncWithHost()
    await settleBoth()
    // Merging it into its own log delivers it as itself: refused as late, and said so
    const [res] = await parent.session.importFamilyFacts('board', [early])
    expect(res).toMatchObject({ factId: computeFactId(early), ok: false, code: 'late' })
    expect(parent.session.factStatus('board', computeFactId(early))).toBe('refused')
    expect(await board(parent.session)).toEqual([`${owner.publicKeyHex.slice(0, 8)}:after it`])
    await Promise.all([parent.session.close(), child.session.close()])
  }, 120_000)

  it('an imported guest command counts toward the guest limits in the import\'s window', async () => {
    const { host, clock, now, settleBoth, writer, parentGenesis, root, childGenesis, child, owner } = await parentAndCopy()
    const WINDOW = 20_000
    // The copy lets anyone write the board as a guest: one fact per key per window
    const copyApp = await LogApplicationSession.open({ genesis: childGenesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    await copyApp.sync()
    await copyApp.defineRole('guest', { label: 'Guest', caps: ['read', 'write'] })
    await copyApp.grant({ subject: ANYONE, role: 'guest', target: 'topic:board' })
    await copyApp.setGuestLimits({ windowMs: WINDOW, perKey: 1 })
    await copyApp.close()
    // The writer, a member of the parent only, writes twice in windows far apart
    const w = await device(host, parentGenesis, writer, now)
    await post(w.session, 'first', root)
    await w.session.syncWithHost()
    clock.t += 3 * WINDOW
    await post(w.session, 'second', root)
    await w.session.syncWithHost()
    await settleBoth()
    await w.session.syncWithHost()
    const family = w.session.familyFacts('board').map(f => f.fact)
    expect(family).toHaveLength(2)
    expect(Math.floor(family[0]!.authorTime! / WINDOW)).not.toBe(Math.floor(family[1]!.authorTime! / WINDOW))
    // Imported now, both are the writer's guest writes in one window: the second is past the limit
    await child.session.syncWithHost()
    const results = await child.session.importFamilyFacts('board', family)
    expect(results.map(r => r.ok ? 'ok' : r.code)).toEqual(['ok', 'quota'])
    await settleBoth()
    const by = writer.publicKeyHex.slice(0, 8)
    expect(await board(child.session)).toEqual([`${by}:first (as a guest)`])
    const cold = await device(host, childGenesis, createLogIdentity(), now)
    expect(await board(cold.session)).toEqual([`${by}:first (as a guest)`])
    await Promise.all([w.session.close(), child.session.close(), cold.session.close()])
  }, 120_000)

  it('an import folds once on every replica: warm, from a checkpoint, replaying the log and reopened', async () => {
    const { host, now, finalize, settlement } = anchoringHost()
    const owner = createLogIdentity()
    const parentGenesis = await createLog(host, { creator: owner, domains: DOMAINS, finality: settlement })
    const childGenesis = await createLog(host, { creator: owner, domains: DOMAINS, finality: settlement, origin: copyOf(parentGenesis) })
    const open = async (genesis: DomainLogGenesis, identity: LogPrincipalIdentity, options: { readonly store?: MemoryBytesStore; readonly trust?: 'none' } = {}) => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store: options.store ?? new MemoryBytesStore(), syncIntervalMs: 0, now, writeTarget: 'family',
        ...(options.trust !== undefined ? { checkpoints: { trust: options.trust } } : {}) })
      await app.caughtUp()
      return app
    }
    const bind = async (app: LogApplicationSession) => {
      const module = `cas:sha256-${await app.cas.put(utf8(BOARD), [], 'public')}`
      expect((await app.session.bindTopic({ domain: 'board', topic: 'board', module, initialState: [] })).ok).toBe(true)
      await app.sync()
    }
    const parent = await open(parentGenesis, owner)
    await bind(parent)
    const childStore = new MemoryBytesStore()
    const child = await open(childGenesis, owner, { store: childStore })
    await bind(child)
    const settle = async () => {
      await parent.sync(); await child.sync()
      await finalize(parentGenesis.logId); await finalize(childGenesis.logId)
      await parent.sync(); await child.sync()
    }
    await parent.write('board', 'post', { text: 'A' })
    await parent.sync()
    await child.write('board', 'post', { text: 'B' })
    await settle()
    const [a] = parent.familyFacts().facts
    expect(child.session.finality('board').finalThroughMs).toBeGreaterThan(a!.fact.authorTime!)
    const [imported] = await child.importFamilyFacts([a!.fact])
    expect(imported).toMatchObject({ ok: true, known: false })
    await settle()
    const texts = (app: LogApplicationSession) => (app.topic('board') as { text: string }[]).map(p => p.text)
    expect(texts(child)).toEqual(['B', 'A'])
    // A checkpoint of the copy after the import, then a second import of A that some device made
    await child.publishCheckpoint('board')
    const second = signFact({ v: 1, author: owner.publicKey, authorTime: now(), target: { kind: 'log', logId: childGenesis.logId }, label: 'public', parts: [{ kind: 'import', fact: a!.fact }] }, owner.signingSeed)
    const [stored] = await host.submitEntries(childGenesis.logId, { domain: 'board', items: [{ publicFact: second }] })
    expect(stored).toMatchObject({ ok: true })
    await settle()
    const secondId = computeFactId(second)
    const refusedAgain = (app: LogApplicationSession) => app.session.finalCommands('board').find(c => c.factId === secondId)?.parts[0]
    expect(refusedAgain(child)).toMatchObject({ outcome: 'rejected', reason: `FAMILY_IMPORT_DUPLICATE:${a!.factId}` })
    expect(texts(child)).toEqual(['B', 'A'])
    // A reader from the checkpoint (which carries the imports it folded), one replaying the log, and the copy reopened
    const fromCheckpoint = await open(childGenesis, createLogIdentity())
    expect(fromCheckpoint.session.checkpointBaseOf('board')).toBeDefined()
    expect(texts(fromCheckpoint)).toEqual(['B', 'A'])
    expect(refusedAgain(fromCheckpoint)).toMatchObject({ outcome: 'rejected', reason: `FAMILY_IMPORT_DUPLICATE:${a!.factId}` })
    const replaying = await open(childGenesis, createLogIdentity(), { trust: 'none' })
    expect(replaying.session.checkpointBaseOf('board')).toBeUndefined()
    expect(texts(replaying)).toEqual(['B', 'A'])
    expect(refusedAgain(replaying)).toMatchObject({ outcome: 'rejected' })
    await child.close()
    const reopenedChild = await open(childGenesis, owner, { store: childStore })
    expect(texts(reopenedChild)).toEqual(['B', 'A'])
    expect((await reopenedChild.importFamilyFacts([a!.fact]))[0]).toMatchObject({ ok: true, known: true })
    // A page-sequence statement over the copy's facts states what its fold took: B as itself and A
    // once (the second import of it makes no row), by A's author, on the replaying and reopened replicas
    const where = (filter: PageSequenceProgram['filter']): PageSequenceProgram => ({ profile: { kind: 'signed-updates' }, filter, output: { kind: 'count' } })
    const posts = where({ op: 'eq', left: { op: 'field', path: ['command'] }, right: { op: 'literal', value: 'post' } })
    const imports = where({ op: 'exists', path: ['imported'] })
    const statement = async (app: LogApplicationSession, program: PageSequenceProgram) => {
      const facts = app.session.heldFacts('board')!
      expect(facts).toHaveLength(3)
      const verified = await verifyPageObservation(await createPageSequenceReplayObservation({ genesis: childGenesis, domain: 'board', program, facts }))
      return [verified.coverage.count, verified.result.value]
    }
    for (const app of [replaying, reopenedChild]) {
      expect(await statement(app, posts)).toEqual([3, 2])
      expect(await statement(app, imports)).toEqual([3, 1])
    }
    await Promise.all([parent.close(), fromCheckpoint.close(), replaying.close(), reopenedChild.close()])
  }, 120_000)
})

describe('the fold applies a family command once, as itself or imported', () => {
  const ROOT = 'ab'.repeat(32)
  const COPY = 'cd'.repeat(32)
  const author = createLogIdentity()
  const importer = createLogIdentity()
  const program: DomainProgram = { hash: '2'.repeat(64), reduce: (state, _command, input) => ({ state: [...((state as unknown[] | null) ?? []), input] }) }
  const oracle: AuthorityOracle = { can: () => true, isSealed: () => false, fuelBudget: () => ({ mode: 'metered', max: 10_000 }) }
  /** The fold of the family root, or of its copy. */
  const engine = (logId = ROOT) => {
    const e = new DomainFoldEngine({ domain: 'board', label: 'public', isDefaultDomain: true, topics: ['board'], logId, familyRootLogId: ROOT })
    e.registerProgram(program)
    e.bindInitial('board', program.hash, [])
    return e
  }
  const apply = async (e: DomainFoldEngine, facts: readonly SignedFact[]) =>
    (await e.applyBatch({ facts, authorityPosition: 0, authority: oracle, statementTimeMs: 0, isSettled: true, height: 1 })).outcomes.map(o => [o.status, o.reason])
  const command = (text: string, target: FactTarget) => signFact({ v: 1, author: author.publicKey, authorTime: 10, target, label: 'public',
    parts: [{ kind: 'command', topic: 'board', command: 'post', input: { text } }] }, author.signingSeed)
  /** An import some device signed by hand, past every check a service or session makes. */
  const importOf = (fact: SignedFact, authorTime: number, logId = ROOT) => signFact({ v: 1, author: importer.publicKey, authorTime, target: { kind: 'log', logId }, label: 'public',
    parts: [{ kind: 'import', fact }] }, importer.signingSeed)
  const posts = (e: DomainFoldEngine) => e.exportState().topics.map(([, , state]) => state)

  it('a hand-signed import of a command the fold holds as itself is refused, also from a checkpoint', async () => {
    // The root's own command, then an import of it into the root
    const own = command('own', { kind: 'family', rootLogId: ROOT })
    const ownId = computeFactId(own)
    const e = engine()
    expect(await apply(e, [own])).toEqual([['accepted', undefined]])
    expect(await apply(e, [importOf(own, 20)])).toEqual([['rejected', `FAMILY_IMPORT_OWN:${ownId}`]])
    expect(posts(e)).toEqual([[{ text: 'own' }]])
    // Only imports are remembered: a log's own commands add nothing to its state
    expect(e.exportState().imported).toBeUndefined()
    // A replica from a checkpoint of that fold refuses it alike
    const restored = engine()
    restored.importState(e.exportState())
    expect(restored.computeStateRoot()).toBe(e.computeStateRoot())
    expect(await apply(restored, [importOf(own, 30)])).toEqual([['rejected', `FAMILY_IMPORT_OWN:${ownId}`]])
    expect(posts(restored)).toEqual([[{ text: 'own' }]])
    // A copy's own command, then an import of it into the copy
    const mine = command('mine', { kind: 'family', rootLogId: ROOT, logId: COPY })
    const c = engine(COPY)
    expect(await apply(c, [mine, importOf(mine, 20, COPY)])).toEqual([['accepted', undefined], ['rejected', `FAMILY_IMPORT_OWN:${computeFactId(mine)}`]])
    expect(posts(c)).toEqual([[{ text: 'mine' }]])
    // The other way round: the copy's command imported into the root, then taken there as itself
    const f = engine()
    expect(await apply(f, [importOf(mine, 20), mine])).toEqual([['accepted', undefined], ['rejected', `FAMILY_NOT_HOME:${computeFactId(mine)}`]])
    expect(posts(f)).toEqual([[{ text: 'mine' }]])
    expect(f.exportState().imported).toEqual([computeFactId(mine)])
    // The root's command reaches the copy only as an import
    expect(await apply(engine(COPY), [own])).toEqual([['rejected', `FAMILY_NOT_HOME:${ownId}`]])
  })
})
