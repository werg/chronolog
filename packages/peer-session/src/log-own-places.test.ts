/** Places that govern themselves, as an app and its devices see them (docs/POWERS.md §3, §4): what is private to them, who decides there, and what that changes of what is final. */
import { rowIdOf } from '@chronolog/authority'
import { utf8, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it } from 'vitest'
import { admitAs, grant, member, page, type Page } from './authority-page.fixture.js'
import { createAuthorityEntry } from './authority-fold.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { finalityBinding } from './domain-records.js'
import { give } from './entries.fixture.js'
import { namedBindings } from './lane-records.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { buildLogGenesis, createLog, createLogIdentity, LogSession } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { agree, ruleStatement } from './log-session-rules.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { withPasskey } from './ordering-step.fixture.js'
import { programRef } from './program-bodies.js'
import { SEQUENCE_REGISTRY, STANDARD_USES } from './program-registry.js'
import { sequencerPolicy } from './settled-sequence.js'

const SLACK = 200, TIMING = { windowMs: 1_000, intervalMs: 0, quietMs: 0 } as const

describe('an app at a place of its own', () => {
  const open: LogApplicationSession[] = []
  afterEach(async () => { for (const app of open.splice(0)) await app.close() })
  /** The owner `ann` of a log, and others with an account and no role. */
  const world = async (...names: readonly string[]) => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), ann = createLogIdentity()
    const genesis = await createLog(host, { creator: ann, creatorAccountId: 'ann', finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }), trustedIssuers: [host.identity.publicKeyHex], powers: [] })
    const device = async (identity = createLogIdentity()) => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      open.push(app)
      await app.sync()
      return app
    }
    const owner = await device(ann), others: LogApplicationSession[] = []
    for (const name of names) {
      const key = createLogIdentity()
      await owner.admit({ key: key.id, gives: [{ may: ['role:reader'] }], as: { account: name } })
      others.push(await device(key))
    }
    return { owner, others }
  }

  it('begins it with its rule in the same entry, where its readers are its own, and without one where they aren\'t', async () => {
    const { owner } = await world()
    expect(await owner.begin('games/7', { readers: { group: 'a'.repeat(64) } })).toBeNull()
    expect(owner.rules('games/7')).toMatchObject([{ at: 'games/7', may: ['*'], ways: ['here', 'above'] }])
    const said = owner.session.heldEntries(AUTHORITY_DOMAIN)!.find(({ said }) => said.says.some(s => s.relation === 'rule'))!.said
    expect(said.says.map(s => s.relation)).toEqual(['settings', 'rule'])
    expect(owner.rules('games/7')[0]!.id).toBe(rowIdOf(said.id, 1))
    await owner.begin('hall', { readers: 'public' })
    await owner.begin('yard', { order: { signers: { holders: ['govern'] }, quietMs: SLACK, intervalMs: 0 } })
    expect([owner.rules('hall'), owner.rules('yard')]).toEqual([[], []])
    await expect(owner.begin('hall')).rejects.toMatchObject({ code: 'DOMAIN_NAME_TAKEN' })
    // With nothing of its own it is a topic like any other
    await expect(owner.begin('lawn')).rejects.toMatchObject({ code: 'AUTHORITY_UNKNOWN_DOMAIN' })
  }, 60_000)

  it('lets its own people decide there by one call for whatever it is, and nobody above without their way', async () => {
    const { owner, others: [ben, cem] } = await world('ben', 'cem') as { owner: LogApplicationSession; others: [LogApplicationSession, LogApplicationSession] }
    const everywhere = async () => { for (const app of [owner, ben, cem]) await app.sync() }
    await owner.begin('games/7', { readers: 'public' })
    for (const who of ['ben', 'cem']) await owner.session.submitAuthority([grant(`acct:${who}`, 'owner', 'topic:games/7')])
    for (const who of ['acct:ben', 'acct:cem']) await owner.addGroupMember('grp:players', who, { at: 'games/7' })
    await owner.rule({ at: 'games/7', may: ['govern'], ways: [agree({ of: 'grp:players', need: 2 })] })
    await everywhere()
    expect(await ben.whoDecides('govern', 'games/7')).toMatchObject({ shortestWaitMs: 0, rules: [{ at: 'games/7', ways: [{ people: ['acct:ben', 'acct:cem'], need: 2 }] }] })
    /** An app changes what holds there, and asks whoever decides where it has to. */
    const limit = (app: LogApplicationSession, fuel: number) => app.decided(async () => {
      const res = await app.session.submitAuthority([{ relation: 'settings', topic: 'games/7', limits: { fuel } }])
      if (!res.ok) throw Object.assign(new Error(res.code), res)
    })
    // The log's owner asks like anybody else, and has no voice in it
    const theirs = (await limit(owner, 9))!
    expect(theirs.applied).toBe(false)
    expect(owner.proposals({ at: 'games/7' })).toMatchObject([{ proposalId: theirs.proposalId, guest: true, ballots: [{ at: 'games/7', yes: 0 }] }])
    expect(owner.proposals({ at: '/' })).toEqual([])
    await owner.withdrawProposal(theirs.proposalId)
    await everywhere()
    const change = (await limit(ben, 5))!
    expect(change.applied).toBe(false)
    await everywhere()
    expect(cem.proposals({ at: 'games/7' })).toMatchObject([{ proposalId: change.proposalId, ballots: [{ at: 'games/7', yes: 1 }] }])
    expect(await cem.voice(change.proposalId, 'yes')).toMatchObject({ applied: true })
    await everywhere()
    expect(owner.session.authority!.latest().registers.domains.get('games/7')!.limits.fuel).toBe(5)
    // One person has another name at each place
    expect(ben.voterOf('games/7')).not.toBe(ben.voterOf('/'))
  }, 60_000)
})

describe('what is final', () => {
  const LIST: DomainProgram = { hash: programRef(utf8('test/list/v1')).slice('cas:sha256-'.length), reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } } }
  const POLICY = { signers: { holders: ['govern'] }, quietMs: SLACK, intervalMs: 0 } as const
  /** An owner, a writer and whoever orders `/`, or nobody. */
  const log = async (ordered: boolean) => {
    const clock = { t: 1_000_000 }, [owner, writer, sequencer] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const { genesis, entries } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, signers: withPasskey(owner),
      ...(ordered ? { settings: { '/': { order: sequencerPolicy(orderingKeyOf(sequencer).publicKeyHex, TIMING) } } } : {}),
      initialAuthority: [...admitAs(writer.publicKeyHex, 'writer'), ...admitAs(sequencer.publicKeyHex, 'reader')],
    })
    const all = [owner, writer, sequencer].map(identity => new LogSession({
      logId: genesis.logId, genesis, identity, orderingKey: orderingKeyOf(identity), gatherMs: 0, programs: [LIST],
      initialBindings: [{ topic: 'list', programHash: LIST.hash, initialState: [] }], now: () => clock.t,
    })) as [LogSession, LogSession, LogSession]
    const gossip = async () => { for (let i = 0; i < all.length; i++) for (let j = i + 1; j < all.length; j++) await reconcilePeerSessions(all[i]!, all[j]!) }
    await give(all[0], AUTHORITY_DOMAIN, entries)
    await gossip()
    clock.t += 10
    /** Another program for the topic, said by the owner at `at` and heard only now. */
    const bind = (at: number) => createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: at, assertions: [
      { relation: 'bind', topics: ['list'], module: programRef(utf8('another')), exportName: 'default', imports: {}, builtins: {}, initialState: null },
    ] })
    return { clock, all, gossip, bind }
  }
  const final = (s: LogSession) => s.finalCommands('/', { limit: 100 }).map(c => [c.factId, c.parts.map(p => p.outcome)])
  const add = (s: LogSession, input: string) => s.authorCommand({ topic: 'list', command: 'add', input }).then(({ factId }) => factId)

  it('a batch stays as it is when a program from `/` arrives that is dated before it, and nobody waits for that', async () => {
    const { clock, all, gossip, bind } = await log(true), [a, w, q] = all
    for (let i = 0; i < 2; i++) { clock.t += SLACK + 10; for (const s of all) await s.publishVotes(); await gossip(); await q.publishBatches(); await gossip() }
    clock.t += 5
    const before = clock.t
    clock.t += 5
    const x = await add(w, 'x')
    await gossip()
    clock.t += 1
    await q.publishBatches()
    await gossip()
    // Settled at once: no vote on the authority came in between
    for (const s of all) expect(s.factStatus('/', x)).toBe('final')
    const was = all.map(s => [final(s), s.finality('/').sequence!.head]), late = bind(before)
    expect(q.sequenceCertificates('/').at(-1)!.batch.authorityMs).toBeLessThan(before)
    for (const s of all) await give(s, AUTHORITY_DOMAIN, [late])
    for (const s of all) expect(s.authority!.has(late.said.id)).toBe(true)
    expect(all.map(s => [final(s), s.finality('/').sequence!.head])).toEqual(was)
    for (let i = 0; i < 2; i++) { clock.t += SLACK + 10; for (const s of all) await s.publishVotes(); await gossip(); await q.publishBatches(); await gossip() }
    for (const s of all) expect([final(s), s.finality('/').sequence!.conflicts]).toEqual([was[0]![0], []])
    expect(a.factStatus('/', x)).toBe('final')
  }, 120_000)

  it('in authors\' order nothing is before the rules are final up to its date, so what comes from `/` until then still counts', async () => {
    const { clock, all, gossip, bind } = await log(false), [a, w] = all
    const through = (s: LogSession, domain: string) => s.finality(domain).finalThroughMs ?? Number.NEGATIVE_INFINITY
    const holds = () => { for (const s of all) expect(through(s, '/')).toBeLessThanOrEqual(through(s, AUTHORITY_DOMAIN)) }
    clock.t += 5
    const before = clock.t
    clock.t += 5
    const x = await add(w, 'x')
    await gossip()
    holds()
    for (const s of all) expect(s.factStatus('/', x)).toBe('provisional')
    // It changes what the write runs, and no device had called that final
    const late = bind(before)
    await give(a, AUTHORITY_DOMAIN, [late])
    await gossip()
    for (const s of all) expect(s.authority!.registersAt(clock.t).bindingOf('list')?.module).toBe(programRef(utf8('another')))
    for (let i = 0; i < 4; i++) { clock.t += SLACK + 10; for (const s of all) await s.publishVotes(); await gossip(); holds() }
    // Once they are final, one that is dated before comes too late for good
    const later = bind(before + 1)
    for (const s of all) await give(s, AUTHORITY_DOMAIN, [later])
    for (const s of all) expect(s.factStatus(AUTHORITY_DOMAIN, later.said.id)).not.toBe('final')
    holds()
  }, 120_000)
})

describe('who orders a place that governs itself', () => {
  const NONE = { verifier: 'anchor-quorum', policy: 'none' } as const
  const order = (who: ReturnType<typeof createLogIdentity>) => finalityBinding(sequencerPolicy(orderingKeyOf(who).publicKeyHex, TIMING))
  const own = (people: string, instead?: string) => ruleStatement({ at: 'game', may: ['govern'], ways: [agree({ of: people, need: 2 }), 'above'], ...(instead === undefined ? {} : { instead }) })
  /** A page with a domain `game` that two people decide about, and another that they don't. */
  const game = () => {
    const p = page({ settings: { authority: { order: NONE }, '/': { order: NONE } } }), [ben, cem, one, other] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    p.ok(p.owner, [...admitAs(ben.publicKeyHex, null, 'ben'), ...admitAs(cem.publicKeyHex, null, 'cem'), ...admitAs(createLogIdentity().publicKeyHex, null, 'dan'),
      { relation: 'registry_entry', at: '/', name: 'sequencer', ...SEQUENCE_REGISTRY.get('sequencer')! }, { relation: 'settings', topic: '/', allows: [...STANDARD_USES, 'sequencer'].sort() }])
    p.ok(p.owner, [{ relation: 'settings', topic: 'game', readers: 'public', order: order(one) }, { relation: 'settings', topic: 'hall', readers: 'public', order: order(one) },
      grant('acct:ben', 'owner', 'topic:game'), grant('acct:cem', 'owner', 'topic:game'),
      ...['acct:ben', 'acct:cem'].map(who => member('grp:first', who)), ...['acct:ben', 'acct:dan'].map(who => member('grp:second', who)), own('grp:first')])
    let nonce = 0
    /** Ben asks and Cem agrees: what becomes of it. */
    const decide = (...assertions: AuthorityAssertion[]): string => {
      const asked = p.submit(ben, [{ relation: 'propose', nonce: (++nonce).toString(16).padStart(32, '0'), expiresAtMs: p.now() + 10_000_000, assertions }])
      if (!asked.ok) return asked.code
      const said = p.submit(cem, [{ relation: 'voice', proposalId: [...p.regs().proposals.keys()].at(-1)!, says: 'yes' }])
      return said.ok ? 'ok' : said.code
    }
    return { p, ben, one, other, decide }
  }
  const now = (p: Page) => ({ rules: p.regs().ruleAt.get('game'), segments: p.regs().domainFinality.get('game')!, hall: p.regs().domainFinality.get('hall')! })

  it('changes with the rule in one entry, and its batches bear the name of what decided it', () => {
    const { p, ben, one, other, decide } = game(), was = now(p), change = { relation: 'settings', topic: 'game', order: order(other) } as const
    expect(p.submit(ben, [change])).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS', rules: was.rules })
    expect(decide(own('grp:second', was.rules![0]), change)).toBe('ok')
    const is = now(p), decided = p.history.at(-1)!.entry.id
    expect(is.rules).not.toEqual(was.rules)
    expect(is.segments.at(-1)).toMatchObject({ verifier: order(other), by: { decided }, own: true })
    expect(is.hall).toEqual(was.hall)
    const names = namedBindings(is.segments).map(({ step }) => step)
    expect(new Set(names.map(({ hash }) => hash)).size).toBe(names.length)
    // As the headers of batches have it: 0 goes with the genesis alone
    expect(names.map(({ number }) => number)).toEqual([0, 1])
    expect(p.regs().rules.get(is.rules![0]!)!.ways).toMatchObject([{ agree: { of: 'grp:second' } }, 'above'])
    // Whoever was replaced doesn't come back
    p.ok(p.owner, [own('grp:first', is.rules![0])])
    const back = now(p)
    expect(decide({ ...change, order: order(one) })).not.toBe('ok')
    expect(now(p)).toEqual(back)
  })

  it('holds with the rule or not at all, and is said of no domain but its own', () => {
    const { p, ben, other, decide } = game(), was = now(p), rule = own('grp:second', was.rules![0])
    const device = finalityBinding(sequencerPolicy(ben.publicKeyHex, TIMING))
    // Nobody orders with the key of a device
    expect(decide(rule, { relation: 'settings', topic: 'game', order: device })).not.toBe('ok')
    expect(now(p)).toEqual(was)
    for (const topic of ['hall', '/']) expect(decide(rule, { relation: 'settings', topic, order: order(other) })).not.toBe('ok')
    expect(now(p)).toEqual(was)
  })
})
