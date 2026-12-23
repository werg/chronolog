import { bytesToHex, principalIdHexSync, sha256Sync, utf8 } from '@chronolog/canonical'
import { PAGE } from '@chronolog/authority'
import type { DomainProgram, SignedFact } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { AUTHORITY_DOMAIN, AuthorityRegisters, admitAs, applyAuthorityFact, authorityPrincipals, createAuthorityFact, delegatedGrants, isJoined, evaluateAuthority, type AuthorityAssertion } from './datalog-authority.js'
import { anchorBinding, finalityBinding } from './domain-records.js'
import { committeePolicy, notaryPolicy } from './log-anchors.js'
import { memoryFrameLanePair, PeerFactLink, reconcilePeerSessions } from './log-peer-facts.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { buildLogGenesis, createLogIdentity, LogService, LogSession } from './log-session.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { stepFacts, withPasskey } from './ordering-step.fixture.js'
import { joinCommittee } from './sequence-member.js'
import { sequencerPolicy } from './settled-sequence.js'

/** The key that orders a domain signs its batches and nothing else (docs/SOVEREIGN_DOMAINS.md §3). */

const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const TIMES = { slackMs: 200, intervalMs: 0 } as const
const T0 = 1_000_000
const owner = createLogIdentity(), member = createLogIdentity(), service = createLogIdentity(), orders = createLogIdentity()
const pid = (k: { readonly publicKeyHex: string; readonly publicKey: Uint8Array }) => `pid:${principalIdHexSync(k.publicKey)}`

type Extra = Partial<Parameters<typeof buildLogGenesis>[0]>
const logOf = (orderer: string, extra: Extra = {}) => buildLogGenesis({
  creator: owner, creatorAccountId: 'owner', signers: withPasskey(owner), createdAtMs: T0, finality: { signers: { roles: ['owner'] }, ...TIMES }, trustedIssuers: [service.publicKeyHex],
  domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'], finality: sequencerPolicy(orderer) }], ...extra,
})

/** The log's authority, one fact by the owner after another, and steps that name who orders (`names`); the answer is the refusal's code, or null. */
function authority(genesis: ReturnType<typeof logOf>['genesis']) {
  const g = authorityGenesisOf(genesis)
  let regs = AuthorityRegisters.initial(g), at = T0
  const take = (fact: SignedFact, t: number): string | null => {
    const res = applyAuthorityFact(g, regs, evaluateAuthority(g, regs), fact, t)
    if (res.ok) regs = res.registers
    return res.ok ? null : res.code
  }
  const fact = (assertions: readonly AuthorityAssertion[], author = owner): string | null => {
    at += 10
    return take(createAuthorityFact({ logId: g.logId, author, authorTimeMs: at, assertions }), at)
  }
  const names = (key: string): string | null => {
    at += 10
    const kept = regs, [ask, say] = stepFacts(g.logId, owner, regs.signers.step, { notes: finalityBinding(sequencerPolicy(key)) }, at)
    const refused = take(ask, at) ?? take(say, at + 1)
    if (refused !== null) regs = kept
    return refused
  }
  return { fact, names }
}

describe('a key that orders a domain', () => {
  it('is refused in a genesis that uses it for anything else', async () => {
    expect(() => logOf(orders.publicKeyHex)).not.toThrow()
    const shared = [
      () => logOf(owner.publicKeyHex),
      () => logOf(service.publicKeyHex),
      () => logOf(orders.publicKeyHex, { grants: [{ subject: pid(orders), role: 'reader', target: PAGE }] }),
      () => logOf(orders.publicKeyHex, { finality: notaryPolicy(orders.publicKeyHex, TIMES) }),
      () => logOf(orders.publicKeyHex, { finality: committeePolicy([{ key: orders.publicKeyHex, weight: 2 }, owner.publicKeyHex], 'majority', TIMES) }),
    ]
    for (const make of shared) expect(make).toThrow('ORDERING_KEY_IN_USE')
  })

  it('is let in by no fact, and gets no role or group, while it orders and after', () => {
    const { fact, names } = authority(logOf(orders.publicKeyHex).genesis), next = createLogIdentity()
    const uses: readonly (readonly AuthorityAssertion[])[] = [
      admitAs(orders.publicKeyHex, 'reader'),
      [{ relation: 'admit', principalHex: orders.publicKeyHex }],
      [{ relation: 'grant', subject: pid(orders), role: 'reader', target: PAGE }],
      [{ relation: 'group_member', group: 'grp:team', member: pid(orders) }],
      [{ relation: 'domain_finality', domain: AUTHORITY_DOMAIN, verifier: anchorBinding(notaryPolicy(orders.publicKeyHex, TIMES)) }],
    ]
    for (const use of uses) expect(fact(use)).toBe('ORDERING_KEY_IN_USE')
    expect(names(next.publicKeyHex)).toBeNull()
    for (const use of uses) expect(fact(use)).toBe('ORDERING_KEY_IN_USE')
    // Everybody else gets in as before
    expect(fact(admitAs(member.publicKeyHex, 'writer'))).toBeNull()
  })

  it('is removed by no fact that removes a device, so that it can still be replaced', () => {
    const { fact, names } = authority(logOf(orders.publicKeyHex).genesis), next = createLogIdentity()
    expect(fact([{ relation: 'revoke_device', principalHex: orders.publicKeyHex }])).toBe('ORDERING_KEY_IN_USE')
    expect(names(next.publicKeyHex)).toBeNull()
    expect(fact([{ relation: 'revoke_device', principalHex: orders.publicKeyHex }])).toBe('ORDERING_KEY_IN_USE')
  })

  it('does not let itself in, on a page open to anyone', () => {
    const { fact } = authority(logOf(orders.publicKeyHex, { grants: [{ subject: '@anyone', role: 'reader', target: PAGE }] }).genesis)
    expect(fact([{ relation: 'open_join' }], orders)).toBe('ORDERING_KEY_IN_USE')
    expect(fact([{ relation: 'open_join' }], member)).toBeNull()
  })

  it('is refused by a rule that names a device, one that was removed, a signer of closings or one who signs guests in', () => {
    const closer = createLogIdentity(), { fact, names } = authority(logOf(orders.publicKeyHex, { finality: committeePolicy([closer.publicKeyHex], 1, TIMES) }).genesis)
    expect(fact(admitAs(member.publicKeyHex, 'reader'))).toBeNull()
    expect(names(member.publicKeyHex)).toBe('ORDERING_KEY_IN_USE')
    expect(fact([{ relation: 'revoke_device', principalHex: member.publicKeyHex }])).toBeNull()
    for (const key of [member, owner, closer, service]) expect(names(key.publicKeyHex)).toBe('ORDERING_KEY_IN_USE')
    expect(names(createLogIdentity().publicKeyHex)).toBeNull()
  })

  it('gets nothing from another log that lists it: a delegation passes over it, and a rule that names a listed device is refused', () => {
    const { genesis } = logOf(orders.publicKeyHex), g = authorityGenesisOf(genesis), made = AuthorityRegisters.initial(g)
    const listed = new Map([orders, member].map(k => [k.publicKeyHex, { deviceHex: k.publicKeyHex, role: 'writer' }]))
    made.delegations.set('org', { importAlias: 'org', viewName: 'members', map: { writer: 'writer' }, max: 'writer' } as never)
    made.imports.set('org', { cutTimeMs: T0, grants: listed } as never)
    const regs = made.clone()
    expect([isJoined(regs, member.publicKeyHex), isJoined(regs, orders.publicKeyHex), authorityPrincipals(regs).has(orders.publicKeyHex)]).toEqual([true, false, false])
    expect(delegatedGrants(regs).map(([subject]) => subject)).toEqual([pid(member)])
    // Also where the list came before the rule, and gave the key nothing yet
    const later = made.clone(), rule = later.delegations.get('org')!
    later.domainFinality.delete('notes')
    later.delegations.delete('org')
    expect(isJoined(later, orders.publicKeyHex)).toBe(false)
    const ordered = later.clone()
    ordered.domainFinality.set('notes', made.domainFinality.get('notes')!)
    expect(isJoined(ordered, orders.publicKeyHex)).toBe(false)
    const taken = ordered.clone()
    taken.delegations.set('org', rule)
    expect(delegatedGrants(taken).map(([subject]) => subject)).toEqual([pid(member)])
    const [ask, say] = stepFacts(g.logId, owner, regs.signers.step, { notes: finalityBinding(sequencerPolicy(member.publicKeyHex)) }, T0 + 10)
    const asked = applyAuthorityFact(g, regs, evaluateAuthority(g, regs), ask, T0 + 10)
    if (!asked.ok) throw new Error(asked.reason)
    expect(applyAuthorityFact(g, asked.registers, evaluateAuthority(g, asked.registers), say, T0 + 11)).toMatchObject({ ok: false, code: 'ORDERING_KEY_IN_USE' })
  })

  it('is refused by the service that is to hold such a log', async () => {
    const host = new LogService({ identity: service, store: new MemoryBytesStore(), now: () => T0 })
    const { genesis } = logOf(orders.publicKeyHex)
    await expect(host.openLog({ genesis: { ...genesis, creatorPublicKeyHex: orders.publicKeyHex } })).rejects.toThrow()
    await expect(host.openLog({ genesis })).resolves.toBeDefined()
  })
})

describe('a session that orders', () => {
  const log = () => {
    const clock = { t: T0 }
    const { genesis, facts } = logOf(orderingKeyOf(member).publicKeyHex, {
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'], finality: sequencerPolicy(orderingKeyOf(member).publicKeyHex, { windowMs: 5_000, intervalMs: 0 }) }],
      initialAuthority: admitAs(member.publicKeyHex, 'writer'),
    })
    const open = (identity: typeof owner, orderingKey?: typeof owner) => new LogSession({
      logId: genesis.logId, genesis, identity, ...(orderingKey !== undefined ? { orderingKey } : {}), domains: genesis.domains, programs: [LIST],
      initialBindings: [{ domain: 'notes', topic: 'list', programHash: LIST.hash, initialState: [] }], now: () => clock.t,
    })
    const settle = async (...on: readonly [LogSession, LogSession]) => {
      for (let i = 0; i < 3; i++) {
        clock.t += TIMES.slackMs + 10
        for (const s of on) await s.publishAnchors()
        await reconcilePeerSessions(...on)
        for (const s of on) await s.publishBatches()
        await reconcilePeerSessions(...on)
      }
    }
    return { clock, facts, open, settle }
  }

  it('writes with its identity and signs batches with the other key; a device of the same identity without it orders nothing', async () => {
    const { facts, open, settle } = log()
    const a = open(owner), without = open(member), q = open(member, orderingKeyOf(member))
    await a.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
    const { factId } = await a.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input: 'x' })
    await reconcilePeerSessions(a, without)
    await settle(a, without)
    expect([without.orderingKey, a.factStatus('notes', factId), a.finality('notes').sequence!.height]).toEqual([null, 'provisional', 0])
    await reconcilePeerSessions(a, q)
    const own = await q.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input: 'y' })
    await settle(a, q)
    expect([factId, own.factId].map(id => a.factStatus('notes', id))).toEqual(['final', 'final'])
    expect(a.finality('notes').policy).toBeNull()
    expect(a.finality('notes').sequence!.policy!.members).toEqual([orderingKeyOf(member).publicKeyHex])
    expect(a.finalCommand('notes', own.factId)).toMatchObject({ authorHex: member.publicKeyHex })
  })

  it('a stolen ordering key writes nothing and changes nothing in the authority', async () => {
    const { facts, open, settle } = log()
    const a = open(owner), q = open(member, orderingKeyOf(member)), thief = open(orderingKeyOf(member))
    await a.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
    await reconcilePeerSessions(a, q)
    await reconcilePeerSessions(a, thief)
    expect(await thief.submitAuthority(admitAs(createLogIdentity().publicKeyHex, 'owner'))).toMatchObject({ ok: false })
    // It settles like any stranger's write, and is refused
    const { factId } = await thief.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input: 'forged' })
    await reconcilePeerSessions(a, thief)
    await settle(a, q)
    expect(a.finalCommand('notes', factId)!.parts).toMatchObject([{ outcome: 'rejected' }])
    expect(a.getEngine('notes').getTopicState('list')).toEqual([])
  })

  it('does not open with one key for both, and takes no seat without an ordering key and a journal of what it signed', async () => {
    const { open } = log(), engine = () => Promise.reject(new Error('unused'))
    expect(() => open(member, member)).toThrow('ORDERING_KEY_IN_USE')
    await expect(joinCommittee(open(member), { domain: 'notes', engine })).rejects.toThrow('ORDERING_KEY_MISSING')
    // Votes that nothing remembers could be given twice
    await expect(joinCommittee(open(member, orderingKeyOf(member)), { domain: 'notes', engine })).rejects.toThrow('SIGNING_JOURNAL_MISSING')
  })

  it('gets a committee’s frames over a link only while a driver of its own takes them', async () => {
    const { facts, open } = log()
    const a = open(owner, orderingKeyOf(owner)), b = open(member, orderingKeyOf(member)), stop = new AbortController(), got: number[] = []
    for (const s of [a, b]) await s.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
    const [left, right] = memoryFrameLanePair(), all = () => true
    const links = [
      new PeerFactLink({ session: a, lane: left, peerMayRead: all, selfReads: all, initiator: true, signal: stop.signal, peerKey: member.publicKeyHex }),
      new PeerFactLink({ session: b, lane: right, peerMayRead: all, selfReads: all, initiator: false, signal: stop.signal, peerKey: owner.publicKeyHex }),
    ]
    const quiet = async () => { for (let i = 0; i < 20; i++) { await Promise.all(links.map(l => l.settled())); await new Promise(done => setTimeout(done, 0)) } }
    for (const l of links) l.start()
    const sender = a.attachCommittee('notes', () => undefined)
    const send = async (n: number) => { sender.send(Uint8Array.of(n)); await quiet() }
    await send(1)
    const taker = b.attachCommittee('notes', frame => { got.push(frame[0]!) })
    await quiet()
    await send(2)
    taker.detach()
    await quiet()
    await send(3)
    expect(got).toEqual([2])
    stop.abort()
  })
})
