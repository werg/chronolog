import { describe, expect, it } from 'vitest'
import { utf8, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { ACCOUNTS, ANY_ORG, GUEST, SIGNED_IN, type Filled } from '@chronolog/authority'
import * as Decides from './authority-decides.js'
import type { AuthorityCheck } from './authority-sources.js'
import { readSources, settleSources } from './source-rules.js'
import { domainRules, same, type DomainRules } from './authority-changes.fixture.js'
import { applyAuthorityEntry, createAuthorityEntry } from './authority-fold.js'
import { AuthorityRegisters } from './authority-registers.js'
import { deviceSubjectOf } from './authority-values.js'
import { signInviteRedeem, signJoinAttestation } from './authority-credentials.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { notaryPolicy } from './log-anchors.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { buildLogGenesis, createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { programRef } from './program-bodies.js'
import { REDUCER_SANDBOX_PROFILE } from './program-registry.js'
import { admitAs, inviteOf } from './authority-page.fixture.js'

const T0 = 1_000_000, DAY = 86_400_000
const LEDGER = '/'
const [owner, second, writer, stranger, phone, issuer, inviteKey, tenant] =
  Array.from({ length: 8 }, () => createLogIdentity()) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
const pid = (who: LogPrincipalIdentity) => deviceSubjectOf(who.publicKeyHex)
const PROGRAM = programRef(utf8('export default {}')), OTHER = programRef(utf8('export default { other: true }'))
const program = (module: string) => ({ module, exportName: 'default', imports: {}, builtins: {}, initialState: null })
const hex = 'c'.repeat(64)
const check: AuthorityCheck = {
  source: v => ({ name: 'home', record: { rule: v, steps: [], roots: [] } }), seated: () => false, rules: { readSources, settleSources }, decides: Decides,
  take: () => { throw new Error('nothing here shows another log') },
}

/** A log with a ledger in its root, a list, and a tenant at `games` with a topic of its own: two people stand above all of it, and one at `games` alone. */
class Log {
  readonly genesis = buildLogGenesis({
    creator: owner, creatorAccountId: 'ann', createdAtMs: T0, trustedIssuers: [issuer.publicKeyHex],
    settings: { list: { readers: 'public' }, games: { readers: 'public' }, 'games/chess': { readers: 'public' } },
  }).genesis
  readonly rules = authorityGenesisOf(this.genesis)
  regs = AuthorityRegisters.initial(this.rules)
  time = T0

  constructor() {
    this.act(owner, [{ relation: 'bind', topics: ['ledger'], ...program(PROGRAM) }]).act(owner, [{ relation: 'bind', topics: ['games/chess'], ...program(PROGRAM) }])
    this.act(owner, [...admitAs(second.publicKeyHex, null, 'ben'), { relation: 'power', who: 'acct:ben', may: ['role:owner'], at: '/' }])
    this.act(owner, [...admitAs(tenant.publicKeyHex, null, 'cem'), { relation: 'power', who: 'acct:cem', may: ['role:owner'], at: 'games' }])
    this.act(owner, admitAs(writer.publicKeyHex, 'writer'))
  }

  /** What becomes of an entry: `ok`, or the code. */
  say(by: LogPrincipalIdentity, assertions: readonly AuthorityAssertion[]): string {
    this.time += 1
    const fact = createAuthorityEntry({ logId: this.genesis.logId, author: by, authorTimeMs: this.time, assertions })
    const result = applyAuthorityEntry(this.rules, this.regs, fact.said, this.time, check)
    if (!result.ok) return result.code
    this.regs = result.registers
    return 'ok'
  }
  /** One that has to be accepted. */
  act(by: LogPrincipalIdentity, assertions: readonly AuthorityAssertion[]): this { expect([assertions[0]!.relation, this.say(by, assertions)]).toEqual([assertions[0]!.relation, 'ok']); return this }
  attest(device: LogPrincipalIdentity, accountId: string) {
    const claim = { issuedAtMs: this.time, expiresAtMs: this.time + 60_000 }
    return { issuerHex: issuer.publicKeyHex, ...claim, signatureHex: signJoinAttestation(issuer.signingSeed, { logId: this.genesis.logId, deviceHex: device.publicKeyHex, accountId, ...claim }) }
  }
  of(domain: string): DomainRules { return domainRules(this.regs, domain) }
}

/** What differs in the rules of `domain`. */
const changed = (was: AuthorityRegisters, is: AuthorityRegisters, domain: string): readonly string[] => {
  const [a, b] = [domainRules(was, domain), domainRules(is, domain)]
  return (Object.keys(a) as (keyof DomainRules)[]).filter(k => !same(a[k], b[k])).sort()
}
/** But for the service, which says everywhere whose a key is and is asked about by itself. */
const subjects = (log: Log, domain: string) => [...new Set(log.of(domain).governors.map(g => g.subject))].filter(who => who !== pid(issuer)).sort()
/** These two agree about everything at a place, as a group that stands there. */
const together = (at: string, ...both: string[]): AuthorityAssertion[] =>
  [...both.map(who => ({ relation: 'group_member', at, group: 'grp:both', member: who }) as const), { relation: 'rule', at, may: ['*'], ways: [{ agree: { of: 'grp:both', need: 2 } }] }]

describe('the rules that reach what a domain comes to', () => {
  it('name everybody with a say at its place or above it, and nobody from beside it', () => {
    const log = new Log()
    expect([subjects(log, LEDGER), subjects(log, 'list'), subjects(log, 'games'), subjects(log, 'games/chess')])
      .toEqual([['acct:ann', 'acct:ben'], ['acct:ann', 'acct:ben'], ['acct:ann', 'acct:ben', 'acct:cem'], ['acct:ann', 'acct:ben', 'acct:cem']])
  })

  it('name the service that says whose a key is, whose word lets people in', () => {
    const log = new Log(), was = log.regs, service = { subject: pid(issuer), words: ['vouch'], at: '/' }
    for (const domain of [LEDGER, 'games/chess']) expect(log.of(domain).governors).toContainEqual(service)
    log.act(owner, log.regs.powersOf(pid(issuer)).map(({ id }) => ({ relation: 'end', id })))
    expect([changed(was, log.regs, 'games/chess'), log.of(LEDGER).governors.some(g => g.subject === pid(issuer))]).toEqual([['governors'], false])
  })

  it('have every rule on the way up, and those who agree by one have a say', () => {
    const log = new Log(), was = log.regs
    log.act(owner, [
      ...['acct:ann', 'acct:dave'].map(who => ({ relation: 'group_member', at: 'games', group: 'grp:judges', member: who }) as const),
      { relation: 'rule', at: 'games', may: ['bind'], ways: [{ agree: { of: 'grp:judges', need: 1 } }] },
    ])
    expect(['/', 'list', 'games', 'games/chess'].map(domain => changed(was, log.regs, domain))).toEqual([[], [], ['governors', 'rules'], ['governors', 'rules']])
    expect(subjects(log, 'games/chess')).toEqual(['acct:ann', 'acct:ben', 'acct:cem', 'acct:dave'])
    log.act(owner, [{ relation: 'rule', at: '/', may: ['moderate'], ways: ['here'] }])
    expect(log.of('games/chess').rules.map(({ at, may }) => [at, may])).toEqual([['/', ['moderate']], ['games', ['bind']]])
    // One about nothing that changes rules gives nobody a say
    const before = subjects(log, 'list')
    log.act(owner, [{ relation: 'rule', at: 'list', may: ['moderate'], ways: [{ agree: { of: 'acct:eve', need: 1 } }] }])
    expect([before, subjects(log, 'list')]).toEqual([['acct:ann', 'acct:ben'], ['acct:ann', 'acct:ben']])
  })

  it('have those at one of the topics that a name stands for, and at what is above it', () => {
    const log = new Log().act(owner, [{ relation: 'bind', topics: ['totals/*/*'], ...program(PROGRAM) }])
    for (const at of ['totals/*', 'totals/7', 'totals/7/eur', 'totals/7/eur/x']) log.act(owner, [{ relation: 'rule', at, may: ['bind'], ways: [] }])
    expect(log.of('/').rules.map(({ at }) => at)).toEqual(['totals/*', 'totals/7', 'totals/7/eur'])
  })

  it('go by what is said nearest', () => {
    const log = new Log(), keeps = (at: string, days: number): AuthorityAssertion => ({ relation: 'history_retention', at, retention: { keep: 'auto', minAgeMs: days * DAY } })
    log.act(owner, [keeps('/', 3)]).act(owner, [keeps('games', 5)])
    expect([LEDGER, 'list', 'games', 'games/chess'].map(domain => log.of(domain).retention?.minAgeMs)).toEqual([3 * DAY, 3 * DAY, 5 * DAY, 5 * DAY])
    log.act(owner, [{ relation: 'law_policy', at: 'games', policy: { liars: 0, checkers: pid(owner) } }])
    expect([log.of(LEDGER).lawPolicy, log.of('games/chess').lawPolicy]).toMatchObject([null, { checkers: pid(owner) }])
    // A name means another program below the place that says so
    const was = log.regs
    log.act(owner, [{ relation: 'registry_entry', at: 'games', registry: 'interpreter', name: 'quickjs', ref: OTHER, profile: REDUCER_SANDBOX_PROFILE }])
    expect([LEDGER, 'games/chess'].map(domain => changed(was, log.regs, domain))).toEqual([[], ['registry']])
  })

  it('keep the place of a governor who is banned', () => {
    const log = new Log(), was = log.regs
    log.act(owner, [{ relation: 'ban', subject: 'acct:ben', banned: true }])
    expect([changed(was, log.regs, LEDGER), log.of(LEDGER).silenced, subjects(log, LEDGER)]).toEqual([['silenced'], ['acct:ben'], ['acct:ann', 'acct:ben']])
  })

  it('tell that whoever fills a group has its say, and go by what fills it', () => {
    for (const role of ['reader', 'owner']) {
      const log = new Log().act(owner, [{ relation: 'words', at: '/', name: 'cook', may: ['bind', 'read', 'write'] }]).act(owner, [{ relation: 'power', who: ACCOUNTS, may: ['role:cook'], at: '/' }])
      log.act(owner, [{ relation: 'invite', publicKeyHex: inviteKey.publicKeyHex, people: 1, until: T0 + 100_000, gives: [{ who: GUEST, may: [`role:${role}`], at: '/' }] }])
      const inviteId = inviteOf(log.regs, inviteKey.publicKeyHex)
      expect(subjects(log, LEDGER)).toEqual([SIGNED_IN, 'acct:ann', 'acct:ben'])
      log.act(phone, [{ relation: 'join', attestation: { accountId: 'dave', ...log.attest(phone, 'dave') } },
        { relation: 'redeem', inviteId, signatureHex: signInviteRedeem(inviteKey.signingSeed, { logId: log.genesis.logId, inviteId, deviceHex: phone.publicKeyHex }) }])
      // Whoever is given something by name has it beside what the group has
      expect(subjects(log, LEDGER)).toEqual([SIGNED_IN, 'acct:ann', 'acct:ben', ...(role === 'owner' ? ['acct:dave'] : [])])
      // Something else fills it: the same power is for others now
      const was = log.regs
      log.act(owner, [{ relation: 'group', at: '/', group: ACCOUNTS, filled: { signIn: true, org: '*' } }])
      expect([changed(was, log.regs, LEDGER), subjects(log, LEDGER).slice(-1)]).toEqual([['governors'], [ANY_ORG]])
    }
  })

  it('have the logs whose rows the programs of this domain get, and of no other', () => {
    const log = new Log(), of = (domain: string): AuthorityAssertion => ({ relation: 'source', at: '/', name: 'bank', domain, rule: { of: [hex, 'app'] } })
    const does = (a: AuthorityAssertion) => { const was = log.regs; log.act(owner, [a]); return changed(was, log.regs, LEDGER) }
    expect([does(of(LEDGER)), does(of('list')), does({ ...of(LEDGER), rule: null } as AuthorityAssertion)]).toEqual([['goesBy'], [], ['goesBy']])
    expect([log.say(owner, [of('list')]), log.say(owner, [of('nowhere')]), log.say(owner, [of(AUTHORITY_DOMAIN)]), log.say(writer, [of(LEDGER)])])
      .toEqual(['AUTHORITY_SOURCE', 'AUTHORITY_UNKNOWN_DOMAIN', 'AUTHORITY_UNKNOWN_DOMAIN', 'AUTHORITY_UNAUTHORIZED'])
  })
})

describe('nothing gets around whoever decides', () => {
  /** The same numbers on every machine. */
  const numbers = (seed: number) => () => { seed = (Math.imul(seed, 1_103_515_245) + 12_345) >>> 0; return seed / 2 ** 32 }
  const PLACES = ['/', 'games'], DOMAINS = [LEDGER, 'list', 'games', 'games/chess'], PEOPLE = ['acct:ann', 'acct:ben', 'acct:cem', 'acct:dave', 'grp:board', pid(writer)]

  /** Something that somebody could try, at one of the two places. */
  function anything(log: Log, next: () => number): AuthorityAssertion {
    const pick = <T>(of: readonly T[]): T => of[Math.floor(next() * of.length)]!
    const at = pick(PLACES), domain = pick(DOMAINS), subject = pick(PEOPLE), role = pick(['owner', 'admin', 'writer', 'helper'])
    const bound = log.regs.bindings.get(pick(['ledger', 'games/chess']))!, rule = pick([...log.regs.rules.keys(), hex])
    return pick<() => AuthorityAssertion>([
      () => ({ relation: 'power', who: subject, may: [`role:${role}`], at }), () => ({ relation: 'end', id: pick([...log.regs.powers.keys()]) }),
      () => ({ relation: 'group_member', at: '/', group: 'grp:board', member: pick(['acct:cem', 'acct:dave', pid(writer)]), ...(next() < 0.3 ? { remove: true as const } : {}) }),
      () => ({ relation: 'group_member', at, group: 'grp:both', member: pick(['acct:cem', 'acct:dave', pid(writer)]), ...(next() < 0.3 ? { remove: true as const } : {}) }),
      () => ({ relation: 'group', at, group: pick(['grp:accounts', 'grp:board', 'grp:both']), filled: pick<Filled>(['by hand', { signIn: true }, { signIn: true, org: '*' }]) }),
      () => ({ relation: 'ban', subject: pick(PEOPLE.filter(who => !who.startsWith('grp:'))), banned: next() < 0.7 }),
      () => ({ relation: 'remove_person', at: '/', who: { account: pick(['ann', 'ben', 'cem']) } }),
      () => ({ relation: 'words', at: '/', name: pick(['helper', 'writer']), may: [...pick([['read'], ['bind', 'read', 'write'], ['govern', 'read']])].sort() }),
      () => ({ relation: 'rule', at, may: [pick(['*', 'bind', 'govern'])], ways: pick([['here'], ['above'], [], [{ agree: { of: subject, need: 1 } }]]), ...(next() < 0.5 && rule !== hex ? { instead: rule } : {}) }),
      () => ({ relation: 'end', id: rule }),
      () => ({ relation: 'bind', topics: [pick(['games/more', 'more'])], ...program(PROGRAM) }),
      () => ({ relation: 'rebind', topics: [...bound.topics], ...program(OTHER), from: { programHash: bound.programHash, revision: bound.revision } }),
      () => ({ relation: 'settings', topic: domain, limits: { fuel: 1 + Math.floor(next() * 1000) } }),
      () => ({ relation: 'settings', topic: domain, authorTime: pick(['sealed', 'shown']) }),
      () => ({ relation: 'settings', topic: domain, order: { verifier: 'anchor-quorum', policy: notaryPolicy(owner.publicKeyHex) } }),
      () => ({ relation: 'history_retention', at, retention: { keep: 'auto', minAgeMs: (1 + Math.floor(next() * 9)) * DAY } }),
      () => ({ relation: 'law_policy', at, policy: { liars: 0, checkers: pid(pick([owner, second])) } }),
      () => ({ relation: 'registry_entry', at, registry: 'interpreter', name: 'quickjs', ref: pick([PROGRAM, OTHER]), profile: REDUCER_SANDBOX_PROFILE }),
      () => ({ relation: 'end', id: log.regs.powersOf(pid(issuer))[0]?.id ?? hex }),
      () => ({ relation: 'source', at: '/', name: 'bank', domain, rule: { of: [hex, 'app'] } }),
    ])()
  }
  const NAMED = new Map([[owner, 'ann'], [second, 'ben'], [tenant, 'cem']])
  /** Whether somebody takes something from nobody but themselves. */
  const leaves = (log: Log, by: LogPrincipalIdentity, a: AuthorityAssertion): boolean => {
    const own = [pid(by), `acct:${NAMED.get(by) ?? ''}`]
    return (a.relation === 'remove_person' && 'account' in a.who && a.who.account === NAMED.get(by)) || (a.relation === 'end' && 'id' in a && own.includes(log.regs.powers.get(a.id)?.who ?? '')) || (a.relation === 'group_member' && a.remove === true && own.includes(a.member))
  }
  /** Tries `many` things by people who each have all words somewhere, and tells which of them changed the rules of a domain. */
  function tries(log: Log, seed: number, many: number): readonly string[] {
    const next = numbers(seed), out: string[] = []
    for (let i = 0; i < many; i++) {
      const by = [owner, second, tenant, writer, stranger][Math.floor(next() * 5)]!, a = anything(log, next), was = log.regs
      // What one person proposes is decided by nobody yet
      const says: AuthorityAssertion = next() < 0.8 ? a : { relation: 'propose', nonce: i.toString(16).padStart(32, '0'), expiresAtMs: log.time + DAY, assertions: [a] }
      // Everybody gives up what is theirs by themselves
      if (leaves(log, by, a) || log.say(by, [says]) !== 'ok') continue
      for (const domain of DOMAINS) for (const part of changed(was, log.regs, domain)) out.push(`${seed}/${i} ${says.relation}: ${part} of ${domain}`)
    }
    return out
  }

  it('whatever one person says at two places, where both take two', () => {
    for (let seed = 1; seed <= 12; seed++) {
      const log = new Log().act(owner, together('games', 'acct:ben', 'acct:cem')).act(owner, together('/', 'acct:ann', 'acct:ben'))
      expect(tries(log, seed, 60)).toEqual([])
    }
  })

  it('and without these rules the same things do change them', () => {
    const parts = new Set(Array.from({ length: 12 }, (_, i) => tries(new Log(), i + 1, 60)).flat().map(line => line.slice(line.indexOf(': ') + 2).split(' ')[0]))
    for (const part of ['governors', 'programs', 'rules']) expect(parts).toContain(part)
  })
})
