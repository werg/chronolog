/** How what takes the agreement of several is decided (docs/POWERS.md §5): the fold alone, and where it is about who counts, the counting itself. */
import { describe, expect, it } from 'vitest'
import { ACCOUNTS, GUEST, MEMBERS, PAGE, rowIdOf, type Enough, type PowerRow, type RowId, type SignerChange, type Who } from '@chronolog/authority'
import { can, authorityStateOf } from './authority-rights.js'
import { approvalByProposal } from './approval-by-proposal.js'
import { hexToBytes, principalOf, utf8 } from '@chronolog/canonical'
import { encodeKernelCbor, type LogEntry } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import { admitAs, agent, agentOf, ending, given, grant, loan, member, pid, rekey, wordsIn } from './authority-page.fixture.js'
import * as Decides from './authority-decides.js'
import { relied, reliedAsks } from './authority-relies.js'
import type { AuthorityCheck } from './authority-sources.js'
import { voterName } from './authority-asked.js'
import { applyAuthorityEntry, createAuthorityEntry, replayAuthority } from './authority-fold.js'
import { AuthorityRegisters, MAX_PROPOSAL_TTL_MS, proposalIdOf, type ProposalRegister } from './authority-registers.js'
import { signJoinAttestation } from './authority-credentials.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { buildLogGenesis, createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import type { ShownWithKeys } from './log-session-types.js'
import { notaryPolicy } from './log-anchors.js'
import { programRef } from './program-bodies.js'
import { readSources, settleSources } from './source-rules.js'
import { outcomePath, votesTopics } from './votes-binding.js'

const T0 = 1_800_000_000_000, MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR
const some = (n: number) => Array.from({ length: n }, () => createLogIdentity())
const program = (text: string, config?: JsonValue) => ({ module: programRef(utf8(text)), exportName: 'default', imports: {}, builtins: {}, initialState: null, ...(config === undefined ? {} : { config }) })
const [ann, ben, cem, dan, eve] = some(5) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
const [service, other] = some(2) as [LogPrincipalIdentity, LogPrincipalIdentity]
const NAMES = new Map([[ann, 'ann'], [ben, 'ben'], [cem, 'cem'], [dan, 'dan'], [eve, 'eve']])
const acct = (who: LogPrincipalIdentity) => `acct:${NAMES.get(who)!}`
/** Those who decide in these tests, each a group of its own from the start: three of them, all five, and two of them. */
const THREE = 'grp:three', ALL = 'grp:all', BEN_CEM = 'grp:ben-cem', BEN_DAN = 'grp:ben-dan', ANN_BEN = 'grp:ann-ben'
const GROUPS: readonly (readonly [group: string, who: readonly LogPrincipalIdentity[]])[] = [[THREE, [ann, ben, cem]], [ALL, [ann, ben, cem, dan, eve]], [BEN_CEM, [ben, cem]], [BEN_DAN, [ben, dan]], [ANN_BEN, [ann, ben]]]
const route = (branch: string): AuthorityAssertion => ({ relation: 'route', key: 'default', branch })
const rebind = (fee: number, was: { programHash: string; revision: number }): AuthorityAssertion => ({ relation: 'rebind', topics: ['ledger'], ...program('export default {}', { fee }), from: was })

/** The root a signed state of the votes' domain would have: what is asked here is what comes of it (`shown-rows.test.ts` has the rest). */
interface Root { readonly n: number; readonly says: string | null; readonly throughMs: number; readonly step?: { readonly number: number; readonly hash: string } }

class Log {
  readonly passkey = createLogIdentity()
  readonly code = createLogIdentity()
  readonly genesis = buildLogGenesis({
    creator: ann, creatorAccountId: 'ann', createdAtMs: T0, trustedIssuers: [service.publicKeyHex],
    settings: { council: { readers: 'public' }, g: { readers: 'public' } },
    signers: { proofs: { [this.passkey.id]: 'passkey', [this.code.id]: 'code' } },
  }).genesis
  readonly logId = this.genesis.logId
  readonly rules = authorityGenesisOf(this.genesis)
  regs = AuthorityRegisters.initial(this.rules)
  time = T0
  readonly history: { entry: LogEntry; timeMs: number }[] = []
  readonly roots = new Map<number, Root>()
  readonly check: AuthorityCheck = {
    source: () => null, seated: () => false, rules: { readSources, settleSources }, decides: Decides,
    take: ({ of, root, rows }, record) => {
      const { says, throughMs, step = this.regs.signers.step } = this.roots.get(root[0]!)!
      return { record, takes: [], ended: false, given: { of, root, by: { throughMs, authorityMs: throughMs, step: { number: step.number, hash: step.hash }, weight: 1 },
        rows: rows.map(({ path }) => (says === null ? { path, found: false as const, taken: null } : { path, found: 'value' as const, value: says, taken: null })) } } as unknown as ReturnType<AuthorityCheck['take']>
    },
  }

  constructor() {
    this.ok(ann, { relation: 'bind', topics: ['ledger'], ...program('export default {}') })
    for (const who of [ben, cem, dan, eve]) this.ok(ann, ...admitAs(who.publicKeyHex, 'admin', NAMES.get(who)))
    for (const who of [ben, cem, dan, eve]) this.ok(ann, { relation: 'power', who: acct(who), may: ['role:owner'], at: '/' })
    this.ok(ann, ...GROUPS.flatMap(([group, people]) => people.map(who => member(group, acct(who)))))
  }

  /** What becomes of it: `ok` or the code. */
  say(by: LogPrincipalIdentity, assertions: readonly AuthorityAssertion[], shown?: ShownWithKeys, after = MIN): string {
    this.time += after
    const { said } = createAuthorityEntry({ logId: this.logId, author: by, authorTimeMs: this.time, assertions, ...(shown === undefined ? {} : { shown }) })
    const res = applyAuthorityEntry(this.rules, this.regs, said, this.time, this.check)
    if (!res.ok) return res.code
    this.regs = res.registers
    this.history.push({ entry: said, timeMs: this.time })
    return 'ok'
  }
  ok(by: LogPrincipalIdentity, ...assertions: AuthorityAssertion[]): this { expect([assertions[0]!.relation, this.say(by, assertions)]).toEqual([assertions[0]!.relation, 'ok']); return this }
  wait(ms: number): this { this.time += ms; return this }

  /** Proposes, and gives the proposal's id; throws the code where it is refused. */
  propose(by: LogPrincipalIdentity, assertions: readonly AuthorityAssertion[], more: { fallback?: true; ttlMs?: number } = {}): string {
    const nonce = this.history.length.toString(16).padStart(32, '0'), { ttlMs = 30 * DAY - HOUR, ...rest } = more
    const code = this.say(by, [{ relation: 'propose', nonce, expiresAtMs: this.time + ttlMs, assertions, ...rest }])
    if (code !== 'ok') throw new Error(code)
    return proposalIdOf(this.logId, nonce, assertions)
  }
  voice(by: LogPrincipalIdentity, proposalId: string, says: 'yes' | 'no' | 'abstain' | 'stop' | { for: string } = 'yes'): string { return this.say(by, [{ relation: 'voice', proposalId, says }]) }
  carryOut(by: LogPrincipalIdentity, proposalId: string, after?: number): string { return this.say(by, [{ relation: 'carry_out', proposalId }], undefined, after) }
  /** All of them say yes, the first of them by proposing. */
  passes(by: readonly LogPrincipalIdentity[], ...assertions: AuthorityAssertion[]): string {
    const id = this.propose(by[0]!, assertions)
    for (const who of by.slice(1)) expect(this.voice(who, id)).toBe('ok')
    return id
  }
  /** Shows what came of the voices of one ballot, whose topics stand below `votes`. */
  outcome(by: LogPrincipalIdentity, proposalId: string, root: Root, { domain = 'council', votes = 'council', ballot = 0 } = {}): string {
    this.roots.set(root.n, root)
    const vote = this.regs.proposals.get(proposalId)?.ballots[ballot]?.vote ?? '0'.repeat(64)
    const part = { of: [hexToBytes(this.logId), domain], root: new Uint8Array(32).fill(root.n), word: [], rows: [{ path: outcomePath(votes, vote), taker: null }], proof: new Uint8Array() }
    return this.say(by, [{ relation: 'carry_out', proposalId }], { rows: [part], keys: [] } as unknown as ShownWithKeys)
  }

  /** Signs in as `account`, by the word of `issuer`. */
  joins(device: LogPrincipalIdentity, accountId: string, issuer = service, after?: number): string {
    const claim = { issuedAtMs: this.time, expiresAtMs: this.time + HOUR }
    return this.say(device, [{ relation: 'join', attestation: { accountId, issuerHex: issuer.publicKeyHex, signatureHex: signJoinAttestation(issuer.signingSeed, { logId: this.logId, deviceHex: device.publicKeyHex, accountId, ...claim }), ...claim } }], undefined, after)
  }
  /** Something the signers do together: two of the owner's keys. */
  step(by: LogPrincipalIdentity, ...changes: SignerChange[]): string {
    const { number, hash } = this.regs.signers.step, asked = this.say(by, [{ relation: 'signers_ask', changes, step: { number, hash } }])
    return asked !== 'ok' ? asked : this.say(this.passkey, [{ relation: 'signers_say', ask: [...this.regs.signersAsks.keys()].at(-1)!, word: { yes: true }, step: { number, hash } }])
  }
  reads(device: LogPrincipalIdentity): boolean { return can(authorityStateOf(this.rules, this.regs), `pid:${device.id}`, 'read', PAGE, this.regs.timeMs) }

  get ledger() { return this.regs.bindings.get('ledger')! }
  /** The change of the ledger's fee, as it stands now. */
  fee(n: number): AuthorityAssertion { return rebind(n, { programHash: this.ledger.programHash, revision: this.ledger.revision }) }
  get fees(): JsonValue | undefined { return (this.ledger.config as { fee?: number } | null)?.fee }
  get branch(): string | null | undefined { return this.regs.routes.get('default') }
  /** Puts all of them into a group, before a rule is there that would ask somebody, and gives its name. */
  group(name: string, ...who: Who[]): Who { this.ok(ann, ...who.map(one => member(`grp:${name}`, one))); return `grp:${name}` }
  /** Writes a rule by which enough agree, and gives its id. */
  rule(agree: Enough, { at = '/', may = ['*', 'govern'] as readonly string[], by = ann } = {}): RowId {
    const had = new Set(this.regs.rules.keys())
    this.ok(by, { relation: 'rule', at, may, ways: [{ agree }] })
    return [...this.regs.rules.keys()].find(id => !had.has(id))!
  }
  /** An open proposal under these rules as the registers have one, with what was said on it: for what is about the counting alone. */
  ballot(rules: readonly RowId[], by: LogPrincipalIdentity, said: readonly (readonly [who: string, key: LogPrincipalIdentity, says: 'yes' | 'no' | 'abstain' | { readonly for: string }])[], assertions = [route('beta')]): ProposalRegister {
    const ballots = Decides.ballotsOf(authorityStateOf(this.rules, this.regs), 'a'.repeat(64), rules, principalOf(by.publicKeyHex))
    if ('code' in ballots) throw new Error(ballots.code)
    return {
      assertions: assertions as ProposalRegister['assertions'], nonce: '0'.repeat(32), proposer: principalOf(by.publicKeyHex), proposerKey: pid(by), at: '/', proposedAtMs: this.regs.timeMs, expiresAtMs: this.regs.timeMs + 30 * DAY,
      ballots, voices: Object.fromEntries(said.map(([who, key, says]) => [who, { by: [principalOf(key.publicKeyHex)], says }])),
    }
  }
  /** Whether each ballot has passed now; null: refused. */
  counts(p: ProposalRegister, nowMs = this.regs.timeMs): readonly boolean[] | null { return Decides.counted(authorityStateOf(this.rules, this.regs), p, nowMs)?.ballots.map(b => b.passed !== undefined) ?? null }
  replays(): void {
    const { registers, rejected } = replayAuthority(this.rules, this.history, this.check)
    expect(registers.toRecord()).toEqual(this.regs.toRecord())
    expect([rejected, encodeKernelCbor(registers.toRecord())]).toEqual([0, encodeKernelCbor(this.regs.toRecord())])
  }
}
/** The people of `THREE` and `ALL`, as a roll has them. */
const TRIO = [acct(ann), acct(ben), acct(cem)], FIVE = [...TRIO, acct(dan), acct(eve)]
const MORE_THAN_TWO_THIRDS = { part: [2, 3], of: 'all' } as const, HALF = { part: [1, 2], of: 'all' } as const
/** ku's start: governors by name, more than two thirds, two weeks' notice. */
const governors: Enough = { of: THREE, need: MORE_THAN_TWO_THIRDS, waitMs: 14 * DAY }
/** Of two of three, and at once. */
const two: Enough = { of: THREE, need: 2 }
const gives = (role: string, at: string, subject = 'acct:zoe'): AuthorityAssertion => grant(subject, role, at === '/' ? PAGE : `topic:${at}`)

describe('what was decided waits', () => {
  it('and then anybody carries it out, and nobody a minute early', () => {
    const log = new Log()
    log.rule(governors)
    const id = log.passes([ann, ben], log.fee(1))
    // Two of three are two thirds, not more
    expect(log.regs.proposals.get(id)!.passed).toBe(undefined)
    expect(log.voice(cem, id)).toBe('ok')
    const { dueMs } = log.regs.proposals.get(id)!.passed!
    expect(dueMs).toBe(log.time + 14 * DAY)
    expect([log.fees, log.carryOut(dan, id)]).toEqual([undefined, 'AUTHORITY_PROPOSAL_WAITS'])
    log.time = dueMs - MIN
    expect([log.carryOut(dan, id, 0), log.fees, log.carryOut(dan, id, MIN - 1), log.fees, log.carryOut(dan, id, MIN), log.fees])
      .toEqual(['AUTHORITY_PROPOSAL_WAITS', undefined, 'AUTHORITY_PROPOSAL_WAITS', undefined, 'ok', 1])
    expect(log.regs.proposals.size).toBe(0)
    log.replays()
  })

  it('from the start again once voices fell away', () => {
    const log = new Log()
    log.rule(governors)
    const id = log.passes([ann, ben, cem], log.fee(1)), first = log.regs.proposals.get(id)!.passed!.dueMs
    log.wait(13 * DAY)
    expect([log.voice(ben, id, 'no'), log.regs.proposals.get(id)!.passed, log.regs.proposals.get(id)!.ballots[0]!.passed]).toEqual(['ok', undefined, undefined])
    expect([log.voice(ben, id), log.regs.proposals.get(id)!.passed!.dueMs]).toEqual(['ok', log.time + 14 * DAY])
    log.time = first + HOUR
    expect([log.carryOut(ann, id), log.fees]).toEqual(['AUTHORITY_PROPOSAL_WAITS', undefined])
    log.wait(13 * DAY)
    expect([log.carryOut(ann, id), log.fees]).toEqual(['ok', 1])
    log.replays()
  })

  it('as long as the way of the rule says that is for it, and by the one that is over first', () => {
    const log = new Log()
    log.ok(ann, { relation: 'rule', at: '/', may: ['*', 'govern'], ways: [{ agree: governors }, { agree: { of: THREE, need: 3, acts: ['route'] } }] })
    log.passes([ann, ben, cem], route('beta'))
    expect(log.branch).toBe('beta')
    // What names something else beside it isn't for that way
    log.passes([ann, ben, cem], route('main'), log.fee(1))
    expect([log.branch, log.regs.proposals.size]).toEqual(['beta', 1])
  })

  it('of two about the same thing the first one carried out holds, and the other is judged anew', () => {
    const log = new Log()
    log.rule(governors)
    const [one, other] = [log.fee(1), log.fee(2)], [a, b] = [log.passes([ann, ben, cem], one), log.passes([ann, ben, cem], other)]
    log.wait(15 * DAY)
    expect([log.carryOut(eve, b), log.fees]).toEqual(['ok', 2])
    // It was made of a program that is no longer there
    expect([log.carryOut(eve, a) === 'ok', log.fees]).toEqual([false, 2])

    // One that could still be done waits anew
    const next = new Log(), kept = () => next.regs.historyRetention.get('/')?.minAgeMs
    next.rule(governors)
    const keeps = (days: number): AuthorityAssertion => ({ relation: 'history_retention', at: '/', retention: { keep: 'auto', minAgeMs: days * DAY } })
    const [c, d] = [next.passes([ann, ben, cem], keeps(3)), next.passes([ann, ben, cem], keeps(5))]
    next.wait(15 * DAY)
    expect([next.carryOut(eve, c), next.carryOut(eve, d)]).toEqual(['ok', 'ok'])
    expect([kept(), next.regs.proposals.get(d)!.passed!.dueMs]).toEqual([3 * DAY, next.time + 14 * DAY])
    next.wait(15 * DAY)
    expect([next.carryOut(eve, d), kept()]).toEqual(['ok', 5 * DAY])
    for (const l of [log, next]) l.replays()
  })

  it('nobody carries it out who is not in, and not months later', () => {
    const log = new Log(), [stranger] = some(1) as [LogPrincipalIdentity]
    log.rule(governors)
    const id = log.passes([ann, ben, cem], log.fee(1))
    log.wait(15 * DAY)
    expect(log.carryOut(stranger, id)).not.toBe('ok')
    log.wait(MAX_PROPOSAL_TTL_MS)
    expect([log.carryOut(ann, id), log.fees]).toEqual(['AUTHORITY_PROPOSAL_EXPIRED', undefined])
  })
})

describe('stopping it', () => {
  const stopped: Enough = { ...governors, stop: ALL }
  it('is for whom the rule names, while it waits, and nobody stops the same twice', () => {
    const log = new Log(), [zoe] = some(1) as [LogPrincipalIdentity]
    log.ok(ann, ...admitAs(zoe.publicKeyHex, 'writer', 'zoe'))
    log.rule(stopped)
    const early = log.propose(ann, [route('beta')])
    expect(log.voice(eve, early, 'stop')).toBe('AUTHORITY_PROPOSAL_WAITS')
    for (const who of [ben, cem]) log.voice(who, early)
    expect([log.voice(zoe, early, 'stop'), log.voice(eve, early, 'stop'), log.regs.proposals.size]).toEqual(['AUTHORITY_UNAUTHORIZED', 'ok', 0])
    // Whoever proposes it again, and whenever: it is the same
    const again = log.passes([ben, ann, cem], route('beta'))
    expect([log.voice(eve, again, 'stop'), log.voice(dan, again, 'stop'), log.regs.proposals.size]).toEqual(['AUTHORITY_UNAUTHORIZED', 'ok', 0])
    // Something else is not
    expect(log.voice(eve, log.passes([ann, ben, cem], route('main')), 'stop')).toBe('ok')
    log.replays()
  })

  it('is forgotten 150 days after it was last decided', () => {
    const log = new Log()
    log.rule(stopped)
    expect(log.voice(eve, log.passes([ann, ben, cem], route('beta')), 'stop')).toBe('ok')
    log.wait(151 * DAY)
    expect(log.voice(eve, log.passes([ann, ben, cem], route('beta')), 'stop')).toBe('ok')
  })

  it('is not for whom it takes out, nor for whom it takes the voice', () => {
    const log = new Log(), rule = log.rule(stopped)
    const out = log.passes([ann, ben, cem], { relation: 'remove_person', at: '/', who: { account: 'eve' } })
    expect([log.voice(eve, out, 'stop'), log.voice(dan, out, 'stop')]).toEqual(['AUTHORITY_UNAUTHORIZED', 'ok'])
    const less = log.passes([ann, ben, cem], { relation: 'rule', at: '/', may: ['*', 'govern'], instead: rule, ways: [{ agree: { ...stopped, of: ANN_BEN } }] })
    expect([log.voice(cem, less, 'stop'), log.voice(ann, less, 'stop')]).toEqual(['AUTHORITY_UNAUTHORIZED', 'ok'])
  })
})

describe('stopping what a place decided', () => {
  const at = (stop: LogPrincipalIdentity): Enough => ({ of: BEN_CEM, need: 2, waitMs: DAY, stop: acct(stop) })
  it('is for whom the rule of that place names, and a rule elsewhere that decided nothing here lets nobody stop it', () => {
    const log = new Log()
    log.rule(at(dan), { at: 'g' })
    log.rule(at(eve), { at: 'h' })
    const here = log.passes([ben, cem], gives('writer', 'g'))
    expect([log.voice(eve, here, 'stop'), log.voice(dan, here, 'stop')]).toEqual(['AUTHORITY_UNAUTHORIZED', 'ok'])
    // Where both decided, one of them is enough
    const both = log.passes([ben, cem], gives('reader', 'g'), gives('reader', 'h'))
    expect([log.voice(eve, both, 'stop'), log.regs.proposals.size]).toEqual(['ok', 0])
    log.replays()
  })

  it('is not for whom it takes out there, and is for whom it takes out somewhere else', () => {
    const log = new Log()
    for (const place of ['g', 'h']) log.ok(ann, gives('writer', place, acct(dan)))
    log.rule(at(dan), { at: 'g' })
    log.rule(at(eve), { at: 'h' })
    const out = (place: string): AuthorityAssertion => ({ relation: 'remove_person', at: place, who: { account: 'dan' } })
    expect(log.voice(dan, log.passes([ben, cem], out('g')), 'stop')).toBe('AUTHORITY_UNAUTHORIZED')
    expect(log.voice(dan, log.passes([ben, cem], gives('writer', 'g'), out('h')), 'stop')).toBe('ok')
  })
})

describe('what goes by a power that has more to it', () => {
  const key = createLogIdentity(), bot = agentOf(key)
  const ORDER = { verifier: 'anchor-quorum', policy: notaryPolicy(service.publicKeyHex) }, binds = (topic: string, more: object = {}): AuthorityAssertion => ({ relation: 'bind', topics: [topic], ...program('export default {}'), ...more })

  it('a binding has the laws of the power that it is made by, and says them itself', () => {
    const log = new Log(), [zoe] = some(1) as [LogPrincipalIdentity], law = 'c'.repeat(64)
    log.ok(ann, ...admitAs(zoe.publicKeyHex, null, 'zoe'), { relation: 'power', who: 'acct:zoe', may: ['bind'], at: 'g', laws: [law] })
    expect(log.say(zoe, [binds('g/x')])).toBe('AUTHORITY_LAWS_DROPPED')
    // Naming it is no proof of it
    expect(log.say(zoe, [binds('g/x', { laws: [law] })])).toBe('AUTHORITY_LAW_NOT_SHOWN')
    // By another power that asks for none, none is needed
    log.ok(ann, { relation: 'power', who: 'acct:zoe', may: ['bind'], at: 'g/x' })
    log.ok(zoe, binds('g/x'))
    expect(log.say(zoe, [binds('g/y')])).toBe('AUTHORITY_LAWS_DROPPED')
    log.replays()
  })

  it('a tied loan names nobody who orders, and what begins by it is of whom it comes from', () => {
    const log = new Log()
    log.ok(ann, agent(bot, 'ann'), rekey(bot, 'ann', key, log.logId), loan(`acct:${bot}`, ['*'], PAGE, { tied: true }))
    for (const topic of ['/', 'games']) expect(log.say(key, [{ relation: 'settings', topic, order: ORDER }])).toBe('AUTHORITY_TIED')
    log.ok(key, { relation: 'settings', topic: 'games', readers: 'public' }).ok(key, binds('games/x')).ok(ann, { relation: 'settings', topic: 'games', order: ORDER })
    expect(log.regs.bindings.get('games/x')?.owner).toBe(acct(ann))
    // By a loan that isn't tied it says so itself
    log.ok(ann, loan(`acct:${bot}`))
    log.ok(key, { relation: 'settings', topic: 'shop', order: ORDER })
    log.replays()
  })

  it('a word goes as far as the program says at each use, also after it says something else', () => {
    const log = new Log(), [kim, lou] = some(2) as [LogPrincipalIdentity, LogPrincipalIdentity], W = 'crm.sales'
    for (const [who, name] of [[kim, 'kim'], [lou, 'lou']] as const) log.ok(ann, ...admitAs(who.publicKeyHex, null, name))
    log.ok(ann, binds('crm', { words: { [W]: { label: 'Sales' } } }))
    /** The same program under a binding that says this of its word. */
    const says = (lend?: 'once' | 'never') => {
      const { programHash, revision } = log.regs.bindings.get('crm')!
      const { initialState: _, ...same } = program('export default {}')
      log.ok(ann, { relation: 'rebind', topics: ['crm'], ...same, words: { [W]: { label: 'Sales', ...(lend === undefined ? {} : { lend }) } }, from: { programHash, revision } })
    }
    const have = () => ['acct:kim', 'acct:lou', 'acct:max', acct(ann), `acct:${bot}`].map(who => can(authorityStateOf(log.rules, log.regs), who, W, 'topic:crm', log.regs.timeMs))
    // kim has it by name, lou by a loan and max by a loan of that one, ann with all there is, and an agent is given it
    log.ok(ann, { relation: 'power', who: 'acct:kim', may: ['admit', W], at: 'crm' }).ok(kim, loan('acct:lou', ['admit', W], 'topic:crm')).ok(lou, loan('acct:max', [W], 'topic:crm'))
    log.ok(ann, agent(bot, 'ann'), rekey(bot, 'ann', key, log.logId), { relation: 'power', who: `acct:${bot}`, may: [W], at: 'crm' })
    expect(have()).toEqual([true, true, true, true, true])
    const lends = (who: LogPrincipalIdentity) => log.say(who, [loan('acct:new', [W], 'topic:crm')])
    says('once')
    expect([have(), lends(lou), lends(kim)]).toEqual([[true, true, false, true, true], 'AUTHORITY_LENT', 'ok'])
    says('never')
    expect([have(), lends(lou), lends(kim)]).toEqual([[true, false, false, false, false], 'AUTHORITY_LENT', 'AUTHORITY_LENT'])
    // Nothing ended by it: where it may be lent again the loans are there
    says()
    expect(have()).toEqual([true, true, true, true, true])
    log.replays()
  })
})

describe('who counts', () => {
  it('is fixed when the ballot is opened: whoever is taken out counts no more, and the number stays', () => {
    const log = new Log()
    log.rule({ of: ALL, need: HALF })
    const id = log.passes([ann, ben], route('beta'))
    expect(log.regs.proposals.get(id)!.ballots[0]!.rolls).toEqual([FIVE])
    log.passes([ann, cem, dan], { relation: 'ban', subject: acct(ben), banned: true })
    expect([log.regs.banned.has(acct(ben)), log.voice(cem, id), log.branch]).toEqual([true, 'ok', undefined])
    // Three of the five who were there, not of the four who are left
    expect([log.voice(dan, id), log.branch]).toEqual(['ok', 'beta'])
    log.replays()
  })

  it('takes nobody in who came later', () => {
    const log = new Log(), [late] = some(1) as [LogPrincipalIdentity]
    log.rule({ of: ALL, need: HALF })
    const id = log.propose(ann, [route('beta')])
    log.passes([ben, cem, dan], ...admitAs(late.publicKeyHex, null, 'late'), gives('owner', '/', 'acct:late'), member(ALL, 'acct:late'))
    expect([log.voice(late, id), log.voice(ben, id), log.branch, log.voice(cem, id), log.branch]).toEqual(['AUTHORITY_UNAUTHORIZED', 'ok', undefined, 'ok', 'beta'])
    log.replays()
  })

  it('counts a person once with all their devices, by their last word', () => {
    const log = new Log(), [phone] = some(1) as [LogPrincipalIdentity]
    log.ok(ann, ...admitAs(phone.publicKeyHex, null, 'ann'))
    log.rule(two)
    const id = log.propose(ann, [route('beta')])
    expect([log.voice(phone, id), log.branch]).toEqual(['ok', undefined])
    expect([log.voice(phone, id, 'no'), log.voice(ben, id), log.branch]).toEqual(['ok', 'ok', undefined])
    expect([log.voice(ann, id), log.branch]).toEqual(['ok', 'beta'])
    log.replays()
  })

  /** An agent's account, as a rule names it and as it speaks. */
  const own = (key: LogPrincipalIdentity) => `acct:${agentOf(key)}`
  /** ann's agent may do what ann may; cem's only writes. */
  const withAgents = () => {
    const log = new Log(), [bot, scribe] = some(2) as [LogPrincipalIdentity, LogPrincipalIdentity]
    log.ok(ann, agent(agentOf(bot), 'ann'), rekey(agentOf(bot), 'ann', bot, log.logId), loan(own(bot)))
    log.ok(cem, agent(agentOf(scribe), 'cem'), rekey(agentOf(scribe), 'cem', scribe, log.logId), loan(own(scribe), wordsIn('writer')))
    return { log, bot, scribe }
  }
  it('somebody and their agent are one voice, and two where the rule names the agent or counts them by the head', () => {
    const { log, bot } = withAgents(), withBot = log.group('with-bot', ...TRIO, own(bot)), both = [[acct(ann), ann, 'yes'], [own(bot), bot, 'yes']] as const
    const [one, named, heads] = [log.rule(two, { may: ['route'] }), log.rule({ of: withBot, need: 2 }, { may: ['route'] }), log.rule({ ...two, each: 'agent' }, { may: ['route'] })]
    expect([one, named, heads].map(rule => log.counts(log.ballot([rule], ben, both)))).toEqual([[false], [true], [true]])
    expect([one, named].map(rule => log.ballot([rule], ben, []).ballots[0]!.rolls[0])).toEqual([TRIO, [...TRIO, own(bot)].sort()])
  })

  it('an agent speaks for its person if it was lent that, until the person does', () => {
    const { log, bot, scribe } = withAgents(), rule = log.rule(two, { may: ['route'] }), counts = (...said: Parameters<Log['ballot']>[2][number][]) => log.counts(log.ballot([rule], ben, [[acct(ben), ben, 'yes'], ...said]))
    expect([counts([own(bot), bot, 'yes']), counts([own(scribe), scribe, 'yes']), counts([own(bot), bot, 'yes'], [acct(ann), ann, 'no'])]).toEqual([[true], [false], [false]])
  })

  it('whoever proposes counts as nobody where the rule says so, nor does what works for them', () => {
    const { log, bot } = withAgents(), rule = log.rule({ of: log.group('with-bot', ...TRIO, own(bot)), need: 2, notAuthor: true }, { may: ['route'] })
    for (const by of [ann, bot]) expect(log.ballot([rule], by, []).ballots[0]!.rolls).toEqual([[acct(ben), acct(cem)]])
    expect(log.counts(log.ballot([rule], ann, [[acct(ann), ann, 'yes'], [acct(ben), ben, 'yes']]))).toEqual([false])
  })

  it('has room for 64 people: more need a domain for their voices', () => {
    const log = new Log(), rule = log.rule({ of: MEMBERS, need: 1 }, { may: ['bind'] }), all = some(60)
    for (let i = 0; i < 59; i += 12) log.ok(ann, ...all.slice(i, Math.min(i + 12, 59)).flatMap((key, n) => admitAs(key.publicKeyHex, 'writer', `p${i + n}`)))
    expect(log.ballot([rule], ann, []).ballots[0]!.rolls[0]).toHaveLength(64)
    log.ok(ann, ...admitAs(all[59]!.publicKeyHex, 'writer', 'p59'))
    expect(() => log.ballot([rule], ann, [])).toThrow('AUTHORITY_RULE_ASKS')
  })

  it('and where a name is another at each place, so nobody is followed from one to the other', () => {
    const log = new Log(), names = ['/', 'g', 'council'].map(at => voterName(log.logId, at, acct(ann)))
    expect([new Set(names).size, voterName(log.logId, 'g', acct(ben)) === names[1]]).toEqual([3, false])
  })
})

describe('voices in the authority', () => {
  it('decide by who took part once the time is over, with a word for others', () => {
    const log = new Log(), voter = (who: LogPrincipalIdentity) => voterName(log.logId, '/', acct(who))
    log.rule({ of: ALL, need: { part: [1, 2], of: 'voices' }, least: 3, voteMs: 2 * DAY })
    const id = log.propose(ann, [route('beta')])
    expect([log.voice(ben, id, { for: voter(ann) }), log.voice(cem, id, 'no'), log.carryOut(ann, id)]).toEqual(['ok', 'ok', 'AUTHORITY_PROPOSAL_WAITS'])
    log.wait(2 * DAY)
    expect([log.voice(dan, id, 'no'), log.carryOut(eve, id), log.branch]).toEqual(['AUTHORITY_PROPOSAL_EXPIRED', 'ok', 'beta'])
    // Too few took part: it is refused, and gone
    const few = log.propose(ann, [route('main')])
    log.wait(2 * DAY)
    expect([log.carryOut(eve, few), log.branch, log.regs.proposals.size]).toEqual(['ok', 'beta', 0])
    log.replays()
  })

  it('a part of the voices is of yes and no, and `least` is of all who said something', () => {
    const log = new Log(), rule = (least: number | readonly [number, number]) => log.rule({ of: ALL, need: { part: [1, 2], of: 'voices' }, least, voteMs: DAY }, { may: ['route'] })
    const [three, most] = [rule(3), rule([4, 5])], says = { y: 'yes', n: 'no', a: 'abstain' } as const, people = [ann, ben, cem, dan, eve]
    const after = (id: RowId, voices: string) => log.counts(log.ballot([id], ann, [...voices].map((v, i) => [acct(people[i]!), people[i]!, says[v as 'a']] as const)), log.regs.timeMs + DAY)
    // One of two is no more than half; who abstains is there and takes no side
    expect(['yya', 'yaa', 'yna', 'yy', 'yynn', 'yyn'].map(v => after(three, v))).toEqual([[true], [true], null, null, null, [true]])
    expect(['yya', 'yyaa'].map(v => after(most, v))).toEqual([null, [true]])
    // Before it is over nothing is decided, whatever they say
    expect(log.counts(log.ballot([three], ann, people.map(who => [acct(who), who, 'yes'] as const)), log.regs.timeMs + DAY - 1)).toEqual([false])
  })

  it('handed to somebody off the roll, or in a circle, say nothing', () => {
    const log = new Log(), rule = log.rule(two, { may: ['route'] }), to = (who: LogPrincipalIdentity, at = '/') => ({ for: voterName(log.logId, at, acct(who)) })
    const counts = (...said: Parameters<Log['ballot']>[2][number][]) => log.counts(log.ballot([rule], ann, said))
    expect(counts([acct(ann), ann, 'yes'], [acct(ben), ben, to(ann)])).toEqual([true])
    expect(counts([acct(ann), ann, 'yes'], [acct(ben), ben, to(dan)], [acct(dan), dan, 'yes'])).toEqual([false])
    expect(counts([acct(ann), ann, to(ben)], [acct(ben), ben, to(ann)])).toEqual([false])
    // Nor by the name that somebody has at a place that isn't asked
    expect(counts([acct(ann), ann, 'yes'], [acct(ben), ben, to(ann, 'g')])).toEqual([false])
  })
})

describe('a ballot for each rule', () => {
  /** `g` decides about itself, and `/` about the rest. */
  const placed = (at = two) => {
    const log = new Log(), g = log.rule({ of: BEN_CEM, need: 2 }, { at: 'g' }), root = log.rule(at)
    return { log, g, root }
  }

  it('from `/` down, each with those whom its rule names, and voices count in all of them', () => {
    const { log, g, root } = placed(), p = log.ballot([g, root], ann, [[acct(ben), ben, 'yes'], [acct(ann), ann, 'yes']])
    expect(p.ballots.map(({ rule, at, rolls }) => [rule, at, rolls])).toEqual([[root, '/', [TRIO]], [g, 'g', [[acct(ben), acct(cem)]]]])
    expect([log.counts(p), Decides.dueMs(log.regs, Decides.counted(authorityStateOf(log.rules, log.regs), p, log.regs.timeMs)!)]).toEqual([[true, false], null])
  })

  it('is added for a rule that comes in while it is open, and who voted already counts there if that one names them', () => {
    const { log } = placed(), id = log.propose(ben, [{ relation: 'bind', topics: ['g/more'], ...program('export default {}') }])
    log.passes([ben, cem], { relation: 'rule', at: 'g', may: ['bind'], ways: [{ agree: { of: BEN_DAN, need: 2 } }] })
    expect(log.regs.proposals.get(id)!.ballots).toHaveLength(1)
    expect([log.voice(cem, id), log.regs.proposals.get(id)?.ballots.length, log.regs.bindings.has('g/more')]).toEqual(['ok', 2, false])
    expect([log.voice(dan, id), log.regs.bindings.has('g/more')]).toEqual(['ok', true])
    log.replays()
  })

  it('goes with its rule, and with no other', () => {
    const { log, g, root } = placed(), above = log.propose(ann, [route('beta')]), here = log.propose(ben, [gives('writer', 'g')])
    // Somebody new who decides at `g`, and another rule there
    log.passes([ben, cem], gives('owner', 'g', acct(dan)))
    log.passes([ben, cem], { relation: 'rule', at: 'g', may: ['moderate'], ways: ['here'] })
    expect([...log.regs.proposals.keys()].sort()).toEqual([above, here].sort())
    log.passes([ben, cem], { relation: 'rule', at: 'g', may: ['*', 'govern'], instead: g, ways: [{ agree: { of: BEN_DAN, need: 2 } }] })
    expect([[...log.regs.proposals.keys()], log.regs.rules.has(g), log.regs.rules.has(root)]).toEqual([[above], false, true])
    log.replays()
  })

  it('has room of its own at each place, and voters have theirs beside everybody else', () => {
    const log = new Log(), guests = some(20)
    for (const [i, key] of guests.entries()) log.ok(ann, ...admitAs(key.publicKeyHex, 'writer', `guest${i}`))
    log.rule({ of: BEN_CEM, need: 2 }, { at: 'g' })
    log.rule(two)
    const above = log.propose(ann, [route('beta')])
    const mine = [ben, cem].flatMap(by => Array.from({ length: 8 }, () => log.propose(by, [gives('writer', 'g')])))
    for (let round = 0; round < 5; round++) for (const by of guests) log.propose(by, [gives('writer', 'g')])
    const ids = new Set(log.regs.proposals.keys())
    expect([ids.has(above), mine.every(id => ids.has(id))]).toEqual([true, true])
    expect([...log.regs.proposals.values()].filter(p => p.guest === true).length).toBeLessThanOrEqual(16)
    // And nobody keeps a voter out
    const next = log.propose(cem, [gives('writer', 'g')]), last = log.propose(ben, [route('main')])
    expect([log.regs.proposals.has(next), log.regs.proposals.has(last), log.regs.proposals.has(above)]).toEqual([true, true, true])
  })

  it('has as much room below all topics together as the settings of `/*` say', () => {
    const open = (proposals?: number): number => {
      const log = new Log()
      for (const at of ['g', 'h']) log.rule({ of: BEN_CEM, need: 2 }, { at })
      if (proposals !== undefined) log.regs.setSettings('/*', { limits: { proposals }, made: { key: ann.id, atMs: 0, by: [] } })
      const ids = ['g', 'h'].map(at => log.propose(ben, [gives('writer', at)]))
      // The newest stays in any case
      expect(log.regs.proposals.has(ids[1]!)).toBe(true)
      return log.regs.proposals.size
    }
    expect([open(), open(2), open(1)]).toEqual([2, 2, 1])
  })
})

describe('met by who signs one entry', () => {
  const ORIGIN = 'https://home.example'
  const signed = (by: LogPrincipalIdentity, along: readonly LogPrincipalIdentity[], more: object = {}) => ({ by: principalOf(by.publicKeyHex), says: [], along: along.map(who => hexToBytes(principalOf(who.publicKeyHex))), ...more })

  it('counts people, and no other key of theirs where the rule names one. In a group a device is its person', () => {
    const log = new Log(), [phone] = some(1) as [LogPrincipalIdentity]
    log.ok(ann, ...admitAs(phone.publicKeyHex, null, 'ann'))
    const people = log.rule({ of: THREE, need: 2, together: true }, { may: ['route'] }), keys = log.group('keys', pid(ann), pid(phone))
    const one = log.rule({ of: pid(phone), need: 1, together: true }, { may: ['route'] }), phones = log.rule({ of: log.group('phones', pid(phone), acct(cem)), need: 2, together: true }, { may: ['route'] })
    // Two keys of one person are one of the two that it takes, also where both were put into the group
    const both = log.rule({ of: keys, need: 2, together: true }, { may: ['route'] }), later = log.rule(two, { may: ['route'] })
    const met = (...along: LogPrincipalIdentity[]) => Decides.metByEntry(authorityStateOf(log.rules, log.regs), [people, one, phones, both, later], signed(ann, along))
    expect([met(), met(phone), met(ben), met(dan), met(cem), met(phone, cem)]).toEqual([[], [one], [people], [], [people, phones], [people, one, phones]])
  })

  it('only as the page that it names asked for it, and not by whoever wrote it where that is asked', () => {
    const log = new Log(), here = log.rule({ of: THREE, need: 1, together: true, from: ORIGIN }, { may: ['route'] }), others = log.rule({ of: THREE, need: 1, together: true, notAuthor: true }, { may: ['route'] })
    const met = (rule: RowId, ...of: Parameters<typeof signed>) => Decides.metByEntry(authorityStateOf(log.rules, log.regs), [rule], signed(...of)).length === 1
    expect([met(here, ann, []), met(here, ann, [], { approved: true, askedFrom: 'https://other.example' }), met(here, ann, [], { approved: false, askedFrom: ORIGIN }), met(here, ann, [], { approved: true, askedFrom: ORIGIN })]).toEqual([false, false, false, true])
    expect([met(others, ann, []), met(others, ann, [ben])]).toEqual([false, true])
  })
})

describe('nothing gets around whoever decides', () => {
  it("the rule in force judges its own successor, never the new one's word", () => {
    const log = new Log(), rule = log.rule(governors), alone: Enough = { of: acct(ann), need: 1 }
    const id = log.propose(ann, [{ relation: 'rule', at: '/', may: ['*', 'govern'], instead: rule, ways: [{ agree: alone }] }])
    expect([log.regs.proposals.get(id)!.passed, log.carryOut(ann, id)]).toEqual([undefined, 'AUTHORITY_PROPOSAL_WAITS'])
    for (const who of [ben, cem]) expect(log.voice(who, id)).toBe('ok')
    expect([...log.regs.rules.keys()]).toEqual([rule])
    log.wait(14 * DAY)
    expect([log.carryOut(ann, id), [...log.regs.rules.values()].map(({ ways, made }) => [ways, made.by]), log.regs.rules.has(rule)]).toEqual(['ok', [[[{ agree: alone }], []]], false])
  })

  it('signers make their steps as their rule says, and only the group gives them another rule', () => {
    const log = new Log(), { hash, number } = log.regs.signers.step
    const asks = (...changes: SignerChange[]): AuthorityAssertion => ({ relation: 'signers_ask', changes, step: { number, hash } })
    log.rule(governors)
    const agree = (ask: AuthorityAssertion): string => {
      expect(log.say(ann, [ask])).toBe('ok')
      return log.say(log.passkey, [{ relation: 'signers_say', ask: [...log.regs.signersAsks.keys()].at(-1)!, word: { yes: true }, step: { number, hash } }])
    }
    expect(agree(asks({ by: [], waitMs: 40 * DAY }))).toBe('AUTHORITY_RULE_ASKS')
    // Once the group says so, they step to that rule, and to no other
    const id = log.passes([ann, ben, cem], { relation: 'signers_rule', rule: { by: [], need: log.regs.signers.need, waitMs: 30 * DAY } })
    log.wait(15 * DAY)
    expect(log.carryOut(ann, id)).toBe('ok')
    expect(agree(asks({ by: [], waitMs: 40 * DAY }))).toBe('AUTHORITY_RULE_ASKS')
    expect([agree(asks({ by: [], waitMs: 30 * DAY })), log.regs.signers.waitMs]).toEqual(['ok', 30 * DAY])
  })

  it('a rule without ways about `signers` or `govern` at `/` holds how signers make their steps, and not who they are', () => {
    for (const may of ['signers', 'govern']) {
      const log = new Log(), [phone] = some(1) as [LogPrincipalIdentity], { waitMs } = log.regs.signers
      log.ok(ann, { relation: 'admit', key: phone.id, at: '/', as: { account: 'ann' } }).ok(ann, { relation: 'rule', at: '/', may: [may], ways: [] })
      expect([may, log.step(ann, { by: [], waitMs: 40 * DAY }), log.regs.signers.waitMs]).toEqual([may, 'AUTHORITY_SEALED', waitMs])
      // Nor does anybody decide on another way
      expect(log.say(ann, [{ relation: 'signers_rule', rule: { by: [], need: null, waitMs: 40 * DAY } }])).toBe('AUTHORITY_SEALED')
      expect([may, log.step(ann, { admit: phone.id, lists: { roots: 1, closings: 1, list: 1 } })]).toEqual([may, 'ok'])
    }
  })

  it('and a stolen key of a signer goes by the signers alone, without anybody else', () => {
    const log = new Log(), [phone] = some(1) as [LogPrincipalIdentity]
    log.ok(ann, { relation: 'admit', key: phone.id, at: '/', as: { account: 'ann' } })
    log.rule(governors)
    expect([log.step(ann, { admit: phone.id, lists: { roots: 1, closings: 1, list: 1 } }), log.step(log.code, { remove: [phone.id] })]).toEqual(['ok', 'ok'])
    expect(log.regs.signers.step.number).toBe(2)
  })

  it('and `/` does not lock itself out', () => {
    const log = new Log()
    log.group('gone', 'acct:gone', 'acct:nobody')
    for (const agree of [{ ...governors, need: 4 }, { ...governors, of: 'grp:gone' }, { ...governors, of: 'grp:empty' }]) expect(log.say(ann, [{ relation: 'rule', at: '/', may: ['*', 'govern'], ways: [{ agree }] }])).toBe('AUTHORITY_TOO_FEW_DECIDE')
    log.rule(governors)
  })
})

describe('voices in a topic of their own', () => {
  const COUNTS = { need: [1, 2], of: 'voices', least: 2, voteMs: DAY } as const
  const VOTES: Enough = { of: MEMBERS, need: { part: [1, 2], of: 'voices' }, least: 2, voteMs: DAY, waitMs: 14 * DAY, votes: 'council', fallback: THREE }
  const binds = (rule: JsonValue, more: object = {}) => ({ topics: [...votesTopics('council')] as string[], ...program('votes', { rule, instanceCommands: ['voice', 'count'], ...more }) })
  const counting = () => { const log = new Log().ok(ann, { relation: 'bind', ...binds(COUNTS) }); return { log, rule: log.rule(VOTES) } }

  it('need a program that can make the topics of each vote, and counts as the rule says', () => {
    const own = (config?: JsonValue) => ({ topics: ['council/*'], ...program('own', config) })
    for (const bound of [null, { ...binds(COUNTS), topics: ['council/*'] }, binds(COUNTS, { instanceCommands: ['count'] }), binds({ ...COUNTS, least: 1 }), binds({ need: 0 }), own()]) {
      const log = new Log()
      if (bound !== null) log.ok(ann, { relation: 'bind', ...bound })
      log.rule(VOTES)
      expect(() => log.propose(ann, [log.fee(1)])).toThrow('AUTHORITY_RULE_ASKS')
    }
    // One of somebody's own counts by rules of its own
    const log = new Log().ok(ann, { relation: 'bind', ...own({ instanceCommands: ['aye'] }) })
    log.rule(VOTES)
    const id = log.propose(ann, [log.fee(1)])
    expect(log.regs.proposals.has(id)).toBe(true)
  })

  it('count by the row of the outcome under a signed root, and by nothing else', () => {
    const { log, rule } = counting(), id = log.propose(ann, [log.fee(1)])
    expect(log.regs.proposals.get(id)).toMatchObject({ voices: {}, ballots: [{ rule, rolls: [5], vote: expect.stringMatching(/^[0-9a-f]{64}$/u) }] })
    // Not a voice in the authority, another domain or topic, no decision yet, a word that is none, or a root by signers from before
    expect(log.voice(ben, id)).toBe('AUTHORITY_UNAUTHORIZED')
    expect(log.carryOut(ben, id)).toBe('AUTHORITY_PROPOSAL_WAITS')
    expect(log.outcome(ben, id, { n: 1, says: 'passed', throughMs: log.time }, { domain: '/' })).toBe('AUTHORITY_MALFORMED')
    expect(log.outcome(ben, id, { n: 1, says: 'passed', throughMs: log.time }, { votes: 'g', domain: 'g' })).toBe('AUTHORITY_MALFORMED')
    expect(log.outcome(ben, id, { n: 2, says: null, throughMs: log.time })).toBe('AUTHORITY_PROPOSAL_WAITS')
    expect(log.outcome(ben, id, { n: 3, says: 'maybe', throughMs: log.time })).toBe('AUTHORITY_MALFORMED')
    expect(log.outcome(ben, id, { n: 4, says: 'passed', throughMs: log.time, step: { number: 7, hash: 'a'.repeat(64) } })).toBe('AUTHORITY_SOURCE')
    expect(log.outcome(ben, id, { n: 5, says: 'passed', throughMs: log.time })).toBe('ok')
    expect([log.regs.proposals.get(id)!.ballots[0]!.passed!.root, log.regs.proposals.get(id)!.passed!.dueMs]).toEqual(['05'.repeat(32), log.time + 14 * DAY])
    log.wait(15 * DAY)
    expect([log.carryOut(eve, id), log.fees]).toEqual(['ok', 1])
    log.replays()
  })

  it('a second outcome that contradicts the first leaves neither standing', () => {
    for (const [says, throughMs, gone] of [['refused', 0, true], [null, 1, true], [null, -1, false], ['passed', 1, false]] as const) {
      const { log } = counting(), id = log.propose(ann, [log.fee(1)]), at = log.time + DAY
      expect(log.outcome(ben, id, { n: 1, says: 'passed', throughMs: at })).toBe('ok')
      expect(log.outcome(cem, id, { n: 2, says, throughMs: at + throughMs })).toBe(gone ? 'ok' : 'AUTHORITY_PROPOSAL_WAITS')
      expect(log.regs.proposals.get(id)?.passed !== undefined).toBe(!gone)
      log.wait(20 * DAY)
      expect([log.carryOut(eve, id) === 'ok', log.fees]).toEqual(gone ? [false, undefined] : [true, 1])
      log.replays()
    }
  })

  it('are of who was here before, to the minute, each with a key of their own', () => {
    const { log } = counting(), [late] = some(1) as [LogPrincipalIdentity], id = log.propose(ann, [log.fee(1)]), p = log.regs.proposals.get(id)!
    log.regs = log.regs.clone()
    log.regs.seats.set('acct:late', { ...log.regs.seats.get(acct(ben))!, since: p.proposedAtMs - (p.proposedAtMs % MIN) })
    log.regs.devices.set(principalOf(late.publicKeyHex), log.regs.devices.get(principalOf(ben.publicKeyHex))!)
    log.regs.accounts.set(principalOf(late.publicKeyHex), 'late')
    const may = (who: LogPrincipalIdentity) => Decides.voterIn(authorityStateOf(log.rules, log.regs), p, p.ballots[0]!, 0, principalOf(who.publicKeyHex))
    expect([may(ben), may(late), may(other)]).toEqual([acct(ben), null, null])
  })

  it('those who stand by take over after the wait and a month, and can do nothing else', () => {
    const { log, rule } = counting(), takes: AuthorityAssertion = { relation: 'rule', ...Decides.fallbackRule(log.regs.rules.get(rule)!), instead: rule }
    expect(() => log.propose(dan, [takes], { fallback: true })).toThrow('AUTHORITY_UNAUTHORIZED')
    expect(() => log.propose(ann, [log.fee(1)], { fallback: true })).toThrow('AUTHORITY_MALFORMED')
    expect(() => log.propose(ann, [{ ...takes, ways: [{ agree: { of: acct(ann), need: 1 } }] }], { fallback: true })).toThrow('AUTHORITY_MALFORMED')
    const id = log.propose(ann, [takes], { fallback: true })
    expect(log.regs.proposals.get(id)!.ballots[0]!.rolls).toEqual([TRIO])
    expect([log.voice(dan, id), log.voice(ben, id), log.regs.proposals.get(id)!.passed]).toEqual(['AUTHORITY_UNAUTHORIZED', 'ok', undefined])
    expect(log.voice(cem, id)).toBe('ok')
    expect(log.regs.proposals.get(id)!.passed!.dueMs).toBe(log.time + 44 * DAY)
    log.wait(43 * DAY)
    expect(log.carryOut(cem, id)).toBe('AUTHORITY_PROPOSAL_WAITS')
    log.wait(DAY)
    expect([log.carryOut(cem, id), [...log.regs.rules.values()].map(({ ways }) => ways)]).toEqual(['ok', [[{ agree: { of: THREE, need: MORE_THAN_TWO_THIRDS, waitMs: 14 * DAY } }]]])
    log.replays()
  })

  it('and the people of the rule act before them', () => {
    const { log, rule } = counting(), row = log.regs.rules.get(rule)!, { ways: _, ...same } = Decides.fallbackRule(row)
    const id = log.propose(ann, [{ relation: 'rule', ...Decides.fallbackRule(row), instead: rule }], { fallback: true })
    for (const who of [ben, cem]) expect(log.voice(who, id)).toBe('ok')
    const other = log.propose(dan, [{ relation: 'rule', ...same, instead: rule, ways: [{ agree: { ...VOTES, waitMs: 7 * DAY } }] }])
    expect(log.outcome(dan, other, { n: 1, says: 'passed', throughMs: log.time })).toBe('ok')
    log.wait(15 * DAY)
    expect([log.carryOut(dan, other), log.regs.proposals.size]).toEqual(['ok', 0])
  })
})

describe('what a place rests on elsewhere', () => {
  const rests = () => {
    // Not everybody who signs in writes here, as a log lets them from its start: so those who count can lose it
    const log = new Log()
    log.ok(ann, ...ending(log.regs, ACCOUNTS, 'writer')).ok(ann, { relation: 'bind', topics: [...votesTopics('council')], ...program('votes', { rule: { need: 2 }, instanceCommands: ['voice', 'count'] }) })
    log.rule({ of: acct(dan), need: 1 }, { at: 'council' })
    return { log, rule: log.rule({ ...two, waitMs: DAY, votes: 'council', fallback: acct(eve) }) }
  }
  /** Which rules it takes that something changed. */
  const asks = (log: Log, change: (is: AuthorityRegisters) => unknown) => { const is = log.regs.clone(); change(is); return reliedAsks(log.rules, log.regs, is) }
  const row = (log: Log, id: RowId, at: string, may: readonly string[]) => ({ ...[...log.regs.rules.values()][0]!, id, at, may, ways: ['here' as const] })

  it('is the program that counts its voices, and what is set there', () => {
    const { log, rule } = rests(), bound = log.regs.bindingOf('council/*')!
    expect(relied(log.regs)).toEqual([{ by: '/', topic: 'council', why: 'votes' }])
    expect(asks(log, is => { for (const topic of bound.topics) is.bindings.set(topic, { ...bound, programHash: 'f'.repeat(64) }) })).toEqual([rule])
    expect(asks(log, is => is.domainPrivacy.set('council', [{ ...is.domainPrivacy.get('council')!.at(-1)!, privacy: { ...is.domainPrivacy.get('council')!.at(-1)!.privacy, content: { group: 'council' } } }] as never))).toEqual([rule])
    // Not what runs beside it
    expect(asks(log, is => is.bindings.set('ledger', { ...log.ledger, programHash: 'f'.repeat(64) }))).toEqual([])
  })

  it('and that those who count can write there: what takes that from them asks, and what gives it to others does not', () => {
    const { log, rule } = rests(), [theirs] = log.regs.powersOf(acct(ben)) as [PowerRow]
    expect(asks(log, is => is.setRule(row(log, 'e'.repeat(64), 'council', ['write'])))).toEqual([rule])
    expect(asks(log, is => is.setRule(row(log, 'e'.repeat(64), 'council', ['moderate'])))).toEqual([])
    expect(asks(log, is => is.setRule(row(log, 'e'.repeat(64), 'g', ['write'])))).toEqual([])
    expect(asks(log, is => is.setPower({ ...theirs, id: '1'.repeat(64), who: 'acct:zoe', may: ['role:writer'], at: 'council' }))).toEqual([])
    const takes = (is: AuthorityRegisters) => { for (const { id } of [...is.powersOf(acct(ben)), ...is.powersOf(pid(ben))]) is.endPower(id) }
    expect(asks(log, takes)).toEqual([rule])
    // Where everybody signed in writes, they still can
    expect(asks(log, is => { takes(is); is.setPower({ ...theirs, id: '2'.repeat(64), who: ACCOUNTS, may: ['role:writer'], at: '/' }) })).toEqual([])
  })

  it('and a domain of this log that it goes by as a source', () => {
    const { log } = rests(), is = log.regs.clone(), source = (of: string) => ({ record: { rule: { of: [of, 'g'] } } }) as never
    is.sources.set('home', source(log.logId))
    is.sources.set('away', source('c'.repeat(64)))
    expect(relied(is, log.logId).filter(({ why }) => why === 'source')).toEqual([{ by: '/', topic: 'g', why: 'source' }])
  })
})

describe('who proposes', () => {
  it('is anybody who is in, also for what they could not do themselves', () => {
    const log = new Log().ok(ann, { relation: 'power', who: ACCOUNTS, may: ['role:reader'], at: '/' }), [fay, gus] = some(2) as [LogPrincipalIdentity, LogPrincipalIdentity]
    log.rule({ of: MEMBERS, need: HALF, waitMs: DAY })
    expect(log.joins(fay, 'fay')).toBe('ok')
    const id = log.propose(fay, [log.fee(4)])
    expect([log.joins(gus, 'gus'), log.voice(gus, id), log.say(fay, [log.fee(5)])]).toEqual(['ok', 'AUTHORITY_UNAUTHORIZED', 'AUTHORITY_RULE_ASKS'])
    expect(Object.keys(log.regs.proposals.get(id)!.voices)).toEqual(['acct:fay'])
    for (const who of [ann, ben, cem]) expect(log.voice(who, id)).toBe('ok')
    log.wait(DAY)
    expect([log.carryOut(gus, id), log.fees]).toEqual(['ok', 4])
    log.replays()
  })

  /** Two who only read, and may decide where a rule names them. */
  const withReaders = () => {
    const log = new Log(), [kim, lou] = some(2) as [LogPrincipalIdentity, LogPrincipalIdentity]
    log.ok(ann, ...admitAs(kim.publicKeyHex, 'reader', 'kim')).ok(ann, ...admitAs(lou.publicKeyHex, 'reader', 'lou'))
    return { log, kim, lou, zoe: () => log.regs.powersOf('acct:zoe').length > 0 }
  }

  it('has it done by one who said yes and may, where the rule gives them only a part of it', () => {
    const { log, kim, zoe } = withReaders()
    log.rule(two, { may: ['bind'] })
    // The rule is about the program. That zoe writes takes somebody who may give it
    const id = log.propose(kim, [log.fee(4), gives('writer', '/')])
    expect([log.voice(ben, id), log.fees, log.voice(ann, id), log.fees, zoe()]).toEqual(['ok', undefined, 'ok', 4, true])
    log.replays()
  })

  it('opens nothing that none of its voters could do, whoever else could', () => {
    const { log, kim } = withReaders()
    log.rule({ of: log.group('readers', 'acct:kim', 'acct:lou'), need: 2 }, { may: ['bind'] })
    // ann may give it, and counts by a rule, but by none that this takes
    log.rule(two, { may: ['route'] })
    expect(() => log.propose(kim, [log.fee(4), gives('writer', '/')])).toThrow('AUTHORITY_UNAUTHORIZED')
    expect(log.regs.proposals.size).toBe(0)
    log.propose(kim, [log.fee(4)])
    expect(log.regs.proposals.size).toBe(1)
  })

  it('uses nobody\'s rights who didn\'t say yes, and they can take that back', () => {
    const { log, kim, lou, zoe } = withReaders()
    log.rule({ of: log.group('readers', acct(ann), 'acct:kim', 'acct:lou'), need: 2, waitMs: DAY }, { may: ['bind'] })
    const id = log.propose(kim, [log.fee(4), gives('writer', '/')])
    // Two are enough, and neither may do all of it
    expect([log.voice(lou, id), log.voice(ann, id), log.voice(lou, id)]).toEqual(['AUTHORITY_UNAUTHORIZED', 'ok', 'ok'])
    expect(log.regs.proposals.get(id)!.passed).toBeDefined()
    expect([log.voice(ann, id, 'no'), log.regs.proposals.get(id)!.passed]).toEqual(['ok', undefined])
    log.wait(DAY)
    expect([log.carryOut(dan, id), log.fees]).toEqual(['AUTHORITY_UNAUTHORIZED', undefined])
    expect([log.voice(ann, id), log.regs.proposals.get(id)!.passed!.dueMs]).toEqual(['ok', log.time + DAY])
    log.wait(DAY)
    expect([log.carryOut(dan, id), log.fees, zoe()]).toEqual(['ok', 4, true])
    log.replays()
  })

  it('lends nothing but what is theirs, by the id that it has in the proposal', () => {
    const { log, kim } = withReaders(), lent = loan('acct:lou', ['moderate'], 'topic:notes'), has = (who: string) => can(authorityStateOf(log.rules, log.regs), who, 'moderate', 'topic:notes', log.regs.timeMs)
    log.rule(two, { may: ['bind'] })
    // Those who vote could lend it. kim can't, and nobody does it for them
    expect(() => log.propose(kim, [log.fee(4), lent])).toThrow('AUTHORITY_')
    const id = log.propose(ben, [log.fee(4), lent])
    expect([has('acct:lou'), log.voice(ann, id), log.fees, has('acct:lou')]).toEqual([false, 'ok', 4, true])
    expect(log.regs.powers.get(rowIdOf(id, 1))).toMatchObject({ who: 'acct:lou', from: 'me', lender: acct(ben) })
    // It is ben's, so it is over with what ben has. (`bind` is among that, which the rule is about: so two end it)
    log.passes([ann, cem], ...log.regs.powersOf(acct(ben)).map(({ id }): AuthorityAssertion => ({ relation: 'end', id })))
    expect([has('acct:lou'), has(acct(ann))]).toEqual([false, true])
    log.replays()
  })

  it('gives no voter the keyring of a proposer who has left', () => {
    const log = new Log(), [ring] = some(1) as [LogPrincipalIdentity]
    log.rule({ of: ALL, need: 2 }, { may: ['admit'] })
    const id = log.propose(ben, [{ relation: 'admit', key: ring.id, at: '/', as: { keyring: 'approval', hostHeld: false } }])
    log.ok(ben, { relation: 'revoke_device', principalHex: ben.id })
    expect([log.voice(ann, id), log.voice(cem, id)]).toEqual(['ok', 'AUTHORITY_UNAUTHORIZED'])
    expect([log.regs.keyringOwners.has(ring.id), log.regs.devices.has(ring.id)]).toEqual([false, false])
  })
})

describe('what is shown of a vote', () => {
  it('is what counts, with the voices that were handed on', () => {
    const log = new Log(), [zoe] = some(1) as [LogPrincipalIdentity]
    log.rule({ of: THREE, need: 3 }, { may: ['admit', 'enter'] })
    expect(log.joins(zoe, 'zoe')).toBe('ok')
    const id = log.propose(ann, [{ relation: 'answer_join', key: zoe.id, yes: true, gives: [{ who: GUEST, may: ['role:reader'], at: '/' }] }])
    const shown = () => approvalByProposal(authorityStateOf(log.rules, log.regs), zoe.id)
    expect(shown()).toMatchObject({ proposalId: id, endorsements: 1, threshold: 3, missing: 2 })
    expect(log.voice(ben, id, { for: voterName(log.logId, '/', acct(ann)) })).toBe('ok')
    expect(shown()).toMatchObject({ endorsements: 2, missing: 1 })
    // By the same count it is carried out
    expect([log.voice(cem, id), log.regs.devices.has(zoe.id), shown()]).toEqual(['ok', true, null])
    log.replays()
  })
})

describe('who confirms accounts', () => {
  const signedIn = (log: Log) => log.ok(ann, { relation: 'power', who: ACCOUNTS, may: ['role:reader'], at: '/' })
  const all = [service, other]
  /** That only these confirm: what the others have for that ends, and who hasn't got it is given it. */
  const names = (log: Log, ...who: LogPrincipalIdentity[]): AuthorityAssertion[] => [
    ...all.flatMap(one => (who.includes(one) ? [] : log.regs.powersOf(pid(one)).map(({ id }): AuthorityAssertion => ({ relation: 'end', id })))),
    ...who.flatMap((one): AuthorityAssertion[] => (given(log.regs, pid(one)).includes('vouch') ? [] : [{ relation: 'power', who: pid(one), may: ['vouch'], at: '/' }])),
  ]

  it('is a rule that only a decision changes, after its notice; whom the former one confirmed stays', () => {
    const log = signedIn(new Log()), [fay, gus, hal, ida] = some(4) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    log.rule(governors)
    expect([log.joins(fay, 'fay'), log.joins(gus, 'gus', other)]).toEqual(['ok', 'AUTHORITY_SELF_ADMISSION_REJECTED'])
    // Nor by one governor, whatever is gated
    expect(log.say(ann, names(log, service, other))).toBe('AUTHORITY_RULE_ASKS')
    const id = log.passes([ann, ben, cem], ...names(log, other))
    expect([log.joins(gus, 'gus', other), log.joins(gus, 'gus')]).toEqual(['AUTHORITY_SELF_ADMISSION_REJECTED', 'ok'])
    log.wait(14 * DAY)
    expect([log.carryOut(dan, id), log.joins(hal, 'hal'), log.joins(ida, 'ida', other)]).toEqual(['ok', 'AUTHORITY_SELF_ADMISSION_REJECTED', 'ok'])
    expect([fay, gus, hal, ida].map(d => log.reads(d))).toEqual([true, true, false, true])
    log.replays()
  })

  it('a step of the signers takes one off at once, and puts none on', () => {
    const log = signedIn(new Log()), [fay, gus] = some(2) as [LogPrincipalIdentity, LogPrincipalIdentity], id = principalOf(service.publicKeyHex)
    log.rule(governors)
    expect(log.joins(fay, 'fay')).toBe('ok')
    expect([log.step(ann, { distrust: [other.id] }), log.step(ann, { distrust: [id] })]).toEqual(['SIGNERS_INVALID', 'ok'])
    expect([log.joins(gus, 'gus'), log.reads(fay), given(log.regs, pid(service))]).toEqual(['AUTHORITY_SELF_ADMISSION_REJECTED', true, []])
    // Another comes with the notice
    const next = log.passes([ann, ben, cem], ...names(log, other))
    expect(log.joins(gus, 'gus', other)).toBe('AUTHORITY_SELF_ADMISSION_REJECTED')
    log.wait(14 * DAY)
    expect([log.carryOut(ann, next), log.joins(gus, 'gus', other)]).toEqual(['ok', 'ok'])
    log.replays()
  })

  it('a request that waits on its word goes with it', () => {
    const log = signedIn(new Log()), [fay] = some(1) as [LogPrincipalIdentity]
    log.ok(ann, { relation: 'rule', at: '/', may: ['enter'], ways: [{ agree: { of: ALL, need: 1 } }] })
    expect([log.joins(fay, 'fay'), log.regs.joinRequests.size, log.step(ann, { distrust: [service.id] }), log.regs.joinRequests.size]).toEqual(['ok', 1, 'ok', 0])
  })

  it('the decision can put out whom a stolen one let in since a time, and nobody else', () => {
    const log = signedIn(new Log()), [early, thief, made, listed, known, back] = some(6) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    log.ok(ann, ...names(log, service, other))
    expect(log.joins(early, 'early')).toBe('ok')
    log.wait(DAY)
    const from = log.time
    expect([log.joins(made, 'made'), log.joins(known, 'known', other), log.joins(listed, 'listed')]).toEqual(['ok', 'ok', 'ok'])
    // Somebody here vouched for this one
    log.ok(ann, { relation: 'admit', key: listed.id, at: '/', as: { account: 'listed' } })
    log.rule(governors)
    const [stolen] = log.regs.powersOf(pid(service)) as [PowerRow], out = (since: number): AuthorityAssertion => ({ relation: 'end', madeBy: stolen.id, since })
    expect(() => log.propose(ann, [...names(log, other), out(-1)])).toThrow()
    const id = log.passes([ann, ben, cem], ...names(log, other), out(from))
    expect(log.joins(thief, 'thief')).toBe('ok')
    log.wait(14 * DAY)
    expect(log.carryOut(ann, id)).toBe('ok')
    expect([early, thief, made, listed, known, ann, ben].map(d => log.reads(d))).toEqual([true, false, false, true, true, true, true])
    // A person among them comes back with another device, by the word of another
    expect([log.joins(back, 'made', other), log.reads(back), log.joins(made, 'made', other)]).toEqual(['ok', true, 'AUTHORITY_SELF_ADMISSION_REJECTED'])
    log.replays()
  })
})
