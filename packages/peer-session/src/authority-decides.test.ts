/** How a log decides about its own rules where that takes more than a number of voices (docs/AUTHORITY_MODEL.md §2.9): the fold alone. */
import { describe, expect, it } from 'vitest'
import { can, PAGE, type SignerChange } from '@chronolog/authority'
import { hexToBytes, principalOf, utf8 } from '@chronolog/canonical'
import { encodeKernelCbor, type LogEntry } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import * as Decides from './authority-decides.js'
import type { AuthorityCheck } from './authority-sources.js'
import {
  admitAs, applyAuthorityEntry, AuthorityRegisters, authorityStateOf, createAuthorityEntry, evaluationOf, MAX_PROPOSAL_TTL_MS, proposalIdOf, replayAuthority, signJoinAttestation, voterName,
  type AuthorityAssertion, type QuorumConfig,
} from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { buildLogGenesis, createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import type { ShownWithKeys } from './log-session-types.js'
import { programRef } from './program-bodies.js'
import { readSources, settleSources } from './source-rules.js'
import { VOTES_TOPICS } from './votes-binding.js'

const T0 = 1_800_000_000_000, MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR
const some = (n: number) => Array.from({ length: n }, () => createLogIdentity())
const program = (text: string, config?: JsonValue) => ({ module: programRef(utf8(text)), exportName: 'default', imports: {}, builtins: {}, initialState: null, ...(config === undefined ? {} : { config }) })
const [ann, ben, cem, dan, eve] = some(5) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
const [service, other] = some(2) as [LogPrincipalIdentity, LogPrincipalIdentity]
const NAMES = new Map([[ann, 'ann'], [ben, 'ben'], [cem, 'cem'], [dan, 'dan'], [eve, 'eve']])
const acct = (who: LogPrincipalIdentity) => `acct:${NAMES.get(who)!}`
const route = (branch: string): AuthorityAssertion => ({ relation: 'route', key: 'default', branch })
const rebind = (fee: number, was: { programHash: string; revision: number }): AuthorityAssertion => ({ relation: 'rebind', topics: ['ledger'], ...program('export default {}', { fee }), from: was })

/** The root a signed state of the votes' domain would have: what is asked here is what comes of it (`shown-rows.test.ts` has the rest). */
interface Root { readonly n: number; readonly says: string | null; readonly throughMs: number; readonly step?: { readonly number: number; readonly hash: string } }

class Log {
  readonly passkey = createLogIdentity()
  readonly code = createLogIdentity()
  readonly genesis = buildLogGenesis({
    creator: ann, creatorAccountId: 'ann', createdAtMs: T0, trustedIssuers: [service.publicKeyHex],
    settings: { decision: { readers: 'public' } },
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
    for (const who of [ben, cem, dan, eve]) this.ok(ann, { relation: 'grant', subject: acct(who), role: 'owner', target: PAGE })
  }

  /** What becomes of it: `ok` or the code. */
  say(by: LogPrincipalIdentity, assertions: readonly AuthorityAssertion[], shown?: ShownWithKeys, after = MIN): string {
    this.time += after
    const { said } = createAuthorityEntry({ logId: this.logId, author: by, authorTimeMs: this.time, assertions, ...(shown === undefined ? {} : { shown }) })
    const res = applyAuthorityEntry(this.rules, this.regs, evaluationOf(this.rules, this.regs), said, this.time, undefined, this.check)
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
  voice(by: LogPrincipalIdentity, proposalId: string, says: 'yes' | 'no' | 'abstain' | { for: string } = 'yes'): string { return this.say(by, [{ relation: 'voice', proposalId, says }]) }
  carryOut(by: LogPrincipalIdentity, proposalId: string, after?: number): string { return this.say(by, [{ relation: 'carry_out', proposalId }], undefined, after) }
  /** All of them say yes, the first of them by proposing. */
  passes(by: readonly LogPrincipalIdentity[], ...assertions: AuthorityAssertion[]): string {
    const id = this.propose(by[0]!, assertions)
    for (const who of by.slice(1)) expect(this.voice(who, id)).toBe('ok')
    return id
  }
  outcome(by: LogPrincipalIdentity, proposalId: string, root: Root, domain = 'decision'): string {
    this.roots.set(root.n, root)
    const vote = this.regs.proposals.get(proposalId)?.vote ?? '0'.repeat(64)
    const part = { of: [hexToBytes(this.logId), domain], root: new Uint8Array(32).fill(root.n), word: [], rows: [{ path: Decides.outcomePath(vote), taker: null }], proof: new Uint8Array() }
    return this.say(by, [{ relation: 'outcome', proposalId }], { rows: [part], keys: [] } as unknown as ShownWithKeys)
  }

  /** Signs in as `account`, by the word of `issuer`. */
  joins(device: LogPrincipalIdentity, accountId: string, issuer = service, after?: number): string {
    const claim = { issuedAtMs: this.time, expiresAtMs: this.time + HOUR }
    return this.say(device, [{ relation: 'join', accountId, issuerHex: issuer.publicKeyHex, ...claim, signatureHex: signJoinAttestation(issuer.signingSeed, { logId: this.logId, deviceHex: device.publicKeyHex, accountId, ...claim }) }], undefined, after)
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
  setsQuorum(quorum: QuorumConfig | null, by = ann): string { return this.say(by, [{ relation: 'quorum', quorum }]) }
  replays(): void {
    const { registers, rejected } = replayAuthority(this.rules, this.history, this.check)
    expect(registers.toRecord()).toEqual(this.regs.toRecord())
    expect([rejected, encodeKernelCbor(registers.toRecord())]).toEqual([0, encodeKernelCbor(this.regs.toRecord())])
  }
}
const THREE = [acct(ann), acct(ben), acct(cem)], ALL = [...THREE, acct(dan), acct(eve)]
/** ku's start: governors by name, more than two thirds, two weeks' notice. */
const governors: QuorumConfig = { gated: ['govern'], approvers: THREE, need: [2, 3], noticeMs: 14 * DAY }

describe('a change of the rules waits for its notice', () => {
  it('and then anybody carries it out, never early', () => {
    const log = new Log()
    expect(log.setsQuorum(governors)).toBe('ok')
    const id = log.passes([ann, ben], log.fee(1))
    // Two of three are two thirds, not more
    expect(log.regs.proposals.get(id)!.passed).toBe(undefined)
    expect(log.voice(cem, id)).toBe('ok')
    const { dueMs } = log.regs.proposals.get(id)!.passed!
    expect(dueMs).toBe(log.time + 14 * DAY)
    expect([log.fees, log.carryOut(dan, id), log.voice(ann, id, 'no')]).toEqual([undefined, 'AUTHORITY_PROPOSAL_WAITS', 'AUTHORITY_PROPOSAL_WAITS'])
    log.time = dueMs - 2
    expect([log.carryOut(dan, id, 1), log.fees, log.carryOut(dan, id, 1), log.fees]).toEqual(['AUTHORITY_PROPOSAL_WAITS', undefined, 'ok', 1])
    expect(log.regs.proposals.size).toBe(0)
    log.replays()
  })

  it('what is no rule applies at once', () => {
    const log = new Log()
    log.setsQuorum(governors)
    log.passes([ann, ben, cem], route('beta'))
    expect(log.regs.routes.get('default')).toBe('beta')
  })

  it('until somebody carries it out it can be withdrawn, also after its notice, by the same people', () => {
    const log = new Log()
    log.setsQuorum(governors)
    const id = log.passes([ann, ben, cem], log.fee(1))
    log.wait(20 * DAY)
    // Not by one of them, nor by whoever proposed it
    expect(log.say(ann, [{ relation: 'withdraw_proposal', proposalId: id }])).toBe('AUTHORITY_UNAUTHORIZED')
    log.passes([ben, ann, cem], { relation: 'withdraw_proposal', proposalId: id })
    expect([log.regs.proposals.size, log.carryOut(ann, id), log.fees]).toEqual([0, 'AUTHORITY_PROPOSAL_UNKNOWN', undefined])
    log.replays()
  })

  it('of two that contradict each other the first one carried out holds, and the other is judged anew', () => {
    const log = new Log()
    log.setsQuorum(governors)
    const [one, two] = [log.fee(1), log.fee(2)], [a, b] = [log.passes([ann, ben, cem], one), log.passes([ann, ben, cem], two)]
    log.wait(15 * DAY)
    expect([log.carryOut(eve, b), log.fees]).toEqual(['ok', 2])
    // It was made of a program that is no longer there
    expect([log.carryOut(eve, a) === 'ok', log.fees]).toEqual([false, 2])

    // One that could still be done waits for a notice of its own
    const other = new Log()
    other.setsQuorum(governors)
    const keeps = (min: number): AuthorityAssertion => ({ relation: 'history_retention', retention: { keep: 'auto', minAgeMs: min * DAY } })
    const [c, d] = [other.passes([ann, ben, cem], keeps(3)), other.passes([ann, ben, cem], keeps(5))]
    other.wait(15 * DAY)
    expect([other.carryOut(eve, c), other.carryOut(eve, d)]).toEqual(['ok', 'ok'])
    expect([other.regs.historyRetention, other.regs.proposals.get(d)!.passed!.dueMs]).toMatchObject([{ minAgeMs: 3 * DAY }, other.time + 14 * DAY])
    other.wait(15 * DAY)
    expect([other.carryOut(eve, d), other.regs.historyRetention]).toMatchObject(['ok', { minAgeMs: 5 * DAY }])
    for (const l of [log, other]) l.replays()
  })

  it('nobody carries it out who is no member, and not months later', () => {
    const log = new Log()
    log.setsQuorum(governors)
    const id = log.passes([ann, ben, cem], log.fee(1)), [stranger] = some(1) as [LogPrincipalIdentity]
    log.wait(15 * DAY)
    expect(log.carryOut(stranger, id)).not.toBe('ok')
    log.wait(MAX_PROPOSAL_TTL_MS)
    expect([log.carryOut(ann, id), log.fees]).toEqual(['AUTHORITY_PROPOSAL_EXPIRED', undefined])
  })
})

describe('the standard rule with voices in the authority', () => {
  it('counts each person once, and their last word', () => {
    const log = new Log(), [phone] = some(1) as [LogPrincipalIdentity]
    log.ok(ann, ...admitAs(phone.publicKeyHex, 'admin', 'ann'))
    log.setsQuorum({ gated: ['govern'], approvers: THREE, need: 2 })
    const id = log.propose(ann, [route('beta')])
    expect([log.voice(phone, id), log.regs.routes.get('default')]).toEqual(['ok', undefined])
    expect(log.voice(phone, id, 'no')).toBe('ok')
    expect(log.voice(ben, id)).toBe('ok')
    expect(log.regs.routes.get('default')).toBe(undefined)
    expect([log.voice(ann, id), log.regs.routes.get('default')]).toEqual(['ok', 'beta'])
    log.replays()
  })

  it('decides by who took part once the time is over, with a word for others', () => {
    const log = new Log(), voter = (who: LogPrincipalIdentity) => voterName(log.logId, acct(who))
    log.setsQuorum({ gated: ['govern'], approvers: ALL, need: [1, 2], of: 'voices', least: 3, voteMs: 2 * DAY })
    const id = log.propose(ann, [route('beta')])
    expect([log.voice(ben, id, { for: voter(ann) }), log.voice(cem, id, 'no'), log.carryOut(ann, id)]).toEqual(['ok', 'ok', 'AUTHORITY_PROPOSAL_WAITS'])
    log.wait(2 * DAY)
    expect([log.voice(dan, id, 'no'), log.carryOut(eve, id), log.regs.routes.get('default')]).toEqual(['AUTHORITY_PROPOSAL_EXPIRED', 'ok', 'beta'])
    // Too few took part: it is refused, and gone
    const few = log.propose(ann, [route('main')])
    log.wait(2 * DAY)
    expect([log.carryOut(eve, few), log.regs.routes.get('default'), log.regs.proposals.size]).toEqual(['ok', 'beta', 0])
    log.replays()
  })

  it('has other rules for other kinds of change', () => {
    const log = new Log()
    log.setsQuorum({ gated: ['govern'], approvers: ALL, need: 1, kinds: { quorum: { need: [2, 3] }, rebind: { need: 2 } } })
    log.propose(ann, [route('beta')])
    expect(log.regs.routes.get('default')).toBe('beta')
    const id = log.propose(ann, [route('main'), log.fee(1)])
    expect([log.fees, log.voice(ben, id), log.fees, log.regs.routes.get('default')]).toEqual([undefined, 'ok', 1, 'main'])
    const all = log.passes([ann, ben, cem], { relation: 'quorum', quorum: null })
    expect([log.regs.quorum === null, log.voice(dan, all), log.regs.quorum]).toEqual([false, 'ok', null])
  })

  it('has other rules for each part of the settings, and what names two of them has to meet both', () => {
    const log = new Log(), own = () => log.regs.domainFinality.get('/')!.at(-1)!, change = (more: object): AuthorityAssertion => ({ relation: 'settings', topic: '/', ...more })
    // The relation as such is no kind, and who names it by mistake is told
    for (const kind of ['settings', 'settings.', 'settings.rulesMs', '.order', 'other.order']) expect([kind, log.setsQuorum({ gated: ['govern'], approvers: ALL, need: 1, kinds: { [kind]: { need: 2 } } })]).toEqual([kind, 'AUTHORITY_MALFORMED'])
    expect(log.setsQuorum({ gated: ['govern'], approvers: ALL, need: 1, kinds: { 'settings.order': { need: 3 }, 'settings.readers': { need: 2 } } })).toBe('ok')
    log.propose(ann, [change({ limits: { fuel: 800 } })])
    expect(log.regs.domains.get('/')!.limits).toEqual({ fuel: 800 })
    const times = log.passes([ann], change({ authorTime: 'sealed' }))
    expect([log.regs.domainPrivacy.get('/')!.length, log.voice(ben, times), log.regs.domainPrivacy.get('/')!.length]).toEqual([1, 'ok', 2])
    // How old the rules can be belongs to who orders
    for (const [more, stands] of [[{ rulesMs: 5000 }, () => own().rulesMs === 5000], [{ rulesMs: 6000, authorTime: 'shown', limits: { fuel: 700 } }, () => own().rulesMs === 6000]] as const) {
      const id = log.passes([ann, ben], change(more))
      expect([stands(), log.voice(cem, id), stands()]).toEqual([false, 'ok', true])
    }
    expect(log.regs.domains.get('/')!.limits).toEqual({ fuel: 700 })
    log.replays()
  })

  it('takes a part of those who were there when it was proposed', () => {
    const log = new Log(), [late] = some(1) as [LogPrincipalIdentity]
    log.setsQuorum({ gated: ['govern'], approvers: 'holders:govern', need: [1, 2] })
    const id = log.propose(ann, [route('beta')])
    expect(log.regs.proposals.get(id)!.people).toBe(5)
    // Letting in more of those who decide takes them all, too
    expect(log.say(ann, [...admitAs(late.publicKeyHex, 'owner', 'late')])).toBe('AUTHORITY_QUORUM_REQUIRED')
    log.passes([ben, cem, dan], ...admitAs(late.publicKeyHex, 'owner', 'late'))
    expect([log.voice(late, id), log.voice(ben, id), log.regs.routes.get('default'), log.voice(cem, id), log.regs.routes.get('default')]).toEqual(['AUTHORITY_UNAUTHORIZED', 'ok', undefined, 'ok', 'beta'])
    log.replays()
  })

  it('has room for 64 people: more need a domain for their voices', () => {
    const log = new Log(), names = Array.from({ length: 65 }, (_, i) => `acct:p${i}`)
    const all = names.map(name => ({ name, key: createLogIdentity() }))
    for (let i = 0; i < 65; i += 13) log.ok(ann, ...all.slice(i, i + 13).flatMap(({ name, key }) => admitAs(key.publicKeyHex, 'writer', name.slice(5))))
    expect(log.setsQuorum({ ...governors, approvers: names })).toBe('AUTHORITY_MALFORMED')
    expect(log.setsQuorum({ ...governors, approvers: names.slice(1) })).toBe('ok')
  })
})

describe('nothing gets around whoever decides', () => {
  it('no act of one governor changes a rule, whether or not it is gated', () => {
    const log = new Log()
    // Only one capability is gated here, and every governor is an owner
    expect(log.setsQuorum({ ...governors, gated: ['moderate'] })).toBe('ok')
    const { verifier } = log.regs.domainFinality.get('/')![0]!, by = log.regs.signers.step
    const acts: AuthorityAssertion[][] = [
      [{ relation: 'quorum', quorum: { gated: ['govern'], approvers: acct(ann), need: 1 } }], [{ relation: 'quorum', quorum: null }], [log.fee(9)],
      [{ relation: 'bind', topics: ['other'], ...program('export default {}') }],
      [{ relation: 'authority_rules', rules: `cas:sha256-${'a'.repeat(64)}` }],
      [{ relation: 'settings', topic: '/', order: { ...verifier, policy: notaryPolicy(other.publicKeyHex) } }], [{ relation: 'settings', topic: '/', rulesMs: 5000 }],
      [{ relation: 'settings', topic: '/', limits: { fuel: 5 } }], [{ relation: 'settings', topic: '/', authorTime: 'sealed' }], [{ relation: 'settings', topic: '/', allows: [verifier.verifier] }],
      [{ relation: 'history_retention', retention: { keep: 'auto', minAgeMs: DAY } }],
      [{ relation: 'revoke_grant', subject: acct(ben), role: 'owner', target: PAGE }, { relation: 'remove_person', accountId: 'ben' }],
    ]
    for (const act of acts) expect([act[0]!.relation, log.say(ann, act)]).toEqual([act[0]!.relation, expect.not.stringMatching(/^ok$/u)])
    expect([log.regs.quorum!.need, log.fees, log.regs.signers.step]).toEqual([[2, 3], undefined, by])
    // What is no rule goes on as before
    log.ok(ben, { relation: 'display_name', displayName: 'Ben' }).ok(ann, ...admitAs(other.publicKeyHex, 'writer', 'zoe'))
  })

  it("the program in force judges its own successor, never the new one's word", () => {
    const log = new Log()
    log.setsQuorum(governors)
    const alone: QuorumConfig = { gated: ['govern'], approvers: acct(ann), need: 1 }
    const id = log.propose(ann, [{ relation: 'quorum', quorum: alone }])
    expect([log.regs.proposals.get(id)!.passed, log.carryOut(ann, id)]).toEqual([undefined, 'AUTHORITY_PROPOSAL_WAITS'])
    for (const who of [ben, cem]) expect(log.voice(who, id)).toBe('ok')
    expect(log.regs.quorum).toMatchObject(governors)
    log.wait(14 * DAY)
    expect([log.carryOut(ann, id), log.regs.quorum]).toEqual(['ok', alone])
  })

  it('signers make their steps as their rule says, and only the group gives them another rule', () => {
    const log = new Log(), { hash, number } = log.regs.signers.step
    const asks = (...changes: SignerChange[]): AuthorityAssertion => ({ relation: 'signers_ask', changes, step: { number, hash } })
    log.setsQuorum(governors)
    const agree = (ask: AuthorityAssertion): string => {
      expect(log.say(ann, [ask])).toBe('ok')
      return log.say(log.passkey, [{ relation: 'signers_say', ask: [...log.regs.signersAsks.keys()].at(-1)!, word: { yes: true }, step: { number, hash } }])
    }
    expect(agree(asks({ by: [], waitMs: 40 * DAY }))).toBe('AUTHORITY_QUORUM_REQUIRED')
    // Once the group says so, they step to that rule, and to no other
    const { need = 1 } = log.regs.signers
    const id = log.passes([ann, ben, cem], { relation: 'quorum', quorum: { ...governors, signers: { by: [], need, waitMs: 30 * DAY } } })
    log.wait(15 * DAY)
    expect(log.carryOut(ann, id)).toBe('ok')
    expect(agree(asks({ by: [], waitMs: 40 * DAY }))).toBe('AUTHORITY_QUORUM_REQUIRED')
    expect([agree(asks({ by: [], waitMs: 30 * DAY })), log.regs.signers.waitMs]).toEqual(['ok', 30 * DAY])
  })

  it('and a stolen key of a signer goes by the signers alone, without anybody else', () => {
    const log = new Log(), [phone] = some(1) as [LogPrincipalIdentity]
    log.ok(ann, { relation: 'admit', principalHex: phone.id, accountId: 'ann' })
    log.setsQuorum(governors)
    expect([log.step(ann, { admit: phone.id, lists: { roots: 1, closings: 1, list: 1 } }), log.step(log.code, { remove: [phone.id] })]).toEqual(['ok', 'ok'])
    expect(log.regs.signers.step.number).toBe(2)
  })

  it('and it does not lock itself out', () => {
    const log = new Log()
    // More than there are, by a number, by a kind, or for those who stand by
    for (const quorum of [
      { ...governors, need: 4 }, { ...governors, kinds: { rebind: { need: 4 } } }, { ...governors, approvers: ['acct:nobody', 'acct:gone'] },
      { ...governors, fallback: ['acct:nobody', acct(dan)] },
    ]) expect(log.setsQuorum(quorum)).toBe('AUTHORITY_QUORUM_LOCKOUT')
    expect(log.setsQuorum({ ...governors, fallback: [acct(dan), acct(eve)] })).toBe('ok')
    // The last device of one who is needed, whoever does it
    expect(log.say(dan, [{ relation: 'revoke_device', principalHex: dan.id }])).toBe('AUTHORITY_QUORUM_LOCKOUT')
  })
})

describe('voices in a domain of their own', () => {
  const VOTES: QuorumConfig = { gated: ['govern'], approvers: '@signed-in', votes: 'decision', noticeMs: 14 * DAY, fallback: THREE }
  const binds = (rules: JsonValue, more: object = {}) => ({ topics: [...VOTES_TOPICS], ...program('votes', { rules, instanceCommands: ['voice', 'count'], ...more }) })
  const counted = (log: Log) => log.ok(ann, { relation: 'bind', ...binds({ need: [1, 2], of: 'voices', least: 2, voteMs: DAY }) })

  it('need a program that can make the topics of each vote', () => {
    for (const bound of [{ ...binds({ need: 1 }), topics: ['decision/*'] }, binds({ need: 1 }, { instanceCommands: ['count'] }), { topics: ['decision/*'], ...program('own') }, { topics: ['decision/*/*'], ...program('own', { instanceCommands: ['aye'] }) }]) {
      const log = new Log()
      log.ok(ann, { relation: 'bind', ...bound })
      expect(log.setsQuorum(VOTES)).toBe('AUTHORITY_QUORUM_LOCKOUT')
    }
    const own = new Log()
    own.ok(ann, { relation: 'bind', topics: ['decision/*'], ...program('own', { instanceCommands: ['aye'] }) })
    expect(own.setsQuorum(VOTES)).toBe('ok')
  })

  it('need a program, a notice and people who stand by', () => {
    const log = new Log()
    expect(log.setsQuorum(VOTES)).toBe('AUTHORITY_QUORUM_LOCKOUT')
    counted(log)
    const { noticeMs: _n, ...now } = VOTES, { fallback: _f, ...nobody } = VOTES
    for (const quorum of [now, nobody, { ...VOTES, need: 2 }]) expect(log.setsQuorum(quorum)).toBe('AUTHORITY_MALFORMED')
    expect(log.setsQuorum({ ...VOTES, votes: '/' })).toBe('AUTHORITY_QUORUM_LOCKOUT')
    expect(log.setsQuorum({ ...VOTES, votes: 'authority' })).not.toBe('ok')
    expect(log.setsQuorum(VOTES)).toBe('ok')
  })

  it('count by the row of the outcome under a signed root, and by nothing else', () => {
    const log = counted(new Log())
    log.setsQuorum(VOTES)
    const id = log.propose(ann, [log.fee(1)])
    expect(log.regs.proposals.get(id)).toMatchObject({ people: 5, vote: log.history.at(-1)!.entry.id, voices: {} })
    // Not a voice in the authority, another domain, no decision yet, a word that is none, or a root by signers from before
    expect(log.voice(ben, id)).toBe('AUTHORITY_MALFORMED')
    expect(log.carryOut(ben, id)).toBe('AUTHORITY_PROPOSAL_WAITS')
    expect(log.outcome(ben, id, { n: 1, says: 'passed', throughMs: log.time }, '/')).toBe('AUTHORITY_MALFORMED')
    expect(log.outcome(ben, id, { n: 2, says: null, throughMs: log.time })).toBe('AUTHORITY_PROPOSAL_WAITS')
    expect(log.outcome(ben, id, { n: 3, says: 'maybe', throughMs: log.time })).toBe('AUTHORITY_MALFORMED')
    expect(log.outcome(ben, id, { n: 4, says: 'passed', throughMs: log.time, step: { number: 7, hash: 'a'.repeat(64) } })).toBe('AUTHORITY_SOURCE')
    expect(log.outcome(ben, id, { n: 5, says: 'passed', throughMs: log.time })).toBe('ok')
    const { root, dueMs } = log.regs.proposals.get(id)!.passed!
    expect([root, dueMs]).toEqual(['05'.repeat(32), log.time + 14 * DAY])
    log.wait(15 * DAY)
    expect([log.carryOut(eve, id), log.fees]).toEqual(['ok', 1])
    log.replays()
  })

  it('a second outcome that contradicts the first leaves neither standing', () => {
    for (const [says, throughMs, gone] of [['refused', 0, true], [null, 1, true], [null, -1, false], ['passed', 1, false]] as const) {
      const log = counted(new Log())
      log.setsQuorum(VOTES)
      const id = log.propose(ann, [log.fee(1)]), at = log.time + DAY
      expect(log.outcome(ben, id, { n: 1, says: 'passed', throughMs: at })).toBe('ok')
      expect(log.outcome(cem, id, { n: 2, says, throughMs: at + throughMs })).toBe(gone ? 'ok' : 'AUTHORITY_PROPOSAL_WAITS')
      expect(log.regs.proposals.has(id)).toBe(!gone)
      log.wait(20 * DAY)
      expect([log.carryOut(eve, id), log.fees]).toEqual(gone ? ['AUTHORITY_PROPOSAL_UNKNOWN', undefined] : ['ok', 1])
      log.replays()
    }
  })

  it('those who stand by take over only after the notice and a month, and the approvers stop them', () => {
    const log = counted(new Log())
    log.setsQuorum(VOTES)
    const takes = [{ relation: 'quorum' as const, quorum: Decides.fallbackQuorum(VOTES) }]
    // Nobody else, nothing else, and not as an ordinary proposal
    expect(() => log.propose(dan, takes, { fallback: true })).toThrow('AUTHORITY_UNAUTHORIZED')
    expect(() => log.propose(ann, [log.fee(1)], { fallback: true })).toThrow('AUTHORITY_MALFORMED')
    expect(() => log.propose(ann, [{ relation: 'quorum', quorum: { ...takes[0]!.quorum, approvers: [acct(ann)], need: 1 } }], { fallback: true })).toThrow('AUTHORITY_MALFORMED')
    const id = log.propose(ann, takes, { fallback: true })
    expect([log.voice(dan, id), log.voice(ben, id), log.regs.proposals.get(id)!.passed]).toEqual(['AUTHORITY_UNAUTHORIZED', 'ok', undefined])
    expect(log.voice(cem, id)).toBe('ok')
    expect(log.regs.proposals.get(id)!.passed!.dueMs).toBe(log.time + 44 * DAY)
    const stop = log.propose(dan, [{ relation: 'withdraw_proposal', proposalId: id }])
    expect([log.outcome(dan, stop, { n: 1, says: 'passed', throughMs: log.time }), log.regs.proposals.size]).toEqual(['ok', 0])

    // With nobody left to stop them they decide as named governors do, and can go back from there
    const again = log.propose(ann, takes, { fallback: true })
    for (const who of [ben, cem]) log.voice(who, again)
    log.wait(44 * DAY)
    expect([log.carryOut(cem, again), log.regs.quorum]).toEqual(['ok', { gated: ['govern'], approvers: [...THREE].sort(), need: [2, 3], noticeMs: 14 * DAY }])
    log.replays()
  })

  it('of the program that counts them only the group changes anything', () => {
    const log = counted(new Log())
    log.setsQuorum(VOTES)
    const { programHash, revision } = log.regs.bindings.get('decision/*')!
    const change = (rules: JsonValue): AuthorityAssertion => ({ relation: 'rebind', ...binds(rules), from: { programHash, revision } })
    expect(log.say(ann, [change({ need: 1 })])).toBe('AUTHORITY_QUORUM_REQUIRED')
    // Nor can the group take settings that are none, or more than there are people for
    for (const rules of [{ need: 0 }, { need: 9 }]) {
      const id = log.propose(ann, [change(rules)])
      expect(log.outcome(ben, id, { n: 1, says: 'passed', throughMs: log.time })).toBe('AUTHORITY_QUORUM_LOCKOUT')
    }
    const id = log.propose(ann, [change({ need: 2 })])
    expect(log.outcome(ben, id, { n: 1, says: 'passed', throughMs: log.time })).toBe('ok')
    log.wait(15 * DAY)
    expect([log.carryOut(ben, id), log.regs.bindings.get('decision/*')!.config]).toEqual(['ok', { rules: { need: 2 }, instanceCommands: ['voice', 'count'] }])
  })
})

describe('who has a voice', () => {
  const signedIn = (log: Log): Log => log.ok(ann, { relation: 'grant', subject: '@signed-in', role: 'reader', target: PAGE })
  it('is told by the minute and by the order of who came: nobody after the proposal, everybody before it', () => {
    const log = signedIn(new Log()), [fay, gus] = some(2) as [LogPrincipalIdentity, LogPrincipalIdentity]
    log.setsQuorum({ gated: ['govern'], approvers: '@signed-in', need: [1, 2], noticeMs: DAY })
    log.wait(MIN - (log.time % MIN) + 1000)
    expect([log.joins(fay, 'fay', service, 1000), log.time % MIN]).toEqual(['ok', 2000])
    const nonce = 'ab'.repeat(16), assertions = [log.fee(4)]
    expect(log.say(fay, [{ relation: 'propose', nonce, expiresAtMs: log.time + 10 * DAY, assertions }], undefined, 1000)).toBe('ok')
    const id = proposalIdOf(log.logId, nonce, assertions)
    expect([log.joins(gus, 'gus', service, 1000), log.say(gus, [{ relation: 'voice', proposalId: id, says: 'yes' }], undefined, 1000)]).toEqual(['ok', 'AUTHORITY_UNAUTHORIZED'])
    expect(Object.keys(log.regs.proposals.get(id)!.voices)).toEqual(['acct:fay'])
    // One who holds no `bind` proposes a program all the same: it is the decision that changes it, and told so where they try it alone
    expect(log.say(fay, [log.fee(5)])).toBe('AUTHORITY_QUORUM_REQUIRED')
    for (const who of [ann, ben, cem]) expect(log.voice(who, id)).toBe('ok')
    expect(log.regs.proposals.get(id)!.passed).toBeDefined()
    log.wait(DAY)
    expect([log.carryOut(gus, id), log.fees]).toEqual(['ok', 4])
    // A capability the quorum does not decide stays withheld from a device that only signed in
    const ungated = log.propose(fay, [{ relation: 'grant', subject: 'acct:gus', role: 'writer', target: PAGE }])
    for (const who of [ann, ben]) expect(log.voice(who, ungated)).toBe('ok')
    expect(log.voice(cem, ungated)).toBe('AUTHORITY_UNAUTHORIZED')
    log.replays()
  })
})

describe('who confirms accounts', () => {
  const signedIn = (log: Log) => log.ok(ann, { relation: 'grant', subject: '@signed-in', role: 'reader', target: PAGE })
  const names = (...who: LogPrincipalIdentity[]): AuthorityAssertion => ({ relation: 'issuers', issuers: who.map(w => w.publicKeyHex).sort() })

  it('is a rule that only a decision changes, after its notice; whom the former one confirmed stays', () => {
    const log = signedIn(new Log()), [fay, gus, hal, ida] = some(4) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    log.setsQuorum(governors)
    expect([log.joins(fay, 'fay'), log.joins(gus, 'gus', other)]).toEqual(['ok', 'AUTHORITY_SELF_ADMISSION_REJECTED'])
    // Nor by one governor, whatever is gated
    expect(log.say(ann, [names(service, other)])).toBe('AUTHORITY_QUORUM_REQUIRED')
    const id = log.passes([ann, ben, cem], names(other))
    expect([log.joins(gus, 'gus', other), log.joins(gus, 'gus')]).toEqual(['AUTHORITY_SELF_ADMISSION_REJECTED', 'ok'])
    log.wait(14 * DAY)
    expect([log.carryOut(dan, id), log.joins(hal, 'hal'), log.joins(ida, 'ida', other)]).toEqual(['ok', 'AUTHORITY_SELF_ADMISSION_REJECTED', 'ok'])
    expect([fay, gus, hal, ida].map(d => log.reads(d))).toEqual([true, true, false, true])
    log.replays()
  })

  it('a step of the signers takes one off at once, and puts none on', () => {
    const log = signedIn(new Log()), [fay, gus] = some(2) as [LogPrincipalIdentity, LogPrincipalIdentity], id = principalOf(service.publicKeyHex)
    log.setsQuorum(governors)
    expect(log.joins(fay, 'fay')).toBe('ok')
    expect([log.step(ann, { distrust: [other.id] }), log.step(ann, { distrust: [id] })]).toEqual(['SIGNERS_INVALID', 'ok'])
    expect([log.joins(gus, 'gus'), log.reads(fay), log.regs.issuers]).toEqual(['AUTHORITY_SELF_ADMISSION_REJECTED', true, []])
    // Another comes with the notice
    const next = log.passes([ann, ben, cem], names(other))
    expect(log.joins(gus, 'gus', other)).toBe('AUTHORITY_SELF_ADMISSION_REJECTED')
    log.wait(14 * DAY)
    expect([log.carryOut(ann, next), log.joins(gus, 'gus', other)]).toEqual(['ok', 'ok'])
    log.replays()
  })

  it('a request that waits on its word goes with it', () => {
    const log = signedIn(new Log()), [fay] = some(1) as [LogPrincipalIdentity]
    log.ok(ann, { relation: 'admission_mode', mode: 'approval' }, { relation: 'approval_scope', scope: 'every' })
    expect([log.joins(fay, 'fay'), log.regs.joinRequests.size, log.step(ann, { distrust: [service.id] }), log.regs.joinRequests.size]).toEqual(['ok', 1, 'ok', 0])
  })

  it('the decision can put out whom a stolen one let in since a time, and nobody else', () => {
    const log = signedIn(new Log()), [early, thief, made, listed, known, back] = some(6) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    log.ok(ann, names(service, other))
    expect(log.joins(early, 'early')).toBe('ok')
    log.wait(DAY)
    const from = log.time
    expect([log.joins(made, 'made'), log.joins(known, 'known', other), log.joins(listed, 'listed')]).toEqual(['ok', 'ok', 'ok'])
    // Somebody here vouched for this one
    log.ok(ann, { relation: 'admit', principalHex: listed.id, accountId: 'listed' })
    log.setsQuorum(governors)
    expect(() => log.propose(ann, [{ relation: 'issuers', issuers: [other.publicKeyHex], outFromMs: -1 }])).toThrow()
    const id = log.passes([ann, ben, cem], { relation: 'issuers', issuers: [other.publicKeyHex], outFromMs: from })
    expect(log.joins(thief, 'thief')).toBe('ok')
    log.wait(14 * DAY)
    expect(log.carryOut(ann, id)).toBe('ok')
    expect([early, thief, made, listed, known, ann, ben].map(d => log.reads(d))).toEqual([true, false, false, true, true, true, true])
    // A person among them comes back with another device, by the word of another
    expect([log.joins(back, 'made', other), log.reads(back), log.joins(made, 'made', other)]).toEqual(['ok', true, 'AUTHORITY_SELF_ADMISSION_REJECTED'])
    log.replays()
  })
})
