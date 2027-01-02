/** Authority changes are signed facts with notary receipts. Replay in receipt-time and fact-id order derives the registers used by admission. */
import {
  accountSubject, agreesOf, ANY_ORG, ANYONE, CONFIRMED_CAPABILITIES, ENTERS, fromOf, fromSet, isRuntimeCapability, lowestAbove, MAX_SLOTS, nearestName, NEVER, orgSet, PAGE, roleMay, roleOf, sealed,
  SIGNED_IN, SIGNERS, subjectKind, type Power, type RowId, type RuleRow,
} from '@chronolog/authority'
import { NOT_HELD } from '@chronolog/authority/rights'
import { AUTHORITY_DOMAIN, bytesToHex, hexToBytes, isTemplate, KEY_SCHEME, principalOf, sha256Sync, utf8, type PrincipalId } from '@chronolog/canonical'
import { signMLDSA65Sync, throwHostFault, verifyMLDSA65Sync } from '@chronolog/crypto'
import {
  encodeEntry, encodeKernelCbor, FoldInterruptedError, readEntry, signDrafts, type EntryRequest, type EntrySigner, type EntryStatement, type LogEntry,
  type WholeKey,
} from '@chronolog/kernel'
import { isCircle } from '@chronolog/protocol'
import { Acting, asksFor, decidesOf, proposed, type Applied, type Decided, type Joining, type Stated } from './authority-acting.js'
import { inPlaces, placeAt, targetOf } from './authority-acts.js'
import { authorityPrincipals, endsOf, everGoverned, expiryPassed, isJoined, ordersDomain, waitsToEnter } from './authority-asked.js'
import { joinWaits, vouches } from './authority-credentials.js'
import {
  ASKED_ANEW_MS, AuthorityRegisters, displayNameKey, givesWord, memberIndex, proposalIdOf, queueJoinRequest, reject, settleRights,
  type AuthorityApplyResult, type AuthorityRejected, type FinalitySegment, type ProposalRegister,
} from './authority-registers.js'
import { goesBy, readStatement, writeStatement, type Said } from './authority-relations.js'
import { reliedAsks } from './authority-relies.js'
import { authorityStateOf, can, capsOf, cohortUntil, guestState, judgeChange, lacksOf, namesSubject, rulesAsked, viaOf, type Refused } from './authority-rights.js'
import type { AuthorityCheck } from './authority-sources.js'
import type { AuthorityAssertion, AuthorityGenesis, SignersRule } from './authority-statements.js'
import { deviceSubjectOf, principalOfSubject } from './authority-values.js'
import { settleCircles } from './circles.js'
import { hasOrder, orderingKeyProblem } from './domain-records.js'
import { digestsOf, giveInvited, judgeIdentity, letAgentIn, type IdentitySaid } from './judge-identity.js'
import { judgeKeys, type KeysSaid } from './judge-keys.js'
import { installRelease, judgePlaces, type PlacesSaid } from './judge-places.js'
import { judgePowers, type PowersSaid } from './judge-powers.js'
import { keysChanged } from './layered-map.js'
import type { GivenEntry, ShownWithKeys } from './log-session-types.js'
import type { SeatHere, TakenSources } from './source-rules.js'

/** Whether an entry of the authority says something for which `authority-decides.ts` is needed: what a topic sets, or what several decide. */
export const setsMore = ({ says }: Pick<LogEntry, 'says'>): boolean => says.some(s => {
  if (s.relation !== 'rule') return s.relation === 'settings' || s.relation === 'propose' || s.relation === 'voice' || s.relation === 'carry_out'
  const a = assertionOf(s)
  // (one that nobody meets may hold settings where they are: `hold`)
  return a !== null && 'ways' in a && (a.ways.length === 0 || agreesOf(a).length > 0)
})
/** Whether entries need it that say nothing of the kind themselves: because a rule in force takes the word of several, or a proposal is still open. */
export const needsMore = ({ rules, proposals }: { readonly rules: Iterable<readonly [string, RuleRow]>; readonly proposals: Iterable<readonly [string, ProposalRegister]> }): boolean =>
  [...proposals].length > 0 || [...rules].some(([, rule]) => agreesOf(rule).length > 0)

const takesOrder = (a: Said | null): boolean => a !== null && (a.relation === 'propose' ? a.assertions.some(takesOrder)
  : a.relation === 'signers_ask' || (a.relation === 'settings' && a.order !== undefined && hasOrder([{ verifier: a.order }])))
/** Whether an entry of the authority can give a domain an order, or asks for that. */
export const setsOrder = ({ says }: Pick<LogEntry, 'says'>): boolean => says.some(s => ['settings', 'signers_ask', 'propose'].includes(s.relation) && takesOrder(assertionOf(s)))
/** Whether a domain has an order under these, or something still open can give it one. */
export const holdsOrder = ({ domainFinality, proposals, signersAsks }: {
  readonly domainFinality: Iterable<readonly [string, readonly FinalitySegment[]]>; readonly proposals: Iterable<readonly [string, ProposalRegister]>; readonly signersAsks: Iterable<unknown>
}): boolean => [...signersAsks].length > 0 || [...domainFinality].some(([, segments]) => hasOrder(segments)) || [...proposals].some(([, p]) => p.assertions.some(takesOrder))

/** Registers that entries are folded onto, as far as it matters for what code that needs. */
export type FoldsOnto = Parameters<typeof needsMore>[0] & Parameters<typeof holdsOrder>[0]

/** An assertion as an entry says it. */
export const said = (a: AuthorityAssertion): EntryStatement => {
  const [relation, value] = writeStatement(a)
  return { relation, value }
}
/** What only lets somebody in, or says something about them: nothing that was written before means anything else through it. */
const LETS_IN: ReadonlySet<string> = new Set<AuthorityAssertion['relation']>([
  'admit', 'power', 'join', 'invite', 'redeem', 'answer_join', 'group_epoch', 'group_pseudonyms', 'wrap_key', 'member_wrap_key',
  'seat_secret', 'new_seat', 'refresh', 'display_name', 'guardians', 'recovery_request', 'recovery_share', 'cancel_recovery', 'propose', 'voice', 'carry_out', 'withdraw_proposal', 'audience',
])
/**
 * Whether every domain is to be closed past this entry: what was written before it can come out differently after it (a right was taken, a program
 * bound, a rule changed), or others vote from there on (it gives one of the words in `voting`), and those before them close their part.
 */
export const turnsPage = ({ head, says, by }: Pick<LogEntry, 'head' | 'says' | 'by'>, voting: ReadonlySet<string>, regs: TurnRegisters): boolean =>
  says.some(s => (!LETS_IN.has(s.relation) && !(s.relation === 'settings' && beginsAt(regs, (s.value as { readonly topic?: unknown }).topic, head.at!))) || (GIVES.has(s.relation) && givesVote(s, by, voting, regs)))
type TurnRegisters = Pick<AuthorityRegisters, 'domainFinality' | 'words' | 'accounts' | 'revoked' | 'powersOf'>
/** What gives somebody something: by itself, by an invitation, or by the answer to who asked to come in. */
const GIVES: ReadonlySet<string> = new Set<AuthorityAssertion['relation']>(['power', 'redeem', 'answer_join'])
/**
 * Whether one of these words is given to somebody: by a power, or one in the place of another, which may have given more. Whoever came in by an invitation or an answer has what that gave
 * (`regs` are later than the entry). Where the key is out again nobody can tell any more, so it counts.
 */
function givesVote(said: EntryStatement, by: PrincipalId, voting: ReadonlySet<string>, regs: TurnRegisters): boolean {
  const a = assertionOf(said), { words } = regs, gives = (power: Pick<Power, 'may' | 'except' | 'only'>): boolean => [...voting].some(word => givesWord(words, power, word))
  if (a?.relation === 'redeem' || (a?.relation === 'answer_join' && a.yes)) {
    const key = a.relation === 'redeem' ? by : a.key, account = regs.accounts.get(key)
    return (voting.size > 0 && regs.revoked.has(key)) || regs.powersOf(account === undefined ? deviceSubjectOf(key) : accountSubject(account)).some(gives)
  }
  if (a?.relation !== 'power') return false
  const may = a.may.map(one => { const role = roleOf(one); return role === null ? one : roleMay(nearestName(name => words.has(name), role, a.at) ?? role) })
  return a.instead !== undefined || gives({ ...a, may })
}

/** A new domain has nothing written before it, and the one above takes nothing more from there on by the position alone. */
const beginsAt = ({ domainFinality }: Pick<AuthorityRegisters, 'domainFinality'>, topic: unknown, atMs: number): boolean =>
  typeof topic === 'string' && !isTemplate(topic) && domainFinality.get(topic)?.[0]?.from === atMs

/** The assertion one statement of an entry makes, or null: it is none. */
export const assertionOf = ({ relation, value }: EntryStatement): Said | null => readStatement(relation, value)

/** An entry as it is given to somebody, with what it says. */
export interface AuthoredEntry extends GivenEntry { readonly said: LogEntry }

/** Author a signed entry of one log's authority. */
export function createAuthorityEntry(params: {
  readonly logId: string
  readonly author: EntrySigner
  readonly authorTimeMs: number
  readonly assertions: readonly AuthorityAssertion[]
  readonly request?: EntryRequest
  /** What it shows of the log's sources (`source`, `seated`). */
  readonly shown?: ShownWithKeys
  /** Who signs it, too: a keyring that is let in, say (`KeyringOwner.agreed`). */
  readonly along?: readonly EntrySigner[]
  /** The powers that it goes by, and by no others of its author's (the note `by`, docs/POWERS.md §4.2). Left out: by any. */
  readonly powers?: readonly RowId[]
}): AuthoredEntry {
  const { logId, author, authorTimeMs: at, assertions, request, shown, along = [], powers = [] } = params
  const [entry] = signDrafts(author, [{ log: hexToBytes(logId), domain: AUTHORITY_DOMAIN, at, says: assertions.map(said), ...(powers.length === 0 ? {} : { notes: [{ relation: 'by', value: goesBy.write({ powers: [...new Set(powers)].sort() }) }] }), ...(shown === undefined ? {} : { shown: shown.rows }), ...(request === undefined ? {} : { request }) }], along)
  return { entry: encodeEntry(entry!), keys: [...[author, ...along].map(({ publicKey }): WholeKey => [KEY_SCHEME, publicKey]), ...shown?.keys ?? []], said: readEntry(entry!) }
}

/** Whether an entry by `authorHex` at `at` may remove `principalHex` (`revoke_device`, `revoke_keyring`). */
export function mayRemove(genesis: AuthorityGenesis, regs: AuthorityRegisters, authorHex: string, principalHex: PrincipalId, at: number): boolean {
  const assertion: AuthorityAssertion = regs.keyringScopes.has(principalHex) ? { relation: 'revoke_keyring', principalHex, keeps: [] } : { relation: 'revoke_device', principalHex }
  const made = triedAs(genesis, regs, principalOf(authorHex), [assertion], at)
  return made.ok && made.asks.length === 0
}
/**
 * What would come of it if `author` said this at `at`, as the log judges it: a question only, so nothing is written and it has no id. Where it takes the agreement of others (`asks`), the
 * registers are those after they agreed. `decides`: who counts, where a rule in force or one of these takes the word of several (`needsMore`, `setsMore`).
 */
export function triedAs(genesis: AuthorityGenesis, regs: AuthorityRegisters, author: PrincipalId, assertions: readonly AuthorityAssertion[], at: number, decides?: AuthorityCheck['decides']): Applied {
  const asked: Stated = { id: '0'.repeat(64), by: author, says: assertions.map(said), shown: [], along: [] }, now = Math.max(at, regs.timeMs)
  const check = decides === undefined ? undefined : { decides } as AuthorityCheck, made = applyAs(genesis, regs, asked, assertions as readonly Said[], now, check)
  if (!made.ok || made.asks.length === 0 || check === undefined) return made
  const met = decides!.metByEntry(authorityStateOf(genesis, regs), made.asks, asked), asks = made.asks.filter(id => !met.includes(id))
  return { ...made, asks: asks.length > 0 && decidesAlone(genesis, regs, asked, asks, assertions as readonly Said[], now, check) ? [] : asks }
}

/** Statements that are judged by nothing but what they make of people's rights: where that is nothing, only somebody of the log says them. */
const BY_EFFECT: ReadonlySet<string> = new Set(['agent', 'ban', 'end', 'group', 'group_member', 'power', 'remove_person', 'revoke_device', 'revoke_keyring', 'rule'])
/** What guardians and signers decide, by a rule of its own. */
const BY_RULE: ReadonlySet<string> = new Set(['recover', 'guardians', 'signers_ask', 'signers_say'])

/** Assertions that can take `read` away from someone (then key groups may need a new epoch). */
const NARROWING: ReadonlySet<string> = new Set([
  'admit', 'revoke_device', 'revoke_keyring', 'power', 'words', 'group', 'group_member', 'rule', 'end', 'ban', 'guardians', 'recover', 'settings', 'remove_person', 'agent', 'rekey', 'source',
])

/** Refuse `regs` where a key that orders a domain, or did, is or was a device, has a power or is in a group, or signs anything else. */
function orderingKeyRefusal(regs: AuthorityRegisters): AuthorityRejected | null {
  const policies = [...regs.domainFinality.values()].flatMap(segments => segments.map(s => s.verifier.policy))
  const { memberOf } = memberIndex(regs)
  const holds = (subject: string): boolean => regs.powerOf.has(subject) || (memberOf.get(subject)?.length ?? 0) > 0
  const problem = orderingKeyProblem(policies, key => regs.devices.has(principalOf(key)) ? 'is or was a device of this log' : holds(deviceSubjectOf(key)) ? 'has a power or is in a group' : null)
  return problem === null ? null : reject('ORDERING_KEY_IN_USE', problem.slice('ORDERING_KEY_IN_USE: '.length))
}

/** Judge an entry of the authority, whose signatures hold, against the registers before it. */
export function applyAuthorityEntry(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  entry: LogEntry,
  nowMs: number,
  /** What checks an entry that shows another log. Without it such an entry stops the fold: this device can't judge it yet. */
  check?: AuthorityCheck,
): AuthorityApplyResult {
  if (bytesToHex(entry.head.log) !== genesis.logId || entry.head.domain !== AUTHORITY_DOMAIN) return reject('AUTHORITY_WRONG_TARGET', 'it was not written for the authority of this log')
  const assertions: Said[] = []
  for (const statement of entry.says) {
    const a = assertionOf(statement)
    if (a === null) return reject('AUTHORITY_MALFORMED', 'every statement must be one the authority knows')
    assertions.push(a)
  }
  if (entry.wrong !== null || entry.commands.length + entry.expects.length + entry.content.length > 0 || entry.family !== null || entry.takes !== null) {
    return reject('AUTHORITY_MALFORMED', 'an entry of the authority holds statements only')
  }
  const [note, ...others] = entry.notes, powers = note === undefined ? [] : note.relation === 'by' && others.length === 0 ? goesBy.read(note.value)?.powers : undefined
  if (powers === undefined) return reject('AUTHORITY_MALFORMED', 'the one note that an entry of the authority can have names the powers that it goes by')
  const { id, by, says, along, shown, approved, askedFrom } = entry
  return applyStatements(genesis, regs, { id, by, says, along, shown, approved, askedFrom, powers }, assertions, nowMs, check)
}

const stepRule = ({ need, by, waitMs }: SignersRule): string => JSON.stringify([need, by, waitMs])

/** What is said of a proposal: each stands alone. */
const PROPOSING: ReadonlySet<string> = new Set(['propose', 'voice', 'carry_out', 'withdraw_proposal'])

/** Judge what an entry says. What takes the agreement of others has it by the signatures of the entry, or is refused with the rules that ask for it (docs/POWERS.md §5). */
function applyStatements(genesis: AuthorityGenesis, regs: AuthorityRegisters, entry: Stated, assertions: readonly Said[], nowMs: number, check?: AuthorityCheck): AuthorityApplyResult {
  const applied = applyAs(genesis, regs, entry, assertions, nowMs, check)
  if (!applied.ok) return applied
  const next = applied.registers
  if (applied.asks.length > 0) {
    const met = decidesOf(check).metByEntry(authorityStateOf(genesis, regs), applied.asks, entry), left = applied.asks.filter(id => !met.includes(id))
    if (left.length > 0 && !decidesAlone(genesis, regs, entry, left, assertions, nowMs, check)) return asksFor(regs, left, assertions)
  }
  countAnew(genesis, next, nowMs, check)
  const a = assertions[0]
  const id = a?.relation === 'propose' ? proposalIdOf(genesis.logId, a.nonce, a.assertions) : a?.relation === 'voice' || a?.relation === 'carry_out' ? a.proposalId : undefined
  if (id === undefined || !next.proposals.has(id)) return { ok: true, registers: next }
  const out = goOn(genesis, next, id, entry, a?.relation === 'voice' && a.says !== 'yes', nowMs, check)
  if (!out.ok || a!.relation !== 'carry_out' || entry.shown.length > 0) return out
  const was = regs.proposals.get(id)!, is = out.registers.proposals.get(id)
  if (is === undefined || JSON.stringify([was.ballots, was.passed]) !== JSON.stringify([is.ballots, is.passed])) return out
  return reject('AUTHORITY_PROPOSAL_WAITS', is.passed === undefined ? 'it is not decided yet' : `it can be carried out from ${is.passed.dueMs} on`)
}
/** Whether the author's own voice is enough for these rules, at once: then there is nothing to propose. So somebody with `admit` lets people in where a rule asks one such voice. */
function decidesAlone(genesis: AuthorityGenesis, regs: AuthorityRegisters, { id, by }: Stated, rules: readonly RowId[], assertions: readonly Said[], nowMs: number, check: AuthorityCheck | undefined): boolean {
  const ballots = decidesOf(check).ballotsOf(authorityStateOf(genesis, regs), id, rules, by)
  if ('code' in ballots) return false
  const now = countedNow(genesis, regs, proposed(genesis, regs, by, ballots, { assertions, nonce: id, expiresAtMs: nowMs }, nowMs, check), nowMs, check)
  return now !== null && now.dueMs !== null && now.dueMs <= nowMs
}
/** The proposals of which something has passed, as they stand after an entry: whose voice fell away counts no more, and then a wait begins again. */
function countAnew(genesis: AuthorityGenesis, next: AuthorityRegisters, nowMs: number, check: AuthorityCheck | undefined): void {
  for (const [id, p] of [...next.proposals]) if (p.ballots.some(ballot => ballot.passed !== undefined)) {
    const now = countedNow(genesis, next, p, nowMs, check)
    if (now === null) next.proposals.delete(id)
    else next.proposals.set(id, now.dueMs === null ? open(now.p) : now.p)
  }
}
/** A proposal whose ballots haven't all passed. */
const open = ({ passed: _, ...p }: ProposalRegister): ProposalRegister => p
/** A proposal as its voices count now, and when it is due; null where a ballot hasn't passed, and altogether where one was refused. */
function countedNow(genesis: AuthorityGenesis, regs: AuthorityRegisters, was: ProposalRegister, nowMs: number, check: AuthorityCheck | undefined): { readonly p: ProposalRegister; readonly dueMs: number | null } | null {
  const p = decidesOf(check).counted(authorityStateOf(genesis, regs), was, nowMs)
  return p === null ? null : { p, dueMs: decidesOf(check).dueMs(regs, p) }
}

/** Go on with a proposal as far as its voices and the time let it: it stays open, waits, is carried out, or is gone. `takesBack`: the entry is a word on it other than yes. */
function goOn(genesis: AuthorityGenesis, next: AuthorityRegisters, id: string, entry: Stated, takesBack: boolean, nowMs: number, check: AuthorityCheck | undefined): AuthorityApplyResult {
  const failed = ({ code, reason }: AuthorityRejected): AuthorityRejected => reject(code, `proposal ${id}: ${reason}`)
  for (;;) {
    const now = countedNow(genesis, next, next.proposals.get(id)!, nowMs, check)
    if (now === null) { next.proposals.delete(id); return { ok: true, registers: next } }
    if (now.dueMs === null) { next.proposals.set(id, open(now.p)); return { ok: true, registers: next } }
    const made = carried(genesis, next, id, now.p, entry, nowMs, check)
    if (!made.ok) {
      if (!takesBack) return failed(made)
      // Nobody is left who agrees and may do it. Whoever takes their yes back can always do so, and the wait begins again once somebody can
      next.proposals.set(id, { ...open(now.p), ballots: now.p.ballots.map(ballot => {
        const { passed, ...rest } = ballot
        return passed?.root === undefined ? rest : ballot
      }) })
      return { ok: true, registers: next }
    }
    if (made.asks.length > 0) {
      // Another rule holds it back by now: those whom that one names are asked too, and what they said already counts
      const more = decidesOf(check).alsoAsked(authorityStateOf(genesis, next), id, now.p, made.asks)
      if ('code' in more) return failed(reject(more.code, more.reason))
      if (more === now.p) return failed(asksFor(next, made.asks, now.p.assertions))
      next.proposals.set(id, { ...more, at: lowestAbove(more.ballots.map(ballot => ballot.at)) })
      continue
    }
    const rules = now.p.ballots.map(ballot => ballot.rule), basis = decidesOf(check).basisOf(next, made.registers, rules)
    let { p, dueMs } = now as { p: ProposalRegister; dueMs: number }
    if (p.passed !== undefined && p.passed.basis !== basis) {
      // Another change came first where this one changes something: whoever could stop it has the whole wait again
      p = { ...open(p), ballots: p.ballots.map(ballot => ({ ...ballot, passed: { ...ballot.passed!, atMs: nowMs } })) }
      dueMs = decidesOf(check).dueMs(next, p)!
    }
    if (nowMs < dueMs) {
      if (p.passed === undefined) for (const ballot of p.ballots) {
        const key = decidesOf(check).stopKey(ballot.rule, p.assertions), stopped = next.stops.get(key)
        if (stopped !== undefined && nowMs <= stopped.atMs + decidesOf(check).STOPS_MS) next.stops.set(key, { ...stopped, atMs: nowMs })
      }
      next.proposals.set(id, { ...p, passed: { dueMs, basis } })
      return { ok: true, registers: next }
    }
    const done = made.registers
    done.proposals.delete(id)
    countAnew(genesis, done, nowMs, check)
    return { ok: true, registers: done }
  }
}

/** What a proposal makes of the registers once the rules of its ballots are met, in the name of the first of `doersOf` who may do all of it. */
function carried(genesis: AuthorityGenesis, regs: AuthorityRegisters, id: string, p: ProposalRegister, entry: Stated, nowMs: number, check: AuthorityCheck | undefined): Applied {
  const state = authorityStateOf(genesis, regs)
  // A device that its person's own keyring let in comes back through that
  const [a] = p.assertions, account = p.assertions.length === 1 && a!.relation === 'answer_join' && a.yes ? regs.joinRequests.get(a.key)?.accountId : undefined
  const keyring = account === undefined ? undefined : [...decidesOf(check).agreedTo(state, p)].sort().find(key => regs.keyringOwners.get(key)?.accountId === account)
  let best: Applied | undefined
  for (const one of decidesOf(check).doersOf(state, p)) {
    const made = judgeProposed(genesis, regs, one, p.assertions, { proposal: id, met: p.ballots.map(ballot => ballot.rule), from: p.at, ...(keyring === undefined ? {} : { keyring }) }, entry, nowMs, check)
    if (made.ok && made.asks.length === 0) return made
    // One who may once another rule is met too comes before any who may not at all
    if (best === undefined || (made.ok && !best.ok)) best = made
  }
  return best ?? reject('AUTHORITY_UNAUTHORIZED', 'whoever proposed this has left, and nobody else can do it for them: propose it anew')
}
const judgeProposed = (genesis: AuthorityGenesis, regs: AuthorityRegisters, by: PrincipalId, assertions: readonly Said[], decided: Decided, entry: Stated, nowMs: number, check: AuthorityCheck | undefined): Applied =>
  applyAs(genesis, regs, { id: entry.id, by, says: [], along: [], shown: [] }, assertions, nowMs, check, decided)

/** What a statement makes of the registers. Each is one judge's. */
function judge(act: Acting, a: Said, index: number): AuthorityRejected | null {
  let refused = judgePowers(act, a, index)
  if (refused === undefined) refused = judgeIdentity(act, a)
  if (refused === undefined) refused = judgePlaces(act, a)
  if (refused === undefined) refused = judgeKeys(act, a)
  if (refused !== undefined) return refused
  // (one that no judge takes doesn't compile here)
  const nobodys: never = a.relation as Exclude<Said['relation'], PowersSaid | IdentitySaid | PlacesSaid | KeysSaid>
  throw new Error(`AUTHORITY_UNJUDGED: ${String(nobodys)}`)
}

/** What these statements make of the registers in the name of who signed them, and which rules that takes. */
function applyAs(genesis: AuthorityGenesis, regs: AuthorityRegisters, entry: Stated, assertions: readonly Said[], nowMs: number, check: AuthorityCheck | undefined, decided?: Decided): Applied {
  const selfJoins = assertions.filter(a => a.relation === 'join')
  // A join stands alone (one by a seat elsewhere says each audience it is in), except an attested join followed by the redemption of an invite bound to its
  // account or by what makes an agent whose key it is, then the joining device's wrap key (so it is sealed keys without coming back), then the
  // commitment of its person's secret, then its display name (so the others know it by the name its
  // person confirmed), all without another fact
  const named = assertions.at(-1)?.relation === 'display_name' ? assertions.slice(0, -1) : assertions
  const secret = named.at(-1)
  const secretless = secret?.relation === 'seat_secret' ? named.slice(0, -1) : named
  const wholeJoin = secretless.at(-1)?.relation === 'wrap_key' ? secretless.slice(0, -1) : secretless
  const agent = agentJoin(wholeJoin, entry.by)
  if (agent === null) return reject('AUTHORITY_MALFORMED', 'a sign-in that makes an agent says in the same entry which one (`agent`) and that its key is the one that signs (`rekey`), and nothing else')
  const joinParts = agent === undefined ? wholeJoin : wholeJoin.slice(0, 1)
  const seats = (parts: readonly Said[]): boolean => parts.length > 0 && parts.every(a => a.relation === 'seated')
  const boundRedemption = joinParts[0]?.relation === 'join' && ((joinParts.length === 2 && joinParts[1]!.relation === 'redeem') || seats(joinParts.slice(1)))
  const selfAdmission = seats(joinParts) || (joinParts.length === 1 && ['join', 'redeem'].includes(joinParts[0]!.relation))
  if ((assertions.length === 0 && entry.shown.length === 0) || (selfJoins.length > 0 && !selfAdmission && !boundRedemption)) {
    return reject('AUTHORITY_MALFORMED', 'a join stands alone in its entry')
  }
  // The name a join carries is applied once the join is decided (below): to the member, or to its request
  const joinName = (selfAdmission || boundRedemption) && named !== assertions ? (assertions.at(-1) as Extract<AuthorityAssertion, { relation: 'display_name' }>).displayName : undefined
  if (joinName === null) return reject('AUTHORITY_MALFORMED', 'a join names its device, it does not clear a name')
  // So is its secret, which gives no new one to somebody who has one already
  const joinSecret = (selfAdmission || boundRedemption) && secret?.relation === 'seat_secret' ? secret : undefined
  if (joinSecret !== undefined && agent !== undefined) return reject('AUTHORITY_MALFORMED', 'an agent has none of its person\'s secrets')
  const allRuled = joinSecret !== undefined ? secretless : joinName === undefined ? assertions : named
  // (what makes an agent is judged with the join that it stands in)
  const ruled = agent === undefined ? allRuled : allRuled.filter(a => a.relation !== 'agent' && a.relation !== 'rekey')
  if (assertions.length > 1 && assertions.some(a => PROPOSING.has(a.relation))) {
    return reject('AUTHORITY_MALFORMED', 'a proposal, and a word on one, stands alone in its entry')
  }
  // What a device that holds nothing yet (a recovering device, a guardian) signs stands alone
  if (assertions.length > 1 && assertions.some(a => a.relation === 'signers_ask' || a.relation === 'signers_say')) {
    return reject('AUTHORITY_MALFORMED', 'a word on who signs stands alone in its entry')
  }
  if (assertions.length > 1 && assertions.some(a => a.relation === 'recovery_request' || a.relation === 'recovery_share')) {
    return reject('AUTHORITY_MALFORMED', 'a recovery request or share stands alone in its entry')
  }

  const author = entry.by
  // The recovery keyring holds the page's keys for whoever rebuilds its secret: it signs nothing but `recover`
  if (regs.guardians !== null && author === regs.guardians.keyringHex && assertions.some(a => a.relation !== 'recover')) {
    return reject('AUTHORITY_RECOVERY_KEYRING', 'the recovery keyring only completes recoveries')
  }
  const act = new Acting(genesis, regs, entry, ruled, nowMs, check, decided, { joinParts, selfAdmission, boundRedemption, ...(agent === undefined ? {} : { agent }) }, judgeProposed)
  const { before, ended, at, next, me, evidence, given, seated, enrolled, agreed, rotated, parts, asks, offered, secrets, anew, again, declared } = act
  /** What is refused because of who has which right, as whoever reads it knows it. */
  const notTheirs = ({ why, who, cap, target }: Refused): AuthorityRejected => {
    const place = target === PAGE ? '' : ` on ${target}`, whom = who === null ? '' : ` of ${who}`, lacks = { word: cap, at: target }
    if (why === 'nobody') return reject('AUTHORITY_UNGOVERNABLE', 'this would leave no one governing the page')
    if (why === 'few') return reject('AUTHORITY_TOO_FEW_DECIDE', 'this would leave fewer who decide than a rule asks for: a person counts once, with all their devices and keyrings')
    if (why === 'lent') return reject('AUTHORITY_LENT', `${cap}${place}${whom} is not to be passed on: it goes on only as far as its \`lends\` and the program of the word let it, by a loan, by a gift or by a device`, lacks)
    if (why === 'tied') return reject('AUTHORITY_TIED', `by a tied loan nobody and nothing stays, and nobody is named who decides (${cap}${place}${whom}): let the person do it whose power it is`, lacks)
    if (why === 'laws') return reject('AUTHORITY_LAWS_DROPPED', `${cap}${place} is there under laws that this leaves out: name them in \`laws\``, lacks)
    if (why === 'only') return reject('AUTHORITY_ONLY_DROPPED', `${cap}${place} is there only under conditions (\`only\`): what is given by it has the same narrowings, what counts uses can only be lent, and nothing else is done by it`, lacks)
    if (why === 'above') return reject('AUTHORITY_RULE_ABOVE', `a rule${place} that leaves nothing to whoever governs above is theirs to write: name \`above\` among its ways`)
    if (ended.some(row => row.ways.length === 0 || row.fixed === true) && (why === 'rule' || why === 'door')) return reject('AUTHORITY_SEALED', `a rule${place} that holds fast ends by a decision above it`)
    if (rulesAsked(before, cap, placeAt(target)).some(sealed)) return reject('AUTHORITY_SEALED', `${cap}${place} is sealed`, lacks)
    const key = who?.startsWith('pid:') === true ? principalOfSubject(who) : undefined
    const via = key === undefined ? undefined : regs.returned.get(key)
    if (why === 'theirs' && (via?.atMs ?? -1) > (regs.returned.get(author)?.atMs ?? -1)) {
      const scope = regs.keyringScopes.get(via!.keyringHex)
      return reject('AUTHORITY_DEVICE_RETURNED', `this key came in through its person's keyring${scope !== undefined ? ` (${scope})` : ''} after the acting device: only that keyring, or a device that came in through it as late, removes it`)
    }
    const longer = why === 'gives' && (act.holds(cap, target) || (!isRuntimeCapability(cap) && act.holds('govern'))) ? ' for as long as it is given' : ''
    return reject(act.refusal(author, cap, target), `it takes ${cap}${place}${longer}${whom}`, lacks)
  }
  // Apply what is said. Whether what it makes of people's rights is its author's to do is judged once all of it is said (`judgeChange`)
  for (const [index, a] of ruled.entries()) {
    const byRule = BY_RULE.has(a.relation)
    if (byRule) parts.push([act.part, next.clone()])
    const refused = judge(act, a, index)
    if (refused !== null) return refused
    if (byRule) act.part = next.clone()
  }

  // What the entry shows of other logs, and whose seats there. (What came of a vote was read above.)
  let taken: TakenSources | undefined, shows: readonly SeatHere[] = []
  if ((entry.shown.length > 0 && !ruled.some(a => a.relation === 'carry_out')) || ruled.some(a => a.relation === 'seated')) {
    if (entry.shown.length === 0) return reject('AUTHORITY_MALFORMED', 'the rows of these seats are not shown')
    if (check === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: 'SHOWN_CHECK_MISSING' })
    const read = check.rules.readSources(next.sources, entry.shown, at, ruled.filter(a => a.relation === 'seated'), check)
    if (!('taken' in read)) return reject(read.code, read.reason)
    ;({ taken, shows } = read)
  }
  /** Whether whoever is in this audience of a source reads the page. */
  const seatReads = ({ source, audience }: { readonly source: string; readonly audience: string }): boolean =>
    cohortUntil(before, fromSet(source, audience), ['read'], PAGE) >= at

  /**
   * Whether a device of `who` needs nobody to confirm it, though it comes in on a sign-in's word. Whoever holds an invitation to more than reading
   * and writing was let in by its author, if that person had nothing of the kind before: a host could say of any link that the owner holds it.
   * And the first device of whoever governs a page that was made for them, where nobody ever did: nobody could confirm them.
   */
  const standsForItself = (who: string, gives: readonly Power[]): boolean => {
    const invited = gives.some(power => [...CONFIRMED_CAPABILITIES].some(cap => givesWord(next.words, power, cap)))
    return invited ? lacksOf(before, who, at, (cap, target) => !CONFIRMED_CAPABILITIES.has(cap) || cohortUntil(before, ANYONE, [cap], target) >= at) === null
      : (memberIndex(regs).devices.get(who)?.size ?? 0) === 0 && can(before, who, 'govern', PAGE, at) && !everGoverned(before, regs, at)
  }

  // Where no rule is about coming in any more, nobody waits: whoever asked comes in when they join again
  if (ended.some(rule => rule.may.includes(ENTERS)) && !waitsToEnter(next, false)) next.joinRequests.clear()

  if (act.pendingJoin !== undefined) {
    const join = act.pendingJoin
    // What the device would hold once signed in as its account (its organization groups included)
    const signedIn = guestState(before, me, join.account, join.groups)
    evidence.push({ kind: 'vouched', device: author, account: join.account })
    act.signedInWith(join.account, join.groups)
    const who = accountSubject(join.account)
    const isNamed = [who, me].some(one => next.powersOf(one).some(power => power.from === undefined))
    // An invitation gives once what it says. Whoever lost that since asks for approval, where the log has that, or needs a new invitation
    const gives = act.redeemed !== undefined && !act.redeemed.given ? act.redeemed.gives : []
    const bySeat = shows.some(s => s.deviceHex === author && seatReads(s))
    // Whoever was given something by name at a place is in there, whether or not they read the page
    const isGiven = [who, me].some(one => next.powersOf(one).some(power => power.from === undefined && at <= (power.until ?? NEVER)))
    const reads = can(signedIn, me, 'read', PAGE, at) || can(before, me, 'read', PAGE, at) || bySeat
    // Let in before for this very account: another one is a new question
    const settled = next.devices.has(author) && next.accounts.get(author) === join.account
    const held = !settled && joinWaits(next, signedIn, me, at)
    /** Whoever comes in is here by the power of the service that says who they are, and goes with what that did. One that waits is let in by somebody else. */
    const vouched = (): void => { act.madeBy(viaOf(before, deviceSubjectOf(principalOf(join.issuer)), 'vouch', PAGE, at)[0]?.links ?? []) }
    if (act.agentJoin !== undefined && act.met(author)) return reject('AUTHORITY_AGENT', 'the key of an agent is new here: this log has met this one')
    if (act.redeemed?.given === true && !isNamed && !held) return reject('AUTHORITY_INVITE_EXHAUSTED', 'this account has used the invitation already, and what it gave was taken away since')
    if (held || !(reads || isGiven || gives.length > 0 || namesSubject(signedIn, me, at))) {
      // A log that requires approval, or that gives the account nothing yet, keeps a valid join as a request
      queueJoinRequest(next.joinRequests, author, {
        accountId: join.account,
        requestedAtMs: nowMs,
        ...(act.redeemed !== undefined ? { inviteId: act.redeemed.inviteId, gives: act.redeemed.gives } : {}),
        ...(join.groups.length > 0 ? { groups: join.groups } : {}),
        ...(act.agentJoin !== undefined ? { agent: act.agentJoin } : {}),
        issuer: principalOf(join.issuer),
      })
    } else if (act.agentJoin !== undefined) {
      vouched()
      const refused = letAgentIn(act, author, join.account, act.agentJoin)
      if (refused !== null) return refused
      act.setOrganizations(join.account, join.groups)
    } else {
      vouched()
      act.enrol(author)
      const stands = standsForItself(who, gives)
      if (!settled || (stands && next.settledJoins.get(author) === false)) {
        next.settledJoins.set(author, stands)
        next.confirmedBy.set(author, principalOf(join.issuer))
      }
      next.removedPeople.delete(join.account)
      act.bind(author, join.account)
      act.setOrganizations(join.account, join.groups)
      // Whoever comes in as anybody does, or as one of a group that reads here, is in at `/`. Whoever was given something by name is in where that stands, and nowhere else by it
      const anybody = waitsToEnter(next, false) ? [] : [ANYONE, SIGNED_IN], sets = [...anybody, ...join.groups.map(orgSet), ...(join.groups.length === 0 ? [] : [ANY_ORG]), ...(memberIndex(regs).memberOf.get(who) ?? []).map(([set]) => set)]
      if (bySeat || sets.some(set => cohortUntil(before, set, ['read'], PAGE) >= at)) act.admitAt(who, '/')
      if (gives.length > 0) {
        const refused = giveInvited(act, act.redeemed!.inviteId, who, gives)
        if (refused !== null) return refused
      }
    }
  }

  // A device that waits to be let in shows its seat again once it is: what it says now would be old by then
  if (taken !== undefined && !(act.pendingJoin !== undefined && next.joinRequests.has(author))) {
    const refused = check!.rules.settleSources({
      regs, next, author, nowMs, given, saysMore: assertions.some(a => a.relation !== 'seated'), seatReads, holderOf: subject => act.holderOf(subject), welcome: subject => { act.welcome(subject) }, enrol: device => { act.enrol(device) }, narrows: () => { act.narrowed = true },
      tells: () => (isJoined(regs, author) && can(before, me, 'read', PAGE, at)) || vouches(before, author, at),
      confirms: (group, account) => lacksOf(before, accountSubject(account), at, (cap, target) => cohortUntil(before, group, [cap], target) >= at) === null,
      keysOf: member => (subjectKind(member) === 'device' ? [principalOfSubject(member)] : act.devicesOf(member)),
      letsIn: group => act.holds('admit') && lacksOf(before, group, at, (cap, target) => act.holds(cap, target)) === null,
      queue: (device, request) => { queueJoinRequest(next.joinRequests, device, request) },
    }, taken, shows)
    if (refused !== null) return reject(refused.code, refused.reason)
  }
  for (const a of ruled) if (a.relation === 'rebind' && a.release !== undefined) {
    const refused = installRelease(act, taken, a, a.release)
    if (refused !== null) return refused
  }

  // An agent's key and a loan's device become nothing else here, by whatever way in, and nothing else becomes one of these
  const agentOf = ({ accounts, agents }: AuthorityRegisters, key: PrincipalId): string | undefined => { const account = accounts.get(key); return account !== undefined && agents.has(account) ? account : undefined }
  const strays = (key: PrincipalId): boolean => {
    const elsewhere = next.keyringScopes.has(key) || next.joinRequests.has(key) || next.recoveryRequests.has(key) || next.guardians?.keyringHex === key
    // A loan's device has what that loan gives: what it got by name would count for nothing
    if (next.deputies.has(key)) return elsewhere || next.accounts.has(key) || (!seated.has(key) && (!regs.deputies.has(key) || given.has(deviceSubjectOf(key))))
    const was = agentOf(regs, key), is = agentOf(next, key)
    return (is !== undefined && (elsewhere || (is !== was && !seated.has(key)))) || (was !== undefined && is !== was && !next.revoked.has(key)) || (regs.deputies.has(key) && !next.revoked.has(key))
  }
  if (next.deputies.size > 0 || next.agents.size > 0 || regs.deputies.size > 0) {
    const touched = [author, ...[...enrolled, ...given].filter(s => subjectKind(s) === 'device').map(principalOfSubject), ...ruled.flatMap(a => ('principalHex' in a ? [principalOf(a.principalHex)] : a.relation === 'admit' || a.relation === 'answer_join' ? [a.key] : a.relation === 'guardians' && a.guardians !== null ? [principalOf(a.guardians.keyringHex)] : []))]
    const stray = touched.find(strays)
    if (stray !== undefined) return reject('AUTHORITY_AGENT', `key ${stray.slice(0, 16)} is an agent's or a loan's device: it is nothing else here`)
  }

  const shared = act.refinalized || [...enrolled, ...given].some(s => ordersDomain(next, s)) ? orderingKeyRefusal(next) : null
  if (shared !== null) return shared
  // A passkey or recovery code that counts for who signs goes by a step only: else a stolen device would take both from the owner at once
  const gone = (r: AuthorityRegisters, key: string): boolean => r.revoked.has(principalOf(key)) || r.banned.has(`pid:${key}`)
  if (Object.keys(next.signers.proofs).some(key => gone(next, key) && !gone(regs, key))) return reject('SIGNERS_BY_STEP', "one of the owner's proofs goes by a step of who signs, and by nothing else")

  // Signers make steps that need nobody's word but theirs: whoever could change the rule for that would decide about all else
  if (stepRule(next.signers) !== stepRule(regs.signers) && (regs.signersRule === null || stepRule(next.signers) !== stepRule(regs.signersRule))) {
    const asked = rulesAsked(before, 'signers', '/')
    if (asked.some(sealed)) return reject('AUTHORITY_SEALED', 'how signers make their steps is sealed')
    const over = asked.filter(row => agreesOf(row).some(enough => enough.of !== SIGNERS) && !agreed.includes(row.id))
    const { need, by, waitMs } = next.signers
    if (over.length > 0) return { ...asksFor(regs, over.map(row => row.id), [{ relation: 'signers_rule', rule: { need, by, waitMs } }]), reason: 'how signers make their steps is for whoever decides about the rules: propose it (`signers_rule`), and make the step then' }
  }

  // Whoever starts an epoch seals its key to those who read the group as far as it knows. Unless it knew exactly who had left, and by
  // which entries, that key may be theirs too, and the group waits for another. One key too many does no harm
  for (const [group, left] of rotated) if (left === (regs.groups.get(group)?.left ?? '')) next.staleGroups.delete(group); else next.staleGroups.add(group)
  const nowLeft = (group: string, who: readonly PrincipalId[]): void => {
    if (who.length === 0) return
    const g = next.groups.get(group)!
    g.left = bytesToHex(sha256Sync(encodeKernelCbor([g.left, entry.id, [...who].sort()])))
    if (!rotated.has(group)) next.staleGroups.add(group)
  }
  // Readers before this fact are judged at the authority time of the last accepted one: a power or
  // membership whose `until` passed since then narrowed read as a revocation does, and the first
  // fact past it marks the group, the same on every replica
  const beforeAt = Math.min(regs.timeMs, at)
  const mayNarrow = act.narrowed || ruled.some(a => NARROWING.has(a.relation)) || expiryPassed(endsOf(regs), beforeAt, at)
  // Whoever was there before a sign-in took the page over says of what came by it that it is somebody's: then it stays, whatever becomes of the new device
  for (const [step, taken] of [...next.takeovers]) if (taken.older.includes(author)) {
    const said = new Set(ruled.flatMap(a => (a.relation === 'admit' || (a.relation === 'answer_join' && a.yes) ? [a.key] : [])))
    if (taken.came.some(key => said.has(key))) next.takeovers.set(step, { ...taken, came: taken.came.filter(key => !said.has(key)) })
  }

  /** What whoever was there before a takeover had until now: they lose nothing by who came with it. Their person's own devices may be put out, which the one act undoes: then it is that person's that counts. */
  const heldByOlder = ruled.every(a => a.relation === 'seated') ? [] : [...next.takeovers].flatMap(([step, taken]) => (!regs.takeovers.has(step) || taken.older.includes(author) ? [] : taken.older.map(key => {
    const account = regs.accounts.get(key), own = account !== undefined && account === regs.accounts.get(taken.device) && !regs.keyringScopes.has(key)
    const who = own && next.revoked.has(key) ? accountSubject(account) : deviceSubjectOf(key)
    return { key, who, caps: capsOf(before, who, PAGE, at), bound: account === next.accounts.get(key) }
  })))

  // Whether it is its author's to do: who has what afterwards that they hadn't, or hasn't any more
  parts.push([act.part, next])
  if (entry.shown.length > 0) for (const key of keysChanged(regs.groupMembers, next.groupMembers)) {
    const m = next.groupMembers.get(key) ?? regs.groupMembers.get(key)!
    if (fromOf(m.group) !== null) evidence.push({ kind: 'in', subject: m.member, set: m.group })
  }
  for (const [was, is] of parts) {
    const judged = judgeChange(genesis, was, is, { author, along: entry.along.map(id => bytesToHex(id) as PrincipalId), at, evidence, met: agreed, goesBy: entry.powers ?? [], ...(decided?.from === undefined ? {} : { from: decided.from }) })
    if (judged === 'same') {
      // What is so already may be said again, and by nobody whom the log doesn't know
      if (isJoined(regs, author) || isJoined(next, author) || !ruled.some(a => BY_EFFECT.has(a.relation))) continue
      return reject('AUTHORITY_UNAUTHORIZED', 'this changes nothing here, and its author has not joined')
    }
    if (judged.refused !== null) return notTheirs(judged.refused)
    for (const id of judged.asks) asks.add(id)
    act.madeBy(judged.used)
  }
  // Whoever moves the ground that a place rests on decides for that place, so it takes who governs there, too
  if (regs.rules.size > 0) for (const id of reliedAsks(genesis, regs, next)) if (!agreed.includes(id)) {
    const taken = act.allowed({ word: 'govern', target: targetOf(regs.rules.get(id)!.at) ?? PAGE, acts: [] })
    for (const ask of taken.asks.length === 0 && (taken.until === NOT_HELD || at > taken.until) ? [id] : taken.asks) asks.add(ask)
  }
  const after = authorityStateOf(genesis, next)
  // Who reads the page no longer is in no circle either. Each circle that lost or gained somebody needs a new key
  if (next.circles !== regs.circles || (next.circles.size > 0 && mayNarrow)) {
    const settled = settleCircles(regs.circles, next.circles, id => next.devices.has(id) && can(after, `pid:${id}`, 'read', PAGE, at))
    if (settled.stranger !== undefined) return reject('AUTHORITY_UNAUTHORIZED', `${settled.stranger.slice(0, 16)} does not read this page, so it is in no circle`)
    next.circles = settled.circles
    // (a key its maker may not hold any more is no new one)
    for (const id of settled.changed) if (next.groups.has(id)) {
      nowLeft(id, [...regs.circles.get(id)?.keys() ?? []].filter(who => next.circles.get(id)?.has(who) !== true))
      if (!rotated.has(id) || next.circles.get(id)?.has(author) !== true) next.staleGroups.add(id)
    }
  }
  // Nor may the key be with somebody whose admission was refused, or fell away for another reason, after they had been given it
  for (const a of ruled) {
    if (a.relation !== 'group_epoch' || a.pending === undefined) continue
    const reads = (id: string): boolean => isCircle(a.group) ? next.circles.get(a.group)?.has(principalOf(id)) === true : can(after, deviceSubjectOf(id), 'read', `keys:${a.group}`, at)
    if (!a.pending.every(reads)) next.staleGroups.add(a.group)
  }
  for (const { key, who, caps, bound } of heldByOlder) if (!bound || caps.some(cap => !can(after, who, cap, PAGE, at))) {
    return reject('AUTHORITY_OLDER_KEY', `${key.slice(0, 16)} was here before a sign-in took this page over, and loses nothing by it`)
  }
  for (const [step, taken] of next.takeovers) if (regs.takeovers.has(step) && !taken.older.includes(author)) {
    if (author !== taken.device && !taken.came.includes(author) && !assertions.some(a => a.relation === 'redeem' && taken.invites.includes(a.inviteId))) continue
    // (in the order of their keys: registers that were read back from a store have their rows in another order than those that grew here, and these lists are part of the state)
    const changed = (was: ReadonlyMap<string, unknown>, now: ReadonlyMap<string, unknown>): readonly string[] => [...keysChanged(was, now)].sort()
    const added = (now: ReadonlyMap<string, unknown>, was: ReadonlyMap<string, unknown>, had: readonly string[]): readonly string[] => [...new Set([...had, ...changed(was, now).filter(k => now.has(k) && !was.has(k))])]
    const confirmed = [...keysChanged(regs.settledJoins, next.settledJoins)].sort().filter(key => regs.settledJoins.get(key) === false && next.settledJoins.get(key) !== false && !next.revoked.has(key))
    // What ended comes back as it was: nothing of what came by the takeover itself, which was never there before
    const gone = <V>(now: ReadonlyMap<string, V>, was: ReadonlyMap<string, V>, came: readonly string[]): readonly (readonly [string, V])[] =>
      changed(was, now).flatMap(k => { const row = was.get(k); return row === undefined || now.has(k) || came.includes(k) ? [] : [[k, row] as const] })
    next.takeovers.set(step, {
      ...taken, out: taken.out.filter(key => next.revoked.has(key)), came: [...new Set([...taken.came, ...[...enrolled].map(principalOfSubject).filter(key => !regs.devices.has(key) || regs.revoked.has(key)), ...confirmed])].filter(key => key !== taken.device && !next.revoked.has(key)),
      powers: { ended: [...taken.powers.ended, ...gone(next.powers, regs.powers, taken.powers.made).map(([, row]) => row)], made: added(next.powers, regs.powers, taken.powers.made).filter(id => next.powers.has(id)) },
      admissions: { ended: [...taken.admissions.ended, ...gone(next.admissions, regs.admissions, taken.admissions.made)], made: added(next.admissions, regs.admissions, taken.admissions.made).filter(key => next.admissions.has(key)) },
      members: added(next.groupMembers, regs.groupMembers, taken.members),
      fills: [...taken.fills, ...changed(regs.fills, next.fills).filter(group => !taken.fills.some(([had]) => had === group)).map(group => [group, regs.fills.get(group) ?? null] as const)], invites: added(next.invites, regs.invites, taken.invites),
      // (one that it made itself and ended again was never there before)
      rules: { ended: [...taken.rules.ended, ...ended.filter(row => !taken.rules.made.includes(row.id)).sort((a, b) => (a.id < b.id ? -1 : 1))], made: added(next.rules, regs.rules, taken.rules.made).filter(id => next.rules.has(id)) },
    })
  }
  // The name a join carried: the member's now, else its request's (names are not authority inputs)
  if (joinName !== undefined) {
    const request = next.joinRequests.get(author)
    if (isJoined(next, author) && can(after, me, 'read', PAGE, at)) {
      next.displayNames.set(displayNameKey(author, next.accounts.get(author)), joinName)
    } else if (request !== undefined) {
      next.joinRequests.set(author, { ...request, displayName: joinName })
    }
  }
  // So with its secret
  if (joinSecret !== undefined) {
    const request = next.joinRequests.get(author)
    if (request !== undefined) next.joinRequests.set(author, { ...request, secret: digestsOf(joinSecret) })
    else offered.set(act.holderOf(me), digestsOf(joinSecret))
  }
  // A group whose current key a member held before this fact and does not now (removed, a power
  // ended or expired, a group left) needs a new epoch, unless this fact started one. Only a fact
  // that can narrow read, or the first one past an expiry, looks: a write never pays for the roster.
  if (mayNarrow) for (const group of next.groups.keys()) {
    if (isCircle(group)) continue
    const target = `keys:${group}`
    nowLeft(group, [...authorityPrincipals(regs)].filter(id => can(before, deviceSubjectOf(id), 'read', target, beforeAt) && !can(after, deviceSubjectOf(id), 'read', target, at)))
  }
  const full = settleRights(genesis, regs, next, after, { id: hexToBytes(entry.id), again, secrets, offered, anew, declared })
  if (full !== null) return reject('AUTHORITY_SEAT_FULL', `${full} would have more than ${MAX_SLOTS} devices, groups and powers of its own`)
  if (nowMs < regs.askedMs + ASKED_ANEW_MS && assertions.length > 0 && assertions.every(a => a.relation === 'refresh') && [...again].every(who => next.seats.get(who) === regs.seats.get(who))) {
    return reject('AUTHORITY_MALFORMED', 'nothing has ended in these seats')
  }
  return { ok: true, registers: next, asks: inPlaces(regs.rules, [...asks].filter(id => !agreed.includes(id))) }
}
/** The agent that a join makes with its two statements, undefined where it makes none, and null where they aren't what the sign-in says. */
function agentJoin(parts: readonly Said[], key: PrincipalId): Joining['agent'] | null {
  const [join, agent, rekey] = parts
  const signIn = join?.relation === 'join' ? join.attestation : undefined
  if (signIn?.agent === undefined) return undefined
  if (parts.length !== 3 || agent!.relation !== 'agent' || rekey!.relation !== 'rekey') return null
  return agent.person === signIn.accountId && agent.page === signIn.agent.page && rekey.id === agent.id && rekey.key !== null && principalOf(rekey.key.keyHex) === key
    ? { ...signIn.agent, id: agent.id, at: agent.at } : null
}

/** Rebuild the registers from a log's authority entries in settled order, skipping rejected ones. */
export function replayAuthority(
  genesis: AuthorityGenesis,
  entries: readonly { readonly entry: LogEntry; readonly timeMs: number }[],
  check?: AuthorityCheck,
): { readonly registers: AuthorityRegisters; readonly rejected: number } {
  let regs = AuthorityRegisters.initial(genesis), rejected = 0
  for (const { entry, timeMs } of entries) {
    const res = applyAuthorityEntry(genesis, regs, entry, timeMs, check)
    if (res.ok) regs = res.registers
    else rejected += 1
  }
  return { registers: regs, rejected }
}

// ---------------------------------------------------------------------------
// Signed service requests: actions that change what a service holds or sends, not what the log
// means (lockbox storage, checkpoints, subscriptions, notice delivery, deletion).
// The signer must hold the capability the action names; each nonce is accepted once.
// ---------------------------------------------------------------------------

export type HostRequestAction =
  | 'store_lockboxes'
  | 'read'
  | 'publish_checkpoint'
  | 'delete_log'
  | 'copy_size'
  | 'give_copy'
  | 'put_content'
  | 'signal_poll'
  | 'take_offers'
  | 'fetch_lockbox'
  | 'list_lockboxes'
  | 'lockbox_presence'
  | 'standing'
  | 'ask_closing'

export interface SignedHostRequest<B = unknown> {
  readonly action: HostRequestAction
  /** The service it is made out to, by `LogServiceApi.address`: no other takes it. */
  readonly to: string
  readonly logId: string
  readonly body: B
  readonly issuedAtMs: number
  readonly nonce: string
  readonly signer: Uint8Array
  readonly signature: Uint8Array
}

const HOST_REQUEST_DOMAIN = utf8('chronolog/host-request/v5:')

function hostRequestMessage(req: Omit<SignedHostRequest, 'signature'>): Uint8Array {
  const encoded = encodeKernelCbor({
    action: req.action,
    to: req.to,
    logId: req.logId,
    body: req.body,
    issuedAtMs: req.issuedAtMs,
    nonce: req.nonce,
    signer: req.signer,
  })
  // The signature is of the request's hash: ML-DSA would else run all of an upload through SHAKE in JavaScript, at both
  // ends. Contents are named by SHA-256 as it is.
  const out = new Uint8Array(HOST_REQUEST_DOMAIN.length + 32)
  out.set(HOST_REQUEST_DOMAIN, 0)
  out.set(sha256Sync(encoded), HOST_REQUEST_DOMAIN.length)
  return out
}

/** Whether `err` refuses a read because of who asks, and not for how the request was made. */
export function isReadRefused(err: unknown): boolean {
  return err instanceof Error && /^PULL_UNAUTHORIZED:REQUEST_UNAUTHORIZED\b/u.test(err.message)
}

export function signHostRequest<B>(params: {
  readonly action: HostRequestAction
  readonly to: string
  readonly logId: string
  readonly body: B
  readonly issuedAtMs: number
  readonly signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
}): SignedHostRequest<B> {
  const unsigned = {
    action: params.action,
    to: params.to,
    logId: params.logId,
    body: params.body,
    issuedAtMs: params.issuedAtMs,
    nonce: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(16))),
    signer: params.signer.publicKey,
  }
  return { ...unsigned, signature: signMLDSA65Sync(params.signer.signingSeed, hostRequestMessage(unsigned)) }
}

export function verifyHostRequestSignature(req: SignedHostRequest): boolean {
  try {
    return verifyMLDSA65Sync(req.signer, hostRequestMessage(req), req.signature)
  } catch (error) {
    throwHostFault(error)
    return false
  }

}
