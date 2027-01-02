/** The registers that the entries of a log's authority are folded into: the base relations of the admission rules. The fold is in `authority-fold.ts`. */
import {
  accountSubject, agreesOf, CONFIRMED_CAPABILITIES, governsItself, isFilled, isPlaceOfNames, isSomebody, KEPT_CAPABILITIES, MAX_GROUP_DEPTH, MAX_RULES_AT, MORE_ROWS, nameAt, nearestName, PAGE_WORDS, placeOfNamed, powerProblem, roleOf, rowIdOf, ruleProblem,
  STANDARD_WORDS, STANDARD_WORDS_REF, subjectKind, wayTo, type Filled, type Made, type May, type Place, type Power, type PowerRow, type RowId, type Rule, type RuleRow, type Says, type SignerList,
  type Signers, type SignersAsk, type SignersBefore, type SignersRefusal, type StepRecord, type Who,
} from '@chronolog/authority'
import {
  AUTHORITY_DOMAIN, bytesToHex, isTemplate, nameInKey, NO_STEP, principalOf, ROOT_TOPIC, sha256Sync, templateOf, utf8, type KeyHex, type PrincipalId,
  type StepName,
} from '@chronolog/canonical'
import { encodeKernelCbor, HISTORY_START, type Lacks } from '@chronolog/kernel'
import type { DeclaredWords } from '@chronolog/protocol'
import { nearest } from './authority-acts.js'
import { nextMembers, personOf, type MemberRegisters } from './authority-members.js'
import { writeStatement, type Said } from './authority-relations.js'
import { actsFor, authorityStateOf, type AuthorityState } from './authority-rights.js'
import {
  firstCohorts, settleSeats, type AudienceRegister, type CohortRegister, type SeatDigests, type SeatRegister,
} from './authority-seats.js'
import { seedSigners } from './authority-signers.js'
import type { SeenSeat, SourceRegister } from './authority-sources.js'
import type {
  AgentSignIn, AuthorityAssertion, AuthorityGenesis, HistoryRetention, LogGuardiansConfig, ReleaseFile, SealedRecoveryShare, SignersRule, WithdrawnRequest,
} from './authority-statements.js'
import { deviceSubjectOf, principalOfSubject } from './authority-values.js'
import type { Circles } from './circles.js'
import { begun, Domains, finalityFrom, GENESIS_POSITION, inOrder, LogDomains, segmentAt } from './domain-records.js'
import { isLawShown, shownId, type LawPolicy, type ShownRecord } from './laws.js'
import { keysChanged, LayeredMap, LayeredSet, layersNow, sameLayers } from './layered-map.js'
import type { LogHost } from './log-hosts.js'
import type { DomainPrivacy, TopicSettings, VerifierBinding } from './log-session-types.js'
import type { Validators } from './member-draw.js'
import { proposalBytes } from './named-bytes.js'
import {
  BATCH_INTERPRETER_REF, DEFAULT_INTERPRETER, DEFAULT_SQLITE_BUILTIN, REDUCER_SANDBOX_PROFILE, SQLITE_BUILTIN_PROFILE, SQLITE_BUILTIN_REF,
  type RegistrySegment,
} from './program-registry.js'
import type { FollowedLine, SaidRelease } from './release-lines.js'
import type { SequenceChain } from './settled-sequence.js'

/** The on-log program binding of one topic, or of several that run one program and are bound together. */
export interface BindRegister {
  /** What it binds, in order: topics, and names like `account/*` for every topic a command makes there (`templateOf`). */
  readonly topics: readonly string[]
  readonly domain: string
  readonly module: string
  readonly exportName: string
  readonly imports: Readonly<Record<string, string>>
  readonly builtins: Readonly<Record<string, string>>
  readonly initialState: unknown
  /**
   * What the topics began with that were bound before a rebind recorded another `initialState`. A topic keeps its state then, also one that nobody has
   * written to yet, so a device that comes later has to begin it with the same.
   */
  readonly beganWith?: Readonly<Record<string, unknown>>
  /** The binding's configuration (a JSON value), deep-frozen into the program's `ctx.config`; absent: `null`. */
  readonly config?: unknown
  /** The 'interpreter' registry name the program runs under (`DEFAULT_INTERPRETER` unless the fact names another). */
  readonly interpreter: string
  /** The ref `interpreter` resolved to at the binding's position: a later rotation of the entry does not move it. */
  readonly interpreterRef: string
  /** The program's identity: the hash of its module, export, imports, builtins, interpreter ref and config. */
  readonly programHash: string
  /**
   * How often the binding changed: 0 at its `bind`, one more for each accepted `rebind` that changed
   * its program or recorded initial state. A rebind names it in `from`, so a binding that went back to
   * an earlier program (A→B→A) is still told apart from the one its author saw.
   */
  readonly revision: number
  /** When the log first bound each of `topics` (the author time of that act): a command dated before finds it unbound. */
  readonly boundMs: readonly number[]
  /** When they got this program or initial state (the author time of their `bind`, or of the last change). */
  readonly sinceMs: number
  /** The release line it follows, if any. */
  readonly follows?: FollowedLine
  /** What a release said of the states it can go on from. Without it an administrator bound this program, who answers for that. */
  readonly takes?: Pick<SaidRelease, 'compatibleSchemaVersions' | 'migrationProgram'>
  /**
   * What was bound before, in order, where a program had to take over a state (from or to a batch program, or a release with another form of it), and in a domain
   * that settles each topic by itself. Each takes over the state of the one before it, or is refused and that one goes on, so whoever comes later has to go
   * through all of them.
   */
  readonly earlier?: readonly BindRegister[]
  /** Laws that the bound program must be shown to keep (`AuthorityRegisters.shown`). */
  readonly laws?: readonly string[]
  /** The words that the program declares, as whoever bound it said (`describe().words`): the rules run no program. */
  readonly words?: DeclaredWords
  /** Whose the topics are (`@owner`): who introduced them, or who is at the head of the tied line by which that was done. */
  readonly owner: Who
  /** How it came to run this program. */
  readonly made: Made
}

/**
 * `BindRegister.earlier` of `next`, which replaces `bound`. `singly`: in a domain that settles each topic by itself, where the one before goes on for a while,
 * so that every one of them stays.
 */
export function earlierBindings(bound: BindRegister, next: Pick<BindRegister, 'interpreterRef' | 'follows' | 'takes'>, singly = false): { readonly earlier?: readonly BindRegister[] } {
  const { earlier = [], ...last } = bound, batch = [last, next].some(b => b.interpreterRef === BATCH_INTERPRETER_REF)
  const form = (b: Pick<BindRegister, 'follows'> | undefined) => b?.follows?.stateSchemaVersion
  if (!singly && bound.earlier === undefined && !batch && (next.takes === undefined || form(next) === form(last))) return {}
  // Between two releases that take over the same states in the same way the first makes no difference
  const same = !singly && !batch && next.takes !== undefined && last.takes !== undefined && form(next) === form(last) && form(last) === form(earlier.at(-1)) &&
    (last.takes.migrationProgram === null || sameValue(last.takes, next.takes))
  return { earlier: same ? earlier : [...earlier, last] }
}

export const sameNames = (a: readonly string[], b: readonly string[]): boolean => a.length === b.length && a.every((name, i) => name === b[i])

/** Whether two values of a binding are the same (canonical CBOR; absent reads as `null`). */
export function sameValue(a: unknown, b: unknown): boolean {
  return bytesToHex(encodeKernelCbor(a ?? null)) === bytesToHex(encodeKernelCbor(b ?? null))
}

/** A fact as `AuthorityRegisters.withdrawn` and `hidden` name it: a fact is withdrawn or hidden in the domain it is in. */
export function domainFactKey(domain: string, factId: string): string { return `${nameInKey(domain)}/${factId}` }

/** The ids of `domain` that `domainFactKey`s name. */
export function factsNamedIn(named: { keys(): Iterable<string> }, domain: string): ReadonlySet<string> {
  const out = new Set<string>(), from = domainFactKey(domain, '')
  for (const key of named.keys()) if (key.startsWith(from)) out.add(key.slice(from.length))
  return out
}
/** What made a segment: a step of the log's signers, the last one where an entry only followed from it, or the decision of a place that governs itself. */
export type SegmentMade = { readonly step: StepName } | { readonly decided: string }
/** A domain's finality binding from `from` on (`settings`, or a step), and what made it. */
export interface FinalitySegment {
  readonly from: number
  readonly verifier: VerifierBinding
  readonly by: SegmentMade
  /** How old the rules can be that a batch goes by (`TopicSettings.rulesMs`), where that isn't the window of the order. */
  readonly rulesMs?: number
  /** Its topic says so itself, and doesn't follow one above. */
  readonly own?: true
  /** Begun by a step because those who voted before were too few by then: what these votes say decides all before it, and nothing else does. `atMs`: the date of the step. */
  readonly goesOn?: { readonly votes: readonly string[]; readonly atMs: number }
}
/** A domain's privacy from `from` on. */
export interface PrivacySegment { readonly from: number; readonly privacy: DomainPrivacy }
/** The registry names a domain uses from `from` on. */
export interface UsesSegment { readonly from: number; readonly uses: readonly string[] }
/** The finality binding in force for `domain` at `position`, or undefined for a domain the registers do not know. */
export function domainFinalityAt(regs: Pick<AuthorityRegistersRecord, 'domainFinality'>, domain: string, position: number): VerifierBinding | undefined {
  return segmentAt(regs.domainFinality?.get(domain), position)?.verifier
}
/** The privacy in force for `domain` at `position`. */
export function domainPrivacyAt(regs: Pick<AuthorityRegistersRecord, 'domainPrivacy'>, domain: string, position: number): DomainPrivacy | undefined {
  return segmentAt(regs.domainPrivacy?.get(domain), position)?.privacy
}
/** The registry names `domain` uses at `position` (the genesis seeds every domain's first list); undefined: no such domain. */
export function domainUsesAt(regs: Pick<AuthorityRegistersRecord, 'domainUses'>, domain: string, position: number): readonly string[] | undefined {
  return segmentAt(regs.domainUses.get(domain), position)?.uses
}
/** Who checks the laws that are asked at a place: what was said there or at the nearest place above it. */
export const lawPolicyAt = (regs: Pick<AuthorityRegisters, 'lawPolicy'>, at: Place): LawPolicy | null => nearest(regs.lawPolicy, at) ?? null
type Shown = Pick<AuthorityRegistersRecord, 'shown'>
/** What is said of a program and a law for what stands at `at`. */
export interface LawSaid { readonly program: string; readonly law: string; readonly at: Place }
/** Under which key it stands what was said at `at` of the program and the law with this `shownId`. */
const shownKeyAt = (id: string, at: Place): string => (at === '/' ? id : `${id} ${at}`)
export const shownKey = ({ program, law, at }: LawSaid): string => shownKeyAt(shownId(program, law), at)
/** The place in such a key. */
export const placeOfShown = (key: string): Place => { const space = key.indexOf(' '); return space < 0 ? '/' : key.slice(space + 1) }
/** Under which key it stands what `checker` committed to. */
export const lawCommitKey = (said: LawSaid, checker: string): string => `${shownKey(said)}:${checker}`
/** What checkers committed to at `at` itself. */
export function lawCommitsAt({ lawCommits }: Pick<AuthorityRegistersRecord, 'lawCommits'>, at: Place): readonly { readonly shownKey: string; readonly checker: string; readonly commit: string }[] {
  return [...lawCommits].flatMap(([key, commit]) => {
    const end = key.lastIndexOf(':'), row = key.slice(0, end)
    return placeOfShown(row) === at ? [{ shownKey: row.split(' ', 1)[0]!, checker: key.slice(end + 1), commit }] : []
  })
}
/** What was shown of programs for what stands at `at`, by `shownId`: there or at a place above it. Where one of them was convicted, it is. */
export function shownAt({ shown }: Shown, at: Place): Pick<ReadonlyMap<string, ShownRecord>, 'get'> {
  const way = wayTo(at)
  return { get: id => { const said = way.flatMap(place => shown.get(shownKeyAt(id, place)) ?? []); return said.find(record => record.convicted !== null) ?? said.at(-1) } }
}
/** Whether a program is shown to keep a law for what stands at `at`. */
export const lawShownAt = (regs: Shown, program: string, law: string, at: Place): boolean => isLawShown(shownAt(regs, at) as ReadonlyMap<string, ShownRecord>, program, law)

/** Where a member's display name is kept: its account's, else its key's (`AuthorityRegisters.displayNames`). */
export const displayNameKey = (principalHex: string, accountId: string | undefined): string =>
  accountId !== undefined ? accountSubject(accountId) : deviceSubjectOf(principalHex)

/** Where the chain of batches stands that changes of the rules are placed in, as far as they are folded (docs/ONE_TREE.md, "Who orders the rules"). */
export interface RulesOrder extends SequenceChain {
  /** The binding that judged the last batch (`sequenceBindingRef`). */
  readonly binding: string
  /** The changes placed so far that a later batch could still name by their date, each with its date. */
  readonly recent: readonly (readonly [id: string, at: number])[]
}

/** What is proposed and not yet done (`propose`), by id. */
export interface ProposalRegister {
  readonly assertions: readonly Said[]
  readonly nonce: string
  /** The proposing device, and whom it counts for (`acct:<id>`, or `pid:<key id>`). */
  readonly proposer: PrincipalId
  readonly proposerKey: string
  /** The lowest place at or above those of all its ballots: it takes one of the places for open proposals there, and that is all it says. */
  readonly at: Place
  /** Its maker counts in none of its ballots. */
  readonly guest?: true
  readonly proposedAtMs: number
  readonly expiresAtMs: number
  /** One for each rule that has to be met, from `/` down and then by id. */
  readonly ballots: readonly ProposalBallot[]
  /** What each of them said last, and the devices that said so. It counts while one of them does. */
  readonly voices: Readonly<Record<string, { readonly by: readonly PrincipalId[]; readonly says: Says }>>
  /** Those who stand by decide it, in the place of those whom the rule names (`Enough.fallback`). */
  readonly fallback?: true
  /** All ballots passed: when anybody may carry it out, and a digest of what stood where it changes something. If that is different by then, it is judged anew. */
  readonly passed?: { readonly dueMs: number; readonly basis: string }
}
/** What those say whom one rule names. */
export interface ProposalBallot {
  readonly rule: RowId
  readonly at: Place
  /** One for each `agree` of the rule, in its order: who may vote, fixed when the ballot was opened. Their number alone where the voices stand elsewhere. */
  readonly rolls: readonly (readonly string[] | number)[]
  /** Where the voices stand elsewhere: the name of this vote there, sha256(proposal id || rule id). */
  readonly vote?: string
  /** Enough agreed, by this `agree` (its place in `rolls`), since then. `root`, `throughMs`: under which root of the votes' domain that stood, and up to when that has everything. */
  readonly passed?: { readonly way: number; readonly atMs: number; readonly root?: string; readonly throughMs?: number }
}
/** Who stopped something that was decided (`voice` with `stop`), and when last. */
export interface StopRegister { readonly who: readonly string[]; readonly atMs: number }

/** Open proposals at one place of people who count in one of their ballots, and of each of them; the same of others; and ballots of one proposal. */
export const MAX_PROPOSALS = 64, MAX_PROPOSALS_PER_ACCOUNT = 8
export const MAX_BALLOTS = 8
/** Open proposals at all places below one together, where that one's `limits.proposals` says nothing else. */
export const MAX_PROPOSALS_BELOW = 1_024
/** How long a proposal stands where its maker says nothing else. */
export const PROPOSAL_TTL_MS = 7 * 24 * 60 * 60 * 1000
/** How far ahead (authority time) a proposal may lapse, and how long one that is due waits for somebody to carry it out. */
export const MAX_PROPOSAL_TTL_MS = 30 * 24 * 60 * 60 * 1000

/** A proposal's id: the hash of the log, its nonce and its canonical assertions. */
export function proposalIdOf(logId: string, nonce: string, assertions: readonly AuthorityAssertion[]): string {
  return bytesToHex(sha256Sync(proposalBytes(logId, nonce, assertions.map(writeStatement))))
}

/**
 * The `guardians` register: the config, and the identity a recovered device takes: the setter's
 * account, or the setter's key (its powers move to the recovered device) when it has none.
 */
export interface LogGuardiansRegister extends LogGuardiansConfig {
  readonly accountId?: string
  readonly principalHex?: string
  readonly setAtMs: number
}

/** A pending recovery request (`recovery_request`), by requesting device. */
export interface RecoveryRequestRegister {
  readonly wrapKeyHex: string
  readonly requestedAtMs: number
  readonly label?: string
  /** Its commitments for the numbers people compare (`short-number.ts`), each for the guardian whose share has that place. */
  readonly commitments: readonly string[]
  /** What was said to them, by guardian. */
  readonly numbers: Readonly<Record<string, RecoveryExchange>>
  /** Shares resealed to the requesting device, by guardian. */
  readonly shares: Readonly<Record<string, SealedRecoveryShare>>
}

/** A guardian's value for the number it and a device compare, and the one the device then opened. Each is said once. */
export interface RecoveryExchange { readonly answerHex: string; readonly openingHex?: string }

/**
 * Pending recovery requests a log keeps at most, one per requesting device. A full queue refuses new
 * requests; only a request holding no share past `RECOVERY_REQUEST_TTL_MS` after its ready time gives way.
 */
export const MAX_RECOVERY_REQUESTS = 32
/** How long after its delay has passed a request no guardian answered stays in the way of new ones. */
export const RECOVERY_REQUEST_TTL_MS = 7 * 24 * 60 * 60 * 1000

/** How many listed guardians have answered `request`: a recovery needs the threshold. */
export function recoveryShareCount(guardians: Pick<LogGuardiansConfig, 'guardians'>, request: Pick<RecoveryRequestRegister, 'shares'>): number {
  return guardians.guardians.filter(g => Object.hasOwn(request.shares, g.principalHex)).length
}

/**
 * Queue `device`'s recovery request within the per-log bound. Nothing is evicted: only requests no
 * guardian answered within `RECOVERY_REQUEST_TTL_MS` of their ready time lapse to make room, and a
 * queue still full refuses the request (false).
 */
export function queueRecoveryRequest(requests: Map<string, RecoveryRequestRegister>, device: string, request: RecoveryRequestRegister, delayMs: number, nowMs: number): boolean {
  if (requests.size >= MAX_RECOVERY_REQUESTS) {
    for (const [d, r] of requests) {
      if (Object.keys(r.shares).length === 0 && nowMs > r.requestedAtMs + delayMs + RECOVERY_REQUEST_TTL_MS) requests.delete(d)
    }
    if (requests.size >= MAX_RECOVERY_REQUESTS) return false
  }
  requests.set(device, request)
  return true
}

/** A device that waits for an approval: signed in as an account, or holding an invitation. */
export interface JoinRequest {
  readonly accountId?: string
  readonly inviteId?: string
  /** What its invitation gives (a redemption held for approval), with names in full. */
  readonly gives?: readonly Power[]
  /** The organization groups the device's attestation named, for whoever approves it. */
  readonly groups?: readonly string[]
  /** The audiences of other logs it showed its person's seat for: it is in them once it is let in. */
  readonly seats?: readonly GroupMemberRegister[]
  /**
   * Its person has lost their devices and has no other key: only their sign-in at the log `source` says who this is, and nobody there said no in all the days. Whoever lets it
   * in puts these out in the same act, and it has what they had. `step`: who signs there from then on (`LogSourceRule.from`), for whoever wants this log to go by that.
   */
  readonly signIn?: { readonly source: string; readonly lost: readonly PrincipalId[]; readonly step: StepName }
  /** Its key is that of an agent which the person makes by this sign-in: under which account, where, and what they lend it. */
  readonly agent?: AgentSignIn & { readonly id: string; readonly at: Place }
  /** Who confirmed the account, as in `confirmedBy`. */
  readonly issuer?: PrincipalId
  /** The digests its join carried (`seat_secret`), which count once it is let in. */
  readonly secret?: SeatDigests
  /** The name its join carried (`display_name`): approvers see it, and it is the member's once let in. */
  readonly displayName?: string
  readonly requestedAtMs: number
}

/**
 * Join requests a log keeps at most. Over it, the requester holding the most requests (an account,
 * an invite, or every open join together) gives up its oldest, so a flood from one never pushes
 * out another's.
 */
const MAX_JOIN_REQUESTS = 256
/** So long after the last `refresh` there may be one for nothing but the date: a state that is signed as of today. */
export const ASKED_ANEW_MS = 86_400_000
/** Pending requests one account keeps at most (its oldest give way): one person signing in on several devices. */
export const MAX_JOIN_REQUESTS_PER_ACCOUNT = 8

const requesterOf = (r: JoinRequest): string =>
  r.accountId !== undefined ? accountSubject(r.accountId) : r.inviteId !== undefined ? `invite:${r.inviteId}` : 'open'

/** By date, and by key where dates are equal: every device has them in this order, also one that read them back from its store. */
export const oldestFirst = <K extends string, T>(of: ReadonlyMap<K, T>, at: (value: T) => number): [K, T][] =>
  [...of].sort(([a, x], [b, y]) => at(x) - at(y) || (a < b ? -1 : a > b ? 1 : 0))

/** With `key` at the end: what has just come in does not give way to others of the same millisecond. */
export const latest = <T>(key: string, rows: readonly [string, T][]): [string, T][] => [...rows.filter(([k]) => k !== key), ...rows.filter(([k]) => k === key)]

/** Queue `device`'s join request (replacing an earlier one), within the per-account and per-log bounds. */
export function queueJoinRequest(requests: Map<string, JoinRequest>, device: string, request: JoinRequest): void {
  requests.set(device, request)
  const inOrder = () => latest(device, oldestFirst(requests, r => r.requestedAtMs))
  if (request.accountId !== undefined) {
    const key = requesterOf(request)
    const mine = inOrder().filter(([, r]) => requesterOf(r) === key)
    for (const [d] of mine.slice(0, Math.max(0, mine.length - MAX_JOIN_REQUESTS_PER_ACCOUNT))) requests.delete(d)
  }
  while (requests.size > MAX_JOIN_REQUESTS) {
    // The oldest request of those who hold the most
    const counts = new Map<string, number>()
    for (const r of requests.values()) counts.set(requesterOf(r), (counts.get(requesterOf(r)) ?? 0) + 1)
    const top = Math.max(...counts.values())
    for (const [d, r] of inOrder()) {
      if (counts.get(requesterOf(r)) === top) { requests.delete(d); break }
    }
  }
}

/** A branch's release register. */
export interface ReleaseRegister {
  readonly treeRoot: string
  readonly entry: string
  readonly files: Readonly<Record<string, ReleaseFile>>
  /** The device that published it, and the authority height it settled at is the statement's. */
  readonly author: string
}

// ---------------------------------------------------------------------------
// Registers: the base relations of the admission rules
// ---------------------------------------------------------------------------

export interface GroupEpochRegister {
  /** The newest one. A write is sealed under the one that is the newest at its time, or under a later one. */
  currentEpoch: string
  /** The authority time of the fact that started the current epoch (`epochReaderExpired` counts expiries from it). */
  startedMs: number
  /**
   * Who left the group, and by which entries: a digest over each of them in turn, after the one before. Whoever starts an epoch
   * seals its key to the readers it knows of, and says what this was for it. Empty: nobody left.
   */
  left: string
  /** Its epochs, each named by the commitment to its key, with its number: in the order of the entries that started them, rising by one. */
  readonly epochs: Map<string, number>
  /** Pseudonym hashes of each epoch: the only keys hidden-author envelopes verify under. */
  readonly pseudonyms: Map<string, ReadonlySet<string>>
}

/**
 * Whether what is sealed under `epoch` may be dated where `at` stands in the order: under the epoch that is the newest there, or a later one.
 * `latest`: the group as it is now. An epoch that it hasn't got may still come.
 */
export function sealsAt(latest: GroupEpochRegister | undefined, at: GroupEpochRegister | undefined, epoch: string): boolean {
  const number = latest?.epochs.get(epoch)
  return number === undefined || at === undefined || number >= at.epochs.get(at.currentEpoch)!
}

const NUMBERED = new WeakMap<ReadonlyMap<string, number>, ReadonlyMap<number, string>>()

/** A group's epochs by number. */
export function epochsByNumber({ epochs }: Pick<GroupEpochRegister, 'epochs'> = { epochs: new Map() }): ReadonlyMap<number, string> {
  let numbered = NUMBERED.get(epochs)
  if (numbered?.size !== epochs.size) NUMBERED.set(epochs, numbered = new Map([...epochs].map(([epoch, number]) => [number, epoch])))
  return numbered
}

/** A group membership (`group_member`): `member` is in `group` until `until` (none: without end). Both by their full names. */
export interface GroupMemberRegister {
  readonly group: string
  readonly member: string
  readonly until?: number
  readonly made: Made
  /** In a group of a source (`from:`): how they were seen there last. */
  readonly seen?: SeenSeat
  /** The device in whose place it came, by a word of the owner's passkey or recovery code (`BarredDevice.place`). */
  readonly replaces?: string
}
/** What fills a group besides those who were put into it by hand (`group`), by its full name. */
export interface FillRegister { readonly filled: Exclude<Filled, 'by hand'>; readonly made: Made }
/** What a role stands for (`words`): words, or `*`. */
export interface WordsRegister { readonly may: readonly May[]; readonly made: Made }
/** A key that the log knows, and how it got to. */
export interface KeyRegister { readonly made: Made }
/** Somebody was let in at a place (`admit`, `join`). `tie`: by a tied loan, and for as long as that one gives `admit` there. */
export interface AdmissionRegister { readonly made: Made; readonly tie?: RowId }
/** A key that a loan of `device` made for a person: it counts as them as far as that loan goes, and is nobody's device for votes, guardians and seats. */
export interface DeputyRegister { readonly account: string; readonly loan: RowId; readonly made: Made }
/** An agent, by its account. Without a person or a key it rests: nothing that it was given counts. */
export interface AgentRegister {
  /** The account of who answers for it. */
  readonly person: string | null
  readonly key: PrincipalId | null
  /** The keys that it had before, ascending: what these lent ends with the next key that the last of them doesn't sign for. */
  readonly former?: readonly PrincipalId[]
  /** The page that it is for. */
  readonly page?: string
  /** Who is to answer for it from now on, and who said so and when. Until they sign a `rekey` the one before does, and after 14 days nobody asks any more. */
  readonly offer?: { readonly person: string; readonly made: Made }
  readonly made: Made
}

/** The key of a membership in `AuthorityRegisters.groupMembers`, both by their full names. */
export const groupMemberKey = (group: string, member: string): string => `${group}\u0000${member}`
/** Whether adding `member` to `group` would close a cycle or nest groups deeper than `MAX_GROUP_DEPTH`. */
export function groupNestingProblem(members: ReadonlyMap<string, GroupMemberRegister>, group: string, member: string): string | null {
  if (subjectKind(member) !== 'group') return null
  const inner = new Map<string, string[]>()
  for (const m of members.values()) if (subjectKind(m.member) === 'group') inner.set(m.group, [...(inner.get(m.group) ?? []), m.member])
  inner.set(group, [...(inner.get(group) ?? []), member])
  // Depth below `group` and above it: a path longer than the bound, or one back to itself, is refused
  const down = (g: string, seen: ReadonlySet<string>): number => {
    if (seen.has(g)) return Infinity
    let d = 0
    for (const m of inner.get(g) ?? []) d = Math.max(d, 1 + down(m, new Set([...seen, g])))
    return d
  }
  const outer = new Map<string, string[]>()
  for (const [g, ms] of inner) for (const m of ms) outer.set(m, [...(outer.get(m) ?? []), g])
  const up = (g: string, seen: ReadonlySet<string>): number => {
    if (seen.has(g)) return Infinity
    let d = 0
    for (const o of outer.get(g) ?? []) d = Math.max(d, 1 + up(o, new Set([...seen, g])))
    return d
  }
  const depth = down(group, new Set()) + up(group, new Set())
  if (!Number.isFinite(depth)) return `${member} in ${group} closes a cycle of groups`
  return depth > MAX_GROUP_DEPTH ? `groups nest at most ${MAX_GROUP_DEPTH} deep` : null
}

/** The key of somebody's admission at a place, in `AuthorityRegisters.admissions`: an account's subject, or that of a key of nobody. */
export const admissionKey = (who: Who, at: Place): string => `${who}\u0000${at}`
/** Whose admission such a key names, and where. */
export function admissionOf(key: string): { readonly who: Who; readonly at: Place } {
  const end = key.indexOf('\u0000')
  return { who: key.slice(0, end), at: key.slice(end + 1) }
}

/** The roles that a genesis starts with (it names the standard ones). */
function genesisWords(genesis: Pick<AuthorityGenesis, 'words'>): typeof STANDARD_WORDS {
  if (genesis.words !== STANDARD_WORDS_REF) throw new Error(`AUTHORITY_WORDS_UNKNOWN: a log starts with the standard roles, not ${genesis.words}`)
  return STANDARD_WORDS
}
/**
 * Whether a power has a word of the log or of a program, by itself, by `*` or by a role. `words`: the roles, by full name. What its program says of it (`lend`) is no part of this. A
 * power with conditions (`Power.only`) has none for the log.
 */
export function givesWord(words: Pick<ReadonlyMap<string, Pick<WordsRegister, 'may'>>, 'get'>, { may, except = [], only }: Pick<Power, 'may' | 'except' | 'only'>, word: string): boolean {
  if (only !== undefined) return false
  const every = !PAGE_WORDS.has(word)
  return may.includes(word) || (every && may.includes('*') && !except.includes(word)) ||
    may.some(m => { const role = roleOf(m), has = role === null ? undefined : words.get(role)?.may; return has !== undefined && (has.includes(word) || (every && has.includes('*'))) })
}

/**
 * Whose a keyring is (a recovery code, say): the person who enrolled it. It stays when only the
 * device is removed (that is the lost one it is for), and goes when the person is banned.
 */
export interface KeyringOwner {
  /**
   * The account the page approved for the enrolling device. None: the device had no account, or only
   * the sign-in service's word for one; then the keyring is nobody's and votes for nobody.
   */
  readonly accountId?: string
  /** The service never had its secret (`admit`). */
  readonly hostHeld?: false
  /** The device that enrolled it, and when (authority time). */
  readonly principalHex: PrincipalId
  readonly atMs: number
  /** The keyring itself signed that it is one here. Whoever holds it knows by this that it was no service that named it: a new device finds its person's Home so. */
  readonly agreed?: true
}

/** Somebody's keyring that is on the page no more: so its person sees that a code went, and by whom. */
export interface RemovedKeyring extends KeyringOwner {
  readonly accountId: string
  readonly scope: string
  /** The key whose fact removed it, and when (authority time). */
  readonly removedByHex: PrincipalId
  readonly removedAtMs: number
}

export interface RemovedKey {
  readonly byHex: PrincipalId
  /** Authority time. */
  readonly atMs: number
  /** How many of the owner's keys stand behind it: a step with more of them takes it back (`goesOver`). 0: a sign-in alone that waited its days. */
  readonly keys: 0 | 1
}

/** Through which keyring something came in: what the keyring let in, and all that let in since. */
export interface ReturnRegister {
  readonly keyringHex: PrincipalId
  /**
   * When the person came back with it: the time it let a device in, or the one of whoever let this in.
   * None: the person could sign in again (`signsInAgain`), or a keyring let in another keyring while
   * nobody had come back (Home's lets in the host's).
   */
  readonly atMs?: number
}

/** What came in through `keyringHex`, directly or through keyrings it let in; past what `stays` holds it does not go on. */
export function cameInThrough(returned: ReadonlyMap<PrincipalId, ReturnRegister>, keyringHex: PrincipalId, stays: (principalHex: PrincipalId) => boolean = () => false): Set<PrincipalId> {
  const found = new Set<PrincipalId>()
  for (let before = -1; before !== found.size;) {
    before = found.size
    for (const [p, via] of returned) if ((via.keyringHex === keyringHex || found.has(via.keyringHex)) && p !== keyringHex && !stays(p)) found.add(p)
  }
  return found
}

/**
 * A device that took the page over by its person's sign-in alone (docs/AUTHORITY_MODEL.md §2.15). A service that lies can do that too, so it
 * never stands above who was there before: until one of these says yes to the device, any of them takes the page back with one act, however late,
 * those included that it put out.
 */
export interface Takeover {
  readonly device: PrincipalId
  readonly atMs: number
  /** Whose word undoes it: every confirmed key of the person and of whoever else could let people in. Nobody that came by it lessens what these may do. */
  readonly older: readonly PrincipalId[]
  /**
   * Those of them that are out, since the new device said that its person lost them. Each reads and writes nothing, and still has the one act that takes
   * the page back: with it all of them are in again, with what they had. That stays on the log until then, or until one of the others says yes.
   */
  readonly out: readonly PrincipalId[]
  /** What came by it since, and goes with it: keys that it let in or confirmed, and all that came by those; … */
  readonly came: readonly PrincipalId[]
  /** … what they gave, whom they let in and whom they put into groups, by the keys of these registers; and their invitations. */
  readonly powers: { readonly ended: readonly PowerRow[]; readonly made: readonly RowId[] }
  readonly admissions: { readonly ended: readonly (readonly [key: string, AdmissionRegister])[]; readonly made: readonly string[] }
  readonly members: readonly string[]
  /** What filled each group before that it, or what came by it, filled in another way (null: it was done by hand). */
  readonly fills: readonly (readonly [group: string, was: FillRegister | null])[]
  readonly invites: readonly string[]
  /** How things had to be done before it, as they have to again afterwards: the rules that ended since, and those that were made. What ended comes back under its old id, here as with powers. */
  readonly rules: { readonly ended: readonly RuleRow[]; readonly made: readonly RowId[] }
  readonly signersRule: SignersRule | null
}

/** What a topic sets itself, and, where its domain began later, who began it: the topic at that name is theirs (`introducing`). */
export interface SettingsOfTopic extends TopicSettings { readonly by?: string; readonly made: Made }
/** A segment of a registry entry, and how it came about. */
export interface RegistryRow extends RegistrySegment { readonly made: Made }

/** The domains of a log as they began: that of the rules (`all`) and those that hold topics (`records`). */
export interface AuthorityRegistersRecord {
  /** Every key that the log knows: admitted, joined, recovered or removed. */
  readonly devices: ReadonlyMap<PrincipalId, KeyRegister>
  readonly accounts: ReadonlyMap<PrincipalId, string>
  /**
   * Devices the sign-in service gave their account: whether the page approved it too (`true`: somebody who
   * holds what the account holds let the device in), or it rests on the service's word alone.
   */
  readonly settledJoins: ReadonlyMap<PrincipalId, boolean>
  /** Who confirmed the account of a device by a sign-in: somebody with `vouch`. */
  readonly confirmedBy: ReadonlyMap<PrincipalId, PrincipalId>
  /** Each admitted keyring's scope (`admit` as a `keyring`). */
  readonly keyringScopes: ReadonlyMap<PrincipalId, string>
  /** Whose each keyring is (`KeyringOwner`). */
  readonly keyringOwners: ReadonlyMap<PrincipalId, KeyringOwner>
  /** People's keyrings that were removed, until they are enrolled again (`RemovedKeyring`). */
  readonly removedKeyrings: ReadonlyMap<PrincipalId, RemovedKeyring>
  /** Devices and keyrings that came in through a keyring (`ReturnRegister`). */
  readonly returned: ReadonlyMap<PrincipalId, ReturnRegister>
  /** Removed keys: whose fact did it, and when. The key's own person is told so (`wasRemoved`). */
  readonly revoked: ReadonlyMap<PrincipalId, RemovedKey>
  /** What lets somebody do something (`power`), by id, and the ids by whom they name, sorted. */
  readonly powers: ReadonlyMap<RowId, PowerRow>
  readonly powerOf: ReadonlyMap<Who, readonly RowId[]>
  /** What each role stands for, by its full name (the genesis's, then `words`). */
  readonly words: ReadonlyMap<string, WordsRegister>
  /** Who was let in where, by `admissionKey`. Whom a given power names is in at its place without a row here. */
  readonly admissions: ReadonlyMap<string, AdmissionRegister>
  /** Keys that loans made for people. */
  readonly deputies: ReadonlyMap<PrincipalId, DeputyRegister>
  /** Agents, by account. */
  readonly agents: ReadonlyMap<string, AgentRegister>
  /** Group memberships by `groupMemberKey`. */
  readonly groupMembers: ReadonlyMap<string, GroupMemberRegister>
  /** What fills groups besides those who were put into them by hand, by their full names. */
  readonly fills: ReadonlyMap<string, FillRegister>
  /** How things must be done (`rule`), by id, and the ids of each place, sorted. */
  readonly rules: ReadonlyMap<RowId, RuleRow>
  readonly ruleAt: ReadonlyMap<Place, readonly RowId[]>
  /** What each topic that begins a domain sets itself, the rules, and names like `game/*` (`settings`). */
  readonly settings: ReadonlyMap<string, SettingsOfTopic>
  /** The hosts that keep the log (`hosts`); null where it has only the one it was opened at. */
  readonly hosts: readonly LogHost[] | null
  /** The authority time of the last fact applied. */
  readonly timeMs: number
  /** Every fact applied, one after the other, as one digest (`historyAfter`, hex). */
  readonly history: string
  readonly groups: ReadonlyMap<string, GroupEpochRegister>
  readonly bindings: ReadonlyMap<string, BindRegister>
  readonly wrapKeys: ReadonlyMap<PrincipalId, string>
  /** Invitations that stand, by the ids of their rows. */
  readonly invites: ReadonlyMap<RowId, InviteRegister>
  readonly releases: ReadonlyMap<string, ReleaseRegister>
  readonly routes: ReadonlyMap<string, string>
  readonly joinRequests: ReadonlyMap<PrincipalId, JoinRequest>
  readonly staleGroups: ReadonlySet<string>
  /** Who is in each circle (`circle`). */
  readonly circles: Circles
  /** The organization groups each account is in, as the latest join attestation of one of its devices named them. */
  readonly joinGroups: ReadonlyMap<string, readonly string[]>
  /** Accounts that were removed with all their devices (`remove_person`), and when: only a new power or invitation lets them in again. */
  readonly removedPeople: ReadonlyMap<string, number>
  /** The other logs that this one's rights go by, by the full names it has for them (`source`). */
  readonly sources: ReadonlyMap<string, SourceRegister>
  /** The other logs whose rows the programs of a domain get, by `domainSourceKey`: each a rule with its name (`source` with a `domain`). The record of what was seen of one stands in the domain. */
  readonly domainSources: ReadonlyMap<string, Readonly<Record<string, unknown>>>
  /** Other keys of devices, by which only a service knows them (`admit`). */
  readonly hostKeys: ReadonlyMap<PrincipalId, KeyHex>
  /** Everybody's seat, by person: an account's subject, or that of a key without one (docs/AUTHORITY_MODEL.md §2.10). */
  readonly seats: ReadonlyMap<string, SeatRegister>
  /** The number of each cohort, by name: a group, an organization, a scope's keyrings, those who were given the same. */
  readonly cohorts: ReadonlyMap<string, CohortRegister>
  /** What others may ask of the log, by full name, and the answer for each cohort: one for each role at `/`, and what `audience` declares. */
  readonly audiences: ReadonlyMap<string, AudienceRegister>
  /** Who signs for the log, by purpose, and whose keys change that (`signers.ts` of `@chronolog/authority`). */
  readonly signers: Signers
  readonly signerLists: ReadonlyMap<string, SignerList>
  readonly signerSteps: ReadonlyMap<string, StepRecord>
  readonly signersAsks: ReadonlyMap<string, SignersAsk>
  readonly signersBefore: ReadonlyMap<string, SignersBefore>
  /** By the number of the step: the page was taken over by a sign-in alone, and somebody who was there before can take it back. */
  readonly takeovers: ReadonlyMap<string, Takeover>
  /** What is proposed and not yet done, by id. */
  readonly proposals: ReadonlyMap<string, ProposalRegister>
  /** Who stopped what, by the id of the rule and a digest of the statements, with a slash between them. */
  readonly stops: ReadonlyMap<string, StopRegister>
  /** How the signers' next step may have their steps made (`signers_rule`). */
  readonly signersRule: SignersRule | null
  /** The page's recovery guardians (`guardians`); absent: none. */
  readonly guardians: LogGuardiansRegister | null
  /** Pending recovery requests by requesting device. */
  readonly recoveryRequests: ReadonlyMap<PrincipalId, RecoveryRequestRegister>
  /** How much history is kept, by place (`history_retention`). */
  readonly historyRetention: ReadonlyMap<Place, HistoryRetention>
  /** Where the batches of the rules stand; absent: the rules have voters, or no batch yet. */
  readonly order?: RulesOrder
  /** When somebody last asked for seats as they are then (`refresh`), in ms: other logs go by this one, and its signers sign for them. 0: nobody ever did. */
  readonly askedMs: number
  /**
   * Who would validate (`stands`), what draws those of the next period, and who votes: those of now, and those of the next period once that is settled
   * (`present`). No voters: whom the policy names.
   */
  readonly validators: Validators
  /** Banned keys and accounts (`ban`). */
  readonly banned: ReadonlySet<string>
  /** Withdrawn facts (`withdraw`), by `domainFactKey`. */
  readonly withdrawn: ReadonlyMap<string, number>
  /** The sealed copies of those that votes may list (`WithdrawnSealings`), by `domainFactKey`. */
  readonly withdrawnCopies: ReadonlySet<string>
  /** The requests that still count of those (`WithdrawnRequest.shown`), by `domainFactKey`. */
  readonly withdrawnRequests: ReadonlyMap<string, WithdrawnRequest['shown']>
  /** The height that settled each fact whose content is hidden (`hide`), by `domainFactKey`. */
  readonly hidden: ReadonlyMap<string, number>
  /** Members' display names, by `displayNameKey`. */
  readonly displayNames: ReadonlyMap<string, string>
  /** Each domain's finality segments, seeded from the genesis: a new one with each change that reaches it, and in every domain with an order with each step. */
  readonly domainFinality: ReadonlyMap<string, readonly FinalitySegment[]>
  /** Each domain's privacy segments, seeded from the genesis. */
  readonly domainPrivacy: ReadonlyMap<string, readonly PrivacySegment[]>
  /** The registry names that each domain may use, in segments. */
  readonly domainUses: ReadonlyMap<string, readonly UsesSegment[]>
  /** Registry entries' segments (`registry_entry`): by name what is said for `/`, and by name and place the others (`registryAt`). */
  readonly registry: ReadonlyMap<string, readonly RegistryRow[]>
  /** Who checks laws, and how many of them may lie, by place (`law_policy`). */
  readonly lawPolicy: ReadonlyMap<Place, LawPolicy>
  /** Phase-1 anti-copying commitments (`law_commit`), by `lawCommitKey`: each holds for the place it names. */
  readonly lawCommits: ReadonlyMap<string, string>
  /** What programs were shown to keep (`law_show`, `law_convict`), by `shownId(program, law)`, with the place after it where that isn't `/` (`shownKey`). */
  readonly shown: ReadonlyMap<string, ShownRecord>
}

/** `name` and each name above it but the root. */
function namesAbove(name: string): string[] {
  const out: string[] = []
  for (let at = name; at !== ''; at = at.slice(0, Math.max(0, at.lastIndexOf('/')))) out.push(at)
  return out
}

/** Where a binding has topics (`there:`), and the names from which it takes commands, `name:` in its own domain and `from:` by outbox, `from-all:` a whole domain: nobody introduces a topic there to send some. */
function claimsOf(b: BindRegister): string[] {
  const { takesFrom, takesOutboxFrom } = (b.config ?? {}) as { readonly takesFrom?: unknown; readonly takesOutboxFrom?: unknown }
  const names = (list: unknown): string[] => (Array.isArray(list) ? (list as readonly unknown[]).filter((v): v is string => typeof v === 'string') : [])
  return [...b.topics.flatMap(topic => namesAbove(topic).map(at => `there:${at}`)), ...names(takesFrom).map(name => `name:${name}`), ...names(takesOutboxFrom).flatMap(from => {
    // Another log's senders are not this one's to introduce
    if (/^[0-9a-f]{64}:/u.test(from)) return []
    const sender = from.startsWith('self:') ? from.slice('self:'.length) : from
    return sender.endsWith('/*') ? [`from-all:${sender.slice(0, -2)}`] : [`from:${sender}`]
  })]
}

const MEMBERS = new WeakMap<MemberRegisters, { readonly of: readonly unknown[]; readonly members: ReturnType<typeof nextMembers> }>()
const memberSources = (r: MemberRegisters): readonly (ReadonlyMap<string, unknown> | ReadonlySet<string>)[] =>
  [r.devices, r.accounts, r.keyringScopes, r.revoked, r.powers, r.words, r.groupMembers, r.fills, r.admissions, r.agents, r.deputies, r.banned, r.removedPeople, r.joinGroups, r.domainFinality]

/** Who is where under `regs` (`Members`), made from those it was cloned from where it was. */
export function memberIndex(regs: MemberRegisters): ReturnType<typeof nextMembers> {
  const held = MEMBERS.get(regs)
  const of = memberSources(regs)
  // The registers change while a fact is applied to them
  if (held !== undefined && of.every((m, i) => sameLayers(m, held.of[i]))) return held.members
  const was = regs instanceof AuthorityRegisters ? regs.clonedFrom : undefined
  const members = was === undefined ? nextMembers(undefined, undefined, regs) : nextMembers(memberIndex(was), was, regs)
  MEMBERS.set(regs, { of: of.map(layersNow), members })
  return members
}
export const seatSide = (regs: AuthorityRegisters) => {
  const members = memberIndex(regs)
  // A key that never came has a seat where it is given something by name
  const known = (device: string): boolean => regs.devices.has(principalOfSubject(device)) || regs.powerOf.has(device) || members.memberOf.has(device)
  // A keyring is no member, nor is a key that a loan made for somebody: with a seat of its own it would be its person's second vote
  const nobodys = (key: PrincipalId): boolean => regs.keyringScopes.has(key) || regs.deputies.has(key)
  return {
    devicesOf: (account: string): readonly string[] => [...(members.devices.get(account)?.keys() ?? [])], actsAs: (device: string) => actsFor(regs, device),
    onSignIn: (device: string) => withheldFrom(regs, device) !== null, knows: (device: string) => known(device) && !nobodys(principalOfSubject(device)),
  }
}

/** Whether this keyring's secret was never with a host: its person's passkey or recovery code, as far as the log says. */
export const isOwnKeyring = (regs: Pick<AuthorityRegisters, 'keyringOwners'>, id: PrincipalId): boolean => regs.keyringOwners.get(id)?.hostHeld === false

/** What a key doesn't have until more than a host's word says whose it is (`AuthorityFacts.withheld`). */
export function withheldFrom(regs: AuthorityRegisters, subject: string): ReadonlySet<string> | null {
  if (!subject.startsWith('pid:')) return null
  const id = principalOfSubject(subject)
  if (regs.keyringScopes.has(id)) return isOwnKeyring(regs, id) ? null : KEPT_CAPABILITIES
  return regs.settledJoins.get(id) === false ? CONFIRMED_CAPABILITIES : null
}

/** An invitation that stands. One that ended has no row, so nobody comes by it any more. */
export interface InviteRegister {
  readonly publicKeyHex: string
  /** What each who comes by it is given, with `@guest` in the place of their name and all other names in full. */
  readonly gives: readonly Power[]
  /** How many may come, and through which time. */
  readonly people: number
  readonly until: number
  /** An older one brings nobody back who was removed since. */
  readonly made: Made
  readonly uses: number
  /**
   * Whom it gave that: the account of whoever redeemed it (`acct:<id>`), or a device that is signed in as none (`pid:<id>`). Redeeming it
   * again, on another device too, is no second use and gives nothing back that was taken away since.
   */
  readonly redeemers: readonly string[]
  /** Who redeemed it and waits for approval, in the same form. */
  readonly waiting: readonly string[]
  /** Bound to one account (`inviteAccountDigest`): it redeems only with that account's attested join. */
  readonly accountDigest?: string
}

/** The digest an invite bound to `accountId` carries (no account id appears on the log). */
export function inviteAccountDigest(logId: string, accountId: string): string {
  return bytesToHex(sha256Sync(utf8(`chronolog/invite-account/v1\u0000${logId}\u0000${accountId}`)))
}

const NO_SIGNERS: Signers = { step: { number: 0, hash: '0'.repeat(64), keys: { passkey: false, code: false, half: false } }, former: [], devices: {}, proofs: {}, helpers: null, by: [], waitMs: 0, need: null, handed: {} }
/** Seats, cohorts and audiences that a genesis starts with. */
const FIRST_SEATS = new WeakMap<AuthorityGenesis, Pick<AuthorityRegistersRecord, 'seats' | 'cohorts' | 'audiences'>>()

const NO_HISTORY = bytesToHex(HISTORY_START)

/** Why a rule can't stand, whoever writes it, or null. What one person may write where judges the rights module. */
export function wrongRule(rule: Rule): string | null {
  const problem = ruleProblem(rule)
  if (problem !== null) return problem
  // Whoever signs for the domain of the voices could say any outcome: so there is time to count again, and for `/` somebody else who can decide
  if (rule.at === '/' && governsItself(rule) && agreesOf(rule).some(a => a.votes !== undefined && a.fallback === undefined)) return 'where voices on who governs `/` stand in a topic, somebody has to stand by (`fallback`)'
  return null
}
/** Why a log can't begin with these rules, or null. */
export function genesisRulesProblem(rules: readonly Rule[]): string | null {
  const at = new Map<Place, number>()
  for (const [i, rule] of rules.entries()) {
    const problem = wrongRule(rule)
    if (problem !== null) return `rule ${i}: ${problem}`
    at.set(rule.at, (at.get(rule.at) ?? 0) + 1)
  }
  const full = [...at].find(([, n]) => n > MAX_RULES_AT)
  return full === undefined ? null : `${full[0]} has ${full[1]} rules, and ${MAX_RULES_AT} is the most`
}

/** The id of the power that the log's founder began with. Nobody else ends it. */
export const founderPower = (genesis: Pick<AuthorityGenesis, 'logId'>): RowId => rowIdOf(genesis.logId, MORE_ROWS)
/** So many powers a log begins with at most. */
const MAX_GENESIS_POWERS = 256
/** Why a log can't begin with these powers, or null. Nobody has given them, so each is read by its form alone: the first is the creator's, and none is lent. */
export function genesisPowersProblem({ creator, creatorAccountId, powers }: Pick<AuthorityGenesis, 'creator' | 'creatorAccountId' | 'powers'>): string | null {
  const [first] = powers, who = creatorAccountId === undefined ? deviceSubjectOf(creator) : accountSubject(creatorAccountId)
  if (first === undefined || first.who !== who || first.at !== '/' || first.may.join() !== '*' || Object.keys(first).length !== 3) return `GENESIS_FOUNDER: the first power is the creator's, \`{ who: '${who}', may: ['*'], at: '/' }\``
  if (powers.length > MAX_GENESIS_POWERS) return `a log begins with at most ${MAX_GENESIS_POWERS} powers`
  for (const [i, power] of powers.entries()) {
    const problem = powerProblem(power) ?? (power.from === undefined ? null : 'nobody has anything yet that could be lent')
    if (problem !== null) return `power ${i}: ${problem}`
    const unknown = power.may.find(one => { const role = roleOf(one); return role !== null && !STANDARD_WORDS.some(({ name }) => name === role) })
    if (unknown !== undefined) return `power ${i}: a log starts without \`${unknown}\``
  }
  return null
}

/**
 * The full name of whom a statement means at a place: of a group the nearest at or above it that anything is said of, by `grp:<name>` alone. One that isn't there yet begins there,
 * or where a name can stand above it: at a key group or a branch none can, and nobody could ever be put into it.
 * A rule goes by this as a power does, so the same word means the same group in both.
 */
export function whoAt(regs: AuthorityRegisters, who: Who, at: Place): Who {
  if (subjectKind(who) !== 'group' || at === '/' || placeOfNamed(who).at !== '/') return who
  const { members } = memberIndex(regs), isGroup = (full: string): boolean => regs.powerOf.has(full) || regs.fills.has(full) || (members.get(full)?.size ?? 0) > 0
  return nearestName(isGroup, who, at) ?? nameAt(who, [...wayTo(at)].reverse().find(isPlaceOfNames) ?? '/')
}
/** A rule with the full names of whom it counts, guards and holds something back from. */
export function ruleInFull<R extends Rule>(regs: AuthorityRegisters, rule: R): R {
  const full = (who: Who): Who => whoAt(regs, who, rule.at)
  return {
    ...rule, ...(rule.to === undefined ? {} : { to: full(rule.to) }),
    ways: rule.ways.map(way => (typeof way !== 'object' ? way : {
      agree: { ...way.agree, of: full(way.agree.of), ...(way.agree.stop === undefined ? {} : { stop: full(way.agree.stop) }), ...(way.agree.fallback === undefined ? {} : { fallback: full(way.agree.fallback) }) },
    })),
  }
}

/** Why a log can't begin with these groups, or null. */
export function genesisGroupsProblem({ groups = [] }: Pick<AuthorityGenesis, 'groups'>): string | null {
  const given: unknown = groups
  if (!Array.isArray(given)) return '`groups` is a list'
  const members = new Map<string, GroupMemberRegister>(), names = new Set<string>()
  for (const { group, filled = 'by hand', members: some = [], ...more } of groups) {
    if (subjectKind(group) !== 'group' || names.has(group) || Object.keys(more).length > 0) return `${group}: a group has one full name (\`grp:<name>\`), \`filled\` and \`members\``
    names.add(group)
    if (!isFilled(filled)) return `${group}: besides its \`members\` a sign-in, a log or a link can fill it`
    for (const member of some) {
      const problem = isSomebody(member) || subjectKind(member) === 'group' ? groupNestingProblem(members, group, member) : `${member} is no member: a key, an account or a group is`
      if (problem !== null) return `${group}: ${problem}`
      members.set(groupMemberKey(group, member), { group, member, made: { key: '' as PrincipalId, atMs: 0, by: [] } })
    }
  }
  return null
}

export class AuthorityRegisters {
  /** Every key that the log knows, and how it got to. */
  readonly devices: Map<PrincipalId, KeyRegister>
  /** The account each admitted device acts for (`admit` with an account, the creator's). */
  readonly accounts: Map<PrincipalId, string>
  /** Each admitted keyring's scope (`admit` as a `keyring`): a label, not an account. */
  readonly keyringScopes: Map<PrincipalId, string>
  readonly keyringOwners: Map<PrincipalId, KeyringOwner>
  readonly removedKeyrings: Map<PrincipalId, RemovedKeyring>
  readonly settledJoins: Map<PrincipalId, boolean>
  readonly confirmedBy: Map<PrincipalId, PrincipalId>
  readonly returned: Map<PrincipalId, ReturnRegister>
  readonly revoked: Map<PrincipalId, RemovedKey>
  /** What lets somebody do something, by id, and the ids by whom they name, sorted. `setPower` and `endPower` write both. */
  readonly powers: Map<RowId, PowerRow>
  readonly powerOf: Map<Who, readonly RowId[]>
  /** What each role stands for, by its full name. */
  readonly words: Map<string, WordsRegister>
  /** Who was let in where, by `admissionKey`. */
  readonly admissions: Map<string, AdmissionRegister>
  readonly deputies: Map<PrincipalId, DeputyRegister>
  /** Agents, by account. */
  readonly agents: Map<string, AgentRegister>
  /** Group memberships by `groupMemberKey`. */
  readonly groupMembers: Map<string, GroupMemberRegister>
  /** What fills groups besides those who were put into them by hand, by their full names. */
  readonly fills: Map<string, FillRegister>
  /** How things must be done, by id, and the ids of each place, sorted. `setRule` and `endRule` write both. */
  readonly rules: Map<RowId, RuleRow>
  readonly ruleAt: Map<Place, readonly RowId[]>
  /**
   * What each topic that begins a domain sets itself, the rules, and names like `game/*` for those that begin right below. The registers `domain…`
   * are what it comes to (`followSettings`). `setSettings` writes it.
   */
  readonly settings: Map<string, SettingsOfTopic>
  /** The hosts that keep the log (`hosts`); null where it has only the one it was opened at. */
  hosts: readonly LogHost[] | null = null
  /** The authority time of the last fact applied (expiry is judged against it). */
  timeMs = 0
  /**
   * Every fact applied, one after the other, as one digest (`historyAfter`, hex): whoever is given a history knows whether it is all of it. The rows alone
   * don't show that: somebody let in and removed again leaves none.
   */
  history = NO_HISTORY
  /** Key groups: each one's epochs and the current one. */
  readonly groups: Map<string, GroupEpochRegister>
  /** On-log program bindings, each by the first of its `topics` (`bindingOf`). */
  readonly bindings: Map<string, BindRegister>
  /** Each device's published ML-KEM wrap public key (hex). */
  readonly wrapKeys: Map<PrincipalId, string>
  /** Invitations that stand, by the ids of their rows. */
  readonly invites: Map<RowId, InviteRegister>
  /** Each branch's current release. */
  readonly releases: Map<string, ReleaseRegister>
  /** Participant routes: key (`acct:…`, `pid:…`, `invite:…`, `link:…`, `default`) to branch. */
  readonly routes: Map<string, string>
  /** Devices that wait to be let in where coming in takes that (`ENTERS`), by device. */
  readonly joinRequests: Map<PrincipalId, JoinRequest>
  /**
   * Key groups whose current epoch a member no longer entitled to it may hold (a device was
   * removed, or read on the group narrowed) until a new epoch starts: an entitled member rotates them.
   */
  readonly staleGroups: Set<string>
  /** Who is in each circle. Never changed in place. */
  circles: Circles = new Map()
  /** The organization groups each account is in, as the latest join attestation of one of its devices named them. */
  readonly joinGroups: Map<string, readonly string[]>
  readonly removedPeople: Map<string, number>
  readonly sources: Map<string, SourceRegister>
  readonly domainSources: Map<string, Readonly<Record<string, unknown>>>
  readonly hostKeys: Map<PrincipalId, KeyHex>
  readonly seats: Map<string, SeatRegister>
  readonly cohorts: Map<string, CohortRegister>
  readonly audiences: Map<string, AudienceRegister>
  signers: Signers = NO_SIGNERS
  readonly signerLists: Map<string, SignerList>
  readonly signerSteps: Map<string, StepRecord>
  readonly signersAsks: Map<string, SignersAsk>
  readonly signersBefore: Map<string, SignersBefore>
  readonly takeovers: Map<string, Takeover>
  /** What is proposed and not yet done, by id. */
  readonly proposals: Map<string, ProposalRegister>
  /** Who stopped what, by rule and statements (`stopKey`). */
  readonly stops: Map<string, StopRegister>
  /** How the signers' next step may have their steps made (`signers_rule`); null: as it says itself. */
  signersRule: SignersRule | null = null
  /** The log's recovery guardians (`guardians`); null: none. */
  guardians: LogGuardiansRegister | null = null
  /** Pending recovery requests by requesting device, oldest first. */
  readonly recoveryRequests: Map<PrincipalId, RecoveryRequestRegister>
  /** How much history is kept, by place (`history_retention`, `historyRetentionOf`). */
  readonly historyRetention: Map<Place, HistoryRetention>
  /** Where the batches of the rules stand; null: the rules have voters, or no batch yet. */
  order: RulesOrder | null = null
  /** When somebody last asked for seats as they are then (`refresh`); 0: no other log goes by this one. */
  askedMs = 0
  /** Who votes while they are there (`present`), the last two. */
  validators: Validators = { standing: new Map(), draw: null, voters: [] }
  /** Banned guest keys and accounts (`ban`: `pid:<key id>` or `acct:<id>`). */
  readonly banned: Set<string>
  /** Withdrawn facts (`withdraw`), by `domainFactKey`. */
  readonly withdrawn: Map<string, number>
  /** The sealed copies of those that votes may list (`WithdrawnSealings`), by `domainFactKey`. */
  readonly withdrawnCopies: Set<string>
  /** The requests that still count of those (`WithdrawnRequest.shown`), by `domainFactKey`. */
  readonly withdrawnRequests: Map<string, WithdrawnRequest['shown']>
  /** The height that settled each fact whose content is hidden (`hide`), by `domainFactKey`. */
  readonly hidden: Map<string, number>
  /** Members' display names (`display_name`), by `displayNameKey`. */
  readonly displayNames: Map<string, string>
  /** Each domain's finality segments, oldest first. */
  readonly domainFinality: Map<string, readonly FinalitySegment[]>
  /** Each domain's privacy segments, oldest first. */
  readonly domainPrivacy: Map<string, readonly PrivacySegment[]>
  /** From when on somebody else reads a domain than before, for the last time (`domainPrivacy`). */
  readersMs = GENESIS_POSITION
  /** The registry names that each domain may use, oldest first. */
  readonly domainUses: Map<string, readonly UsesSegment[]>
  /** Registry entries' segments, oldest first (`registry_entry`, `registryKey`). */
  readonly registry: Map<string, readonly RegistryRow[]>
  /** Who checks laws, and how many of them may lie, by place (`law_policy`, `lawPolicyAt`). */
  readonly lawPolicy: Map<Place, LawPolicy>
  /** Phase-1 anti-copying commitments (`law_commit`), by `lawCommitKey`. */
  readonly lawCommits: Map<string, string>
  /** What programs were shown to keep (`law_show`, `law_convict`), by `shownKey`. */
  readonly shown: Map<string, ShownRecord>

  #from: AuthorityRegisters | undefined
  /** The registers this one was cloned from, while they are still wanted. */
  get clonedFrom(): AuthorityRegisters | undefined { return this.#from }

  constructor(src?: AuthorityRegisters) {
    if (src === undefined) {
      this.devices = new LayeredMap()
      this.accounts = new LayeredMap()
      this.keyringScopes = new LayeredMap()
      this.keyringOwners = new LayeredMap()
      this.removedKeyrings = new LayeredMap()
      this.settledJoins = new LayeredMap()
      this.confirmedBy = new LayeredMap()
      this.returned = new LayeredMap()
      this.revoked = new LayeredMap()
      this.powers = new LayeredMap()
      this.powerOf = new LayeredMap()
      this.words = new LayeredMap()
      this.admissions = new LayeredMap()
      this.deputies = new LayeredMap()
      this.agents = new LayeredMap()
      this.groupMembers = new LayeredMap()
      this.fills = new LayeredMap()
      this.rules = new LayeredMap()
      this.ruleAt = new LayeredMap()
      this.groups = new LayeredMap()
      this.bindings = new LayeredMap()
      this.wrapKeys = new LayeredMap()
      this.invites = new LayeredMap()
      this.releases = new LayeredMap()
      this.routes = new LayeredMap()
      this.joinRequests = new LayeredMap()
      this.staleGroups = new LayeredSet()
      this.joinGroups = new LayeredMap()
      this.removedPeople = new LayeredMap()
      this.sources = new LayeredMap()
      this.domainSources = new LayeredMap()
      this.hostKeys = new LayeredMap()
      this.seats = new LayeredMap()
      this.cohorts = new LayeredMap()
      this.audiences = new LayeredMap()
      this.signerLists = new LayeredMap()
      this.signerSteps = new LayeredMap()
      this.signersAsks = new LayeredMap()
      this.signersBefore = new LayeredMap()
      this.takeovers = new LayeredMap()
      this.proposals = new LayeredMap()
      this.stops = new LayeredMap()
      this.recoveryRequests = new LayeredMap()
      this.banned = new LayeredSet()
      this.withdrawn = new LayeredMap()
      this.withdrawnCopies = new LayeredSet()
      this.withdrawnRequests = new LayeredMap()
      this.hidden = new LayeredMap()
      this.displayNames = new LayeredMap()
      this.domainFinality = new LayeredMap()
      this.settings = new LayeredMap()
      this.domainPrivacy = new LayeredMap()
      this.domainUses = new LayeredMap()
      this.registry = new LayeredMap()
      this.historyRetention = new LayeredMap()
      this.lawPolicy = new LayeredMap()
      this.lawCommits = new LayeredMap()
      this.shown = new LayeredMap()
      return
    }
    // The clone finds who is where from what differs (`memberIndex`), so the one before it is kept, and no older one
    memberIndex(src)
    this.#from = src
    if (src.#from !== undefined) src.#from.#from = undefined
    const cloneMap = <K, V>(m: Map<K, V>): Map<K, V> => new LayeredMap<K, V>(m)
    const cloneSet = <T>(s: Set<T>): Set<T> => new LayeredSet<T>(s)
    this.devices = cloneMap(src.devices)
    this.accounts = cloneMap(src.accounts)
    this.keyringScopes = cloneMap(src.keyringScopes)
    this.keyringOwners = cloneMap(src.keyringOwners)
    this.removedKeyrings = cloneMap(src.removedKeyrings)
    this.settledJoins = cloneMap(src.settledJoins)
    this.confirmedBy = cloneMap(src.confirmedBy)
    this.returned = cloneMap(src.returned)
    this.revoked = cloneMap(src.revoked)
    this.powers = cloneMap(src.powers)
    this.powerOf = cloneMap(src.powerOf)
    this.#standsFor = new LayeredMap(src.#standsFor)
    this.words = cloneMap(src.words)
    this.admissions = cloneMap(src.admissions)
    this.deputies = cloneMap(src.deputies)
    this.agents = cloneMap(src.agents)
    this.groupMembers = cloneMap(src.groupMembers)
    this.fills = cloneMap(src.fills)
    this.rules = cloneMap(src.rules)
    this.ruleAt = cloneMap(src.ruleAt)
    this.settings = cloneMap(src.settings)
    this.#domains = src.#domains
    this.hosts = src.hosts
    this.timeMs = src.timeMs
    this.history = src.history
    this.groups = new LayeredMap()
    for (const [k, v] of src.groups) {
      this.groups.set(k, { currentEpoch: v.currentEpoch, startedMs: v.startedMs, left: v.left, epochs: new Map(v.epochs), pseudonyms: new Map(v.pseudonyms) })
    }
    this.bindings = cloneMap(src.bindings)
    this.#boundBy = new LayeredMap(src.#boundBy)
    this.#claims = new LayeredMap(src.#claims)
    this.wrapKeys = cloneMap(src.wrapKeys)
    this.invites = cloneMap(src.invites)
    this.releases = cloneMap(src.releases)
    this.routes = cloneMap(src.routes)
    this.joinRequests = cloneMap(src.joinRequests)
    this.staleGroups = cloneSet(src.staleGroups)
    this.circles = src.circles
    this.joinGroups = cloneMap(src.joinGroups)
    this.removedPeople = cloneMap(src.removedPeople)
    this.sources = cloneMap(src.sources)
    this.domainSources = cloneMap(src.domainSources)
    this.hostKeys = cloneMap(src.hostKeys)
    this.seats = cloneMap(src.seats)
    this.cohorts = cloneMap(src.cohorts)
    this.audiences = cloneMap(src.audiences)
    this.signers = src.signers
    this.signerLists = cloneMap(src.signerLists)
    this.signerSteps = cloneMap(src.signerSteps)
    this.signersAsks = cloneMap(src.signersAsks)
    this.signersBefore = cloneMap(src.signersBefore)
    this.takeovers = cloneMap(src.takeovers)
    this.proposals = cloneMap(src.proposals)
    this.stops = cloneMap(src.stops)
    this.signersRule = src.signersRule
    this.guardians = src.guardians
    this.recoveryRequests = cloneMap(src.recoveryRequests)
    this.historyRetention = cloneMap(src.historyRetention)
    this.order = src.order
    this.askedMs = src.askedMs
    this.validators = src.validators
    this.banned = cloneSet(src.banned)
    this.withdrawn = cloneMap(src.withdrawn)
    this.withdrawnCopies = cloneSet(src.withdrawnCopies)
    this.withdrawnRequests = cloneMap(src.withdrawnRequests)
    this.hidden = cloneMap(src.hidden)
    this.displayNames = cloneMap(src.displayNames)
    this.domainFinality = cloneMap(src.domainFinality)
    this.domainPrivacy = cloneMap(src.domainPrivacy)
    this.readersMs = src.readersMs
    this.domainUses = cloneMap(src.domainUses)
    this.registry = cloneMap(src.registry)
    this.lawPolicy = cloneMap(src.lawPolicy)
    this.lawCommits = cloneMap(src.lawCommits)
    this.shown = cloneMap(src.shown)
  }

  /** What follows from `settings`, made once for all registers that share them. */
  #domains: { now?: LogDomains; began?: Domains } = {}
  setSettings(topic: string, own: SettingsOfTopic): void {
    if (!this.settings.has(topic)) {
      for (const at of namesAbove(topic)) {
        if (at !== topic) this.#claim(`set:${at}`, 1)
        if (!isTemplate(topic)) this.#claim(`there:${at}`, 1)
      }
    }
    this.settings.set(topic, own)
    this.#domains = {}
  }
  /** What the settings come to now. */
  get domains(): LogDomains { return this.#domains.now ??= new LogDomains(this.settings) }
  /** The log's domains, each as it began: whether it has an order of its own, and who reads it, a device goes by from there on. */
  get began(): Domains {
    return this.#domains.began ??= new Domains(() => begun(this.domainFinality.keys()), domain => {
      const order = this.domainFinality.get(domain)?.[0]
      return order === undefined || isTemplate(domain) ? undefined
        : { domain, finality: order.verifier, privacy: this.domainPrivacy.get(domain)![0]!.privacy, limits: this.domains.get(domain)!.limits, uses: this.domainUses.get(domain)![0]!.uses }
    })
  }
  /** The names whose settings can change with those of `topic`: itself, and all below it that have some. */
  reachOf(topic: string): readonly string[] {
    if (topic === ROOT_TOPIC) return inOrder(this.settings.keys())
    const at = isTemplate(topic) ? topic.slice(0, -2) : topic
    return topic === AUTHORITY_DOMAIN || !this.#claims.has(`set:${at}`) ? [topic] : inOrder([...this.settings.keys()].filter(name => name === topic || name.startsWith(`${at}/`)))
  }
  /** A name at which the rules have a topic, or one below, that `topic` is or could be: itself, or a pattern (`account/*`). What a command made they don't see. */
  takenAt(topic: string): string | undefined {
    let at: string[] = ['']
    for (const part of topic.split('/')) at = at.flatMap(above => [part, '*'].map(own => above === '' ? own : `${above}/${own}`)).filter(name => this.#claims.has(`there:${name}`))
    return at[0]
  }
  /** The domain that `name` is in, or was at `atMs`: before a domain began, its names were in the one above. */
  domainOf(name: string, atMs = Number.MAX_SAFE_INTEGER): string {
    let domain = this.domains.of(name)
    while ((this.domainFinality.get(domain)?.[0]?.from ?? GENESIS_POSITION) > atMs) domain = this.domains.of(domain.slice(0, Math.max(0, domain.lastIndexOf('/'))))
    return domain
  }
  /** The template that `topic` fits (`templateOf`), in the domain it is in. */
  templateOf(topic: string): string | undefined { return templateOf(topic, this.domainOf(topic)) }

  /** Which power stands in the place of one that it was put there for (`PowerRow.instead`): loans from that one keep its id, and hang on this one. Of several one after the other each has the id of the first in `instead` (`Acting.givePower`), so one step is the whole way. */
  #standsFor = new LayeredMap<RowId, RowId>()
  /** The power with this id, or the one that stands in its place. Undefined: it has ended. */
  powerNamed(id: RowId): PowerRow | undefined { return this.powers.get(id) ?? this.powers.get(this.#standsFor.get(id) ?? id) }
  /** Every power that names somebody, or a set, itself: given or lent, and also past its end. */
  powersOf(who: Who): readonly PowerRow[] { return (this.powerOf.get(who) ?? []).map(id => this.powers.get(id)!) }
  /** Write a power, in the place of the one with its id if there is one: that one may have named somebody else. */
  setPower(row: PowerRow): void {
    this.endPower(row.id)
    this.powers.set(row.id, row)
    this.powerOf.set(row.who, [...this.powerOf.get(row.who) ?? [], row.id].sort())
    if (row.instead !== undefined) this.#standsFor.set(row.instead, row.id)
  }
  endPower(id: RowId): void {
    const row = this.powers.get(id)
    if (row === undefined) return
    this.powers.delete(id)
    const left = this.powerOf.get(row.who)!.filter(other => other !== id)
    if (left.length > 0) this.powerOf.set(row.who, left); else this.powerOf.delete(row.who)
    if (row.instead !== undefined) this.#standsFor.delete(row.instead)
  }

  setRule(row: RuleRow): void {
    this.rules.set(row.id, row)
    this.ruleAt.set(row.at, [...new Set([...this.ruleAt.get(row.at) ?? [], row.id])].sort())
  }
  endRule(id: RowId): void {
    const row = this.rules.get(id)
    if (row === undefined) return
    this.rules.delete(id)
    const left = this.ruleAt.get(row.at)!.filter(other => other !== id)
    if (left.length > 0) this.ruleAt.set(row.at, left); else this.ruleAt.delete(row.at)
  }

  /** What each bound name is bound by: the key of its binding in `bindings`. A log may have very many, so nothing looks through all of them. */
  #boundBy = new LayeredMap<string, string>()
  /** How many bindings have each claim (`claimsOf`), how many names with settings are below one (`set:`), and how many topics at or below it (`there:`). */
  #claims = new LayeredMap<string, number>()

  /** Take `binding` in, in place of the one with its key. */
  setBinding(binding: BindRegister): void {
    const key = binding.topics[0]!, was = this.bindings.get(key)
    if (was !== undefined) this.#index(was, -1)
    this.bindings.set(key, binding)
    this.#index(binding, 1)
  }

  dropBinding(binding: BindRegister): void {
    if (this.bindings.delete(binding.topics[0]!)) this.#index(binding, -1)
  }

  #index(binding: BindRegister, by: 1 | -1): void {
    for (const t of binding.topics) if (by === 1) this.#boundBy.set(t, binding.topics[0]!); else this.#boundBy.delete(t)
    for (const claim of claimsOf(binding)) this.#claim(claim, by)
  }

  #claim(claim: string, by: 1 | -1): void {
    const count = (this.#claims.get(claim) ?? 0) + by
    if (count > 0) this.#claims.set(claim, count); else this.#claims.delete(claim)
  }

  /** Whether a binding goes by the name `topic` of `domain` for who sends it commands. */
  isClaimed(topic: string, domain: string): boolean {
    return this.#claims.has(`name:${topic}`) || this.#claims.has(`from:${domain}/${topic}`) || this.#claims.has(`from-all:${domain}`)
  }

  /** The binding that names `name`: a topic, or `account/*`. One that a command made is in its template's (`templateOf`). */
  bindingOf(name: string): BindRegister | undefined {
    const key = this.#boundBy.get(name)
    return key === undefined ? undefined : this.bindings.get(key)
  }

  /** Every binding that names any of `names`. */
  bindingsOf(names: readonly string[]): readonly BindRegister[] {
    return [...new Set(names.flatMap(name => this.bindingOf(name) ?? []))]
  }

  /**
   * Whether an entry of `domain` with commands on `topics` is for batch programs alone. They have lists of their own of who may do what,
   * so neither the log's `write` nor its guest limits judge it. `null`: the topics are sealed, and the domain has such a program.
   */
  programsDecide(domain: string, topics: readonly string[] | null): boolean {
    const batch = (b: BindRegister | undefined): boolean => b?.domain === domain && b.interpreterRef === BATCH_INTERPRETER_REF
    return topics === null ? [...this.bindings.values()].some(batch) : topics.length > 0 && topics.every(topic => batch(this.bindingOf(topic)) || batch(this.bindingOf(templateOf(topic, domain) ?? topic)))
  }

  /** The registers a genesis seeds: its creator's key, roles, powers, rules and settings. */
  static initial(genesis: AuthorityGenesis): AuthorityRegisters {
    const r = new AuthorityRegisters()
    const made: Made = { key: genesis.creator, atMs: 0, by: [] }
    r.devices.set(genesis.creator, { made })
    if (genesis.creatorAccountId !== undefined) r.accounts.set(genesis.creator, genesis.creatorAccountId)
    for (const { name, may } of genesisWords(genesis)) r.words.set(name, { may, made })
    const wrong = genesisPowersProblem(genesis)
    if (wrong !== null) throw new Error(`GENESIS_POWERS_INVALID: ${wrong}`)
    const odd = genesisGroupsProblem(genesis)
    if (odd !== null) throw new Error(`GENESIS_GROUPS_INVALID: ${odd}`)
    for (const { group, filled = 'by hand', members = [] } of genesis.groups ?? []) {
      if (filled !== 'by hand') r.fills.set(group, { filled, made })
      for (const member of members) r.groupMembers.set(groupMemberKey(group, member), { group, member, made })
    }
    for (const [i, power] of genesis.powers.entries()) r.setPower({ ...power, id: rowIdOf(genesis.logId, MORE_ROWS + i), made })
    const problem = genesisRulesProblem(genesis.rules ?? [])
    if (problem !== null) throw new Error(`GENESIS_RULES_INVALID: ${problem}`)
    for (const [i, rule] of (genesis.rules ?? []).entries()) r.setRule({ ...rule, id: rowIdOf(genesis.logId, i), made })
    for (const [topic, own] of Object.entries(genesis.settings ?? {})) r.setSettings(topic, { ...own, made })
    const domains = genesis.settings === undefined ? [] : r.domains.all
    for (const d of domains) {
      r.domainFinality.set(d.domain, [finalityFrom(d, r.settings.get(d.domain)!, GENESIS_POSITION, { step: NO_STEP })])
      r.domainPrivacy.set(d.domain, [{ from: GENESIS_POSITION, privacy: d.privacy }])
      r.domainUses.set(d.domain, [{ from: GENESIS_POSITION, uses: d.uses }])
    }
    r.registry.set(DEFAULT_INTERPRETER, [{ from: GENESIS_POSITION, registry: 'interpreter', ref: genesis.interpreter, profile: REDUCER_SANDBOX_PROFILE, made }])
    for (const [name, ref] of Object.entries(genesis.builtins ?? { [DEFAULT_SQLITE_BUILTIN]: SQLITE_BUILTIN_REF })) {
      r.registry.set(name, [{ from: GENESIS_POSITION, registry: 'builtin', ref, profile: SQLITE_BUILTIN_PROFILE, made }])
    }
    seedSigners(r, genesis)
    let first = FIRST_SEATS.get(genesis)
    if (first === undefined) {
      for (const [name, cohort] of firstCohorts()) r.cohorts.set(name, cohort)
      settleRights(genesis, undefined, r, authorityStateOf(genesis, r.clone()), { id: sha256Sync(utf8(`chronolog/first-seats/v1\0${genesis.logId}`)) })
      FIRST_SEATS.set(genesis, (first = { seats: new Map(r.seats), cohorts: new Map(r.cohorts), audiences: new Map(r.audiences) }))
    }
    for (const [k, v] of first.seats) r.seats.set(k, v)
    for (const [k, v] of first.cohorts) r.cohorts.set(k, v)
    for (const [k, v] of first.audiences) r.audiences.set(k, v)
    return r
  }

  clone(): AuthorityRegisters {
    return new AuthorityRegisters(this)
  }

  /**
   * The registers as plain maps and sets, for a store (`fromRecord` reads them back). Every register
   * is present, empty or not: one record shape, so one root per state.
   */
  toRecord(): AuthorityRegistersRecord {
    return {
      devices: this.devices,
      accounts: this.accounts,
      keyringScopes: this.keyringScopes,
      keyringOwners: this.keyringOwners,
      removedKeyrings: this.removedKeyrings,
      settledJoins: this.settledJoins,
      confirmedBy: this.confirmedBy,
      returned: this.returned,
      revoked: this.revoked,
      powers: this.powers,
      powerOf: this.powerOf,
      words: this.words,
      admissions: this.admissions,
      deputies: this.deputies,
      agents: this.agents,
      groupMembers: this.groupMembers,
      fills: this.fills,
      rules: this.rules,
      ruleAt: this.ruleAt,
      settings: this.settings,
      hosts: this.hosts,
      timeMs: this.timeMs,
      history: this.history,
      groups: this.groups,
      bindings: this.bindings,
      wrapKeys: this.wrapKeys,
      invites: this.invites,
      releases: this.releases,
      routes: this.routes,
      joinRequests: this.joinRequests,
      staleGroups: this.staleGroups,
      circles: this.circles,
      joinGroups: this.joinGroups,
      removedPeople: this.removedPeople,
      sources: this.sources,
      domainSources: this.domainSources,
      hostKeys: this.hostKeys,
      seats: this.seats,
      cohorts: this.cohorts,
      audiences: this.audiences,
      signers: this.signers,
      signerLists: this.signerLists,
      signerSteps: this.signerSteps,
      signersAsks: this.signersAsks,
      signersBefore: this.signersBefore,
      takeovers: this.takeovers,
      proposals: this.proposals,
      stops: this.stops,
      signersRule: this.signersRule,
      guardians: this.guardians,
      recoveryRequests: this.recoveryRequests,
      historyRetention: this.historyRetention,
      ...(this.order === null ? {} : { order: this.order }),
      askedMs: this.askedMs,
      validators: this.validators,
      banned: this.banned,
      withdrawn: this.withdrawn,
      withdrawnCopies: this.withdrawnCopies,
      withdrawnRequests: this.withdrawnRequests,
      hidden: this.hidden,
      displayNames: this.displayNames,
      domainFinality: this.domainFinality,
      domainPrivacy: this.domainPrivacy,
      domainUses: this.domainUses,
      registry: this.registry,
      lawPolicy: this.lawPolicy,
      lawCommits: this.lawCommits,
      shown: this.shown,
    }
  }

  static fromRecord(record: AuthorityRegistersRecord): AuthorityRegisters {
    const r = new AuthorityRegisters()
    for (const [k, v] of record.devices) r.devices.set(k, v)
    for (const [k, v] of record.accounts) r.accounts.set(k, v)
    for (const [k, v] of record.keyringScopes) r.keyringScopes.set(k, v)
    for (const [k, v] of record.keyringOwners) r.keyringOwners.set(k, v)
    for (const [k, v] of record.removedKeyrings) r.removedKeyrings.set(k, v)
    for (const [k, v] of record.settledJoins) r.settledJoins.set(k, v)
    for (const [k, v] of record.confirmedBy) r.confirmedBy.set(k, v)
    for (const [k, v] of record.returned) r.returned.set(k, v)
    for (const [k, v] of record.revoked) r.revoked.set(k, v)
    for (const [k, v] of record.powers) { r.powers.set(k, v); if (v.instead !== undefined) r.#standsFor.set(v.instead, k) }
    for (const [k, v] of record.powerOf) r.powerOf.set(k, v)
    for (const [k, v] of record.words) r.words.set(k, v)
    for (const [k, v] of record.admissions) r.admissions.set(k, v)
    for (const [k, v] of record.deputies) r.deputies.set(k, v)
    for (const [k, v] of record.agents) r.agents.set(k, v)
    for (const [k, v] of record.groupMembers) r.groupMembers.set(k, v)
    for (const [k, v] of record.fills) r.fills.set(k, v)
    for (const [k, v] of record.rules) r.rules.set(k, v)
    for (const [k, v] of record.ruleAt) r.ruleAt.set(k, v)
    for (const [k, v] of record.settings) r.setSettings(k, v)
    r.hosts = record.hosts
    r.timeMs = record.timeMs
    r.history = record.history
    for (const [k, v] of record.groups) r.groups.set(k, v)
    for (const v of record.bindings.values()) r.setBinding(v)
    for (const [k, v] of record.wrapKeys) r.wrapKeys.set(k, v)
    for (const [k, v] of record.invites) r.invites.set(k, v)
    for (const [k, v] of record.releases) r.releases.set(k, v)
    for (const [k, v] of record.routes) r.routes.set(k, v)
    for (const [k, v] of record.joinRequests) r.joinRequests.set(k, v)
    for (const v of record.staleGroups) r.staleGroups.add(v)
    r.circles = record.circles
    for (const [k, v] of record.joinGroups) r.joinGroups.set(k, v)
    for (const [k, v] of record.removedPeople) r.removedPeople.set(k, v)
    for (const [k, v] of record.sources) r.sources.set(k, v)
    for (const [k, v] of record.domainSources) r.domainSources.set(k, v)
    for (const [k, v] of record.hostKeys) r.hostKeys.set(k, v)
    for (const [k, v] of record.seats) r.seats.set(k, v)
    for (const [k, v] of record.cohorts) r.cohorts.set(k, v)
    for (const [k, v] of record.audiences) r.audiences.set(k, v)
    r.signers = record.signers
    for (const [k, v] of record.signerLists) r.signerLists.set(k, v)
    for (const [k, v] of record.signerSteps) r.signerSteps.set(k, v)
    for (const [k, v] of record.signersAsks) r.signersAsks.set(k, v)
    for (const [k, v] of record.signersBefore) r.signersBefore.set(k, v)
    for (const [k, v] of record.takeovers) r.takeovers.set(k, v)
    for (const [k, v] of record.proposals) r.proposals.set(k, v)
    for (const [k, v] of record.stops) r.stops.set(k, v)
    r.signersRule = record.signersRule
    r.guardians = record.guardians
    for (const [k, v] of record.recoveryRequests) r.recoveryRequests.set(k, v)
    for (const [k, v] of record.historyRetention) r.historyRetention.set(k, v)
    r.order = record.order ?? null
    r.askedMs = record.askedMs
    r.validators = record.validators
    for (const v of record.banned) r.banned.add(v)
    for (const [k, v] of record.withdrawn) r.withdrawn.set(k, v)
    for (const v of record.withdrawnCopies) r.withdrawnCopies.add(v)
    for (const [k, v] of record.withdrawnRequests) r.withdrawnRequests.set(k, v)
    for (const [k, v] of record.hidden) r.hidden.set(k, v)
    for (const [k, v] of record.displayNames) r.displayNames.set(k, v)
    for (const [k, v] of record.domainFinality) r.domainFinality.set(k, v)
    for (const [k, v] of record.domainPrivacy) { r.domainPrivacy.set(k, v); if (v.length > 1) r.readersMs = Math.max(r.readersMs, v.at(-1)!.from) }
    for (const [k, v] of record.domainUses) r.domainUses.set(k, v)
    for (const [k, v] of record.registry) r.registry.set(k, v)
    for (const [k, v] of record.lawPolicy) r.lawPolicy.set(k, v)
    for (const [k, v] of record.lawCommits) r.lawCommits.set(k, v)
    for (const [k, v] of record.shown) r.shown.set(k, v)
    return r
  }

  /** Account a device acts for, when one is known. */
  accountOf(deviceHex: string): string | undefined {
    return this.accounts.get(principalOf(deviceHex))
  }
}

export type AuthorityRejection =
  | 'AUTHORITY_INVALID_SIGNATURE'
  | 'AUTHORITY_WRONG_TARGET'
  | 'AUTHORITY_MALFORMED'
  | 'AUTHORITY_UNAUTHORIZED'
  /** Nobody may come in by themselves, or this key was removed. */
  | 'AUTHORITY_NOT_OPEN'
  /** Its person may, and this device can't yet: only a host's word says that it is theirs (`AuthorityFacts.withheld`). */
  | 'AUTHORITY_UNCONFIRMED'
  /** A device that took the page over by a sign-in alone would take something from whoever was there before (`Takeover`). */
  | 'AUTHORITY_OLDER_KEY'
  /** Somebody would have more devices, groups and roles of their own than a seat has room for (`MAX_SLOTS`). */
  | 'AUTHORITY_SEAT_FULL'
  | 'AUTHORITY_SEAT_SECRET'
  /** What an entry shows of another log doesn't count here, or doesn't show what it says. */
  | 'AUTHORITY_SOURCE'
  /** The release line of a binding does not show what was to be put in, or that needs an administrator. */
  | 'AUTHORITY_RELEASE'
  /** Not who votes next: at another time, settled already, or it can't be (`present`). */
  | 'AUTHORITY_PRESENT'
  /** A number that isn't its author's to say, or not now (`opens`). */
  | 'AUTHORITY_STANDS'
  | SignersRefusal['code']
  /** Only a step of who signs does this (`signers_ask`). */
  | 'SIGNERS_BY_STEP'
  /** The device or account is banned (`ban`). */
  | 'AUTHORITY_BANNED'
  | 'AUTHORITY_ATTESTATION_INVALID'
  | 'AUTHORITY_SELF_ADMISSION_REJECTED'
  /** A join by itself where `@anyone` was given nothing to read. */
  | 'AUTHORITY_OPEN_ROLE_REJECTED'
  /** A change that would leave no one governing the page for good (the non-bricking probe). */
  | 'AUTHORITY_UNGOVERNABLE'
  /** A power with nothing but `read` in a public domain, below a rule that leaves out whoever has it from above: make it private instead. */
  | 'AUTHORITY_READ_NOT_PRIVATE'
  /** A power that gives `anchor` to a set that nobody can list. */
  | 'AUTHORITY_ANCHOR_UNBOUNDED'
  /** Something is given, lent on or made a device by what may not go on (`Power.lends`, `lend` of a word). */
  | 'AUTHORITY_LENT'
  /** By a tied loan somebody would stay, or be named who decides. */
  | 'AUTHORITY_TIED'
  /** A power without the laws of the one that it is given by. */
  | 'AUTHORITY_LAWS_DROPPED'
  /** Something is done by what its author has only under conditions (`Power.only`), and isn't under the same. What counts uses is lent, and never given. */
  | 'AUTHORITY_ONLY_DROPPED'
  /** A power in the place of another one that it would hang on itself. */
  | 'AUTHORITY_LOOP'
  /** The first power of the log is its founder's to end, and nobody else's. */
  | 'AUTHORITY_FOUNDER'
  | 'AUTHORITY_SEALED'
  | 'AUTHORITY_LAW_DISABLED'
  | 'AUTHORITY_LAW_NOT_CHECKER'
  | 'AUTHORITY_LAW_ALREADY_COMMITTED'
  | 'AUTHORITY_LAW_UNCOMMITTED'
  | 'AUTHORITY_LAW_TOO_FEW_CLAIMS'
  | 'AUTHORITY_LAW_INVALID_CLAIM'
  | 'AUTHORITY_LAW_PROOF_INVALID'
  | 'AUTHORITY_LAW_ALREADY_SHOWN'
  | 'AUTHORITY_LAW_NOT_SHOWN'
  | 'AUTHORITY_LAW_CONVICTED'
  | 'AUTHORITY_LAW_LEMMA_MISSING'
  /** A `withdraw` in a domain that is, or was, on the `settled-sequence` lane: `hide` is what it takes. */
  | 'AUTHORITY_WITHDRAW_ORDERED'
  /** A `release` that replaces another release than the branch has. */
  | 'AUTHORITY_RELEASE_STALE'
  /** A `hide` in a domain that never was on the `settled-sequence` lane: `withdraw` is what it takes. */
  | 'AUTHORITY_HIDE_UNORDERED'
  | 'REGISTRY_NAME_UNKNOWN'
  | 'REGISTRY_NAME_UNLISTED'
  /** A topic would let more be used below it than a topic above it does. */
  | 'SETTINGS_WIDER'
  /** A topic can't begin a domain where something is bound or begins one already, at its name or below. */
  | 'DOMAIN_NAME_TAKEN'
  /** A `rebind` of a topic no `bind` created. */
  | 'AUTHORITY_REBIND_UNBOUND'
  /** A `rebind` whose `from` is not the program the topic runs (another rebind came first). */
  | 'AUTHORITY_REBIND_STALE'
  | 'AUTHORITY_BIND_EXISTS'
  | 'AUTHORITY_INVITE_INVALID'
  | 'AUTHORITY_INVITE_EXPIRED'
  | 'AUTHORITY_INVITE_EXHAUSTED'
  | 'AUTHORITY_INVITE_ACCOUNT'
  /** It takes the agreement that the rules named by `rules` ask for (docs/POWERS.md §5). */
  | 'AUTHORITY_RULE_ASKS'
  /** A rule that leaves out whoever stands above is for them to write. */
  | 'AUTHORITY_RULE_ABOVE'
  /** There is no rule with this id, in whose place one is put or that a ballot is about. */
  | 'AUTHORITY_RULE_UNKNOWN'
  /** There is no power, rule or invitation with this id, or nothing that was made by what `end` names where its author governs. */
  | 'AUTHORITY_ROW_UNKNOWN'
  /** A proposal of something that its author can do alone. */
  | 'AUTHORITY_NOTHING_ASKED'
  /** Too few would be left of those who decide who governs `/`. */
  | 'AUTHORITY_TOO_FEW_DECIDE'
  /** One of a person's devices acted against another that came back with their keyring after it. */
  | 'AUTHORITY_DEVICE_RETURNED'
  /** A key that is a device, a keyring, a person's by a loan, or an agent's would become another of these, or an account an agent and somebody. */
  | 'AUTHORITY_AGENT'
  | 'AUTHORITY_PROPOSAL_UNKNOWN'
  | 'AUTHORITY_PROPOSAL_WAITS'
  | 'AUTHORITY_PROPOSAL_EXPIRED'
  /** No guardians are set (`guardians`). */
  | 'AUTHORITY_RECOVERY_NOT_SET'
  /** A `recovery_share` from a key the current guardians do not list. */
  | 'AUTHORITY_RECOVERY_NOT_GUARDIAN'
  /** No pending recovery request for that device (never made, cancelled, used, or the guardians changed). */
  | 'AUTHORITY_RECOVERY_REQUEST_UNKNOWN'
  /** A `recovery_number` by somebody else than the two it is between, a second value, or an opening before the answer. */
  | 'AUTHORITY_RECOVERY_NUMBER'
  /** A share or recovery before the guardians' delay has passed since the request settled. */
  | 'AUTHORITY_RECOVERY_DELAY'
  /** A `recover` while fewer than the threshold of listed guardians answered the request. */
  | 'AUTHORITY_RECOVERY_BELOW_THRESHOLD'
  /** A `recovery_request` from a device not signed in as the account the guardians recover. */
  | 'AUTHORITY_RECOVERY_ACCOUNT'
  /** A `recovery_request` while the log holds `MAX_RECOVERY_REQUESTS` pending requests. */
  | 'AUTHORITY_RECOVERY_REQUESTS_FULL'
  /** The recovery keyring signs only `recover`, and only `guardians` changes it. */
  | 'AUTHORITY_RECOVERY_KEYRING'
  /** A keyring (`admit` as a `keyring`) acts for no account; it keeps its scope until removed. */
  | 'AUTHORITY_KEYRING_ACCOUNT'
  | 'AUTHORITY_KEYRING_SCOPE'
  /** A domain relation names a domain the log does not declare. */
  | 'AUTHORITY_UNKNOWN_DOMAIN'
  /** A lane and a finality verifier that do not go together (one fact changes both). */
  | 'DOMAIN_LANE_FINALITY_MISMATCH'
  /** A key that orders a domain, or did, would be a device, have a power or be in a group, or sign something else. */
  | 'ORDERING_KEY_IN_USE'
  /** A rule set or hook named by ref only: the authority fold evaluates nothing it does not hold. */
  | 'PROGRAM_BODY_NOT_INLINE'
  /** An inline program body that does not hash to the ref its fact names. */
  | 'PROGRAM_BODY_MISMATCH'
  /** An inline program body over its size limit. */
  | 'PROGRAM_BODY_TOO_LARGE'

export type AuthorityApplyResult =
  | { readonly ok: true; readonly registers: AuthorityRegisters }
  | {
    readonly ok: false; readonly code: AuthorityRejection; readonly reason: string
    /** With `AUTHORITY_RULE_ASKS`: the rules that aren't met, from `/` down and then by id. */
    readonly rules?: readonly RowId[]
    /** Each of them can be met by the signatures in the entry itself (`together`), so a window does and it takes no proposal. */
    readonly together?: true
    /** What to propose for the same. */
    readonly assertions?: readonly AuthorityAssertion[]
    /** Of whoever is refused for want of a right: which, and on what target. */
    readonly lacks?: Pick<Lacks, 'word' | 'at'>
  }

export type AuthorityRejected = Extract<AuthorityApplyResult, { readonly ok: false }>
export const reject = (code: AuthorityRejection, reason: string, lacks?: Pick<Lacks, 'word' | 'at'>): AuthorityRejected => ({ ok: false, code, reason, ...(lacks === undefined ? {} : { lacks }) })

/**
 * Bring the seats, cohorts and audiences of `next` up to date with a fact, once its rights are worked out
 * (`after`). Returns somebody whose devices and cohorts are more than a seat has room for.
 */
export function settleRights(genesis: AuthorityGenesis, before: AuthorityRegisters | undefined, next: AuthorityRegisters, after: AuthorityState, fact: {
  readonly id: Uint8Array
  readonly again?: Iterable<string>
  readonly secrets?: ReadonlyMap<string, SeatDigests>
  readonly offered?: ReadonlyMap<string, SeatDigests>
  readonly anew?: ReadonlySet<string>
  readonly declared?: ReadonlyMap<string, Pick<AudienceRegister, 'may' | 'at'> | undefined>
}): string | null {
  const members = memberIndex(next)
  const { people, ways } = members.changes, joins = before === undefined ? [] : [...keysChanged(before.settledJoins, next.settledJoins)].map(d => personOf(next, deviceSubjectOf(d)))
  return settleSeats(next, before === undefined ? { devicesOf: () => [], actsAs: () => null, knows: () => false, onSignIn: () => false } : seatSide(before), { ...seatSide(next), state: after }, members, {
    id: fact.id,
    atMs: next.timeMs,
    people: new Set([...people, ...joins, ...fact.again ?? [], ...fact.secrets?.keys() ?? [], ...fact.offered?.keys() ?? [], ...fact.anew ?? []]),
    secrets: fact.secrets ?? new Map(),
    offered: fact.offered ?? new Map(),
    anew: fact.anew ?? new Set(),
    ways: ways || before === undefined || leadsElsewhere(before, next),
    declared: fact.declared ?? new Map(),
    words: next.words,
  })
}

/** Whether what a set of people was given may count for something else now: by a role, a rule, or who reads a domain. */
function leadsElsewhere(before: AuthorityRegisters, next: AuthorityRegisters): boolean {
  const some = <K>(keys: Iterable<K>, differs: (key: K) => boolean = () => true): boolean => { for (const key of keys) if (differs(key)) return true; return false }
  const isPrivate = (regs: AuthorityRegisters, domain: string): boolean => (domainPrivacyAt(regs, domain, regs.timeMs)?.content ?? 'public') !== 'public'
  return some(keysChanged(before.words, next.words)) || some(keysChanged(before.rules, next.rules)) ||
    before.settings.size !== next.settings.size || (next.readersMs > before.timeMs && some(next.domainPrivacy.keys(), d => isPrivate(before, d) !== isPrivate(next, d)))
}

/** Where a domain's source stands in `domainSources`. A source's name has no slash. */
export const domainSourceKey = (domain: string, name: string): string => `${name}/${domain}`
