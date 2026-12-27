import { bindingProgramHash, proposalBytes, releaseDigest } from './named-bytes.js'
/** Authority changes are signed facts with notary receipts. Replay in receipt-time and fact-id order derives the registers used by admission. */
import { VOTES_TOPICS } from './votes-binding.js'
import { AUTHORITY_DOMAIN, bytesToHex, concatBytes, hexToBytes, KEY_SCHEME, principalOf, sha256Sync, utf8, type KeyHex, type PrincipalId, templateOf, NO_STEP, sameStep, type StepName, isTemplate, ROOT_TOPIC, nameInKey } from '@chronolog/canonical'
import { signMLDSA65Sync, throwHostFault, verifyMLDSA65Sync } from '@chronolog/crypto'
import {
  accountSubject,
  actsAs,
  ANYONE,
  authorityInputFacts,
  authorityRuleSet,
  branchTarget,
  can as canOn,
  capsOf as capsOn,
  checkGrant,
  cohortsOf,
  cohortUntil,
  CONFIRMED_CAPABILITIES,
  derivedFromResult,
  directGrant,
  givenTo,
  fromOf,
  fromSubject,
  governable,
  isOwnCohort,
  directCohort,
  isRuntimeCapability,
  isSomebody,
  isUnboundedSubject,
  keyringSubject,
  keysTarget,
  KEPT_CAPABILITIES,
  MAX_AUDIENCES,
  MAX_GROUP_DEPTH,
  MAX_SLOTS,
  namedOnPage,
  NEVER,
  NOT_HELD,
  orgSubject,
  PAGE,
  reachedFromPage,
  RUNTIME_CAPABILITIES,
  SIGNED_IN,
  STANDARD_AUTHORITY_RULES_REF,
  STANDARD_ROLES,
  STANDARD_ROLES_REF,
  subjectKind,
  subjectsOf,
  sv,
  pastCutsUntil,
  targetParent,
  UNNAMED,
  asksForItself,
  standsAlone,
  takesOver,
  topicTarget,
  undominated,
  decide,
  fewest,
  MAX_VOICES,
  type AuthorityInputData,
  type AuthorityRuleSet,
  type AuthorityState,
  type DecidingRules,
  type RoleDefinition,
  type Says,
  type SignerList,
  type Signers,
  type SignersAsk, type SignersBefore,
  type SignersRefusal,
  type StepRecord,
  type Vouched,
  namedIn,
  startMinute,
  rightUntil,
} from '@chronolog/authority'
import { DatalogEnginePoisonedError, evaluateProgram, IncrementalDatalogViews, STANDARD_AUTHORITY_RULES, vInt } from '@chronolog/datalog'
import type { AnalyzedProgram, DatalogTuple, ReferenceResult } from '@chronolog/datalog'
import type { GivenEntry } from './log-session-types.js'
import { type AuthorityOracle, SOURCE_TOPICS, encodeEntry, encodeKernelCbor, FoldInterruptedError, HISTORY_START, historyAfter, readEntry, signDrafts, type EntryRequest, type EntrySigner, type EntryStatement, type LogEntry, type GuestLimits, type WholeKey, copyBySealing, type EntrySealing } from '@chronolog/kernel'
import type { LogHost } from './log-hosts.js'
import {
  finalityFrom,
  begun,
  inOrder,
  Domains,
  LogDomains,
  templateAbove,
  GENESIS_POSITION,
  hasOrder,
  RULE_SOURCE_MAX_BYTES,
  segmentAt,
  orderingKeyProblem,
  settlesTopics,
  topicTimes,
  withSegment,
} from './domain-records.js'
import { checkInlineProgram, PROGRAM_INLINE_MAX_BYTES } from './program-bodies.js'
import { BATCH_INTERPRETER_REF, DEFAULT_INTERPRETER, REDUCER_SANDBOX_PROFILE, registryEntryAt, SEQUENCE_REGISTRY, sequenceProfile, STANDARD_REGISTRY, type RegistryKind, type RegistrySegment } from './program-registry.js'
import { type SequenceChain, isSequencePolicy, SEQUENCE_KINDS, sequenceMembers } from './settled-sequence.js'
import { workerOf, memberFacts, nextMembers, personOf, type MemberRegisters, type Members } from './authority-members.js'
import { DEFAULT_GUEST_LIMITS, deviceSubjectOf, isSetting, kindsOf, principalOfSubject, validSeal, type SettingName } from './authority-values.js'
import { credential, guestName, keyLimit, isWritten, readStatement, writeStatement, type Said } from './authority-relations.js'
import { isLaw, isLawShown, lawCheckersMap, lawCommit, lawId, lemmaProgramId, shownId, verifyLawClaim, verifyLawRefutation, type Law, type LawClaim, type LawPolicy, type ShownRecord } from './laws.js'
import { applySigners, endsAfter, ordersAfter, seedSigners, type GenesisSigners, type SignersAssertion } from './authority-signers.js'
import { isCircle } from '@chronolog/protocol'
import { changeCircle, settleCircles, type CircleAssertion, type Circles } from './circles.js'
import { ageOf, logOf, type AuthorityCheck, type SeatedAssertion, type SeenSeat, type SourceAssertion, type SourceRegister } from './authority-sources.js'
import type { SeatHere, TakenSources } from './source-rules.js'
import { notReleased, releaseNeeds, type FollowedLine, type SaidRelease } from './release-lines.js'
import { firstCohorts, isSeatGroup, liveDevices, numberCohorts, settleSeats, type AudienceQuestion, type AudienceRegister, type CohortRegister, type SeatDigests, type SeatRegister } from './authority-seats.js'
import { keysChanged, LayeredMap, LayeredSet, layersNow, sameLayers } from './layered-map.js'
import { compileAuthorityHook, compileAuthorityHookAsync, hookAcceptsPost, hookAuthorizes, type AuthorityHookKind } from './authority-hooks.js'
import { PinnedWasmRejectedError, type PinnedWasm } from '@chronolog/materializer/pinned-wasm'
import type { SourceRecord } from '@chronolog/state-tree/shown'
import type { DomainPrivacy, LogSettings, ShownWithKeys, TopicSettings, VerifierBinding } from './log-session-types.js'
import { settlementOf, type ResolvedSettlement } from './log-anchors.js'
import { afterPresence, afterStanding, liarsAmong, NO_SEED, type MemberRules, type Presence, type PresentVoters, type Validators } from './member-draw.js'
import { ANSWER_MS, nextCall, VOTING_PERIODS } from './periods.js'
import { decidedCaps, EVERY_ORG, gatedCaps, INVITED, isGatedSubject } from './authority-values.js'
export { AUTHORITY_DOMAIN } from '@chronolog/canonical'
export { DEFAULT_GUEST_LIMITS, MAX_ATTESTED_GROUPS, MAX_BIND_TOPICS, canonicalOrgGroups, deviceSubjectOf, isBindConfig, isKeyringScope, isProposable, isStringRecord, parseBranchPolicy, parseGuestLimits, parseHistoryRetention, parseQuorum, principalOfSubject, validDisplayName, validOrgGroups, validSeal } from './authority-values.js'

/**
 * What a seal can freeze (docs/AUTHORITY_MODEL.md §2.7). `bind` and `release` seal a topic or branch;
 * `settings.<part>` that part of what holds in a domain, also where it came from a topic above; `registry:<name>` a registry entry and
 * `authority_rules` the rule set, both on the resource `authority` (the authority domain they live
 * in); `role` a role definition (the resource is its name); `grants` every grant on a target (the
 * resource is the target); `govern` the whole authority (the resource is `page`). Seals only accumulate: nothing lifts one.
 */
export type SealableAction =
  | 'bind' | 'release' | SettingName | 'authority_rules' | 'role' | 'grants' | 'govern' | `registry:${string}`
/** The target a seal's capability is checked on. */
function sealTarget(action: string, resource: string): string {
  if (action === 'bind' || action === 'settings.order' || action === 'settings.readers') return topicTarget(resource)
  if (action === 'release') return `branch:${resource}`
  if (action === 'grants') return resource
  return PAGE
}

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

/** `BindRegister.beganWith` once a rebind says `initialState` (or nothing of it). */
function beganWith(bound: BindRegister, { initialState }: { readonly initialState?: unknown }): Pick<BindRegister, 'beganWith'> {
  const before = bound.beganWith
  if (initialState === undefined || sameValue(initialState, bound.initialState)) return before === undefined ? {} : { beganWith: before }
  return { beganWith: Object.fromEntries(bound.topics.filter(t => !isTemplate(t)).map(t => [t, before !== undefined && Object.hasOwn(before, t) ? before[t] : bound.initialState])) }
}

const sameNames = (a: readonly string[], b: readonly string[]): boolean => a.length === b.length && a.every((name, i) => name === b[i])

/** Whether two values of a binding are the same (canonical CBOR; absent reads as `null`). */
function sameValue(a: unknown, b: unknown): boolean {
  return bytesToHex(encodeKernelCbor(a ?? null)) === bytesToHex(encodeKernelCbor(b ?? null))
}

/** Whether a binding follows the line that `said` names, and stands where it says. */
const sameLine = (bound: BindRegister, said: { readonly follows?: FollowedLine }): boolean => {
  const { withdrawn: _, ...line } = bound.follows ?? {}
  return sameValue(bound.follows === undefined ? null : line, said.follows)
}

/** A grant a page starts with (`AuthorityGenesis.grants`). */
export interface GenesisGrant {
  readonly subject: string
  readonly role: string
  readonly target: string
}

/** The parts of a log's genesis that its authority rules read. */
export interface AuthorityGenesis {
  readonly logId: string
  readonly creator: PrincipalId
  readonly creatorAccountId?: string
  /** The rule set the log starts under (a CAS ref: `STANDARD_AUTHORITY_RULES_REF`). */
  readonly authorityRules: string
  /** The role set the log starts with (a CAS ref: `STANDARD_ROLES_REF`). */
  readonly roles: string
  /** The interpreter of JavaScript reducers the log starts with (a CAS ref). */
  readonly interpreter: string
  /**
   * What the page grants from its start, besides the creator's `owner` grant on the page (to its
   * account when it has one, else to its key): a signed-in page grants `@signed-in`, an open page
   * `@anyone` (docs/AUTHORITY_MODEL.md §4).
   */
  readonly grants: readonly GenesisGrant[]
  /** Whose keys change who signs for the log. */
  readonly signers: GenesisSigners
  /** What its topics set at the start. Absent: nothing begins a domain. */
  readonly settings?: LogSettings
  readonly trustedIssuers: readonly string[]
  readonly maxAttestationSkewMs: number
}

// ---------------------------------------------------------------------------
// Join attestations: an issuer (an OAuth service, a passkey keyring) signs that a device key acts
// for an account on one log. The device submits it in a fact it signs itself.
// ---------------------------------------------------------------------------

export interface JoinAttestationBody {
  readonly logId: string
  readonly deviceHex: string
  readonly accountId: string
  readonly issuedAtMs: number
  readonly expiresAtMs: number
  /**
   * Organization groups the issuer verified the account belongs to (`github-org:…`, a Google
   * Workspace domain, …): sorted, distinct. Grants to `org:<group>` reach the account's devices.
   */
  readonly groups?: readonly string[]
  /**
   * The invitation the account was let in by, where nothing else lets it in: a join with this attestation counts only in one fact with
   * that invitation's redemption. So whoever was invited to read cannot leave the invitation out and come in as anyone signed in.
   */
  readonly inviteId?: string
  /** The device is no device of the account's: it only works for it, with this and nothing more (docs/AUTHORITY_MODEL.md §2.13). */
  readonly limit?: KeyLimit
}

/** What a key that works for somebody may do, and the page it is for: ordinary grants, of which nothing is added later. */
export interface KeyLimit {
  readonly grants: readonly { readonly role: string; readonly target: string; readonly untilMs?: number }[]
  /** That page's address, for people to read. At most 255 bytes. */
  readonly page?: string
}

/**
 * How much settled history the log's service keeps (`history_retention`). `all`: every fact's body,
 * forever. `auto` (the default, also when the register is absent): the service may drop the bodies
 * of facts a checkpoint covers once they are old and the domain is large, never eagerly: only
 * behind the domain's second-newest checkpoint, older than `minAgeMs`, in a domain past
 * `minEntries`. Family facts (what following forks import) and the authority's history are always
 * kept, and a Paranoid log (every join approved) keeps everything, since its readers replay.
 */
export interface HistoryRetention {
  readonly keep: 'all' | 'auto'
  readonly minAgeMs?: number
  readonly minEntries?: number
}

export const DEFAULT_HISTORY_RETENTION: Required<HistoryRetention> = Object.freeze({
  keep: 'auto',
  minAgeMs: 30 * 86_400_000,
  minEntries: 10_000,
})

/** The retention a log's registers say, with the defaults filled in; `all` on a Paranoid log. */
export function historyRetentionOf(regs: Pick<AuthorityRegisters, 'historyRetention' | 'approvalScope'>): Required<HistoryRetention> {
  if (regs.approvalScope === 'every') return { ...DEFAULT_HISTORY_RETENTION, keep: 'all' }
  return { ...DEFAULT_HISTORY_RETENTION, ...(regs.historyRetention ?? {}) }
}

/**
 * The sealings that the withdrawer knows a private entry by (`sealingDigest`, hex). Votes list its copies, and a device that never gets
 * the entry can't tell by itself whose they are: it would wait for them, and see nothing final.
 */
export interface WithdrawnSealings { readonly factId: string; readonly digests: readonly string[] }

/**
 * The request of a withdrawn entry that counted once (`showRequest`), so that no second try counts: sealed for the domain's group
 * where the domain is private, or anybody could test guesses at its name.
 */
export interface WithdrawnRequest { readonly factId: string; readonly shown: Uint8Array | EntrySealing }

/** A fact as `AuthorityRegisters.withdrawn` and `hidden` name it: a fact is withdrawn or hidden in the domain it is in. */
export function domainFactKey(domain: string, factId: string): string { return `${nameInKey(domain)}/${factId}` }

/** The ids of `domain` that `domainFactKey`s name. */
export function factsNamedIn(named: { keys(): Iterable<string> }, domain: string): ReadonlySet<string> {
  const out = new Set<string>(), from = domainFactKey(domain, '')
  for (const key of named.keys()) if (key.startsWith(from)) out.add(key.slice(from.length))
  return out
}

/** A join attestation as a device carries it to the log (`LogService.issueJoinAttestation`). */
export interface JoinAttestation {
  readonly issuerHex: string
  readonly issuedAtMs: number
  readonly expiresAtMs: number
  readonly signatureHex: string
  readonly groups?: readonly string[]
  /** The invitation it is for (`JoinAttestationBody.inviteId`). */
  readonly inviteId?: string
  /** What the key may do, where it only works for the account (`JoinAttestationBody.limit`). */
  readonly limit?: KeyLimit
}

const JOIN_ATTESTATION_DOMAIN = utf8('chronolog/join-attestation/v6:')

/** What a host signs in a join attestation. */
export function joinAttestationMessage(body: JoinAttestationBody): Uint8Array {
  const encoded = encodeKernelCbor({
    logId: body.logId,
    device: hexToBytes(principalOf(body.deviceHex)),
    account: body.accountId,
    issuedAtMs: body.issuedAtMs,
    expiresAtMs: body.expiresAtMs,
    groups: [...(body.groups ?? [])],
    invite: body.inviteId ?? null,
    limit: body.limit === undefined ? null : keyLimit.write(body.limit),
  })
  const out = new Uint8Array(JOIN_ATTESTATION_DOMAIN.length + encoded.length)
  out.set(JOIN_ATTESTATION_DOMAIN, 0)
  out.set(encoded, JOIN_ATTESTATION_DOMAIN.length)
  return out
}

/**
 * A guest's sign-in credential, carried in each fact it writes as a `credential` evidence part: a
 * join attestation for its key and this log (`LogService.issueJoinAttestation`), which never makes
 * it a member. An attestation for
 * an invitation (`inviteId`) is no credential: it is good for that invitation's redemption only.
 */
export function credentialNote(accountId: string, attestation: JoinAttestation): EntryStatement {
  return { relation: 'credential', value: credential.write({ accountId, ...attestation }) }
}

/**
 * The name a signed-in guest writes under, carried as a `guest_name` note with its
 * credential (`validDisplayName`). Programs see it as `tx.guest.displayName`; a guest without a
 * credential (anyone's write), or one that stays anonymous, carries none.
 */
export function guestNameNote(displayName: string): EntryStatement {
  return { relation: 'guest_name', value: guestName.write({ displayName }) }
}

/** The one note of `entry` with this relation. */
function noteOf({ notes }: Pick<LogEntry, 'notes'>, relation: string): unknown {
  const found = notes.filter(note => note.relation === relation)
  return found.length === 1 ? found[0]!.value : undefined
}

/** The name an entry's guest writes under (`guestNameNote`); null when it carries none, two, or an invalid one. */
const guestNameOf = (entry: Pick<LogEntry, 'notes'>): string | null => guestName.read(noteOf(entry, 'guest_name'))?.displayName ?? null

/** The credential an entry carries (`credentialNote`), unverified; null when it carries none (or two). */
export const credentialOf = (entry: Pick<LogEntry, 'notes'>): ({ readonly accountId: string } & JoinAttestation) | null => credential.read(noteOf(entry, 'credential')) ?? null

/** `genesis` with those who confirm accounts now: whom the log's rules name, or else whom its genesis does. */
export const trusting = <G extends Pick<AuthorityGenesis, 'trustedIssuers'>>(genesis: G, { issuers }: Pick<AuthorityRegistersRecord, 'issuers'>): G => (issuers === null ? genesis : { ...genesis, trustedIssuers: issuers })

/** The whole key of an issuer the log trusts: a statement names it by its id. */
const issuerKey = (genesis: Pick<AuthorityGenesis, 'trustedIssuers'>, issuer: string): string | undefined => genesis.trustedIssuers.find(key => principalOf(key) === principalOf(issuer))

// A guest writes many entries under one credential: its signature is checked once (bounded)
const VERIFIED_CREDENTIALS = new Map<string, boolean>()
function credentialVerifies(genesis: Pick<AuthorityGenesis, 'logId' | 'trustedIssuers'>, authorHex: string, c: { readonly accountId: string } & JoinAttestation): boolean {
  const issuer = issuerKey(genesis, c.issuerHex)
  if (issuer === undefined) return false
  // Keyed by everything the signature covers (and the issuer): a credential is valid only as signed
  const key = bytesToHex(sha256Sync(encodeKernelCbor([genesis.logId, authorHex, c.accountId, c.issuerHex, c.issuedAtMs, c.expiresAtMs, c.groups ?? [], c.signatureHex])))
  let ok = VERIFIED_CREDENTIALS.get(key)
  if (ok === undefined) {
    ok = verifyJoinAttestation(issuer, { logId: genesis.logId, deviceHex: authorHex, accountId: c.accountId, issuedAtMs: c.issuedAtMs, expiresAtMs: c.expiresAtMs, groups: c.groups ?? [] }, c.signatureHex)
    if (VERIFIED_CREDENTIALS.size >= 4096) VERIFIED_CREDENTIALS.delete(VERIFIED_CREDENTIALS.keys().next().value!)
    VERIFIED_CREDENTIALS.set(key, ok)
  }
  return ok
}

/**
 * Whether `fact`'s author may write a command to `topic` as a guest under `regs` (a `write` grant to `@signed-in`, `@anyone` or an org group on the topic),
 * at authority time `timeMs`: the account its credential names, `null` for anyone's write, or
 * `undefined` when it may not. Replicas decide this from the fact itself; the service only checks first.
 */
/** Clock-skew tolerance on guest attestation `issuedAtMs` across stateless edge PoPs (expiry remains strict). */
const GUEST_ATTESTATION_CLOCK_SKEW_MS = 30_000

/** A credential a guest's fact or upload carries, if it verifies at `timeMs` for `authorHex`. */
function guestCredential(
  genesis: Pick<AuthorityGenesis, 'logId' | 'trustedIssuers'>,
  authorHex: string,
  c: ({ readonly accountId: string } & JoinAttestation) | null,
  timeMs: number,
): string | null {
  if (c === null) return null
  if (timeMs + GUEST_ATTESTATION_CLOCK_SKEW_MS < c.issuedAtMs || timeMs > c.expiresAtMs) return null
  return credentialVerifies(genesis, authorHex, c) ? c.accountId : null
}

/** The account that the author of `entry` signed in as with the entry itself, or null. */
export const signedInAs = (genesis: Pick<AuthorityGenesis, 'logId' | 'trustedIssuers'>, entry: GuestEntry, timeMs: number): string | null =>
  guestCredential(genesis, entry.by, credentialOf(entry), timeMs)

/** A guest's sign-in as one of its accepted guest facts carried it (`guestStanding` gave an account). */
export interface SignedInGuest {
  readonly account: string
  readonly issuedAtMs: number
  readonly expiresAtMs: number
}

/**
 * The sign-in `entry` carries, for one whose guest standing named an account (the caller has
 * checked the credential): null when it carries none.
 */
export function signedInGuestOf(entry: Pick<LogEntry, 'notes'>): SignedInGuest | null {
  const c = credentialOf(entry)
  return c === null ? null : { account: c.accountId, issuedAtMs: c.issuedAtMs, expiresAtMs: c.expiresAtMs }
}

/** Of two sign-ins of one signer, the one that lasts longer. */
export function laterSignedInGuest(a: SignedInGuest | null | undefined, b: SignedInGuest): SignedInGuest {
  return a == null || b.expiresAtMs > a.expiresAtMs ? b : a
}

/**
 * Whether a ban holds `signerHex` back: of its key, of the account its device joined under, or of
 * the account the sign-in it holds (`known`) names. It keeps nobody out of a page anyone may write
 * to: whoever is banned comes back with a new key.
 */
export function isBannedSigner(regs: AuthorityRegisters, signerHex: string, known?: SignedInGuest | null): boolean {
  if (regs.banned.size === 0) return false
  const joined = regs.accountOf(signerHex)
  return regs.banned.has(deviceSubjectOf(signerHex)) || (joined !== undefined && regs.banned.has(accountSubject(joined))) ||
    (known != null && regs.banned.has(accountSubject(known.account)))
}

/**
 * Whether a signer that is no reader may use signals as a signed-in guest at `nowMs`: the log opens
 * writes to guests, the signer's accepted guest facts carried a valid sign-in (`known`) whose
 * window holds `nowMs`, and no ban holds it back (`isBannedSigner`). The relay and every device
 * decide this alike; a signer with no such sign-in is refused.
 */
export function signedInGuestMaySignal(
  regs: AuthorityRegisters,
  signerHex: string,
  known: SignedInGuest | null | undefined,
  nowMs: number,
): boolean {
  if (!opensWrites(regs) || known == null) return false
  if (isBannedSigner(regs, signerHex, known)) return false
  return nowMs + GUEST_ATTESTATION_CLOCK_SKEW_MS >= known.issuedAtMs && nowMs <= known.expiresAtMs
}

/**
 * Whether a guest `signerHex` may send signals under `regs`: never where no grant opens writes to
 * keys that have not joined (`opensWrites`), or where a ban holds it back (`isBannedSigner`); then anyone where `@anyone` holds `write`, else a signed-in guest within its
 * sign-in's window (`signedInGuestMaySignal`). The ban comes first: a page anyone may write
 * refuses a banned key's presence, drafts and live input too.
 */
export function guestMaySignal(
  regs: AuthorityRegisters,
  signerHex: string,
  known: SignedInGuest | null | undefined,
  nowMs: number,
): boolean {
  if (!opensWrites(regs)) return false
  if (isBannedSigner(regs, signerHex, known)) return false
  if (opensWrites(regs, ANYONE)) return true
  return signedInGuestMaySignal(regs, signerHex, known, nowMs)
}

/**
 * The authority state as a key that has not joined acts in one fact: signed in as `account` (its
 * credential's) when it carries one.
 */
function guestState(state: AuthorityState, device: string, account: string | null, groups?: readonly string[]): AuthorityState {
  if (account === null) return state
  return {
    ...state,
    accountOf: d => (d === device ? account : state.accountOf(d)),
    // A join says anew which organizations its account is in
    attestedGroupsOf: a => (a === account && groups !== undefined ? groups.map(g => [orgSubject(g), NEVER] as const) : state.attestedGroupsOf(a)),
  }
}

/** Keys that may work for one person at once, jobs of one log at once (each stands in the rows of its audiences), and keys that wait for one person's jobs. */
const MAX_KEYS_FOR_A_PERSON = 64, MAX_JOBS = 128, MAX_ACCEPTED = 20
const acceptedBy = (job: string, person: string): string => `${job}\u0000${person}`

/** Whether the page takes the sign-in service's word for whose device a key is: not where every account waits for approval. */
const trustsSignIn = (regs: Pick<AuthorityRegisters, 'admissionMode' | 'approvalScope'>): boolean =>
  regs.admissionMode !== 'approval' || regs.approvalScope !== 'every'

/**
 * Whether a person whose devices are all removed comes in again by signing in. Where they do not (every
 * account waits, or the page has no sign-in service), a device that came back with a keyring stands above
 * the ones before it (`ReturnRegister.atMs`): nothing else would keep an old one from shutting it out.
 */
const signsInAgain = (genesis: Pick<AuthorityGenesis, 'trustedIssuers'>, regs: Pick<AuthorityRegisters, 'admissionMode' | 'approvalScope' | 'issuers'>): boolean =>
  trusting(genesis, regs).trustedIssuers.length > 0 && trustsSignIn(regs)

/** Whether a join of `device` waits for an admitter's approval, in the state `signedIn` it would have as its account. */
const joinWaits = (regs: AuthorityRegisters, signedIn: AuthorityState, device: string, at: number): boolean =>
  !trustsSignIn(regs) || (regs.admissionMode === 'approval' && !namesAccount(signedIn, device, at))

/**
 * The authority state a key that has not joined acts in, signed in as `account` (null: as none). One whose join
 * would wait for approval has the standing of a guest: nothing of what its account holds, and
 * nothing but `read` of what the whole page gives `@signed-in` or `@anyone`, since those are what
 * its approval lets it have. What is granted to them below the page is open to guests, and what
 * names the key itself is an admitter's own decision.
 */
function visitorState(regs: AuthorityRegisters, state: AuthorityState, device: string, account: string | null, at: number): AuthorityState {
  const signedIn = guestState(state, device, account)
  if (!joinWaits(regs, signedIn, device, at)) return signedIn
  const own = account === null ? undefined : `acct:${account}`
  const held = (subject: string, cap: string, target: string): boolean => target !== PAGE || cap === 'read' || !isUnboundedSubject(subject)
  return {
    ...signedIn,
    directOf: who => (who === own ? [] : signedIn.directOf(who)),
    memberOf: who => (who === own ? [] : signedIn.memberOf(who)),
    subjectCap: (s, cap, target) => (held(s, cap, target) ? signedIn.subjectCap(s, cap, target) : []),
    subjectCapsOn: (s, target) => signedIn.subjectCapsOn(s, target).filter(([cap]) => held(s, cap, target)),
    subjectCapsOf: s => signedIn.subjectCapsOf(s).filter(([cap, target]) => held(s, cap, target)),
    groupsOf: s => (isUnboundedSubject(s) ? [] : signedIn.groupsOf(s)),
  }
}

/** What somebody may do with reducers that aren't the log's own (`AuthorityOracle.introduces`). */
export function introducing(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: string, account: string | null, topic: string, domain: string, at: number): ReturnType<NonNullable<AuthorityOracle['introduces']>> {
  const joined = authorityStateOf(genesis, regs), key = deviceSubjectOf(principalHex), member = isJoined(regs, principalHex)
  const state = member ? joined : visitorState(regs, joined, key, account, at), target = topicTarget(topic)
  const person = member ? actsAs(joined, key) : account === null ? key : accountSubject(account)
  // What a key introduces that works for somebody is theirs
  const boss = member ? joined.worksFor(key) ?? (person === null ? undefined : joined.worksFor(person)) : undefined
  const family = templateOf(topic, domain), known = family === undefined ? undefined : regs.bindingOf(family), bound = known?.domain === domain ? known : undefined
  const owner = boss ? accountSubject(boss) : person ?? key, by = regs.settings.get(topic)?.by
  // The topic that a domain goes by is for whoever began it
  const free = (by === undefined || by === owner) && !VOTES_TOPICS.some(name => name === family) && !regs.isClaimed(topic, domain) && (bound === undefined || (bound.config as { readonly introduce?: unknown } | null | undefined)?.introduce === true)
  return {
    holds: canOn(state, key, 'introduce', target, at), free, binds: canOn(state, key, 'bind', target, at),
    owner, trusted: member && !boss && joined.withheld(key) === null, key,
  }
}

/** What of an entry decides whether somebody who has not joined may write it. */
export type GuestEntry = Pick<LogEntry, 'by' | 'head' | 'notes' | 'family'>

/**
 * How a key that has not joined may write `topic` at authority time `timeMs` (a joined device gets
 * `undefined`: it writes as itself), judged from the grants: by its key, the account its credential
 * signs it in as (`@signed-in`), or `@anyone`. Where its join would wait for approval, it is a
 * guest and no more (`visitorState`).
 * - Where the page is open to it (one of those holds `write` on the page itself: an open page), its
 *   write joins the page: `joins` lists the capabilities its role gives it there, and it writes as
 *   a member under them, with no guest budget.
 * - Where only `write` on the topic is granted (guest writes), it writes as a guest.
 * Returns `{ account, displayName?, joins? }` (`account: null` without a credential) or `undefined`.
 */
export function guestStanding(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  entry: GuestEntry,
  topic: string,
  timeMs: number,
): { readonly account: string | null; readonly displayName?: string; readonly joins?: { readonly caps: readonly string[] } } | undefined {
  // What its family may take over is its members' to write
  if (entry.family !== null || bytesToHex(entry.head.log) !== genesis.logId) return undefined
  const authorHex = entry.by
  // A joined device writes as itself, never as a guest
  if (isJoined(regs, authorHex)) return undefined
  const account = guestCredential(trusting(genesis, regs), authorHex, credentialOf(entry), timeMs)
  const device = deviceSubjectOf(authorHex)
  const state = visitorState(regs, authorityStateOf(genesis, regs), device, account, timeMs)
  if (!canOn(state, device, 'write', `topic:${topic}`, timeMs)) return undefined
  if (canOn(state, device, 'write', PAGE, timeMs)) return { account, joins: { caps: capsOn(state, device, PAGE, timeMs) } }
  if (account === null) return { account: null }
  // A signed-in guest may write under a name it chose (or stay anonymous: none)
  const name = guestNameOf(entry)
  return { account, ...(name !== null ? { displayName: name } : {}) }
}

/**
 * Whether `authorHex`, not joined, may upload public CAS content (`putContent`) at authority time
 * `timeMs`: as `guestStanding`, holding `write` on any target. Returns the verified account (`null`
 * without a credential) or `undefined`.
 */
export function guestContentStanding(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  authorHex: string,
  rawCredential: unknown,
  timeMs: number,
): { readonly account: string | null } | undefined {
  const c = isWritten(credential, rawCredential) ? rawCredential : null
  const account = guestCredential(trusting(genesis, regs), authorHex, c, timeMs)
  const device = deviceSubjectOf(authorHex)
  const state = visitorState(regs, authorityStateOf(genesis, regs), device, account, timeMs)
  return holdsAnywhere(state, device, 'write', timeMs) ? { account } : undefined
}

const INVITE_REDEEM_DOMAIN = new TextEncoder().encode('chronolog/invite-redeem/v1\0')

/** What an invite key signs to admit one device: the log, the invite and the device. */
function inviteRedeemMessage(body: { readonly logId: string; readonly inviteId: string; readonly deviceHex: string }): Uint8Array {
  const encoded = encodeKernelCbor({ logId: body.logId, invite: body.inviteId, device: hexToBytes(principalOf(body.deviceHex)) })
  const out = new Uint8Array(INVITE_REDEEM_DOMAIN.length + encoded.length)
  out.set(INVITE_REDEEM_DOMAIN, 0)
  out.set(encoded, INVITE_REDEEM_DOMAIN.length)
  return out
}

/** An invite's id: the sha256 of its public key. */
export function inviteIdOf(invitePublicKeyHex: string): string {
  return bytesToHex(sha256Sync(hexToBytes(invitePublicKeyHex)))
}

/** The holder of an invite's secret seed signs a device into the log. */
export function signInviteRedeem(inviteSeed: Uint8Array, body: { readonly logId: string; readonly inviteId: string; readonly deviceHex: string }): string {
  return bytesToHex(signMLDSA65Sync(inviteSeed, inviteRedeemMessage(body)))
}

/** Issuer side: sign a join attestation. Returns the signature as hex. */
export function signJoinAttestation(issuerSigningSeed: Uint8Array, body: JoinAttestationBody): string {
  return bytesToHex(signMLDSA65Sync(issuerSigningSeed, joinAttestationMessage(body)))
}

function verifyJoinAttestation(issuerHex: string, body: JoinAttestationBody, signatureHex: string): boolean {
  try {
    return verifyMLDSA65Sync(hexToBytes(issuerHex), joinAttestationMessage(body), hexToBytes(signatureHex))
  } catch (error) {
    throwHostFault(error)
    return false
  }
}

// ---------------------------------------------------------------------------
// Authority assertions
// ---------------------------------------------------------------------------

export type AuthorityAssertion =
  /**
   * Make a device key known to the page (needs `admit` on the page), optionally bound to the account
   * it acts for. Binding it to an account the page names in a grant, other than the one its attested
   * join request verified, or bringing back a removed device, needs dominance over that account or
   * device (docs/AUTHORITY_MODEL.md §2.5). What the device may do comes from grants (`grant`).
   * A keyring (a key derived from a secret a person keeps: a passkey's, a recovery code) is admitted
   * with the scope it serves (`keyringScope`: `recovery`, say) instead of an account: a label only,
   * through which it holds nothing. A key never has both, and keeps its scope until removed.
   */
  | {
    readonly relation: 'admit'; readonly principalHex: string; readonly accountId?: string; readonly keyringScope?: string
    /** The service never had this keyring's secret. Left out, it has, and then the keyring is no proof of its owner's (§2.11). */
    readonly hostHeld?: false
    /** Another key of this device, by which a service knows it that is not to know the page's people. No rule reads it. */
    readonly hostKeyHex?: string
    /**
     * The key works for this person's account and is no device of theirs (§2.13). Their devices let it in, or whoever may let in the
     * person. What it may do is granted in the same fact, and nothing is added later. `page`: the address of the page that it is for.
     */
    readonly worksFor?: string
    readonly page?: string
  }
  /**
   * Who answers for a job from now on (§2.13), or nobody. The job is an account of its own, which this makes if it is new. Needs `admit`. Its key ends
   * with this, and it rests until that person's `accept`; where that came before, there is no rest.
   */
  | { readonly relation: 'responsible'; readonly job: string; readonly person?: string }
  /** The person who answers for a job gives it its one key, which signs along (`acceptMessage`). Before `responsible` it waits for that. */
  | { readonly relation: 'accept'; readonly job: string; readonly keyHex: string; readonly signatureHex: string }
  /** Remove a device (itself, or with `admit` on the page and dominance over everything it holds). */
  | { readonly relation: 'revoke_device'; readonly principalHex: string }
  /**
   * Take a keyring back: its person does (`KeyringOwner`, from a device the page approved for their
   * account), or a holder of `govern`; one that may let nobody in, whoever may remove a key. With it goes every device and keyring it let in, however
   * indirectly, that `keeps` (principal ids, sorted, distinct) does not name: whoever takes it back names
   * those they know of, so an approval it signed earlier and that shows up only now lets nobody in.
   */
  | { readonly relation: 'revoke_keyring'; readonly principalHex: string; readonly keeps: readonly string[] }
  /**
   * Grant `role` on `target` to `subject` until `untilMs` (authority time; none: no expiry). There is
   * one grant per (subject, role, target): granting again replaces its expiry. Needs `admit` on the
   * target and every capability of the role there (`checkGrant`); refused once `grants` on the target
   * is sealed.
   */
  | { readonly relation: 'grant'; readonly subject: string; readonly role: string; readonly target: string; readonly untilMs?: number }
  /** Take a grant away (as granting it needs; refused once `grants` on the target is sealed). */
  | { readonly relation: 'revoke_grant'; readonly subject: string; readonly role: string; readonly target: string }
  /**
   * Define or change a role (needs `govern`; refused once `role` on its name is sealed), or remove it
   * (`caps: null`; refused while a grant names it).
   */
  | { readonly relation: 'role'; readonly name: string; readonly label: string; readonly caps: readonly string[] | null }
  /**
   * Declare a program capability `<ns>.<name>` (needs `govern`), adding it to `defaultRoles` as
   * ordinary role data.
   */
  | { readonly relation: 'capability'; readonly name: string; readonly label: string; readonly description?: string; readonly defaultRoles?: readonly string[] }
  /**
   * Add `member` (a device, account, group or organization group) to group `group` until `untilMs`,
   * or take it out (`remove`). Needs `admit` on the page and dominance over everything the group holds.
   * Groups nest at most `MAX_GROUP_DEPTH` deep and never in a cycle.
   */
  | { readonly relation: 'group_member'; readonly group: string; readonly member: string; readonly untilMs?: number; readonly remove?: boolean }
  /**
   * Cut inheritance below `target` (`inherit: false`) or restore it (needs `govern`): below a cut,
   * grants above give non-read capabilities only to holders of `govern` on the page.
   */
  | { readonly relation: 'target_policy'; readonly target: string; readonly inherit: boolean }
  /** Self-admission by the signing device, carrying an issuer's join attestation. */
  | {
      readonly relation: 'join'
      readonly accountId: string
      readonly issuerHex: string
      readonly issuedAtMs: number
      readonly expiresAtMs: number
      readonly signatureHex: string
      /** The invitation the attestation is for: its redemption follows in the same fact (`JoinAttestationBody.inviteId`). */
      readonly inviteId?: string
      /** The organization groups the attestation names (sorted, distinct). */
      readonly groups?: readonly string[]
      /** The device joins to work for the account, with this and nothing more (`JoinAttestationBody.limit`). */
      readonly limit?: KeyLimit
    }
  /**
   * Join by the signing device without an attestation, so it receives keys (its wrap key may follow
   * in the same fact): it holds what the page grants `@anyone`, and is refused when that is nothing.
   * A page that requires approval keeps it as a join request.
   */
  | { readonly relation: 'open_join' }
  /**
   * What changes only with an approval, given in a window that no page can reach (docs/APPROVALS.md). Setting it first takes a
   * device of the owner, or `govern` where a group has the log, and somebody who can approve (`approversOf`); changing or ending it is itself approved.
   */
  | { readonly relation: 'approval'; readonly approval: ApprovalRule | null }
  | { readonly relation: 'history_retention'; readonly retention: HistoryRetention | null }
  /** Which hosts keep the log, in order of preference (needs `govern`; null: only the one it was opened at). */
  /**
   * Who confirms from now on which person a device belongs to (needs `govern`; with a quorum only a proposal does it): whole keys, in place of all there
   * were (the genesis's `trustedIssuers` at first). One that is taken off confirms nobody new, and what waits on its word goes. Whom it confirmed before
   * stays, unless `outFromMs` says otherwise: then those devices are out that rest on its word alone and whose person was not here before that time. A person
   * among them comes in again by the word of another. A step of the log's signers takes one off at once (`SignerChange.distrust`).
   */
  | { readonly relation: 'issuers'; readonly issuers: readonly string[]; readonly outFromMs?: number }
  | { readonly relation: 'hosts'; readonly hosts: readonly LogHost[] | null }
  /**
   * Stop a key (`pid:<key id>`) or an account (`acct:<id>`) from acting on the page at all (needs `moderate` on the
   * page and dominance over what the subject holds), or lift the ban (`banned: false`).
   */
  | { readonly relation: 'ban'; readonly subject: string; readonly banned: boolean }
  /**
   * Take a person off the page (needs `admit` and dominance over the account and each of its devices, or it
   * is the author's own): all their devices and keyrings, what they were granted, and their groups. No
   * sign-in, list or older invitation brings them back: only a new grant to the account, or an invitation made since.
   * `revoke_device` takes one device and leaves the person what they have.
   */
  | { readonly relation: 'remove_person'; readonly accountId?: string; /** Or somebody who is in by a seat in a source, with whatever keys they came by. */ readonly seat?: readonly [source: string, seat: number] }
  /**
   * Ask who has all of `capabilities` on `target`, under a name (needs `govern`), so that members can show it
   * to others with a short proof (docs/AUTHORITY_MODEL.md §2.10). Each role asks for itself on the page, by its own name. `null` takes the question back.
   */
  | { readonly relation: 'audience'; readonly name: string; readonly question: AudienceQuestion | null }
  /**
   * Go by another log under this name, or no longer (needs `govern`): whoever is in one of its audiences is in the group `from:<name>/<audience>` here
   * (docs/SHOWN.md §1). A name that is pointed at another log starts with nobody in it.
   */
  | SourceAssertion
  /** Somebody shows that they are in an audience of a source. An unknown device comes in by its own; for one that is here, any reader or the host may show it. */
  | SeatedAssertion
  /**
   * Ask for another list of signers after `step`, and say yes or no to what somebody asked: the owner's passkey and recovery
   * code and the standing devices do, whether they are members or not. The service that counts the days says from when to when.
   */
  | SignersAssertion
  /** Write the seats of these people anew (none named: one's own), where some of their cohorts have ended. Any member may. */
  | { readonly relation: 'refresh'; readonly people: readonly string[] }
  /**
   * Digests of the secrets that the devices of the author's person hold (`memberChanging`, `memberLasting`). The one that stays
   * comes with a seat's first and with no later one. A join names both, and they count only where the seat has none.
   */
  /** The author's device would validate from the period `from` on (member-draw.ts): the number its chain begins with. */
  | { readonly relation: 'stands'; readonly from: number; readonly number: string }
  /** Who was there at the call for the period from `from` on, and so votes in it. Only who votes now says it. */
  | ({ readonly relation: 'present' } & Presence)
  | { readonly relation: 'seat_secret'; readonly changingHex: string; readonly lastingHex: string | null }
  /**
   * Give a person (`acct:<id>`, or a key without an account) a seat as if they were new here, because they lost the secret that
   * stays. The old one is emptied. Whoever may let them in does it, and never they themselves: it makes one person more.
   */
  | { readonly relation: 'new_seat'; readonly person: string }
  /**
   * Withdraw facts of a domain without an order of its own (needs `moderate`): replicas fold them as
   * if never sent, the service stops serving and keeping them, and they are never sequenced again.
   * State they changed already is restored by an administrator's checkpoint that leaves them out
   * (`rebase`). Refused in a domain that is, or was, on the `settled-sequence` lane: nobody takes a
   * final write back out of an order others built on (`hide` takes its content away).
   */
  | { readonly relation: 'withdraw'; readonly domain: string; readonly factIds: readonly string[]; readonly sealings?: readonly WithdrawnSealings[]; readonly requests?: readonly WithdrawnRequest[] }
  /**
   * Hide the content of facts of a domain on the `settled-sequence` lane (needs `moderate`): their
   * ids, their places and what they did to the state stay, and their bodies go: the service hands out
   * none once the batch at `height` settled them (0: settled before the domain had an order), and a
   * device that lacks one goes on from a checkpoint past it. In a private domain `factIds` names the
   * sealed entries too, which is all the service knows them by.
   */
  | { readonly relation: 'hide'; readonly domain: string; readonly height: number; readonly factIds: readonly string[] }
  /**
   * An invitation (as granting `role` on the page needs): whoever holds the secret seed of
   * `publicKeyHex` admits up to `maxUses` devices with `role` until `expiresAtMs` (authority time).
   * `accountDigest` (sha256 hex of an account id, `inviteAccountDigest`) binds it to whoever signs in
   * as that account.
   */
  | { readonly relation: 'invite'; readonly publicKeyHex: string; readonly role: string; readonly maxUses: number; readonly expiresAtMs: number; readonly accountDigest?: string }
  /** Withdraw an invitation (as revoking its role on the page needs). */
  | { readonly relation: 'revoke_invite'; readonly inviteId: string }
  /** Join with an invitation: the invite key's signature over this log, the invite and the signing device. */
  | { readonly relation: 'redeem'; readonly inviteId: string; readonly signatureHex: string }
  /**
   * Start an epoch of key group `group` (needs `courier` on `keys:<group>`, and `read` there). `epoch` is the commitment to its
   * key, and its name. Which one is the newest, the order of the entries says, so that two devices that start one at once start two,
   * and what is sealed under either can be read. Writes under earlier epochs stop. `left`: who had left the group, as far as its author
   * knew (`GroupEpochRegister.left`; none: nobody). If that isn't how it was, the key may be somebody's who had left, and the group
   * needs another one. `pending`: who gets the key though their admission isn't final yet, by the ids of their keys (none: left out). If one of them
   * turns out not to have been let in, the group needs another one too. `number`: which one it is, for the first one of a copy, which goes on with its parent's. `pseudonyms` are the sorted hashes of the epoch's hidden-sender keys, one per
   * member (plus spares): the service counts each one's writes without learning whose it is.
   */
  | {
      readonly relation: 'group_epoch'
      readonly group: string
      readonly epoch: string
      readonly pseudonyms: readonly string[]
      readonly left?: string
      readonly pending?: readonly string[]
      readonly number?: number
    }
  | CircleAssertion
  /**
   * List more pseudonyms for a started epoch (needs `courier` on `keys:<group>`), for members added mid-epoch. The
   * service sees which admission they arrive with; hand out spares listed at the epoch's start instead
   * when that link matters.
   */
  | { readonly relation: 'group_pseudonyms'; readonly group: string; readonly epoch: string; readonly pseudonyms: readonly string[] }
  /**
   * Bind `topics`, which are all in one domain, to a pinned program (needs `bind` on each; refused once `bind` on one is sealed). A name like `account/*` binds every topic a command makes there, so none of those can be
   * bound by itself any more (`AUTHORITY_BIND_EXISTS`). What is bound together changes together: a
   * program over several topics needs that. `module` is a content address (`cas:sha256-<hex>`) resolved against `imports`;
   * `initialState` is the topic's state before its first command. `bind` only creates a topic: on a
   * bound topic it is accepted and changes nothing when it names the same program (`programHash`)
   * and initial state, and is refused otherwise (`AUTHORITY_BIND_EXISTS`); `rebind` changes a
   * bound topic's program.
   */
  | {
      readonly relation: 'bind'
      /** What it binds (`BindRegister.topics`). */
      readonly topics: readonly string[]
      readonly module: string
      readonly exportName: string
      readonly imports: Readonly<Record<string, string>>
      readonly builtins: Readonly<Record<string, string>>
      readonly initialState: unknown
      /** The program's `ctx.config` (`isBindConfig`); part of its program hash. */
      readonly config?: unknown
      /**
       * The 'interpreter' registry name the program runs under, listed by the domain (default
       * `DEFAULT_INTERPRETER`; a decoded fact always names it). Its ref at the fact's position is part
       * of the program hash.
       */
      readonly interpreter?: string
      /** The release line it follows from now on (`FollowedLine`). */
      readonly follows?: Omit<FollowedLine, 'withdrawn'>
      /** Laws that the bound program must be shown to keep (`AuthorityRegisters.shown`). */
      readonly laws?: readonly string[]
    }
  /**
   * Rebind bound `topics` to another pinned program (needs `bind` on each; refused once `bind` on one is
   * sealed, `AUTHORITY_SEALED`). It names all that is bound together, and may add names that are not
   * bound yet. A topic keeps its domain, its `initialState` and its
   * state, and runs the new program from this fact's authority position on. `from` is the binding the
   * author saw: its program hash (`bindingProgramHash`) and `revision`. A rebind to the program the
   * topic already runs is accepted and changes nothing (a repeat, or the twin of a raced rebind);
   * otherwise the binding must still be exactly `from`, program and revision
   * (`AUTHORITY_REBIND_STALE`), so concurrent rebinds never flip a topic back and forth, not even
   * through A→B→A. An accepted change increments the revision. An unbound topic is refused
   * (`AUTHORITY_REBIND_UNBOUND`): `bind` creates topics.
   * `initialState`, when given, replaces the binding's recorded initial state; the topic's live state
   * is kept all the same (a rebind never re-seeds a topic). A rebind is a no-op only when the program
   * and the given initial state are both the current ones.
   *
   * What it says about the release line (`follows`) counts as all else it says: without it the binding
   * follows none any more. With `release` it puts in what that line has out, or says that the line took
   * back what runs here. Then it takes no `bind`, only `write` on the topics, but the entry shows the
   * release's row, and nothing changes but the program (`AUTHORITY_RELEASE`; release-lines.ts).
   */
  | {
      readonly relation: 'rebind'
      /** All that is bound together, and what comes to it. */
      readonly topics: readonly string[]
      readonly module: string
      readonly exportName: string
      readonly imports: Readonly<Record<string, string>>
      readonly builtins: Readonly<Record<string, string>>
      readonly config?: unknown
      readonly initialState?: unknown
      /** As `bind`'s: the interpreter name, default `DEFAULT_INTERPRETER`, always named once decoded. */
      readonly interpreter?: string
      readonly from: { readonly programHash: string; readonly revision: number }
      readonly follows?: Omit<FollowedLine, 'withdrawn'>
      readonly release?: SaidRelease
      /** Laws that the bound program must be shown to keep (`AuthorityRegisters.shown`). */
      readonly laws?: readonly string[]
    }
  /**
   * Seal a capability on a resource for good (needs `seal` on its target, and dominance over the role
   * or grants it freezes): `bind` on a topic freezes its program, so no later `bind` or `rebind` of
   * it is accepted. Seals are never lifted (`SealableAction`).
   */
  | { readonly relation: 'seal'; readonly action: SealableAction; readonly resource: string }
  /**
   * Publish the signing device's own ML-KEM-768 wrap public key (needs `read`): members seal group
   * epoch keys to it. A later one replaces it.
   */
  | { readonly relation: 'wrap_key'; readonly wrapKeyHex: string }
  /**
   * A member's ML-KEM-768 public key as its admitter knows it (needs `admit`), for a member that is
   * not online to publish its own: a keyring whose secret is kept elsewhere. Members then seal it
   * keys at once. A wrap key the member published itself is never replaced.
   */
  | { readonly relation: 'member_wrap_key'; readonly principalHex: string; readonly wrapKeyHex: string }
  /**
   * Publish a release on a branch (needs `bind`: it deploys code): the `chronolog-tree/v1` root of
   * its files, its HTML entry, and each file's content hash, size and media type. It replaces the
   * branch's release; a later one replaces it. `replaces` (`releaseDigest`): only the release its author saw, or it is refused.
   */
  | { readonly relation: 'release'; readonly branch: string; readonly treeRoot: string; readonly entry: string; readonly files: Readonly<Record<string, ReleaseFile>>; readonly replaces?: string }
  /** Withdraw a branch's release (needs `bind`). */
  | { readonly relation: 'unrelease'; readonly branch: string }
  /**
   * Route a participant key to a branch (needs `govern`): `acct:<id>`, `pid:<key id>`, `invite:<id>`,
   * `link:<id>`, or `default` for everyone else. `branch` null removes the route.
   */
  | { readonly relation: 'route'; readonly key: string; readonly branch: string | null }
  /**
   * How signed-in devices join: `attested` admits a device on its host attestation; `approval`
   * turns each attested device of an account the page names in no grant into a join request an
   * admitter approves or declines. Requiring approval needs `admit`; lifting it needs `govern` on a
   * person's device (not an agent or hosted account).
   */
  | { readonly relation: 'admission_mode'; readonly mode: AdmissionMode }
  /** Whom approval holds back (`every` tightens: `admit`; `unnamed` widens: `govern`). */
  | { readonly relation: 'approval_scope'; readonly scope: ApprovalScope }
  /** Decline a device's join request (needs `admit` on the page). */
  | { readonly relation: 'decline_join'; readonly principalHex: string }
  /**
   * Let a device's join request in (needs `admit` on the page). A signed-in device becomes a joined
   * device of its attested account (with the organization groups its attestation named), holding
   * what grants to it, its account and its groups give, now and later. `role` (else the request's
   * invite role, else the page's `default_role`) is granted to the device on the page as `grant`
   * would, with the same dominance check; none: nothing beyond what the page already grants.
   */
  | { readonly relation: 'approve_join'; readonly principalHex: string; readonly role?: string }
  /** The role an approval grants when it names none (needs `govern`; null: none). */
  | { readonly relation: 'default_role'; readonly role: string | null }
  /**
   * Who may read a published branch (needs `admin`), as a page host serves it: everyone, signed-in
   * members, or the readers it names (accounts, device keys, links and invites); `hidden` answers
   * others as if the branch did not exist. `null` removes the policy (everyone reads the branch).
   * The host enforces it (a service-enforced read rule); a branch's data is the log's either way.
   */
  | { readonly relation: 'branch_policy'; readonly branch: string; readonly policy: BranchPolicy | null }
  /**
   * Put the page's governance under a quorum, change it, or (`null`) let holders act alone again
   * (needs `govern`; while a quorum gates `govern`, only a proposal changes it). A quorum the log's
   * current approvers cannot reach is refused (`AUTHORITY_QUORUM_LOCKOUT`).
   */
  | { readonly relation: 'quorum'; readonly quorum: QuorumConfig | null }
  /**
   * Propose governance assertions (an approver, while a quorum is set). The proposal's id is
   * `proposalIdOf(logId, nonce, assertions)`; its maker says yes to it. It lapses at `expiresAtMs`
   * (authority time, at most `MAX_PROPOSAL_TTL_MS` ahead). `fallback`: one of the people that stand
   * by proposes to decide in place of approvers who can't any more (`QuorumConfig.fallback`).
   */
  | { readonly relation: 'propose'; readonly nonce: string; readonly expiresAtMs: number; readonly assertions: readonly AuthorityAssertion[]; readonly fallback?: true }
  /** An approver's word on a proposal, where the authority itself is the place of the voices. A person's last one counts. */
  | { readonly relation: 'voice'; readonly proposalId: string; readonly says: Says }
  /** Go on with a proposal whose voting time or notice is over (any member). */
  | { readonly relation: 'carry_out'; readonly proposalId: string }
  /** What came of the voices in their own domain: the entry shows the row under that domain's signed root (any member; `authority-decides.ts`). */
  | { readonly relation: 'outcome'; readonly proposalId: string }
  /** Withdraw a proposal: a device of its maker's account while voices come in, and at any time until it is carried out another proposal that passed. */
  | { readonly relation: 'withdraw_proposal'; readonly proposalId: string }
  /**
   * Name the page's recovery guardians for the setter's own identity, replace them, or (`null`) clear
   * them (needs `admit` on the page). A recovered device joins the setter's account and holds what its
   * grants give; a setter without an account has its key's grants moved to the recovered device. See
   * `LogGuardiansConfig`. The previous recovery keyring is
   * removed in the same fact, its pending requests with it.
   */
  | { readonly relation: 'guardians'; readonly guardians: LogGuardiansConfig | null }
  /**
   * Ask the guardians to recover the identity they guard onto the signing device (any device the
   * log has not removed, member or not). `wrapKeyHex` is the device's ML-KEM-768 public key: the
   * guardians reseal their shares to it. When the guardians name an account, only a device signed
   * in as it asks: one the log already knows as that account (an attested join or join request), or
   * one carrying a trusted issuer's fresh `attestation` of that account for itself. A pending
   * request keeps its time and its shares (retry-safe), and with other `commitments` its numbers begin anew; a full queue refuses new ones
   * (`AUTHORITY_RECOVERY_REQUESTS_FULL`) and never drops a request that holds a share.
   */
  | { readonly relation: 'recovery_request'; readonly wrapKeyHex: string; readonly commitments: readonly string[]; readonly label?: string; readonly attestation?: JoinAttestation }
  /**
   * A value for the number that a guardian and a requesting device show and people compare: the guardian answers the
   * device's commitment to it, and only then the device opens. The author is one of the two, and says its value once.
   */
  | { readonly relation: 'recovery_number'; readonly deviceHex: string; readonly guardianHex: string; readonly valueHex: string }
  /**
   * A guardian's share for a pending request (a listed guardian only, member or not, once the
   * guardians' `delayMs` has passed since the request settled): its share resealed to the
   * requesting device. A later one from the same guardian replaces it.
   */
  | { readonly relation: 'recovery_share'; readonly principalHex: string; readonly sealedShare: SealedRecoveryShare }
  /** Cancel a pending recovery request (an admitter, a device of the recovered account, or the requesting device). */
  | { readonly relation: 'cancel_recovery'; readonly principalHex: string }
  /**
   * Complete a recovery (signed by the recovery keyring, which only a holder of the reconstructed
   * secret can sign as): the requesting device joins the guarded account (or takes the guarded key's
   * grants) with its wrap key, once the request holds shares of at least the
   * threshold of listed guardians and its delay has passed. The request is used up.
   */
  | { readonly relation: 'recover'; readonly principalHex: string }
  /**
   * A member names itself (`validDisplayName`; `null` clears it): for its account when it has one
   * (every device of the account shows it), else for its key. Only ever for itself. A join fact may
   * end with it (after its `wrap_key`): the name the device's person confirmed rides with the join,
   * taken once the join admits the device, or kept with its join request until an admitter lets it in.
   */
  | { readonly relation: 'display_name'; readonly displayName: string | null }
  /**
   * What a topic that begins a domain sets from now on (`TopicSettings`; needs `govern`, and that no seal holds what changes, there or in a domain
   * below that follows it). A name without settings begins a domain with them, or, as `game/*`, says what each domain that begins right below goes on
   * from; that one then needs no more than `{ topic }` by whoever may introduce it. What isn't named stays. Null: what stands above counts again. Limits and `allows` only get tighter on the way down
   * (`SETTINGS_WIDER`), and every name that is allowed is in the registry, the verifier in force among them. The rules (`authority`) have an `order`
   * and nothing else. Who orders changes only by a step of the log's signers (`orders` of a `SignerChange`), and so does whether anybody does
   * (`SIGNERS_BY_STEP`).
   */
  | {
      readonly relation: 'settings'
      readonly topic: string
      readonly order?: VerifierBinding
      readonly readers?: DomainPrivacy['content']
      readonly authorTime?: DomainPrivacy['authorTime']
      readonly limits?: { readonly fuel?: number | null; readonly guests?: Partial<GuestLimits> | null }
      readonly allows?: readonly string[]
      readonly rulesMs?: number | null
    }
  /**
   * Name a program in one of the log's registries (needs `govern`; refused once `registry:<name>` is
   * sealed on `authority`). A rule set or hook carries its body inline (`PROGRAM_BODY_NOT_INLINE`).
   */
  | {
      readonly relation: 'registry_entry'
      readonly registry: RegistryKind
      readonly name: string
      readonly ref: string
      readonly profile: string
      readonly body?: Uint8Array
    }
  /**
   * Bind the authority rule set and its hooks (needs `govern`; refused once `authority_rules` is
   * sealed on `authority`). A non-standard rule set carries its source inline, hooks their wasm.
   */
  | {
      readonly relation: 'authority_rules'
      readonly rules: string
      readonly source?: string
      readonly hooks?: { readonly authorize?: AuthorityHookBody; readonly post?: AuthorityHookBody }
    }
  /** Set or clear enrolled law checkers and liar bound L (needs `govern`). */
  | { readonly relation: 'law_policy'; readonly policy: LawPolicy | null }
  /** Phase-1 anti-copying commitment by an enrolled checker for `(program, law)`. */
  | { readonly relation: 'law_commit'; readonly program: string; readonly law: string; readonly commitment: string }
  /** Let `(program, law)` in by verified proof, L+1 enrolled checker claims, or a proved lemma. */
  | {
      readonly relation: 'law_show'
      readonly program: string
      readonly law: string
      readonly by: 'proof' | 'claims' | 'lemma'
      readonly from?: string
      readonly output?: string
      readonly marks?: string
      readonly claims?: readonly LawClaim[]
      readonly lawSpec?: Law
      /** With a proof of a program that a topic is bound to: the content that holds what `program` is the hash of (`programBytes`). */
      readonly bound?: string
    }
  /** Permanently convict a false `shown` record for `(program, law)` by L+1 enrolled checkers. */
  | {
      readonly relation: 'law_convict'
      readonly program: string
      readonly law: string
      readonly proof: string
      readonly reason: string
      readonly refuters: readonly PrincipalId[]
      readonly signatures: readonly string[]
    }

/** The log's program registries (docs/SOVEREIGN_DOMAINS.md §4; standard entries in program-registry.ts). */
export type { RegistryKind, RegistrySegment }
/** A hook's program, inline in its `authority_rules` fact. */
export interface AuthorityHookBody { readonly ref: string; readonly wasm: Uint8Array }

/** A domain's finality binding from `from` on (`settings`, or a step), and the log's last step at that position. */
export interface FinalitySegment {
  readonly from: number
  readonly verifier: VerifierBinding
  readonly step: StepName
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
/** The authority rule set (and its hooks) from `from` on (`authority_rules`). */
export interface AuthorityRulesSegment {
  readonly from: number
  readonly rules: string
  /** The rule set's source, for one that is not standard (the fold evaluates only what it holds). */
  readonly source?: string
  /**
   * Its pinned hooks, bodies included: every replica, and a service restored from its register
   * rows, runs them from the registers alone, never waiting for a body.
   */
  readonly hooks?: { readonly authorize?: AuthorityHookBody; readonly post?: AuthorityHookBody }
}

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
/** The registry entry `name` has at `position` (the genesis seeds the standard entries). */
export function registryAt(regs: Pick<AuthorityRegistersRecord, 'registry'>, name: string, position: number): Omit<RegistrySegment, 'from'> | undefined {
  return registryEntryAt(regs.registry, name, position)
}

/** Where a member's display name is kept: its account's, else its key's (`AuthorityRegisters.displayNames`). */
export const displayNameKey = (principalHex: string, accountId: string | undefined): string =>
  accountId !== undefined ? accountSubject(accountId) : deviceSubjectOf(principalHex)

/**
 * Governance by several (`quorum`), off by default: then a holder of a capability acts alone, as ever.
 *
 * While a quorum is set, an assertion whose required capability is in `gated` (by default `govern`)
 * is a proposal's to make, never one device's. `approvers` names who decides: a subject or a list of them (accounts,
 * devices, groups: their members, devices and themselves), `holders:<cap>` (whoever holds that
 * capability on the page), or `signers`: in a log of a group (`Signers.need`) the devices that make its steps, and
 * as many of them as a step takes. Then there is one list of who governs, and only a step changes it.
 *
 * An approver proposes the assertions (`propose`), and approvers give their voices (`voice`), one for each account, whichever
 * of its devices speaks (a device without an account counts as itself). How many it takes, of whom and by when say `need`,
 * `of`, `least`, `voteMs` and `kinds`: the standard rule (`decide` in `@chronolog/authority`) counts by them. Once it says that the
 * proposal has passed, the assertions apply atomically in that fact, each checked as if every gated
 * capability were held: the approvers together act as one holder. Dominance and the runtime's
 * structural checks still apply. A fact that would leave too few approvers for any decision is refused (`AUTHORITY_QUORUM_LOCKOUT`).
 *
 * With `noticeMs`, `votes` or `fallback`, or a rule that is more than a number, `authority-decides.ts` has the rest.
 *
 * `gated` may also name whom nobody lists: `@anyone`, `@signed-in`, an organization (`org:<kind>:<id>`), all of them
 * (`org:*`), and `@invite`, whoever redeems an invitation. Then no fact but a proposal's gives them more than they hold
 * (`widened`), in whatever way: a grant, a role, a group put into another, inheritance let through. Taking something away is
 * never the quorum's. While there is a quorum, only a proposal changes it, the authority's rules, and the rule by which signers make their steps.
 *
 * Making a device an approver is governance too. An ordinary fact (one that applies no proposal) is
 * refused (`AUTHORITY_QUORUM_REQUIRED`) if a device becomes an approver, or counts for another
 * account, unless it counts for the account the sign-in service attested for that very device (not
 * on a page that holds every account back: there the approval is a proposal's), or
 * another log's rows that the fact shows made it one (that log's decision, which the gated `source`
 * consented to). So is one that makes an account an approver, but for whoever signs in for the first time.
 *
 * Residual trust: the quorum counts accounts as the sign-in service attests them. A host attesting
 * a device for an approver account casts that account's vote (one person's devices still count
 * once). A page that trusts no host for its votes holds every account back (`approval_scope`), or
 * names a group of device keys as approvers.
 */
export interface QuorumConfig extends Partial<DecidingRules> {
  /** Capabilities whose exercise needs a proposal, and subjects who get more only by one (`isGatedSubject`); sorted, distinct. */
  readonly gated: readonly string[]
  /** A subject, a list of them, `holders:<cap>`, or `signers`. */
  readonly approvers: string | readonly string[]
  /**
   * Whoever decides sees a change of the log's rules this long before it holds (docs/AUTHORITY_MODEL.md §2.9). Until somebody carries it
   * out, a proposal that passed can withdraw it.
   */
  readonly noticeMs?: number
  /**
   * The domain where the voices stand, for more people than `MAX_VOICES`: they are entries there, and the program bound to `decision/*` counts
   * them. Nothing said: they stand in the authority, and the standard rule counts them by the fields above.
   */
  readonly votes?: string
  /**
   * Accounts that stand by for when the approvers can't decide any more. More than two thirds of them can do one thing: put the standard rule
   * with themselves as the approvers in the place of this one. That waits for the notice and 30 days more, and until then the approvers can withdraw it.
   */
  readonly fallback?: readonly string[]
  /** The rule by which signers make their steps, if it is to be another than now: a step changes these three to this and to nothing else. */
  readonly signers?: Pick<Signers, 'need' | 'by' | 'waitMs'>
}
/** Whether it takes more than the voices of so many: then `authority-decides.ts` is needed, and is loaded with the first entry that says so. */
export const decidesMore = (q: QuorumConfig | null): boolean =>
  q !== null && (q.noticeMs !== undefined || q.votes !== undefined || q.fallback !== undefined || q.kinds !== undefined || q.voteMs !== undefined || Array.isArray(q.need))

const takesMore = (a: Said | null): boolean => a !== null && (a.relation === 'propose' ? a.assertions.some(takesMore)
  : a.relation === 'settings' || (a.relation === 'seal' && isSetting(a.action)) || (a.relation === 'quorum' && decidesMore(a.quorum)))
/** Whether an entry of the authority sets such a quorum or says what a topic sets, or proposes that: the same code has both. */
export const setsMore = ({ says }: Pick<LogEntry, 'says'>): boolean => says.some(s => ['quorum', 'settings', 'seal', 'propose'].includes(s.relation) && takesMore(assertionOf(s)))
/** Whether entries need it that say nothing of the kind themselves: by the quorum in force, or for a proposal that is still open. */
export const needsMore = ({ quorum, proposals }: { readonly quorum: QuorumConfig | null; readonly proposals: Iterable<readonly [string, ProposalRegister]> }): boolean =>
  decidesMore(quorum) || [...proposals].some(([, p]) => p.assertions.some(takesMore))

const takesOrder = (a: Said | null): boolean => a !== null && (a.relation === 'propose' ? a.assertions.some(takesOrder)
  : a.relation === 'signers_ask' || (a.relation === 'settings' && a.order !== undefined && hasOrder([{ verifier: a.order }])))
/** Whether an entry of the authority can give a domain an order, or asks for that. */
export const setsOrder = ({ says }: Pick<LogEntry, 'says'>): boolean => says.some(s => ['settings', 'signers_ask', 'propose'].includes(s.relation) && takesOrder(assertionOf(s)))
/** Whether a domain has an order under these, or something still open can give it one. */
export const holdsOrder = ({ domainFinality, proposals, signersAsks }: {
  readonly domainFinality: Iterable<readonly [string, readonly FinalitySegment[]]>; readonly proposals: Iterable<readonly [string, ProposalRegister]>; readonly signersAsks: Iterable<unknown>
}): boolean => [...signersAsks].length > 0 || [...domainFinality].some(([, segments]) => hasOrder(segments)) || [...proposals].some(([, p]) => p.assertions.some(takesOrder))

/** Registers that entries are folded onto, as far as it matters for what code that needs. */
export type FoldsOnto = Parameters<typeof needsMore>[0] & Parameters<typeof holdsOrder>[0] & Pick<AuthorityRegisters, 'authorityRules'>

/** Where the chain of batches stands that changes of the rules are placed in, as far as they are folded (docs/ONE_TREE.md, "Who orders the rules"). */
export interface RulesOrder extends SequenceChain {
  /** The binding that judged the last batch (`sequenceBindingRef`). */
  readonly binding: string
  /** The changes placed so far that a later batch could still name by their date, each with its date. */
  readonly recent: readonly (readonly [id: string, at: number])[]
}

/** A pending governance proposal (`propose`), by id. */
export interface ProposalRegister {
  readonly assertions: readonly Said[]
  readonly nonce: string
  /** The proposing device, and the account it counts for (`acct:<id>`, or `pid:<key id>`). */
  readonly proposer: PrincipalId
  readonly proposerKey: string
  readonly proposedAtMs: number
  readonly expiresAtMs: number
  /** How many could vote when it was made, where a part of them decides. */
  readonly people?: number
  /** How many seats there were then: a time in minutes doesn't tell who came just before it from who came just after. */
  readonly seats?: number
  /** What each account said last, and the devices that said so. It counts while one of them does. */
  readonly voices: Readonly<Record<string, { readonly by: readonly PrincipalId[]; readonly says: Says }>>
  /** Where the voices stand elsewhere: the name of this vote there, the id of the entry that proposed it. */
  readonly vote?: string
  readonly fallback?: true
  /** It has passed, and waits. */
  readonly passed?: PassedChange
}
export interface PassedChange {
  readonly atMs: number
  /** When anybody may carry it out. */
  readonly dueMs: number
  /** What stood where it changes something, by a digest: if that is different by then, it is judged anew. */
  readonly basis: string
  /** The root of the votes' domain under which the outcome stood, and up to when that has everything. */
  readonly root?: string
  readonly throughMs?: number
}

/** Pending proposals a log keeps at most, and one account at most (its oldest give way). */
const MAX_PROPOSALS = 64
export const MAX_PROPOSALS_PER_ACCOUNT = 8
/** How long a proposal stands where its maker says nothing else. */
export const PROPOSAL_TTL_MS = 7 * 24 * 60 * 60 * 1000
/** How far ahead (authority time) a proposal may lapse, and how long one that is due waits for somebody to carry it out. */
export const MAX_PROPOSAL_TTL_MS = 30 * 24 * 60 * 60 * 1000

/** A proposal's id: the hash of the log, its nonce and its canonical assertions. */
export function proposalIdOf(logId: string, nonce: string, assertions: readonly AuthorityAssertion[]): string {
  return bytesToHex(sha256Sync(proposalBytes(logId, nonce, assertions.map(writeStatement))))
}

/** A recovery share sealed to one recipient's ML-KEM-768 wrap key (`sealRecoveryShare`). */
export interface SealedRecoveryShare {
  /** The HPKE encapsulated key (1088 bytes, hex). */
  readonly encapsulatedKeyHex: string
  /** The sealed 32-byte share and its tag (48 bytes, hex). */
  readonly ciphertextHex: string
}

/** One recovery guardian: who it is, and its Shamir share of the recovery secret, sealed to it. */
export interface LogGuardian {
  /** The guardian's ML-DSA-65 key: it signs its `recovery_share`. It need not be a member. */
  readonly principalHex: string
  /** Its ML-KEM-768 public key (hex): its share is sealed to it. */
  readonly wrapKeyHex: string
  /** The share's Shamir x-coordinate (1..255, distinct among the guardians). */
  readonly shareIndex: number
  /** `recoveryShareCommitment` of the share: a recovering device checks each share it opens. */
  readonly shareCommitment: string
  readonly sealedShare: SealedRecoveryShare
  readonly label?: string
}

/**
 * The log's recovery guardians (`guardians`), "trusted contacts": a recovery keyring (a principal
 * derived from a 32-byte recovery secret, `deriveRecoveryKeyring`) is granted `reader`, sealed every
 * epoch's keys like any member, and the secret is Shamir-split `threshold`-of-N among the guardians,
 * each share sealed to its guardian. A device that lost everything asks (`recovery_request`); each
 * guardian, after comparing a four-digit number with the person (`recovery_number`), reseals its share
 * to the device (`recovery_share`), no sooner than `delayMs` after the request settled, so live
 * devices of the account (or an admitter) can `cancel_recovery` first. With `threshold` shares the
 * device rebuilds the secret, derives the keyring, signs `recover` as it (taking the guarded
 * identity) and adopts the keys sealed to it.
 *
 * The keyring itself only reads and signs `recover` (any other fact it signs is refused,
 * `AUTHORITY_RECOVERY_KEYRING`). Guardians never see application data. Residual trust: `threshold`
 * guardians together can rebuild the secret and read what the log seals to the keyring; recovering
 * an identity still takes the on-log request and
 * its delay, which the account's devices see and can cancel.
 */
export interface LogGuardiansConfig {
  readonly threshold: number
  /** The recovery keyring's ML-DSA-65 key and ML-KEM-768 public key (hex). */
  readonly keyringHex: string
  readonly keyringWrapKeyHex: string
  /** How long after a request settles (authority time) guardians may answer it. */
  readonly delayMs: number
  /** Ordered by `shareIndex`. */
  readonly guardians: readonly LogGuardian[]
}

/**
 * The `guardians` register: the config, and the identity a recovered device takes: the setter's
 * account, or the setter's key (its grants move to the recovered device) when it has none.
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
/**
 * Whether `signerHex` may decide derivations at authority time `timeMs`: it holds `decide` on the
 * page (as a member, or with the credential its entry carries when it has not joined, `visitorState`).
 */
export function canDecideDerivation(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  signerHex: string,
  opts?: { readonly entry?: GuestEntry; readonly timeMs?: number },
): boolean {
  const key = principalOf(signerHex)
  const device = deviceSubjectOf(key)
  const timeMs = opts?.timeMs ?? regs.timeMs
  let state = authorityStateOf(genesis, regs)
  let account: string | null = null
  if (opts?.entry !== undefined) {
    if (opts.entry.by !== key || opts.entry.family !== null || bytesToHex(opts.entry.head.log) !== genesis.logId) return false
    if (state.accountOf(device) === undefined) account = guestCredential(trusting(genesis, regs), key, credentialOf(opts.entry), timeMs)
  }
  if (!isJoined(regs, key)) state = visitorState(regs, state, device, account, timeMs)
  else if (account !== null) {
    // A member acts for the account it says it signed in as only where that needs no approval
    const signedIn = guestState(state, device, account)
    if (!joinWaits(regs, signedIn, device, timeMs)) state = signedIn
  }
  return canOn(state, device, 'decide', PAGE, timeMs)
}

/** How much guests may write in `domain`, with the defaults filled in. */
export function guestLimitsOf(regs: Pick<AuthorityRegisters, 'domains'>, domain: string): GuestLimits {
  return { ...DEFAULT_GUEST_LIMITS, ...regs.domains.get(domain)?.limits.guests }
}

/** How many listed guardians have answered `request`: a recovery needs the threshold. */
export function recoveryShareCount(guardians: Pick<LogGuardiansConfig, 'guardians'>, request: Pick<RecoveryRequestRegister, 'shares'>): number {
  return guardians.guardians.filter(g => Object.hasOwn(request.shares, g.principalHex)).length
}

/**
 * Queue `device`'s recovery request within the per-log bound. Nothing is evicted: only requests no
 * guardian answered within `RECOVERY_REQUEST_TTL_MS` of their ready time lapse to make room, and a
 * queue still full refuses the request (false).
 */
function queueRecoveryRequest(requests: Map<string, RecoveryRequestRegister>, device: string, request: RecoveryRequestRegister, delayMs: number, nowMs: number): boolean {
  if (requests.size >= MAX_RECOVERY_REQUESTS) {
    for (const [d, r] of requests) {
      if (Object.keys(r.shares).length === 0 && nowMs > r.requestedAtMs + delayMs + RECOVERY_REQUEST_TTL_MS) requests.delete(d)
    }
    if (requests.size >= MAX_RECOVERY_REQUESTS) return false
  }
  requests.set(device, request)
  return true
}

/** How signed-in devices join a log (`admission_mode`). */
export type AdmissionMode = 'attested' | 'approval'
/**
 * Whom approval mode holds back (`approval_scope`): `unnamed` (the default), accounts the log does
 * not name, so an account with a role (the owner's) still joins on its attestation; `every`, every
 * account, so no attestation alone admits a device (a log whose admission trusts no host).
 */
export type ApprovalScope = 'unnamed' | 'every'

/** A device that signed in while the log requires approval, waiting for an admitter. */
/** A device waiting for approval: signed in as an account, or holding an invite (with its role). */
export interface JoinRequest {
  readonly accountId?: string
  readonly inviteId?: string
  /** The role its invite grants (a redemption held for approval). */
  readonly role?: string
  /** The organization groups the device's attestation named, for whoever approves it. */
  readonly groups?: readonly string[]
  /** The audiences of other logs it showed its person's seat for: it is in them once it is let in. */
  readonly seats?: readonly GroupMemberRegister[]
  /**
   * Its person has lost their devices and has no other key: only their sign-in at the log `source` says who this is, and nobody there said no in all the days. Whoever lets it
   * in puts these out in the same act, and it has what they had. `step`: who signs there from then on (`LogSourceRule.from`), for whoever wants this log to go by that.
   */
  readonly signIn?: { readonly source: string; readonly lost: readonly PrincipalId[]; readonly step: StepName }
  /** It comes in to work for the account, with this and nothing more. */
  readonly limit?: KeyLimit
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
const latest = <T>(key: string, rows: readonly [string, T][]): [string, T][] => [...rows.filter(([k]) => k !== key), ...rows.filter(([k]) => k === key)]

/** Queue `device`'s join request (replacing an earlier one), within the per-account and per-log bounds. */
function queueJoinRequest(requests: Map<string, JoinRequest>, device: string, request: JoinRequest): void {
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

/** One file of a release. */
export interface ReleaseFile {
  /** sha256 of its bytes (hex). */
  readonly hash: string
  readonly size: number
  readonly type: string
}

/** A branch's release register. */
export interface ReleaseRegister {
  readonly treeRoot: string
  readonly entry: string
  readonly files: Readonly<Record<string, ReleaseFile>>
  /** The device that published it, and the authority height it settled at is the statement's. */
  readonly author: string
}

/** An assertion as an entry says it. */
export const said = (a: AuthorityAssertion): EntryStatement => {
  const [relation, value] = writeStatement(a)
  return { relation, value }
}
/** What only lets somebody in, or says something about them: nothing that was written before means anything else through it. */
const LETS_IN: ReadonlySet<string> = new Set<AuthorityAssertion['relation']>([
  'admit', 'accept', 'grant', 'capability', 'join', 'open_join', 'invite', 'redeem', 'approve_join', 'decline_join', 'group_epoch', 'group_pseudonyms', 'wrap_key', 'member_wrap_key',
  'seat_secret', 'new_seat', 'refresh', 'display_name', 'guardians', 'recovery_request', 'recovery_share', 'cancel_recovery', 'propose', 'voice', 'carry_out', 'outcome', 'withdraw_proposal', 'audience',
])
/**
 * Whether every domain is to be closed past this entry: what was written before it can come out differently after it (a right was taken, a program
 * bound, a rule changed), or others vote from there on (it gives one of the `voting` roles), and those before them close their part.
 */
export const turnsPage = ({ head, says }: Pick<LogEntry, 'head' | 'says'>, voting: ReadonlySet<string>, regs: Pick<AuthorityRegisters, 'domainFinality'>): boolean =>
  says.some(({ relation, value }) => (!LETS_IN.has(relation) && !(relation === 'settings' && beginsAt(regs, (value as { readonly topic?: unknown }).topic, head.at!))) || (relation === 'grant' && voting.has((value as { readonly role?: string }).role!)))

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
}): AuthoredEntry {
  const { logId, author, authorTimeMs: at, assertions, request, shown, along = [] } = params
  const [entry] = signDrafts(author, [{ log: hexToBytes(logId), domain: AUTHORITY_DOMAIN, at, says: assertions.map(said), ...(shown === undefined ? {} : { shown: shown.rows }), ...(request === undefined ? {} : { request }) }], along)
  return { entry: encodeEntry(entry!), keys: [...[author, ...along].map(({ publicKey }): WholeKey => [KEY_SCHEME, publicKey]), ...shown?.keys ?? []], said: readEntry(entry!) }
}

// ---------------------------------------------------------------------------
// Registers: the base relations of the admission rules
// ---------------------------------------------------------------------------

interface PendingJoin {
  readonly device: string
  readonly account: string
  readonly issuer: string
  readonly signatureHex: string
  readonly issuedAt: number
  readonly expires: number
  readonly groups: readonly string[]
  readonly limit?: KeyLimit
}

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

/** `AuthorityRegisters` as plain maps and sets. */
/** A grant (`grant`): `subject` holds `role` on `target` until `untilMs` (none: no expiry). */
export interface GrantRegister {
  readonly subject: string
  readonly role: string
  readonly target: string
  readonly untilMs?: number
}

/** A group membership (`group_member`): `member` is in `group` until `untilMs` (none: no expiry). */
export interface GroupMemberRegister {
  readonly group: string
  readonly member: string
  readonly untilMs?: number
  /** In a group of a source (`from:`): how they were seen there last. */
  readonly seen?: SeenSeat
  /** The device in whose place it came, by a word of the owner's passkey or recovery code (`BarredDevice.place`). */
  readonly replaces?: string
}

/** A declared program capability (`capability`). */
export interface CapabilityRegister {
  readonly label: string
  readonly description?: string
}

/** The role definitions a genesis starts with (its role set ref names the standard set). */
export function genesisRoles(genesis: Pick<AuthorityGenesis, 'roles'>): readonly RoleDefinition[] {
  if (genesis.roles !== STANDARD_ROLES_REF) throw new Error(`AUTHORITY_ROLES_UNKNOWN: a page starts with the standard role set, not ${genesis.roles}`)
  return STANDARD_ROLES
}

/** The key of a grant in `AuthorityRegisters.grants`. */
export const grantKey = (subject: string, role: string, target: string): string => `${subject}\u0000${role}\u0000${target}`
/** The key of a membership in `AuthorityRegisters.groupMembers`. */
export const groupMemberKey = (group: string, member: string): string => `${group}\u0000${member}`

/**
 * Whose a keyring is (a recovery code, say): the person who enrolled it. It stays when only the
 * device is removed (that is the lost one it is for), and goes when the person is banned.
 */
export interface WorksFor {
  /** The account of the person: whose devices let the key in, or who answers for the job. None: nobody does, and it rests. */
  readonly person?: string
  /** The page a key is for. */
  readonly page?: string
  /** Which device let the key in; its own id where its person's sign-in did. */
  readonly by?: PrincipalId
}

/** What whoever holds a job's new key sends the person who answers for it (`LogApplicationSession.acceptJob`): the key, and its word for them and this job. */
export function offerForJob(key: { readonly publicKeyHex: string; readonly signingSeed: Uint8Array }, logId: string, job: string, person: string): { readonly keyHex: string; readonly signatureHex: string } {
  return { keyHex: key.publicKeyHex, signatureHex: bytesToHex(signMLDSA65Sync(key.signingSeed, acceptMessage(logId, job, person, key.publicKeyHex))) }
}

/** What a job's new key signs, to show that somebody holds it: the job, who answers for it, that key, and the log. */
export function acceptMessage(logId: string, job: string, person: string, keyHex: string): Uint8Array {
  return concatBytes(utf8('chronolog/accept/v1'), encodeKernelCbor([logId, job, person, KEY_SCHEME, hexToBytes(keyHex)]))
}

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
  /** … what they gave, as rows of `grants` and `groupMembers`; and their invitations. */
  readonly grants: readonly string[]
  readonly members: readonly string[]
  readonly invites: readonly string[]
  /** What was sealed and who had to agree before it, as it is again afterwards. */
  readonly seals: readonly string[]
  readonly quorum: QuorumConfig | null
}

/** What a topic sets itself, and, where its domain began later, who began it: the topic at that name is theirs (`introducing`). */
export interface SettingsOfTopic extends TopicSettings { readonly by?: string }

/** The domains of a log as they began: that of the rules (`all`) and those that hold topics (`records`). */
export interface AuthorityRegistersRecord {
  /** Every device key the page knows, by subject (`pid:<principal id>`): admitted, joined, recovered or removed. */
  readonly devices: ReadonlySet<PrincipalId>
  readonly accounts: ReadonlyMap<PrincipalId, string>
  /**
   * Devices the sign-in service gave their account: whether the page approved it too (`true`: somebody who
   * holds what the account holds let the device in), or it rests on the service's word alone.
   */
  readonly settledJoins: ReadonlyMap<PrincipalId, boolean>
  /** Who confirms accounts (`issuers`), where that is no longer as the genesis has it. */
  readonly issuers: readonly string[] | null
  /** Who confirmed the account of a device, where it wasn't the first that the genesis names. */
  readonly confirmedBy: ReadonlyMap<PrincipalId, PrincipalId>
  /** Each admitted keyring's scope (`admit` with `keyringScope`). */
  readonly keyringScopes: ReadonlyMap<PrincipalId, string>
  /** Whose each keyring is (`KeyringOwner`). */
  readonly keyringOwners: ReadonlyMap<PrincipalId, KeyringOwner>
  /** People's keyrings that were removed, until they are enrolled again (`RemovedKeyring`). */
  readonly removedKeyrings: ReadonlyMap<PrincipalId, RemovedKeyring>
  /** Devices and keyrings that came in through a keyring (`ReturnRegister`). */
  readonly returned: ReadonlyMap<PrincipalId, ReturnRegister>
  /** Removed keys: whose fact did it, and when. The key's own person is told so (`wasRemoved`). */
  readonly revoked: ReadonlyMap<PrincipalId, RemovedKey>
  /** Grants by `grantKey`. */
  readonly grants: ReadonlyMap<string, GrantRegister>
  /** Role definitions by name (the genesis's role set, then `role` facts). */
  readonly roleDefs: ReadonlyMap<string, RoleDefinition>
  /** Declared program capabilities by name (`capability`). */
  readonly capabilities: ReadonlyMap<string, CapabilityRegister>
  /** Group memberships by `groupMemberKey`. */
  readonly groupMembers: ReadonlyMap<string, GroupMemberRegister>
  /** Targets below which inheritance is cut (`target_policy` `inherit: false`). */
  readonly cuts: ReadonlySet<string>
  /** The role an approval grants when it names none (`default_role`). */
  readonly defaultRole: string | null
  /** What each topic that begins a domain sets itself, the rules, and names like `game/*` (`settings`). */
  readonly settings: ReadonlyMap<string, SettingsOfTopic>
  /** The hosts that keep the log (`hosts`); null where it has only the one it was opened at. */
  readonly hosts: readonly LogHost[] | null
  readonly approval: ApprovalRule | null
  /** The authority time of the last fact applied. */
  readonly timeMs: number
  /** Every fact applied, one after the other, as one digest (`historyAfter`, hex). */
  readonly history: string
  readonly groups: ReadonlyMap<string, GroupEpochRegister>
  readonly bindings: ReadonlyMap<string, BindRegister>
  readonly seals: ReadonlySet<string>
  readonly wrapKeys: ReadonlyMap<PrincipalId, string>
  readonly invites: ReadonlyMap<string, InviteRegister>
  readonly releases: ReadonlyMap<string, ReleaseRegister>
  readonly routes: ReadonlyMap<string, string>
  readonly admissionMode: AdmissionMode
  readonly approvalScope: ApprovalScope
  readonly joinRequests: ReadonlyMap<PrincipalId, JoinRequest>
  readonly staleGroups: ReadonlySet<string>
  /** Who is in each circle (`circle`). */
  readonly circles: Circles
  readonly branchPolicies: ReadonlyMap<string, BranchPolicy>
  /** The organization groups each account is in, as the latest join attestation of one of its devices named them. */
  readonly joinGroups: ReadonlyMap<string, readonly string[]>
  /** Accounts that were removed with all their devices (`remove_person`), and when: only somebody's new grant or invite lets them in again. */
  readonly removedPeople: ReadonlyMap<string, number>
  /** What works for somebody: keys (`pid:<id>`, for good, also after they were removed) and jobs (`acct:<job>`), with the person's account (`admit`, `responsible`). */
  readonly worksFor: ReadonlyMap<string, WorksFor>
  /** Keys accepted for a job before its `responsible` named the person who did, by job and person. */
  readonly acceptedKeys: ReadonlyMap<string, KeyHex>
  /** The other logs that this one's rights go by, by the names it has for them (`source`). */
  readonly sources: ReadonlyMap<string, SourceRegister>
  /** The other logs whose rows the programs of a domain get, by `domainSourceKey`: each a rule with its name (`source` with a `domain`). The record of what was seen of one stands in the domain. */
  readonly domainSources: ReadonlyMap<string, Readonly<Record<string, unknown>>>
  /** Other keys of devices, by which only a service knows them (`admit`). */
  readonly hostKeys: ReadonlyMap<PrincipalId, KeyHex>
  /** Everybody's seat, by person: an account's subject, or that of a key without one (docs/AUTHORITY_MODEL.md §2.10). */
  readonly seats: ReadonlyMap<string, SeatRegister>
  /** The number of each cohort, by name: a group, an organization, a scope's keyrings, those granted a role directly, a list's. */
  readonly cohorts: ReadonlyMap<string, CohortRegister>
  /** What others may ask of the log, and the answer for each cohort: one for each role, and what `audience` facts declare. */
  readonly audiences: ReadonlyMap<string, AudienceRegister>
  /** Who signs for the log, by purpose, and whose keys change that (`signers.ts` of `@chronolog/authority`). */
  readonly signers: Signers
  readonly signerLists: ReadonlyMap<string, SignerList>
  readonly signerSteps: ReadonlyMap<string, StepRecord>
  readonly signersAsks: ReadonlyMap<string, SignersAsk>
  readonly signersBefore: ReadonlyMap<string, SignersBefore>
  /** By the number of the step: the page was taken over by a sign-in alone, and somebody who was there before can take it back. */
  readonly takeovers: ReadonlyMap<string, Takeover>
  /** The page's governance quorum (`quorum`); none: holders act alone. */
  readonly quorum: QuorumConfig | null
  /** Pending governance proposals by id. */
  readonly proposals: ReadonlyMap<string, ProposalRegister>
  /** The page's recovery guardians (`guardians`); absent: none. */
  readonly guardians: LogGuardiansRegister | null
  /** Pending recovery requests by requesting device. */
  readonly recoveryRequests: ReadonlyMap<PrincipalId, RecoveryRequestRegister>
  /** How much history the service keeps (`history_retention`); absent: the default. */
  readonly historyRetention: HistoryRetention | null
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
  /** Registry entries' segments by name (`registry_entry`). */
  readonly registry: ReadonlyMap<string, readonly RegistrySegment[]>
  /** The authority rule set's segments (`authority_rules`), seeded from the genesis. */
  readonly authorityRules: readonly AuthorityRulesSegment[]
  /** Enrolled proof checkers and liar bound `L` (`law_policy`); null when none. */
  readonly lawPolicy: LawPolicy | null
  /** Phase-1 anti-copying commitments (`law_commit`), keyed by `${shownId(program, law)}:${checker}`. */
  readonly lawCommits: ReadonlyMap<string, string>
  /** Shown `{ program, law }` records (`law_show`, `law_convict`), keyed by `shownId(program, law)`. */
  readonly shown: ReadonlyMap<string, ShownRecord>
}

/**
 * Who may read a published branch, as a page host serves it (`branch_policy`): everyone, signed-in
 * members, or the readers it names; `hidden` answers others as if the branch did not exist.
 */
export interface BranchPolicy {
  readonly kind?: 'shared' | 'personal'
  readonly owner?: { readonly accountId?: string; readonly key?: string }
  readonly read: {
    readonly mode: 'all' | 'members' | 'restricted'
    readonly accounts?: readonly string[]
    readonly keys?: readonly string[]
    readonly links?: readonly string[]
    readonly groups?: readonly string[]
    readonly hidden?: boolean
  }
}

// ---------------------------------------------------------------------------
// Capabilities over the registers (docs/AUTHORITY_MODEL.md §5): the one evaluator
// (`@chronolog/authority`) reads the registers and the rule set's evaluation.
// ---------------------------------------------------------------------------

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

/** What an agent's account looks like: its issuer names it `agent:` or `mcp:` (a hosted connection). */
const AGENT_ACCOUNT = /^(?:agent|mcp):/u

const MEMBERS = new WeakMap<MemberRegisters, { readonly of: readonly unknown[]; readonly members: ReturnType<typeof nextMembers> }>()
const memberSources = (r: MemberRegisters): readonly (ReadonlyMap<string, unknown> | ReadonlySet<string>)[] =>
  [r.devices, r.accounts, r.keyringScopes, r.revoked, r.grants, r.groupMembers, r.banned, r.worksFor, r.joinGroups, r.roleDefs, r.domainFinality]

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

/** Every grant to a set of people (`[set, role, target, until]`): the page's own, and what its lists' cohorts are given. */
function setGrants(regs: MemberRegisters): readonly (readonly [string, string, string, number])[] {
  return [...memberIndex(regs).setGrants].flatMap(([key, held]) => {
    const [subject, target] = key.split('\u0000') as [string, string]
    return held.map(([role, until]) => [subject, role, target, until] as const)
  })
}

const ENDS = new WeakMap<ReadonlyMap<number, number>, readonly number[]>()
/** Every end of a grant or membership, sorted. */
export function endsOf(regs: MemberRegisters): readonly number[] {
  const { ends } = memberIndex(regs)
  let sorted = ENDS.get(ends)
  if (sorted === undefined) ENDS.set(ends, (sorted = [...ends.keys()].sort((a, b) => a - b)))
  return sorted
}

const STATES = new WeakMap<AuthorityRegisters, AuthorityState>()
const EVALUATIONS = new WeakMap<AuthorityRegisters, ReferenceResult>()

/** The rule set's evaluation over `regs` (computed once per register snapshot). */
export function evaluationOf(genesis: AuthorityGenesis, regs: AuthorityRegisters): ReferenceResult {
  let e = EVALUATIONS.get(regs)
  if (e === undefined) {
    e = evaluateAuthority(genesis, regs)
    EVALUATIONS.set(regs, e)
  }
  return e
}

/** The facts of the registers about keys and accounts themselves. */
export function keyFacts(regs: MemberRegisters & Pick<AuthorityRegistersRecord, 'removedPeople'>) {
  let index: Members | undefined
  const members = (): Members => (index ??= memberIndex(regs))
  return {
    accountOf: (device: string): string | undefined => (device.startsWith('pid:') ? regs.accounts.get(principalOfSubject(device)) : undefined),
    devicesOf: (account: string): readonly string[] => [...(members().devices.get(`acct:${account}`)?.keys() ?? [])],
    isRevoked: (subject: string): boolean =>
      (subject.startsWith('acct:') ? regs.removedPeople.has(subject.slice(5)) : subject.startsWith('pid:') && regs.revoked.has(principalOfSubject(subject))),
    isBanned: (subject: string): boolean => regs.banned.has(subject),
  }
}

/** The keys a person acts with, those removed or banned left out: whose slots their seat has. */
export const seatDevices = (regs: AuthorityRegisters, who: string): readonly string[] => liveDevices(seatSide(regs), who)
const seatSide = (regs: AuthorityRegisters) => {
  const members = memberIndex(regs)
  // A key that never came has a seat where it is given something by name
  const known = (device: string): boolean => regs.devices.has(principalOfSubject(device)) || members.memberOf.has(device)
  // A keyring is no member, nor is a key that works for somebody: with a seat of its own it would be its person's second vote
  return { state: keyFacts(regs), onSignIn: (device: string) => withheldFrom(regs, device) !== null, knows: (device: string) => known(device) && !regs.worksFor.has(device) && !(regs.keyringScopes.size > 0 && regs.keyringScopes.has(principalOfSubject(device))) }
}

/** Whether this keyring's secret was never with a host: its person's passkey or recovery code, as far as the log says. */
const isOwnKeyring = (regs: Pick<AuthorityRegisters, 'keyringOwners'>, id: PrincipalId): boolean => regs.keyringOwners.get(id)?.hostHeld === false

/** What a key doesn't have until more than a host's word says whose it is (`AuthorityFacts.withheld`). */
export function withheldFrom(regs: AuthorityRegisters, subject: string): ReadonlySet<string> | null {
  if (!subject.startsWith('pid:')) return null
  const id = principalOfSubject(subject)
  if (regs.keyringScopes.has(id)) return isOwnKeyring(regs, id) ? null : KEPT_CAPABILITIES
  return regs.settledJoins.get(id) === false ? CONFIRMED_CAPABILITIES : null
}

/** The person whose confirmed device, or own keyring, this key is. */
const ownerOfKey = (regs: AuthorityRegisters, key: PrincipalId): string | undefined => approvedAccount(regs, key) ?? (isOwnKeyring(regs, key) ? regs.keyringOwners.get(key)?.accountId : undefined)

/** Who can say of a device that it is its person's, where so far only a sign-in does (docs/AUTHORITY_MODEL.md §2.15). */
export interface Confirmers {
  /** That person's own keyrings: a passkey, a recovery code. And, where they govern the page, the owner's proofs. */
  readonly keys: readonly PrincipalId[]
  /** Their confirmed devices. */
  readonly devices: readonly PrincipalId[]
  /** Confirmed devices of others who may let people in. */
  readonly others: readonly PrincipalId[]
  /**
   * Whether the days do it too (`signers_ask`): that person governs the page and set up neither passkey, code nor helpers. Not where no
   * service has the page's keys, since nobody could give them to the device.
   */
  readonly alone: boolean
}

/** Null: nobody has to say so. */
export function confirmersOf(genesis: AuthorityGenesis, regs: AuthorityRegisters, state: AuthorityState, device: PrincipalId, at: number): Confirmers | null {
  const subject = deviceSubjectOf(device), who = actsAs(state, subject), { proofs, helpers, need } = regs.signers
  if (regs.keyringScopes.has(device) || state.withheld(subject) === null || who === null || who === subject) return null
  const governs = canOn(state, who, 'govern', PAGE, at), hostKeeps = [...regs.keyringScopes.keys()].some(k => !isOwnKeyring(regs, k) && !regs.revoked.has(k))
  const keys = new Set<PrincipalId>(governs ? Object.keys(proofs).map(principalOf) : []), devices: PrincipalId[] = [], others: PrincipalId[] = []
  for (const key of regs.devices) {
    const other = deviceSubjectOf(key), keyring = regs.keyringScopes.has(key)
    if (key === device || regs.revoked.has(key) || regs.banned.has(other) || regs.worksFor.has(other) || state.withheld(other) !== null) continue
    if (accountSubject(ownerOfKey(regs, key) ?? '') === who) { if (keyring) keys.add(key); else devices.push(key) }
    else if (!keyring && canOn(state, other, 'admit', PAGE, at)) others.push(key)
  }
  return {
    keys: [...keys], devices, others,
    alone: governs && Object.keys(proofs).length === 0 && helpers === null && need === null && !regs.seals.has(`govern:${PAGE}`) && (regs.groups.size === 0 || hostKeeps),
  }
}

/** The private domains of each key group. */
function domainsByGroup(regs: AuthorityRegisters): ReadonlyMap<string, readonly string[]> {
  const of = new Map<string, string[]>()
  for (const domain of regs.domainPrivacy.keys()) {
    const content = domainPrivacyAt(regs, domain, regs.timeMs)?.content
    if (content !== undefined && content !== 'public') of.set(content.group, [...of.get(content.group) ?? [], domain])
  }
  return of
}

function buildAuthorityState(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  lookupSource: Pick<ReferenceResult, 'lookup'>,
): AuthorityState {
  const derived = derivedFromResult(lookupSource)
  let groupDomains: ReadonlyMap<string, readonly string[]> | undefined
  let index: Members | undefined
  const members = (): Members => (index ??= memberIndex(regs))
  const facts = (): ReturnType<typeof memberFacts> => memberFacts(members())
  return {
    ...derived,
    ...keyFacts(regs),
    worksFor: subject => { const w = regs.worksFor.get(subject); return w && (w.person ?? null) },
    withheld: subject => withheldFrom(regs, subject),
    domainsOf: group => (groupDomains ??= domainsByGroup(regs)).get(group) ?? [],
    keyringScopeOf: device => regs.keyringScopes.get(principalOfSubject(device)),
    keyringsOf: scope => facts().keyringsOf(scope),
    attestedGroupsOf: account => (regs.joinGroups.get(account) ?? []).map(g => [orgSubject(g), NEVER] as const),
    goesBy: source => regs.sources.has(source),
    membersOf: group => facts().membersOf(group),
    memberOf: who => facts().memberOf(who),
    directOf: who => facts().directOf(who),
    inDirect: cohort => facts().inDirect(cohort),
    domainOf: name => regs.domainOf(name),
    hasSettings: name => regs.settings.has(name),
    isCut: target => regs.cuts.has(target),
    circleOf: circle => { const of = regs.circles.get(circle); return of && [...of.keys()].map(id => `pid:${id}`) },
    roleCaps: role => regs.roleDefs.get(role)?.caps,
    isPrivateDomain: domain => (domainPrivacyAt(regs, domain, regs.timeMs)?.content ?? 'public') !== 'public',
    grantsOf: (subject, target) => facts().grantsOf(subject, target),
    accountKind: account => (AGENT_ACCOUNT.test(account) || regs.worksFor.has(accountSubject(account)) ? 'agent' : 'person'),
  }
}

/**
 * The authority state the evaluator reads for `regs`: the rule set's derived relations plus the
 * registers' accounts, removals, bans, topic domains, cuts and role definitions. One per register
 * snapshot (registers are never changed in place: a fact clones them).
 */
export function authorityStateOf(genesis: AuthorityGenesis, regs: AuthorityRegisters, evaluation?: ReferenceResult): AuthorityState {
  let state = STATES.get(regs)
  if (state !== undefined) return state
  if (evaluation !== undefined) EVALUATIONS.set(regs, evaluation)
  state = buildAuthorityState(genesis, regs, evaluationOf(genesis, regs))
  STATES.set(regs, state)
  return state
}

/**
 * Whether device `principalHex` holds `cap` on `target` (the page by default) at authority time `at`
 * (the time of the last fact the registers took, by default).
 */
export function capable(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  principalHex: string,
  cap: string,
  target: string = PAGE,
  at: number = regs.timeMs,
): boolean {
  return canOn(authorityStateOf(genesis, regs), deviceSubjectOf(principalHex), cap, target, at)
}

/**
 * Whether this device may give a service back the log it lost: one that governs the page. Or the one
 * that made it, unless it was removed, for as long as no device of anybody else who governs was ever
 * let in: a page made for an owner who never opened it is held by nobody but its maker. A newer copy
 * that an owner's device comes with still adds to the log what this one lacks.
 */
export function mayRestore(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: PrincipalId, at: number = regs.timeMs): boolean {
  const state = authorityStateOf(genesis, regs), own = deviceSubjectOf(principalHex)
  if (canOn(state, own, 'govern', PAGE, at)) return true
  return principalHex === genesis.creator && !regs.revoked.has(principalHex) && actsAs(state, own) !== null && !everGoverned(state, regs, at)
}

/** Whether a device was ever let in here of somebody who governs the page now: one that was removed since counts too, and a keyring doesn't. */
function everGoverned(state: AuthorityState, regs: AuthorityRegisters, at: number = regs.timeMs): boolean {
  const governs = (subject: string): boolean => canOn(state, subject, 'govern', PAGE, at)
  return [...regs.devices].some(device => {
    const account = regs.accounts.get(device)
    return !regs.keyringScopes.has(device) && (governs(deviceSubjectOf(device)) || (account !== undefined && governs(accountSubject(account))))
  })
}

/**
 * The role a principal holds on the page, for display: the first of the page's roles (the standard
 * ones from owner down, then defined ones by name) whose every capability it holds there. Null: none.
 */
export function pageRoleOf(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: string, at: number = regs.timeMs): string | null {
  const caps = new Set(capsOn(authorityStateOf(genesis, regs), deviceSubjectOf(principalHex), PAGE, at))
  if (caps.size === 0) return null
  const standard = STANDARD_ROLES.map(r => r.name)
  const defined = [...regs.roleDefs.keys()].filter(r => !standard.includes(r)).sort()
  for (const name of [...standard, ...defined]) {
    const def = regs.roleDefs.get(name)
    if (def !== undefined && def.caps.length > 0 && def.caps.every(c => caps.has(c))) return name
  }
  return null
}

/**
 * Whether `principalHex` signs for a settlement policy's `roles` at `at`: it holds `anchor` on the
 * page and, there, every capability of one of the standard roles listed.
 */
export function signsAs(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: string, roles: readonly string[], at: number = regs.timeMs): boolean {
  if (roles.length === 0) return false
  const caps = capsOn(authorityStateOf(genesis, regs), deviceSubjectOf(principalHex), PAGE, at)
  return caps.includes('anchor') && roles.some(r => STANDARD_ROLES.find(d => d.name === r)?.caps.every(c => caps.includes(c)) ?? false)
}

/** The person for whom `key` may validate where members vote while they are there: it holds `anchor` on the page and has an account. What works for somebody never holds it. */
export function validatesFor(genesis: AuthorityGenesis, regs: AuthorityRegisters, key: PrincipalId, at: number): string | null {
  const account = regs.accounts.get(key)
  return account !== undefined && capable(genesis, regs, key, 'anchor', PAGE, at) ? accountSubject(account) : null
}
/** What a policy says about them. */
export const rulesOf = ({ oneLiarIn, groups }: Pick<ResolvedSettlement, 'oneLiarIn' | 'groups'>): MemberRules => ({ oneLiarIn: oneLiarIn!, groups, periodMs: VOTING_PERIODS.periodMs })

/**
 * Whether the votes of one who votes while they are there no longer count: the page removed the key, or it may not vote any more. The first voters are named by
 * the policy, before any entry could admit them, and they decide that one too: a key the page never heard of still counts.
 */
export const stopsVoting = (genesis: AuthorityGenesis, regs: AuthorityRegisters, key: PrincipalId, at: number): boolean =>
  !capable(genesis, regs, key, 'anchor', PAGE, at) && (regs.revoked.has(key) || authorityPrincipals(regs).has(key))

/** Who votes from `ms` on as far as `regs` say, where the log's authority goes by those who are there. */
export function votersFrom({ validators }: Pick<AuthorityRegisters, 'validators'>, { keys, oneLiarIn }: Pick<ResolvedSettlement, 'keys' | 'oneLiarIn'>, ms: number): PresentVoters {
  return validators.voters.findLast(v => v.from <= ms) ?? { from: Number.NEGATIVE_INFINITY, seed: NO_SEED, groups: [[...keys].sort()], liars: liarsAmong(oneLiarIn!, keys.length) }
}

/** Whether `principal` holds `cap` on some target at `at` (any grant to a subject it acts as). */
export function holdsAnywhere(state: AuthorityState, principal: string, cap: string, at: number): boolean {
  for (const s of subjectsOf(state, principal, at)) {
    for (const [c, target, until] of state.subjectCapsOf(s)) {
      if (c === cap && at <= until && canOn(state, principal, cap, target, at)) return true
    }
  }
  return false
}

/**
 * Whether a key that has not joined may write anywhere on the page: some grant gives `write` to
 * `@anyone`, `@signed-in` or an organization group. Then a device without `write` of its own writes
 * as a guest (`guestStanding` decides each fact). A grant on the page itself opens nothing where
 * joins wait for approval.
 */
export function opensWrites(regs: AuthorityRegisters, only?: typeof ANYONE): boolean {
  return setGrants(regs).some(([subject, role, target]) =>
    (target !== PAGE || regs.admissionMode !== 'approval') &&
    (only === undefined ? isUnboundedSubject(subject) : subject === only) && (regs.roleDefs.get(role)?.caps.includes('write') ?? false))
}

/**
 * The assertions that admit a key and grant `role` on the page (`role: null`: no grant) and each of
 * `also` (a role on another target: `{ role: 'reader', target: 'keys:<g>' }`) to whoever acts with it:
 * the account `accountId` it is bound to, or the key itself without one. One fact's worth, for `initialAuthority` or `submitAuthority`.
 */
/** A keyring's admission (`admitAs` with its scope in place of an account). */
export function admitKeyringAs(principalHex: string, role: string | null, keyringScope: string, hostHeld?: false): AuthorityAssertion[] {
  return [{ relation: 'admit', principalHex, keyringScope, ...(hostHeld === false ? { hostHeld } : {}) }, ...admitAs(principalHex, role).slice(1)]
}

export function admitAs(
  principalHex: string,
  role: string | null,
  accountId?: string,
  also: readonly { readonly role: string; readonly target: string }[] = [],
): AuthorityAssertion[] {
  const subject = accountId !== undefined ? accountSubject(accountId) : deviceSubjectOf(principalHex)
  return [
    { relation: 'admit', principalHex, ...(accountId !== undefined ? { accountId } : {}) },
    ...(role !== null ? [{ relation: 'grant' as const, subject, role, target: PAGE }] : []),
    ...also.map(g => ({ relation: 'grant' as const, subject, role: g.role, target: g.target })),
  ]
}

/** Every device key the page knows (admitted, joined or recovered) and has not removed. */
export function authorityPrincipals(regs: MemberRegisters): Set<PrincipalId> {
  const out = new Set<PrincipalId>()
  for (const key of regs.devices) if (!regs.revoked.has(key)) out.add(key)
  return out
}

/**
 * Whether device `principalHex` has joined the page: admitted and not removed. A key that has not joined writes only as a guest, even where `@anyone` holds `write`.
 */
export function isJoined(regs: MemberRegisters, principalHex: string): boolean {
  const key = principalOf(principalHex)
  return !regs.revoked.has(key) && regs.devices.has(key)
}

/**
 * Whether the page is open to key `principalHex` that has not joined, signed in as `account` (`null`:
 * anonymous): a grant gives it `write` on the page itself and no join waits for approval, so its
 * first write joins the page.
 */
export function pageOpensTo(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: string, account: string | null, at: number = regs.timeMs): boolean {
  if (isJoined(regs, principalHex)) return false
  const device = deviceSubjectOf(principalHex)
  return canOn(visitorState(regs, authorityStateOf(genesis, regs), device, account, at), device, 'write', PAGE, at)
}

/** Whether device `principalHex` is a member: joined (`isJoined`) and holding `read` on the page. */
export function isMember(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: string, at: number = regs.timeMs): boolean {
  return isJoined(regs, principalHex) && capable(genesis, regs, principalHex, 'read', PAGE, at)
}

/** The page's members (`isMember`). */
export function membersOf(genesis: AuthorityGenesis, regs: AuthorityRegisters, at: number = regs.timeMs): Set<PrincipalId> {
  const out = new Set<PrincipalId>()
  for (const hex of authorityPrincipals(regs)) if (capable(genesis, regs, hex, 'read', PAGE, at)) out.add(hex)
  return out
}

/**
 * Whether `principalHex` holds key group `group`'s keys (`read` on `keys:<group>`) at authority time
 * `at`, the registers' own time by default. A device keying now passes its clock, so a reader whose
 * `until` passed on a quiet log is not sealed into the next epoch.
 */
export function groupAdmits(genesis: AuthorityGenesis, regs: AuthorityRegisters, group: string, principalHex: string, at: number = regs.timeMs): boolean {
  return capable(genesis, regs, principalHex, 'read', `keys:${group}`, at)
}

/** The account a key counts for under a quorum: `acct:<id>` (a keyring its person's), or `pid:<key id>` for a key without one. */
export function approverKey(regs: Pick<AuthorityRegistersRecord, 'accounts' | 'keyringOwners'>, principalHex: PrincipalId): string {
  const account = regs.accounts.get(principalHex) ?? regs.keyringOwners.get(principalHex)?.accountId
  return account !== undefined ? accountSubject(account) : deviceSubjectOf(principalHex)
}

/** The account the page approved for a device: never one only the sign-in service gave it. */
const approvedAccount = (regs: Pick<AuthorityRegistersRecord, 'accounts' | 'settledJoins' | 'revoked' | 'banned'>, principalHex: PrincipalId): string | undefined => {
  // A removed key's earlier account speaks for nobody, nor does a banned one
  if (regs.settledJoins.get(principalHex) === false || regs.revoked.has(principalHex) || regs.banned.has(deviceSubjectOf(principalHex))) return undefined
  const account = regs.accounts.get(principalHex)
  return account === undefined || regs.banned.has(accountSubject(account)) ? undefined : account
}

/** Whether `subject` is, or stands behind, one of the approvers `approvers` names. */
const isApprover = (state: AuthorityState, regs: Pick<AuthorityRegisters, 'signers' | 'accounts' | 'timeMs'>, subject: string, approvers: QuorumConfig['approvers']): boolean => {
  const at = regs.timeMs
  // What works for somebody never decides beside them, or in their place
  if (state.worksFor(actsAs(state, subject) ?? subject) !== undefined) return false
  if (approvers === 'signers') return Object.keys(regs.signers.devices).map(principalOf).some(d => subject === deviceSubjectOf(d) || (regs.accounts.has(d) && subject === accountSubject(regs.accounts.get(d)!)))
  return (typeof approvers === 'string' ? [approvers] : approvers).some(name => name.startsWith('holders:') ? canOn(state, subject, name.slice(8), PAGE, at)
    : (name === subject && actsAs(state, subject) !== null) || subjectsOf(state, subject, at).includes(name))
}

/** The standard rule's settings: a group's signers have a number of their own. */
const rulesFor = (regs: Pick<AuthorityRegisters, 'signers'>, { need = regs.signers.need ?? 1, of, least, voteMs, kinds }: QuorumConfig): DecidingRules =>
  ({ need, ...(of === undefined ? {} : { of }), ...(least === undefined ? {} : { least }), ...(voteMs === undefined ? {} : { voteMs }), ...(kinds === undefined ? {} : { kinds }) })

/** The accounts that count when it takes a part of all: approvers whether or not they have a device here now, so nobody gains by removing somebody's. */
export function electorate(genesis: AuthorityGenesis, regs: AuthorityRegisters, approvers = regs.quorum!.approvers): Set<string> {
  const state = authorityStateOf(genesis, regs), out = quorumApproverAccounts(genesis, regs, approvers)
  for (const account of regs.accounts.values()) if (!regs.removedPeople.has(account) && !out.has(accountSubject(account)) && isApprover(state, regs, accountSubject(account), approvers)) out.add(accountSubject(account))
  if (typeof approvers !== 'string') for (const name of approvers) if (['account', 'device'].includes(subjectKind(name) ?? '')) out.add(name)
  return out
}

/** How many approvers' voices a proposal takes at least, or null: they stand in another domain, whose program counts them. */
export const quorumThreshold = (genesis: AuthorityGenesis, regs: AuthorityRegisters, quorum: QuorumConfig): number | null =>
  quorum.votes !== undefined ? null : fewest(rulesFor(regs, quorum), Array.isArray(quorum.need) || quorum.kinds !== undefined || Array.isArray(quorum.least) ? electorate(genesis, regs, quorum.approvers).size : 0)

/** What a voter is called where voices are counted. It says nothing about them: whoever can show that they are one voter could have such a name. */
export const voterName = (logId: string, key: string): string => bytesToHex(sha256Sync(utf8(`chronolog/voter/v1\0${logId}\0${key}`)))

/**
 * Whether a keyring votes for `assertions` in its person's place: only for letting in a device that
 * signed in as that person, with no role but the one its request would get, and only if the person is an
 * approver and the keyring itself may admit. It is what they come back with when no device is left.
 */
function keyringVotes(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: PrincipalId, assertions: readonly Said[]): boolean {
  const account = regs.keyringOwners.get(principalHex)?.accountId
  const [a, ...more] = assertions
  if (account === undefined || regs.quorum === null || a?.relation !== 'approve_join' || more.length > 0) return false
  const request = regs.joinRequests.get(a.principalHex)
  if (request?.accountId !== account || (a.role !== undefined && a.role !== (request.role ?? regs.defaultRole))) return false
  const state = authorityStateOf(genesis, regs)
  return canOn(state, deviceSubjectOf(principalHex), 'admit', PAGE, regs.timeMs) && isApprover(state, regs, `acct:${account}`, regs.quorum.approvers)
}

/**
 * Whether a key is a current member the page's quorum names as an approver (false without a quorum). A keyring is none (`keyringVotes`),
 * but for the passkey that approves here: it says yes for its person, with whose devices it counts as one.
 */
export function quorumApproves(genesis: AuthorityGenesis, regs: AuthorityRegisters, keyOrId: string, approvers = regs.quorum?.approvers): boolean {
  const principalHex = principalOf(keyOrId)
  if (approvers === undefined || (regs.keyringScopes.has(principalHex) && !canApprove(regs, principalHex)) || !regs.devices.has(principalHex) || !isMember(genesis, regs, principalHex)) return false
  return isApprover(authorityStateOf(genesis, regs), regs, deviceSubjectOf(principalHex), approvers)
}

/** The accounts (`approverKey`) of the page's current approvers: those of them who can say something here. */
export function quorumApproverAccounts(genesis: AuthorityGenesis, regs: AuthorityRegisters, approvers = regs.quorum?.approvers): Set<string> {
  const out = new Set<string>()
  if (approvers !== undefined) for (const p of authorityPrincipals(regs)) if (!out.has(approverKey(regs, p)) && quorumApproves(genesis, regs, p, approvers)) out.add(approverKey(regs, p))
  return out
}

/** What a keyring is kept for, without what its scope says after a colon (`home:unconfirmed` is a `home`). */
export const keyringKind = (regs: Pick<AuthorityRegistersRecord, 'keyringScopes'>, principalHex: PrincipalId): string | undefined => regs.keyringScopes.get(principalHex)?.split(':', 1)[0]

/** Whether an entry by `authorHex` at `at` may remove `principalHex` (`revoke_device`, `revoke_keyring`). */
export function mayRemove(genesis: AuthorityGenesis, regs: AuthorityRegisters, authorHex: string, principalHex: PrincipalId, at: number): boolean {
  const assertion: AuthorityAssertion = regs.keyringScopes.has(principalHex) ? { relation: 'revoke_keyring', principalHex, keeps: [] } : { relation: 'revoke_device', principalHex }
  // A question only, about whoever signed the request: nothing is written, so it has no id
  const asked = { id: '0'.repeat(64), by: principalOf(authorHex), says: [said(assertion)], shown: [], along: [] }
  return applyStatements(genesis, regs, evaluationOf(genesis, regs), asked, [assertion as Said], Math.max(at, regs.timeMs)).ok
}

/** The voices for a proposal that count, by account. */
function countedVoices(genesis: AuthorityGenesis, regs: AuthorityRegisters, p: ProposalRegister): readonly (readonly [account: string, by: readonly PrincipalId[], says: Says])[] {
  return Object.entries(p.voices).flatMap(([account, { by, says }]) => {
    const live = by.filter(d => approverKey(regs, d) === account && mayVoice(genesis, regs, p, d))
    return live.length > 0 ? [[account, live, says] as const] : []
  })
}

/** How many accounts say yes to a proposal here. */
export const proposalEndorsements = (genesis: AuthorityGenesis, regs: AuthorityRegisters, proposal: ProposalRegister): number =>
  countedVoices(genesis, regs, proposal).filter(([, , says]) => says === 'yes').length

/** Whether the word of the key `d` on a proposal counts now. Where a part of all decides, only of those who were here when it was made: they are who the part is taken of. */
export function mayVoice(genesis: AuthorityGenesis, regs: AuthorityRegisters, p: Pick<ProposalRegister, 'assertions' | 'fallback' | 'seats' | 'proposedAtMs'>, d: PrincipalId): boolean {
  if (p.fallback === true) return quorumApproves(genesis, regs, d, regs.quorum?.fallback)
  if (p.seats !== undefined) {
    const own = regs.seats.get(approverKey(regs, d))
    if (own === undefined || own.seat >= p.seats || own.since > startMinute(p.proposedAtMs)) return false
  }
  return quorumApproves(genesis, regs, d) || keyringVotes(genesis, regs, d, p.assertions)
}

/** What a device waiting for approval needs, where only the page's quorum can let it in (`approvalByProposal`). */
export interface ApprovalByProposal {
  readonly code: 'APPROVAL_BY_PROPOSAL'
  /** The waiting device, and the account it signed in as; null: it shows a seat in another log. */
  readonly principalHex: PrincipalId
  readonly accountId: string | null
  /** The pending proposal to let it in, once somebody made one. */
  readonly proposalId: string | null
  /** Approvers' accounts that confirmed it, that have to, and that are missing. */
  readonly endorsements: number
  /** Null: the voices stand in a domain of their own. */
  readonly threshold: number | null
  readonly missing: number | null
}

/**
 * Whether a waiting device can be let in only by a proposal of the page's quorum, and how far that is; null
 * when an admitter alone may (or nobody waits). It is so when its account is an approver on a page that takes
 * no sign-in's word, or holds, or would get with its role, what the quorum gates.
 */
export function approvalByProposal(genesis: AuthorityGenesis, regs: AuthorityRegisters, keyOrId: string): ApprovalByProposal | null {
  const principalHex = principalOf(keyOrId)
  const request = regs.joinRequests.get(principalHex)
  if (regs.quorum === null || (request?.accountId === undefined && request?.signIn === undefined)) return null
  const { approvers } = regs.quorum, gated = gatedCaps(regs.quorum), threshold = quorumThreshold(genesis, regs, regs.quorum)
  const state = authorityStateOf(genesis, regs)
  const subjects = request.accountId !== undefined ? [accountSubject(request.accountId)] : request.signIn!.lost.map(deviceSubjectOf)
  const role = request.accountId === undefined ? null : request.role ?? regs.defaultRole
  const approver = !trustsSignIn(regs) && subjects.some(subject => isApprover(state, regs, subject, approvers))
  if (!approver && !gated.some(cap => subjects.some(subject => canOn(state, subject, cap, PAGE, regs.timeMs)) || (role !== null && state.roleCaps(role)?.includes(cap) === true))) return null
  const pending = oldestFirst(regs.proposals, p => p.proposedAtMs).filter(([, p]) => p.assertions.some(a => a.relation === 'approve_join' && a.principalHex === principalHex))
    .map(([id, p]) => [id, proposalEndorsements(genesis, regs, p)] as const).sort(([, a], [, b]) => b - a)[0]
  const endorsements = pending?.[1] ?? 0
  return {
    code: 'APPROVAL_BY_PROPOSAL', principalHex, accountId: request.accountId ?? null, proposalId: pending?.[0] ?? null,
    endorsements, threshold, missing: threshold === null ? null : Math.max(0, threshold - endorsements),
  }
}

/** Drop lapsed proposals, then queue `proposal`, within the per-account and per-log bounds (as join requests). */
function queueProposal(proposals: Map<string, ProposalRegister>, id: string, proposal: ProposalRegister, nowMs: number): void {
  for (const [k, p] of proposals) if (lapsesMs(p) < nowMs) proposals.delete(k)
  proposals.set(id, proposal)
  // What has passed is the group's, and gives way to nothing
  const inOrder = () => latest(id, oldestFirst(proposals, p => p.proposedAtMs)).filter(([, p]) => p.passed === undefined)
  const mine = inOrder().filter(([, p]) => p.proposerKey === proposal.proposerKey)
  for (const [k] of mine.slice(0, Math.max(0, mine.length - MAX_PROPOSALS_PER_ACCOUNT))) proposals.delete(k)
  while (inOrder().length > MAX_PROPOSALS) {
    // The oldest proposal of those who hold the most
    const open = inOrder(), counts = new Map<string, number>()
    for (const [, p] of open) counts.set(p.proposerKey, (counts.get(p.proposerKey) ?? 0) + 1)
    const top = Math.max(...counts.values())
    proposals.delete(open.find(([, p]) => counts.get(p.proposerKey) === top)![0])
  }
}
/** After this nobody can go on with a proposal. */
const lapsesMs = (p: ProposalRegister): number => (p.passed === undefined ? p.expiresAtMs : p.passed.dueMs + MAX_PROPOSAL_TTL_MS)

export interface InviteRegister {
  readonly publicKeyHex: string
  /** The role it gives on the page (dominated by the inviter when it was created). */
  readonly role: string
  readonly maxUses: number
  /** When it was made: an older one brings nobody back who was removed since. */
  readonly madeAtMs: number
  readonly expiresAtMs: number
  readonly uses: number
  readonly revoked: boolean
  /**
   * Whom it gave its role: the account of whoever redeemed it (`acct:<id>`), or a device that is signed in as none (`pid:<id>`). Redeeming it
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

export class AuthorityRegisters {
  /** Every device key the page knows, by subject (`pid:<principal id>`), as hex. */
  readonly devices: Set<PrincipalId>
  /** The account each admitted device acts for (`admit` with an account, the creator's). */
  readonly accounts: Map<PrincipalId, string>
  /** Each admitted keyring's scope (`admit` with `keyringScope`): a label, not an account. */
  readonly keyringScopes: Map<PrincipalId, string>
  readonly keyringOwners: Map<PrincipalId, KeyringOwner>
  readonly removedKeyrings: Map<PrincipalId, RemovedKeyring>
  readonly settledJoins: Map<PrincipalId, boolean>
  issuers: readonly string[] | null = null
  readonly confirmedBy: Map<PrincipalId, PrincipalId>
  readonly returned: Map<PrincipalId, ReturnRegister>
  readonly revoked: Map<PrincipalId, RemovedKey>
  /** Grants by `grantKey` (the genesis's, then `grant`/`revoke_grant`). */
  readonly grants: Map<string, GrantRegister>
  /** Role definitions by name. */
  readonly roleDefs: Map<string, RoleDefinition>
  /** Declared program capabilities by name. */
  readonly capabilities: Map<string, CapabilityRegister>
  /** Group memberships by `groupMemberKey`. */
  readonly groupMembers: Map<string, GroupMemberRegister>
  /** Targets below which inheritance is cut. */
  readonly cuts: Set<string>
  /** The role an approval grants when it names none (`default_role`); null: an approval must name one. */
  defaultRole: string | null = null
  /**
   * What each topic that begins a domain sets itself, the rules, and names like `game/*` for those that begin right below. The registers `domain…`
   * are what it comes to (`followSettings`). `setSettings` writes it.
   */
  readonly settings: Map<string, SettingsOfTopic>
  /** The hosts that keep the log (`hosts`); null where it has only the one it was opened at. */
  hosts: readonly LogHost[] | null = null
  /** What changes only with an approval (`approval`); null: nothing. */
  approval: ApprovalRule | null = null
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
  /** Seals, as `${action}:${resource}`; never removed. */
  readonly seals: Set<string>
  /** Each device's published ML-KEM wrap public key (hex). */
  readonly wrapKeys: Map<PrincipalId, string>
  /** Invitations by id (sha256 of the invite key). */
  readonly invites: Map<string, InviteRegister>
  /** Each branch's current release. */
  readonly releases: Map<string, ReleaseRegister>
  /** Participant routes: key (`acct:…`, `pid:…`, `invite:…`, `link:…`, `default`) to branch. */
  readonly routes: Map<string, string>
  /** How signed-in devices join (`admission_mode`). */
  admissionMode: AdmissionMode = 'attested'
  /** Whom approval mode holds back (`approval_scope`). */
  approvalScope: ApprovalScope = 'unnamed'
  /** Attested devices waiting for approval while `admissionMode` is `approval`, by device. */
  readonly joinRequests: Map<PrincipalId, JoinRequest>
  /** Who may read each published branch (`branch_policy`); a branch without one is everyone's. */
  readonly branchPolicies: Map<string, BranchPolicy>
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
  readonly worksFor: Map<string, WorksFor>
  readonly acceptedKeys: Map<string, KeyHex>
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
  /** The page's governance quorum (`quorum`); null: holders act alone. */
  quorum: QuorumConfig | null = null
  /** Pending governance proposals by id, oldest first. */
  readonly proposals: Map<string, ProposalRegister>
  /** The log's recovery guardians (`guardians`); null: none. */
  guardians: LogGuardiansRegister | null = null
  /** Pending recovery requests by requesting device, oldest first. */
  readonly recoveryRequests: Map<PrincipalId, RecoveryRequestRegister>
  /** How much history the service keeps (`history_retention`); null: the default (`historyRetentionOf`). */
  historyRetention: HistoryRetention | null = null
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
  /** Registry entries' segments by name, oldest first (`registry_entry`). */
  readonly registry: Map<string, readonly RegistrySegment[]>
  /** The authority rule set's segments, oldest first (`authority_rules`; the genesis seeds the first). */
  authorityRules: readonly AuthorityRulesSegment[] = []
  /** Enrolled law checkers and liar bound (`law_policy`); null when none. */
  lawPolicy: LawPolicy | null = null
  /** Phase-1 anti-copying commitments (`law_commit`), keyed by `${shownId(program, law)}:${checker}`. */
  readonly lawCommits: Map<string, string>
  /** Shown `{ program, law }` rows (`law_show`, `law_convict`), keyed by `shownId(program, law)`. */
  readonly shown: Map<string, ShownRecord>

  #from: AuthorityRegisters | undefined
  /** The registers this one was cloned from, while they are still wanted. */
  get clonedFrom(): AuthorityRegisters | undefined { return this.#from }

  constructor(src?: AuthorityRegisters) {
    if (src === undefined) {
      this.devices = new LayeredSet()
      this.accounts = new LayeredMap()
      this.keyringScopes = new LayeredMap()
      this.keyringOwners = new LayeredMap()
      this.removedKeyrings = new LayeredMap()
      this.settledJoins = new LayeredMap()
      this.confirmedBy = new LayeredMap()
      this.returned = new LayeredMap()
      this.revoked = new LayeredMap()
      this.grants = new LayeredMap()
      this.roleDefs = new LayeredMap()
      this.capabilities = new LayeredMap()
      this.groupMembers = new LayeredMap()
      this.cuts = new LayeredSet()
      this.groups = new LayeredMap()
      this.bindings = new LayeredMap()
      this.seals = new LayeredSet()
      this.wrapKeys = new LayeredMap()
      this.invites = new LayeredMap()
      this.releases = new LayeredMap()
      this.routes = new LayeredMap()
      this.joinRequests = new LayeredMap()
      this.branchPolicies = new LayeredMap()
      this.staleGroups = new LayeredSet()
      this.joinGroups = new LayeredMap()
      this.removedPeople = new LayeredMap()
      this.worksFor = new LayeredMap()
      this.acceptedKeys = new LayeredMap()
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
    this.devices = cloneSet(src.devices)
    this.accounts = cloneMap(src.accounts)
    this.keyringScopes = cloneMap(src.keyringScopes)
    this.keyringOwners = cloneMap(src.keyringOwners)
    this.removedKeyrings = cloneMap(src.removedKeyrings)
    this.settledJoins = cloneMap(src.settledJoins)
    this.issuers = src.issuers
    this.confirmedBy = cloneMap(src.confirmedBy)
    this.returned = cloneMap(src.returned)
    this.revoked = cloneMap(src.revoked)
    this.grants = cloneMap(src.grants)
    this.roleDefs = cloneMap(src.roleDefs)
    this.capabilities = cloneMap(src.capabilities)
    this.groupMembers = cloneMap(src.groupMembers)
    this.cuts = cloneSet(src.cuts)
    this.defaultRole = src.defaultRole
    this.settings = cloneMap(src.settings)
    this.#domains = src.#domains
    this.hosts = src.hosts
    this.approval = src.approval
    this.timeMs = src.timeMs
    this.history = src.history
    this.groups = new LayeredMap()
    for (const [k, v] of src.groups) {
      this.groups.set(k, { currentEpoch: v.currentEpoch, startedMs: v.startedMs, left: v.left, epochs: new Map(v.epochs), pseudonyms: new Map(v.pseudonyms) })
    }
    this.bindings = cloneMap(src.bindings)
    this.#boundBy = new LayeredMap(src.#boundBy)
    this.#claims = new LayeredMap(src.#claims)
    this.seals = cloneSet(src.seals)
    this.wrapKeys = cloneMap(src.wrapKeys)
    this.invites = cloneMap(src.invites)
    this.releases = cloneMap(src.releases)
    this.routes = cloneMap(src.routes)
    this.admissionMode = src.admissionMode
    this.approvalScope = src.approvalScope
    this.joinRequests = cloneMap(src.joinRequests)
    this.branchPolicies = cloneMap(src.branchPolicies)
    this.staleGroups = cloneSet(src.staleGroups)
    this.circles = src.circles
    this.joinGroups = cloneMap(src.joinGroups)
    this.removedPeople = cloneMap(src.removedPeople)
    this.worksFor = cloneMap(src.worksFor)
    this.acceptedKeys = cloneMap(src.acceptedKeys)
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
    this.quorum = src.quorum
    this.proposals = cloneMap(src.proposals)
    this.guardians = src.guardians
    this.recoveryRequests = cloneMap(src.recoveryRequests)
    this.historyRetention = src.historyRetention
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
    this.authorityRules = src.authorityRules
    this.lawPolicy = src.lawPolicy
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

  isSealed(action: string, resource: string): boolean {
    return this.seals.has(`${action}:${resource}`)
  }

  /** Whether no binding may name `name` any more, nor change what it runs. */
  isBindSealed(name: string): boolean {
    return this.isSealed('bind', name) || this.isSealed('bind', this.templateOf(name) ?? '')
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

  /** The registers a genesis seeds: its creator's key, role definitions and grants. */
  static initial(genesis: AuthorityGenesis): AuthorityRegisters {
    const r = new AuthorityRegisters()
    const creator = deviceSubjectOf(genesis.creator)
    r.devices.add(principalOfSubject(creator))
    if (genesis.creatorAccountId !== undefined) r.accounts.set(principalOfSubject(creator), genesis.creatorAccountId)
    for (const role of genesisRoles(genesis)) r.roleDefs.set(role.name, role)
    // The creator owns the page: its account when it has one (its other devices too), else its key
    const owner = genesis.creatorAccountId !== undefined ? `acct:${genesis.creatorAccountId}` : creator
    r.grants.set(grantKey(owner, 'owner', PAGE), { subject: owner, role: 'owner', target: PAGE })
    for (const g of genesis.grants) r.grants.set(grantKey(g.subject, g.role, g.target), { subject: g.subject, role: g.role, target: g.target })
    for (const [topic, own] of Object.entries(genesis.settings ?? {})) r.setSettings(topic, own)
    const domains = genesis.settings === undefined ? [] : r.domains.all
    for (const d of domains) {
      r.domainFinality.set(d.domain, [finalityFrom(d, r.settings.get(d.domain)!, GENESIS_POSITION, NO_STEP)])
      r.domainPrivacy.set(d.domain, [{ from: GENESIS_POSITION, privacy: d.privacy }])
      r.domainUses.set(d.domain, [{ from: GENESIS_POSITION, uses: d.uses }])
    }
    for (const [name, entry] of STANDARD_REGISTRY) r.registry.set(name, [{ from: GENESIS_POSITION, ...entry }])
    r.registry.set(DEFAULT_INTERPRETER, [{ from: GENESIS_POSITION, registry: 'interpreter', ref: genesis.interpreter, profile: REDUCER_SANDBOX_PROFILE }])
    // A sequence verifier only where a domain starts under it
    for (const d of domains) {
      const entry = isSequencePolicy(d.finality.policy) ? SEQUENCE_REGISTRY.get(d.finality.verifier) : undefined
      if (entry !== undefined) r.registry.set(d.finality.verifier, [{ from: GENESIS_POSITION, ...entry }])
    }
    r.authorityRules = [{ from: GENESIS_POSITION, rules: genesis.authorityRules }]
    seedSigners(r, genesis)
    let first = FIRST_SEATS.get(genesis)
    if (first === undefined) {
      for (const [name, cohort] of firstCohorts()) r.cohorts.set(name, cohort)
      numberCohorts(r.cohorts, memberIndex(r).changes.named)
      const { program, facts } = authorityEvaluationInput(genesis, r)
      settleRights(genesis, undefined, r, buildAuthorityState(genesis, r, evaluateProgram(program, { facts })), { id: sha256Sync(utf8(`chronolog/first-seats/v1\0${genesis.logId}`)), fresh: [] })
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
      issuers: this.issuers,
      confirmedBy: this.confirmedBy,
      returned: this.returned,
      revoked: this.revoked,
      grants: this.grants,
      roleDefs: this.roleDefs,
      capabilities: this.capabilities,
      groupMembers: this.groupMembers,
      cuts: this.cuts,
      defaultRole: this.defaultRole,
      settings: this.settings,
      hosts: this.hosts,
      approval: this.approval,
      timeMs: this.timeMs,
      history: this.history,
      groups: this.groups,
      bindings: this.bindings,
      seals: this.seals,
      wrapKeys: this.wrapKeys,
      invites: this.invites,
      releases: this.releases,
      routes: this.routes,
      admissionMode: this.admissionMode,
      approvalScope: this.approvalScope,
      joinRequests: this.joinRequests,
      staleGroups: this.staleGroups,
      circles: this.circles,
      branchPolicies: this.branchPolicies,
      joinGroups: this.joinGroups,
      removedPeople: this.removedPeople,
      worksFor: this.worksFor,
      acceptedKeys: this.acceptedKeys,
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
      quorum: this.quorum,
      proposals: this.proposals,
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
      authorityRules: this.authorityRules,
      lawPolicy: this.lawPolicy,
      lawCommits: this.lawCommits,
      shown: this.shown,
    }
  }

  static fromRecord(record: AuthorityRegistersRecord): AuthorityRegisters {
    const r = new AuthorityRegisters()
    for (const v of record.devices) r.devices.add(v)
    for (const [k, v] of record.accounts) r.accounts.set(k, v)
    for (const [k, v] of record.keyringScopes) r.keyringScopes.set(k, v)
    for (const [k, v] of record.keyringOwners) r.keyringOwners.set(k, v)
    for (const [k, v] of record.removedKeyrings) r.removedKeyrings.set(k, v)
    for (const [k, v] of record.settledJoins) r.settledJoins.set(k, v)
    r.issuers = record.issuers
    for (const [k, v] of record.confirmedBy) r.confirmedBy.set(k, v)
    for (const [k, v] of record.returned) r.returned.set(k, v)
    for (const [k, v] of record.revoked) r.revoked.set(k, v)
    for (const [k, v] of record.grants) r.grants.set(k, v)
    for (const [k, v] of record.roleDefs) r.roleDefs.set(k, v)
    for (const [k, v] of record.capabilities) r.capabilities.set(k, v)
    for (const [k, v] of record.groupMembers) r.groupMembers.set(k, v)
    for (const v of record.cuts) r.cuts.add(v)
    r.defaultRole = record.defaultRole
    for (const [k, v] of record.settings) r.setSettings(k, v)
    r.hosts = record.hosts
    r.approval = record.approval
    r.timeMs = record.timeMs
    r.history = record.history
    for (const [k, v] of record.groups) r.groups.set(k, v)
    for (const v of record.bindings.values()) r.setBinding(v)
    for (const v of record.seals) r.seals.add(v)
    for (const [k, v] of record.wrapKeys) r.wrapKeys.set(k, v)
    for (const [k, v] of record.invites) r.invites.set(k, v)
    for (const [k, v] of record.releases) r.releases.set(k, v)
    for (const [k, v] of record.routes) r.routes.set(k, v)
    r.admissionMode = record.admissionMode
    r.approvalScope = record.approvalScope
    for (const [k, v] of record.joinRequests) r.joinRequests.set(k, v)
    for (const [k, v] of record.branchPolicies) r.branchPolicies.set(k, v)
    for (const v of record.staleGroups) r.staleGroups.add(v)
    r.circles = record.circles
    for (const [k, v] of record.joinGroups) r.joinGroups.set(k, v)
    for (const [k, v] of record.removedPeople) r.removedPeople.set(k, v)
    for (const [k, v] of record.worksFor) r.worksFor.set(k, v)
    for (const [k, v] of record.acceptedKeys) r.acceptedKeys.set(k, v)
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
    r.quorum = record.quorum
    for (const [k, v] of record.proposals) r.proposals.set(k, v)
    r.guardians = record.guardians
    for (const [k, v] of record.recoveryRequests) r.recoveryRequests.set(k, v)
    r.historyRetention = record.historyRetention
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
    r.authorityRules = record.authorityRules
    r.lawPolicy = record.lawPolicy
    for (const [k, v] of record.lawCommits) r.lawCommits.set(k, v)
    for (const [k, v] of record.shown) r.shown.set(k, v)
    return r
  }

  /** Account a device acts for, when one is known. */
  accountOf(deviceHex: string): string | undefined {
    return this.accounts.get(principalOf(deviceHex))
  }
}

// ---------------------------------------------------------------------------
// Evaluating the rule set: one incremental engine per rule set and log
// ---------------------------------------------------------------------------

const authorityEngines = new Map<string, IncrementalDatalogViews>()

/** The rule set in force over `regs`: the last segment that has begun by the registers' authority time. */
export function authorityRulesOf(regs: Pick<AuthorityRegistersRecord, 'authorityRules' | 'timeMs'>): AuthorityRuleSet {
  const segments = regs.authorityRules ?? []
  let seg: AuthorityRulesSegment | undefined
  for (const s of segments) if (s.from <= (regs.timeMs ?? 0) || s === segments[0]) seg = s
  const ref = seg?.rules ?? STANDARD_AUTHORITY_RULES_REF
  if (ref === STANDARD_AUTHORITY_RULES_REF) return authorityRuleSet(ref, STANDARD_AUTHORITY_RULES)
  if (seg?.source === undefined) throw new Error(`PROGRAM_BODY_NOT_INLINE: no source for rule set ${ref}`)
  return authorityRuleSet(ref, seg.source)
}

function engineFor(rules: AuthorityRuleSet, logId: string): IncrementalDatalogViews {
  const key = `${rules.ref}:${logId}`
  let engine = authorityEngines.get(key)
  if (engine === undefined) {
    if (authorityEngines.size >= 128) {
      const oldest = authorityEngines.keys().next().value
      if (oldest !== undefined) authorityEngines.delete(oldest)
    }
    engine = new IncrementalDatalogViews(rules.analyzed, {})
    authorityEngines.set(key, engine)
  }
  return engine
}

/** The counters a test reads to bound the work of evaluating authority (`resetAuthorityEvaluationCounters`). */
export const authorityEvaluationCounters = { evaluations: 0, baseTuples: 0 }
export function resetAuthorityEvaluationCounters(): void {
  authorityEvaluationCounters.evaluations = 0
  authorityEvaluationCounters.baseTuples = 0
}

/**
 * Evaluate the rule set in force over the registers with the incremental engine (parsed strata
 * reused, only base-fact deltas applied each step). An engine left inconsistent by a failed step
 * is dropped and rebuilt from the registers; any other failure leaves it as it was.
 */
export function evaluateAuthority(genesis: AuthorityGenesis, regs: AuthorityRegisters): ReferenceResult {
  const rules = authorityRulesOf(regs)
  const input = authorityEvaluationInput(genesis, regs, rules)
  authorityEvaluationCounters.evaluations++
  for (const tuples of Object.values(input.facts)) authorityEvaluationCounters.baseTuples += tuples.length
  try {
    return engineFor(rules, genesis.logId).syncBaseFactsSync(input.facts, {})
  } catch (err) {
    if (!(err instanceof DatalogEnginePoisonedError)) throw err
    authorityEngines.delete(`${rules.ref}:${genesis.logId}`)
    return engineFor(rules, genesis.logId).syncBaseFactsSync(input.facts, {})
  }
}

/**
 * Per-fold incremental Datalog session for `evaluateLogAuthority` / `replayAuthority`:
 * - Owns a dedicated `IncrementalDatalogViews` (no cross-peer thrash on the global cache).
 * - Applies the exact `grant` / `group_member` / `role_cap` deltas under the standard rule set. A rule
 *   set reads sets of people and roles only, so somebody's own grant or membership is no delta.
 * - Serves O(1) live indexed lookups via `liveLookup` without cloning `TupleSet`s or rebuilding
 *   hash-trie indexes on every intermediate fact; snapshots `ReferenceResult` once at the end.
 */
export class AuthorityFoldSession {
  readonly #genesis: AuthorityGenesis
  #rules: AuthorityRuleSet
  #engine: IncrementalDatalogViews
  readonly liveLookup: Pick<ReferenceResult, 'lookup'>

  constructor(genesis: AuthorityGenesis, initial: AuthorityRegisters) {
    this.#genesis = genesis
    this.#rules = authorityRulesOf(initial)
    this.#engine = new IncrementalDatalogViews(this.#rules.analyzed, {})
    const input = authorityEvaluationInput(genesis, initial, this.#rules)
    authorityEvaluationCounters.evaluations++
    for (const tuples of Object.values(input.facts)) authorityEvaluationCounters.baseTuples += tuples.length
    this.#engine.syncBaseFactsSync(input.facts, {})
    this.liveLookup = {
      lookup: (relation, arity, columns, values) => this.#engine.liveLookup(relation, arity, columns, values),
    }
  }

  #rebuild(regs: AuthorityRegisters): void {
    this.#rules = authorityRulesOf(regs)
    this.#engine = new IncrementalDatalogViews(this.#rules.analyzed, {})
    const input = authorityEvaluationInput(this.#genesis, regs, this.#rules)
    this.#engine.syncBaseFactsSync(input.facts, {})
  }

  /** Goes on from `prev` to `next`; the result goes back. */
  advance(prev: AuthorityRegisters, next: AuthorityRegisters): () => void {
    const nextRules = authorityRulesOf(next)
    if (nextRules.ref === STANDARD_AUTHORITY_RULES_REF && this.#rules.ref === STANDARD_AUTHORITY_RULES_REF) {
      const { inserts, retractions } = standardDelta(prev, next)
      const delta = [...Object.values(inserts), ...Object.values(retractions)].reduce((n, tuples) => n + tuples.length, 0)
      if (delta === 0) return () => undefined
      authorityEvaluationCounters.evaluations++
      authorityEvaluationCounters.baseTuples += delta
      try {
        this.#engine.applyDeltaSync({ inserts, retractions }, {})
      } catch (err) {
        if (!(err instanceof DatalogEnginePoisonedError)) throw err
        this.#rebuild(next)
      }
      return () => {
        try {
          this.#engine.applyDeltaSync({ inserts: retractions, retractions: inserts }, {})
        } catch {
          this.#rebuild(prev)
        }
      }
    }

    const prevRules = this.#rules
    const prevEngine = this.#engine
    const input = authorityEvaluationInput(this.#genesis, next, nextRules)
    authorityEvaluationCounters.evaluations++
    for (const tuples of Object.values(input.facts)) authorityEvaluationCounters.baseTuples += tuples.length
    if (nextRules.ref !== this.#rules.ref) {
      this.#rules = nextRules
      this.#engine = new IncrementalDatalogViews(nextRules.analyzed, {})
      this.#engine.syncBaseFactsSync(input.facts, {})
      return () => {
        this.#rules = prevRules
        this.#engine = prevEngine
      }
    }
    try {
      this.#engine.syncBaseFactsSync(input.facts, {})
    } catch (err) {
      if (!(err instanceof DatalogEnginePoisonedError)) throw err
      this.#rebuild(next)
    }
    return () => {
      try {
        const back = authorityEvaluationInput(this.#genesis, prev, prevRules)
        this.#engine.syncBaseFactsSync(back.facts, {})
      } catch {
        this.#rebuild(prev)
      }
    }
  }

  snapshot(): ReferenceResult {
    return this.#engine.toReferenceResult()
  }
}

/** What the standard rule set's inputs lose and gain from `prev` to `next`, by relation. */
function standardDelta(prev: AuthorityRegisters, next: AuthorityRegisters): { readonly inserts: Record<string, DatalogTuple[]>; readonly retractions: Record<string, DatalogTuple[]> } {
  const inserts: Record<string, DatalogTuple[]> = {}, retractions: Record<string, DatalogTuple[]> = {}
  const compare = <T>(relation: string, was: readonly T[], now: readonly T[], tuple: (row: T) => DatalogTuple): void => {
    const [a, b] = [new Set(was.map(String)), new Set(now.map(String))]
    const [gone, come] = [was.filter(row => !b.has(String(row))), now.filter(row => !a.has(String(row)))]
    if (gone.length > 0) (retractions[relation] ??= []).push(...gone.map(tuple))
    if (come.length > 0) (inserts[relation] ??= []).push(...come.map(tuple))
  }
  const [a, b] = [memberIndex(prev), memberIndex(next)]
  for (const key of keysChanged(a.setGrants, b.setGrants)) {
    const [subject, target] = key.split('\u0000') as [string, string]
    compare('grant', a.setGrants.get(key) ?? [], b.setGrants.get(key) ?? [], ([role, until]) => [sv(subject), sv(role), sv(target), vInt(until)])
  }
  for (const cohort of keysChanged(prev.cohorts, next.cohorts)) {
    const direct = directGrant(cohort)
    if (direct !== null && !prev.cohorts.has(cohort)) (inserts['grant'] ??= []).push([sv(cohort), sv(direct.role), sv(direct.target), vInt(NEVER)])
  }
  const nested = (m: GroupMemberRegister | undefined): readonly (readonly [string, string, number])[] =>
    (m === undefined || isSomebody(m.member) ? [] : [[m.group, m.member, m.untilMs ?? NEVER]])
  for (const key of keysChanged(prev.groupMembers, next.groupMembers)) {
    compare('group_member', nested(prev.groupMembers.get(key)), nested(next.groupMembers.get(key)), ([g, m, until]) => [sv(g), sv(m), vInt(until)])
  }
  for (const name of keysChanged(prev.roleDefs, next.roleDefs)) {
    compare('role_cap', prev.roleDefs.get(name)?.caps ?? [], next.roleDefs.get(name)?.caps ?? [], cap => [sv(name), sv(cap)])
  }
  return { inserts, retractions }
}

/** The parent of every target the page names (`target_parent`), and of theirs, for a rule set that reads it. */
function targetParentsOf(regs: AuthorityRegisters): (readonly [string, string])[] {
  const domainOf = (name: string): string => regs.domainOf(name), hasSettings = (name: string): boolean => regs.settings.has(name)
  const parents = new Map<string, string>()
  const add = (target: string): void => {
    for (let t = target; !parents.has(t);) {
      const parent = targetParent(t, domainOf, hasSettings)
      if (parent === null) return
      parents.set(t, parent)
      t = parent
    }
  }
  for (const domain of regs.domainFinality.keys()) add(topicTarget(domain))
  for (const b of regs.bindings.values()) for (const t of b.topics) add(topicTarget(t))
  // A right on one topic that a command made
  for (const g of regs.grants.values()) add(g.target)
  for (const target of regs.cuts) add(target)
  for (const g of regs.groups.keys()) add(keysTarget(g))
  for (const b of regs.releases.keys()) add(branchTarget(b))
  return [...parents].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
}

/**
 * The rule set and the base facts `evaluateAuthority` feeds it: a from-scratch
 * `evaluateProgram(program, { facts })` is the oracle its incremental result must equal. Expiry
 * is never a fact: `until` columns are compared at lookup (docs/AUTHORITY_MODEL.md §10).
 */
export function authorityEvaluationInput(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  rules: AuthorityRuleSet = authorityRulesOf(regs),
): { readonly program: AnalyzedProgram; readonly facts: Record<string, DatalogTuple[]> } {
  const { leading, memberOf } = memberIndex(regs)
  const data: AuthorityInputData = {
    grants: setGrants(regs),
    direct: [...regs.cohorts.keys()].filter(c => directGrant(c) !== null),
    roles: [...regs.roleDefs.values()],
    groupMembers: [...leading.keys()].flatMap(set => (memberOf.get(set) ?? []).map(([group, until]) => [group, set, until] as const)),
    cuts: [...regs.cuts],
    // Every topic is one, and the standard rules read none
    targetParents: rules.inputs.has('target_parent') ? targetParentsOf(regs) : [],
  }
  return { program: rules.analyzed, facts: authorityInputFacts(data, rules.inputs) }
}

export type AuthorityRejection =
  | 'AUTHORITY_INVALID_SIGNATURE'
  | 'AUTHORITY_WRONG_TARGET'
  | 'AUTHORITY_MALFORMED'
  | 'AUTHORITY_UNAUTHORIZED'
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
  | 'AUTHORITY_OPEN_ROLE_REJECTED'
  /** A change that would leave no one governing the page for good (the non-bricking probe). */
  | 'AUTHORITY_UNGOVERNABLE'
  /** A grant of only `read` below an inheritance cut in a public domain: make it private instead. */
  | 'AUTHORITY_READ_NOT_PRIVATE'
  /** A grant of `anchor` to an unbounded subject. */
  | 'AUTHORITY_ANCHOR_UNBOUNDED'
  /** A pinned hook of the rule set in force (`authorize` or `post`) answered anything but 1. */
  | 'AUTHORITY_HOOK_REFUSED'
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
  /** What the log's `approval` guards changes only so (docs/APPROVALS.md). */
  | 'APPROVAL_REQUIRED'
  /** An `approval` that nobody could give. */
  | 'APPROVAL_NOBODY'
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
  | 'AUTHORITY_QUORUM_REQUIRED'
  | 'AUTHORITY_QUORUM_LOCKOUT'
  /** One of a person's devices acted against another that came back with their keyring after it. */
  | 'AUTHORITY_DEVICE_RETURNED'
  | 'AUTHORITY_WORKS_FOR'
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
  /** A keyring (`admit` with `keyringScope`) acts for no account; it keeps its scope until removed. */
  | 'AUTHORITY_KEYRING_ACCOUNT'
  | 'AUTHORITY_KEYRING_SCOPE'
  /** A domain relation names a domain the log does not declare. */
  | 'AUTHORITY_UNKNOWN_DOMAIN'
  /** A lane and a finality verifier that do not go together (one fact changes both). */
  | 'DOMAIN_LANE_FINALITY_MISMATCH'
  /** A key that orders a domain, or did, would be a device, hold a role or a group, or sign something else. */
  | 'ORDERING_KEY_IN_USE'
  /** A rule set or hook named by ref only: the authority fold evaluates nothing it does not hold. */
  | 'PROGRAM_BODY_NOT_INLINE'
  /** An inline program body that does not hash to the ref its fact names. */
  | 'PROGRAM_BODY_MISMATCH'
  /** An inline program body over its size limit. */
  | 'PROGRAM_BODY_TOO_LARGE'

export type AuthorityApplyResult =
  | { readonly ok: true; readonly registers: AuthorityRegisters; readonly evaluation: ReferenceResult }
  | { readonly ok: false; readonly code: AuthorityRejection; readonly reason: string }

export type AuthorityRejected = Extract<AuthorityApplyResult, { readonly ok: false }>
const reject = (code: AuthorityRejection, reason: string): AuthorityRejected => ({ ok: false, code, reason })

/** Why `name` cannot be used as a `kind` program at `position` (`REGISTRY_NAME_UNKNOWN`), or null. */
function registryNameRefusal(regs: AuthorityRegisters, name: string, kind: RegistryKind, position: number): AuthorityRejected | null {
  const entry = registryAt(regs, name, position)
  if (entry === undefined) return reject('REGISTRY_NAME_UNKNOWN', `no registry entry ${name}`)
  if (entry.registry !== kind) return reject('REGISTRY_NAME_UNKNOWN', `${name} is a ${entry.registry} entry, not a ${kind} one`)
  return null
}

/**
 * Why a binding in `domain` cannot run under interpreter `name` at `position`, or null: it must be an
 * 'interpreter' entry (`REGISTRY_NAME_UNKNOWN`) the domain lists (`REGISTRY_NAME_UNLISTED`).
 */
export function interpreterRefusal(regs: AuthorityRegisters, name: string, domain: string, position: number): AuthorityRejected | null {
  return registryNameRefusal(regs, name, 'interpreter', position) ?? usesRefusal(domainUsesAt(regs, domain, position), name, domain)
}

/** Why a domain whose listed names are `uses` cannot name `name` (`REGISTRY_NAME_UNLISTED`), or null. */
function usesRefusal(uses: readonly string[] | undefined, name: string, domain: string): AuthorityRejected | null {
  return uses?.includes(name) === true ? null : reject('REGISTRY_NAME_UNLISTED', `${domain} does not list ${name}`)
}

const settlesSingly = (regs: AuthorityRegisters, domain: string): boolean => { const first = regs.domainFinality.get(domain)?.[0]; return first !== undefined && settlesTopics(first.verifier) }

/** Why `domain` cannot become final under `binding` from `position` on, or null. What it uses from then on stands in the registers already. */
function finalityRefusal(regs: AuthorityRegisters, domain: string, { verifier, policy }: VerifierBinding, position: number): AuthorityRejected | null {
  const before = regs.domainFinality.get(domain)?.[0]?.verifier
  if (domain === AUTHORITY_DOMAIN && before !== undefined && isSequencePolicy(policy) !== isSequencePolicy(before.policy)) return reject('AUTHORITY_MALFORMED', 'whether somebody orders the rules, or voters close them, is chosen at the start of the log')
  if (before !== undefined && topicTimes(before) !== topicTimes({ verifier, policy })) return reject('AUTHORITY_MALFORMED', `whether ${domain} settles each topic by itself, and when topics close, is chosen at its start`)
  // Who is there the authority settles, by its own votes
  const present = domain === AUTHORITY_DOMAIN ? null : settlementOf({ policy })?.oneLiarIn ?? null
  if (present !== null && settlementOf(regs.domainFinality.get(AUTHORITY_DOMAIN)?.at(-1)?.verifier ?? { policy: 'none' })?.oneLiarIn !== present) return reject('AUTHORITY_MALFORMED', 'members vote while they are there only where they do so in the authority too')
  // The verifier is a 'finality' registry name, listed by the domain, where the binding starts
  const named = registryNameRefusal(regs, verifier, 'finality', position) ?? usesRefusal(domainUsesAt(regs, domain, position), verifier, domain)
  if (named !== null) return named
  // The program that name runs judges certificates of the policy's kind, or votes
  const { profile } = registryAt(regs, verifier, position)!
  return (isSequencePolicy(policy) ? profile !== sequenceProfile(policy.kind) : SEQUENCE_KINDS.some(kind => profile === sequenceProfile(kind)))
    ? reject('DOMAIN_LANE_FINALITY_MISMATCH', `${verifier} runs ${profile}`) : null
}

/** Why an inline program body cannot stand for `ref` (`checkInlineProgram`), or null. */
function inlineBodyRefusal(ref: string, bytes: Uint8Array, maxBytes: number): AuthorityRejected | null {
  try {
    checkInlineProgram(ref, bytes, maxBytes)
    return null
  } catch (err) {
    const code = err instanceof Error && err.message === 'PROGRAM_BODY_TOO_LARGE' ? 'PROGRAM_BODY_TOO_LARGE' : 'PROGRAM_BODY_MISMATCH'
    return reject(code, `the inline body does not stand for ${ref}`)
  }
}

/**
 * The state `author` acts in while applying a proposal its quorum reached: it holds every gated
 * capability on the page (the approvers together act as one holder of them).
 */
function withQuorumCaps(state: AuthorityState, author: string, gated: readonly string[]): AuthorityState {
  const who = actsAs(state, author), held = state.withheld(author)
  const rest = held === null ? null : new Set([...held].filter(cap => !gated.includes(cap)))
  const withheld = rest !== null && rest.size > 0 ? rest : null
  return {
    ...state,
    withheld: d => (d === author ? withheld : state.withheld(d)),
    directOf: w => (w === who ? [...state.directOf(w), [QUORUM, NEVER] as const] : state.directOf(w)),
    subjectCap: (s, cap, t) => (s === QUORUM ? (t === PAGE && gated.includes(cap) ? [NEVER] : []) : state.subjectCap(s, cap, t)),
    subjectCapsOn: (s, t) => (s === QUORUM ? (t === PAGE ? gated.map(c => [c, NEVER] as const) : []) : state.subjectCapsOn(s, t)),
    subjectCapsOf: s => (s === QUORUM ? gated.map(c => [c, PAGE, NEVER] as const) : state.subjectCapsOf(s)),
  }
}
/** What the approvers of a proposal hold together. No list gives a role without a name, so nobody is in it otherwise. */
const QUORUM = 'direct:quorum'

const digestsOf = (a: { readonly changingHex: string; readonly lastingHex: string | null }): SeatDigests =>
  ({ changing: hexToBytes(a.changingHex), ...(a.lastingHex !== null ? { lasting: hexToBytes(a.lastingHex) } : {}) })

/**
 * Bring the seats, cohorts and audiences of `next` up to date with a fact, once its rights are worked out
 * (`after`). Returns somebody whose devices and cohorts are more than a seat has room for.
 */
function settleRights(genesis: AuthorityGenesis, before: AuthorityRegisters | undefined, next: AuthorityRegisters, after: AuthorityState, fact: {
  readonly id: Uint8Array
  readonly fresh: readonly string[]
  readonly again?: Iterable<string>
  readonly secrets?: ReadonlyMap<string, SeatDigests>
  readonly offered?: ReadonlyMap<string, SeatDigests>
  readonly anew?: ReadonlySet<string>
  readonly declared?: ReadonlyMap<string, AudienceQuestion | undefined>
}): string | null {
  const members = memberIndex(next)
  const { people, ways } = members.changes, joins = before === undefined ? [] : [...keysChanged(before.settledJoins, next.settledJoins)].map(d => personOf(next, deviceSubjectOf(d)))
  return settleSeats(next, before === undefined ? { state: after, knows: () => false, onSignIn: () => false } : seatSide(before), { ...seatSide(next), state: after }, members, {
    id: fact.id,
    atMs: next.timeMs,
    people: new Set([...people, ...joins, ...fact.again ?? [], ...fact.secrets?.keys() ?? [], ...fact.offered?.keys() ?? [], ...fact.anew ?? []]),
    secrets: fact.secrets ?? new Map(),
    offered: fact.offered ?? new Map(),
    anew: fact.anew ?? new Set(),
    ways: ways || before === undefined || leadsElsewhere(before, next),
    fresh: fact.fresh,
    declared: fact.declared ?? new Map(),
    roles: next.roleDefs,
  })
}

/** Whether what a set of people is granted may count for something else now: by a role, a cut, a rule set, or who reads a domain. */
function leadsElsewhere(before: AuthorityRegisters, next: AuthorityRegisters): boolean {
  const some = <K>(keys: Iterable<K>, differs: (key: K) => boolean = () => true): boolean => { for (const key of keys) if (differs(key)) return true; return false }
  const isPrivate = (regs: AuthorityRegisters, domain: string): boolean => (domainPrivacyAt(regs, domain, regs.timeMs)?.content ?? 'public') !== 'public'
  return some(keysChanged(before.roleDefs, next.roleDefs)) || some(keysChanged(before.cuts, next.cuts)) || authorityRulesOf(before) !== authorityRulesOf(next) ||
    before.settings.size !== next.settings.size || (next.readersMs > before.timeMs && some(next.domainPrivacy.keys(), d => isPrivate(before, d) !== isPrivate(next, d)))
}

/**
 * The keys of the people that a fact is about: only they may count for the quorum in `next` as they did not in `regs`, or the other way round. Null: it
 * may be anybody, since a rule changed that says who decides. So whoever comes in costs the same in a page of ten and of ten thousand.
 */
function touchedKeys(genesis: AuthorityGenesis, regs: AuthorityRegisters, next: AuthorityRegisters): Set<PrincipalId> | null {
  const { changes: { people, ways }, devices } = memberIndex(next)
  if (ways || regs.quorum !== next.quorum || next.quorum?.approvers === 'signers' || authorityRulesOf(next).ref !== STANDARD_AUTHORITY_RULES_REF || leadsElsewhere(regs, next)) return null
  const out = new Set<PrincipalId>(), before = memberIndex(regs).devices
  for (const who of people) {
    const keys = [who, ...devices.get(who)?.keys() ?? [], ...before.get(who)?.keys() ?? []].filter(key => key.startsWith('pid:'))
    // Somebody without a device here is one of all who decide, too (`electorate`)
    if (keys.length === 0 && [...regs.accounts.values()].some(account => accountSubject(account) === who)) return null
    for (const key of keys) out.add(principalOfSubject(key))
  }
  return out
}
/** Every account that has a device here, or that a grant or a group names. */
const accountsNamed = (regs: AuthorityRegisters): Set<string> => new Set([...[...regs.accounts.values()].map(accountSubject), ...[...regs.grants.values()].map(g => g.subject), ...[...regs.groupMembers.values()].map(m => m.member)]
  .filter(s => subjectKind(s) === 'account'))
/** Whether whoever decides may be others in `next` than in `regs`, as far as `touchedKeys` tells. */
const decidedByOthers = (genesis: AuthorityGenesis, regs: AuthorityRegisters, next: AuthorityRegisters, touched: ReadonlySet<PrincipalId> | null): boolean =>
  touched === null || [...touched].some(d => [regs.quorum?.approvers, regs.quorum?.fallback].some(by => by !== undefined && (quorumApproves(genesis, regs, d, by) !== quorumApproves(genesis, next, d, by) ||
    (quorumApproves(genesis, next, d, by) && approverKey(regs, d) !== approverKey(next, d)))))

/** Whether adding `member` to `group` would close a cycle or nest groups deeper than `MAX_GROUP_DEPTH`. */
function groupNestingProblem(members: ReadonlyMap<string, GroupMemberRegister>, group: string, member: string): string | null {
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

/** Whether `account` (with organization `groups`) is named by the page: some subject it acts as, besides `@anyone` and `@signed-in`, holds `read` somewhere. */
function namesAccount(state: AuthorityState, device: string, at: number): boolean {
  // Neither does a group that takes in every sign-in or any key name anyone
  const named: AuthorityState = { ...state, groupsOf: s => (s === ANYONE || s === SIGNED_IN ? [] : state.groupsOf(s)) }
  for (const s of subjectsOf(named, device, at)) {
    if (s === device || s === ANYONE || s === SIGNED_IN) continue
    if (state.subjectCapsOf(s).some(([cap, , until]) => cap === 'read' && at <= until)) return true
  }
  return false
}

/** Per register snapshot and group: the first expiry after its current epoch started that took a reader's key read away. */
const EPOCH_EXPIRIES = new WeakMap<AuthorityRegisters, Map<string, number>>()

/**
 * Whether content authored at `t` under `group`'s epoch `epoch` reaches a reader whose read on the
 * group's keys expired before `t`. `regs` are the registers in force at `t`, and `stateOf` gives
 * their authority state (built only when an expiry lies in range). Only the current epoch is judged (under an older one
 * nothing is written any more, a newer one started after `t`): it expired when some device that could read the keys when it started
 * cannot after a grant's or a membership's `until` that came since, however quiet the log was
 * meanwhile. Revocations mark the group stale instead (`staleGroups`). A writer starts the next
 * epoch first (any writer may, `group_epoch`), so content sealed under an expired epoch comes only
 * from a stale client: the service and peers refuse it (`EPOCH_EXPIRED`) and the writer rewraps it.
 * Costs a search of the sorted expiries unless one lies in range; the roster check is memoized.
 */
export function epochReaderExpired(stateOf: () => AuthorityState, regs: AuthorityRegisters, group: string, epoch: string, t: number): boolean {
  const g = regs.groups.get(group)
  if (g === undefined || g.currentEpoch !== epoch) return false
  const expiries = endsOf(regs)
  if (!expiryPassed(expiries, g.startedMs, t)) return false
  let perGroup = EPOCH_EXPIRIES.get(regs)
  if (perGroup === undefined) EPOCH_EXPIRIES.set(regs, perGroup = new Map<string, number>())
  let first = perGroup.get(group)
  if (first === undefined) {
    first = Number.POSITIVE_INFINITY
    const state = stateOf()
    const target = `keys:${group}`
    const readers = [...authorityPrincipals(regs)].map(deviceSubjectOf).filter(s => canOn(state, s, 'read', target, g.startedMs))
    let lo = 0
    let hi = expiries.length
    while (lo < hi) {
      const mid = (lo + hi) >>> 1
      if (expiries[mid]! < g.startedMs) lo = mid + 1
      else hi = mid
    }
    for (let i = lo; i < expiries.length && readers.length > 0; i++) {
      const u = expiries[i]!
      if (readers.some(s => !canOn(state, s, 'read', target, u + 1))) {
        first = u
        break
      }
    }
    perGroup.set(group, first)
  }
  return t > first
}

/**
 * How many expiries of `regs` lie before authority time `at` (a right holds through its own expiry).
 * Between two authority facts, rights change only where this number does.
 */
export function expiriesBefore(regs: AuthorityRegisters, at: number): number {
  const expiries = endsOf(regs)
  let lo = 0
  for (let hi = expiries.length; lo < hi;) {
    const mid = (lo + hi) >> 1
    if (expiries[mid]! < at) lo = mid + 1
    else hi = mid
  }
  return lo
}

/** Whether some expiry `u` in sorted `expiries` passed between authority times `from` and `to`: `from <= u < to`. */
function expiryPassed(expiries: readonly number[], from: number, to: number): boolean {
  if (from >= to) return false
  let lo = 0
  let hi = expiries.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (expiries[mid]! < from) lo = mid + 1
    else hi = mid
  }
  return lo < expiries.length && expiries[lo]! < to
}

/** Where a domain's source stands in `domainSources`. A source's name has no slash. */
export const domainSourceKey = (domain: string, name: string): string => `${name}/${domain}`

/** Assertions that can take `read` away from someone (then key groups may need a new epoch). */
const NARROWING: ReadonlySet<string> = new Set([
  'admit', 'revoke_device', 'revoke_keyring', 'grant', 'revoke_grant', 'role', 'group_member', 'target_policy', 'ban',
  'guardians', 'authority_rules', 'recover', 'settings', 'propose', 'voice', 'carry_out', 'outcome', 'remove_person', 'responsible', 'accept', 'source',
])

/** Whether some device of `account` is in already. */
const isIn = (state: AuthorityState, account: string): boolean => state.devicesOf(account).some(d => !state.isRevoked(d))

/** Whose capabilities `a` takes away without the author having to govern, and from when on: at once, or from a nearer end. */
function endedBy(regs: AuthorityRegisters, a: Said, at: number): readonly { readonly subject: string; readonly fromMs: number }[] {
  const nearer = (subject: string, prior: { readonly untilMs?: number } | undefined, untilMs: number | undefined) =>
    prior === undefined || untilMs === undefined || untilMs >= (prior.untilMs ?? Infinity) ? [] : [{ subject, fromMs: Math.max(at, untilMs + 1) }]
  // An account's rights are no keyring's, and what a key of an account is given is the account's
  const ends = a.relation === 'revoke_grant' ? [{ subject: a.subject, fromMs: at }]
    : a.relation === 'grant' ? nearer(a.subject, regs.grants.get(grantKey(a.subject, a.role, a.target)), a.untilMs)
    : a.relation === 'group_member' ? (a.remove === true ? [{ subject: a.member, fromMs: at }] : nearer(a.member, regs.groupMembers.get(groupMemberKey(a.group, a.member)), a.untilMs))
    : a.relation === 'ban' && a.banned ? [{ subject: a.subject, fromMs: at }] : []
  return ends.filter(e => subjectKind(e.subject) !== 'account' && (subjectKind(e.subject) !== 'device' || personOf(regs, e.subject) === e.subject))
}

/** The grant `invite` creation checks dominance for: the invite's role, to a key not yet known. */
const INVITEE = `pid:${'0'.repeat(64)}`

/**
 * Apply one authority fact at authority time `nowMs`. `current` is the evaluation of `regs`;
 * every permission is checked against the state before the fact, so all parts of a fact are judged
 * alike (docs/AUTHORITY_MODEL.md §3: one `can` check per assertion, plus dominance where marked).
 * Pure: `regs` is not modified.
 */
/** The keys that order a domain by these rules, or did. */
export const orderingKeys = (segments: readonly FinalitySegment[]): readonly string[] =>
  segments.flatMap(({ verifier: { policy } }) => (isSequencePolicy(policy) ? sequenceMembers(policy).map(m => m.key) : []))

const ORDERING_SUBJECTS = new WeakMap<readonly FinalitySegment[], ReadonlySet<string>>()
/** Whether `subject` is a key that orders a domain, or did. */
export function ordersDomain(regs: Pick<AuthorityRegistersRecord, 'domainFinality'>, subject: string): boolean {
  for (const segments of regs.domainFinality.values()) {
    let subjects = ORDERING_SUBJECTS.get(segments)
    if (subjects === undefined) {
      subjects = new Set(orderingKeys(segments).map(deviceSubjectOf))
      ORDERING_SUBJECTS.set(segments, subjects)
    }
    if (subjects.has(subject)) return true
  }
  return false
}

/** Refuse `regs` where a key that orders a domain, or did, is or was a device, holds a role or a group, or signs anything else. */
function orderingKeyRefusal(genesis: AuthorityGenesis, regs: AuthorityRegisters): AuthorityRejected | null {
  const policies = [...regs.domainFinality.values()].flatMap(segments => segments.map(s => s.verifier.policy))
  const { memberOf } = memberIndex(regs)
  const holds = (subject: string): boolean => (memberOf.get(subject) ?? []).some(([set]) => directGrant(set) !== null || !isOwnCohort(set))
  const problem = orderingKeyProblem(policies, key => regs.devices.has(principalOf(key)) ? 'is or was a device of this log'
    : trusting(genesis, regs).trustedIssuers.includes(key) ? 'signs guests in' : holds(deviceSubjectOf(key)) ? 'holds a role or a group' : null)
  return problem === null ? null : reject('ORDERING_KEY_IN_USE', problem.slice('ORDERING_KEY_IN_USE: '.length))
}

/** What the authority goes by of an entry: its signatures and its log were checked when it was taken. */
type Stated = Pick<LogEntry, 'id' | 'by' | 'says' | 'along' | 'shown'> & Partial<Pick<LogEntry, 'approved' | 'askedFrom'>>

/** What a log lets change only with an approval: by whom it may be asked for, and what for. */
export interface ApprovalRule {
  /** The page that may ask. The window writes into the entry which one did (`LogEntry.askedFrom`), so another page gets none that counts here. */
  readonly origin: string
  /** Topics and branches (`topicTarget`, `branchTarget`), in ascending order. */
  readonly on: readonly string[]
  /** Whose approval counts, where a group has the log: a key of each, in ascending order. An owner names none: theirs are the passkeys that only a step changes. */
  readonly by?: readonly string[]
  /**
   * 2: an owner's approval takes two of their keys, the passkey that approves and one that signs along (`LogEntry.along`): another such passkey, or
   * a device that signs here. So no window can do anything by itself. A group counts by people, with its quorum.
   */
  readonly need?: number
}

/** Whose approval counts under `rule`: the owner's passkeys, or whom the group named. */
export const approversOf = ({ signers }: Pick<AuthorityRegisters, 'signers'>, rule: ApprovalRule): readonly string[] =>
  signers.need !== null ? rule.by ?? [] : Object.entries(signers.proofs).flatMap(([key, kind]) => (kind === 'passkey' ? [key] : []))

const canApprove = (regs: Pick<AuthorityRegisters, 'signers' | 'approval'>, key: string): boolean => regs.approval !== null && approversOf(regs, regs.approval).includes(key)

/** The keys that count towards `rule.need`: who approves, and where that takes a second key, the owner's devices that a step let in too. */
export const approvalKeys = (regs: Pick<AuthorityRegisters, 'signers'>, rule: ApprovalRule): readonly string[] =>
  [...approversOf(regs, rule), ...((rule.need ?? 1) > 1 ? Object.keys(regs.signers.devices) : [])]

/** Whether a yes with this key counts here: it has joined, and not on a sign-in service's word alone. */
const mayAgree = (regs: MemberRegisters & Pick<AuthorityRegisters, 'settledJoins'>, key: string): boolean => isJoined(regs, key) && regs.settledJoins.get(principalOf(key)) !== false

/** Whether an approver was asked about just what `entry` says, by the page that may ask here. */
export function approvedHere(regs: AuthorityRegisters, entry: Stated): boolean {
  const rule = regs.approval
  if (rule === null || !canApprove(regs, entry.by) || entry.approved !== true || entry.askedFrom !== rule.origin) return false
  const counts = new Set(approvalKeys(regs, rule).filter(key => mayAgree(regs, key)))
  return [...new Set([entry.by, ...(entry.along ?? []).map(id => bytesToHex(id))])].filter(key => counts.has(key)).length >= (rule.need ?? 1)
}

/**
 * What `rule` guards that `next` has otherwise than `regs` after `says`, by whatever way it came to that; or null. A release that the line
 * of a binding has out takes no approval: which line that is, and what stands behind its name, does.
 */
function guardedChange(rule: ApprovalRule, regs: AuthorityRegisters, next: AuthorityRegisters, says: readonly EntryStatement[]): string | null {
  if (next.approval !== rule) return 'what needs an approval'
  const topics = rule.on.filter(t => t.startsWith('topic:')).map(t => t.slice('topic:'.length)), branches = rule.on.filter(t => t.startsWith('branch:')).map(t => t.slice('branch:'.length))
  const released = says.length > 0 && says.every(({ relation, value }) => relation === 'rebind' && (value as { readonly release?: unknown }).release !== undefined)
  for (const topic of topics) {
    if (!released && next.bindingOf(topic) !== regs.bindingOf(topic)) return `the program of ${topic}`
    // What a log's signers say moves the record too, but keeps its rule: that is a new one only once somebody here said it, whatever way it came
    const line = regs.bindingOf(topic)?.follows?.source, ruleOf = (r: AuthorityRegisters) => (r.sources.get(line!)?.record as SourceRecord | undefined)?.rule
    if (line !== undefined && ruleOf(next) !== ruleOf(regs)) return `where the releases for ${topic} come from`
  }
  // What another log says is true for the programs that go by it
  const readers = new Set(topics.flatMap(topic => regs.bindingOf(topic)?.domain ?? []))
  for (const key of readers.size === 0 ? [] : keysChanged(regs.domainSources, next.domainSources)) {
    const domain = key.slice(key.indexOf('/') + 1)
    if (readers.has(domain)) return `which log ${key.slice(0, key.indexOf('/'))} is for ${domain}`
  }
  for (const branch of branches) if (next.releases.get(branch) !== regs.releases.get(branch)) return `the release of ${branch}`
  // Another branch could be sent to everybody in its place
  if (branches.length > 0 && [...keysChanged(regs.routes, next.routes)].some(key => next.routes.get(key) !== regs.routes.get(key))) return 'who gets which branch'
  // A withdrawn entry never happened: that would undo what was approved
  if (next.withdrawn.size > regs.withdrawn.size) {
    const domains = new Set(topics.flatMap(topic => regs.bindingOf(topic)?.domain ?? []))
    for (const key of keysChanged(regs.withdrawn, next.withdrawn)) for (const domain of domains) if (key.startsWith(domainFactKey(domain, ''))) return `an entry of ${domain}`
  }
  return null
}

/** Judge an entry of the authority, whose signatures hold, against the registers before it. */
export function applyAuthorityEntry(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  current: ReferenceResult,
  entry: LogEntry,
  nowMs: number,
  /** Optional per-fold incremental session (used by `evaluateLogAuthority` / `replayAuthority` for O(A) folds). */
  fold?: AuthorityFoldSession,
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
  if (entry.wrong !== null || entry.commands.length + entry.notes.length + entry.expects.length + entry.content.length > 0 || entry.family !== null || entry.takes !== null) {
    return reject('AUTHORITY_MALFORMED', 'an entry of the authority holds statements only')
  }
  return applyStatements(genesis, regs, current, entry, assertions, nowMs, fold, check)
}

const stepRule = ({ need, by, waitMs }: Pick<Signers, 'need' | 'by' | 'waitMs'>): string => JSON.stringify([need, by, waitMs])
export const TOO_MANY = `more than ${MAX_VOICES} people decide with their voices in a domain of its own (\`votes\`)`

/** What is said of a proposal: each stands alone. */
const PROPOSING: ReadonlySet<string> = new Set(['propose', 'voice', 'carry_out', 'outcome', 'withdraw_proposal'])

/** What a proposal would make of `regs` if it were carried out now. A question only. */
export const tryProposal = (genesis: AuthorityGenesis, regs: AuthorityRegisters, id: string, { by, along }: Pick<LogEntry, 'by' | 'along'>, nowMs: number, check: AuthorityCheck): AuthorityApplyResult =>
  applyStatements(genesis, regs, evaluationOf(genesis, regs), { id: '0'.repeat(64), by, along, says: [], shown: [] }, [{ relation: 'carry_out', proposalId: id }], nowMs, undefined, check, true)

function applyStatements(genesis: AuthorityGenesis, regs: AuthorityRegisters, current: ReferenceResult, entry: Stated, assertions: readonly Said[], nowMs: number, fold?: AuthorityFoldSession, check?: AuthorityCheck, trying = false): AuthorityApplyResult {
  const selfJoins = assertions.filter(a => a.relation === 'join' || a.relation === 'open_join')
  // A join stands alone (one by a seat elsewhere says each audience it is in), except an attested join followed by the redemption of an invite bound to its
  // account, then the joining device's wrap key (so it is sealed keys without coming back), then the
  // commitment of its person's secret, then its display name (so the others know it by the name its
  // person confirmed), all without another fact
  const named = assertions.at(-1)?.relation === 'display_name' ? assertions.slice(0, -1) : assertions
  const secret = named.at(-1)
  const secretless = secret?.relation === 'seat_secret' ? named.slice(0, -1) : named
  const joinParts = secretless.at(-1)?.relation === 'wrap_key' ? secretless.slice(0, -1) : secretless
  const seats = (parts: readonly Said[]): boolean => parts.length > 0 && parts.every(a => a.relation === 'seated')
  const boundRedemption = joinParts[0]?.relation === 'join' && ((joinParts.length === 2 && joinParts[1]!.relation === 'redeem') || seats(joinParts.slice(1)))
  const selfAdmission = seats(joinParts) || (joinParts.length === 1 && ['join', 'open_join', 'redeem'].includes(joinParts[0]!.relation))
  if ((assertions.length === 0 && entry.shown.length === 0) || (selfJoins.length > 0 && !selfAdmission && !boundRedemption)) {
    return reject('AUTHORITY_MALFORMED', 'a join stands alone in its entry')
  }
  // The name a join carries is applied once the join is decided (below): to the member, or to its request
  const joinName = (selfAdmission || boundRedemption) && named !== assertions ? (assertions.at(-1) as Extract<AuthorityAssertion, { relation: 'display_name' }>).displayName : undefined
  if (joinName === null) return reject('AUTHORITY_MALFORMED', 'a join names its device, it does not clear a name')
  // So is its secret, which gives no new one to somebody who has one already
  const joinSecret = (selfAdmission || boundRedemption) && secret?.relation === 'seat_secret' ? secret : undefined
  if (joinSecret !== undefined && joinParts.some(a => a.relation === 'join' && a.limit !== undefined)) return reject('AUTHORITY_MALFORMED', 'a key that works for somebody has no seat, and no secret for one')
  const ruled = joinSecret !== undefined ? secretless : joinName === undefined ? assertions : named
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
  const me = deviceSubjectOf(author)
  const at = nowMs
  // The recovery keyring holds the page's keys for whoever rebuilds its secret: it signs nothing but `recover`
  if (regs.guardians !== null && author === regs.guardians.keyringHex && assertions.some(a => a.relation !== 'recover')) {
    return reject('AUTHORITY_RECOVERY_KEYRING', 'the recovery keyring only completes recoveries')
  }
  const before = fold !== undefined ? buildAuthorityState(genesis, regs, fold.liveLookup) : authorityStateOf(genesis, regs, current)
  const next = regs.clone()
  /** One of these laws that isn't shown of the program with this hash, which goes by all that decides what it does, and not by its module alone. */
  const unshownLaw = (programHash: string, laws: readonly string[] = []): AuthorityRejected | null => {
    const law = laws.find(l => !isLawShown(next.shown, programHash, l))
    return law === undefined ? null : reject('AUTHORITY_LAW_NOT_SHOWN', `program ${programHash} is not shown to keep law ${law}`)
  }
  next.timeMs = nowMs
  next.history = bytesToHex(historyAfter(hexToBytes(regs.history), hexToBytes(entry.id)))
  const creatorKey = genesis.creator, creator = deviceSubjectOf(creatorKey)
  const creatorSubjects = new Set([creator, ...(genesis.creatorAccountId !== undefined ? [`acct:${genesis.creatorAccountId}`] : [])])
  // Key groups this fact starts an epoch of (their keys go only to members entitled now)
  /** The groups that get a new key, and who had left each as far as its author knew (`GroupEpochRegister.left`). */
  const rotated = new Map<string, string>()
  let narrowed = false
  let pendingJoin: PendingJoin | undefined
  /** An invitation redeemed together with the join before it: decided with that join, below. `given`: it gave the account its role before. */
  let redeemed: { readonly inviteId: string; readonly role: string; readonly given: boolean } | undefined
  // Whether this fact applied a proposal (then the quorum consented to what it changes)
  let appliedProposal = false
  // Whether that was one of the group that has the log, more than one of whom it took: that stands for an approval
  let asGroup = false
  // What this fact says of seats and audiences: secrets by person (those of joins only where none counts), seats to write anew, questions
  const secrets = new Map<string, SeatDigests>(), offered = new Map<string, SeatDigests>(), anew = new Set<string>()
  const again = new Set<string>()
  const declared = new Map<string, AudienceQuestion | undefined>()
  // Devices this fact recovered (`recover`): the guardians the page set decided their identity
  const recovered = new Set<PrincipalId>()
  // Which keys came in by this fact, and whether it changed a finality: no key that orders may be among them
  const enrolled = new Set<string>()
  let refinalized = false
  /** Whether this fact took the page back from a sign-in (`Takeover`): no rule that was made meanwhile stands in its way. */
  let wentBack = false
  const enrol = (device: PrincipalId): void => {
    next.devices.add(device)
    enrolled.add(deviceSubjectOf(device))
  }
  /** Who was given something by this fact so far, by a grant or into a group. */
  const given = new Set<string>()
  /** Take somebody's own grants and memberships. */
  const takeAll = (who: string): void => {
    for (const [set] of memberIndex(next).memberOf.get(who) ?? []) {
      const direct = directGrant(set)
      if (direct !== null) next.grants.delete(grantKey(who, direct.role, direct.target))
      else next.groupMembers.delete(groupMemberKey(set, who))
    }
  }
  /** Who has what is given to `subject`: a key that acts for an account has nothing beside it, so all its person's devices have the same. */
  const holderOf = (subject: string): string => (subjectKind(subject) === 'device' ? personOf(next, subject) : subject)
  /** Whoever was removed is back once they are granted something, or put into a group, by name. */
  const welcome = (subject: string): void => { if (subjectKind(subject) === 'account') next.removedPeople.delete(subject.slice('acct:'.length)) }
  /** The person whose confirmed device, or own keyring, this key is. */
  const ownerOf = (key: PrincipalId): string | undefined => ownerOfKey(next, key)
  /** The account whose devices the author is one of, as far as the page takes anybody's word for that. */
  const accountOfAuthor = (): string | undefined => (next.revoked.has(author) ? undefined : trustsSignIn(next) ? next.accounts.get(author) : approvedAccount(next, author))
  /** What works for the author's account: they give it what they have themselves, and take it back. */
  const works = (subject: string): boolean => { const mine = accountOfAuthor(); return mine !== undefined && next.worksFor.get(subject)?.person === mine }
  /** Keys that this fact let in to work for somebody, and those that jobs took: no other way leads to either. */
  const lent = new Set<string>(), seated = new Set<PrincipalId>()
  /** Whether this log has met a key: one that is to work for somebody was never anything else here. */
  const met = (key: PrincipalId): boolean =>
    [next.devices, next.revoked, next.accounts, next.keyringScopes, next.keyringOwners, next.recoveryRequests].some(r => r.has(key)) || next.worksFor.has(deviceSubjectOf(key)) ||
    key === creatorKey || key === next.guardians?.keyringHex || next.guardians?.guardians.some(g => principalOf(g.principalHex) === key) === true || key in next.signers.proofs || ordersDomain(next, deviceSubjectOf(key))
  /** Let `key` in to work for `person`, once whoever does it may. */
  const letWork = (key: PrincipalId, person: string, page: string | undefined): AuthorityRejected | null => {
    if (next.worksFor.has(accountSubject(person)) || AGENT_ACCOUNT.test(person)) return reject('AUTHORITY_WORKS_FOR', 'a key works for a person, and not for a job')
    const theirs = [...memberIndex(next).workers.get(accountSubject(person))?.keys() ?? []].filter(w => w.startsWith('pid:') && !next.revoked.has(principalOfSubject(w)))
    if (theirs.length >= MAX_KEYS_FOR_A_PERSON) return reject('AUTHORITY_WORKS_FOR', `at most ${MAX_KEYS_FOR_A_PERSON} keys work for one person: take one back first`)
    enrol(key)
    lent.add(deviceSubjectOf(key))
    next.worksFor.set(deviceSubjectOf(key), { person, by: author, ...(page !== undefined ? { page } : {}) })
    return null
  }
  /** Give a job its one key: the one before is out. */
  const seat = (job: string, keyHex: KeyHex): AuthorityRejected | null => {
    const key = principalOf(keyHex)
    if (met(key) || next.joinRequests.has(key)) return reject('AUTHORITY_WORKS_FOR', 'a job takes a key that this log has not met before')
    for (const old of devicesOf(accountSubject(job))) removeDevice(old)
    enrol(key)
    seated.add(key)
    next.accounts.set(key, job)
    return null
  }
  /** Let `device` act for `account`. What it held itself is its person's from then on, as it would be had it been given after. */
  const bind = (device: PrincipalId, account: string): void => {
    const [key, person] = [deviceSubjectOf(device), accountSubject(account)]
    // The usual device comes with nothing: then the index of members is not needed in the middle of the fact
    const held = given.has(key) || memberIndex(regs).memberOf.has(key) ? memberIndex(next).memberOf.get(key) ?? [] : []
    const seenBefore = new Map(held.flatMap(([set]) => { const m = next.groupMembers.get(groupMemberKey(set, key)); return m?.seen === undefined ? [] : [[set, m] as const] }))
    if (held.length > 0) takeAll(key)
    next.accounts.set(device, account)
    const later = (a: number, b: number): { readonly untilMs?: number } => (Math.max(a, b) === NEVER ? {} : { untilMs: Math.max(a, b) })
    for (const [set, until] of held) {
      const direct = directGrant(set)
      if (direct !== null) {
        const grant = { subject: person, role: direct.role, target: direct.target }, k = grantKey(person, direct.role, direct.target), own = next.grants.get(k)
        next.grants.set(k, { ...grant, ...later(until, own === undefined ? 0 : own.untilMs ?? NEVER) })
      } else if (!isOwnCohort(set)) {
        const k = groupMemberKey(set, person), own = next.groupMembers.get(k)
        // Of a source's group the one that lasts longer stands, with how it was seen
        const seen = seenBefore.get(set)
        if (seen !== undefined) { if (own === undefined || until > (own.untilMs ?? NEVER)) next.groupMembers.set(k, { ...seen, member: person }) }
        else next.groupMembers.set(k, { group: set, member: person, ...later(until, own === undefined ? 0 : own.untilMs ?? NEVER) })
      }
    }
  }
  /** Put out somebody who was there before the takeover of this step: what they have stays on the log, since they can still take the page back. */
  const putOut = (step: string, device: PrincipalId): void => {
    const taken = next.takeovers.get(step)!
    next.revoked.set(device, { byHex: author, atMs: nowMs, keys: 0 })
    next.takeovers.set(step, { ...taken, out: [...new Set([...taken.out, device])].sort() })
  }
  const removeDevice = (device: PrincipalId): void => {
    const subject = deviceSubjectOf(device)
    for (const [step, taken] of next.takeovers) if (taken.older.includes(device)) {
      if (!taken.older.includes(author)) { putOut(step, device); return }
      next.takeovers.set(step, { ...taken, older: taken.older.filter(key => key !== device), out: taken.out.filter(key => key !== device) })
    }
    // A removed key counts as one that was a device, so a key that orders cannot be removed this way: its rule is replaced
    enrol(device)
    next.revoked.set(device, { byHex: author, atMs: nowMs, keys: 1 })
    const owner = next.keyringOwners.get(device), scope = next.keyringScopes.get(device)
    if (owner?.accountId !== undefined && scope !== undefined) {
      next.removedKeyrings.set(device, { ...owner, accountId: owner.accountId, scope, removedByHex: author, removedAtMs: nowMs })
    }
    next.wrapKeys.delete(device)
    next.hostKeys.delete(device)
    next.keyringScopes.delete(device)
    next.keyringOwners.delete(device)
    next.settledJoins.delete(device)
    next.confirmedBy.delete(device)
    // What came in through a removed keyring counts from then on as come in through the one that let the keyring in
    const via = next.returned.get(device)
    next.returned.delete(device)
    if (via !== undefined) for (const [k, r] of next.returned) if (r.keyringHex === device) next.returned.set(k, { ...r, keyringHex: via.keyringHex })
    next.joinRequests.delete(device)
    next.recoveryRequests.delete(device)
    next.displayNames.delete(displayNameKey(device, undefined))
    // A removed key keeps no grant and no membership: re-admitting it starts from nothing
    takeAll(subject)
  }
  /** The key that `issuer` is in the registers: nothing for the first one of the genesis, so a log that never has another says nothing of it. */
  const confirmer = (issuer: string): { readonly issuer?: PrincipalId } => {
    const id = principalOf(issuer), [first] = genesis.trustedIssuers
    return first !== undefined && principalOf(first) === id ? {} : { issuer: id }
  }
  /** These confirm nobody any more, and `outFromMs`: nobody whom only they confirmed and who came since then is in. */
  const distrust = (gone: ReadonlySet<string>, outFromMs?: number): void => {
    const by = (issuer: PrincipalId | undefined): boolean => gone.has(issuer ?? principalOf(genesis.trustedIssuers[0] ?? ''))
    for (const [device, q] of [...next.joinRequests]) if (q.accountId !== undefined && by(q.issuer)) next.joinRequests.delete(device)
    if (outFromMs === undefined) return
    const { memberOf } = memberIndex(next)
    const out = [...next.settledJoins].filter(([device, sure]) => {
      const account = next.accounts.get(device)
      if (sure || account === undefined || account === genesis.creatorAccountId || device === creatorKey || !by(next.confirmedBy.get(device))) return false
      const who = accountSubject(account)
      // Whoever is in by another log isn't here on an issuer's word
      return (regs.seats.get(who)?.since ?? Infinity) * 60_000 >= outFromMs && !(memberOf.get(who) ?? []).some(([set]) => fromOf(set) !== null)
    }).map(([device]) => device).sort()
    for (const device of out) {
      removeDevice(device)
      // Nor does it stand for that person any more
      next.accounts.delete(device)
    }
    if (out.length > 0) narrowed = true
  }
  /** Nobody is in by this source any more. */
  const leaveSource = (name: string): void => {
    for (const [key, m] of [...next.groupMembers]) if (m.seen !== undefined && fromOf(m.group)!.source === name) next.groupMembers.delete(key)
    for (const [device, { seats }] of [...next.joinRequests]) if (seats?.some(m => fromOf(m.group)!.source === name)) next.joinRequests.delete(device)
    next.sources.delete(name)
    narrowed = true
  }
  /** Somebody who is taken off the page doesn't come back by the seat they have in another log. */
  const bar = (name: string, seat: number): void => {
    const source = next.sources.get(name)
    if (source !== undefined && !source.out.includes(seat)) next.sources.set(name, { ...source, out: [...source.out, seat] })
  }
  const barSeats = (who: string): void => {
    for (const [group] of next.sources.size === 0 ? [] : memberIndex(next).memberOf.get(who) ?? []) {
      const from = fromOf(group), seen = next.groupMembers.get(groupMemberKey(group, who))?.seen
      if (from !== null && seen !== undefined) bar(from.source, seen.seat)
    }
  }
  /** The devices of an account that weren't removed, in the order of their ids. */
  const devicesOf = (who: string): PrincipalId[] => [...(memberIndex(next).devices.get(who)?.keys() ?? [])].map(principalOfSubject).filter(d => !next.revoked.has(d)).sort()
  const isKeyring = (device: PrincipalId): boolean => next.guardians?.keyringHex === device
  // The keyring whose vote let a device in (a proposal's), and whether another account agreed to the proposal
  let votedKeyring: PrincipalId | undefined
  let agreed = false
  /**
   * Note through which keyring `device` comes in, when `author` lets it in: its own, its vote's, or the one its
   * admitter came with. A device is a person come back; a keyring is nobody, and stands as whoever let it in.
   */
  const letIn = (device: PrincipalId, author: PrincipalId, asKeyring = false): void => {
    const keyring = next.keyringScopes.has(author) ? author : votedKeyring
    const own = next.returned.get(author)
    const atMs = keyring !== undefined && !asKeyring && !signsInAgain(genesis, next) ? nowMs : own?.atMs
    const keyringHex = keyring ?? own?.keyringHex
    if (keyringHex !== undefined) next.returned.set(device, { keyringHex, ...(atMs !== undefined ? { atMs } : {}) })
    else next.returned.delete(device)
  }
  /**
   * Of one person's devices, one that came back with a keyring stands above those that were there
   * before, where a person cannot sign in again (`letIn`): whoever holds an old device cannot shut out
   * the person who holds the keyring. Not so where another approver agreed, nor for the keyring it came in through.
   */
  const outranked = (author: PrincipalId, device: PrincipalId): boolean => {
    const person = (d: PrincipalId): string | undefined => next.accounts.get(d) ?? next.keyringOwners.get(d)?.accountId
    return !agreed && device !== author && !cameInThrough(next.returned, author).has(device) && person(device) !== undefined && person(device) === person(author) &&
      (next.returned.get(device)?.atMs ?? -1) > (next.returned.get(author)?.atMs ?? -1)
  }
  const refuseOutranked = (device: PrincipalId): AuthorityRejected => {
    const via = next.returned.get(device), scope = via === undefined ? undefined : next.keyringScopes.get(via.keyringHex)
    return reject('AUTHORITY_DEVICE_RETURNED', `this key came in through its person's keyring${scope !== undefined ? ` (${scope})` : ''} after the acting device: only that keyring, or a device that came in through it as late, removes it`)
  }
  const sealedGrants = (target: string): boolean => next.isSealed('grants', target)
  const governSealed = (): boolean => next.isSealed('govern', PAGE)
  // A device let in from its join request takes the name its join carried, for the identity it
  // claimed it for (an admitter binding it to another account names no one)
  const adoptRequestName = (device: PrincipalId, request: JoinRequest | undefined): void => {
    if (request?.displayName === undefined || next.accounts.get(device) !== request.accountId) return
    next.displayNames.set(displayNameKey(device, request.accountId), request.displayName)
  }
  // An organization is its account's, on all its devices: the latest sign-in says which it is in
  const setOrganizations = (account: string, groups: readonly string[]): void => {
    if (groups.length > 0) next.joinGroups.set(account, groups)
    else next.joinGroups.delete(account)
  }
  const putGrant = (subject: string, role: string, target: string, untilMs?: number): void => {
    const k = grantKey(subject, role, target)
    given.add(subject)
    next.grants.set(k, { subject, role, target, ...(untilMs !== undefined ? { untilMs } : {}) })
    // What an account gets here replaces what every signed-in account may do: without `read` it reads no more
    if (target === PAGE && subjectKind(subject) === 'account' && next.roleDefs.get(role)?.caps.includes('read') !== true) narrowed = true
  }

  /** Whether this fact also redeems an invitation that was made after `account` was removed. */
  const invitedSince = (account: string): boolean => {
    const redeemed = joinParts[1]
    const invite = redeemed?.relation === 'redeem' ? next.invites.get(redeemed.inviteId) : undefined
    return invite !== undefined && invite.madeAtMs > next.removedPeople.get(account)!
  }

  /** `who` (an account or, signed in as none, a device) has the role of invitation `inviteId`: they redeemed it and wait no longer. */
  const giveInvited = (inviteId: string, who: string, role: string): void => {
    putGrant(who, role, PAGE)
    const inv = next.invites.get(inviteId)
    if (inv === undefined) return
    next.invites.set(inviteId, { ...inv, waiting: inv.waiting.filter(w => w !== who), redeemers: inv.redeemers.includes(who) ? inv.redeemers : [...inv.redeemers, who] })
  }

  /** Let in a key with the limit its person's sign-in gave it, in a state where they hold what they hold now: never more than that. */
  const letLimited = (key: PrincipalId, person: string, limit: KeyLimit, state: AuthorityState): AuthorityRejected | null => {
    for (const { role, target } of limit.grants) {
      if (sealedGrants(target) || governSealed()) return reject('AUTHORITY_SEALED', `grants on ${target} are sealed`)
      const verdict = checkGrant(state, accountSubject(person), { subject: deviceSubjectOf(key), role, target }, at, { lent: true })
      if (!verdict.ok) return reject(verdict.code === 'AUTHORITY_ROLE_UNKNOWN' ? 'AUTHORITY_MALFORMED' : verdict.code, `${person} gives this key more than they have: ${verdict.reason}`)
    }
    next.joinRequests.delete(key)
    const full = letWork(key, person, limit.page)
    if (full !== null) return full
    for (const { role, target, untilMs } of limit.grants) putGrant(deviceSubjectOf(key), role, target, untilMs)
    return null
  }

  /** How one run checks: the state it judges by, and the capability check (quorum-gated for a fact's own assertions). */
  interface Judge {
    readonly state: AuthorityState
    readonly holds: (cap: string, target?: string) => boolean
    /** Whether the page's quorum decided this: a proposal that reached it. */
    readonly byQuorum: boolean
    /** Only whether the author may, where the list lets people in and does nothing else: nothing changes. */
    readonly asks?: true
  }
  // Apply `list` as `author` under `judge`: the fact's own assertions, or a proposal's once its
  // quorum is reached (then every gated capability counts as held)
  const run = (list: readonly Said[], author: PrincipalId, judge: Judge): AuthorityRejected | null => {
    const me = deviceSubjectOf(author)
    const { state, holds, byQuorum, asks } = judge
    /** Domains whose lane or finality this run changed. */
    // What a key can't do yet because only a host's word says whose it is, though its person may: it asks them to confirm it
    const withheld = state.withheld(me), person = actsAs(state, me)
    const refusal = (cap: string, target: string): 'AUTHORITY_UNCONFIRMED' | 'AUTHORITY_UNAUTHORIZED' =>
      withheld?.has(cap) === true && person !== null && person !== me && canOn(state, person, cap, target, at) ? 'AUTHORITY_UNCONFIRMED' : 'AUTHORITY_UNAUTHORIZED'
    const need = (cap: string, target: string, what: string): AuthorityRejected | null =>
      holds(cap, target) ? null : reject(refusal(cap, target), `${what} needs ${cap}${target === PAGE ? '' : ` on ${target}`}`)
    /** `need`, of what is given until then: nobody gives a right for longer than they have it. */
    const needUntil = (until: number, cap: string, target: string, what: string): AuthorityRejected | null =>
      need(cap, target, what) ?? (rightUntil(state, me, cap, target) >= until ? null : reject('AUTHORITY_UNAUTHORIZED', `${what} needs ${cap}${target === PAGE ? '' : ` on ${target}`} for as long as it is given`))
    const domainOf = (name: string): string => next.domainOf(name)
    const mayBind = (topics: readonly string[]): AuthorityRejected | null => {
      for (const t of topics) {
        const refused = need('bind', topicTarget(t), `binding ${t}`)
        if (refused !== null) return refused
        if (next.isBindSealed(t)) return reject('AUTHORITY_SEALED', `bind on ${t} is sealed`)
      }
      return null
    }
    const unknownLine = ({ follows }: { readonly follows?: FollowedLine }): AuthorityRejected | null =>
      follows === undefined || next.sources.has(follows.source) ? null : reject('AUTHORITY_SOURCE', `this log has no source ${follows.source}`)
    // One topic of a kind never runs something else than the others: whoever may bind it alone could change its rules alone
    const madeByTemplate = (topics: readonly string[]): AuthorityRejected | null => {
      const of = topics.map(topic => { const t = next.templateOf(topic); return t !== undefined && next.bindingOf(t)?.domain === domainOf(topic) ? t : undefined }).find(t => t !== undefined)
      return of === undefined ? null : reject('AUTHORITY_BIND_EXISTS', `${of} is bound, and so is every topic of that name`)
    }
    // Dominance counts only what the author may exercise now: under a quorum, a gated capability
    // is a proposal's (`holds` says so), even for a holder
    const gated = regs.quorum === null ? [] : gatedCaps(regs.quorum)
    /**
     * What is given above a cut reaches past it with `govern` on the page, for as long as `until` says. Whoever gives that has it there: a right on
     * the page is not enough, which for somebody without `govern` in the same role ends at the cut.
     */
    const beyond = (caps: readonly string[], target: string, what: string, until: (cap: string) => number): AuthorityRejected | null => {
      // Whoever has it past one cut by what they have on the page has it past all, however many topics are cut off
      const ends = caps.flatMap(cap => {
        const end = isRuntimeCapability(cap) && !(byQuorum && gated.includes(cap)) ? until(cap) : NOT_HELD
        return end < at || pastCutsUntil(state, me, cap, target) >= end ? [] : [[cap, end] as const]
      })
      if (ends.length > 0) for (const cut of next.cuts) {
        const up = (t: string): string | null => targetParent(t, name => state.domainOf(name), name => state.hasSettings(name))
        let above = up(cut)
        while (above !== null && above !== target) above = up(above)
        if (above !== null) for (const [cap, end] of ends) {
          const refused = needUntil(end, cap, cut, what)
          if (refused !== null) return refused
        }
      }
      return null
    }
    /** What `subject` holds is taken away, or, with `until`, given on until then (`undominated`). */
    const dominate = (subject: string, what: string, { judged = state, but, until }: { readonly judged?: AuthorityState; readonly but?: ReadonlySet<string> | null; readonly until?: number | undefined } = {}): AuthorityRejected | null => {
      const missing = undominated(judged, me, subject, at, but, until)
      if (missing !== null) return reject(refusal(missing.cap, missing.target), `${what} needs ${missing.cap}${missing.target === PAGE ? '' : ` on ${missing.target}`}${missing.ends ? ' for as long as it is given' : ''}, which ${subject} holds`)
      // What takes a vote takes it wherever they have it, as a grant there would
      if (gated.length > 0) for (const [target, caps] of givenTo(judged, subject, at)) for (const cap of gated) if (caps.has(cap) && but?.has(cap) !== true && canOn(judged, subject, cap, target, at)) {
        const r = need(cap, target, what)
        if (r !== null) return r
      }
      if (next.cuts.size > 0 && canOn(judged, subject, 'govern', PAGE, at)) for (const [target, caps] of givenTo(judged, subject, at)) {
        const r = beyond([...caps].filter(cap => but?.has(cap) !== true), target, what, cap => Math.min(until ?? at, pastCutsUntil(judged, subject, cap, target)))
        if (r !== null) return r
      }
      return null
    }
    /** What is given with no end takes a right that has none. */
    const forGood = (cap: string, what: string): AuthorityRejected | null =>
      needUntil(NEVER, cap, PAGE, what)
    /** A grant's dominance verdict, with `admit` and each capability of the role judged by `holds` where they are gated. */
    const grantable = (grant: { readonly subject: string; readonly role: string; readonly target: string; readonly untilMs?: number | undefined }, what: string, revoke = false): AuthorityRejected | null => {
      // To what works for them somebody gives what they have themselves, with no right to let people in
      const lending = works(grant.subject)
      const verdict = checkGrant(state, me, grant, at, { revoke, lent: lending })
      if (!verdict.ok) return reject(verdict.code === 'AUTHORITY_ROLE_UNKNOWN' ? 'AUTHORITY_MALFORMED' : verdict.code === 'AUTHORITY_UNAUTHORIZED' ? refusal('admit', grant.target) : verdict.code, verdict.reason)
      for (const cap of [...(lending ? [] : ['admit']), ...state.roleCaps(grant.role) ?? []]) if (gated.includes(cap)) { const r = need(cap, grant.target, what); if (r !== null) return r }
      if (revoke || lending || next.cuts.size === 0) return null
      const caps = state.roleCaps(grant.role) ?? [], until = grant.untilMs ?? NEVER, governs = grant.target === PAGE && caps.includes('govern')
      // Somebody passes a cut by a role that governs, and a group by any that it has
      const group = isSomebody(grant.subject) || grant.subject === INVITEE ? null : grant.subject === SIGNED_IN && grant.target === PAGE ? UNNAMED : grant.subject
      const held = group === null ? NOT_HELD : cohortUntil(state, group, ['govern'], PAGE)
      const ends = Math.min(until, Math.max(held, governs ? until : NOT_HELD))
      // To let somebody in behind the cut takes `admit` there, as a grant there does
      const past = (caps.length > 0 ? beyond(['admit'], grant.target, what, () => Math.min(ends, at)) : null) ?? beyond(caps, grant.target, what, () => ends)
      if (past !== null || !governs || group === null) return past
      for (const [target, had] of givenTo(state, grant.subject, at)) { const r = beyond([...had], target, what, () => until); if (r !== null) return r }
      return null
    }
    /**
     * The first role an account gets on the page replaces what every signed-in account has there (`namedOnPage`). What it loses by that is the
     * granter's to take, as with a revocation.
     */
    const naming = (subject: string, role: string): AuthorityRejected | null => {
      if (subjectKind(subject) !== 'account' || namedOnPage(state, subject)) return null
      for (const [cap, until] of state.subjectCapsOn(SIGNED_IN, PAGE)) {
        if (at > until || state.roleCaps(role)?.includes(cap) === true) continue
        const refused = need(cap, PAGE, `giving ${subject} the role ${role} alone`)
        if (refused !== null) return refused
      }
      return null
    }
    /** Who has a word where `device` takes the page over by its person's sign-in alone; null where it can't (`Confirmers.alone`). */
    const vouchedFor = (device: PrincipalId): Vouched | null => {
      const by = confirmersOf(genesis, next, state, device, at)
      return by?.alone === true ? { stops: new Set([...by.keys, ...by.devices, ...by.others]), counts: new Set(by.others), own: new Set(by.devices) } : null
    }
    /** The takeover of this step never was: all that came by it goes, and what it sealed or let others decide is as before. */
    const takeBack = (step: string): void => {
      const taken = next.takeovers.get(step)
      if (taken === undefined) return
      next.takeovers.delete(step)
      for (const key of taken.out) next.revoked.delete(key)
      for (const key of [taken.device, ...taken.came]) if (!next.revoked.has(key)) removeDevice(key)
      for (const key of taken.grants) next.grants.delete(key)
      for (const key of taken.members) next.groupMembers.delete(key)
      for (const id of taken.invites) { const invite = next.invites.get(id); if (invite !== undefined) next.invites.set(id, { ...invite, revoked: true }) }
      next.seals.clear()
      for (const seal of taken.seals) next.seals.add(seal)
      next.quorum = taken.quorum
      wentBack = narrowed = true
    }
    /**
     * Lifting a cut gives everybody there what they were given above it, so it takes who has that there, for as long. Governing alone is not enough:
     * whoever governs and may not write would let others write where they can't let them by a grant. A program's capability is whoever governs' to
     * give (`capability`).
     */
    const opens = (target: string): AuthorityRejected | null => {
      const open: AuthorityState = { ...state, isCut: t => t !== target && state.isCut(t) }, given = new Map<string, Set<string>>(), ends = new Map<string, number>()
      for (const g of next.grants.values()) {
        const cohort = isSomebody(g.subject) ? directCohort(g.role, g.target) : g.subject === SIGNED_IN && g.target === PAGE ? UNNAMED : g.subject, caps = given.get(cohort) ?? new Set()
        for (const cap of state.roleCaps(g.role) ?? []) if (isRuntimeCapability(cap)) caps.add(cap)
        given.set(cohort, caps)
        // (a role that people were given one by one has no end of its own: it is theirs until the last of them had it)
        ends.set(cohort, Math.max(ends.get(cohort) ?? 0, isSomebody(g.subject) ? g.untilMs ?? NEVER : NEVER))
      }
      for (const [cohort, caps] of given) for (const cap of caps) {
        const until = Math.min(ends.get(cohort)!, cohortUntil(open, cohort, [cap], target))
        if (until < at || until <= cohortUntil(state, cohort, [cap], target)) continue
        const what = `lifting the cut on ${target} gives ${cap} there to all who have it above, and`
        const refused = needUntil(byQuorum && gated.includes(cap) ? NOT_HELD : until, cap, target, what)
        if (refused !== null) return refused
      }
      return null
    }
    const governs = (what: string): AuthorityRejected | null =>
      governSealed() ? reject('AUTHORITY_SEALED', 'the authority is sealed') : need('govern', PAGE, what)
    const removes = (device: PrincipalId, what: string): AuthorityRejected | null => need('admit', PAGE, what) ?? dominate(deviceSubjectOf(device), what)
    /** Why the author can't remove this key; null: they can. */
    const mayPutOut = (key: PrincipalId): AuthorityRejected | null => {
      if (isKeyring(key)) return reject('AUTHORITY_RECOVERY_KEYRING', 'clearing the guardians removes the recovery keyring')
      if (outranked(author, key)) return refuseOutranked(key)
      // One's own devices are one's own to remove, with no proposal: it only takes something away
      const account = approvedAccount(next, author)
      // Where only sign-ins say whose both are, neither is more than the other
      const alike = next.settledJoins.get(key) === false && accountOfAuthor() !== undefined && next.accounts.get(key) === accountOfAuthor()
      if (key === author || alike || (account !== undefined && next.accounts.get(key) === account) || works(deviceSubjectOf(key))) return null
      // Nor does a keyring of theirs: one that a host has could take the page's first device away, and with it the last one that could say no
      if (key === creatorKey) return reject(refusal('admit', PAGE), 'only a confirmed device of whoever made the page removes the one that made it')
      return next.keyringScopes.has(key) ? takesKeyring(key) : removes(key, 'removing this key')
    }
    const agrees = (keyring: PrincipalId): void => {
      const owner = next.keyringOwners.get(keyring)
      if (owner !== undefined && owner.agreed !== true) next.keyringOwners.set(keyring, { ...owner, agreed: true })
    }
    /** Take a person off the page with all they have here. */
    const removePerson = (accountId: string): AuthorityRejected | null => {
      const who = accountSubject(accountId)
      if (accountId === genesis.creatorAccountId || next.accounts.get(creatorKey) === accountId) {
        return reject('AUTHORITY_UNAUTHORIZED', 'nobody removes the person who made the page')
      }
      const devices = devicesOf(who)
      if ((approvedAccount(next, author) !== accountId || next.worksFor.has(who)) && !works(who)) {
        let refused = need('admit', PAGE, 'removing a person') ?? dominate(who, `removing ${accountId}`)
        for (const d of devices) refused ??= dominate(deviceSubjectOf(d), `removing ${accountId}`)
        if (refused !== null) return refused
      }
      for (const d of devices) if (outranked(author, d)) return refuseOutranked(d)
      if (devices.length === 0 && (memberIndex(next).memberOf.get(who) ?? []).length === 0 && (!next.worksFor.has(who) || next.removedPeople.has(accountId))) return reject('AUTHORITY_MALFORMED', `${accountId} is not on this page`)
      barSeats(who)
      for (const d of devices) removeDevice(d)
      // What works for them ends: a key for good, and a job rests until somebody else answers for it
      for (const subject of [...memberIndex(next).workers.get(who)?.keys() ?? []]) for (const d of subject.startsWith('pid:') ? [principalOfSubject(subject)] : devicesOf(subject)) if (!next.revoked.has(d)) removeDevice(d)
      for (const key of [...next.acceptedKeys.keys()]) if (key.split('\u0000').includes(accountId)) next.acceptedKeys.delete(key)
      for (const [keyring, o] of [...next.keyringOwners]) if (o.accountId === accountId) removeDevice(keyring)
      takeAll(who)
      for (const [device, q] of [...next.joinRequests]) if (q.accountId === accountId) next.joinRequests.delete(device)
      next.joinGroups.delete(accountId)
      next.displayNames.delete(accountSubject(accountId))
      next.removedPeople.set(accountId, nowMs)
      return null
    }
    /**
     * Taking a keyring back, and with it `along`: its person's, or a governor's. One that lets nobody in
     * (the host's, say) goes like any key, and a keyring takes back those it let in: then `along` too
     * has to be the author's to remove.
     */
    const takesKeyring = (keyring: PrincipalId, along: Iterable<PrincipalId> = []): AuthorityRejected | null => {
      if (outranked(author, keyring)) return refuseOutranked(keyring)
      const account = next.keyringOwners.get(keyring)?.accountId
      if (account !== undefined && account === approvedAccount(next, author)) return null
      const refused = need('govern', PAGE, "taking back another's keyring")
      if (refused === null) return null
      const lets = account !== undefined && canOn(state, deviceSubjectOf(keyring), 'admit', PAGE, at)
      if (lets && !cameInThrough(next.returned, author).has(keyring)) return refused
      for (const device of along) {
        const r = next.keyringScopes.has(device) ? takesKeyring(device) : removes(device, 'removing this key')
        if (r !== null) return r
      }
      return removes(keyring, 'removing this key')
    }
    /** Accounts whose roles on the page this run takes back. */
    const unnamed = new Set<string>()
    for (const a of list) {
      switch (a.relation) {
        case 'admit': {
          if (a.principalHex === creatorKey && author !== creatorKey) {
            return reject('AUTHORITY_UNAUTHORIZED', 'only the creator changes the creator key')
          }
          if (isKeyring(a.principalHex)) return reject('AUTHORITY_RECOVERY_KEYRING', 'only guardians change the recovery keyring')
          if (a.hostKeyHex !== undefined) next.hostKeys.set(a.principalHex, a.hostKeyHex as KeyHex)
          if (a.worksFor !== undefined) {
            // Its person's device lets it in. Where each device is approved, or for somebody else, it takes who may approve, or who holds all that person does
            const own = accountOfAuthor() === a.worksFor
            const refused = (own && trustsSignIn(next) ? null : need('admit', PAGE, 'letting in a key that works for somebody')) ?? (own ? null : dominate(accountSubject(a.worksFor), `letting in a key that works for ${a.worksFor}`))
            if (refused !== null) return refused
            if (next.removedPeople.has(a.worksFor) || next.banned.has(accountSubject(a.worksFor))) return reject('AUTHORITY_UNAUTHORIZED', 'this person was removed or banned')
            if (met(a.principalHex) || next.joinRequests.has(a.principalHex)) return reject('AUTHORITY_WORKS_FOR', 'a key that works for somebody is new here: this log has met this one')
            const full = letWork(a.principalHex, a.worksFor, a.page)
            if (full !== null) return full
            break
          }
          // A person's own confirmed key says of a device that signed in as them that it is theirs. That lets nobody in, so it takes no right to
          if (a.accountId !== undefined && next.settledJoins.get(a.principalHex) === false && next.accounts.get(a.principalHex) === a.accountId &&
            (a.accountId === ownerOf(author) || (author in next.signers.proofs && canOn(state, accountSubject(a.accountId), 'govern', PAGE, at)))) {
            next.settledJoins.set(a.principalHex, true)
            break
          }
          const refused = need('admit', PAGE, 'admitting a key')
          if (refused !== null) return refused
          if (a.keyringScope !== undefined && a.hostHeld !== false && a.principalHex in next.signers.proofs) return reject('SIGNERS_BY_STEP', "one of the owner's proofs is no key that the service has too")
          // Binding a key to an account gives it everything the account holds: unless its attested
          // join request (where the page takes the sign-in service's word) or its earlier binding
          // verified that account, the admitter must dominate it.
          // A removed key's earlier binding verifies nothing: re-admitting it starts from nothing, so
          // an admitter cannot bring back a key a stronger holder removed with its account's grants
          const removed = next.revoked.has(a.principalHex)
          const requested = next.joinRequests.get(a.principalHex)?.accountId
          const verified = (trustsSignIn(next) ? requested : undefined) ??
            (removed ? undefined : next.accounts.get(a.principalHex))
          // A keyring acts for no account: it inherits nothing, so a key never is both
          const scope = next.keyringScopes.get(a.principalHex)
          // `keyring:` names no account: a keyring is admitted under its scope (`keyringScope`)
          if (a.accountId?.startsWith('keyring:') === true) {
            return reject('AUTHORITY_KEYRING_ACCOUNT', `a keyring is admitted with keyringScope ${a.accountId.slice('keyring:'.length)}, not as account ${a.accountId}`)
          }
          if (a.keyringScope !== undefined && (a.accountId !== undefined || requested !== undefined || verified !== undefined)) {
            return reject('AUTHORITY_KEYRING_ACCOUNT', 'a keyring acts for no account, and this key acts for one')
          }
          if (a.accountId !== undefined && scope !== undefined) {
            return reject('AUTHORITY_KEYRING_ACCOUNT', 'this key is a keyring, which acts for no account')
          }
          if (a.keyringScope !== undefined && scope !== undefined && scope !== a.keyringScope) {
            return reject('AUTHORITY_KEYRING_SCOPE', `this keyring serves ${scope}: remove it before giving it another scope`)
          }
          // A new keyring holds what the scope's keyrings hold (`keyring:<scope>` grants): the admitter must dominate them
          if (a.keyringScope !== undefined && scope === undefined) {
            const undom = dominate(keyringSubject(a.keyringScope), `admitting a keyring for ${a.keyringScope}`, { until: NEVER })
            if (undom !== null) return undom
          }
          if (a.accountId !== undefined && a.accountId !== verified) {
            // Whom a host's keyring lets in holds none of what waits for more than a host's word
            // Where the key signed in as that account, its rights are the sign-in's to give and the admitter confirms it
            const until = requested === a.accountId ? undefined : NEVER
            const undom = dominate(`acct:${a.accountId}`, `binding a key to account ${a.accountId}`, { but: withheld === null ? null : CONFIRMED_CAPABILITIES, until })
            if (undom !== null) return undom
            // What the key holds itself goes to all the account's devices, and here the key did not ask for that
            const theirs = removed ? null : dominate(deviceSubjectOf(a.principalHex), `binding this key to account ${a.accountId}`, { until })
            if (theirs !== null) return theirs
            if (outranked(author, a.principalHex)) return refuseOutranked(a.principalHex)
          }
          const request = next.joinRequests.get(a.principalHex)
          if (removed || request !== undefined || !next.devices.has(a.principalHex)) letIn(a.principalHex, author, a.keyringScope !== undefined || scope !== undefined)
          enrol(a.principalHex)
          next.revoked.delete(a.principalHex)
          if (request?.issuer !== undefined) next.confirmedBy.set(a.principalHex, request.issuer)
          next.joinRequests.delete(a.principalHex)
          if (a.accountId !== undefined) {
            // Approved by somebody who holds what the account holds; else it still rests on the sign-in's word
            const approved = (!removed && approvedAccount(next, a.principalHex) === a.accountId) || (withheld === null && undominated(state, me, `acct:${a.accountId}`, at) === null)
            // Bound to another account than it signed in as, it is no longer the service's to vouch for
            if (!approved || (next.settledJoins.has(a.principalHex) && next.accounts.get(a.principalHex) === a.accountId)) next.settledJoins.set(a.principalHex, approved)
            else next.settledJoins.delete(a.principalHex)
            bind(a.principalHex, a.accountId)
          } else if (removed) {
            // Re-admitted as it was: it keeps its account only when the admitter dominates that
            // account (as binding it anew would need), else it comes back a bare key
            const prior = next.accounts.get(a.principalHex)
            if (prior !== undefined && undominated(state, me, `acct:${prior}`, at, null, NEVER) !== null) next.accounts.delete(a.principalHex)
          }
          if (a.keyringScope !== undefined) {
            next.keyringScopes.set(a.principalHex, a.keyringScope)
            next.removedKeyrings.delete(a.principalHex)
            // It is its enroller's; one that is nobody's may be enrolled again by somebody the page approved
            if (next.keyringOwners.get(a.principalHex)?.accountId === undefined) {
              const accountId = approvedAccount(next, author) ?? next.keyringOwners.get(author)?.accountId
              next.keyringOwners.set(a.principalHex, { ...(accountId !== undefined ? { accountId } : {}), ...(a.hostHeld === false && withheld === null ? { hostHeld: false } : {}), principalHex: author, atMs: nowMs })
            }
            if (entry.along.some(id => bytesToHex(id) === a.principalHex)) agrees(a.principalHex)
          }
          adoptRequestName(a.principalHex, request)
          break
        }
        case 'responsible': {
          const refused = need('admit', PAGE, 'saying who answers for a job')
          if (refused !== null) return refused
          const job = accountSubject(a.job), had = next.worksFor.get(job)
          if (had === undefined) {
            if ((memberIndex(next).devices.get(job)?.size ?? 0) > 0 || next.seats.has(job) || (memberIndex(next).memberOf.get(job) ?? []).length > 0 || a.job === genesis.creatorAccountId) return reject('AUTHORITY_WORKS_FOR', `${a.job} is somebody here already, and no job`)
            if ([...next.worksFor.keys()].filter(s => s.startsWith('acct:') && !next.removedPeople.has(s.slice(5))).length >= MAX_JOBS) return reject('AUTHORITY_WORKS_FOR', `a log has at most ${MAX_JOBS} jobs: end one first`)
          }
          if (next.removedPeople.has(a.job)) return reject('AUTHORITY_WORKS_FOR', `${a.job} has ended for good`)
          if (a.person !== undefined) {
            const person = accountSubject(a.person)
            if (next.worksFor.has(person) || AGENT_ACCOUNT.test(a.person)) return reject('AUTHORITY_WORKS_FOR', 'a person answers for a job, and never another job')
            if (next.removedPeople.has(a.person) || next.banned.has(person)) return reject('AUTHORITY_UNAUTHORIZED', 'this person was removed or banned')
          }
          if (had === undefined || had.person !== a.person) {
            for (const old of devicesOf(job)) removeDevice(old)
            next.worksFor.set(job, a.person !== undefined ? { person: a.person } : {})
          }
          const waits = a.person === undefined ? undefined : next.acceptedKeys.get(acceptedBy(a.job, a.person))
          if (waits !== undefined) {
            next.acceptedKeys.delete(acceptedBy(a.job, a.person!))
            const unseated = seat(a.job, waits)
            if (unseated !== null) return unseated
          }
          break
        }
        case 'accept': {
          const person = accountOfAuthor(), job = accountSubject(a.job)
          if (person === undefined || next.worksFor.has(accountSubject(person)) || !holds('read')) return reject('AUTHORITY_UNAUTHORIZED', 'a person who is a member answers for a job, with a device of theirs')
          if (next.removedPeople.has(a.job)) return reject('AUTHORITY_WORKS_FOR', `${a.job} has ended for good`)
          if (!verifyMLDSA65Sync(hexToBytes(a.keyHex), acceptMessage(genesis.logId, a.job, person, a.keyHex), hexToBytes(a.signatureHex))) return reject('AUTHORITY_ATTESTATION_INVALID', "the job's new key did not sign this")
          if (met(principalOf(a.keyHex))) return reject('AUTHORITY_WORKS_FOR', 'a job takes a key that this log has not met before')
          // Where each device is approved, whoever may do that says so with `responsible`
          if (next.worksFor.get(job)?.person === person && (trustsSignIn(next) || holds('admit'))) {
            const unseated = seat(a.job, a.keyHex as KeyHex)
            if (unseated !== null) return unseated
            break
          }
          const mine = [...next.acceptedKeys.keys()].filter(k => k.endsWith(`\u0000${person}`))
          if (mine.length >= MAX_ACCEPTED && !mine.includes(acceptedBy(a.job, person))) return reject('AUTHORITY_WORKS_FOR', `at most ${MAX_ACCEPTED} jobs wait for one person`)
          next.acceptedKeys.set(acceptedBy(a.job, person), a.keyHex as KeyHex)
          break
        }
        case 'revoke_device': {
          const refused = mayPutOut(a.principalHex)
          if (refused !== null) return refused
          removeDevice(a.principalHex)
          break
        }
        case 'revoke_keyring': {
          if (!next.keyringScopes.has(a.principalHex)) return reject('AUTHORITY_MALFORMED', 'no such keyring')
          const keeps = new Set(a.keeps)
          // What came in through a keyring that is kept stays with it
          const gone = cameInThrough(next.returned, a.principalHex, device => device === author || keeps.has(deviceSubjectOf(device).slice(4)))
          const refused = takesKeyring(a.principalHex, gone)
          if (refused !== null) return refused
          for (const device of [a.principalHex, ...gone]) removeDevice(device)
          break
        }
        case 'grant':
        case 'revoke_grant': {
          const revoke = a.relation === 'revoke_grant'
          const subject = holderOf(a.subject)
          if (sealedGrants(a.target)) return reject('AUTHORITY_SEALED', `grants on ${a.target} are sealed`)
          if (governSealed()) return reject('AUTHORITY_SEALED', 'the authority is sealed')
          const key = grantKey(subject, a.role, a.target)
          const held = next.grants.get(key)
          if (revoke && held === undefined) return reject('AUTHORITY_MALFORMED', `no grant of ${a.role} on ${a.target} to ${a.subject}`)
          // The creator's own owner grant is the creator's to change; once the key that made the page is out,
          // its account's devices' (which hold what the role gives, checked below)
          const heir = regs.revoked.has(creatorKey) && genesis.creatorAccountId !== undefined &&
            (trustsSignIn(next) ? next.accounts.get(author) : approvedAccount(next, author)) === genesis.creatorAccountId
          if (held !== undefined && a.role === 'owner' && a.target === PAGE && creatorSubjects.has(subject) && author !== creatorKey && !heir) {
            return reject('AUTHORITY_UNAUTHORIZED', "only the creator changes the creator's owner grant")
          }
          const refused = grantable({ subject, role: a.role, target: a.target, untilMs: a.relation === 'grant' ? a.untilMs : undefined }, `${revoke ? 'revoking' : 'granting'} ${a.role}`, revoke)
          if (refused !== null) return refused
          if (!revoke && a.target === PAGE) { const taken = naming(a.subject, a.role); if (taken !== null) return taken }
          if (!revoke && subjectKind(a.subject) === 'device' && !/^pid:[0-9a-f]{64}$/u.test(a.subject)) {
            return reject('AUTHORITY_MALFORMED', `not a device key: ${a.subject}`)
          }
          if (revoke) {
            next.grants.delete(key)
            if (a.target === PAGE && subjectKind(subject) === 'account') unnamed.add(subject)
          }
          else { welcome(subject); putGrant(subject, a.role, a.target, a.relation === 'grant' ? a.untilMs : undefined) }
          break
        }
        case 'role': {
          const refused = governs('defining a role')
          if (refused !== null) return refused
          if (next.isSealed('role', a.name)) return reject('AUTHORITY_SEALED', `role ${a.name} is sealed`)
          if (!next.roleDefs.has(a.name) && (declared.get(a.name) ?? (declared.has(a.name) ? undefined : next.audiences.get(a.name))) !== undefined) {
            return reject('AUTHORITY_MALFORMED', `${a.name} is an audience of this page`)
          }
          if (a.name === 'owner') return reject('AUTHORITY_MALFORMED', 'the owner role holds every runtime capability, always')
          if (a.caps === null) {
            if ([...next.grants.values()].some(g => g.role === a.name)) return reject('AUTHORITY_MALFORMED', `grants still name ${a.name}: revoke them first`)
            next.roleDefs.delete(a.name)
            break
          }
          // Whoever defines a role holds what it gives: a definition is a grant to everyone who holds it
          for (const cap of a.caps) {
            const missing = next.roleDefs.get(a.name)?.caps.includes(cap) ? need(cap, PAGE, `a role with ${cap}`) : forGood(cap, `a role with ${cap}`)
            if (missing !== null) return missing
          }
          const past = a.caps.includes('govern') ? beyond(a.caps, PAGE, `a role with govern and ${a.caps.filter(cap => cap !== 'govern').join(', ')}`, () => NEVER) : null
          if (past !== null) return past
          next.roleDefs.set(a.name, { name: a.name, label: a.label, caps: [...a.caps].sort() })
          break
        }
        case 'capability': {
          const refused = governs('declaring a capability')
          if (refused !== null) return refused
          for (const r of a.defaultRoles ?? []) {
            const def = next.roleDefs.get(r)
            if (def === undefined) return reject('AUTHORITY_MALFORMED', `no role ${r}`)
            if (next.isSealed('role', r)) return reject('AUTHORITY_SEALED', `role ${r} is sealed`)
            if (!def.caps.includes(a.name)) {
              const short = forGood('govern', `giving ${a.name} to ${r}`)
              if (short !== null) return short
              next.roleDefs.set(r, { ...def, caps: [...def.caps, a.name].sort() })
            }
          }
          next.capabilities.set(a.name, { label: a.label, ...(a.description !== undefined ? { description: a.description } : {}) })
          break
        }
        case 'group_member': {
          const refused = need('admit', PAGE, 'changing a group') ?? dominate(a.group, `changing ${a.group}`, { until: a.remove === true ? undefined : a.untilMs ?? NEVER })
          if (refused !== null) return refused
          if (governSealed()) return reject('AUTHORITY_SEALED', 'the authority is sealed')
          const member = holderOf(a.member)
          const key = groupMemberKey(a.group, member)
          if (a.remove === true) {
            if (!next.groupMembers.has(key)) return reject('AUTHORITY_MALFORMED', `${a.member} is not in ${a.group}`)
            next.groupMembers.delete(key)
            break
          }
          const problem = groupNestingProblem(next.groupMembers, a.group, a.member)
          if (problem !== null) return reject('AUTHORITY_MALFORMED', problem)
          welcome(member)
          given.add(member)
          next.groupMembers.set(key, { group: a.group, member, ...(a.untilMs !== undefined ? { untilMs: a.untilMs } : {}) })
          break
        }
        case 'target_policy': {
          const refused = governs('cutting inheritance')
          if (refused !== null) return refused
          if (a.inherit) {
            const short = opens(a.target)
            if (short !== null) return short
            next.cuts.delete(a.target)
          } else next.cuts.add(a.target)
          break
        }
        case 'admission_mode': {
          // Requiring approval tightens admission: any admitter may. Lifting it governs; an agent may
          // require approval, never lift it.
          const lifting = a.mode === 'attested' && next.admissionMode === 'approval'
          const refused = lifting ? governs('letting devices in without approval') : need('admit', PAGE, 'requiring approval')
          if (refused !== null) return refused
          if (lifting && state.accountKind?.(next.accounts.get(author) ?? '') === 'agent') {
            return reject('AUTHORITY_UNAUTHORIZED', "only a person's device turns approval off")
          }
          next.admissionMode = a.mode
          if (a.mode === 'attested') next.joinRequests.clear()
          break
        }
        case 'approval_scope': {
          const widening = a.scope === 'unnamed' && next.approvalScope === 'every'
          const refused = widening ? governs('letting named accounts skip approval') : need('admit', PAGE, 'holding every account back')
          if (refused !== null) return refused
          if (widening && state.accountKind?.(next.accounts.get(author) ?? '') === 'agent') {
            return reject('AUTHORITY_UNAUTHORIZED', "only a person's device lets named accounts skip approval again")
          }
          next.approvalScope = a.scope
          break
        }
        case 'decline_join': {
          const refused = need('admit', PAGE, 'declining a join request')
          if (refused !== null) return refused
          next.joinRequests.delete(a.principalHex)
          break
        }
        case 'approve_join': {
          const request = next.joinRequests.get(a.principalHex)
          if (request === undefined) return reject('AUTHORITY_MALFORMED', 'no such join request')
          if (request.limit !== undefined) {
            if (a.role !== undefined) return reject('AUTHORITY_MALFORMED', 'a key that works for somebody is let in with what it asked for')
            const refused = need('admit', PAGE, 'approving a join') ?? dominate(accountSubject(request.accountId!), `letting in a key that works for ${request.accountId}`) ?? (asks ? null : letLimited(a.principalHex, request.accountId!, request.limit, state))
            if (refused !== null) return refused
            if (asks) break
            adoptRequestName(a.principalHex, request)
            break
          }
          // The role is the person's, on all their devices: their account's, or the key's if it signed in as none
          const device = deviceSubjectOf(a.principalHex)
          const subject = request.accountId !== undefined ? accountSubject(request.accountId) : device
          // An account that has a role here keeps it: another device of a reader does not make it what newcomers are by default
          const named = namedOnPage(state, subject)
          const had = request.inviteId !== undefined && next.invites.get(request.inviteId)?.redeemers.includes(subject) === true
          // In the place of lost devices it has what they had, and no more
          const lost = request.signIn?.lost.filter(id => next.devices.has(id) && !next.revoked.has(id)) ?? [], held = lost.flatMap(id => [...memberIndex(next).memberOf.get(deviceSubjectOf(id)) ?? []])
          if (request.signIn !== undefined && (lost.length === 0 || a.role !== undefined)) return reject('AUTHORITY_MALFORMED', 'it takes the place of a device that is here, with what that one has')
          const role = request.signIn !== undefined ? undefined : a.role ?? (named && had ? undefined : request.role) ?? (named ? undefined : next.defaultRole ?? undefined)
          if (role === undefined && request.accountId === undefined && request.seats === undefined) return reject('AUTHORITY_MALFORMED', 'approving a key that signed in as no account names a role')
          let refused = need('admit', PAGE, 'approving a join')
          // What it inherits through its account, and the role it is granted, are the approver's to give
          if (refused === null && request.accountId !== undefined) refused = dominate(`acct:${request.accountId}`, `letting in a device of ${request.accountId}`, { but: withheld === null ? null : CONFIRMED_CAPABILITIES })
          if (refused === null && role !== undefined) refused = grantable({ subject, role, target: PAGE }, `approving a join as ${role}`) ?? naming(subject, role)
          for (const { group } of request.seats ?? []) {
            refused ??= dominate(group, `letting in somebody of ${group}`)
          }
          for (const id of lost) refused ??= mayPutOut(id) ?? dominate(deviceSubjectOf(id), 'giving a new device what the lost one had')
          for (const [set] of held) { const grant = directGrant(set); if (grant !== null) refused ??= grantable({ subject, ...grant, untilMs: at }, `giving a new device the role ${grant.role} of the lost one`) }
          if (refused !== null) return refused
          if (asks) break
          next.joinRequests.delete(a.principalHex)
          enrol(a.principalHex)
          letIn(a.principalHex, author)
          if (request.accountId !== undefined) {
            next.removedPeople.delete(request.accountId)
            bind(a.principalHex, request.accountId)
            next.settledJoins.set(a.principalHex, withheld === null)
            if (request.issuer !== undefined) next.confirmedBy.set(a.principalHex, request.issuer)
            setOrganizations(request.accountId, request.groups ?? [])
          }
          if (role !== undefined && request.inviteId !== undefined) giveInvited(request.inviteId, subject, role)
          else if (role !== undefined) putGrant(subject, role, PAGE)
          for (const id of lost) removeDevice(id)
          for (const [set, until] of held) {
            const grant = directGrant(set), key = groupMemberKey(set, device), had = grant === null ? next.groupMembers.get(key) : next.grants.get(grantKey(device, grant.role, grant.target))
            const ends = Math.max(until, had === undefined ? 0 : had.untilMs ?? NEVER), untilMs = ends === NEVER ? undefined : ends
            if (grant !== null) putGrant(device, grant.role, grant.target, untilMs)
            else if (fromOf(set) === null && !isOwnCohort(set)) next.groupMembers.set(key, { group: set, member: device, ...(untilMs === undefined ? {} : { untilMs }) })
          }
          if (request.signIn !== undefined) {
            // Their word counts here no more, though the other log's chain, as far as this one goes it, still has them among those who sign
            const { source } = request.signIn, from = next.sources.get(source)!, seat = request.seats![0]!.seen!.seat
            next.sources.set(source, { ...from, barred: { ...Object.fromEntries(lost.map(id => [id, { atMs: 0, seat, held: {}, place: a.principalHex }])), ...from.barred } })
          }
          for (const m of request.seats ?? []) {
            // Nothing of what they lost here meanwhile
            const ends = request.signIn === undefined ? [NEVER] : held.flatMap(([set, until]) => (set === m.group ? [until] : []))
            if (ends.length === 0) continue
            const member = holderOf(device), key = groupMemberKey(m.group, member), { source } = fromOf(m.group)!
            const { untilMs = NEVER, ...rest } = m, until = Math.min(untilMs, Math.max(...ends))
            next.groupMembers.set(key, { ...rest, member, ...(until === NEVER ? {} : { untilMs: until }) })
            given.add(device).add(member)
            // By this seat they are welcome again, also where they had been removed
            const from = next.sources.get(source)!
            if (from.out.includes(m.seen!.seat)) next.sources.set(source, { ...from, out: from.out.filter(seat => seat !== m.seen!.seat) })
          }
          adoptRequestName(a.principalHex, request)
          if (request.secret !== undefined) offered.set(holderOf(device), request.secret)
          break
        }
        case 'default_role': {
          const refused = governs('setting the default role')
          if (refused !== null) return refused
          if (a.role !== null && !next.roleDefs.has(a.role)) return reject('AUTHORITY_MALFORMED', `no role ${a.role}`)
          next.defaultRole = a.role
          break
        }
        case 'branch_policy': {
          const refused = need('bind', `branch:${a.branch}`, 'setting who reads a branch')
          if (refused !== null) return refused
          if (a.policy === null) next.branchPolicies.delete(a.branch)
          else next.branchPolicies.set(a.branch, a.policy)
          break
        }
        case 'join': {
          const body: JoinAttestationBody = {
            logId: genesis.logId,
            deviceHex: author,
            accountId: a.accountId,
            issuedAtMs: a.issuedAtMs,
            expiresAtMs: a.expiresAtMs,
            groups: a.groups ?? [],
            ...(a.inviteId !== undefined ? { inviteId: a.inviteId } : {}),
            ...(a.limit !== undefined ? { limit: a.limit } : {}),
          }
          const second = list[1]
          if (a.inviteId !== undefined && !(second?.relation === 'redeem' && second.inviteId === a.inviteId)) {
            return reject('AUTHORITY_INVITE_INVALID', 'this account was attested for an invitation: the same fact redeems it')
          }
          const issuer = issuerKey(trusting(genesis, next), a.issuerHex)
          if (issuer === undefined || a.issuedAtMs - genesis.maxAttestationSkewMs > nowMs || nowMs > a.expiresAtMs) {
            return reject('AUTHORITY_SELF_ADMISSION_REJECTED', 'the attestation is not from a trusted issuer, or is not fresh at the authority clock')
          }
          if (!verifyJoinAttestation(issuer, body, a.signatureHex)) {
            return reject('AUTHORITY_ATTESTATION_INVALID', 'the issuer signature does not cover this device and log')
          }
          if (next.banned.has(me) || next.banned.has(accountSubject(a.accountId))) {
            return reject('AUTHORITY_BANNED', 'this device or account is banned from the log')
          }
          if (next.revoked.has(author)) return reject('AUTHORITY_SELF_ADMISSION_REJECTED', 'this device was removed; an admitter re-admits it')
          if (next.removedPeople.has(a.accountId) && !invitedSince(a.accountId)) return reject('AUTHORITY_SELF_ADMISSION_REJECTED', 'this person was removed; a new grant or invitation brings them back')
          if (next.keyringScopes.has(author)) return reject('AUTHORITY_KEYRING_ACCOUNT', 'a keyring acts for no account, so it signs in as none')
          pendingJoin = {
            device: author,
            account: a.accountId,
            issuer: a.issuerHex,
            signatureHex: a.signatureHex,
            issuedAt: a.issuedAtMs,
            expires: a.expiresAtMs,
            groups: a.groups ?? [],
            ...(a.limit !== undefined ? { limit: a.limit } : {}),
          }
          break
        }
        case 'open_join': {
          if (next.banned.has(author)) return reject('AUTHORITY_BANNED', 'this device is banned from the log')
          if (next.revoked.has(author) || !canOn(state, me, 'read', PAGE, at)) {
            return reject('AUTHORITY_OPEN_ROLE_REJECTED', 'this page is not open to anyone, or the device was removed')
          }
          // A page that requires approval holds open joins back too, as requests
          if (next.admissionMode === 'approval' && !next.devices.has(author)) {
            queueJoinRequest(next.joinRequests, author, { requestedAtMs: nowMs })
            break
          }
          enrol(author)
          break
        }
        case 'group_epoch': {
          if (isSeatGroup(a.group)) return reject('AUTHORITY_MALFORMED', 'such a name is for people\'s secrets')
          // A group a removed device still reads (stale), or whose current epoch a reader's expiry
          // passed (`epochReaderExpired`), may be rekeyed by any writer it holds too: a group only
          // writers hold would otherwise keep writing to the removed or expired one
          const target = `keys:${a.group}`
          const head = regs.groups.get(a.group)
          const healing = (next.staleGroups.has(a.group) || (head !== undefined && !rotated.has(a.group) && epochReaderExpired(() => before, regs, a.group, head.currentEpoch, at))) &&
            holds('write', target)
          // Whoever starts a circle starts its first epoch with it, and whoever just left it starts none
          const listed = isCircle(a.group) ? next.circles.get(a.group)?.has(author) === true : undefined
          if (listed === false || (listed === undefined && !holds('courier', target) && !healing)) return reject('AUTHORITY_UNAUTHORIZED', `starting an epoch of ${a.group} needs courier on ${target} (or write, for a stale group)`)
          // Whoever starts an epoch knows its key: only a holder of the group's keys
          if (listed === undefined && !canOn(state, me, 'read', target, at)) return reject('AUTHORITY_UNAUTHORIZED', `group ${a.group} is not this device's to key`)
          const g = next.groups.get(a.group)
          if (rotated.has(a.group)) return reject('AUTHORITY_MALFORMED', `an entry starts one epoch of ${a.group}`)
          if (g?.epochs.has(a.epoch) === true) {
            // There is that key already, so this is no new one, and the rest of the entry holds. Whoever it removes leaves
            // the group without a new key, as after any removal that starts none
            if (list.length > 1) break
            return reject('AUTHORITY_MALFORMED', `group ${a.group} has this epoch already`)
          }
          if (g !== undefined && a.number !== undefined) return reject('AUTHORITY_MALFORMED', `only the first epoch of ${a.group} says its number`)
          rotated.set(a.group, a.left ?? '')
          if (g === undefined) {
            next.groups.set(a.group, {
              currentEpoch: a.epoch,
              startedMs: at,
              left: '',
              epochs: new Map([[a.epoch, a.number ?? 1]]),
              pseudonyms: new Map([[a.epoch, new Set(a.pseudonyms)]]),
            })
          } else {
            g.epochs.set(a.epoch, g.epochs.get(g.currentEpoch)! + 1)
            g.currentEpoch = a.epoch
            g.startedMs = at
            g.pseudonyms.set(a.epoch, new Set(a.pseudonyms))
          }
          break
        }
        case 'circle': {
          // Its name is used up with its keys: whoever started it would be back at them, or be handed them as a member
          if (!next.circles.has(a.circle) && regs.groups.has(a.circle)) return reject('AUTHORITY_MALFORMED', `circle ${a.circle} ended: a new one has a new name`)
          const person = (id: PrincipalId): string | undefined => approvedAccount(next, id) ?? next.keyringOwners.get(id)?.accountId
          const mine = person(author)
          const circles = changeCircle(next.circles, author, a, id => mine !== undefined && person(id) === mine)
          if ('reason' in circles) return reject(circles.code, circles.reason)
          next.circles = circles
          break
        }
        case 'group_pseudonyms': {
          const refused = need('courier', `keys:${a.group}`, 'listing pseudonyms')
          if (refused !== null) return refused
          if (a.pseudonyms.length === 0) return reject('AUTHORITY_MALFORMED', 'there is no pseudonym to list')
          const listed = next.groups.get(a.group)?.pseudonyms.get(a.epoch)
          if (listed === undefined) return reject('AUTHORITY_MALFORMED', `group ${a.group} has no epoch ${a.epoch}`)
          if (a.pseudonyms.some(h => listed.has(h))) return reject('AUTHORITY_MALFORMED', 'a pseudonym is already listed')
          // Copy on write: earlier registers share this set
          next.groups.get(a.group)!.pseudonyms.set(a.epoch, new Set([...listed, ...a.pseudonyms]))
          break
        }
        case 'bind': {
          const held = next.bindingsOf(a.topics)
          const refused = mayBind(a.topics)
          if (refused !== null) return refused
          // They change together, so they share one history
          const domain = domainOf(a.topics[0]!), elsewhere = a.topics.find(t => domainOf(t) !== domain)
          if (elsewhere !== undefined) return reject('AUTHORITY_MALFORMED', `${a.topics[0]!} is in the domain ${domain}, and ${elsewhere} in ${domainOf(elsewhere)}`)
          const none = a.topics.find(t => isTemplate(t) && templateOf(t.replaceAll('*', '_'), domain) !== t)
          if (none !== undefined) return reject('AUTHORITY_MALFORMED', `no topic of ${domain} fits ${none}`)
          // The interpreter as its name resolves here: its ref is part of the program hash
          const interpreter = a.interpreter ?? DEFAULT_INTERPRETER
          const interpreterRef = registryAt(next, interpreter, nowMs + 1)?.ref ?? ''
          const programHash = bindingProgramHash({ ...a, interpreterRef })
          // A topic is created once: the same binding again changes nothing, a different one is a rebind's job
          if (held.length === 1 && sameNames(held[0]!.topics, a.topics) && held[0]!.programHash === programHash && sameValue(held[0]!.initialState, a.initialState) && sameLine(held[0]!, a)) break
          if (held.length > 0) return reject('AUTHORITY_BIND_EXISTS', `${held.flatMap(b => b.topics).join(', ')} is already bound; change its program with rebind`)
          const made = madeByTemplate(a.topics)
          if (made !== null) return made
          const named = interpreterRefusal(next, interpreter, domain, nowMs + 1) ?? unknownLine(a)
          if (named !== null) return named
          const unshown = unshownLaw(programHash, a.laws)
          if (unshown !== null) return unshown
          next.setBinding({
            topics: a.topics,
            domain,
            module: a.module,
            exportName: a.exportName,
            imports: a.imports,
            builtins: a.builtins,
            initialState: a.initialState,
            ...(a.config === undefined || a.config === null ? {} : { config: a.config }),
            interpreter,
            interpreterRef,
            programHash,
            ...(a.follows === undefined ? {} : { follows: a.follows }),
            ...(a.laws === undefined ? {} : { laws: a.laws }),
            revision: 0,
            boundMs: a.topics.map(() => nowMs),
            sinceMs: nowMs,
          })
          break
        }
        case 'rebind': {
          // Judged by what the entry shows (`installRelease`)
          if (a.release !== undefined) break
          const held = next.bindingsOf(a.topics), bound = held[0]
          const refused = mayBind(a.topics)
          if (refused !== null) return refused
          if (bound === undefined) return reject('AUTHORITY_REBIND_UNBOUND', `${a.topics.join(', ')} is not bound`)
          if (held.length > 1) return reject('AUTHORITY_BIND_EXISTS', `${held.map(b => b.topics.join(', ')).join(' and ')} are bound apart from each other`)
          const interpreter = a.interpreter ?? DEFAULT_INTERPRETER
          const interpreterRef = registryAt(next, interpreter, nowMs + 1)?.ref ?? ''
          const programHash = bindingProgramHash({ ...a, interpreterRef })
          // Already running it: a repeat or a raced twin changes nothing
          if (sameNames(bound.topics, a.topics) && bound.programHash === programHash && (a.initialState === undefined || sameValue(bound.initialState, a.initialState)) && sameLine(bound, a)) break
          if (bound.programHash !== a.from.programHash || bound.revision !== a.from.revision) {
            return reject('AUTHORITY_REBIND_STALE', `${bound.topics.join(', ')} is no longer ${a.from.programHash} at revision ${a.from.revision}`)
          }
          const left = bound.topics.filter(t => !a.topics.includes(t)), added = a.topics.filter(t => !bound.topics.includes(t))
          if (left.length > 0) return reject('AUTHORITY_MALFORMED', `what is bound together stays together: name ${left.join(', ')} too`)
          const made = madeByTemplate(added)
          if (made !== null) return made
          const named = interpreterRefusal(next, interpreter, bound.domain, nowMs + 1) ?? unknownLine(a)
          if (named !== null) return named
          // Existing binding laws cannot be dropped on rebind; every required law must be shown
          const mergedLaws = [...new Set([...(bound.laws ?? []), ...(a.laws ?? [])])].sort()
          const unshown = unshownLaw(programHash, mergedLaws)
          if (unshown !== null) return unshown
          next.dropBinding(bound)
          next.setBinding({
            topics: a.topics,
            domain: bound.domain,
            module: a.module,
            exportName: a.exportName,
            imports: a.imports,
            builtins: a.builtins,
            initialState: a.initialState === undefined ? bound.initialState : a.initialState,
            ...beganWith(bound, a),
            ...(a.config === undefined || a.config === null ? {} : { config: a.config }),
            interpreter,
            interpreterRef,
            programHash,
            ...(a.follows === undefined ? {} : { follows: a.follows }),
            ...(mergedLaws.length === 0 ? {} : { laws: mergedLaws }),
            revision: bound.revision + 1,
            boundMs: a.topics.map(t => bound.boundMs[bound.topics.indexOf(t)] ?? nowMs),
            sinceMs: nowMs,
            ...earlierBindings(bound, { interpreterRef }, settlesSingly(next, bound.domain)),
          })
          break
        }
        case 'wrap_key': {
          // A device that just joined in this fact, or waits as a join request, publishes it too: whoever
          // admits or approves it seals its keys at once
          const joinedHere = (selfAdmission || boundRedemption) && !next.revoked.has(author)
          if (!holds('read') && !joinedHere && !next.joinRequests.has(author)) return reject('AUTHORITY_UNAUTHORIZED', 'publishing a wrap key needs read')
          next.wrapKeys.set(author, a.wrapKeyHex)
          agrees(author)
          break
        }
        case 'member_wrap_key': {
          const refused = need('admit', PAGE, "stating a member's wrap key")
          if (refused !== null) return refused
          if (isKeyring(a.principalHex)) return reject('AUTHORITY_RECOVERY_KEYRING', 'only guardians change the recovery keyring')
          if (!next.devices.has(a.principalHex) || next.revoked.has(a.principalHex)) return reject('AUTHORITY_MALFORMED', 'the wrap key must name a current member')
          if (!next.wrapKeys.has(a.principalHex)) next.wrapKeys.set(a.principalHex, a.wrapKeyHex)
          break
        }
        case 'seal': {
          if (!validSeal(a.action, a.resource)) return reject('AUTHORITY_MALFORMED', `${a.action} on ${a.resource} is not sealable`)
          const target = sealTarget(a.action, a.resource)
          let refused = need('seal', target, `sealing ${a.action}`)
          // Sealing freezes what it names: the sealer holds all of it. With the authority also what takes a vote, which nobody could give or take back again
          const frozen = a.action === 'grants'
            ? [...next.grants.values()].filter(g => g.target === a.resource).flatMap(g => next.roleDefs.get(g.role)?.caps ?? [])
            : a.action === 'role' ? next.roleDefs.get(a.resource)?.caps ?? [] : a.action === 'govern' ? ['govern', ...gated.filter(isRuntimeCapability)] : []
          for (const cap of new Set(frozen)) refused ??= need(cap, target, `sealing ${a.action} on ${a.resource}`)
          if (refused !== null) return refused
          if (isSetting(a.action)) decides().holdSettings(next, a.action, a.resource, nowMs + 1)
          next.seals.add(`${a.action}:${a.resource}`)
          break
        }
        case 'release':
        case 'unrelease': {
          const refused = need('bind', `branch:${a.branch}`, a.relation === 'release' ? 'publishing a release' : 'withdrawing a release')
          if (refused !== null) return refused
          if (next.isSealed('release', a.branch)) return reject('AUTHORITY_SEALED', `branch ${a.branch} is sealed`)
          if (a.relation === 'release' && a.replaces !== undefined && a.replaces !== releaseDigest(next.releases.get(a.branch))) return reject('AUTHORITY_RELEASE_STALE', `branch ${a.branch} has another release than the one this replaces`)
          if (a.relation === 'release') next.releases.set(a.branch, { treeRoot: a.treeRoot, entry: a.entry, files: a.files, author })
          else next.releases.delete(a.branch)
          break
        }
        case 'route': {
          const refused = governs('routing participants')
          if (refused !== null) return refused
          if (a.branch === null) next.routes.delete(a.key)
          else next.routes.set(a.key, a.branch)
          break
        }
        case 'invite': {
          // An invite is a grant to whoever redeems it: the inviter dominates it now
          const refused = grantable({ subject: INVITEE, role: a.role, target: PAGE }, `inviting as ${a.role}`)
          if (refused !== null) return refused
          if (sealedGrants(PAGE)) return reject('AUTHORITY_SEALED', 'grants on the page are sealed')
          const id = inviteIdOf(a.publicKeyHex)
          if (next.invites.has(id)) return reject('AUTHORITY_MALFORMED', 'this invite key is already used')
          next.invites.set(id, { publicKeyHex: a.publicKeyHex, role: a.role, maxUses: a.maxUses, madeAtMs: nowMs, expiresAtMs: a.expiresAtMs, uses: 0, revoked: false, redeemers: [], waiting: [], ...(a.accountDigest !== undefined ? { accountDigest: a.accountDigest } : {}) })
          break
        }
        case 'revoke_invite': {
          const inv = next.invites.get(a.inviteId)
          if (inv === undefined) return reject('AUTHORITY_MALFORMED', 'no such invite')
          // As revoking a grant of its role; one to a role that is gone gives nothing, so `admit` is enough
          const refused = state.roleCaps(inv.role) === undefined ? need('admit', PAGE, 'withdrawing an invite')
            : grantable({ subject: INVITEE, role: inv.role, target: PAGE }, `withdrawing an invite as ${inv.role}`, true)
          if (refused !== null) return refused
          next.invites.set(a.inviteId, { ...inv, revoked: true })
          break
        }
        case 'redeem': {
          const inv = next.invites.get(a.inviteId)
          if (inv === undefined || inv.revoked) return reject('AUTHORITY_INVITE_INVALID', 'no such invite, or it was withdrawn')
          // A bound invite (an email invite, say) redeems only with an attested join, earlier in
          // this fact, for its account: a forwarded link is no use to anyone else
          if (inv.accountDigest !== undefined && (pendingJoin === undefined || inviteAccountDigest(genesis.logId, pendingJoin.account) !== inv.accountDigest)) {
            return reject('AUTHORITY_INVITE_ACCOUNT', 'this invitation is for another account: sign in as the invited account')
          }
          if (next.revoked.has(author)) return reject('AUTHORITY_UNAUTHORIZED', 'this device was removed; an admitter re-admits it')
          // The role goes to the person: to their account, so that every device of theirs comes in by it, or to the key of somebody signed in as none
          const account = pendingJoin?.account ?? next.accounts.get(author)
          const who = account !== undefined ? accountSubject(account) : me
          // Whoever redeemed it before (a join sent again after its answer was lost, another device of theirs) spends nothing again
          const given = inv.redeemers.includes(who) || inv.redeemers.includes(me)
          if (who !== me && inv.waiting.includes(me)) {
            // It waited as a key and signs in now: the account waits in its place
            next.invites.set(a.inviteId, { ...inv, waiting: [...inv.waiting.filter(w => w !== me && w !== who), who] })
          } else if (!given && !inv.waiting.includes(who)) {
            // An invitation gives and never takes: whoever is in and has all that its role has stays what they are
            if (account !== undefined && isIn(state, account) && state.roleCaps(inv.role)?.every(cap => canOn(state, who, cap, PAGE, at)) === true) break
            if (nowMs > inv.expiresAtMs) return reject('AUTHORITY_INVITE_EXPIRED', 'the invite expired')
            let valid: boolean
            try {
              valid = verifyMLDSA65Sync(hexToBytes(inv.publicKeyHex), inviteRedeemMessage({ logId: genesis.logId, inviteId: a.inviteId, deviceHex: author }), hexToBytes(a.signatureHex))
            } catch (error) {
              throwHostFault(error)
              valid = false
            }
            if (!valid) return reject('AUTHORITY_INVITE_INVALID', 'the invite signature does not cover this device and log')
            if (inv.uses >= inv.maxUses) return reject('AUTHORITY_INVITE_EXHAUSTED', 'the invite has no uses left')
            next.invites.set(a.inviteId, { ...inv, uses: inv.uses + 1, waiting: [...inv.waiting, who] })
          }
          if (pendingJoin !== undefined) {
            redeemed = { inviteId: a.inviteId, role: inv.role, given }
            break
          }
          // Once let in, it gives nothing again: a role taken away since stays away (a redemption is no standing grant)
          if (next.devices.has(author)) {
            if (!given) giveInvited(a.inviteId, who, inv.role)
            break
          }
          // A page that requires approval keeps the redemption as a request: a forwarded invite link
          // lets no one in unseen. An admitter approves it with the invite's role
          if (next.admissionMode === 'approval') {
            queueJoinRequest(next.joinRequests, author, { inviteId: a.inviteId, role: inv.role, requestedAtMs: nowMs })
            break
          }
          enrol(author)
          giveInvited(a.inviteId, who, inv.role)
          break
        }
        case 'issuers': {
          if (regs.quorum !== null && !byQuorum) return reject('AUTHORITY_QUORUM_REQUIRED', "only the page's quorum says who confirms accounts: propose it (its signers take one off by a step)")
          const refused = governs('saying who confirms accounts')
          if (refused !== null) return refused
          const { trustedIssuers } = trusting(genesis, next), ids = new Set<string>(a.issuers.map(principalOf)), gone = new Set(trustedIssuers.map(principalOf).filter(id => !ids.has(id)))
          if (a.outFromMs !== undefined && gone.size === 0) return reject('AUTHORITY_MALFORMED', 'nobody is out by the word of one who stays')
          distrust(gone, a.outFromMs)
          next.issuers = a.issuers
          refinalized = true
          break
        }
        case 'hosts': {
          const refused = governs('saying which hosts keep the page')
          if (refused !== null) return refused
          next.hosts = a.hosts
          break
        }
        case 'approval': {
          const refused = governs('setting what needs an approval')
          if (refused !== null) return refused
          // Whoever sets it says which page may ask, and that stands before all else: an administrator who isn't the owner could name one of their own
          if (regs.approval === null && !((next.signers.need ?? 1) > 1 ? asGroup : author in next.signers.devices || author in next.signers.proofs)) return reject('AUTHORITY_UNAUTHORIZED', 'only the owner of this log says what needs an approval, or its group by a proposal')
          if (a.approval?.by !== undefined && next.signers.need === null) return reject('AUTHORITY_MALFORMED', "an owner's approvals are given with their passkeys, so the rule names nobody")
          if (a.approval !== null && !approversOf(next, a.approval).some(key => mayAgree(next, key))) return reject('APPROVAL_NOBODY', 'nobody of this log could approve anything: it takes a passkey that signs here')
          if (a.approval?.need !== undefined && next.signers.need !== null) return reject('AUTHORITY_MALFORMED', 'a group agrees by people: its quorum says how many')
          if (a.approval?.need !== undefined && approvalKeys(next, a.approval).filter(key => mayAgree(next, key)).length < a.approval.need) return reject('APPROVAL_NOBODY', 'nobody could approve anything: it takes a second key of the owner')
          next.approval = a.approval
          break
        }
        case 'history_retention': {
          const refused = governs('setting how much history the page keeps')
          if (refused !== null) return refused
          next.historyRetention = a.retention
          break
        }
        case 'ban': {
          // Whoever may put a device out of the page may ban it: what keeps both in bounds is dominance
          const refused = holds('admit') ? null : need('moderate', PAGE, 'banning')
          if (refused !== null) return refused
          const named = subjectKind(a.subject) === 'account' ? a.subject.slice(5) : null
          // Banning an account stops its devices, and lifting the ban gives back what it holds
          const devices = named === null ? [principalOfSubject(a.subject)] : devicesOf(a.subject)
          if (a.banned) {
            const account = named ?? next.accounts.get(devices[0]!)
            if (devices.includes(creatorKey) || (account !== undefined && account === genesis.creatorAccountId)) {
              return reject('AUTHORITY_MALFORMED', "the log's creator is never banned")
            }
          }
          if (a.banned || next.banned.has(a.subject)) {
            // Lifting one is judged as if it were lifted already (a banned principal acts as nothing)
            const judged: AuthorityState = a.banned ? state : { ...state, isBanned: s => s !== a.subject && state.isBanned(s) }
            for (const s of new Set([a.subject, ...devices.map(deviceSubjectOf)])) {
              const undom = dominate(s, `${a.banned ? 'banning' : 'lifting the ban on'} ${a.subject}`, { judged })
              if (undom !== null) return undom
            }
          }
          if (a.banned) {
            if (named === null && outranked(author, devices[0]!)) return refuseOutranked(devices[0]!)
            next.banned.add(a.subject)
            // Who is shut out does not come back with a keyring they set up
            if (named !== null) for (const [k, o] of [...next.keyringOwners]) if (o.accountId === named) removeDevice(k)
          } else next.banned.delete(a.subject)
          break
        }
        case 'withdraw':
        case 'hide': {
          const refused = need('moderate', PAGE, a.relation === 'withdraw' ? 'withdrawing facts' : 'hiding content')
          if (refused !== null) return refused
          if (!next.domainFinality.has(a.domain)) return reject('AUTHORITY_UNKNOWN_DOMAIN', `no domain ${a.domain}`)
          const ordered = hasOrder(next.domainFinality.get(a.domain))
          if (ordered && a.relation === 'withdraw') return reject('AUTHORITY_WITHDRAW_ORDERED', `${a.domain} has an order, and nobody takes a final fact out of it: hide its content, and undo its effect with a new fact`)
          if (!ordered && a.relation === 'hide') return reject('AUTHORITY_HIDE_UNORDERED', `${a.domain} has no order of its own: withdraw the fact`)
          const shown = new Map(a.relation === 'withdraw' ? a.requests?.map(r => [r.factId, r.shown]) : [])
          const sealed = (domainPrivacyAt(next, a.domain, nowMs)?.content ?? 'public') !== 'public'
          for (const request of shown.values()) if (sealed === (request instanceof Uint8Array)) return reject('AUTHORITY_MALFORMED', 'a withdrawn request is shown sealed in a private domain, and only there')
          for (const id of a.factIds) {
            const key = domainFactKey(a.domain, id)
            if (a.relation === 'hide') { next.hidden.set(key, a.height); continue }
            if (next.withdrawn.has(key)) continue
            next.withdrawn.set(key, nowMs)
            const request = shown.get(id)
            if (request !== undefined) next.withdrawnRequests.set(key, request)
          }
          for (const { factId, digests } of a.relation === 'withdraw' ? a.sealings ?? [] : []) for (const digest of digests) {
            next.withdrawnCopies.add(domainFactKey(a.domain, bytesToHex(copyBySealing(hexToBytes(factId), hexToBytes(digest)))))
          }
          break
        }
        case 'quorum': {
          const refused = governs('setting a quorum')
          if (refused !== null) return refused
          if (regs.quorum !== null && !byQuorum) return reject('AUTHORITY_QUORUM_REQUIRED', 'only the quorum itself changes the quorum: propose it')
          if (a.quorum?.approvers === 'signers' && next.signers.need === null) return reject('AUTHORITY_MALFORMED', 'this log has one owner: only the signers of a group are its quorum')
          // Whoever else decides from now on, or elsewhere, is asked anew
          if (a.quorum === null || next.quorum === null || a.quorum.votes !== next.quorum.votes || String(a.quorum.approvers) !== String(next.quorum.approvers)) next.proposals.clear()
          next.quorum = a.quorum
          break
        }
        case 'propose': {
          if (next.quorum === null) return reject('AUTHORITY_MALFORMED', 'this page has no quorum: its holders act directly')
          const by = a.fallback === true ? next.quorum.fallback : next.quorum.approvers, parts = a.fallback === true || Array.isArray(next.quorum.need) || next.quorum.votes !== undefined || next.quorum.kinds !== undefined || next.quorum.least !== undefined
          const p: ProposalRegister = {
            assertions: a.assertions, nonce: a.nonce, proposer: author, proposerKey: approverKey(regs, author), proposedAtMs: nowMs, expiresAtMs: a.expiresAtMs,
            ...(parts && by !== undefined ? { people: electorate(genesis, regs, by).size, seats: regs.seats.size } : {}),
            ...(a.fallback === true ? { fallback: true } : next.quorum.votes !== undefined ? { vote: entry.id } : {}), voices: {},
          }
          if (!mayVoice(genesis, regs, p, author)) return reject('AUTHORITY_UNAUTHORIZED', "only an approver of the page's quorum proposes")
          if (a.fallback === true && !decides().isFallback(next.quorum, a.assertions)) return reject('AUTHORITY_MALFORMED', 'those who stand by can only put themselves in the place of the approvers')
          if (a.expiresAtMs <= nowMs || a.expiresAtMs > nowMs + MAX_PROPOSAL_TTL_MS) {
            return reject('AUTHORITY_MALFORMED', `a proposal lapses after now and within ${MAX_PROPOSAL_TTL_MS} ms`)
          }
          const id = proposalIdOf(genesis.logId, a.nonce, a.assertions)
          if (next.proposals.has(id)) return reject('AUTHORITY_MALFORMED', 'this proposal is already pending')
          queueProposal(next.proposals, id, p.vote !== undefined ? p : { ...p, voices: { [p.proposerKey]: { by: [author], says: 'yes' } } }, nowMs)
          const failed = settle(id)
          if (failed !== null) return failed
          break
        }
        case 'voice': {
          const p = next.proposals.get(a.proposalId)
          if (p === undefined) return reject('AUTHORITY_PROPOSAL_UNKNOWN', 'no such pending proposal')
          if (p.vote !== undefined) return reject('AUTHORITY_MALFORMED', `the voices on it stand in the domain ${next.quorum!.votes!}`)
          if (p.passed !== undefined) return reject('AUTHORITY_PROPOSAL_WAITS', 'it has passed: only a proposal withdraws it')
          if (nowMs > p.expiresAtMs || (decidesMore(next.quorum) && decides().closed(rulesFor(next, next.quorum!), p, nowMs))) return reject('AUTHORITY_PROPOSAL_EXPIRED', 'no voice on it counts any more')
          if (!mayVoice(genesis, regs, p, author)) return reject('AUTHORITY_UNAUTHORIZED', "only an approver of the page's quorum has a voice")
          const key = approverKey(regs, author)
          if (!Object.hasOwn(p.voices, key) && Object.keys(p.voices).length >= MAX_VOICES) return reject('AUTHORITY_MALFORMED', `at most ${MAX_VOICES} voices stand in the authority`)
          const said = p.voices[key], also = said !== undefined && JSON.stringify(said.says) === JSON.stringify(a.says) ? said.by.filter(d => d !== author).slice(-7) : []
          next.proposals.set(a.proposalId, { ...p, voices: { ...p.voices, [key]: { by: [...also, author], says: a.says } } })
          const failed = settle(a.proposalId)
          if (failed !== null) return failed
          break
        }
        case 'carry_out':
        case 'outcome': {
          const p = next.proposals.get(a.proposalId)
          if (p === undefined) return reject('AUTHORITY_PROPOSAL_UNKNOWN', 'no such pending proposal')
          if (trying) return carry(a.proposalId)
          if (!isMember(genesis, regs, author, at)) return reject('AUTHORITY_UNAUTHORIZED', 'only a member goes on with a proposal')
          if (nowMs > lapsesMs(p)) return reject('AUTHORITY_PROPOSAL_EXPIRED', 'the proposal lapsed')
          if (a.relation === 'outcome') {
            // What the entry shows says what comes of it (`decides().readOutcome`, below)
            outcomeOf = a.proposalId
            break
          }
          if (p.passed === undefined) {
            if (p.vote !== undefined) return reject('AUTHORITY_PROPOSAL_WAITS', 'its voices stand in another domain: say their outcome')
            const failed = settle(a.proposalId)
            if (failed !== null) return failed
            if (next.proposals.get(a.proposalId) === p) return reject('AUTHORITY_PROPOSAL_WAITS', 'it is not decided yet')
            break
          }
          if (nowMs < p.passed.dueMs) return reject('AUTHORITY_PROPOSAL_WAITS', `it can be carried out from ${p.passed.dueMs} on`)
          const now = decides().basisNow(genesis, regs, a.proposalId, entry, nowMs, check!)
          if (typeof now !== 'string') return now
          let failed: AuthorityRejected | null = null
          if (now === p.passed.basis) failed = carry(a.proposalId)
          // Another change came first where this one changes something: it is judged anew, by what is in force now
          else if (p.vote !== undefined) next.proposals.delete(a.proposalId)
          else {
            const { passed: _, ...open } = p
            next.proposals.set(a.proposalId, open)
            failed = settle(a.proposalId)
          }
          if (failed !== null) return failed
          break
        }
        case 'withdraw_proposal': {
          const p = next.proposals.get(a.proposalId)
          if (p === undefined) return reject('AUTHORITY_PROPOSAL_UNKNOWN', 'no such pending proposal')
          if (!byQuorum && (p.passed !== undefined || !isMember(genesis, regs, author, at) || approverKey(regs, author) !== p.proposerKey)) {
            return reject('AUTHORITY_UNAUTHORIZED', p.passed !== undefined ? 'it has passed: only a proposal withdraws it' : 'only its proposer withdraws a proposal')
          }
          next.proposals.delete(a.proposalId)
          break
        }
        case 'guardians': {
          // The keyring reads for good
          const refused = governs('setting recovery guardians') ?? (a.guardians === null ? null : forGood('read', 'setting recovery guardians'))
          if (refused !== null) return refused
          const old = next.guardians
          // The previous keyring leaves as a removed device does (its groups need a new epoch), its requests with it
          if (old !== null) removeDevice(principalOf(old.keyringHex))
          next.recoveryRequests.clear()
          next.guardians = null
          if (a.guardians === null) break
          const k = principalOf(a.guardians.keyringHex)
          if (next.revoked.has(k) || next.devices.has(k)) {
            return reject('AUTHORITY_MALFORMED', 'a recovery keyring is a fresh key')
          }
          // It would be its person's second word
          const lent = a.guardians.guardians.find(g => workerOf(next, principalOf(g.principalHex)) !== undefined)
          if (lent !== undefined) return reject('AUTHORITY_WORKS_FOR', `guardian ${lent.principalHex.slice(0, 16)} works for somebody`)
          enrol(k)
          putGrant(deviceSubjectOf(k), 'reader', PAGE)
          next.wrapKeys.set(k, a.guardians.keyringWrapKeyHex)
          // Guardians recover the setter's identity: its account, or (a key without one) its grants
          const accountId = next.accounts.get(author)
          next.guardians = { ...a.guardians, ...(accountId !== undefined ? { accountId } : { principalHex: author }), setAtMs: nowMs }
          break
        }
        case 'recovery_request': {
          if (next.guardians === null) return reject('AUTHORITY_RECOVERY_NOT_SET', 'this log has no recovery guardians')
          if (next.revoked.has(author)) return reject('AUTHORITY_UNAUTHORIZED', 'this device was removed; an admitter re-admits it')
          // Guardians of an account recover it onto a device signed in as that account, so other accounts'
          // devices cannot crowd its request out: one the page knows as the account, or one carrying a fresh
          // attestation of it from a trusted issuer
          const account = next.guardians.accountId
          if (account !== undefined) {
            const known = next.accounts.get(author) ?? next.joinRequests.get(author)?.accountId
            const t = a.attestation
            const issuer = t === undefined ? undefined : issuerKey(trusting(genesis, next), t.issuerHex)
            const attested = t !== undefined && issuer !== undefined &&
              t.issuedAtMs - genesis.maxAttestationSkewMs <= nowMs && nowMs <= t.expiresAtMs &&
              verifyJoinAttestation(issuer, { logId: genesis.logId, deviceHex: author, accountId: account, issuedAtMs: t.issuedAtMs, expiresAtMs: t.expiresAtMs, groups: t.groups ?? [] }, t.signatureHex)
            if (known !== account && !attested) {
              return reject('AUTHORITY_RECOVERY_ACCOUNT', 'only a device signed in as the recovered account asks its guardians')
            }
          }
          // A retry neither restarts the delay of a pending request nor drops its shares; other commitments make its numbers anew
          const pending = next.recoveryRequests.get(author)
          if (pending !== undefined) {
            if (pending.commitments.join() !== a.commitments.join()) next.recoveryRequests.set(author, { ...pending, commitments: a.commitments, numbers: {} })
            break
          }
          const queued = queueRecoveryRequest(next.recoveryRequests, author, {
            wrapKeyHex: a.wrapKeyHex, requestedAtMs: nowMs, ...(a.label !== undefined ? { label: a.label } : {}), commitments: a.commitments, numbers: {}, shares: {},
          }, next.guardians.delayMs, nowMs)
          if (!queued) return reject('AUTHORITY_RECOVERY_REQUESTS_FULL', `the log holds ${MAX_RECOVERY_REQUESTS} pending recovery requests`)
          break
        }
        case 'recovery_number': {
          const g = next.guardians, device = principalOf(a.deviceHex), guardian = principalOf(a.guardianHex)
          if (g === null) return reject('AUTHORITY_RECOVERY_NOT_SET', 'this log has no recovery guardians')
          if (!g.guardians.some(x => x.principalHex === guardian)) return reject('AUTHORITY_RECOVERY_NOT_GUARDIAN', 'the number is for no listed guardian')
          const request = next.recoveryRequests.get(device)
          if (request === undefined) return reject('AUTHORITY_RECOVERY_REQUEST_UNKNOWN', 'no pending recovery request for this device')
          if ((author !== guardian && author !== device) || guardian === device) return reject('AUTHORITY_RECOVERY_NUMBER', 'only the guardian and the device say the number between them')
          const said = Object.hasOwn(request.numbers, guardian) ? request.numbers[guardian] : undefined, opens = author === device
          if (opens && said === undefined) return reject('AUTHORITY_RECOVERY_NUMBER', 'the guardian answers before the device opens')
          const before = opens ? said!.openingHex : said?.answerHex
          if (before === a.valueHex) break
          if (before !== undefined) return reject('AUTHORITY_RECOVERY_NUMBER', 'each side says its value once')
          const number = opens ? { ...said!, openingHex: a.valueHex } : { answerHex: a.valueHex }
          next.recoveryRequests.set(device, { ...request, numbers: { ...request.numbers, [guardian]: number } })
          break
        }
        case 'recovery_share': {
          const g = next.guardians
          if (g === null) return reject('AUTHORITY_RECOVERY_NOT_SET', 'this log has no recovery guardians')
          if (!g.guardians.some(x => x.principalHex === author)) return reject('AUTHORITY_RECOVERY_NOT_GUARDIAN', 'only a listed guardian answers a recovery request')
          const request = next.recoveryRequests.get(a.principalHex)
          if (request === undefined) return reject('AUTHORITY_RECOVERY_REQUEST_UNKNOWN', 'no pending recovery request for this device')
          if (nowMs < request.requestedAtMs + g.delayMs) {
            return reject('AUTHORITY_RECOVERY_DELAY', `guardians answer a recovery request from ${request.requestedAtMs + g.delayMs} (authority time)`)
          }
          next.recoveryRequests.set(a.principalHex, { ...request, shares: { ...request.shares, [author]: a.sealedShare } })
          break
        }
        case 'cancel_recovery': {
          const request = next.recoveryRequests.get(a.principalHex)
          if (request === undefined) return reject('AUTHORITY_RECOVERY_REQUEST_UNKNOWN', 'no pending recovery request for this device')
          const account = next.guardians?.accountId
          const ofAccount = account !== undefined && isMember(genesis, regs, author, at) && (next.accounts.get(author)) === account
          if (author !== a.principalHex && !ofAccount && !holds('admit')) {
            return reject('AUTHORITY_UNAUTHORIZED', 'cancelling a recovery needs admit, or a device of the recovered account')
          }
          next.recoveryRequests.delete(a.principalHex)
          break
        }
        case 'recover': {
          const g = next.guardians
          if (g === null) return reject('AUTHORITY_RECOVERY_NOT_SET', 'this log has no recovery guardians')
          if (author !== g.keyringHex) return reject('AUTHORITY_UNAUTHORIZED', 'only the recovery keyring completes a recovery')
          if (g.accountId !== undefined && next.removedPeople.has(g.accountId)) return reject('AUTHORITY_UNAUTHORIZED', 'this person was removed; a new grant or invitation brings them back')
          const request = next.recoveryRequests.get(a.principalHex)
          if (request === undefined) return reject('AUTHORITY_RECOVERY_REQUEST_UNKNOWN', 'no pending recovery request for this device')
          if (nowMs < request.requestedAtMs + g.delayMs) return reject('AUTHORITY_RECOVERY_DELAY', 'the recovery delay has not passed')
          const shares = recoveryShareCount(g, request)
          if (shares < g.threshold) return reject('AUTHORITY_RECOVERY_BELOW_THRESHOLD', `${shares} of ${g.threshold} guardians answered`)
          const device = deviceSubjectOf(a.principalHex)
          enrol(a.principalHex)
          // The recovered device takes the guarded identity: the account's grants through the
          // account, a key-only setter's grants copied to the new key
          if (g.accountId !== undefined && !next.accounts.has(a.principalHex)) bind(a.principalHex, g.accountId)
          if (next.settledJoins.has(a.principalHex)) next.settledJoins.set(a.principalHex, true)
          next.returned.set(a.principalHex, { keyringHex: author, ...(signsInAgain(genesis, next) ? {} : { atMs: nowMs }) })
          if (g.principalHex !== undefined) {
            const [from, to] = [holderOf(deviceSubjectOf(g.principalHex)), holderOf(device)]
            if (from !== to) for (const [set, until] of memberIndex(next).memberOf.get(from) ?? []) {
              const direct = directGrant(set)
              if (direct !== null) putGrant(to, direct.role, direct.target, until === NEVER ? undefined : until)
            }
          }
          next.wrapKeys.set(a.principalHex, request.wrapKeyHex)
          next.joinRequests.delete(a.principalHex)
          next.recoveryRequests.delete(a.principalHex)
          recovered.add(a.principalHex)
          break
        }
        case 'remove_person': {
          if (a.accountId !== undefined) {
            const refused = removePerson(a.accountId)
            if (refused !== null) return refused
            break
          }
          const [name, seat] = a.seat!, source = next.sources.get(name), theirs = [...next.groupMembers.values()].filter(m => m.seen?.seat === seat && fromOf(m.group)!.source === name).map(m => m.member)
          if (source === undefined || source.out.includes(seat)) return reject('AUTHORITY_MALFORMED', `nobody is in here by seat ${seat} of ${name}`)
          let refused = need('admit', PAGE, 'removing a person')
          for (const who of new Set(theirs)) {
            if (refused !== null) return refused
            if (subjectKind(who) === 'account') { refused = removePerson(who.slice('acct:'.length)); continue }
            const device = principalOfSubject(who)
            refused = device === creatorKey ? reject('AUTHORITY_UNAUTHORIZED', 'nobody removes the person who made the page') : dominate(who, 'removing them') ?? (outranked(author, device) ? refuseOutranked(device) : null)
            if (refused === null) removeDevice(device)
          }
          if (refused !== null) return refused
          bar(name, seat)
          break
        }
        case 'audience': {
          const refused = governs('declaring an audience')
          if (refused !== null) return refused
          if (next.roleDefs.has(a.name)) return reject('AUTHORITY_MALFORMED', `${a.name} is a role, which asks for itself`)
          const held = declared.has(a.name) ? declared.get(a.name) : next.audiences.get(a.name)
          if (a.question === null && held === undefined) return reject('AUTHORITY_MALFORMED', `no audience ${a.name}`)
          declared.set(a.name, a.question ?? undefined)
          const names = new Set([...next.audiences.keys()].filter(name => !next.roleDefs.has(name)))
          for (const [name, question] of declared) { if (question === undefined) names.delete(name); else names.add(name) }
          if (names.size > MAX_AUDIENCES) return reject('AUTHORITY_MALFORMED', `a page declares at most ${MAX_AUDIENCES} audiences`)
          break
        }
        case 'source': {
          if (a.domain !== undefined) {
            // What such a log says is true for the domain's programs: so it takes whoever may put another program there
            const refused = need('bind', topicTarget(a.domain), `the source ${a.name} of ${a.domain}`), key = domainSourceKey(a.domain, a.name)
            if (refused !== null) return refused
            if (a.domain === AUTHORITY_DOMAIN || !next.domainFinality.has(a.domain)) return reject('AUTHORITY_UNKNOWN_DOMAIN', `no domain ${a.domain}`)
            if (next.isBindSealed(SOURCE_TOPICS + a.name)) return reject('AUTHORITY_SEALED', `bind on ${SOURCE_TOPICS}${a.name} is sealed`)
            if (a.rule === null) {
              if (!next.domainSources.delete(key)) return reject('AUTHORITY_MALFORMED', `no source ${a.name} of ${a.domain}`)
              break
            }
            const value = { name: a.name, ...a.rule }, made = check?.source(value)
            if (made === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: 'SHOWN_CHECK_MISSING' })
            if (made === null || made.record === null) return reject('AUTHORITY_MALFORMED', 'this is no rule for a source')
            // By the same rule its record goes on as it was, also where the source had stopped: that takes one that names the step to go on from
            const now = next.domainSources.get(key)
            if (now !== undefined && bytesToHex(encodeKernelCbor(now)) === bytesToHex(encodeKernelCbor(value))) return reject('AUTHORITY_SOURCE', `${a.domain} goes by ${a.name} by this rule already: \`from\` names the step to begin anew at`)
            next.domainSources.set(key, value)
            break
          }
          const refused = governs('going by another log')
          if (refused !== null) return refused
          if (a.rule === null) {
            if (!next.sources.has(a.name)) return reject('AUTHORITY_MALFORMED', `no source ${a.name}`)
            leaveSource(a.name)
            break
          }
          const made = check?.source({ name: a.name, ...a.rule })
          if (made === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: 'SHOWN_CHECK_MISSING' })
          if (made === null || made.record === null) return reject('AUTHORITY_MALFORMED', 'this is no rule for a source')
          const old = next.sources.get(a.name), same = old !== undefined && logOf(old.record) === logOf(made.record)
          if (!same) {
            // Whoever the other log has in its audiences gets what is granted to them here already
            for (const { subject } of next.grants.values()) if (fromOf(subject)?.source === a.name) {
              const undom = dominate(subject, `pointing ${a.name} at another log`, { until: NEVER })
              if (undom !== null) return undom
            }
            leaveSource(a.name)
          }
          next.sources.set(a.name, { record: made.record, lost: same ? old.lost : {}, out: same ? old.out : [], early: same ? old.early : {}, barred: {} })
          // Whoever is in without an end has one from now on, where the word ages
          const age = ageOf(made.record)
          if (same && age !== null) for (const [key, m] of [...next.groupMembers]) {
            if (m.seen !== undefined && fromOf(m.group)!.source === a.name && (m.untilMs ?? NEVER) > at + age) next.groupMembers.set(key, { ...m, untilMs: at + age })
          }
          break
        }
        // Judged once all else is said (`settleSources`)
        case 'seated': break
        case 'signers_ask':
        case 'signers_say': {
          const back = a.relation === 'signers_ask' ? next.takeovers.get(String(a.step.number + 1))?.older ?? [] : []
          const asks = a.relation === 'signers_ask' ? author : next.signersAsks.get(a.ask)?.author, vouched = asks === undefined ? null : vouchedFor(principalOf(asks))
          const changes = a.relation === 'signers_ask' ? a.changes : next.signersAsks.get(a.ask)?.changes ?? []
          if (a.relation === 'signers_ask' && !(author in next.signers.devices) && !back.includes(author) && (vouched === null ? asksForItself(a.changes, author) : !takesOver(a.changes, author, vouched.own))) {
            const refused = need('govern', PAGE, 'signing for the log')
            if (refused !== null) return refused
          }
          // Whoever says yes to a takeover was there before, isn't out, and is that person or has no fewer rights
          const taken = next.takeovers.get(String(a.step.number + 1)), whose = taken === undefined ? undefined : next.accounts.get(taken.device)
          const confirms = taken && taken.older.includes(author) && !taken.out.includes(author) && whose !== undefined && (ownerOf(author) === whose || undominated(before, me, accountSubject(whose), at) === null)
          const out = applySigners(genesis.logId, next, entry.id, me.slice(4), a, nowMs, vouched, new Set(back), confirms)
          if (out === 'confirmed' && taken !== undefined) {
            next.takeovers.delete(String(a.step.number + 1))
            // The ones it put out are gone for good
            for (const key of taken.out) removeDevice(key)
            narrowed = true
          }
          if (typeof out === 'string') {
            // What can never be done waits for nobody
            if (a.relation === 'signers_ask' && namedIn(a.changes).distrust.some(id => !trusting(genesis, next).trustedIssuers.some(key => principalOf(key) === id))) return reject('SIGNERS_INVALID', 'this one confirms nobody here')
            const ends = a.relation === 'signers_ask' && sameStep(a.step, next.signers.step) ? endsAfter(genesis.logId, next, null, namedIn(a.changes), a.step, nowMs) : null
            if (ends !== null && 'code' in ends) return reject(ends.code, ends.reason)
            break
          }
          if ('code' in out) return reject(out.code, out.reason)
          for (const { number } of out.gone) takeBack(String(number))
          // Whoever may sign for the log is somebody's device by more than a sign-in
          for (const key of Object.keys(next.signers.devices).map(principalOf)) if (!(key in regs.signers.devices) && next.settledJoins.get(key) === false) next.settledJoins.set(key, true)
          if (vouched !== null && standsAlone(next.signers, out.step.number)) {
            const device = principalOf(asks!)
            next.takeovers.set(String(out.step.number), {
              device, atMs: nowMs, older: [...vouched.stops].map(principalOf).sort(), out: [], came: [], grants: [], members: [], invites: [], seals: [...next.seals].sort(), quorum: next.quorum,
            })
            for (const change of changes) if ('remove' in change) for (const key of change.remove) { putOut(String(out.step.number), principalOf(key)); narrowed = true }
          }
          // Who orders goes back too, to what stood before the steps that are gone
          if (out.gone.length > 0) for (const [domain, segments] of [...next.domainFinality]) {
            // A domain that began under a step that is gone is there, and gets the order it has now below
            const stands = segments.filter(({ step }, i) => i === 0 || !out.gone.some(gone => sameStep(gone, step)))
            if (stands.length === segments.length) continue
            next.domainFinality.set(domain, stands)
            const { order: _, ...own } = next.settings.get(domain)!, last = stands.at(-1)!
            next.setSettings(domain, last.own === true || next.isSealed('settings.order', domain) ? { ...own, order: last.verifier } : own)
          }
          const orders = ordersAfter(next, out.orders, out.step, nowMs)
          if ('code' in orders) return reject(orders.code, orders.reason)
          const ends = endsAfter(genesis.logId, next, orders.finality, out, out.step, nowMs)
          if ('code' in ends) return reject(ends.code, ends.reason)
          for (const domain of orders.changed) {
            const refused = finalityRefusal(next, domain, orders.finality.get(domain)!.at(-1)!.verifier, nowMs + 1)
            if (refused !== null) return refused
          }
          for (const topic of Object.keys(out.orders)) next.setSettings(topic, orders.settings.get(topic)!)
          for (const [domain, segments] of [...orders.finality, ...ends]) next.domainFinality.set(domain, segments)
          if (orders.changed.length > 0 || ends.size > 0 || out.gone.length > 0) refinalized = true
          // It stays off where another step takes the place of this one: only whoever decides about the rules puts one on
          if (out.distrust.length > 0) {
            const gone = new Set(out.distrust)
            distrust(gone)
            next.issuers = trusting(genesis, next).trustedIssuers.filter(key => !gone.has(principalOf(key)))
          }
          break
        }
        case 'refresh': {
          if (!isJoined(next, author)) return reject('AUTHORITY_UNAUTHORIZED', 'only members write seats anew')
          for (const who of a.people.length > 0 ? a.people.map(holderOf) : [holderOf(me)]) again.add(who)
          // Nobody needs that but to show a seat elsewhere
          next.askedMs = nowMs
          break
        }
        case 'stands': case 'present': {
          const policy = settlementOf(domainFinalityAt(next, AUTHORITY_DOMAIN, nowMs) ?? { policy: 'none' }), { from, callMs, standsMs, fixedMs } = nextCall(VOTING_PERIODS, nowMs), { periodMs } = VOTING_PERIODS
          if (policy === null || policy.oneLiarIn === null) return reject('AUTHORITY_MALFORMED', 'whoever is named here votes')
          if (a.relation === 'stands') {
            const person = validatesFor(genesis, next, author, nowMs)
            if (person === null) return reject('AUTHORITY_UNAUTHORIZED', 'whoever may validate says so, with a device of an account')
            const after = afterStanding(next.validators, author, person, a, nowMs < standsMs ? from : from + periodMs, periodMs)
            if (typeof after === 'string') return reject('AUTHORITY_STANDS', after)
            next.validators = after
            break
          }
          if (a.from !== from || nowMs < callMs + ANSWER_MS || nowMs > fixedMs) return reject('AUTHORITY_PRESENT', 'who votes in the next period is settled between the call and the time that fixes it')
          const now = votersFrom(next, policy, nowMs)
          if (!now.groups[0]!.includes(author) || !capable(genesis, next, author, 'anchor', PAGE, nowMs)) return reject('AUTHORITY_UNAUTHORIZED', 'whoever votes now says who votes next')
          const after = afterPresence(next.validators, now, a, (key, person) => validatesFor(genesis, next, key, nowMs) === person, rulesOf(policy))
          if (typeof after === 'string') return reject('AUTHORITY_PRESENT', after)
          next.validators = after
          break
        }
        case 'seat_secret': {
          const who = holderOf(me)
          if (!liveDevices(seatSide(next), who).includes(me)) return reject('AUTHORITY_UNAUTHORIZED', 'only a device on the page has a seat')
          // What was done once stays done: nobody gives a seat another lasting secret, whatever they may do on the page
          if (secrets.has(who) || (next.seats.get(who)?.lasting === undefined) !== (a.lastingHex !== null)) {
            return reject('AUTHORITY_SEAT_SECRET', "a seat's lasting secret comes with its first, and with no other")
          }
          secrets.set(who, digestsOf(a))
          break
        }
        case 'new_seat': {
          if (holderOf(me) === a.person || accountSubject(next.accounts.get(author) ?? next.keyringOwners.get(author)?.accountId ?? '') === a.person) return reject('AUTHORITY_UNAUTHORIZED', 'somebody else gives a person a new seat')
          const devices = liveDevices(seatSide(next), a.person)
          if (devices.length === 0 || !next.seats.has(a.person)) return reject('AUTHORITY_MALFORMED', `${a.person} has no seat on this page`)
          let refused = need('admit', PAGE, 'giving a new seat') ?? dominate(a.person, `giving ${a.person} a new seat`)
          for (const d of devices) refused ??= dominate(d, `giving ${a.person} a new seat`)
          if (refused !== null) return refused
          anew.add(a.person)
          break
        }
        case 'display_name': {
          const refused = need('read', PAGE, 'naming oneself')
          if (refused !== null) return refused
          const key = displayNameKey(author, next.accounts.get(author))
          if (a.displayName === null) next.displayNames.delete(key)
          else next.displayNames.set(key, a.displayName)
          break
        }
        case 'settings': {
          const begins = !next.settings.has(a.topic), says = Object.entries(a).some(([name, value]) => name !== 'relation' && name !== 'topic' && value !== undefined)
          // Where the log says what holds for `game/*`, whoever may introduce `game/7` begins that domain, with nothing of their own to say
          const refused = !says && !isTemplate(a.topic) && next.settings.has(templateAbove(a.topic)) ? need('introduce', topicTarget(a.topic), `beginning ${a.topic}`) : governs('changing what a topic sets')
          if (refused !== null) return refused
          const unknown = a.allows?.find(name => registryAt(next, name, nowMs + 1) === undefined)
          if (unknown !== undefined) return reject('REGISTRY_NAME_UNKNOWN', `no registry entry ${unknown}`)
          // It has begun, and whoever says so again changes nothing
          if (!begins && !says) break
          const out = begins ? decides().beginDomain(next, a, introducing(genesis, regs, author, accountOfAuthor() ?? null, a.topic, a.topic, at).owner, nowMs) : decides().changeSettings(next, a, nowMs + 1)
          if ('code' in out) return reject(out.code, out.reason)
          for (const domain of out.changed) {
            const named = finalityRefusal(next, domain, next.domainFinality.get(domain)!.at(-1)!.verifier, nowMs + 1)
            if (named !== null) return named
          }
          // The order of a domain that names none is one that stands already
          if (out.changed.length > (begins && a.order === undefined ? 1 : 0)) refinalized = true
          break
        }
        case 'registry_entry': {
          const refused = governs('changing a registry')
          if (refused !== null) return refused
          if (next.isSealed(`registry:${a.name}`, AUTHORITY_DOMAIN)) return reject('AUTHORITY_SEALED', `registry entry ${a.name} is sealed`)
          const evaluated = a.registry === 'rules' || a.registry === 'hook'
          if (evaluated && a.body === undefined) return reject('PROGRAM_BODY_NOT_INLINE', `a ${a.registry} entry carries its body inline`)
          if (a.body !== undefined) {
            const bodyRefused = inlineBodyRefusal(a.ref, a.body, a.registry === 'rules' ? RULE_SOURCE_MAX_BYTES : PROGRAM_INLINE_MAX_BYTES)
            if (bodyRefused !== null) return bodyRefused
          }
          // An entry keeps its registry: a name means one kind of program for the log's whole life
          const before = registryAt(next, a.name, nowMs + 1)
          if (before !== undefined && before.registry !== a.registry) return reject('AUTHORITY_MALFORMED', `registry entry ${a.name} is a ${before.registry} entry`)
          next.registry.set(a.name, withSegment(next.registry.get(a.name) ?? [], { from: nowMs + 1, registry: a.registry, ref: a.ref, profile: a.profile }))
          break
        }
        case 'authority_rules': {
          const refused = governs('binding the authority rules')
          if (refused !== null) return refused
          if (next.isSealed('authority_rules', AUTHORITY_DOMAIN)) return reject('AUTHORITY_SEALED', 'the authority rules are sealed')
          const standard = a.rules === STANDARD_AUTHORITY_RULES_REF
          if (a.source === undefined && !standard) return reject('PROGRAM_BODY_NOT_INLINE', 'a rule set that is not standard carries its source inline')
          if (a.source !== undefined) {
            const bodyRefused = inlineBodyRefusal(a.rules, utf8(a.source), RULE_SOURCE_MAX_BYTES)
            if (bodyRefused !== null) return bodyRefused
          }
          // A malformed set is refused here, never at a later evaluation
          let rules: AuthorityRuleSet
          try {
            rules = authorityRuleSet(a.rules, standard ? STANDARD_AUTHORITY_RULES : a.source!)
          } catch (err) {
            return reject('AUTHORITY_MALFORMED', err instanceof Error ? err.message : String(err))
          }
          for (const hook of [a.hooks?.authorize, a.hooks?.post]) {
            if (hook === undefined) continue
            const bodyRefused = inlineBodyRefusal(hook.ref, hook.wasm, PROGRAM_INLINE_MAX_BYTES)
            if (bodyRefused !== null) return bodyRefused
          }
          const hooks = a.hooks === undefined ? undefined : {
            ...(a.hooks.authorize !== undefined ? { authorize: a.hooks.authorize } : {}),
            ...(a.hooks.post !== undefined ? { post: a.hooks.post } : {}),
          }
          // A hook that does not compile under the pinned profile is refused now, never at a later fact
          try {
            if (hooks?.authorize !== undefined) authorityHook('authorize', hooks.authorize)
            if (hooks?.post !== undefined) authorityHook('post', hooks.post)
          } catch (err) {
            if (!(err instanceof PinnedWasmRejectedError)) throw err
            return reject('AUTHORITY_MALFORMED', `hook: ${err.message}`)
          }
          // A rule set under which no one governs would brick the page for good. The probe reads a
          // copy: the per-register caches (state, evaluation, indexes) must not keep
          // `next` as it stands mid-fact, before the fact's later assertions change it
          const probeRegs = next.clone()
          const probe = evaluateProgram(rules.analyzed, { facts: authorityEvaluationInput(genesis, probeRegs, rules).facts })
          if (!governSealed() && !governable(buildAuthorityState(genesis, probeRegs, probe))) {
            return reject('AUTHORITY_UNGOVERNABLE', 'under this rule set no one would govern the page')
          }
          next.authorityRules = withSegment(next.authorityRules, {
            from: nowMs + 1, rules: a.rules, ...(standard ? {} : { source: a.source! }), ...(hooks !== undefined ? { hooks } : {}),
          })
          break
        }
        case 'law_policy': {
          const refused = governs('setting the law checker policy')
          if (refused !== null) return refused
          next.lawPolicy = a.policy
          break
        }
        case 'law_commit': {
          const policy = next.lawPolicy
          if (policy === null) return reject('AUTHORITY_LAW_DISABLED', 'no law checkers are enrolled')
          const checkers = lawCheckersMap(policy)
          if (!checkers.has(author)) return reject('AUTHORITY_LAW_NOT_CHECKER', 'only an enrolled checker commits to a law check')
          const key = shownId(a.program, a.law), current = next.shown.get(key)
          if (current !== undefined && current.convicted !== null) return reject('AUTHORITY_LAW_CONVICTED', 'this program was convicted under this law')
          if (isLawShown(next.shown, a.program, a.law)) return reject('AUTHORITY_LAW_ALREADY_SHOWN', 'this program is already shown under this law')
          const commitKey = `${key}:${author}`
          if (next.lawCommits.has(commitKey)) return reject('AUTHORITY_LAW_ALREADY_COMMITTED', 'this checker already committed for this program and law')
          next.lawCommits.set(commitKey, a.commitment)
          break
        }
        case 'law_show': {
          const key = shownId(a.program, a.law), current = next.shown.get(key)
          if (current !== undefined && current.convicted !== null) return reject('AUTHORITY_LAW_CONVICTED', 'this program was permanently convicted under this law')
          if (isLawShown(next.shown, a.program, a.law)) return reject('AUTHORITY_LAW_ALREADY_SHOWN', 'this program is already shown under this law')
          if (a.by === 'proof') {
            if (!holds('bind') && !holds('govern') && !holds('publisher')) return reject('AUTHORITY_UNAUTHORIZED', 'showing a law by direct proof requires bind, govern or publisher')
            if (a.from === undefined || a.lawSpec === undefined || !isLaw(a.lawSpec)) {
              return reject('AUTHORITY_MALFORMED', 'showing a law by proof requires proof hash and lawSpec')
            }
            if (lawId(a.lawSpec) !== a.law) {
              return reject('AUTHORITY_MALFORMED', 'lawSpec does not match law')
            }
            if (check?.lawProof === undefined) {
              throw new FoldInterruptedError({ reason: 'host-fault', detail: 'LAW_PROOF_CHECKER_NOT_LOADED' })
            }
            const verdict = check.lawProof({
              program: a.program,
              law: a.law,
              lawSpec: a.lawSpec,
              proof: a.from,
              ...(a.bound === undefined ? {} : { bound: a.bound }),
            })
            if (verdict === 'pending') {
              throw new FoldInterruptedError({ reason: 'missing-content', missing: [a.from, a.lawSpec.checker, ...(a.bound === undefined ? [] : [a.bound])], detail: `LAW_PROOF_PENDING:${key}` })
            }
            if (verdict !== 'sealed' && !verdict.ok) {
              return reject('AUTHORITY_LAW_PROOF_INVALID', verdict.reason)
            }
            const output = verdict === 'sealed' ? a.output ?? null : verdict.output
            if (a.output !== undefined && output !== a.output) {
              return reject('AUTHORITY_LAW_PROOF_INVALID', 'proof checker output does not match declared output')
            }
            next.shown.set(key, {
              program: a.program, law: a.law, by: 'proof', from: a.from, atMs: nowMs,
              output, marks: null, claims: [], convicted: null,
            })
            break
          }
          if (a.by === 'lemma') {
            if (a.from === undefined || a.from === a.law) return reject('AUTHORITY_MALFORMED', 'a lemma must name another law')
            if (!holds('read') && !holds('write') && !holds('bind') && !holds('govern')) return reject('AUTHORITY_UNAUTHORIZED', 'only a member may apply a lemma')
            if (!isLawShown(next.shown, a.program, a.from) || !isLawShown(next.shown, lemmaProgramId(a.from, a.law), a.law)) {
              return reject('AUTHORITY_LAW_LEMMA_MISSING', 'both the source law for this program and the lemma must be shown')
            }
            next.shown.set(key, {
              program: a.program, law: a.law, by: 'lemma', from: a.from, atMs: nowMs,
              output: null, marks: null, claims: [], convicted: null,
            })
            break
          }
          // by === 'claims': L + 1 distinct enrolled checkers, each committed first with matching marks
          const policy = next.lawPolicy
          if (policy === null) return reject('AUTHORITY_LAW_DISABLED', 'no law checkers are enrolled')
          const need = policy.liars + 1, claims = a.claims ?? []
          if (claims.length < need) return reject('AUTHORITY_LAW_TOO_FEW_CLAIMS', `need at least ${need} distinct enrolled checkers`)
          if (a.from === undefined || a.marks === undefined) return reject('AUTHORITY_MALFORMED', 'claims require proof and marks')
          const checkers = lawCheckersMap(policy), output = a.output ?? null
          for (let i = 0; i < claims.length; i++) {
            const c = claims[i]!
            if (i > 0 && claims[i - 1]!.checker >= c.checker) return reject('AUTHORITY_MALFORMED', 'checker claims must be strictly sorted by id')
            const pubKey = checkers.get(c.checker)
            if (pubKey === undefined) return reject('AUTHORITY_LAW_NOT_CHECKER', `${c.checker} is not an enrolled checker`)
            const committed = next.lawCommits.get(`${key}:${c.checker}`)
            if (committed === undefined) return reject('AUTHORITY_LAW_UNCOMMITTED', `${c.checker} did not commit first`)
            if (committed !== lawCommit(a.law, a.program, a.from, c.checker, a.marks)) return reject('AUTHORITY_LAW_INVALID_CLAIM', 'revealed marks or proof do not match commitment')
            if (!verifyLawClaim(pubKey, genesis.logId, { law: a.law, program: a.program, proof: a.from, marks: a.marks, output }, c.signatureHex)) {
              return reject('AUTHORITY_LAW_INVALID_CLAIM', 'checker claim signature is invalid')
            }
          }
          next.shown.set(key, {
            program: a.program, law: a.law, by: 'claims', from: a.from, atMs: nowMs,
            output, marks: a.marks, claims: claims.map(c => c.checker), convicted: null,
          })
          break
        }
        case 'law_convict': {
          const policy = next.lawPolicy
          if (policy === null) return reject('AUTHORITY_LAW_DISABLED', 'no law checkers are enrolled')
          const need = policy.liars + 1
          if (a.refuters.length < need || a.refuters.length !== a.signatures.length) return reject('AUTHORITY_LAW_TOO_FEW_CLAIMS', `need at least ${need} distinct enrolled checkers to convict`)
          const key = shownId(a.program, a.law), current = next.shown.get(key)
          if (current === undefined) return reject('AUTHORITY_LAW_NOT_SHOWN', 'no shown record exists for this program and law')
          if (current.convicted !== null) return reject('AUTHORITY_LAW_CONVICTED', 'this program is already convicted under this law')
          if (current.by === 'lemma' || current.from !== a.proof) return reject('AUTHORITY_LAW_INVALID_CLAIM', 'refutation proof does not match the shown record')
          const checkers = lawCheckersMap(policy)
          for (let i = 0; i < a.refuters.length; i++) {
            const refuter = a.refuters[i]!, pubKey = checkers.get(refuter)
            if (pubKey === undefined) return reject('AUTHORITY_LAW_NOT_CHECKER', `${refuter} is not an enrolled checker`)
            if (!verifyLawRefutation(pubKey, genesis.logId, { law: a.law, program: a.program, proof: a.proof, reason: a.reason }, a.signatures[i]!)) {
              return reject('AUTHORITY_LAW_INVALID_CLAIM', 'refuter signature is invalid')
            }
          }
          next.shown.set(key, {
            ...current,
            convicted: { atMs: nowMs, guilty: current.claims, refuters: a.refuters, reason: a.reason },
          })
          break
        }
      }
    }
    // Everybody signed in has something on the page that whoever has a role there of their own hasn't (`naming`). By losing the last one they get it.
    // A job never signs in
    const named = (subject: string): boolean => [...state.directOf(subject)].some(([cohort]) => { const g = directGrant(cohort); return g?.target === PAGE && next.grants.has(grantKey(subject, g.role, PAGE)) }) ||
      [...keysChanged(regs.grants, next.grants)].some(key => { const g = next.grants.get(key); return g?.subject === subject && g.target === PAGE })
    for (const subject of unnamed) if (!named(subject) && !next.worksFor.has(subject)) for (const [cap, until] of state.subjectCapsOn(SIGNED_IN, PAGE)) {
      if (at > until || rightUntil(state, subject, cap, PAGE) >= until || (!isRuntimeCapability(cap) && holds('govern', PAGE))) continue
      const what = `taking the last role on the page from ${subject}, who then has what everybody signed in has,`
      const refused = needUntil(until, cap, PAGE, what)
      if (refused !== null) return refused
    }
    return null
  }
  const decides = (): NonNullable<AuthorityCheck['decides']> => {
    if (check?.decides === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: 'DECIDES_NOT_LOADED' })
    return check.decides
  }
  let outcomeOf: string | undefined
  /** Count the voices on a proposal: whether it passes, is refused, or stays as it is. */
  const settle = (id: string): AuthorityRejected | null => {
    const p = next.proposals.get(id)!
    if (next.quorum === null || p.vote !== undefined) return null
    const rules = p.fallback === true ? decides().FALLBACK_RULE : rulesFor(next, next.quorum)
    const says = decide(rules, {
      kinds: p.assertions.flatMap(kindsOf), people: p.people ?? 0, openedMs: p.proposedAtMs, nowMs,
      voices: new Map(countedVoices(genesis, regs, p).map(([account, , says]) => [voterName(genesis.logId, account), says])),
    })
    if (says === 'refused') next.proposals.delete(id)
    return says === 'passed' ? pass(id) : null
  }
  /** A proposal passed: it applies now, or waits where the log says so. */
  const pass = (id: string, under?: Pick<PassedChange, 'root' | 'throughMs'>): AuthorityRejected | null => {
    if (decidesMore(next.quorum)) {
      // In registers of its own: `next` is still being made, and nothing may be worked out of it before it is whole
      const asked = regs.clone()
      asked.timeMs = next.timeMs
      for (const k of regs.proposals.keys()) if (!next.proposals.has(k)) asked.proposals.delete(k)
      for (const [k, p] of next.proposals) asked.proposals.set(k, p)
      const waits = decides().waits(genesis, asked, id, entry, nowMs, check!)
      if (waits !== null && 'code' in waits) return reject(waits.code, `proposal ${id}: ${waits.reason}`)
      if (waits !== null) { next.proposals.set(id, { ...next.proposals.get(id)!, passed: { ...waits, ...under } }); return null }
    }
    return carry(id)
  }
  // The assertions of a proposal, atomically with the fact, judged with every gated capability held
  const carry = (id: string): AuthorityRejected | null => {
    const p = next.proposals.get(id)!, quorum = next.quorum!, gated = p.fallback === true ? [...decidedCaps(quorum), 'govern'] : decidedCaps(quorum)
    const voting = countedVoices(genesis, regs, p).filter(([, , says]) => says === 'yes'), devices = voting.flatMap(([, by]) => by).sort()
    const as = (actor: PrincipalId, asks?: true): AuthorityRejected | null => {
      const me = deviceSubjectOf(actor), state = withQuorumCaps(before, me, gated)
      return run(p.assertions, actor, { state, holds: (cap, target = PAGE) => canOn(state, me, cap, target, at), byQuorum: true, ...(asks ? { asks } : {}) })
    }
    // Letting somebody in is the same act whoever does it: it takes one among those who agreed who may do all of it, whether or not they proposed it.
    // Of several it is the one with the lowest id. All else may say something about whoever says it, so it stays the proposer's; for one who has
    // left since, it is the approver's whose voice made it pass, or of all who said yes the one with the lowest id
    const lets = p.assertions.every(a => a.relation === 'approve_join') ? devices.find(d => as(d, true) === null) : undefined
    const actor = lets ?? (isJoined(regs, p.proposer) ? p.proposer : devices.includes(author) ? author : devices[0])
    if (actor === undefined) return reject('AUTHORITY_UNAUTHORIZED', 'whoever proposed this has left: propose it anew')
    next.proposals.delete(id)
    votedKeyring = devices.find(d => keyringVotes(genesis, regs, d, p.assertions))
    agreed = p.vote !== undefined || voting.some(([account]) => account !== approverKey(regs, actor))
    // Any other quorum is set by whoever governs, and may be one device
    asGroup = regs.quorum?.approvers === 'signers' && quorum.approvers === 'signers' && (regs.signers.need ?? 1) > 1
    const failed = as(actor)
    votedKeyring = undefined
    agreed = false
    if (failed !== null) return reject(failed.code, `proposal ${id}: ${failed.reason}`)
    appliedProposal = true
    return null
  }
  /** Whoever came in or went by what this entry shows: another log decided it. */
  const bySource = new Set<string>()
  // While the page has a quorum, a gated capability is a proposal's: a device that would exercise
  // it alone (a holder, or an approver) is told to propose it
  let quorumRequired = false
  const direct = (cap: string, target: string = PAGE): boolean => {
    const allowed = canOn(before, me, cap, target, at)
    if (regs.quorum === null || !(allowed ? gatedCaps(regs.quorum) : decidedCaps(regs.quorum)).includes(cap) || !(allowed || quorumApproves(genesis, regs, author))) return allowed
    quorumRequired = true
    return false
  }
  const failed = run(ruled, author, { state: before, holds: direct, byQuorum: false })
  if (failed !== null) {
    return quorumRequired ? reject('AUTHORITY_QUORUM_REQUIRED', `${failed.reason}: this page's governance acts by quorum, so propose it`) : failed
  }

  // What the entry shows of other logs, and whose seats there
  let taken: TakenSources | undefined, shows: readonly SeatHere[] = []
  if (outcomeOf !== undefined) {
    const says = decides().readOutcome(genesis.logId, next, outcomeOf, entry.shown, nowMs, check!)
    if ('code' in says) return reject(says.code, says.reason)
    const failed = says.passed ? pass(outcomeOf, says) : null
    if (failed !== null) return failed
    if (!says.passed) next.proposals.delete(outcomeOf)
  } else if (entry.shown.length > 0 || ruled.some(a => a.relation === 'seated')) {
    if (entry.shown.length === 0) return reject('AUTHORITY_MALFORMED', 'the rows of these seats are not shown')
    if (check === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: 'SHOWN_CHECK_MISSING' })
    const read = check.rules.readSources(next.sources, entry.shown, at, ruled.filter(a => a.relation === 'seated'), check)
    if (!('taken' in read)) return reject(read.code, read.reason)
    ;({ taken, shows } = read)
  }
  /** Put in what the line of a binding has out, in place of what runs there. */
  const installRelease = (a: Extract<AuthorityAssertion, { readonly relation: 'rebind' }>, release: SaidRelease): AuthorityRejected | null => {
    const names = a.topics.join(', '), bound = next.bindingsOf(a.topics)[0], line = bound?.follows
    if (bound === undefined || !sameNames(bound.topics, a.topics)) return reject('AUTHORITY_REBIND_UNBOUND', `${names} is not bound`)
    if (line === undefined) return reject('AUTHORITY_RELEASE', `${names} follows no release line`)
    for (const t of a.topics) {
      if (!canOn(before, me, 'write', topicTarget(t), at)) return reject('AUTHORITY_UNAUTHORIZED', `a release for ${t} needs write there`)
      if (next.isBindSealed(t)) return reject('AUTHORITY_SEALED', `bind on ${t} is sealed`)
    }
    const { module, exportName, imports } = a, { withdrawn: _, ...stands } = line, withdrawn = release.withdrawn
    const programHash = bindingProgramHash({ ...bound, module, exportName, imports }), runs = programHash === bound.programHash
    // Two devices brought it: the second changes nothing
    if (release.seq === line.seq && runs && withdrawn === (line.withdrawn ?? null)) return null
    if (bound.programHash !== a.from.programHash || bound.revision !== a.from.revision) return reject('AUTHORITY_REBIND_STALE', `${names} is no longer ${a.from.programHash} at revision ${a.from.revision}`)
    const unlike = notReleased(a, release, line, taken?.values)
    if (unlike !== null) return reject('AUTHORITY_RELEASE', unlike)
    if (bindingProgramHash({ ...a, interpreterRef: bound.interpreterRef }) !== programHash || a.interpreter !== bound.interpreter || a.initialState !== undefined || a.follows !== undefined) return reject('AUTHORITY_RELEASE', 'a release changes the program and nothing else')
    const put = (more: Partial<BindRegister>): void => { next.setBinding({ ...bound, ...more }) }
    if (withdrawn !== null) {
      if (!runs) return reject('AUTHORITY_RELEASE', `${names} does not run what the line took back`)
      put({ follows: { ...stands, seq: release.seq, withdrawn } })
      return null
    }
    const needs = releaseNeeds(bound, release)
    if (needs.length > 0) return reject('AUTHORITY_RELEASE', `an administrator has to give ${names} what the release needs: ${needs.join(', ')}`)
    const { compatibleSchemaVersions, migrationProgram, stateSchemaVersion } = release, follows = { ...stands, seq: release.seq, stateSchemaVersion }
    if (runs && stateSchemaVersion === line.stateSchemaVersion) { put({ follows }); return null }
    const unshown = unshownLaw(programHash, bound.laws)
    if (unshown !== null) return unshown
    const { earlier: _before, ...rest } = bound, made = { ...rest, module, exportName, imports, programHash, follows, takes: { compatibleSchemaVersions, migrationProgram }, revision: bound.revision + 1, sinceMs: nowMs }
    next.setBinding({ ...made, ...earlierBindings(bound, made, settlesSingly(next, bound.domain)) })
    return null
  }
  /** Whether whoever is in this audience of a source reads the page. */
  const seatReads = ({ source, audience }: { readonly source: string; readonly audience: string }): boolean =>
    before.subjectCapsOn(fromSubject(source, audience), PAGE).some(([cap, until]) => cap === 'read' && until >= at)

  /**
   * Whether a device of `who` needs nobody to confirm it, though it comes in on a sign-in's word. Whoever holds an invitation to more than reading
   * and writing was let in by its author, if that person had nothing of the kind before: a host could say of any link that the owner holds it.
   * And the first device of whoever governs a page that was made for them, where nobody ever did: nobody could confirm them.
   */
  const standsForItself = (who: string, role: string | undefined): boolean => {
    const invited = role !== undefined && [...CONFIRMED_CAPABILITIES].some(cap => next.roleDefs.get(role)?.caps.includes(cap) === true)
    return invited ? undominated(before, ANYONE, who, at, new Set(RUNTIME_CAPABILITIES.filter(cap => !CONFIRMED_CAPABILITIES.has(cap)))) === null
      : (memberIndex(regs).devices.get(who)?.size ?? 0) === 0 && canOn(before, who, 'govern', PAGE, at) && !everGoverned(before, regs, at)
  }

  if (pendingJoin !== undefined) {
    const join = pendingJoin
    // What the device would hold once signed in as its account (its organization groups included)
    const signedIn = guestState(before, me, join.account, join.groups)
    const who = accountSubject(join.account)
    const named = namedOnPage(before, who)
    // An invitation gives its role once. Whoever lost that role since asks for approval, where the page has that, or needs a new invitation
    const gives = redeemed !== undefined && !redeemed.given
    const reads = canOn(signedIn, me, 'read', PAGE, at) || canOn(before, me, 'read', PAGE, at) || gives || shows.some(s => s.deviceHex === author && seatReads(s))
    // Let in before for this very account: another one is a new question
    const settled = next.devices.has(author) && next.accounts.get(author) === join.account
    const held = !settled && joinWaits(next, signedIn, me, at)
    if (join.limit !== undefined && met(author)) return reject('AUTHORITY_WORKS_FOR', 'a key that works for somebody is new here: this log has met this one')
    if (redeemed?.given === true && !named && !held && !next.grants.has(grantKey(me, redeemed.role, PAGE))) {
      return reject('AUTHORITY_INVITE_EXHAUSTED', 'this account has used the invitation already, and its role was taken away since')
    }
    if (held || !reads) {
      // A page that requires approval, or that gives the account nothing yet, keeps a valid join as a request
      queueJoinRequest(next.joinRequests, author, {
        accountId: join.account,
        requestedAtMs: nowMs,
        ...(redeemed !== undefined ? { inviteId: redeemed.inviteId, role: redeemed.role } : {}),
        ...(join.groups.length > 0 ? { groups: join.groups } : {}),
        ...(join.limit !== undefined ? { limit: join.limit } : {}),
        ...confirmer(join.issuer),
      })
    } else if (join.limit !== undefined) {
      const refused = letLimited(author, join.account, join.limit, signedIn)
      if (refused !== null) return refused
      setOrganizations(join.account, join.groups)
    } else {
      enrol(author)
      const stands = standsForItself(who, gives ? redeemed!.role : undefined)
      if (!settled || (stands && next.settledJoins.get(author) === false)) {
        next.settledJoins.set(author, stands)
        const { issuer } = confirmer(join.issuer)
        if (issuer === undefined) next.confirmedBy.delete(author)
        else next.confirmedBy.set(author, issuer)
      }
      next.removedPeople.delete(join.account)
      bind(author, join.account)
      setOrganizations(join.account, join.groups)
      if (gives) giveInvited(redeemed!.inviteId, who, redeemed!.role)
    }
  }

  // A device that waits to be let in shows its seat again once it is: what it says now would be old by then
  if (taken !== undefined && !(pendingJoin !== undefined && next.joinRequests.has(author))) {
    const refused = check!.rules.settleSources({
      regs, next, author, nowMs, given, bySource, saysMore: assertions.some(a => a.relation !== 'seated'), seatReads, holderOf, welcome, enrol, narrows: () => { narrowed = true },
      tells: () => (isJoined(regs, author) && canOn(before, me, 'read', PAGE, at)) || issuerKey(trusting(genesis, regs), author) !== undefined,
      confirms: (group, account) => undominated(before, group, accountSubject(account), at) === null,
      keysOf: member => (subjectKind(member) === 'device' ? [principalOfSubject(member)] : devicesOf(member)),
      letsIn: group => direct('admit') && undominated(before, me, group, at) === null,
      queue: (device, request) => { queueJoinRequest(next.joinRequests, device, request) },
    }, taken, shows)
    if (refused !== null) return reject(refused.code, refused.reason)
  }
  for (const a of ruled) if (a.relation === 'rebind' && a.release !== undefined) {
    const refused = installRelease(a, a.release)
    if (refused !== null) return refused
  }

  // Neither becomes anything else here, by whatever way in: a key that works for somebody has what it came with, and a job's key is that job's
  const strays = (key: PrincipalId): boolean => {
    const subject = deviceSubjectOf(key), was = regs.accounts.get(key), is = next.accounts.get(key)
    if (next.worksFor.has(subject)) return (!lent.has(subject) && (given.has(subject) || !regs.worksFor.has(subject) || (regs.revoked.has(key) && !next.revoked.has(key)))) || is !== undefined || next.keyringScopes.has(key) || next.joinRequests.has(key) || next.recoveryRequests.has(key) || next.guardians?.keyringHex === key
    return was !== is && ((is !== undefined && next.worksFor.has(accountSubject(is)) && !seated.has(key)) || (was !== undefined && regs.worksFor.has(accountSubject(was)) && !next.revoked.has(key)))
  }
  if (next.worksFor.size > 0) {
    const touched = [author, ...[...enrolled, ...given].filter(s => subjectKind(s) === 'device').map(principalOfSubject), ...ruled.flatMap(a => ('principalHex' in a ? [a.principalHex] : a.relation === 'guardians' && a.guardians !== null ? [principalOf(a.guardians.keyringHex)] : []))]
    const stray = touched.find(strays)
    if (stray !== undefined) return reject('AUTHORITY_WORKS_FOR', `key ${stray.slice(0, 16)} works for somebody: it gets nothing more, and is nothing else here`)
  }

  // Whoever holds a device could otherwise put another program under what it can't write itself
  // (where a group has the log, its proposal decides without the window: how else would it replace an approver who is gone).
  const changed = regs.approval === null || wentBack || approvedHere(regs, entry) || asGroup ? null
    : guardedChange(regs.approval, regs, next, entry.says)
  if (changed !== null) return reject('APPROVAL_REQUIRED', `${changed} changes only with an approval, given in the window that asks for it`)

  const shared = refinalized || [...enrolled, ...given].some(s => ordersDomain(next, s)) ? orderingKeyRefusal(genesis, next) : null
  if (shared !== null) return shared
  // A passkey or recovery code that counts for who signs goes by a step only: else a stolen device would take both from the owner at once
  const gone = (r: AuthorityRegisters, key: string): boolean => r.revoked.has(principalOf(key)) || r.banned.has(`pid:${key}`)
  if (Object.keys(next.signers.proofs).some(key => gone(next, key) && !gone(regs, key))) return reject('SIGNERS_BY_STEP', "one of the owner's proofs goes by a step of who signs, and by nothing else")

  // Two rules stand above who decides: by the one rights are worked out, and by the other signers make steps, which need nobody's word but theirs.
  // Whoever could change them would decide about all else
  if (regs.quorum !== null && !appliedProposal && (regs.authorityRules !== next.authorityRules || (regs.quorum.approvers !== 'signers' && stepRule(next.signers) !== stepRule(regs.signers) &&
    (regs.quorum.signers === undefined || stepRule(next.signers) !== stepRule(regs.quorum.signers))))) {
    return reject('AUTHORITY_QUORUM_REQUIRED', "only the page's quorum changes the authority's rules, and how signers make their steps (`signers` of the quorum)")
  }

  // What nobody lists gets more only by the quorum (see QuorumConfig). Most facts change nothing a right comes by
  const guarded = regs.quorum !== null && next.quorum !== null && !appliedProposal && !wentBack && regs.quorum.gated.some(isGatedSubject) && !sameWays(regs, next)
    ? unlisted(regs.quorum, regs, next) : null
  // Precompute pre-advance `before` queries while `fold.liveLookup` still reflects `regs`.
  const heldBefore = guarded === null ? null : heldBySubjects(before, guarded)
  const wasGovernable = !governSealed() && governable(before)
  // Whoever may not take another's keyring back does not do it by taking its `admit` away either, now
  // or from a nearer end on: it is what its person comes back with
  const lettingIn = regs.keyringOwners.size === 0 ? [] : ruled.flatMap(a => endedBy(regs, a, at)).flatMap(({ subject, fromMs }) => {
    const governs = canOn(before, me, 'govern', PAGE, at)
    if (governs && regs.quorum?.gated.includes('govern') !== true) return []
    const own = approvedAccount(regs, author), below = cameInThrough(regs.returned, author)
    const key = subjectKind(subject) === 'device' ? principalOfSubject(subject) : undefined
    return (key !== undefined ? [key] : subjectKind(subject) === 'device' ? [] : [...regs.keyringOwners.keys()]).filter(keyring => {
      const accountId = regs.keyringOwners.get(keyring)?.accountId
      return accountId !== undefined && accountId !== own && keyring !== author && !below.has(keyring) && next.keyringScopes.has(keyring) &&
        canOn(before, deviceSubjectOf(keyring), 'admit', PAGE, fromMs)
    }).map(keyring => ({ subject: deviceSubjectOf(keyring), fromMs, governs }))
  })
  // Whoever starts an epoch seals its key to those who read the group as far as it knows. Unless it knew exactly who had left, and by
  // which entries, that key may be theirs too, and the group waits for another. One key too many does no harm
  for (const [group, left] of rotated) if (left === (regs.groups.get(group)?.left ?? '')) next.staleGroups.delete(group); else next.staleGroups.add(group)
  const nowLeft = (group: string, who: readonly PrincipalId[]): void => {
    if (who.length === 0) return
    const g = next.groups.get(group)!
    g.left = bytesToHex(sha256Sync(encodeKernelCbor([g.left, entry.id, [...who].sort()])))
    if (!rotated.has(group)) next.staleGroups.add(group)
  }
  // Readers before this fact are judged at the authority time of the last accepted one: a grant or
  // membership whose `until` passed since then narrowed read as a revocation does, and the first
  // fact past it marks the group, the same on every replica
  const beforeAt = Math.min(regs.timeMs, at)
  const mayNarrow = narrowed || ruled.some(a => NARROWING.has(a.relation)) || expiryPassed(endsOf(regs), beforeAt, at)
  const checkNarrowingGroups = next.groups.size > 0 && mayNarrow
  let priorGroupReaders: Map<string, PrincipalId[]> | undefined
  if (checkNarrowingGroups && fold !== undefined) {
    priorGroupReaders = new Map()
    const principals = authorityPrincipals(regs)
    for (const group of next.groups.keys()) {
      if (isCircle(group)) continue
      const target = `keys:${group}`
      const readers = [...principals].filter(id => canOn(before, deviceSubjectOf(id), 'read', target, beforeAt))
      if (readers.length > 0) priorGroupReaders.set(group, readers)
    }
  }

  // Whoever was there before a sign-in took the page over says of what came by it that it is somebody's: then it stays, whatever becomes of the new device
  for (const [step, taken] of [...next.takeovers]) if (taken.older.includes(author)) {
    const said = new Set(ruled.flatMap(a => (a.relation === 'admit' || a.relation === 'approve_join' ? [principalOf(a.principalHex)] : [])))
    if (taken.came.some(key => said.has(key))) next.takeovers.set(step, { ...taken, came: taken.came.filter(key => !said.has(key)) })
  }

  /** What whoever was there before a takeover had until now: they lose nothing by who came with it. Their person's own devices may be put out, which the one act undoes: then it is that person's that counts. */
  const heldByOlder = ruled.every(a => a.relation === 'seated') ? [] : [...next.takeovers].flatMap(([step, taken]) => (!regs.takeovers.has(step) || taken.older.includes(author) ? [] : taken.older.map(key => {
    const account = regs.accounts.get(key), own = account !== undefined && account === regs.accounts.get(taken.device) && !regs.keyringScopes.has(key)
    const who = own && next.revoked.has(key) ? accountSubject(account) : deviceSubjectOf(key)
    return { key, who, caps: capsOn(before, who, PAGE, at), bound: account === next.accounts.get(key) }
  })))

  const fresh = numberCohorts(next.cohorts, memberIndex(next).changes.named)

  let evaluation: ReferenceResult
  let after: AuthorityState
  let rollback: (() => void) | undefined
  if (fold !== undefined) {
    rollback = fold.advance(regs, next)
    evaluation = current
    after = buildAuthorityState(genesis, next, fold.liveLookup)
  } else {
    evaluation = evaluateAuthority(genesis, next)
    after = authorityStateOf(genesis, next, evaluation)
  }
  const refuseAfter = (code: AuthorityRejection, reason: string): AuthorityRejected => {
    rollback?.()
    return reject(code, reason)
  }
  // A key group opens all of its domains: what works for somebody is given all of them to read, or none
  for (const who of next.worksFor.size > 0 ? new Set([...given, ...lent]) : []) {
    if (!next.worksFor.has(who)) continue
    for (const [group, domains] of domainsByGroup(next)) {
      const split = domains.filter(d => !canOn(after, who, 'read', topicTarget(d), at))
      if (split.length > 0 && split.length < domains.length) return refuseAfter('AUTHORITY_WORKS_FOR', `the key ${group} opens ${split.join(', ')} too, which ${who.slice(0, 20)} may not read`)
    }
  }
  // Who reads the page no longer is in no circle either. Each circle that lost or gained somebody needs a new key
  if (next.circles !== regs.circles || (next.circles.size > 0 && mayNarrow)) {
    const settled = settleCircles(regs.circles, next.circles, id => next.devices.has(id) && canOn(after, `pid:${id}`, 'read', PAGE, at))
    if (settled.stranger !== undefined) return refuseAfter('AUTHORITY_UNAUTHORIZED', `${settled.stranger.slice(0, 16)} does not read this page, so it is in no circle`)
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
    const reads = (id: string): boolean => isCircle(a.group) ? next.circles.get(a.group)?.has(principalOf(id)) === true : canOn(after, deviceSubjectOf(id), 'read', `keys:${a.group}`, at)
    if (!a.pending.every(reads)) next.staleGroups.add(a.group)
  }
  // The non-bricking probe: a fact that leaves no one governing for good is refused (unless the
  // authority is sealed: then nothing changes it anyway)
  if (wasGovernable && !governable(after)) {
    return refuseAfter('AUTHORITY_UNGOVERNABLE', 'this would leave no one governing the page')
  }
  for (const { key, who, caps, bound } of heldByOlder) if (!bound || caps.some(cap => !canOn(after, who, cap, PAGE, at))) {
    return refuseAfter('AUTHORITY_OLDER_KEY', `${key.slice(0, 16)} was here before a sign-in took this page over, and loses nothing by it`)
  }
  for (const [step, taken] of next.takeovers) if (regs.takeovers.has(step) && !taken.older.includes(author)) {
    if (next.authorityRules !== regs.authorityRules) return refuseAfter('AUTHORITY_OLDER_KEY', 'the rules stay while somebody who was here before a sign-in took this page over can take it back')
    if (author !== taken.device && !taken.came.includes(author) && !assertions.some(a => a.relation === 'redeem' && taken.invites.includes(a.inviteId))) continue
    const added = (now: ReadonlyMap<string, unknown>, was: ReadonlyMap<string, unknown>, had: readonly string[]): readonly string[] => [...new Set([...had, ...[...keysChanged(was, now)].filter(k => now.has(k) && !was.has(k))])]
    const confirmed = [...keysChanged(regs.settledJoins, next.settledJoins)].filter(key => regs.settledJoins.get(key) === false && next.settledJoins.get(key) !== false && !next.revoked.has(key))
    next.takeovers.set(step, {
      ...taken, out: taken.out.filter(key => next.revoked.has(key)), came: [...new Set([...taken.came, ...[...enrolled].map(principalOfSubject).filter(key => !regs.devices.has(key) || regs.revoked.has(key)), ...confirmed])].filter(key => key !== taken.device && !next.revoked.has(key)),
      grants: added(next.grants, regs.grants, taken.grants), members: added(next.groupMembers, regs.groupMembers, taken.members), invites: added(next.invites, regs.invites, taken.invites),
    })
  }
  const shut = lettingIn.find(k => !canOn(after, k.subject, 'admit', PAGE, k.fromMs))
  if (shut !== undefined) {
    return refuseAfter(shut.governs ? 'AUTHORITY_QUORUM_REQUIRED' : 'AUTHORITY_UNAUTHORIZED', "taking `admit` from another's keyring takes it back, which needs govern")
  }
  // The name a join carried: the member's now, else its request's (names are not authority inputs)
  if (joinName !== undefined) {
    const request = next.joinRequests.get(author)
    if (isJoined(next, author) && canOn(after, me, 'read', PAGE, at)) {
      next.displayNames.set(displayNameKey(author, next.accounts.get(author)), joinName)
    } else if (request !== undefined) {
      next.joinRequests.set(author, { ...request, displayName: joinName })
    }
  }
  // So with its secret
  if (joinSecret !== undefined) {
    const request = next.joinRequests.get(author)
    if (request !== undefined) next.joinRequests.set(author, { ...request, secret: digestsOf(joinSecret) })
    else offered.set(holderOf(me), digestsOf(joinSecret))
  }
  // A quorum its approvers cannot reach would lock governance for good. What other logs decide
  // (whom their rows bring in or put out, grants that expired) is never this fact's to refuse: it is
  // refused only for approvers its own assertions take away.
  const touched = regs.quorum === null && next.quorum === null ? null : touchedKeys(genesis, regs, next)
  if (decidesMore(regs.quorum) || decidesMore(next.quorum)) {
    const refused = decides().settled(genesis, regs, next, { author, assertions, applied: appliedProposal, others: () => decidedByOthers(genesis, regs, next, touched), relayed: () => withSourced(regs, next, bySource) })
    if (refused !== null) return refuseAfter(refused.code, refused.reason)
  } else if (next.quorum !== null && decidedByOthers(genesis, regs, next, touched)) {
    const approvers = quorumApproverAccounts(genesis, next).size, threshold = quorumThreshold(genesis, next, next.quorum)!
    if (approvers < threshold && (regs.quorum !== next.quorum || approvers < sourcedApprovers(genesis, regs, next, bySource))) {
      return refuseAfter('AUTHORITY_QUORUM_LOCKOUT', `the quorum needs ${threshold} approvers' accounts and this would leave ${approvers}: a person counts once, with all their devices and keyrings`)
    }
    if (approvers > MAX_VOICES && regs.quorum !== next.quorum) return refuseAfter('AUTHORITY_MALFORMED', TOO_MANY)
  }
  if (guarded !== null) {
    const held = heldBySubjects(after, guarded), invites = guarded.invited ? openInvites(next, at) : []
    const more = widened(heldBefore!, held, at) ?? invitesMore(regs, next, before, after, guarded, invites, at) ??
      (letsInUnseen(regs, next) && (held.size > 0 || invites.length > 0) ? 'people nobody has listed entry without approval' : null)
    if (more !== null) return refuseAfter('AUTHORITY_QUORUM_REQUIRED', `this would give ${more}, which only the page's quorum does: propose it`)
  }
  // Making a device an approver is governance too (see QuorumConfig): outside a proposal, a device
  // becomes one, or counts for another account, only by an account the host attested for it (where
  // the page takes its word), or by another log's rows that this fact shows (its decision)
  if (regs.quorum !== null && next.quorum !== null && !appliedProposal) {
    const relayed = withSourced(regs, next, bySource)
    // Whose time as an approver has ended since the last fact is none any more
    const named = (r: AuthorityRegisters, subject: string, timeMs = nowMs): boolean => isApprover(authorityStateOf(genesis, r), { signers: r.signers, accounts: r.accounts, timeMs }, subject, r.quorum!.approvers)
    const counts = (r: AuthorityRegisters, d: PrincipalId, key: string): boolean => quorumApproves(genesis, r, d) && approverKey(r, d) === key && named(r, deviceSubjectOf(d))
    for (const d of touched ?? membersOf(genesis, next)) {
      if (!quorumApproves(genesis, next, d) || !isMember(genesis, next, d)) continue
      // Whom a step let in: its signers decided it
      if (next.quorum.approvers === 'signers' && !(d in regs.signers.devices)) continue
      const key = approverKey(next, d)
      if (counts(regs, d, key) || counts(relayed, d, key) || recovered.has(d)) continue
      // (a request this fact answered: also where the device is let in as that account by hand)
      const attested = !trustsSignIn(next) ? undefined : next.settledJoins.has(d) ? next.accounts.get(d) : regs.joinRequests.get(d)?.accountId
      if (attested !== undefined && key === accountSubject(attested)) continue
      return refuseAfter('AUTHORITY_QUORUM_REQUIRED', `this would make device ${d.slice(0, 16)} an approver of the page's quorum (${key}): propose it`)
    }
    // Whoever redeems an invitation comes in by themselves: whether it makes them an approver is decided when it is made, or when its role gets that
    const { approvers } = next.quorum, holding = (typeof approvers === 'string' ? [approvers] : approvers).filter(name => name.startsWith('holders:')).map(name => name.slice(8))
    const votes = (r: AuthorityRegisters, id: string): boolean => {
      const inv = r.invites.get(id), caps = inv === undefined || inv.revoked ? undefined : authorityStateOf(genesis, r).roleCaps(inv.role)
      return caps !== undefined && holding.some(cap => caps.includes(cap))
    }
    if (holding.length > 0) for (const id of next.invites.keys()) if (votes(next, id) && !votes(regs, id)) {
      return refuseAfter('AUTHORITY_QUORUM_REQUIRED', "this invitation would make whoever redeems it an approver of the page's quorum: propose it")
    }
    // Nor does a person become one, whether their devices count already or they have none here yet: what the sign-in says is only whose device it is.
    // Whoever comes in by their own sign-in gets what all get by it. Nor does anybody stay one for longer
    const times = [...new Set([nowMs, NEVER, ...assertions.flatMap(a => ('untilMs' in a && a.untilMs !== undefined && a.untilMs > nowMs ? [a.untilMs] : []))])]
    const news = next.quorum.approvers === 'signers' || isMember(genesis, regs, author) ? undefined : next.accounts.get(author)
    if (next.quorum.approvers !== 'signers') for (const who of touched === null ? accountsNamed(next) : [...memberIndex(next).changes.people].filter(p => subjectKind(p) === 'account')) {
      const until = times.find(t => named(next, who, t) && !named(regs, who, t) && !named(relayed, who, t))
      if (until === undefined || (news !== undefined && who === accountSubject(news))) continue
      return refuseAfter('AUTHORITY_QUORUM_REQUIRED', `this would make ${who} an approver of the page's quorum${until === nowMs ? '' : ' for longer'}: propose it`)
    }
  }
  // A group whose current key a member held before this fact and does not now (removed, a grant
  // revoked or expired, a group left) needs a new epoch, unless this fact started one. Only a fact
  // that can narrow read, or the first one past an expiry, looks: a write never pays for the roster.
  if (checkNarrowingGroups) {
    if (priorGroupReaders !== undefined) {
      for (const [group, readers] of priorGroupReaders) {
        const target = `keys:${group}`
        nowLeft(group, readers.filter(id => !canOn(after, deviceSubjectOf(id), 'read', target, at)))
      }
    } else {
      for (const group of next.groups.keys()) {
        if (isCircle(group)) continue
        const target = `keys:${group}`
        nowLeft(group, [...authorityPrincipals(regs)].filter(id => canOn(before, deviceSubjectOf(id), 'read', target, beforeAt) && !canOn(after, deviceSubjectOf(id), 'read', target, at)))
      }
    }
  }
  const full = settleRights(genesis, regs, next, after, { id: hexToBytes(entry.id), fresh, again, secrets, offered, anew, declared })
  if (full !== null) return refuseAfter('AUTHORITY_SEAT_FULL', `${full} would have more than ${MAX_SLOTS} devices, groups and roles of its own`)
  if (nowMs < regs.askedMs + ASKED_ANEW_MS && assertions.length > 0 && assertions.every(a => a.relation === 'refresh') && [...again].every(who => next.seats.get(who) === regs.seats.get(who))) {
    return refuseAfter('AUTHORITY_MALFORMED', 'nothing has ended in these seats')
  }
  // The pinned hooks of the rule set in force at the fact's position narrow what the rules allowed:
  // each answers 1 or the fact is refused, the same way on every replica. Only a page that binds
  // hooks pays for them (compiled once per body, on first use).
  const hooks = trying ? undefined : segmentAt(regs.authorityRules, nowMs)?.hooks
  if (hooks !== undefined) {
    if (hooks.authorize !== undefined) {
      if (!hookAuthorizes(authorityHook('authorize', hooks.authorize), genesis.logId, regs, entry, nowMs)) {
        return refuseAfter('AUTHORITY_HOOK_REFUSED', 'the authority rules\' authorize hook refused this fact')
      }
    }
    if (hooks.post !== undefined) {
      if (!hookAcceptsPost(authorityHook('post', hooks.post), genesis.logId, regs, next, entry, nowMs)) {
        return refuseAfter('AUTHORITY_HOOK_REFUSED', 'the authority rules\' post hook refused the registers this fact leaves')
      }
    }
  }
  return { ok: true, registers: next, evaluation }
}

/**
 * Compile, asynchronously, the hook bodies `entries` bind (`authority_rules`) and `registers` hold, so
 * the fold (synchronous) finds each compiled instead of compiling it there (docs/KERNEL_WORKER.md,
 * "Compiling WebAssembly"). Only a body that stands for its ref is compiled (the cache is keyed by
 * ref); one the fold would refuse is left to it, since the fold decides every outcome.
 */
export async function prepareAuthorityHooks(source: {
  readonly entries?: readonly Pick<LogEntry, 'says'>[]
  readonly registers?: Pick<AuthorityRegistersRecord, 'authorityRules'>
}): Promise<void> {
  const bodies: [AuthorityHookKind, AuthorityHookBody][] = []
  const take = (hooks: { readonly authorize?: AuthorityHookBody; readonly post?: AuthorityHookBody } | undefined) => {
    if (hooks?.authorize !== undefined) bodies.push(['authorize', hooks.authorize])
    if (hooks?.post !== undefined) bodies.push(['post', hooks.post])
  }
  for (const segment of source.registers?.authorityRules ?? []) take(segment.hooks)
  for (const entry of source.entries ?? []) for (const statement of entry.says) {
    const a = statement.relation === 'authority_rules' ? assertionOf(statement) : null
    if (a?.relation === 'authority_rules') take(a.hooks)
  }
  await Promise.all(bodies.map(async ([kind, body]) => {
    if (AUTHORITY_HOOKS.has(`${kind}:${body.ref}`) || inlineBodyRefusal(body.ref, body.wasm, PROGRAM_INLINE_MAX_BYTES) !== null) return
    try { await compileAuthorityHookAsync(kind, body.ref, body.wasm) } catch { /* refused at the fold */ }
  }))
}

/** Compiled hook programs by kind and body ref: a page that binds hooks compiles each body once. */
const AUTHORITY_HOOKS = new Map<string, PinnedWasm>()

/** Tests: forget the compiled hooks (with `clearPinnedWasmCache`, the next fold compiles again). */
export function clearAuthorityHooks(): void {
  AUTHORITY_HOOKS.clear()
}
function authorityHook(kind: AuthorityHookKind, body: AuthorityHookBody): PinnedWasm {
  const key = `${kind}:${body.ref}`
  let program = AUTHORITY_HOOKS.get(key)
  if (program === undefined) {
    program = compileAuthorityHook(kind, body.ref, body.wasm)
    if (AUTHORITY_HOOKS.size >= 64) AUTHORITY_HOOKS.delete(AUTHORITY_HOOKS.keys().next().value!)
    AUTHORITY_HOOKS.set(key, program)
  }
  return program
}

/**
 * The fewest approver accounts the page had before a fact's own assertions: before it, or with only
 * what other logs decided (`withSourced`) applied.
 */
function sourcedApprovers(genesis: AuthorityGenesis, base: AuthorityRegisters, next: AuthorityRegisters, bySource: ReadonlySet<string>): number {
  return Math.min(quorumApproverAccounts(genesis, base).size, quorumApproverAccounts(genesis, withSourced(base, next, bySource)).size)
}

/** `base` with only what other logs decided: the memberships `bySource` that came or went in `next` with what the fact shows. */
function withSourced(base: AuthorityRegisters, next: AuthorityRegisters, bySource: ReadonlySet<string>): AuthorityRegisters {
  const sourced = base.clone()
  for (const key of bySource) {
    const m = next.groupMembers.get(key)
    if (m === undefined) sourced.groupMembers.delete(key)
    else {
      sourced.groupMembers.set(key, m)
      // A device that came in by its seat
      if (subjectKind(m.member) === 'device') sourced.devices.add(principalOfSubject(m.member))
    }
  }
  return sourced
}

/** What a right can come to a set of people by: where none of it changed, none holds more. */
const waysOf = (r: AuthorityRegisters) => [r.grants, r.groupMembers, r.roleDefs, r.cuts, r.invites, r.bindings, r.domainPrivacy]
function sameWays(before: AuthorityRegisters, after: AuthorityRegisters): boolean {
  const was = waysOf(before)
  return before.authorityRules === after.authorityRules && before.admissionMode === after.admissionMode && before.approvalScope === after.approvalScope &&
    waysOf(after).every((now, i) => sameLayers(now, layersNow(was[i]!)))
}

/** Whom a quorum guards that nobody lists, and where and what to look at to see whether a fact gives them more. */
interface Unlisted {
  readonly subjects: readonly string[]
  readonly invited: boolean
  readonly targets: readonly string[]
  readonly caps: readonly string[]
}

function unlisted(quorum: QuorumConfig, before: AuthorityRegisters, after: AuthorityRegisters): Unlisted {
  // Every organization is each one the page names; one it does not name holds what everybody does
  const orgs = !quorum.gated.includes(EVERY_ORG) ? []
    : [...[...after.grants.values()].map(g => g.subject), ...[...after.groupMembers.values()].map(m => m.member)].filter(s => subjectKind(s) === 'org')
  // Elsewhere than where something is granted or cut off, somebody holds what they hold on the target above
  const targets = new Set<string>([PAGE])
  for (const r of [before, after]) {
    for (const g of r.grants.values()) targets.add(g.target)
    for (const t of r.cuts) targets.add(t)
  }
  return {
    subjects: [...new Set([...quorum.gated.filter(isUnboundedSubject), ...orgs])].sort(),
    invited: quorum.gated.includes(INVITED),
    targets: [...targets].sort(),
    caps: [...new Set([...after.roleDefs.values()].flatMap(r => r.caps))].sort(),
  }
}

/** Until when each of the subjects holds each capability on each target, by all it is and is in. Whoever signs in with an organization is signed in. */
function heldBySubjects(state: AuthorityState, { subjects, targets, caps }: Unlisted): ReadonlyMap<string, number> {
  const out = new Map<string, number>()
  for (const subject of subjects) {
    const cohorts = [...cohortsOf(state, subject), ...(subjectKind(subject) === 'org' ? cohortsOf(state, SIGNED_IN) : [])]
    for (const target of targets) for (const cap of caps) {
      const until = cohorts.reduce((a, [cohort, end]) => Math.max(a, Math.min(end, cohortUntil(state, cohort, [cap], target))), NOT_HELD)
      if (until !== NOT_HELD) out.set(`${subject} ${cap} on ${target}`, until)
    }
  }
  return out
}

/** The first right somebody holds after a fact and did not hold for as long before it, or null. One that has ended counts for nothing. */
function widened(before: ReadonlyMap<string, number>, after: ReadonlyMap<string, number>, at: number): string | null {
  for (const [right, until] of after) if (until >= at && until > (before.get(right) ?? NOT_HELD)) return right
  return null
}

/** Whether a fact lets in people an admitter had to approve before it. */
const letsInUnseen = (before: AuthorityRegisters, after: AuthorityRegisters): boolean =>
  before.admissionMode === 'approval' && (after.admissionMode !== 'approval' || (before.approvalScope === 'every' && after.approvalScope !== 'every'))

/** The invitations somebody can still take. */
const openInvites = (regs: AuthorityRegisters, at: number): (readonly [string, InviteRegister])[] =>
  [...regs.invites].filter(([, i]) => !i.revoked && at <= i.expiresAtMs && i.uses < i.maxUses).sort(([a], [b]) => (a < b ? -1 : 1))

/** What an invitation gives after a fact and did not before it: all of a new one, one for longer or for more people, or what its role has now or reaches now. */
function invitesMore(was: AuthorityRegisters, now: AuthorityRegisters, before: AuthorityState, after: AuthorityState, { targets }: Unlisted, invites: readonly (readonly [string, InviteRegister])[], at: number): string | null {
  const given = (state: AuthorityState, role: string): ReadonlyMap<string, number> => {
    const caps = state.roleCaps(role) ?? [], governs = caps.includes('govern')
    return new Map(targets.flatMap(target => {
      const reached = reachedFromPage(state, target)
      return caps.filter(cap => governs || (cap === 'read' ? reached.read : reached.others)).map(cap => [`${cap} on ${target}`, NEVER] as const)
    }))
  }
  for (const [id, invite] of invites) {
    const old = was.invites.get(id), whom = `whoever takes invitation ${id.slice(0, 16)}`
    // Another rule set may let a role reach further than its capabilities say
    if (old === undefined || old.revoked || invite.expiresAtMs > old.expiresAtMs || invite.maxUses > old.maxUses || was.authorityRules !== now.authorityRules) return `${whom} the role ${invite.role}`
    const more = widened(given(before, old.role), given(after, invite.role), at)
    if (more !== null) return `${whom} ${more}`
  }
  return null
}

/** Rebuild the registers from a log's authority entries in settled order, skipping rejected ones. */
export function replayAuthority(
  genesis: AuthorityGenesis,
  entries: readonly { readonly entry: LogEntry; readonly timeMs: number }[],
  check?: AuthorityCheck,
): { readonly registers: AuthorityRegisters; readonly evaluation: ReferenceResult; readonly rejected: number } {
  let regs = AuthorityRegisters.initial(genesis)
  const fold = new AuthorityFoldSession(genesis, regs)
  const placeholder = undefined as unknown as ReferenceResult
  let rejected = 0
  for (const { entry, timeMs } of entries) {
    const res = applyAuthorityEntry(genesis, regs, placeholder, entry, timeMs, fold, check)
    if (!res.ok) {
      rejected += 1
      continue
    }
    regs = res.registers
  }
  return { registers: regs, evaluation: fold.snapshot(), rejected }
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

const HOST_REQUEST_DOMAIN = utf8('chronolog/host-request/v4:')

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
  const out = new Uint8Array(HOST_REQUEST_DOMAIN.length + encoded.length)
  out.set(HOST_REQUEST_DOMAIN, 0)
  out.set(encoded, HOST_REQUEST_DOMAIN.length)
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
