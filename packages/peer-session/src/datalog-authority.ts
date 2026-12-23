import type { TrackedMigration } from './release-migration.js'
import {
  isWellFormedObservationCut,
  verifyExportedViewCutQuorum,
  type ExportedViewCut,
  type QuorumState,
} from './log-signatures.js'
import {
  canonicalTrackRule,
  checkTrackedSubscriptionCompleteness,
  decodeImportProofBundleCbor,
  deriveInitialQuorumFromGenesis,
  encodeImportProofBundleCbor,
  evaluateTrackedEntryActivation,
  MAX_TRACK_RULES,
  parseReleaseChannelEntry,
  parseTrackRule,
  validTrackId,
  verifyImportProofBundle,
  type ReleaseEvidence,
  type ReleaseChannelEntry,
  type ImportProofBundle,
  type PendingImportAssembly,
  type StagedImportChunk,
  type TrackRegister,
  type TrackRule,
} from './release-track.js'
/** Authority changes are signed facts with notary receipts. Replay in receipt-time and fact-id order derives the registers used by admission. */
import { bytesToHex, decodeUtf8, hexToBytes, isBindName, principalIdHexSync, templateOf, sha256Sync, utf8, setOwn, NO_STEP, type StepName } from '@chronolog/canonical'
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
  capabilityProblem,
  areSignerChanges,
  checkGrant,
  cohortsOf,
  cohortUntil,
  derivedFromResult,
  domainTarget,
  directGrant,
  governable,
  isOwnCohort,
  isRuntimeCapability,
  isSignersWord,
  isSomebody,
  isUnboundedSubject,
  keyringSubject,
  keysTarget,
  listCohort,
  MAX_AUDIENCES,
  MAX_GROUP_DEPTH,
  MAX_SLOTS,
  namedOnPage,
  NEVER,
  NOT_HELD,
  orgSubject,
  PAGE,
  reachedFromPage,
  roleProblem,
  SIGNED_IN,
  STANDARD_AUTHORITY_RULES_REF,
  STANDARD_ROLES,
  STANDARD_ROLES_REF,
  subjectKind,
  subjectsOf,
  sv,
  targetKind,
  targetParent,
  topicTarget,
  undominated,
  type AuthorityInputData,
  type AuthorityRuleSet,
  type AuthorityState,
  type RoleDefinition,
  type SignerList,
  type Signers,
  type SignersAsk,
  type SignersRefusal,
  type StepRecord,
} from '@chronolog/authority'
import { DatalogEnginePoisonedError, evaluateProgram, IncrementalDatalogViews, STANDARD_AUTHORITY_RULES, vInt } from '@chronolog/datalog'
import type { AnalyzedProgram, DatalogTuple, ReferenceResult } from '@chronolog/datalog'
import { computeFactId, decodeKernelCbor, encodeKernelCbor, signFact, verifySignedFact } from '@chronolog/kernel'
import type { FactPart, SignedFact } from '@chronolog/kernel'
import { ProllyMemoryTree, prollyTreeRoot } from '@chronolog/prolly'
import {
  domainPrivacyProblem,
  GENESIS_POSITION,
  hasOrder,
  RULE_SOURCE_MAX_BYTES,
  segmentAt,
  usesProblem,
  orderingKeyProblem,
  verifierBindingProblem,
  whoOrders,
} from './domain-records.js'
import { REQUEST_FRESHNESS_MS } from './log-session-wire-limits.js'
import { checkInlineProgram, PROGRAM_INLINE_MAX_BYTES } from './program-bodies.js'
import { DEFAULT_INTERPRETER, REGISTRY_NAME, registryEntryAt, SEQUENCE_REGISTRY, sequenceProfile, STANDARD_REGISTRY, type RegistryKind, type RegistrySegment } from './program-registry.js'
import { isSequencePolicy, SEQUENCE_KINDS, sequenceMembers } from './settled-sequence.js'
import { isListed, listedKeys, memberFacts, nextMembers, personOf, type MemberRegisters, type Members } from './authority-members.js'
import { applySigners, ordersAfter, seedSigners, withSegment, type GenesisSigners, type SignersAssertion } from './authority-signers.js'
import { isCircle } from '@chronolog/protocol'
import { changeCircle, circleOfTuple, circleTuple, settleCircles, type CircleAssertion, type Circles } from './circles.js'
import { firstCohorts, isSeatGroup, liveDevices, numberCohorts, settleSeats, type AudienceQuestion, type AudienceRegister, type CohortRegister, type SeatDigests, type SeatRegister } from './authority-seats.js'
import { keysChanged, LayeredMap, LayeredSet, layersNow, sameLayers } from './layered-map.js'
import { compileAuthorityHook, compileAuthorityHookAsync, hookAcceptsPost, hookAuthorizes, type AuthorityHookKind } from './authority-hooks.js'
import { PinnedWasmRejectedError, type PinnedWasm } from '@chronolog/materializer/pinned-wasm'
import type { DomainLogGenesis, DomainPrivacy, DomainRecord, VerifierBinding } from './log-session-types.js'
import { genesisBytes, isGenesisOf, readGenesis } from './genesis-parts.js'

export const AUTHORITY_DOMAIN = 'authority' as const

/**
 * What a seal can freeze (docs/AUTHORITY_MODEL.md §2.7). `bind` and `release` seal a topic or branch;
 * `finality` and `privacy` a domain's declaration; `registry:<name>` a registry entry and
 * `authority_rules` the rule set, both on the resource `authority` (the authority domain they live
 * in); `role` a role definition (the resource is its name); `grants` every grant on a target (the
 * resource is the target); `govern` the whole authority (the resource is `page`); `uses` the
 * registry names a domain lists. Seals only accumulate: nothing lifts one.
 */
export type SealableAction =
  | 'bind' | 'release' | 'finality' | 'privacy' | 'uses' | 'authority_rules' | 'role' | 'grants' | 'govern' | 'track' | `registry:${string}`
const SEALABLE: ReadonlySet<string> = new Set(['bind', 'release', 'finality', 'privacy', 'uses'])
/** Whether `action` on `resource` is a seal a log may state. */
function validSeal(action: string, resource: string): boolean {
  if (action.startsWith('registry:')) return REGISTRY_NAME.test(action.slice('registry:'.length)) && resource === AUTHORITY_DOMAIN
  if (action === 'authority_rules') return resource === AUTHORITY_DOMAIN
  if (action === 'role') return ROLE_NAME_RE.test(resource)
  if (action === 'grants') return targetKind(resource) !== null
  if (action === 'govern') return resource === PAGE
  if (action === 'track') return resource === PAGE || validTrackId(resource)
  return SEALABLE.has(action)
}
const ROLE_NAME_RE = /^[a-z][a-z0-9-]{0,31}$/u
/** The target a seal's capability is checked on. */
function sealTarget(action: string, resource: string): string {
  if (action === 'bind') return `topic:${resource}`
  if (action === 'release') return `branch:${resource}`
  if (action === 'finality' || action === 'privacy') return `domain:${resource}`
  if (action === 'grants') return resource
  return PAGE
}
const MODULE_REF = /^cas:sha256-[0-9a-f]{64}$/u

/** The most topics one binding names. */
export const MAX_BIND_TOPICS = 64

/** Whether `v` lists what one binding names: distinct names in order. */
const isBindTopics = (v: unknown): v is readonly string[] =>
  Array.isArray(v) && v.length > 0 && v.length <= MAX_BIND_TOPICS && v.every((t: unknown, i) => typeof t === 'string' && isBindName(t) && (i === 0 || (v[i - 1] as string) < t))

/** The on-log program binding of one topic, or of several that run one program and are bound together. */
export interface BindRegister {
  readonly tracked?: boolean
  readonly migrations?: readonly TrackedMigration[]
  readonly migrationDepths?: Readonly<Record<string, number>>
  /** What it binds, in order: topics, and names like `account/*` for every topic a command makes there (`templateOf`). */
  readonly topics: readonly string[]
  readonly domain: string
  readonly module: string
  readonly exportName: string
  readonly imports: Readonly<Record<string, string>>
  readonly builtins: Readonly<Record<string, string>>
  readonly initialState: unknown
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
}

const sameNames = (a: readonly string[], b: readonly string[]): boolean => a.length === b.length && a.every((name, i) => name === b[i])

/** Whether two recorded initial states are the same value (canonical CBOR; absent reads as `null`). */
function sameInitialState(a: unknown, b: unknown): boolean {
  return bytesToHex(encodeKernelCbor(a ?? null)) === bytesToHex(encodeKernelCbor(b ?? null))
}

/**
 * The program hash a binding names: equal bindings run the same program, under the same interpreter
 * build, with the same `ctx.config`. `interpreterRef` is the ref the binding's interpreter name
 * resolved to, so an interpreter change is a program change.
 */
export function bindingProgramHash(b: Pick<BindRegister, 'module' | 'exportName' | 'imports' | 'builtins' | 'config' | 'interpreterRef' | 'migrations'>): string {
  const sorted = (r: Readonly<Record<string, string>>): [string, string][] => Object.entries(r).sort(([a], [b2]) => (a < b2 ? -1 : a > b2 ? 1 : 0))
  return bytesToHex(sha256Sync(encodeKernelCbor(['chronolog/bind/v3', b.module, b.exportName, sorted(b.imports), sorted(b.builtins), b.interpreterRef, b.config ?? null, b.migrations ?? []])))
}

/** Largest binding `config`, in canonical JSON bytes. */
const MAX_BIND_CONFIG_BYTES = 64 * 1024

/** A binding config is plain JSON (no bytes, no non-finite or unsafe numbers), at most 32 deep and `MAX_BIND_CONFIG_BYTES`. */
export function isBindConfig(value: unknown): boolean {
  const plain = (v: unknown, depth: number): boolean => {
    if (depth > 32) return false
    if (v === null || typeof v === 'string' || typeof v === 'boolean') return true
    if (typeof v === 'number') return Number.isFinite(v) && (!Number.isInteger(v) || Number.isSafeInteger(v))
    if (Array.isArray(v)) return v.every(x => plain(x, depth + 1))
    if (typeof v !== 'object' || Object.getPrototypeOf(v) !== Object.prototype && Object.getPrototypeOf(v) !== null) return false
    return Object.values(v).every(x => plain(x, depth + 1))
  }
  if (!plain(value, 0)) return false
  return utf8(JSON.stringify(value)).byteLength <= MAX_BIND_CONFIG_BYTES
}

const isStringRecord = (v: unknown): v is Record<string, string> =>
  v !== null && typeof v === 'object' && !Array.isArray(v) && Object.values(v).every(x => typeof x === 'string')
/** A grant a page starts with (`AuthorityGenesis.grants`). */
export interface GenesisGrant {
  readonly subject: string
  readonly role: string
  readonly target: string
}

/** The parts of a log's genesis that its authority rules read. */
export interface AuthorityGenesis {
  readonly logId: string
  readonly creatorPublicKeyHex: string
  readonly creatorAccountId?: string
  /** The rule set the log starts under (a CAS ref: `STANDARD_AUTHORITY_RULES_REF`). */
  readonly authorityRules: string
  /** The role set the log starts with (a CAS ref: `STANDARD_ROLES_REF`). */
  readonly roles: string
  /**
   * What the page grants from its start, besides the creator's `owner` grant on the page (to its
   * account when it has one, else to its key): a signed-in page grants `@signed-in`, an open page
   * `@anyone` (docs/AUTHORITY_MODEL.md §4).
   */
  readonly grants: readonly GenesisGrant[]
  /** Whose keys change who signs for the log. */
  readonly signers: GenesisSigners
  /**
   * The initial domain records (the authority domain's included): they seed the lane, finality and
   * privacy registers. Absent: no domain is declared, and domain relations name unknown domains.
   */
  readonly domains?: readonly DomainRecord[]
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
}

/**
 * How much guests may write per window of `windowMs` of author time. Every replica and the service
 * count a guest's facts in authored order and refuse one past a limit as `quota` (log-guest-quota.ts,
 * docs/FINALITY.md#guest-limits). The service also counts a guest's `putContent` batches, each as
 * one write, with the guest facts of its current window (`INGRESS_RATE_LIMITED`); uploads never
 * count against facts.
 */
export interface GuestLimits {
  readonly windowMs?: number
  /** Facts per guest key. */
  readonly perKey?: number
  /** Facts per signed-in account, over all its keys. */
  readonly perAccount?: number
  /** Facts by all guests of the log together. */
  readonly perLog?: number
  /** Largest guest fact, in encoded bytes (a larger one is refused as `quota`). */
  readonly maxFactBytes?: number
  /**
   * Facts per window for a key new to the log: one with no counted guest fact dated between
   * `2 * newKeyMs` and `newKeyMs` before the fact (at most `perKey`). A banned guest that comes
   * back under a fresh key starts here. Off while `newKeyMs` is 0 (the default).
   */
  readonly perNewKey?: number
  /** How long a key counts as new (at most ten windows; 0, the default: no newcomer limit). */
  readonly newKeyMs?: number
}

export const DEFAULT_GUEST_LIMITS: Required<GuestLimits> = Object.freeze({
  windowMs: 60_000,
  perKey: 30,
  perAccount: 60,
  perLog: 600,
  maxFactBytes: 64 * 1024,
  perNewKey: 5,
  newKeyMs: 0,
})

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

/** A `history_retention` register in canonical form, or null when malformed. */
export function parseHistoryRetention(raw: unknown): HistoryRetention | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const v = raw as Record<string, unknown>
  if (Object.keys(v).some(k => k !== 'keep' && k !== 'minAgeMs' && k !== 'minEntries')) return null
  if (v.keep !== 'all' && v.keep !== 'auto') return null
  if (v.minAgeMs !== undefined && (!isInt(v.minAgeMs) || v.minAgeMs < 86_400_000 || v.minAgeMs > 3650 * 86_400_000)) return null
  if (v.minEntries !== undefined && (!isInt(v.minEntries) || v.minEntries < 1_000)) return null
  if (v.keep === 'all') return { keep: 'all' }
  return { keep: 'auto', ...(v.minAgeMs !== undefined ? { minAgeMs: v.minAgeMs } : {}), ...(v.minEntries !== undefined ? { minEntries: v.minEntries } : {}) }
}

/** The retention a log's registers say, with the defaults filled in; `all` on a Paranoid log. */
export function historyRetentionOf(regs: Pick<AuthorityRegisters, 'historyRetention' | 'approvalScope'>): Required<HistoryRetention> {
  if (regs.approvalScope === 'every') return { ...DEFAULT_HISTORY_RETENTION, keep: 'all' }
  return { ...DEFAULT_HISTORY_RETENTION, ...(regs.historyRetention ?? {}) }
}

/** A fact as `AuthorityRegisters.withdrawn` and `hidden` name it: a fact is withdrawn or hidden in the domain it is in. */
export function domainFactKey(domain: string, factId: string): string { return `${domain}/${factId}` }

/** The ids of `domain` that `domainFactKey`s name. */
export function factsNamedIn(keys: Iterable<string>, domain: string): ReadonlySet<string> {
  const out = new Set<string>()
  for (const key of keys) if (key.length === domain.length + 65 && key.startsWith(domain)) out.add(key.slice(-64))
  return out
}

/** Most fact ids one `withdraw` or `hide` names. */
export const MAX_WITHDRAW_FACTS = 256
/** The ban subject of an account. */
export const accountBanSubject = (accountId: string): string => `account:${accountId}`

/** A join attestation as a device carries it to the log (`LogService.issueJoinAttestation`). */
export interface JoinAttestation {
  readonly issuerHex: string
  readonly issuedAtMs: number
  readonly expiresAtMs: number
  readonly signatureHex: string
  readonly groups?: readonly string[]
  /** The invitation it is for (`JoinAttestationBody.inviteId`). */
  readonly inviteId?: string
}

const JOIN_ATTESTATION_DOMAIN = utf8('chronolog/join-attestation/v5:')
/** Organization groups one attestation names at most, and the longest group name. */
export const MAX_ATTESTED_GROUPS = 64
const ORG_GROUP = /^[a-z][a-z0-9-]*:[^\s\0,]{1,200}$/u
/** Org groups are `<kind>:<name>`, sorted and distinct, so the same set always signs the same. */
export function validOrgGroups(groups: readonly string[]): boolean {
  return groups.length <= MAX_ATTESTED_GROUPS && groups.every((g, i) => ORG_GROUP.test(g) && (i === 0 || groups[i - 1]! < g))
}
/** `groups` sorted and distinct, as an attestation carries them. */
export function canonicalOrgGroups(groups: readonly string[]): string[] {
  return [...new Set(groups)].sort()
}

function joinAttestationMessage(body: JoinAttestationBody): Uint8Array {
  const encoded = encodeKernelCbor({
    logId: body.logId,
    device: body.deviceHex,
    account: body.accountId,
    issuedAtMs: body.issuedAtMs,
    expiresAtMs: body.expiresAtMs,
    groups: [...(body.groups ?? [])],
    invite: body.inviteId ?? null,
  })
  const out = new Uint8Array(JOIN_ATTESTATION_DOMAIN.length + encoded.length)
  out.set(JOIN_ATTESTATION_DOMAIN, 0)
  out.set(encoded, JOIN_ATTESTATION_DOMAIN.length)
  return out
}

/**
 * A guest's sign-in credential, carried in each fact it writes as a `credential` evidence part: a
 * join attestation for its key and this log (`LogService.issueJoinAttestation`), which never makes
 * it a member. Evidence, so the fact's intent id is the same with or without it. An attestation for
 * an invitation (`inviteId`) is no credential: it is good for that invitation's redemption only.
 */
export function credentialPart(accountId: string, attestation: JoinAttestation): FactPart {
  return {
    kind: 'assertion',
    relation: 'credential',
    tuple: [accountId, attestation.issuerHex, attestation.issuedAtMs, attestation.expiresAtMs, attestation.signatureHex, (attestation.groups ?? []).join(',')],
  }
}

/**
 * The name a signed-in guest writes under, carried as a `guest_name` evidence part with its
 * credential (`validDisplayName`). Programs see it as `tx.guest.displayName`; a guest without a
 * credential (anyone's write), or one that stays anonymous, carries none.
 */
export function guestNamePart(displayName: string): FactPart {
  return { kind: 'assertion', relation: 'guest_name', tuple: [displayName] }
}

/** The name a fact's guest writes under (`guestNamePart`); null when it carries none, two, or an invalid one. */
function guestNameOf(fact: Pick<SignedFact, 'parts'>): string | null {
  const parts = fact.parts.filter(p => p.kind === 'assertion' && p.relation === 'guest_name')
  if (parts.length !== 1) return null
  const t = (parts[0] as { readonly tuple: readonly unknown[] }).tuple
  return t.length === 1 && typeof t[0] === 'string' && validDisplayName(t[0]) ? t[0] : null
}

/** The credential a fact carries (`credentialPart`), unverified; null when it carries none (or two). */
export function credentialOf(fact: Pick<SignedFact, 'parts'>): ({ readonly accountId: string } & JoinAttestation) | null {
  const parts = fact.parts.filter(p => p.kind === 'assertion' && p.relation === 'credential')
  if (parts.length !== 1) return null
  const t = (parts[0] as { readonly tuple: readonly unknown[] }).tuple
  if (t.length !== 6 || !isStr(t[0]) || !isStr(t[1]) || !isInt(t[2]) || !isInt(t[3]) || !isStr(t[4]) || typeof t[5] !== 'string') return null
  const groups = t[5] === '' ? [] : t[5].split(',')
  if (!validOrgGroups(groups)) return null
  return { accountId: t[0], issuerHex: t[1], issuedAtMs: t[2], expiresAtMs: t[3], signatureHex: t[4], ...(groups.length > 0 ? { groups } : {}) }
}

// A guest writes many facts under one credential: its signature is checked once (bounded)
const VERIFIED_CREDENTIALS = new Map<string, boolean>()
function credentialVerifies(genesis: Pick<AuthorityGenesis, 'logId' | 'trustedIssuers'>, authorHex: string, c: { readonly accountId: string } & JoinAttestation): boolean {
  if (!genesis.trustedIssuers.includes(c.issuerHex)) return false
  // Keyed by everything the signature covers (and the issuer): a credential is valid only as signed
  const key = bytesToHex(sha256Sync(encodeKernelCbor([genesis.logId, authorHex, c.accountId, c.issuerHex, c.issuedAtMs, c.expiresAtMs, c.groups ?? [], c.signatureHex])))
  let ok = VERIFIED_CREDENTIALS.get(key)
  if (ok === undefined) {
    ok = verifyJoinAttestation(c.issuerHex, { logId: genesis.logId, deviceHex: authorHex, accountId: c.accountId, issuedAtMs: c.issuedAtMs, expiresAtMs: c.expiresAtMs, groups: c.groups ?? [] }, c.signatureHex)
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

/** A guest's sign-in as one of its accepted guest facts carried it (`guestStanding` gave an account). */
export interface SignedInGuest {
  readonly account: string
  readonly issuedAtMs: number
  readonly expiresAtMs: number
}

/**
 * The sign-in `fact` carries, for a fact whose guest standing named an account (the caller has
 * checked the credential): null when it carries none.
 */
export function signedInGuestOf(fact: Pick<SignedFact, 'parts'>): SignedInGuest | null {
  const c = credentialOf(fact)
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
  return regs.banned.has(signerHex) || (joined !== undefined && regs.banned.has(accountBanSubject(joined))) ||
    (known != null && regs.banned.has(accountBanSubject(known.account)))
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

/** Whether the page takes the sign-in service's word for whose device a key is: not where every account waits for approval. */
const trustsSignIn = (regs: Pick<AuthorityRegisters, 'admissionMode' | 'approvalScope'>): boolean =>
  regs.admissionMode !== 'approval' || regs.approvalScope !== 'every'

/**
 * Whether a person whose devices are all removed comes in again by signing in. Where they do not (every
 * account waits, or the page has no sign-in service), a device that came back with a keyring stands above
 * the ones before it (`ReturnRegister.atMs`): nothing else would keep an old one from shutting it out.
 */
const signsInAgain = (genesis: Pick<AuthorityGenesis, 'trustedIssuers'>, regs: Pick<AuthorityRegisters, 'admissionMode' | 'approvalScope'>): boolean =>
  genesis.trustedIssuers.length > 0 && trustsSignIn(regs)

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

/**
 * How a key that has not joined may write `topic` at authority time `timeMs` (a joined device gets
 * `undefined`: it writes as itself), judged from the grants: by its key, the account its credential
 * part signs it in as (`@signed-in`), or `@anyone`. Where its join would wait for approval, it is a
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
  fact: Pick<SignedFact, 'author' | 'parts' | 'target'>,
  topic: string,
  timeMs: number,
): { readonly account: string | null; readonly displayName?: string; readonly joins?: { readonly caps: readonly string[] } } | undefined {
  if (fact.target.kind !== 'log' || fact.target.logId !== genesis.logId) return undefined
  const authorHex = bytesToHex(fact.author)
  // A joined device writes as itself, never as a guest
  if (isJoined(regs, authorHex)) return undefined
  const account = guestCredential(genesis, authorHex, credentialOf(fact), timeMs)
  const device = deviceSubjectOf(authorHex)
  const state = visitorState(regs, authorityStateOf(genesis, regs), device, account, timeMs)
  if (!canOn(state, device, 'write', `topic:${topic}`, timeMs)) return undefined
  if (canOn(state, device, 'write', PAGE, timeMs)) return { account, joins: { caps: capsOn(state, device, PAGE, timeMs) } }
  if (account === null) return { account: null }
  // A signed-in guest may write under a name it chose (or stay anonymous: none)
  const name = guestNameOf(fact)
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
  let c: ({ readonly accountId: string } & JoinAttestation) | null = null
  if (rawCredential !== null && typeof rawCredential === 'object') {
    const r = rawCredential as Record<string, unknown>
    const groups = r['groups'] === undefined ? [] : r['groups']
    if (
      isStr(r['accountId']) && isStr(r['issuerHex']) && isInt(r['issuedAtMs']) && isInt(r['expiresAtMs']) &&
      isStr(r['signatureHex']) && Array.isArray(groups) && groups.every(isStr) && validOrgGroups(groups)
    ) {
      c = {
        accountId: r['accountId'],
        issuerHex: r['issuerHex'],
        issuedAtMs: r['issuedAtMs'],
        expiresAtMs: r['expiresAtMs'],
        signatureHex: r['signatureHex'],
        ...(groups.length > 0 ? { groups } : {}),
      }
    }
  }
  const account = guestCredential(genesis, authorHex, c, timeMs)
  const device = deviceSubjectOf(authorHex)
  const state = visitorState(regs, authorityStateOf(genesis, regs), device, account, timeMs)
  return holdsAnywhere(state, device, 'write', timeMs) ? { account } : undefined
}

const INVITE_REDEEM_DOMAIN = new TextEncoder().encode('chronolog/invite-redeem/v1\0')

/** What an invite key signs to admit one device: the log, the invite and the device. */
function inviteRedeemMessage(body: { readonly logId: string; readonly inviteId: string; readonly deviceHex: string }): Uint8Array {
  const encoded = encodeKernelCbor({ logId: body.logId, invite: body.inviteId, device: body.deviceHex })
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
  | { readonly relation: 'admit'; readonly principalHex: string; readonly accountId?: string; readonly keyringScope?: string }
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
    }
  /**
   * Join by the signing device without an attestation, so it receives keys (its wrap key may follow
   * in the same fact): it holds what the page grants `@anyone`, and is refused when that is nothing.
   * A page that requires approval keeps it as a join request.
   */
  | { readonly relation: 'open_join' }
  /**
   * Intake limits for keys that write without joining (needs `govern`; null: the defaults). Who may
   * write is a grant to `@anyone` or `@signed-in`; these are host-enforced rate limits, not authority.
   */
  | { readonly relation: 'guest_limits'; readonly limits: GuestLimits | null }
  | { readonly relation: 'history_retention'; readonly retention: HistoryRetention | null }
  /**
   * Stop a key or an account (`account:<id>`) from acting on the page at all (needs `moderate` on the
   * page and dominance over what the subject holds), or lift the ban (`banned: false`).
   */
  | { readonly relation: 'ban'; readonly subject: string; readonly banned: boolean }
  /**
   * Take a person off the page (needs `admit` and dominance over the account and each of its devices, or it
   * is the author's own): all their devices and keyrings, what they were granted, and their groups. No
   * sign-in, list or older invitation brings them back: only a new grant to the account, or an invitation made since.
   * `revoke_device` takes one device and leaves the person what they have.
   */
  | { readonly relation: 'remove_person'; readonly accountId: string }
  /**
   * Ask who has all of `capabilities` on `target`, under a name (needs `govern`), so that members can show it
   * to others with a short proof (docs/AUTHORITY_MODEL.md §2.10). Each role asks for itself on the page, by its own name. `null` takes the question back.
   */
  | { readonly relation: 'audience'; readonly name: string; readonly question: AudienceQuestion | null }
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
  | { readonly relation: 'withdraw'; readonly domain: string; readonly factIds: readonly string[] }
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
   * Start epoch `epoch` of key group `group` (needs `courier` on `keys:<group>`, and `read` there). `epoch` is the next one (a new group
   * may start at any epoch); writes under earlier epochs stop. Lockboxes of the epoch must carry
   * `keyCommitment`. `pseudonyms` are the sorted hashes of the epoch's hidden-sender keys, one per
   * member (plus spares): the service counts each one's writes without learning whose it is.
   */
  | {
      readonly relation: 'group_epoch'
      readonly group: string
      readonly epoch: number
      readonly keyCommitment: string
      readonly pseudonyms: readonly string[]
    }
  | CircleAssertion
  /**
   * List more pseudonyms for a started epoch (needs `courier` on `keys:<group>`), for members added mid-epoch. The
   * service sees which admission they arrive with; hand out spares listed at the epoch's start instead
   * when that link matters.
   */
  | { readonly relation: 'group_pseudonyms'; readonly group: string; readonly epoch: number; readonly pseudonyms: readonly string[] }
  /**
   * Declare an import of view `viewName` of `sourceLogId` under `alias` (needs `bind`), or move it
   * to a later cut of the same view (needs `read`). A declaration carries the source's genesis,
   * which must hash to `sourceLogId`; its sequencer is the key every cut must be signed by. The cut
   * is `statement`, a source settlement statement that names the view.
   */
  | {
      readonly relation: 'import'
      readonly alias: string
      readonly sourceLogId: string
      readonly viewName: string
      /** The source log's genesis (`{ logId, creatorPublicKeyHex, ... }`); required to declare. */
      readonly sourceGenesis?: DomainLogGenesis
      readonly cut: ExportedViewCut
      /**
       * What changed in a `chronolog-delegation-view/v1` view since the cut the import holds (since
       * an empty view when it holds none, or is declared afresh): applied to the held grants they
       * must give the cut's view root. `partial` stages them for the same cut, to be completed by a
       * later fact (a large first import spans several). An import a `delegate` rule names
       * advances only with them.
       */
      readonly grants?: DelegationViewChanges
      /**
       * Selective Prolly inclusion/range proofs (`chronolog-release-view/v1`) and optional chunk
       * metadata (`ImportChunkMeta`) or opaque private-channel commitment.
       */
      readonly proofs?: ImportProofBundle
    }
  /**
   * Governed release-channel auto-update tracking rule (needs `govern`; individually sealable via
   * `seal` on `track`). Pins `(alias, sourceLogId, sourceDomain, viewName, authPolicy)` so `bind`
   * cannot redirect the tracked alias. `null` removes the rule.
   */
  | { readonly relation: 'track'; readonly id: string; readonly rule: TrackRule | null }
  /**
   * Deterministic soak-maturity activation for a previously imported tracked release entry once
   * the authority fold's authenticated time reaches `readyAtMs` (needs `read`; idempotent).
   */
  | { readonly relation: 'track_activate'; readonly trackId: string; readonly key: string; readonly seq: number; readonly finality?: ReleaseEvidence }
  /**
   * Let the current cut of import `alias` (a delegation view, imported with its grants) grant roles
   * on this page (needs `govern`): each device or account it lists holds `map[its source role]` on the
   * page, while it stays listed, as long as that role is dominated by `max` (a role naming more is
   * left out). `maxStalenessMs` lapses the delegation while the cut's source time is older than that
   * at authority time. `null` removes the rule.
   */
  | {
      readonly relation: 'delegate'
      readonly alias: string
      readonly delegation: { readonly map: Readonly<Record<string, string>>; readonly max: string; readonly maxStalenessMs?: number } | null
    }
  /**
   * Bind `topics` in `domain` to a pinned program (needs `bind` on each; refused once `bind` on one is
   * sealed). A name like `account/*` binds every topic a command makes there, so none of those can be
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
      readonly domain: string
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
   * branch's release; a later one replaces it.
   */
  | { readonly relation: 'release'; readonly branch: string; readonly treeRoot: string; readonly entry: string; readonly files: Readonly<Record<string, ReleaseFile>> }
  /** Withdraw a branch's release (needs `bind`). */
  | { readonly relation: 'unrelease'; readonly branch: string }
  /**
   * Route a participant key to a branch (needs `govern`): `account:<id>`, `pk:<hex>`, `invite:<id>`,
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
   * `proposalIdOf(logId, nonce, assertions)`; the proposer endorses it. It lapses at `expiresAtMs`
   * (authority time, at most `MAX_PROPOSAL_TTL_MS` ahead). See `QuorumConfig`.
   */
  | { readonly relation: 'propose'; readonly nonce: string; readonly expiresAtMs: number; readonly assertions: readonly AuthorityAssertion[] }
  /** Endorse a pending proposal (an approver); endorsing again retries a proposal that reached its threshold. */
  | { readonly relation: 'endorse'; readonly proposalId: string }
  /** Withdraw a pending proposal (a device of the proposer's account). */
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
   * request is kept as it is (retry-safe); a full queue refuses new ones
   * (`AUTHORITY_RECOVERY_REQUESTS_FULL`) and never drops a request that holds a share.
   */
  | { readonly relation: 'recovery_request'; readonly wrapKeyHex: string; readonly label?: string; readonly attestation?: JoinAttestation }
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
   * Rotate how a domain becomes final (needs `govern`; refused once `finality` on the domain is sealed). Who orders it changes only
   * by a step of the log's signers (`orders` of a `SignerChange`), and so does whether anybody does (`SIGNERS_BY_STEP`).
   */
  | { readonly relation: 'domain_finality'; readonly domain: string; readonly verifier: VerifierBinding }
  /**
   * Rotate what an application domain exposes, for facts authored after it (needs `govern`; refused
   * once `privacy` on the domain is sealed). The authority domain stays public.
   */
  | { readonly relation: 'domain_privacy'; readonly domain: string; readonly privacy: DomainPrivacy }
  /**
   * Rotate the registry names a domain uses, for facts authored after it (needs `govern`; refused
   * once `uses` on the domain is sealed). Every name must be in the registry there, and the
   * domain's finality verifier among them.
   */
  | { readonly relation: 'domain_uses'; readonly domain: string; readonly uses: readonly string[] }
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

/** The log's program registries (docs/SOVEREIGN_DOMAINS.md §4; standard entries in program-registry.ts). */
export type { RegistryKind, RegistrySegment }
const REGISTRY_KINDS: ReadonlySet<string> = new Set(['interpreter', 'proof', 'finality', 'rules', 'hook'])
/** A hook's program, inline in its `authority_rules` fact. */
export interface AuthorityHookBody { readonly ref: string; readonly wasm: Uint8Array }

/** A domain's finality binding from `from` on (`domain_finality`, or a step), and the log's last step at that position. */
export interface FinalitySegment { readonly from: number; readonly verifier: VerifierBinding; readonly step: StepName }
/** A domain's privacy from `from` on (`domain_privacy`). */
export interface PrivacySegment { readonly from: number; readonly privacy: DomainPrivacy }
/** The registry names a domain uses from `from` on (`domain_uses`; a genesis record may seed the first). */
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

const MAX_PROFILE = 256

/** The longest display name, in UTF-16 code units. */
const MAX_DISPLAY_NAME = 64
/** A display name: 1 to `MAX_DISPLAY_NAME` characters, not only spaces, no control characters. */
export function validDisplayName(name: string): boolean {
  // eslint-disable-next-line no-control-regex
  return name.length > 0 && name.length <= MAX_DISPLAY_NAME && name.trim().length > 0 && !/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/u.test(name)
}
/** Where a member's display name is kept: its account's, else its key's (`AuthorityRegisters.displayNames`). */
export const displayNameKey = (principalHex: string, accountId: string | undefined): string =>
  accountId !== undefined ? `account:${accountId}` : `pk:${principalHex}`

/**
 * M-of-N governance (`quorum`), off by default: then a holder of a capability acts alone, as ever.
 *
 * While a quorum is set, an assertion whose required capability is in `gated` (by default `govern`)
 * is a proposal's to make, never one device's. `approvers` names who endorses: a subject (a group, an
 * account, a device: its members, devices and itself) or `holders:<cap>` (whoever holds that
 * capability on the page). A `propose` by an approver records the assertions; approvers `endorse` it.
 * At the endorsement (or proposal) that brings the distinct accounts among its currently eligible
 * endorsers to `threshold` (a device without an account counts as itself, so several devices of one
 * person count once), its assertions apply atomically in that fact, each checked as if every gated
 * capability were held: the approvers together act as one holder. Dominance and the runtime's
 * structural checks still apply. A fact that would leave fewer eligible approver accounts than
 * `threshold` is refused (`AUTHORITY_QUORUM_LOCKOUT`).
 *
 * `gated` may also name whom nobody lists: `@anyone`, `@signed-in`, an organization (`org:<kind>:<id>`), all of them
 * (`org:*`), and `@invite`, whoever redeems an invitation. Then no fact but a proposal's gives them more than they hold
 * (`widened`), in whatever way: a grant, a role, a group put into another, inheritance let through. Taking something away is
 * never the quorum's. While there is a quorum, only a proposal changes it.
 *
 * Making a device an approver is governance too. An ordinary fact (one that applies no proposal) is
 * refused (`AUTHORITY_QUORUM_REQUIRED`) if a device becomes an approver, or counts for another
 * account, unless it counts for the account the sign-in service attested for that very device (not
 * on a page that holds every account back: there the approval is a proposal's), or
 * the delegated cuts the fact relays made it one (the source's decision, which the gated `delegate`
 * consented to).
 *
 * Residual trust: the quorum counts accounts as the sign-in service attests them. A host attesting
 * a device for an approver account casts that account's vote (one person's devices still count
 * once). A page that trusts no host for its votes holds every account back (`approval_scope`), or
 * names a group of device keys as approvers.
 */
export interface QuorumConfig {
  /** Capabilities whose exercise needs a proposal, and subjects who get more only by one (`isGatedSubject`); sorted, distinct. */
  readonly gated: readonly string[]
  readonly threshold: number
  /** A subject, or `holders:<cap>`. */
  readonly approvers: string
}

/** A pending governance proposal (`propose`), by id. */
export interface ProposalRegister {
  readonly assertions: readonly AuthorityAssertion[]
  readonly nonce: string
  /** The proposing device, and the account it counts for (`account:<id>`, or `pk:<device>`). */
  readonly proposer: string
  readonly proposerKey: string
  readonly proposedAtMs: number
  readonly expiresAtMs: number
  /** Devices that endorsed it, the proposer first. Only those still eligible count. */
  readonly endorsers: readonly string[]
}

/** The largest quorum threshold, and the most assertions one proposal carries. */
const MAX_QUORUM_THRESHOLD = 64
const MAX_PROPOSAL_ASSERTIONS = 32
/** Pending proposals a log keeps at most, and one account at most (its oldest give way). */
const MAX_PROPOSALS = 64
export const MAX_PROPOSALS_PER_ACCOUNT = 8
/** How far ahead (authority time) a proposal may lapse. */
const MAX_PROPOSAL_TTL_MS = 30 * 24 * 60 * 60 * 1000

/** Assertions a device makes for itself, or that carry what a proposal cannot (lockboxes): never proposed. */
const NOT_PROPOSABLE: ReadonlySet<string> = new Set([
  'join', 'open_join', 'redeem', 'wrap_key', 'group_epoch', 'group_pseudonyms', 'circle',
  'propose', 'endorse', 'withdraw_proposal',
  'recovery_request', 'recovery_share', 'recover', 'display_name', 'seat_secret', 'refresh', 'signers_ask', 'signers_say',
])
/** Whether `a` may be part of a proposal. */
export function isProposable(a: AuthorityAssertion): boolean {
  return !NOT_PROPOSABLE.has(a.relation)
}

/** A proposal's id: the hash of the log, its nonce and its canonical assertions. */
export function proposalIdOf(logId: string, nonce: string, assertions: readonly AuthorityAssertion[]): string {
  return bytesToHex(sha256Sync(encodeKernelCbor(['chronolog/proposal/v1', logId, nonce, assertions.map(assertionToPart)])))
}

/** Whoever redeems an invitation, and every organization: words of `QuorumConfig.gated` alone, to which nothing is granted. */
const INVITED = '@invite', EVERY_ORG = 'org:*'
/** Whether a word of `gated` names people, and no capability. */
const isGatedSubject = (word: string): boolean => word === INVITED || word === EVERY_ORG || isUnboundedSubject(word)
const gatedCaps = (quorum: QuorumConfig): readonly string[] => quorum.gated.filter(word => !isGatedSubject(word))

/** A quorum in canonical form (what is gated sorted and distinct), or null when malformed. */
export function parseQuorum(raw: unknown): QuorumConfig | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const v = raw as Record<string, unknown>
  if (Object.keys(v).some(k => k !== 'threshold' && k !== 'approvers' && k !== 'gated')) return null
  if (!isInt(v.threshold) || v.threshold < 1 || v.threshold > MAX_QUORUM_THRESHOLD) return null
  const approvers = v.approvers
  if (typeof approvers !== 'string') return null
  if (approvers.startsWith('holders:') ? capabilityProblem(approvers.slice(8)) !== null : subjectKind(approvers) === null) return null
  const gated = sortedStrings(v.gated ?? ['govern'], x => isGatedSubject(x) || (x.length <= 64 && capabilityProblem(x) === null))
  if (gated === null || gated.length === 0) return null
  return { gated, threshold: v.threshold, approvers }
}

function canonicalQuorum(quorum: QuorumConfig): QuorumConfig {
  const parsed = parseQuorum(quorum)
  if (parsed === null) throw new Error('AUTHORITY_MALFORMED: invalid quorum')
  return parsed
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
 * guardian, after checking the request's match code with the person out of band, reseals its share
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
  /** Shares resealed to the requesting device, by guardian. */
  readonly shares: Readonly<Record<string, SealedRecoveryShare>>
}

const MAX_GUARDIANS = 16
/** The longest delay a guardian set may impose before shares are accepted. */
const MAX_RECOVERY_DELAY_MS = 30 * 24 * 60 * 60 * 1000
/**
 * Pending recovery requests a log keeps at most, one per requesting device. A full queue refuses new
 * requests; only a request holding no share past `RECOVERY_REQUEST_TTL_MS` after its ready time gives way.
 */
export const MAX_RECOVERY_REQUESTS = 32
/** How long after its delay has passed a request no guardian answered stays in the way of new ones. */
export const RECOVERY_REQUEST_TTL_MS = 7 * 24 * 60 * 60 * 1000
const WRAP_KEY_HEX = /^[0-9a-f]{2368}$/u
const SEALED_SHARE_KEY_HEX = /^[0-9a-f]{2176}$/u
const SEALED_SHARE_CIPHERTEXT_HEX = /^[0-9a-f]{96}$/u
const validRecoveryLabel = (v: unknown): v is string =>
  typeof v === 'string' && v.length >= 1 && v.length <= 64 && [...v].every(c => c.charCodeAt(0) >= 0x20 && c.charCodeAt(0) !== 0x7f)
const validSealedShare = (v: unknown): v is SealedRecoveryShare => {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false
  const r = v as Record<string, unknown>
  return Object.keys(r).length === 2 && typeof r.encapsulatedKeyHex === 'string' && SEALED_SHARE_KEY_HEX.test(r.encapsulatedKeyHex) &&
    typeof r.ciphertextHex === 'string' && SEALED_SHARE_CIPHERTEXT_HEX.test(r.ciphertextHex)
}

/** A guardian set in canonical form (ordered by share index), or null when malformed. */
function parseGuardians(raw: unknown): LogGuardiansConfig | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const v = raw as Record<string, unknown>
  const keys = ['threshold', 'keyringHex', 'keyringWrapKeyHex', 'delayMs', 'guardians']
  if (Object.keys(v).length !== keys.length || keys.some(k => !Object.hasOwn(v, k))) return null
  if (typeof v.keyringHex !== 'string' || !DEVICE_HEX.test(v.keyringHex)) return null
  if (typeof v.keyringWrapKeyHex !== 'string' || !WRAP_KEY_HEX.test(v.keyringWrapKeyHex)) return null
  if (!isInt(v.delayMs) || v.delayMs < 0 || v.delayMs > MAX_RECOVERY_DELAY_MS) return null
  if (!Array.isArray(v.guardians) || v.guardians.length === 0 || v.guardians.length > MAX_GUARDIANS) return null
  if (!isInt(v.threshold) || v.threshold < 1 || v.threshold > v.guardians.length) return null
  const guardians: LogGuardian[] = []
  for (const g of v.guardians as unknown[]) {
    if (g === null || typeof g !== 'object' || Array.isArray(g)) return null
    const r = g as Record<string, unknown>
    const fields = ['principalHex', 'wrapKeyHex', 'shareIndex', 'shareCommitment', 'sealedShare']
    if (fields.some(k => !Object.hasOwn(r, k)) || Object.keys(r).some(k => !fields.includes(k) && k !== 'label')) return null
    if (typeof r.principalHex !== 'string' || !DEVICE_HEX.test(r.principalHex) || r.principalHex === v.keyringHex) return null
    if (typeof r.wrapKeyHex !== 'string' || !WRAP_KEY_HEX.test(r.wrapKeyHex)) return null
    if (!isInt(r.shareIndex) || r.shareIndex < 1 || r.shareIndex > 255) return null
    if (typeof r.shareCommitment !== 'string' || !HEX32.test(r.shareCommitment) || !validSealedShare(r.sealedShare)) return null
    if (r.label !== undefined && !validRecoveryLabel(r.label)) return null
    guardians.push({
      principalHex: r.principalHex, wrapKeyHex: r.wrapKeyHex, shareIndex: r.shareIndex, shareCommitment: r.shareCommitment,
      sealedShare: { encapsulatedKeyHex: r.sealedShare.encapsulatedKeyHex, ciphertextHex: r.sealedShare.ciphertextHex },
      ...(r.label !== undefined ? { label: r.label } : {}),
    })
  }
  guardians.sort((a, b) => a.shareIndex - b.shareIndex)
  if (guardians.some((g, i) => i > 0 && g.shareIndex === guardians[i - 1]!.shareIndex)) return null
  if (new Set(guardians.map(g => g.principalHex)).size !== guardians.length) return null
  return { threshold: v.threshold, keyringHex: v.keyringHex, keyringWrapKeyHex: v.keyringWrapKeyHex, delayMs: v.delayMs, guardians }
}

function canonicalGuardians(guardians: LogGuardiansConfig): LogGuardiansConfig {
  const parsed = parseGuardians(guardians)
  if (parsed === null) throw new Error('AUTHORITY_MALFORMED: invalid guardians')
  return parsed
}

/**
 * Whether `signerHex` may decide derivations at authority time `timeMs`: it holds `decide` on the
 * page (as a member, or with the credential its fact carries when it has not joined, `visitorState`).
 */
export function canDecideDerivation(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  signerHex: string,
  opts?: { readonly fact?: Pick<SignedFact, 'author' | 'parts' | 'target'>; readonly timeMs?: number },
): boolean {
  const key = signerHex.toLowerCase()
  const device = deviceSubjectOf(key)
  const timeMs = opts?.timeMs ?? regs.timeMs
  let state = authorityStateOf(genesis, regs)
  let account: string | null = null
  if (opts?.fact !== undefined) {
    if (bytesToHex(opts.fact.author) !== key) return false
    if (opts.fact.target.kind !== 'log' || opts.fact.target.logId !== genesis.logId) return false
    if (state.accountOf(device) === undefined) account = guestCredential(genesis, key, credentialOf(opts.fact), timeMs)
  }
  if (!isJoined(regs, key)) state = visitorState(regs, state, device, account, timeMs)
  else if (account !== null) {
    // A member acts for the account it says it signed in as only where that needs no approval
    const signedIn = guestState(state, device, account)
    if (!joinWaits(regs, signedIn, device, timeMs)) state = signedIn
  }
  return canOn(state, device, 'decide', PAGE, timeMs)
}

/** A guest's limits with the defaults filled in. */
export function guestLimitsOf(limits: GuestLimits | null | undefined): Required<GuestLimits> {
  return { ...DEFAULT_GUEST_LIMITS, ...(limits ?? {}) }
}

/** Guest limits in canonical form (known fields, in range, sorted), or null when malformed. */
export function parseGuestLimits(raw: unknown): GuestLimits | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const out: Record<string, number> = {}
  for (const [k, value] of Object.entries(raw as Record<string, unknown>)) {
    if (!(Object.hasOwn(DEFAULT_GUEST_LIMITS, k)) || !isInt(value) || value < 0) return null
    if (k === 'windowMs' && (value < 1_000 || value > 86_400_000)) return null
    if (k === 'maxFactBytes' && value > 4 * 1024 * 1024) return null
    out[k] = value
  }
  // A new key is judged by its facts of the last `2 * newKeyMs`: at most ten windows, so a checkpoint carries few
  if ((out.newKeyMs ?? DEFAULT_GUEST_LIMITS.newKeyMs) > 10 * (out.windowMs ?? DEFAULT_GUEST_LIMITS.windowMs)) return null
  return Object.fromEntries(Object.entries(out).sort(([a], [b]) => (a < b ? -1 : 1)))
}

/** A ban names a device key (hex) or an account (`account:<id>`). */
function validBanSubject(v: unknown): v is string {
  return typeof v === 'string' && (/^[0-9a-f]{64,3904}$/u.test(v) || /^account:[^\s\0]{1,256}$/u.test(v))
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
/** Pending requests one account keeps at most (its oldest give way): one person signing in on several devices. */
export const MAX_JOIN_REQUESTS_PER_ACCOUNT = 8

const requesterOf = (r: JoinRequest): string =>
  r.accountId !== undefined ? `account:${r.accountId}` : r.inviteId !== undefined ? `invite:${r.inviteId}` : 'open'

/** Queue `device`'s join request (replacing an earlier one), within the per-account and per-log bounds. */
/** By date, and by key where dates are equal: every device has them in this order, also one that read them back from its store. */
export const oldestFirst = <T>(of: ReadonlyMap<string, T>, at: (value: T) => number): [string, T][] =>
  [...of].sort(([a, x], [b, y]) => at(x) - at(y) || (a < b ? -1 : a > b ? 1 : 0))

/** With `key` at the end: what has just come in does not give way to others of the same millisecond. */
const latest = <T>(key: string, rows: readonly [string, T][]): [string, T][] => [...rows.filter(([k]) => k !== key), ...rows.filter(([k]) => k === key)]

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

function assertionToPart(a: AuthorityAssertion): FactPart {
  switch (a.relation) {
    case 'admit':
      // [key, account | null, keyring scope | null] (one naming both encodes as given, and does not decode)
      return { kind: 'assertion', relation: 'admit', tuple: [a.principalHex, a.accountId ?? null, a.keyringScope ?? null] }
    case 'revoke_device':
      return { kind: 'assertion', relation: 'revoke_device', tuple: [a.principalHex] }
    case 'revoke_keyring':
      return { kind: 'assertion', relation: 'revoke_keyring', tuple: [a.principalHex, [...new Set(a.keeps)].sort().join(',')] }
    case 'grant':
      return { kind: 'assertion', relation: 'grant', tuple: [a.subject, a.role, a.target, ...(a.untilMs !== undefined ? [a.untilMs] : [])] }
    case 'revoke_grant':
      return { kind: 'assertion', relation: 'revoke_grant', tuple: [a.subject, a.role, a.target] }
    case 'role':
      return { kind: 'assertion', relation: 'role', tuple: [a.name, a.label, a.caps === null ? null : [...a.caps].sort().join(',')] }
    case 'capability':
      return {
        kind: 'assertion',
        relation: 'capability',
        tuple: [a.name, a.label, a.description ?? '', [...new Set(a.defaultRoles ?? [])].sort().join(',')],
      }
    case 'group_member':
      return {
        kind: 'assertion',
        relation: 'group_member',
        tuple: [a.group, a.member, a.remove === true ? 'remove' : 'add', ...(a.untilMs !== undefined && a.remove !== true ? [a.untilMs] : [])],
      }
    case 'target_policy':
      return { kind: 'assertion', relation: 'target_policy', tuple: [a.target, a.inherit ? 1 : 0] }
    case 'join':
      return {
        kind: 'assertion',
        relation: 'join',
        tuple: [a.accountId, a.issuerHex, a.issuedAtMs, a.expiresAtMs, a.signatureHex, (a.groups ?? []).join(','), a.inviteId ?? null],
      }
    case 'open_join':
      return { kind: 'assertion', relation: 'open_join', tuple: [] }
    case 'history_retention': {
      const r = a.retention === null ? null : parseHistoryRetention(a.retention)
      if (a.retention !== null && r === null) throw new Error('AUTHORITY_MALFORMED: invalid history_retention')
      return { kind: 'assertion', relation: 'history_retention', tuple: [r === null ? '' : bytesToHex(encodeKernelCbor(r))] }
    }
    case 'guest_limits': {
      const limits = a.limits === null ? null : parseGuestLimits(a.limits)
      if (a.limits !== null && limits === null) throw new Error('AUTHORITY_MALFORMED: invalid guest_limits')
      return { kind: 'assertion', relation: 'guest_limits', tuple: [limits === null ? '' : bytesToHex(encodeKernelCbor(limits))] }
    }
    case 'ban':
      return { kind: 'assertion', relation: 'ban', tuple: [a.subject, a.banned ? 1 : 0] }
    case 'withdraw':
    case 'hide':
      return { kind: 'assertion', relation: a.relation, tuple: [a.domain, [...new Set(a.factIds)].sort().join(','), ...(a.relation === 'hide' ? [a.height] : [])] }
    case 'invite':
      return { kind: 'assertion', relation: 'invite', tuple: [a.publicKeyHex, a.role, a.maxUses, a.expiresAtMs, ...(a.accountDigest !== undefined ? [a.accountDigest] : [])] }
    case 'revoke_invite':
      return { kind: 'assertion', relation: 'revoke_invite', tuple: [a.inviteId] }
    case 'redeem':
      return { kind: 'assertion', relation: 'redeem', tuple: [a.inviteId, a.signatureHex] }
    case 'group_epoch':
      return { kind: 'assertion', relation: 'group_epoch', tuple: [a.group, a.epoch, a.keyCommitment, a.pseudonyms.join(',')] }
    case 'circle':
      return { kind: 'assertion', relation: 'circle', tuple: circleTuple(a) }
    case 'group_pseudonyms':
      return { kind: 'assertion', relation: 'group_pseudonyms', tuple: [a.group, a.epoch, a.pseudonyms.join(',')] }
    case 'import':
      return {
        kind: 'assertion',
        relation: 'import',
        tuple: [
          a.alias,
          a.sourceLogId,
          a.viewName,
          a.sourceGenesis === undefined ? '' : bytesToHex(genesisBytes(a.sourceGenesis)),
          bytesToHex(encodeKernelCbor(a.cut)),
          ...(a.grants !== undefined || a.proofs !== undefined
            ? [a.grants === undefined ? '' : bytesToHex(encodeKernelCbor(changesToCbor(canonicalChanges(a.grants))))]
            : []),
          ...(a.proofs !== undefined ? [bytesToHex(encodeKernelCbor(encodeImportProofBundleCbor(a.proofs)))] : []),
        ],
      }
    case 'track':
      return {
        kind: 'assertion',
        relation: 'track',
        tuple: [a.id, a.rule === null ? '' : bytesToHex(encodeKernelCbor(canonicalTrackRule(a.rule)))],
      }
    case 'track_activate':
      return {
        kind: 'assertion',
        relation: 'track_activate',
        tuple: [a.trackId, a.key, a.seq, ...(a.finality ? [bytesToHex(encodeKernelCbor(a.finality))] : [])],
      }
    case 'delegate':
      return { kind: 'assertion', relation: 'delegate', tuple: [a.alias, a.delegation === null ? '' : bytesToHex(encodeKernelCbor(canonicalDelegation(a.delegation)))] }
    case 'bind':
      return {
        kind: 'assertion',
        relation: 'bind',
        tuple: [a.topics, a.domain, a.module, a.exportName, bytesToHex(encodeKernelCbor({ imports: a.imports, builtins: a.builtins, initialState: a.initialState ?? null,
          interpreter: a.interpreter ?? DEFAULT_INTERPRETER, ...(a.config === undefined || a.config === null ? {} : { config: a.config }) }))],
      }
    case 'rebind':
      return {
        kind: 'assertion',
        relation: 'rebind',
        tuple: [a.topics, a.module, a.exportName, a.from.programHash, a.from.revision, bytesToHex(encodeKernelCbor({ imports: a.imports, builtins: a.builtins,
          interpreter: a.interpreter ?? DEFAULT_INTERPRETER,
          ...(a.config === undefined || a.config === null ? {} : { config: a.config }), ...(a.initialState === undefined ? {} : { initialState: a.initialState }) }))],
      }
    case 'seal':
      return { kind: 'assertion', relation: 'seal', tuple: [a.action, a.resource] }
    case 'wrap_key':
      return { kind: 'assertion', relation: 'wrap_key', tuple: [a.wrapKeyHex] }
    case 'member_wrap_key':
      return { kind: 'assertion', relation: 'member_wrap_key', tuple: [a.principalHex, a.wrapKeyHex] }
    case 'release':
      return { kind: 'assertion', relation: 'release', tuple: [a.branch, a.treeRoot, a.entry, bytesToHex(encodeKernelCbor(sortedFiles(a.files)))] }
    case 'unrelease':
      return { kind: 'assertion', relation: 'unrelease', tuple: [a.branch] }
    case 'route':
      return { kind: 'assertion', relation: 'route', tuple: [a.key, a.branch] }
    case 'admission_mode':
      return { kind: 'assertion', relation: 'admission_mode', tuple: [a.mode] }
    case 'approval_scope':
      return { kind: 'assertion', relation: 'approval_scope', tuple: [a.scope] }
    case 'decline_join':
      return { kind: 'assertion', relation: 'decline_join', tuple: [a.principalHex] }
    case 'approve_join':
      return { kind: 'assertion', relation: 'approve_join', tuple: [a.principalHex, ...(a.role !== undefined ? [a.role] : [])] }
    case 'default_role':
      return { kind: 'assertion', relation: 'default_role', tuple: [a.role ?? ''] }
    case 'branch_policy':
      return { kind: 'assertion', relation: 'branch_policy', tuple: [a.branch, a.policy === null ? '' : bytesToHex(encodeKernelCbor(canonicalBranchPolicy(a.policy)))] }
    case 'quorum':
      return { kind: 'assertion', relation: 'quorum', tuple: [a.quorum === null ? '' : bytesToHex(encodeKernelCbor(canonicalQuorum(a.quorum)))] }
    case 'propose':
      return { kind: 'assertion', relation: 'propose', tuple: [a.nonce, a.expiresAtMs, bytesToHex(encodeKernelCbor(a.assertions.map(assertionToPart)))] }
    case 'endorse':
      return { kind: 'assertion', relation: 'endorse', tuple: [a.proposalId] }
    case 'withdraw_proposal':
      return { kind: 'assertion', relation: 'withdraw_proposal', tuple: [a.proposalId] }
    case 'guardians':
      return { kind: 'assertion', relation: 'guardians', tuple: [a.guardians === null ? '' : bytesToHex(encodeKernelCbor(canonicalGuardians(a.guardians)))] }
    case 'recovery_request': {
      const t = a.attestation
      return {
        kind: 'assertion',
        relation: 'recovery_request',
        tuple: [a.wrapKeyHex, a.label ?? '', ...(t !== undefined ? [t.issuerHex, t.issuedAtMs, t.expiresAtMs, t.signatureHex, (t.groups ?? []).join(',')] : [])],
      }
    }
    case 'recovery_share':
      return { kind: 'assertion', relation: 'recovery_share', tuple: [a.principalHex, a.sealedShare.encapsulatedKeyHex, a.sealedShare.ciphertextHex] }
    case 'cancel_recovery':
      return { kind: 'assertion', relation: 'cancel_recovery', tuple: [a.principalHex] }
    case 'recover':
      return { kind: 'assertion', relation: 'recover', tuple: [a.principalHex] }
    case 'remove_person':
      return { kind: 'assertion', relation: 'remove_person', tuple: [a.accountId] }
    case 'audience':
      return { kind: 'assertion', relation: 'audience', tuple: a.question === null ? [a.name] : [a.name, a.question.target, ...a.question.caps] }
    case 'refresh':
      return { kind: 'assertion', relation: 'refresh', tuple: [...a.people] }
    case 'signers_ask':
      return { kind: 'assertion', relation: 'signers_ask', tuple: [a.step.number, a.step.hash, bytesToHex(encodeKernelCbor(a.changes))] }
    case 'signers_say':
      return { kind: 'assertion', relation: 'signers_say', tuple: [a.ask, a.step.number, a.step.hash, bytesToHex(encodeKernelCbor(a.word))] }
    case 'seat_secret':
      return { kind: 'assertion', relation: 'seat_secret', tuple: [a.changingHex, a.lastingHex ?? ''] }
    case 'new_seat':
      return { kind: 'assertion', relation: 'new_seat', tuple: [a.person] }
    case 'display_name':
      return { kind: 'assertion', relation: 'display_name', tuple: [a.displayName ?? ''] }
    case 'domain_finality':
      return { kind: 'assertion', relation: 'domain_finality', tuple: [a.domain, bytesToHex(encodeKernelCbor(a.verifier))] }
    case 'domain_privacy':
      return { kind: 'assertion', relation: 'domain_privacy', tuple: [a.domain, bytesToHex(encodeKernelCbor(a.privacy))] }
    case 'domain_uses':
      return { kind: 'assertion', relation: 'domain_uses', tuple: [a.domain, ...a.uses] }
    case 'registry_entry':
      return { kind: 'assertion', relation: 'registry_entry', tuple: [a.registry, a.name, a.ref, a.profile, ...(a.body !== undefined ? [a.body] : [])] }
    case 'authority_rules': {
      const hooks = a.hooks === undefined ? undefined : {
        ...(a.hooks.authorize !== undefined ? { authorize: [a.hooks.authorize.ref, a.hooks.authorize.wasm] } : {}),
        ...(a.hooks.post !== undefined ? { post: [a.hooks.post.ref, a.hooks.post.wasm] } : {}),
      }
      const rest = { ...(a.source !== undefined ? { source: a.source } : {}), ...(hooks !== undefined ? { hooks } : {}) }
      return { kind: 'assertion', relation: 'authority_rules', tuple: [a.rules, ...(Object.keys(rest).length > 0 ? [bytesToHex(encodeKernelCbor(rest))] : [])] }
    }
    default:
      // A relation this build does not write (a removed one, say `group_policy`, or a misspelt one from
      // an untyped caller): refused here, by name, before any fact is signed or reaches the codec
      throw new TypeError(`AUTHORITY_RELATION_UNKNOWN:${String((a as { readonly relation?: unknown }).relation)}`)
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

const BRANCH = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/u
/** A release path: relative, no `.`/`..` segments, no backslash or control characters, at most 512 long. */
const RELEASE_PATH = {
  test(path: string): boolean {
    if (path.length < 1 || path.length > 512 || path.startsWith('/') || path.includes('\\')) return false
    for (let i = 0; i < path.length; i++) if (path.charCodeAt(i) < 0x20) return false
    return path.split('/').every(seg => seg !== '.' && seg !== '..' && seg !== '')
  },
}
const ROUTE_KEY = /^(?:default|(?:account|pk|invite|link):[^\s]{1,4096})$/u
const MEDIA_TYPE = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+(?:;[ -~]{0,200})?$/iu
/** At most this many files in one release. */
const MAX_RELEASE_FILES = 10_000

function sortedFiles(files: Readonly<Record<string, ReleaseFile>>): Record<string, ReleaseFile> {
  const out: Record<string, ReleaseFile> = {}
  for (const path of Object.keys(files).sort()) {
    const f = files[path]!
    setOwn(out, path, { hash: f.hash, size: f.size, type: f.type })
  }
  return out
}

function validRelease(branch: unknown, treeRoot: unknown, entry: unknown, files: unknown): files is Record<string, ReleaseFile> {
  if (typeof branch !== 'string' || !BRANCH.test(branch)) return false
  if (typeof treeRoot !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(treeRoot)) return false
  if (typeof entry !== 'string' || !RELEASE_PATH.test(entry)) return false
  if (files === null || typeof files !== 'object' || Array.isArray(files)) return false
  const paths = Object.keys(files)
  if (paths.length === 0 || paths.length > MAX_RELEASE_FILES || !Object.hasOwn(files, entry)) return false
  for (const path of paths) {
    const f = (files as Record<string, unknown>)[path] as { hash?: unknown; size?: unknown; type?: unknown } | null
    if (!RELEASE_PATH.test(path) || f === null || typeof f !== 'object') return false
    if (Object.keys(f).sort().join() !== 'hash,size,type') return false
    if (typeof f.hash !== 'string' || !HEX32.test(f.hash)) return false
    if (typeof f.size !== 'number' || !Number.isSafeInteger(f.size) || f.size < 0) return false
    if (typeof f.type !== 'string' || !MEDIA_TYPE.test(f.type)) return false
  }
  return true
}

const isStr = (v: unknown): v is string => typeof v === 'string' && v.length > 0
const splitPseudonyms = (v: string): string[] => (v === '' ? [] : v.split(','))
const HEX32 = /^[0-9a-f]{64}$/u
/** Capabilities one audience asks for together, and seats one `refresh` writes anew. */
const MAX_AUDIENCE_CAPS = 8
export const MAX_REFRESH = 256
/** Pseudonym hash lists are sorted, distinct sha256 hex, so their order says nothing about members. */
const validPseudonyms = (list: readonly string[]): boolean =>
  list.every((h, i) => HEX32.test(h) && (i === 0 || list[i - 1]! < h))
const isInt = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v)
/** The kernel CBOR a hex tuple element carries, or undefined when it does not decode. */
const decodedHex = (hex: string): unknown => {
  try {
    return decodeKernelCbor(hexToBytes(hex))
  } catch {
    return undefined
  }
}
const isRoleName = (v: unknown): v is string => typeof v === 'string' && ROLE_NAME_RE.test(v)
/** A keyring's scope: what it is kept for (`recovery`, `invite:<id>`), up to 128 characters. */
const KEYRING_SCOPE_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/u
export const isKeyringScope = (v: unknown): v is string => typeof v === 'string' && KEYRING_SCOPE_RE.test(v)

/** Decode one fact part into an authority assertion, or null when it is not one. */
export function partToAssertion(part: FactPart): AuthorityAssertion | null {
  if (part.kind !== 'assertion') return null
  const t = part.tuple
  switch (part.relation) {
    case 'admit':
      // An account or a keyring scope, never both
      if (t.length !== 3 || !isStr(t[0]) || !(t[1] === null || isStr(t[1])) || !(t[2] === null || isKeyringScope(t[2])) || (t[1] !== null && t[2] !== null)) return null
      return { relation: 'admit', principalHex: t[0], ...(isStr(t[1]) ? { accountId: t[1] } : {}), ...(isKeyringScope(t[2]) ? { keyringScope: t[2] } : {}) }
    case 'revoke_device':
      if (t.length !== 1 || !isStr(t[0])) return null
      return { relation: 'revoke_device', principalHex: t[0] }
    case 'revoke_keyring': {
      if (t.length !== 2 || !isStr(t[0]) || typeof t[1] !== 'string') return null
      const keeps = t[1] === '' ? [] : t[1].split(',')
      if (keeps.length > MAX_KEYRING_KEEPS || !keeps.every((k, i) => HEX32.test(k) && (i === 0 || keeps[i - 1]! < k))) return null
      return { relation: 'revoke_keyring', principalHex: t[0], keeps }
    }
    case 'grant':
      if ((t.length !== 3 && t.length !== 4) || subjectKind(t[0]) === null || !isRoleName(t[1]) || targetKind(t[2]) === null) return null
      if (t.length === 4 && (!isInt(t[3]) || t[3] < 0)) return null
      return { relation: 'grant', subject: t[0] as string, role: t[1], target: t[2] as string, ...(t.length === 4 ? { untilMs: t[3] as number } : {}) }
    case 'revoke_grant':
      if (t.length !== 3 || subjectKind(t[0]) === null || !isRoleName(t[1]) || targetKind(t[2]) === null) return null
      return { relation: 'revoke_grant', subject: t[0] as string, role: t[1], target: t[2] as string }
    case 'role': {
      if (t.length !== 3 || !isRoleName(t[0]) || typeof t[1] !== 'string' || !(t[2] === null || typeof t[2] === 'string')) return null
      if (t[2] === null) return { relation: 'role', name: t[0], label: t[1], caps: null }
      const role = { name: t[0], label: t[1], caps: t[2] === '' ? [] : t[2].split(',') }
      return roleProblem(role) === null ? { relation: 'role', ...role } : null
    }
    case 'capability': {
      if (t.length !== 4 || typeof t[0] !== 'string' || isRuntimeCapability(t[0]) || capabilityProblem(t[0]) !== null) return null
      if (typeof t[1] !== 'string' || t[1].length === 0 || t[1].length > 64 || typeof t[2] !== 'string' || t[2].length > 512 || typeof t[3] !== 'string') return null
      const defaultRoles = t[3] === '' ? [] : t[3].split(',')
      if (!defaultRoles.every((r, i) => isRoleName(r) && (i === 0 || defaultRoles[i - 1]! < r))) return null
      return { relation: 'capability', name: t[0], label: t[1], ...(t[2] !== '' ? { description: t[2] } : {}), ...(defaultRoles.length > 0 ? { defaultRoles } : {}) }
    }
    case 'group_member': {
      if ((t.length !== 3 && t.length !== 4) || subjectKind(t[0]) !== 'group' || (t[2] !== 'add' && t[2] !== 'remove')) return null
      const kind = subjectKind(t[1])
      if (kind === null || kind === 'anyone' || kind === 'signed-in' || kind === 'pseudonym' || t[1] === t[0]) return null
      if (t.length === 4 && (t[2] !== 'add' || !isInt(t[3]) || t[3] < 0)) return null
      return { relation: 'group_member', group: t[0] as string, member: t[1] as string, ...(t[2] === 'remove' ? { remove: true } : {}), ...(t.length === 4 ? { untilMs: t[3] as number } : {}) }
    }
    case 'target_policy': {
      const kind = targetKind(t[0])
      if (t.length !== 2 || kind === null || kind === 'page' || (t[1] !== 0 && t[1] !== 1)) return null
      return { relation: 'target_policy', target: t[0] as string, inherit: t[1] === 1 }
    }
    case 'join': {
      if (t.length !== 7 || !isStr(t[0]) || !isStr(t[1]) || !isInt(t[2]) || !isInt(t[3]) || !isStr(t[4]) || typeof t[5] !== 'string') return null
      if (t[6] !== null && !(typeof t[6] === 'string' && /^[0-9a-f]{64}$/u.test(t[6]))) return null
      const groups = t[5] === '' ? [] : t[5].split(',')
      if (!validOrgGroups(groups)) return null
      return {
        relation: 'join',
        accountId: t[0],
        issuerHex: t[1],
        issuedAtMs: t[2],
        expiresAtMs: t[3],
        signatureHex: t[4],
        ...(groups.length > 0 ? { groups } : {}),
        ...(t[6] !== null ? { inviteId: t[6] } : {}),
      }
    }
    case 'open_join':
      if (t.length !== 0) return null
      return { relation: 'open_join' }
    case 'history_retention': {
      if (t.length !== 1 || typeof t[0] !== 'string') return null
      if (t[0] === '') return { relation: 'history_retention', retention: null }
      let retention: HistoryRetention | null
      try { retention = parseHistoryRetention(decodeKernelCbor(hexToBytes(t[0]))) } catch { return null }
      return retention === null ? null : { relation: 'history_retention', retention }
    }
    case 'guest_limits': {
      if (t.length !== 1 || typeof t[0] !== 'string') return null
      if (t[0] === '') return { relation: 'guest_limits', limits: null }
      let limits: GuestLimits | null
      try { limits = parseGuestLimits(decodeKernelCbor(hexToBytes(t[0]))) } catch { return null }
      return limits === null ? null : { relation: 'guest_limits', limits }
    }
    case 'ban':
      if (t.length !== 2 || !validBanSubject(t[0]) || (t[1] !== 0 && t[1] !== 1)) return null
      return { relation: 'ban', subject: t[0], banned: t[1] === 1 }
    case 'withdraw':
    case 'hide': {
      const hide = part.relation === 'hide'
      if (t.length !== (hide ? 3 : 2) || !isStr(t[0]) || !isStr(t[1])) return null
      const ids = t[1].split(',')
      if (ids.length > MAX_WITHDRAW_FACTS || !ids.every((id, i) => HEX32.test(id) && (i === 0 || ids[i - 1]! < id))) return null
      if (!hide) return { relation: 'withdraw', domain: t[0], factIds: ids }
      return isInt(t[2]) && t[2] >= 0 ? { relation: 'hide', domain: t[0], height: t[2], factIds: ids } : null
    }
    case 'group_epoch':
      if (t.length !== 4 || !isStr(t[0]) || !isInt(t[1]) || t[1] < 1 || !isStr(t[2]) || typeof t[3] !== 'string') return null
      return { relation: 'group_epoch', group: t[0], epoch: t[1], keyCommitment: t[2], pseudonyms: splitPseudonyms(t[3]) }
    case 'circle':
      return circleOfTuple(t)
    case 'group_pseudonyms':
      if (t.length !== 3 || !isStr(t[0]) || !isInt(t[1]) || !isStr(t[2])) return null
      return { relation: 'group_pseudonyms', group: t[0], epoch: t[1], pseudonyms: splitPseudonyms(t[2]) }
    case 'import':
      if ((t.length < 5 || t.length > 7) || !isStr(t[0]) || !isStr(t[1]) || !isStr(t[2]) || typeof t[3] !== 'string' || !isStr(t[4])) return null
      if (t.length >= 6 && typeof t[5] !== 'string') return null
      if (t.length === 7 && typeof t[6] !== 'string') return null
      try {
        const cut = decodeKernelCbor(hexToBytes(t[4])) as ExportedViewCut
        const sourceGenesis = t[3] === '' ? undefined : readGenesis(hexToBytes(t[3]))
        const grants = t.length >= 6 && t[5] !== '' ? changesFromCbor(decodeKernelCbor(hexToBytes(t[5] as string))) : undefined
        if (grants === null) return null
        const proofs = t.length === 7 && t[6] !== '' ? decodeImportProofBundleCbor(decodeKernelCbor(hexToBytes(t[6] as string))) : undefined
        if (proofs === null) return null
        return {
          relation: 'import',
          alias: t[0],
          sourceLogId: t[1],
          viewName: t[2],
          ...(sourceGenesis !== undefined ? { sourceGenesis } : {}),
          cut,
          ...(grants !== undefined ? { grants } : {}),
          ...(proofs !== undefined ? { proofs } : {}),
        }
      } catch {
        return null
      }
    case 'track': {
      if (t.length !== 2 || !validTrackId(t[0]) || typeof t[1] !== 'string') return null
      if (t[1] === '') return { relation: 'track', id: t[0], rule: null }
      let rule: TrackRule | null
      try { rule = parseTrackRule(decodeKernelCbor(hexToBytes(t[1]))) } catch { return null }
      return rule === null ? null : { relation: 'track', id: t[0], rule }
    }
    case 'track_activate': {
      if ((t.length !== 3 && t.length !== 4) || !validTrackId(t[0]) || !isStr(t[1]) || !isInt(t[2]) || t[2] < 1) return null
      try {
        const finality = typeof t[3] === 'string' ? decodeKernelCbor(hexToBytes(t[3])) as ReleaseEvidence : undefined
        return { relation: 'track_activate', trackId: t[0], key: t[1], seq: t[2], ...(finality ? { finality } : {}) }
      } catch { return null }
    }
    case 'delegate': {
      if (t.length !== 2 || !isStr(t[0]) || typeof t[1] !== 'string') return null
      if (t[1] === '') return { relation: 'delegate', alias: t[0], delegation: null }
      let delegation: DelegationRegister | null
      try { delegation = parseDelegation(decodeKernelCbor(hexToBytes(t[1]))) } catch { return null }
      return delegation === null ? null : { relation: 'delegate', alias: t[0], delegation }
    }
    case 'bind': {
      if (t.length !== 5 || !isBindTopics(t[0]) || !isStr(t[1]) || !isStr(t[2]) || !MODULE_REF.test(t[2]) || !isStr(t[3]) || !isStr(t[4])) return null
      try {
        const rest = decodeKernelCbor(hexToBytes(t[4])) as { imports?: unknown; builtins?: unknown; initialState?: unknown; config?: unknown; interpreter?: unknown }
        if (!isStringRecord(rest.imports) || !isStringRecord(rest.builtins)) return null
        if (rest.config !== undefined && (rest.config === null || !isBindConfig(rest.config))) return null
        if (typeof rest.interpreter !== 'string' || !REGISTRY_NAME.test(rest.interpreter)) return null
        return {
          relation: 'bind',
          topics: t[0],
          domain: t[1],
          module: t[2],
          exportName: t[3],
          imports: rest.imports,
          builtins: rest.builtins,
          initialState: rest.initialState ?? null,
          ...(rest.config !== undefined ? { config: rest.config } : {}),
          interpreter: rest.interpreter,
        }
      } catch {
        return null
      }
    }
    case 'rebind': {
      if (t.length !== 6 || !isBindTopics(t[0]) || !isStr(t[1]) || !MODULE_REF.test(t[1]) || !isStr(t[2]) || typeof t[3] !== 'string' || !HEX32.test(t[3])
        || !isInt(t[4]) || t[4] < 0 || !isStr(t[5])) return null
      try {
        const rest = decodeKernelCbor(hexToBytes(t[5])) as { imports?: unknown; builtins?: unknown; config?: unknown; initialState?: unknown; interpreter?: unknown }
        if (!isStringRecord(rest.imports) || !isStringRecord(rest.builtins)) return null
        if (rest.config !== undefined && (rest.config === null || !isBindConfig(rest.config))) return null
        if (typeof rest.interpreter !== 'string' || !REGISTRY_NAME.test(rest.interpreter)) return null
        return {
          relation: 'rebind',
          ...(Object.hasOwn(rest, 'initialState') ? { initialState: rest.initialState } : {}),
          topics: t[0],
          module: t[1],
          exportName: t[2],
          imports: rest.imports,
          builtins: rest.builtins,
          ...(rest.config !== undefined ? { config: rest.config } : {}),
          interpreter: rest.interpreter,
          from: { programHash: t[3], revision: t[4] },
        }
      } catch {
        return null
      }
    }
    case 'invite':
      if ((t.length !== 4 && t.length !== 5) || typeof t[0] !== 'string' || !/^[0-9a-f]{3904}$/u.test(t[0]) || !isRoleName(t[1])
        || !isInt(t[2]) || t[2] < 1 || !isInt(t[3]) || (t.length === 5 && (typeof t[4] !== 'string' || !HEX32.test(t[4])))) return null
      return { relation: 'invite', publicKeyHex: t[0], role: t[1], maxUses: t[2], expiresAtMs: t[3], ...(t.length === 5 ? { accountDigest: t[4] as string } : {}) }
    case 'revoke_invite':
      if (t.length !== 1 || typeof t[0] !== 'string' || !HEX32.test(t[0])) return null
      return { relation: 'revoke_invite', inviteId: t[0] }
    case 'redeem':
      if (t.length !== 2 || typeof t[0] !== 'string' || !HEX32.test(t[0]) || !isStr(t[1])) return null
      return { relation: 'redeem', inviteId: t[0], signatureHex: t[1] }
    case 'wrap_key':
      // An ML-KEM-768 public key is 1184 bytes
      if (t.length !== 1 || typeof t[0] !== 'string' || !/^[0-9a-f]{2368}$/u.test(t[0])) return null
      return { relation: 'wrap_key', wrapKeyHex: t[0] }
    case 'member_wrap_key':
      if (t.length !== 2 || !isStr(t[0]) || typeof t[1] !== 'string' || !/^[0-9a-f]{2368}$/u.test(t[1])) return null
      return { relation: 'member_wrap_key', principalHex: t[0], wrapKeyHex: t[1] }
    case 'seal':
      if (t.length !== 2 || !isStr(t[0]) || !isStr(t[1]) || !validSeal(t[0], t[1])) return null
      return { relation: 'seal', action: t[0] as SealableAction, resource: t[1] }
    case 'release': {
      if (t.length !== 4 || typeof t[3] !== 'string' || !/^(?:[0-9a-f]{2})+$/u.test(t[3])) return null
      let files: unknown
      try {
        files = decodeKernelCbor(hexToBytes(t[3]))
      } catch {
        return null
      }
      if (!validRelease(t[0], t[1], t[2], files)) return null
      return { relation: 'release', branch: t[0] as string, treeRoot: t[1] as string, entry: t[2] as string, files }
    }
    case 'unrelease':
      if (t.length !== 1 || typeof t[0] !== 'string' || !BRANCH.test(t[0])) return null
      return { relation: 'unrelease', branch: t[0] }
    case 'route':
      if (t.length !== 2 || typeof t[0] !== 'string' || !ROUTE_KEY.test(t[0])) return null
      if (!(t[1] === null || (typeof t[1] === 'string' && BRANCH.test(t[1])))) return null
      return { relation: 'route', key: t[0], branch: t[1] }
    case 'admission_mode':
      if (t.length !== 1 || (t[0] !== 'attested' && t[0] !== 'approval')) return null
      return { relation: 'admission_mode', mode: t[0] }
    case 'approval_scope':
      if (t.length !== 1 || (t[0] !== 'unnamed' && t[0] !== 'every')) return null
      return { relation: 'approval_scope', scope: t[0] }
    case 'decline_join':
      if (t.length !== 1 || !isStr(t[0])) return null
      return { relation: 'decline_join', principalHex: t[0] }
    case 'approve_join':
      if ((t.length !== 1 && t.length !== 2) || !isStr(t[0]) || (t.length === 2 && !isRoleName(t[1]))) return null
      return { relation: 'approve_join', principalHex: t[0], ...(t.length === 2 ? { role: t[1] as string } : {}) }
    case 'default_role':
      if (t.length !== 1 || !(t[0] === '' || isRoleName(t[0]))) return null
      return { relation: 'default_role', role: t[0] === '' ? null : t[0] }
    case 'branch_policy': {
      if (t.length !== 2 || typeof t[0] !== 'string' || !BRANCH.test(t[0]) || typeof t[1] !== 'string') return null
      if (t[1] === '') return { relation: 'branch_policy', branch: t[0], policy: null }
      let policy: BranchPolicy | null
      try { policy = parseBranchPolicy(decodeKernelCbor(hexToBytes(t[1]))) } catch { return null }
      return policy === null ? null : { relation: 'branch_policy', branch: t[0], policy }
    }
    case 'quorum': {
      if (t.length !== 1 || typeof t[0] !== 'string') return null
      if (t[0] === '') return { relation: 'quorum', quorum: null }
      let quorum: QuorumConfig | null
      try { quorum = parseQuorum(decodeKernelCbor(hexToBytes(t[0]))) } catch { return null }
      return quorum === null ? null : { relation: 'quorum', quorum }
    }
    case 'propose': {
      if (t.length !== 3 || typeof t[0] !== 'string' || !/^[0-9a-f]{32}$/u.test(t[0]) || !isInt(t[1]) || typeof t[2] !== 'string') return null
      let parts: unknown
      try { parts = decodeKernelCbor(hexToBytes(t[2])) } catch { return null }
      if (!Array.isArray(parts) || parts.length === 0 || parts.length > MAX_PROPOSAL_ASSERTIONS) return null
      const assertions: AuthorityAssertion[] = []
      for (const p of parts as unknown[]) {
        if (p === null || typeof p !== 'object' || (p as { kind?: unknown }).kind !== 'assertion') return null
        const { relation, tuple } = p as { relation?: unknown; tuple?: unknown }
        if (typeof relation !== 'string' || !Array.isArray(tuple)) return null
        const a = partToAssertion({ kind: 'assertion', relation, tuple })
        if (a === null || !isProposable(a)) return null
        assertions.push(a)
      }
      return { relation: 'propose', nonce: t[0], expiresAtMs: t[1], assertions }
    }
    case 'endorse':
    case 'withdraw_proposal':
      if (t.length !== 1 || typeof t[0] !== 'string' || !HEX32.test(t[0])) return null
      return { relation: part.relation, proposalId: t[0] }
    case 'guardians': {
      if (t.length !== 1 || typeof t[0] !== 'string') return null
      if (t[0] === '') return { relation: 'guardians', guardians: null }
      let guardians: LogGuardiansConfig | null
      try { guardians = parseGuardians(decodeKernelCbor(hexToBytes(t[0]))) } catch { return null }
      return guardians === null ? null : { relation: 'guardians', guardians }
    }
    case 'recovery_request': {
      if ((t.length !== 2 && t.length !== 7) || typeof t[0] !== 'string' || !WRAP_KEY_HEX.test(t[0]) || typeof t[1] !== 'string' || (t[1] !== '' && !validRecoveryLabel(t[1]))) return null
      let attestation: JoinAttestation | undefined
      if (t.length === 7) {
        if (!isStr(t[2]) || !isInt(t[3]) || !isInt(t[4]) || !isStr(t[5]) || typeof t[6] !== 'string') return null
        const groups = t[6] === '' ? [] : t[6].split(',')
        if (!validOrgGroups(groups)) return null
        attestation = { issuerHex: t[2], issuedAtMs: t[3], expiresAtMs: t[4], signatureHex: t[5], ...(groups.length > 0 ? { groups } : {}) }
      }
      return { relation: 'recovery_request', wrapKeyHex: t[0], ...(t[1] !== '' ? { label: t[1] } : {}), ...(attestation !== undefined ? { attestation } : {}) }
    }
    case 'recovery_share':
      if (t.length !== 3 || typeof t[0] !== 'string' || !DEVICE_HEX.test(t[0])) return null
      if (!validSealedShare({ encapsulatedKeyHex: t[1], ciphertextHex: t[2] })) return null
      return { relation: 'recovery_share', principalHex: t[0], sealedShare: { encapsulatedKeyHex: t[1] as string, ciphertextHex: t[2] as string } }
    case 'cancel_recovery':
    case 'recover':
      if (t.length !== 1 || typeof t[0] !== 'string' || !DEVICE_HEX.test(t[0])) return null
      return { relation: part.relation, principalHex: t[0] }
    case 'remove_person':
      return t.length === 1 && isStr(t[0]) && t[0].length <= 256 ? { relation: 'remove_person', accountId: t[0] } : null
    case 'audience': {
      const [name, target, ...caps] = t
      if (!isRoleName(name)) return null
      if (t.length === 1) return { relation: 'audience', name, question: null }
      if (!isStr(target) || targetKind(target) === null || caps.length === 0 || caps.length > MAX_AUDIENCE_CAPS) return null
      if (!caps.every((c, i) => capabilityProblem(c) === null && (i === 0 || caps[i - 1]! < c!))) return null
      return { relation: 'audience', name, question: { caps: caps as string[], target } }
    }
    case 'signers_ask': {
      const changes = t.length === 3 && typeof t[2] === 'string' ? decodedHex(t[2]) : null
      return !isInt(t[0]) || t[0] < 0 || typeof t[1] !== 'string' || !HEX32.test(t[1]) || !areSignerChanges(changes) ? null : { relation: 'signers_ask', changes, step: { number: t[0], hash: t[1] } }
    }
    case 'signers_say': {
      const word = t.length === 4 && typeof t[3] === 'string' ? decodedHex(t[3]) : null
      return typeof t[0] !== 'string' || !HEX32.test(t[0]) || !isInt(t[1]) || t[1] < 0 || typeof t[2] !== 'string' || !HEX32.test(t[2]) || !isSignersWord(word) ? null
        : { relation: 'signers_say', ask: t[0], word, step: { number: t[1], hash: t[2] } }
    }
    case 'refresh':
      if (t.length > MAX_REFRESH || !t.every((who, i) => isStr(who) && isSomebody(who) && (i === 0 || t[i - 1]! < who))) return null
      return { relation: 'refresh', people: t as string[] }
    case 'seat_secret':
      if (t.length !== 2 || typeof t[0] !== 'string' || !HEX32.test(t[0]) || typeof t[1] !== 'string' || (t[1] !== '' && !HEX32.test(t[1]))) return null
      return { relation: 'seat_secret', changingHex: t[0], lastingHex: t[1] === '' ? null : t[1] }
    case 'new_seat':
      return t.length === 1 && isStr(t[0]) && isSomebody(t[0]) ? { relation: 'new_seat', person: t[0] } : null
    case 'display_name':
      if (t.length !== 1 || typeof t[0] !== 'string' || (t[0] !== '' && !validDisplayName(t[0]))) return null
      return { relation: 'display_name', displayName: t[0] === '' ? null : t[0] }
    case 'domain_finality': {
      if (t.length !== 2 || !isStr(t[0]) || !isStr(t[1])) return null
      const verifier = decodedHex(t[1])
      if (verifierBindingProblem(verifier) !== null) return null
      return { relation: 'domain_finality', domain: t[0], verifier: verifier as VerifierBinding }
    }
    case 'domain_privacy': {
      if (t.length !== 2 || !isStr(t[0]) || !isStr(t[1])) return null
      const privacy = decodedHex(t[1])
      if (domainPrivacyProblem(privacy) !== null) return null
      return { relation: 'domain_privacy', domain: t[0], privacy: privacy as DomainPrivacy }
    }
    case 'domain_uses': {
      if (t.length < 1 || !isStr(t[0])) return null
      const uses = t.slice(1)
      if (usesProblem(uses) !== null) return null
      return { relation: 'domain_uses', domain: t[0], uses: uses as string[] }
    }
    case 'registry_entry': {
      if ((t.length !== 4 && t.length !== 5) || !isStr(t[0]) || !REGISTRY_KINDS.has(t[0]) || typeof t[1] !== 'string' || !REGISTRY_NAME.test(t[1])
        || typeof t[2] !== 'string' || !MODULE_REF.test(t[2]) || !isStr(t[3]) || t[3].length > MAX_PROFILE || (t.length === 5 && !(t[4] instanceof Uint8Array))) return null
      return { relation: 'registry_entry', registry: t[0] as RegistryKind, name: t[1], ref: t[2], profile: t[3], ...(t.length === 5 ? { body: t[4] as Uint8Array } : {}) }
    }
    case 'authority_rules': {
      if ((t.length !== 1 && t.length !== 2) || typeof t[0] !== 'string' || !MODULE_REF.test(t[0]) || (t.length === 2 && !isStr(t[1]))) return null
      if (t.length === 1) return { relation: 'authority_rules', rules: t[0] }
      const rest = decodedHex(t[1] as string)
      if (rest === null || typeof rest !== 'object' || Array.isArray(rest) || !Object.keys(rest).every(k => k === 'source' || k === 'hooks')) return null
      const { source, hooks } = rest as { source?: unknown; hooks?: unknown }
      if (source !== undefined && typeof source !== 'string') return null
      let parsedHooks: { authorize?: AuthorityHookBody; post?: AuthorityHookBody } | undefined
      if (hooks !== undefined) {
        if (hooks === null || typeof hooks !== 'object' || Array.isArray(hooks)) return null
        const entries = Object.entries(hooks as Record<string, unknown>)
        if (entries.length === 0) return null
        parsedHooks = {}
        for (const [kind, hook] of entries) {
          if ((kind !== 'authorize' && kind !== 'post') || !Array.isArray(hook) || hook.length !== 2 || typeof hook[0] !== 'string' || !MODULE_REF.test(hook[0]) || !(hook[1] instanceof Uint8Array)) return null
          parsedHooks[kind] = { ref: hook[0], wasm: hook[1] }
        }
      }
      if (source === undefined && parsedHooks === undefined) return null
      return { relation: 'authority_rules', rules: t[0], ...(source !== undefined ? { source } : {}), ...(parsedHooks !== undefined ? { hooks: parsedHooks } : {}) }
    }
    default:
      return null
  }
}

/** Author a signed authority fact for one log. */
export function createAuthorityFact(params: {
  readonly logId: string
  readonly author: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
  readonly authorTimeMs: number
  readonly assertions: readonly AuthorityAssertion[]
}): SignedFact {
  return signFact(
    {
      v: 1,
      author: params.author.publicKey,
      authorTime: params.authorTimeMs,
      target: { kind: 'log', logId: params.logId },
      label: 'public',
      parts: params.assertions.map(assertionToPart),
      nonce: globalThis.crypto.getRandomValues(new Uint8Array(16)),
    },
    params.author.signingSeed,
  )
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
}

export interface GroupEpochRegister {
  currentEpoch: number
  minWriteEpoch: number
  /** The authority time of the fact that started the current epoch (`epochReaderExpired` counts expiries from it). */
  startedMs: number
  readonly commitments: Map<number, string>
  /** Pseudonym hashes of each epoch: the only keys hidden-author envelopes verify under. */
  readonly pseudonyms: Map<number, ReadonlySet<string>>
}

export interface ImportRegister {
  readonly sourceLogId: string
  readonly viewName: string
  readonly sourceDomain?: string
  /** The key v1 cuts must be signed by: the source log's creator. */
  readonly exporterHex: string
  /** Active quorum signer set & threshold (seeded from source genesis, rotated via `QuorumRotationCert`). */
  readonly quorum?: QuorumState
  /** Auth mode of the latest committed cut (`'quorum' | 'observation'`). */
  readonly authKind?: 'quorum' | 'observation'
  readonly cutTimeMs: number
  readonly root: string
  /** A delegation view's entries, by view key (imported with its `grants`). Expiry is compared at lookup. */
  readonly grants?: ReadonlyMap<string, DelegationGrant>
  /** Verified exact-key Prolly proof entries (`null` marks proven absence). */
  readonly entries?: ReadonlyMap<string, Uint8Array | null>
  /** Verified prefix Prolly range proofs (`prefix -> Map<key, value>`). */
  readonly ranges?: ReadonlyMap<string, ReadonlyMap<string, Uint8Array>>
  /** Opaque source key-group id for a private encrypted Release Channel Log commitment (§4.1). */
  readonly opaqueGroupId?: string
  /**
   * Changes `author` staged by `partial` delegation imports of the signed export cut (a removal is `null`).
   * Another author's staging, or another cut's, replaces them: one relayer cannot spoil another's.
   */
  readonly staged?: { readonly viewRoot: string; readonly author: string; readonly changes: ReadonlyMap<string, DelegationGrant | null> }
  /**
   * Per-author pending chunked proof assemblies (`partial: true` chunks for `entries`/`ranges`).
   * Incomplete assemblies NEVER alter the active cut (`cutTimeMs`, `root`, `entries`, `ranges`).
   */
  readonly pending?: ReadonlyMap<string, PendingImportAssembly>
}

// ---------------------------------------------------------------------------
// Delegation views: one log's authority gives roles to devices another log lists
// ---------------------------------------------------------------------------

/*
 * `chronolog-delegation-view/v1`: an exported lookup view (`publishExportedView`, `order-keyed`)
 * listing who holds a role. An entry is keyed `account:<accountId>` (an account: its devices that
 * joined the target with the host's sign-in attestation for it) or by a device public key in
 * lowercase hex (a device keeping one key across logs: a native app, an agent); its value is the
 * canonical CBOR map `{ role, expiresAtMs? }`. `delegationViewEntries` builds them. A target imports
 * what changed since the cut it holds (`import` with `grants`, `delegationViewChanges`) and keeps
 * the view's prolly tree, so it recomputes the new root in O(changed) and its roles never rest on
 * anything but the source notary's signature.
 */

/** Entries one delegation view holds at most, and changes one import stages at most: a memory bound. */
const MAX_DELEGATION_GRANTS = 100_000
/** Delegations (`delegate` rules) a log keeps at most. */
const MAX_DELEGATIONS = 16
const ACCOUNT_KEY = 'account:'

/**
 * One entry of a delegation view: an account (the primary form) or one device key. `expiresAtMs` is
 * compared with the target's authority time.
 */
export type DelegationGrant =
  | { readonly accountId: string; readonly deviceHex?: undefined; readonly role: string; readonly expiresAtMs?: number }
  | { readonly deviceHex: string; readonly accountId?: undefined; readonly role: string; readonly expiresAtMs?: number }

/**
 * A `delegate` rule: each entry of the import's view holds `map[its source role]` on this page, a
 * role `max` dominates (an entry whose mapped role names more, or whose source role the map does not
 * name, holds nothing).
 */
export interface DelegationRegister {
  readonly map: Readonly<Record<string, string>>
  readonly max: string
  readonly maxStalenessMs?: number
}

/** A `delegate` rule in canonical form (map keys sorted), or null when malformed. */
export function parseDelegation(raw: unknown): DelegationRegister | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const v = raw as Record<string, unknown>
  if (Object.keys(v).some(k => k !== 'map' && k !== 'max' && k !== 'maxStalenessMs')) return null
  if (!isRoleName(v.max)) return null
  if (v.map === null || typeof v.map !== 'object' || Array.isArray(v.map)) return null
  const entries = Object.entries(v.map as Record<string, unknown>)
  if (entries.length === 0 || entries.length > 64 || !entries.every(([k, r]) => isRoleName(k) && isRoleName(r))) return null
  const map = Object.fromEntries(entries.sort(([a], [b]) => (a < b ? -1 : 1))) as Record<string, string>
  if (v.maxStalenessMs !== undefined && (!isInt(v.maxStalenessMs) || v.maxStalenessMs < 1)) return null
  return { map, max: v.max, ...(v.maxStalenessMs !== undefined ? { maxStalenessMs: v.maxStalenessMs } : {}) }
}

function canonicalDelegation(d: DelegationRegister): DelegationRegister {
  const parsed = parseDelegation(d)
  if (parsed === null) throw new Error('AUTHORITY_MALFORMED: invalid delegation')
  return parsed
}

/** A grant's view key: `account:<id>`, or the device key. */
export function delegationGrantKey(g: DelegationGrant): string {
  return g.accountId !== undefined ? `${ACCOUNT_KEY}${g.accountId}` : g.deviceHex
}

const DEVICE_HEX = /^[0-9a-f]{3904}$/u
const validGrant = (g: DelegationGrant): boolean =>
  typeof g === 'object' && g !== null && isRoleName(g.role) &&
  (g.accountId !== undefined
    ? g.deviceHex === undefined && typeof g.accountId === 'string' && g.accountId.length > 0 && g.accountId.length <= 256
    : typeof g.deviceHex === 'string' && DEVICE_HEX.test(g.deviceHex)) &&
  (g.expiresAtMs === undefined || (isInt(g.expiresAtMs) && g.expiresAtMs >= 0))

const grantOf = (key: string, role: string, expiresAtMs: number | undefined): DelegationGrant => ({
  ...(key.startsWith(ACCOUNT_KEY) ? { accountId: key.slice(ACCOUNT_KEY.length) } : { deviceHex: key }),
  role,
  ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
})

/** Grants sorted by key, checked: distinct, well formed, at most `MAX_DELEGATION_GRANTS`. Throws otherwise. */
function canonicalGrants(grants: readonly DelegationGrant[]): DelegationGrant[] {
  if (grants.length > MAX_DELEGATION_GRANTS) throw new Error(`AUTHORITY_MALFORMED: a delegation view holds at most ${MAX_DELEGATION_GRANTS} entries`)
  const keyed = grants.map(g => {
    if (!validGrant(g)) throw new Error('AUTHORITY_MALFORMED: a delegation grant names an account or an ML-DSA-65 device key, and a role name')
    return [delegationGrantKey(g), g] as const
  }).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return keyed.map(([key, g], i) => {
    if (i > 0 && keyed[i - 1]![0] === key) throw new Error('AUTHORITY_MALFORMED: a delegation view lists each account and device once')
    return grantOf(key, g.role, g.expiresAtMs)
  })
}

// In a fact a device key travels as bytes (half the size of its hex), an account as `account:<id>`
const grantToCbor = (g: DelegationGrant): unknown[] => [g.deviceHex !== undefined ? hexToBytes(g.deviceHex) : delegationGrantKey(g), g.role, g.expiresAtMs ?? null]

/**
 * What changed in a delegation view between two cuts: the grants `set` (added or changed) and the
 * keys `removed`, each sorted and distinct, none in both. `partial` marks changes a later import
 * of the same cut completes.
 */
export interface DelegationViewChanges {
  readonly set: readonly DelegationGrant[]
  readonly removed: readonly string[]
  readonly partial?: true
}

const validGrantKey = (key: unknown): key is string =>
  typeof key === 'string' && validGrant(grantOf(key, 'reader', undefined))

/** `changes` sorted by key and checked (see `DelegationViewChanges`). Throws otherwise. */
function canonicalChanges(changes: DelegationViewChanges): DelegationViewChanges {
  if (typeof changes !== 'object' || changes === null || !Array.isArray(changes.set) || !Array.isArray(changes.removed)) {
    throw new Error('AUTHORITY_MALFORMED: delegation view changes are { set, removed }')
  }
  if (changes.set.length + changes.removed.length > MAX_DELEGATION_GRANTS) throw new Error(`AUTHORITY_MALFORMED: an import changes at most ${MAX_DELEGATION_GRANTS} entries`)
  const set = canonicalGrants(changes.set)
  const removed: string[] = [...(changes.removed as readonly string[])].sort()
  const setKeys = new Set(set.map(delegationGrantKey))
  removed.forEach((key, i) => {
    if (!validGrantKey(key)) throw new Error('AUTHORITY_MALFORMED: a removed delegation key names an account or an ML-DSA-65 device key')
    if ((i > 0 && removed[i - 1] === key) || setKeys.has(key)) throw new Error('AUTHORITY_MALFORMED: a delegation view change names each key once')
  })
  return { set, removed, ...(changes.partial === true ? { partial: true as const } : {}) }
}

// In a fact a device key travels as bytes (half the size of its hex), an account as `account:<id>`
const keyToCbor = (key: string): Uint8Array | string => (key.startsWith(ACCOUNT_KEY) ? key : hexToBytes(key))
const keyFromCbor = (raw: unknown): string | null =>
  raw instanceof Uint8Array ? bytesToHex(raw) : typeof raw === 'string' && raw.startsWith(ACCOUNT_KEY) ? raw : null

const changesToCbor = (c: DelegationViewChanges): unknown[] => [c.set.map(grantToCbor), c.removed.map(keyToCbor), c.partial === true]

function changesFromCbor(raw: unknown): DelegationViewChanges | null {
  if (!Array.isArray(raw) || raw.length !== 3 || !Array.isArray(raw[0]) || !Array.isArray(raw[1]) || typeof raw[2] !== 'boolean') return null
  if ((raw[0] as unknown[]).length + (raw[1] as unknown[]).length > MAX_DELEGATION_GRANTS) return null
  const set: DelegationGrant[] = []
  for (const item of raw[0] as unknown[]) {
    if (!Array.isArray(item) || item.length !== 3) return null
    const [rawKey, role, expiresAtMs] = item as [unknown, unknown, unknown]
    const key = keyFromCbor(rawKey)
    if (key === null || !isRoleName(role) || !(expiresAtMs === null || isInt(expiresAtMs))) return null
    set.push(grantOf(key, role, expiresAtMs ?? undefined))
  }
  const removed: string[] = []
  for (const rawKey of raw[1] as unknown[]) {
    const key = keyFromCbor(rawKey)
    if (key === null) return null
    removed.push(key)
  }
  const changes: DelegationViewChanges = { set, removed, ...(raw[2] === true ? { partial: true as const } : {}) }
  // Canonical: exactly what `canonicalChanges` gives back
  try {
    const c = canonicalChanges(changes)
    if (c.set.some((g, i) => delegationGrantKey(g) !== delegationGrantKey(set[i]!)) || c.removed.some((k, i) => k !== removed[i])) return null
  } catch {
    return null
  }
  return changes
}

/**
 * The changes that take a delegation view from the grants `from` (null: an empty view) to `to`
 * (`importExportedView` sends them; `parseDelegationViewEntries` reads either side).
 */
export function delegationViewChanges(from: ReadonlyMap<string, DelegationGrant> | null, to: ReadonlyMap<string, DelegationGrant>): DelegationViewChanges {
  const set: DelegationGrant[] = []
  const removed: string[] = []
  for (const [key, g] of to) {
    const was = from?.get(key)
    if (was === undefined || was.role !== g.role || was.expiresAtMs !== g.expiresAtMs) set.push(g)
  }
  for (const key of from?.keys() ?? []) if (!to.has(key)) removed.push(key)
  return canonicalChanges({ set, removed })
}

const grantValue = (g: DelegationGrant): Uint8Array =>
  encodeKernelCbor({ role: g.role, ...(g.expiresAtMs !== undefined ? { expiresAtMs: g.expiresAtMs } : {}) })

// The prolly tree of each held cut, built once: an import's changes mutate it to the next cut's root
const VIEW_TREES = new WeakMap<ReadonlyMap<string, DelegationGrant>, { readonly viewName: string; readonly tree: ProllyMemoryTree }>()
const NO_GRANTS: ReadonlyMap<string, DelegationGrant> = new Map()

function viewTree(viewName: string, grants: ReadonlyMap<string, DelegationGrant>): ProllyMemoryTree {
  const held = VIEW_TREES.get(grants)
  if (held !== undefined && held.viewName === viewName) return held.tree
  const tree = ProllyMemoryTree.build([...grants].map(([key, g]) => ({ key: utf8(key), value: grantValue(g) })), { keyMode: 'order-keyed', domain: `export:${viewName}` })
  VIEW_TREES.set(grants, { viewName, tree })
  return tree
}

/**
 * Apply `changes` to the grants `base` of a view: the new grants, if they are the view whose root
 * is `root`, else null. Hashing is O(changes) against the held tree of `base`.
 */
function applyViewChanges(
  viewName: string,
  base: ReadonlyMap<string, DelegationGrant>,
  changes: ReadonlyMap<string, DelegationGrant | null>,
  root: string,
): Map<string, DelegationGrant> | null {
  const tree = viewTree(viewName, base).mutate([...changes].map(([key, g]) =>
    g === null ? { type: 'delete' as const, key: utf8(key) } : { type: 'set' as const, key: utf8(key), value: grantValue(g) }))
  if (tree.root !== root) return null
  const grants = new Map(base)
  for (const [key, g] of changes) {
    if (g === null) grants.delete(key)
    else grants.set(key, g)
  }
  VIEW_TREES.set(grants, { viewName, tree })
  return grants
}

/** The entries of a `chronolog-delegation-view/v1` view, for `publishExportedView` (with `keyMode: 'order-keyed'`). */
export function delegationViewEntries(grants: readonly DelegationGrant[]): [string, Uint8Array][] {
  return canonicalGrants(grants).map(g => [delegationGrantKey(g), grantValue(g)])
}

/** The view root a delegation view of `grants` published as `viewName` has. */
export function delegationViewRoot(viewName: string, grants: readonly DelegationGrant[]): string {
  return prollyTreeRoot(delegationViewEntries(grants).map(([k, v]) => ({ key: utf8(k), value: v })), { keyMode: 'order-keyed', domain: `export:${viewName}` })
}

/** The grant one delegation view entry holds; throws when it is not one (its value encoded canonically included). */
export function parseDelegationViewEntry(key: Uint8Array | string, value: Uint8Array): DelegationGrant {
  const k = typeof key === 'string' ? key : decodeUtf8(key)
  let v: unknown
  try {
    v = decodeKernelCbor(value)
  } catch {
    throw new Error(`DELEGATION_VIEW_INVALID: the value for ${k.slice(0, 24)} is not CBOR`)
  }
  const r = (v ?? {}) as { role?: unknown; expiresAtMs?: unknown }
  const g = grantOf(k, r.role as string, r.expiresAtMs as number | undefined)
  if (!validGrant(g)) throw new Error(`DELEGATION_VIEW_INVALID: ${k.slice(0, 24)} is not a delegation grant`)
  // The value must be the canonical encoding, or the root a target recomputes would differ
  if (bytesToHex(grantValue(g)) !== bytesToHex(value)) throw new Error(`DELEGATION_VIEW_INVALID: the value for ${k.slice(0, 24)} is not canonical`)
  return g
}

/** The grants of a delegation view's entries (as an exported view's cut lists them); throws when they are not one. */
export function parseDelegationViewEntries(entries: Iterable<{ readonly key: Uint8Array | string; readonly value: Uint8Array }>): DelegationGrant[] {
  return canonicalGrants([...entries].map(e => parseDelegationViewEntry(e.key, e.value)))
}

/** The account a device signed in as on this log (an attested join, or a join a delegation let in). */
/** What the lists the page takes roles from give, a grant for each entry whose role counts here: `[subject, role, target, until]`. */
export function delegatedGrants(regs: MemberRegisters): readonly (readonly [string, string, string, number])[] {
  const { lists, members } = memberIndex(regs)
  return lists.flatMap(([cohort, role, target, until]) => [...(members.get(cohort) ?? [])].map(([who, end]) => [who, role, target, Math.min(end, until)] as const))
}

export function keyFingerprint(publicKeyHex: string): string {
  return bytesToHex(sha256Sync(hexToBytes(publicKeyHex)))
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
export interface KeyringOwner {
  /**
   * The account the page approved for the enrolling device. None: the device had no account, or only
   * the sign-in service's word for one; then the keyring is nobody's and votes for nobody.
   */
  readonly accountId?: string
  /** The device that enrolled it, and when (authority time). */
  readonly principalHex: string
  readonly atMs: number
}

/** Somebody's keyring that is on the page no more: so its person sees that a code went, and by whom. */
export interface RemovedKeyring extends KeyringOwner {
  readonly accountId: string
  readonly scope: string
  /** The key whose fact removed it, and when (authority time). */
  readonly removedByHex: string
  readonly removedAtMs: number
}

/** Through which keyring something came in: what the keyring let in, and all that let in since. */
export interface ReturnRegister {
  readonly keyringHex: string
  /**
   * When the person came back with it: the time it let a device in, or the one of whoever let this in.
   * None: the person could sign in again (`signsInAgain`), or a keyring let in another keyring while
   * nobody had come back (Home's lets in the host's).
   */
  readonly atMs?: number
}

/** What came in through `keyringHex`, directly or through keyrings it let in; past what `stays` holds it does not go on. */
export function cameInThrough(returned: ReadonlyMap<string, ReturnRegister>, keyringHex: string, stays: (principalHex: string) => boolean = () => false): Set<string> {
  const found = new Set<string>()
  for (let before = -1; before !== found.size;) {
    before = found.size
    for (const [p, via] of returned) if ((via.keyringHex === keyringHex || found.has(via.keyringHex)) && p !== keyringHex && !stays(p)) found.add(p)
  }
  return found
}

/** Principals one `revoke_keyring` keeps at most. */
export const MAX_KEYRING_KEEPS = 4096

export interface AuthorityRegistersRecord {
  /** Every device key the page knows, by subject (`pid:<principal id>`): admitted, joined, recovered or removed. */
  readonly devices: ReadonlyMap<string, string>
  readonly accounts: ReadonlyMap<string, string>
  /**
   * Devices the sign-in service gave their account: whether the page approved it too (`true`: somebody who
   * holds what the account holds let the device in), or it rests on the service's word alone.
   */
  readonly settledJoins: ReadonlyMap<string, boolean>
  /** Each admitted keyring's scope (`admit` with `keyringScope`). */
  readonly keyringScopes: ReadonlyMap<string, string>
  /** Whose each keyring is (`KeyringOwner`). */
  readonly keyringOwners: ReadonlyMap<string, KeyringOwner>
  /** People's keyrings that were removed, until they are enrolled again (`RemovedKeyring`). */
  readonly removedKeyrings: ReadonlyMap<string, RemovedKeyring>
  /** Devices and keyrings that came in through a keyring (`ReturnRegister`). */
  readonly returned: ReadonlyMap<string, ReturnRegister>
  readonly revoked: ReadonlySet<string>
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
  /** Intake limits for keys that write without joining (`guest_limits`). */
  readonly guestLimits: GuestLimits | null
  /** The authority time of the last fact applied. */
  readonly timeMs: number
  readonly groups: ReadonlyMap<string, GroupEpochRegister>
  readonly imports: ReadonlyMap<string, ImportRegister>
  readonly bindings: ReadonlyMap<string, BindRegister>
  readonly seals: ReadonlySet<string>
  readonly wrapKeys: ReadonlyMap<string, string>
  readonly invites: ReadonlyMap<string, InviteRegister>
  readonly releases: ReadonlyMap<string, ReleaseRegister>
  readonly routes: ReadonlyMap<string, string>
  readonly admissionMode: AdmissionMode
  readonly approvalScope: ApprovalScope
  readonly joinRequests: ReadonlyMap<string, JoinRequest>
  readonly staleGroups: ReadonlySet<string>
  /** Who is in each circle (`circle`). */
  readonly circles: Circles
  readonly branchPolicies: ReadonlyMap<string, BranchPolicy>
  /** The organization groups each account is in, as the latest join attestation of one of its devices named them. */
  readonly joinGroups: ReadonlyMap<string, readonly string[]>
  /** Accounts that were removed with all their devices (`remove_person`), and when: only somebody's new grant or invite lets them in again. */
  readonly removedPeople: ReadonlyMap<string, number>
  /** Everybody's seat, by person: an account's subject, or that of a key without one (docs/AUTHORITY_MODEL.md §2.10). */
  readonly seats: ReadonlyMap<string, SeatRegister>
  /** The number of each cohort, by name: a group, an organization, a scope's keyrings, those granted a role directly, a list's. */
  readonly cohorts: ReadonlyMap<string, CohortRegister>
  /** What others may ask of the log, and the answer for each cohort: one for each role, and what `audience` facts declare. */
  readonly audiences: ReadonlyMap<string, AudienceRegister>
  /** Who signs for the log, by purpose, and whose keys change that (`signers.ts` of `@chronolog/authority`). */
  readonly signers: Signers
  readonly signerLists: ReadonlyMap<string, SignerList>
  readonly signersEnded: ReadonlyMap<string, Readonly<Record<string, readonly string[]>>>
  readonly signerSteps: ReadonlyMap<string, StepRecord>
  readonly signersAsks: ReadonlyMap<string, SignersAsk>
  /** The page's governance quorum (`quorum`); none: holders act alone. */
  readonly quorum: QuorumConfig | null
  /** Pending governance proposals by id. */
  readonly proposals: ReadonlyMap<string, ProposalRegister>
  /** Delegation rules (`delegate`) by import alias. */
  readonly delegations: ReadonlyMap<string, DelegationRegister>
  /** Governed release-channel tracking rules (`track`) by track id. */
  readonly tracks?: ReadonlyMap<string, TrackRegister>
  /** The page's recovery guardians (`guardians`); absent: none. */
  readonly guardians: LogGuardiansRegister | null
  /** Pending recovery requests by requesting device. */
  readonly recoveryRequests: ReadonlyMap<string, RecoveryRequestRegister>
  /** How much history the service keeps (`history_retention`); absent: the default. */
  readonly historyRetention: HistoryRetention | null
  /** Whether a grant ever opened a topic to non-members, one revoked since included. */
  readonly tookGuests: boolean
  /** Banned keys and accounts (`ban`). */
  readonly banned: ReadonlySet<string>
  /** Withdrawn facts (`withdraw`), by `domainFactKey`. */
  readonly withdrawn: ReadonlySet<string>
  /** The height that settled each fact whose content is hidden (`hide`), by `domainFactKey`. */
  readonly hidden: ReadonlyMap<string, number>
  /** Members' display names, by `displayNameKey`. */
  readonly displayNames: ReadonlyMap<string, string>
  /** Each domain's finality segments, seeded from the genesis: a new one with each `domain_finality`, and in every domain with an order with each step. */
  readonly domainFinality: ReadonlyMap<string, readonly FinalitySegment[]>
  /** Each domain's privacy segments (`domain_privacy`), seeded from the genesis. */
  readonly domainPrivacy: ReadonlyMap<string, readonly PrivacySegment[]>
  /** Each domain's declared registry names (`domain_uses`), for domains that declare them. */
  readonly domainUses: ReadonlyMap<string, readonly UsesSegment[]>
  /** Registry entries' segments by name (`registry_entry`). */
  readonly registry: ReadonlyMap<string, readonly RegistrySegment[]>
  /** The authority rule set's segments (`authority_rules`), seeded from the genesis. */
  readonly authorityRules: readonly AuthorityRulesSegment[]
}

/** Entries one list of a branch policy or quorum holds at most. */
const MAX_POLICY_ENTRIES = 64
const sortedStrings = (v: unknown, valid: (x: string) => boolean = () => true, maxLength = 256): string[] | null =>
  Array.isArray(v) && v.length <= MAX_POLICY_ENTRIES && v.every(x => typeof x === 'string' && x.length > 0 && x.length <= maxLength && valid(x))
    ? [...new Set(v as string[])].sort()
    : null

/**
 * Who may read a published branch, as a page host serves it (`branch_policy`): everyone, signed-in
 * members, or the readers it names; `hidden` answers others as if the branch did not exist.
 */
export interface BranchPolicy {
  readonly kind?: 'shared' | 'personal'
  readonly owner?: { readonly accountId?: string; readonly publicKey?: string }
  readonly read: {
    readonly mode: 'all' | 'members' | 'restricted'
    readonly accounts?: readonly string[]
    readonly keys?: readonly string[]
    readonly links?: readonly string[]
    readonly groups?: readonly string[]
    readonly hidden?: boolean
  }
}

/** A branch policy in canonical form (sorted, deduplicated, empty fields left out), or null when malformed. */
export function parseBranchPolicy(raw: unknown): BranchPolicy | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const v = raw as Record<string, unknown>
  if (Object.keys(v).some(k => !['kind', 'owner', 'read'].includes(k))) return null
  const read = v.read
  if (read === null || typeof read !== 'object' || Array.isArray(read)) return null
  const r = read as Record<string, unknown>
  if (Object.keys(r).some(k => !['mode', 'accounts', 'keys', 'links', 'groups', 'hidden'].includes(k))) return null
  if (r.mode !== 'all' && r.mode !== 'members' && r.mode !== 'restricted') return null
  const outRead: Record<string, unknown> = { mode: r.mode }
  for (const key of ['accounts', 'keys', 'links', 'groups'] as const) {
    if (r[key] === undefined) continue
    const list = sortedStrings(r[key])
    if (list === null) return null
    if (list.length > 0) outRead[key] = list
  }
  if (r.hidden !== undefined) {
    if (typeof r.hidden !== 'boolean') return null
    if (r.hidden) outRead.hidden = true
  }
  const out: { -readonly [K in keyof BranchPolicy]: BranchPolicy[K] } = { read: outRead as unknown as BranchPolicy['read'] }
  if (v.kind !== undefined) {
    if (v.kind !== 'shared' && v.kind !== 'personal') return null
    if (v.kind === 'personal') out.kind = 'personal'
  }
  if (v.owner !== undefined) {
    const o = v.owner
    if (o === null || typeof o !== 'object' || Array.isArray(o)) return null
    const owner = o as Record<string, unknown>
    if (Object.keys(owner).some(k => k !== 'accountId' && k !== 'publicKey')) return null
    const ownerOut: { accountId?: string; publicKey?: string } = {}
    for (const key of ['accountId', 'publicKey'] as const) {
      const value = owner[key]
      if (value === undefined) continue
      if (typeof value !== 'string' || value.length === 0 || value.length > 4096) return null
      ownerOut[key] = value
    }
    if (Object.keys(ownerOut).length > 0) out.owner = ownerOut
  }
  if (out.kind === 'personal' && out.owner === undefined) return null
  return out
}

function canonicalBranchPolicy(policy: BranchPolicy): BranchPolicy {
  const parsed = parseBranchPolicy(policy)
  if (parsed === null) throw new Error('AUTHORITY_MALFORMED: invalid branch policy')
  return parsed
}

// ---------------------------------------------------------------------------
// Capabilities over the registers (docs/AUTHORITY_MODEL.md §5): the one evaluator
// (`@chronolog/authority`) reads the registers and the rule set's evaluation.
// ---------------------------------------------------------------------------

const DEVICE_SUBJECTS = new Map<string, string>()
/** The subject a device key acts as: `pid:<principal id>` (cached: a key is hashed once). */
export function deviceSubjectOf(deviceHex: string): string {
  let s = DEVICE_SUBJECTS.get(deviceHex)
  if (s === undefined) {
    if (DEVICE_SUBJECTS.size >= 1 << 15) DEVICE_SUBJECTS.clear()
    s = `pid:${/^(?:[0-9a-f]{2})+$/u.test(deviceHex) ? principalIdHexSync(hexToBytes(deviceHex)) : '0'.repeat(64)}`
    DEVICE_SUBJECTS.set(deviceHex, s)
  }
  return s
}

/**
 * Topic to domain, from the genesis's domain records. A topic no record lists is the application's
 * default domain's (never the authority domain, whose record is marked default too).
 */
const TOPIC_DOMAINS = new WeakMap<object, (topic: string) => string | undefined>()
function topicDomainsOf(genesis: Pick<AuthorityGenesis, 'domains'>): (topic: string) => string | undefined {
  let f = TOPIC_DOMAINS.get(genesis)
  if (f === undefined) {
    const byTopic = new Map<string, string>()
    let fallback: string | undefined
    for (const d of genesis.domains ?? []) {
      for (const t of d.topics) byTopic.set(t, d.domain)
      if (d.isDefaultDomain && d.domain !== AUTHORITY_DOMAIN) fallback = d.domain
    }
    f = topic => byTopic.get(topic) ?? byTopic.get(templateOf(topic) ?? '') ?? fallback
    TOPIC_DOMAINS.set(genesis, f)
  }
  return f
}

/**
 * Topic to domain: one bound after genesis is where its binding says (as the session routes it), one
 * that a command made where its template is; otherwise the genesis records decide.
 */
function topicDomains(genesis: AuthorityGenesis, regs: AuthorityRegisters): (topic: string) => string | undefined {
  const listedIn = topicDomainsOf(genesis)
  return topic => {
    const bound = boundIn(regs)
    return bound.get(topic) ?? bound.get(templateOf(topic) ?? '') ?? listedIn(topic)
  }
}
const BOUND_IN = new WeakMap<object, ReadonlyMap<string, string>>()
/** The domain of everything a binding names. The registers change while a fact is applied, so it is kept by what they hold. */
function boundIn(regs: AuthorityRegisters): ReadonlyMap<string, string> {
  const of = layersNow(regs.bindings) as object
  let domains = BOUND_IN.get(of)
  if (domains === undefined) BOUND_IN.set(of, (domains = new Map([...regs.bindings.values()].flatMap(b => b.topics.map(t => [t, b.domain] as const)))))
  return domains
}

/** What an agent's account looks like: its issuer names it `agent:` or `mcp:` (a hosted connection). */
const AGENT_ACCOUNT = /^(?:agent|mcp):/u

const MEMBERS = new WeakMap<MemberRegisters, { readonly of: readonly unknown[]; readonly members: ReturnType<typeof nextMembers> }>()
const memberSources = (r: MemberRegisters): readonly (ReadonlyMap<string, unknown> | ReadonlySet<string>)[] =>
  [r.devices, r.accounts, r.keyringScopes, r.revoked, r.grants, r.groupMembers, r.banned, r.joinGroups, r.imports, r.delegations, r.roleDefs, r.domainFinality]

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
function endsOf(regs: MemberRegisters): readonly number[] {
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
  const hexOf = (device: string): string | undefined => regs.devices.get(device) ?? members().otherKeys.get(device)?.hex
  return {
    accountOf: (device: string): string | undefined => {
      const hex = regs.devices.get(device)
      return hex === undefined ? undefined : regs.accounts.get(hex)
    },
    devicesOf: (account: string): readonly string[] => [...(members().devices.get(`acct:${account}`)?.keys() ?? [])],
    isRevoked: (subject: string): boolean => {
      if (subject.startsWith('acct:')) return regs.removedPeople.has(subject.slice(5))
      const hex = subject.startsWith('pid:') ? hexOf(subject) : undefined
      return hex !== undefined && regs.revoked.has(hex)
    },
    isBanned: (subject: string): boolean => {
      if (subject.startsWith('acct:')) return regs.banned.has(accountBanSubject(subject.slice(5)))
      const hex = subject.startsWith('pid:') ? hexOf(subject) : undefined
      return hex !== undefined && regs.banned.has(hex)
    },
  }
}

/** The keys a person acts with, those removed or banned left out: whose slots their seat has. */
export const seatDevices = (regs: AuthorityRegisters, who: string): readonly string[] => liveDevices(seatSide(regs), who)
const seatSide = (regs: AuthorityRegisters) => {
  const members = memberIndex(regs)
  // A key that never came has a seat where it is given something by name
  const known = (device: string): boolean => regs.devices.has(device) || isListed(members, device) || members.memberOf.has(device)
  // A keyring is no member: with a seat of its own it would be its person's second vote
  return { state: keyFacts(regs), knows: (device: string) => known(device) && !(regs.keyringScopes.size > 0 && regs.keyringScopes.has(regs.devices.get(device) ?? '')) }
}

function buildAuthorityState(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  lookupSource: Pick<ReferenceResult, 'lookup'>,
): AuthorityState {
  const derived = derivedFromResult(lookupSource)
  const domainOfTopic = topicDomains(genesis, regs)
  let index: Members | undefined
  const members = (): Members => (index ??= memberIndex(regs))
  const facts = (): ReturnType<typeof memberFacts> => memberFacts(members())
  return {
    ...derived,
    ...keyFacts(regs),
    keyringScopeOf: device => {
      const hex = regs.devices.get(device)
      return hex === undefined ? undefined : regs.keyringScopes.get(hex)
    },
    keyringsOf: scope => facts().keyringsOf(scope),
    attestedGroupsOf: account => (regs.joinGroups.get(account) ?? []).map(g => [orgSubject(g), NEVER] as const),
    membersOf: group => facts().membersOf(group),
    memberOf: who => facts().memberOf(who),
    directOf: who => facts().directOf(who),
    inDirect: cohort => facts().inDirect(cohort),
    domainOfTopic,
    isCut: target => regs.cuts.has(target),
    circleOf: circle => { const of = regs.circles.get(circle); return of && [...of.keys()].map(id => `pid:${id}`) },
    roleCaps: role => regs.roleDefs.get(role)?.caps,
    isPrivateDomain: domain => (domainPrivacyAt(regs, domain, regs.timeMs)?.content ?? 'public') !== 'public',
    grantsOf: (subject, target) => facts().grantsOf(subject, target),
    accountKind: account => (AGENT_ACCOUNT.test(account) ? 'agent' : 'person'),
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
 * Whether the log takes guest writes: some grant gives `write` to `@anyone`, `@signed-in` or an
 * organization group on a target below the page (a topic or a domain). Only those make a key that
 * has not joined a guest, counted against the guest limits (`guestStanding`); `write` on the page
 * itself opens the page instead, and a visitor's write there joins it, as a member's.
 */
export function opensGuestWrites(regs: AuthorityRegisters): boolean {
  return setGrants(regs).some(([subject, role, target]) =>
    target !== PAGE && isUnboundedSubject(subject) && (regs.roleDefs.get(role)?.caps.includes('write') ?? false))
}

/**
 * The assertions that admit a key and grant `role` on the page (`role: null`: no grant) and each of
 * `also` (a role on another target: `{ role: 'reader', target: 'keys:<g>' }`) to whoever acts with it:
 * the account `accountId` it is bound to, or the key itself without one. One fact's worth, for `initialAuthority` or `submitAuthority`.
 */
/** A keyring's admission (`admitAs` with its scope in place of an account). */
export function admitKeyringAs(principalHex: string, role: string | null, keyringScope: string): AuthorityAssertion[] {
  return [{ relation: 'admit', principalHex, keyringScope }, ...admitAs(principalHex, role).slice(1)]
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
export function authorityPrincipals(regs: MemberRegisters): Set<string> {
  const out = new Set<string>()
  for (const hex of regs.devices.values()) if (!regs.revoked.has(hex)) out.add(hex)
  for (const hex of listedKeys(memberIndex(regs))) if (!regs.revoked.has(hex)) out.add(hex)
  return out
}

/**
 * Whether device `principalHex` has joined the page: admitted (or listed by a delegation) and not
 * removed. A key that has not joined writes only as a guest, even where `@anyone` holds `write`.
 */
export function isJoined(regs: MemberRegisters, principalHex: string): boolean {
  return !regs.revoked.has(principalHex) && (regs.devices.has(deviceSubjectOf(principalHex)) || isListed(memberIndex(regs), deviceSubjectOf(principalHex)))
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
export function membersOf(genesis: AuthorityGenesis, regs: AuthorityRegisters, at: number = regs.timeMs): Set<string> {
  const out = new Set<string>()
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

/** The account a key counts for under a quorum: `account:<id>` (a keyring its person's), or `pk:<device>` for a key without one. */
function approverKey(regs: AuthorityRegistersRecord, principalHex: string): string {
  const account = regs.accounts.get(principalHex) ?? regs.keyringOwners.get(principalHex)?.accountId
  return account !== undefined ? `account:${account}` : `pk:${principalHex}`
}

/** The account the page approved for a device: never one only the sign-in service gave it. */
const approvedAccount = (regs: Pick<AuthorityRegistersRecord, 'accounts' | 'settledJoins' | 'revoked' | 'banned'>, principalHex: string): string | undefined => {
  // A removed key's earlier account speaks for nobody, nor does a banned one
  if (regs.settledJoins.get(principalHex) === false || regs.revoked.has(principalHex) || regs.banned.has(principalHex)) return undefined
  const account = regs.accounts.get(principalHex)
  return account === undefined || regs.banned.has(`account:${account}`) ? undefined : account
}

/** Whether `subject` is, or stands behind, one of the approvers `approvers` names. */
const isApprover = (state: AuthorityState, subject: string, approvers: string, at: number): boolean =>
  approvers.startsWith('holders:') ? canOn(state, subject, approvers.slice(8), PAGE, at)
    : (approvers === subject && actsAs(state, subject) !== null) || subjectsOf(state, subject, at).includes(approvers)

/**
 * Whether a keyring votes for `assertions` in its person's place: only for letting in a device that
 * signed in as that person, with no role but the one its request would get, and only if the person is an
 * approver and the keyring itself may admit. It is what they come back with when no device is left.
 */
function keyringVotes(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: string, assertions: readonly AuthorityAssertion[]): boolean {
  const account = regs.keyringOwners.get(principalHex)?.accountId
  const [a, ...more] = assertions
  if (account === undefined || regs.quorum === null || a?.relation !== 'approve_join' || more.length > 0) return false
  const request = regs.joinRequests.get(a.principalHex)
  if (request?.accountId !== account || (a.role !== undefined && a.role !== (request.role ?? regs.defaultRole))) return false
  const state = authorityStateOf(genesis, regs)
  return canOn(state, deviceSubjectOf(principalHex), 'admit', PAGE, regs.timeMs) && isApprover(state, `acct:${account}`, regs.quorum.approvers, regs.timeMs)
}

/** Whether `principalHex` is a current member the page's quorum names as an approver (false without a quorum). A keyring is none (`keyringVotes`). */
export function quorumApproves(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: string): boolean {
  const approvers = regs.quorum?.approvers
  // Only a device the page itself admitted votes: a key a delegation lists would let its source mint votes
  if (approvers === undefined || regs.keyringScopes.has(principalHex) || !regs.devices.has(deviceSubjectOf(principalHex)) || !isMember(genesis, regs, principalHex)) return false
  return isApprover(authorityStateOf(genesis, regs), deviceSubjectOf(principalHex), approvers, regs.timeMs)
}

/** The accounts (`approverKey`) of the page's current approvers: a quorum's threshold is at most their number. */
export function quorumApproverAccounts(genesis: AuthorityGenesis, regs: AuthorityRegisters): Set<string> {
  const out = new Set<string>()
  if (regs.quorum === null) return out
  for (const p of membersOf(genesis, regs)) if (quorumApproves(genesis, regs, p)) out.add(approverKey(regs, p))
  return out
}

/**
 * The signers from whom the next cut of an import goes on: those the import `alias` holds where it follows
 * this very view, else those the source's genesis names (undefined without one).
 */
export function importSigners(regs: Pick<AuthorityRegisters, 'imports'>, of: { readonly alias: string; readonly sourceLogId: string; readonly viewName: string },
  genesis: Parameters<typeof deriveInitialQuorumFromGenesis>[0] | undefined): QuorumState | undefined {
  const held = regs.imports.get(of.alias)
  if (held !== undefined && held.sourceLogId === of.sourceLogId && held.viewName === of.viewName) return held.quorum ?? { authoritySeq: 0, signers: [held.exporterHex], threshold: 1 }
  return genesis === undefined ? undefined : deriveInitialQuorumFromGenesis(genesis, of.viewName)
}

/**
 * Who signs this log's exported views (a Home's list): the owners' devices, recovery codes and passkeys
 * that hold `bind`, no keyring of a service (`central`) or of another log (`home`). Worked out from the registers alone, so that the service and every device find the same set.
 * A code counts even where its person left it with a service that can open it: without it, a Home whose
 * devices are all lost could never publish again.
 */
export function viewSigners(genesis: AuthorityGenesis, regs: AuthorityRegisters): string[] {
  const state = authorityStateOf(genesis, regs)
  return [...membersOf(genesis, regs)].filter(p => !['central', 'home'].includes(regs.keyringScopes.get(p) ?? '') && (['govern', 'bind'] as const).every(cap => canOn(state, deviceSubjectOf(p), cap, PAGE, regs.timeMs))).sort()
}

/** Whether a fact by `authorHex` at `at` may remove `principalHex` (`revoke_device`, `revoke_keyring`). */
export function mayRemove(genesis: AuthorityGenesis, regs: AuthorityRegisters, authorHex: string, principalHex: string, at: number): boolean {
  const assertion: AuthorityAssertion = regs.keyringScopes.has(principalHex) ? { relation: 'revoke_keyring', principalHex, keeps: [] } : { relation: 'revoke_device', principalHex }
  const fact = { v: 1 as const, author: hexToBytes(authorHex), authorTime: at, target: { kind: 'log' as const, logId: genesis.logId }, label: 'public' as const,
    parts: [assertionToPart(assertion)], nonce: new Uint8Array(16), signature: new Uint8Array() }
  // A question only, about whoever signed the request: no fact is made, so there is no signature to check
  return applyAuthorityFact(genesis, regs, evaluationOf(genesis, regs), fact, Math.max(at, regs.timeMs), true).ok
}

/** The distinct accounts among a proposal's endorsers that are approvers now: it applies once they reach the threshold. */
export function proposalEndorsements(genesis: AuthorityGenesis, regs: AuthorityRegisters, proposal: Pick<ProposalRegister, 'endorsers' | 'assertions'>): number {
  return endorsing(genesis, regs, proposal).size
}

/** The accounts (`approverKey`) that endorse a proposal now. */
function endorsing(genesis: AuthorityGenesis, regs: AuthorityRegisters, proposal: Pick<ProposalRegister, 'endorsers' | 'assertions'>): Set<string> {
  return new Set(proposal.endorsers.filter(d => quorumApproves(genesis, regs, d) || keyringVotes(genesis, regs, d, proposal.assertions)).map(d => approverKey(regs, d)))
}

/** What a device waiting for approval needs, where only the page's quorum can let it in (`approvalByProposal`). */
export interface ApprovalByProposal {
  readonly code: 'APPROVAL_BY_PROPOSAL'
  /** The waiting device, and the account it signed in as. */
  readonly principalHex: string
  readonly accountId: string
  /** The pending proposal to let it in, once somebody made one. */
  readonly proposalId: string | null
  /** Approvers' accounts that confirmed it, that have to, and that are missing. */
  readonly endorsements: number
  readonly threshold: number
  readonly missing: number
}

/**
 * Whether a waiting device can be let in only by a proposal of the page's quorum, and how far that is; null
 * when an admitter alone may (or nobody waits). It is so when its account is an approver on a page that takes
 * no sign-in's word, or holds, or would get with its role, what the quorum gates.
 */
export function approvalByProposal(genesis: AuthorityGenesis, regs: AuthorityRegisters, principalHex: string): ApprovalByProposal | null {
  const request = regs.joinRequests.get(principalHex)
  if (regs.quorum === null || request?.accountId === undefined) return null
  const { threshold, approvers } = regs.quorum, gated = gatedCaps(regs.quorum)
  const state = authorityStateOf(genesis, regs)
  const subject = `acct:${request.accountId}`
  const role = request.role ?? regs.defaultRole
  const approver = !trustsSignIn(regs) && isApprover(state, subject, approvers, regs.timeMs)
  if (!approver && !gated.some(cap => canOn(state, subject, cap, PAGE, regs.timeMs) || (role !== null && state.roleCaps(role)?.includes(cap) === true))) return null
  const pending = oldestFirst(regs.proposals, p => p.proposedAtMs).filter(([, p]) => p.assertions.some(a => a.relation === 'approve_join' && a.principalHex === principalHex))
    .map(([id, p]) => [id, proposalEndorsements(genesis, regs, p)] as const).sort(([, a], [, b]) => b - a)[0]
  const endorsements = pending?.[1] ?? 0
  return {
    code: 'APPROVAL_BY_PROPOSAL', principalHex, accountId: request.accountId, proposalId: pending?.[0] ?? null,
    endorsements, threshold, missing: Math.max(0, threshold - endorsements),
  }
}

/** Drop lapsed proposals, then queue `proposal`, within the per-account and per-log bounds (as join requests). */
function queueProposal(proposals: Map<string, ProposalRegister>, id: string, proposal: ProposalRegister, nowMs: number): void {
  for (const [k, p] of proposals) if (p.expiresAtMs < nowMs) proposals.delete(k)
  proposals.set(id, proposal)
  const inOrder = () => latest(id, oldestFirst(proposals, p => p.proposedAtMs))
  const mine = inOrder().filter(([, p]) => p.proposerKey === proposal.proposerKey)
  for (const [k] of mine.slice(0, Math.max(0, mine.length - MAX_PROPOSALS_PER_ACCOUNT))) proposals.delete(k)
  while (proposals.size > MAX_PROPOSALS) {
    // The oldest proposal of those who hold the most
    const counts = new Map<string, number>()
    for (const p of proposals.values()) counts.set(p.proposerKey, (counts.get(p.proposerKey) ?? 0) + 1)
    const top = Math.max(...counts.values())
    for (const [k, p] of inOrder()) {
      if (counts.get(p.proposerKey) === top) { proposals.delete(k); break }
    }
  }
}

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

const NO_SIGNERS: Signers = { step: { number: 0, hash: '0'.repeat(64), keys: { passkey: false, code: false, half: false } }, former: [], devices: {}, proofs: {}, helpers: null, by: null, waitMs: 0 }
/** Seats, cohorts and audiences that a genesis starts with. */
const FIRST_SEATS = new WeakMap<AuthorityGenesis, Pick<AuthorityRegistersRecord, 'seats' | 'cohorts' | 'audiences'>>()

export class AuthorityRegisters {
  /** Every device key the page knows, by subject (`pid:<principal id>`), as hex. */
  readonly devices: Map<string, string>
  /** The account each admitted device acts for (`admit` with an account, the creator's). */
  readonly accounts: Map<string, string>
  /** Each admitted keyring's scope (`admit` with `keyringScope`): a label, not an account. */
  readonly keyringScopes: Map<string, string>
  readonly keyringOwners: Map<string, KeyringOwner>
  readonly removedKeyrings: Map<string, RemovedKeyring>
  readonly settledJoins: Map<string, boolean>
  readonly returned: Map<string, ReturnRegister>
  readonly revoked: Set<string>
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
  /** Intake limits for keys that write without joining (`guest_limits`); null: the defaults. */
  guestLimits: GuestLimits | null = null
  /** The authority time of the last fact applied (expiry is judged against it). */
  timeMs = 0
  /** Key groups: current epoch, the oldest epoch still writable, and each epoch's key commitment. */
  readonly groups: Map<string, GroupEpochRegister>
  /** Active imports by alias. */
  readonly imports: Map<string, ImportRegister>
  /** On-log program bindings, each by the first of its `topics` (`bindingOf`). */
  readonly bindings: Map<string, BindRegister>
  /** Seals, as `${action}:${resource}`; never removed. */
  readonly seals: Set<string>
  /** Each device's published ML-KEM wrap public key (hex). */
  readonly wrapKeys: Map<string, string>
  /** Invitations by id (sha256 of the invite key). */
  readonly invites: Map<string, InviteRegister>
  /** Each branch's current release. */
  readonly releases: Map<string, ReleaseRegister>
  /** Participant routes: key (`account:…`, `pk:…`, `invite:…`, `link:…`, `default`) to branch. */
  readonly routes: Map<string, string>
  /** How signed-in devices join (`admission_mode`). */
  admissionMode: AdmissionMode = 'attested'
  /** Whom approval mode holds back (`approval_scope`). */
  approvalScope: ApprovalScope = 'unnamed'
  /** Attested devices waiting for approval while `admissionMode` is `approval`, by device. */
  readonly joinRequests: Map<string, JoinRequest>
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
  readonly seats: Map<string, SeatRegister>
  readonly cohorts: Map<string, CohortRegister>
  readonly audiences: Map<string, AudienceRegister>
  signers: Signers = NO_SIGNERS
  readonly signerLists: Map<string, SignerList>
  readonly signersEnded: Map<string, Readonly<Record<string, readonly string[]>>>
  readonly signerSteps: Map<string, StepRecord>
  readonly signersAsks: Map<string, SignersAsk>
  /** The page's governance quorum (`quorum`); null: holders act alone. */
  quorum: QuorumConfig | null = null
  /** Pending governance proposals by id, oldest first. */
  readonly proposals: Map<string, ProposalRegister>
  /** Delegation rules (`delegate`) by import alias. */
  readonly delegations: Map<string, DelegationRegister>
  /** Governed release-channel tracking rules (`track`) by track id. */
  readonly tracks: Map<string, TrackRegister>
  /** The log's recovery guardians (`guardians`); null: none. */
  guardians: LogGuardiansRegister | null = null
  /** Pending recovery requests by requesting device, oldest first. */
  readonly recoveryRequests: Map<string, RecoveryRequestRegister>
  /** How much history the service keeps (`history_retention`); null: the default (`historyRetentionOf`). */
  historyRetention: HistoryRetention | null = null
  /** Whether a grant ever opened a topic to non-members (`opensGuestWrites`), one revoked since included. */
  tookGuests = false
  /** Banned guest keys and accounts (`ban`: a key's hex, or `account:<id>`). */
  readonly banned: Set<string>
  /** Withdrawn facts (`withdraw`), by `domainFactKey`. */
  readonly withdrawn: Set<string>
  /** The height that settled each fact whose content is hidden (`hide`), by `domainFactKey`. */
  readonly hidden: Map<string, number>
  /** Members' display names (`display_name`), by `displayNameKey`. */
  readonly displayNames: Map<string, string>
  /** Each domain's finality segments, oldest first. */
  readonly domainFinality: Map<string, readonly FinalitySegment[]>
  /** Each domain's privacy segments, oldest first (`domain_privacy`). */
  readonly domainPrivacy: Map<string, readonly PrivacySegment[]>
  /** Each domain's declared registry names, oldest first (`domain_uses`). */
  readonly domainUses: Map<string, readonly UsesSegment[]>
  /** Registry entries' segments by name, oldest first (`registry_entry`). */
  readonly registry: Map<string, readonly RegistrySegment[]>
  /** The authority rule set's segments, oldest first (`authority_rules`; the genesis seeds the first). */
  authorityRules: readonly AuthorityRulesSegment[] = []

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
      this.returned = new LayeredMap()
      this.revoked = new LayeredSet()
      this.grants = new LayeredMap()
      this.roleDefs = new LayeredMap()
      this.capabilities = new LayeredMap()
      this.groupMembers = new LayeredMap()
      this.cuts = new LayeredSet()
      this.groups = new LayeredMap()
      this.imports = new LayeredMap()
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
      this.seats = new LayeredMap()
      this.cohorts = new LayeredMap()
      this.audiences = new LayeredMap()
      this.signerLists = new LayeredMap()
      this.signersEnded = new LayeredMap()
      this.signerSteps = new LayeredMap()
      this.signersAsks = new LayeredMap()
      this.proposals = new LayeredMap()
      this.delegations = new LayeredMap()
      this.tracks = new LayeredMap()
      this.recoveryRequests = new LayeredMap()
      this.banned = new LayeredSet()
      this.withdrawn = new LayeredSet()
      this.hidden = new LayeredMap()
      this.displayNames = new LayeredMap()
      this.domainFinality = new LayeredMap()
      this.domainPrivacy = new LayeredMap()
      this.domainUses = new LayeredMap()
      this.registry = new LayeredMap()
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
    this.returned = cloneMap(src.returned)
    this.revoked = cloneSet(src.revoked)
    this.grants = cloneMap(src.grants)
    this.roleDefs = cloneMap(src.roleDefs)
    this.capabilities = cloneMap(src.capabilities)
    this.groupMembers = cloneMap(src.groupMembers)
    this.cuts = cloneSet(src.cuts)
    this.defaultRole = src.defaultRole
    this.guestLimits = src.guestLimits
    this.timeMs = src.timeMs
    this.groups = new LayeredMap()
    for (const [k, v] of src.groups) {
      this.groups.set(k, { currentEpoch: v.currentEpoch, minWriteEpoch: v.minWriteEpoch, startedMs: v.startedMs, commitments: new Map(v.commitments), pseudonyms: new Map(v.pseudonyms) })
    }
    this.imports = cloneMap(src.imports)
    this.bindings = cloneMap(src.bindings)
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
    this.seats = cloneMap(src.seats)
    this.cohorts = cloneMap(src.cohorts)
    this.audiences = cloneMap(src.audiences)
    this.signers = src.signers
    this.signerLists = cloneMap(src.signerLists)
    this.signersEnded = cloneMap(src.signersEnded)
    this.signerSteps = cloneMap(src.signerSteps)
    this.signersAsks = cloneMap(src.signersAsks)
    this.quorum = src.quorum
    this.proposals = cloneMap(src.proposals)
    this.delegations = cloneMap(src.delegations)
    this.tracks = new LayeredMap()
    for (const [k, v] of src.tracks) {
      this.tracks.set(k, {
        id: v.id,
        rule: v.rule,
        activeEntries: new Map(v.activeEntries),
        activeSeqs: new Map(v.activeSeqs),
        soaking: new Map(v.soaking),
        detachedTargets: new Set(v.detachedTargets),
      })
    }
    this.guardians = src.guardians
    this.recoveryRequests = cloneMap(src.recoveryRequests)
    this.historyRetention = src.historyRetention
    this.tookGuests = src.tookGuests
    this.banned = cloneSet(src.banned)
    this.withdrawn = cloneSet(src.withdrawn)
    this.hidden = cloneMap(src.hidden)
    this.displayNames = cloneMap(src.displayNames)
    this.domainFinality = cloneMap(src.domainFinality)
    this.domainPrivacy = cloneMap(src.domainPrivacy)
    this.domainUses = cloneMap(src.domainUses)
    this.registry = cloneMap(src.registry)
    this.authorityRules = src.authorityRules
  }

  isSealed(action: string, resource: string): boolean {
    return this.seals.has(`${action}:${resource}`)
  }

  /** Whether no binding may name `name` any more, nor change what it runs. */
  isBindSealed(name: string): boolean {
    return this.isSealed('bind', name) || this.isSealed('bind', templateOf(name) ?? '')
  }

  /** The binding that names `name`: a topic, or `account/*`. One that a command made is in its template's (`templateOf`). */
  bindingOf(name: string): BindRegister | undefined {
    return this.bindingsOf([name])[0]
  }

  /** Every binding that names any of `names`. */
  bindingsOf(names: readonly string[]): readonly BindRegister[] {
    return [...this.bindings.values()].filter(b => b.topics.some(t => names.includes(t)))
  }

  /** The registers a genesis seeds: its creator's key, role definitions and grants. */
  static initial(genesis: AuthorityGenesis): AuthorityRegisters {
    const r = new AuthorityRegisters()
    const creator = deviceSubjectOf(genesis.creatorPublicKeyHex)
    r.devices.set(creator, genesis.creatorPublicKeyHex)
    if (genesis.creatorAccountId !== undefined) r.accounts.set(genesis.creatorPublicKeyHex, genesis.creatorAccountId)
    for (const role of genesisRoles(genesis)) r.roleDefs.set(role.name, role)
    // The creator owns the page: its account when it has one (its other devices too), else its key
    const owner = genesis.creatorAccountId !== undefined ? `acct:${genesis.creatorAccountId}` : creator
    r.grants.set(grantKey(owner, 'owner', PAGE), { subject: owner, role: 'owner', target: PAGE })
    for (const g of genesis.grants) r.grants.set(grantKey(g.subject, g.role, g.target), { subject: g.subject, role: g.role, target: g.target })
    for (const d of genesis.domains ?? []) {
      r.domainFinality.set(d.domain, [{ from: GENESIS_POSITION, verifier: d.finality, step: NO_STEP }])
      r.domainPrivacy.set(d.domain, [{ from: GENESIS_POSITION, privacy: d.privacy }])
      r.domainUses.set(d.domain, [{ from: GENESIS_POSITION, uses: d.uses }])
    }
    for (const [name, entry] of STANDARD_REGISTRY) r.registry.set(name, [{ from: GENESIS_POSITION, ...entry }])
    // A sequence verifier only where a domain starts under it
    for (const d of genesis.domains ?? []) {
      const entry = isSequencePolicy(d.finality.policy) ? SEQUENCE_REGISTRY.get(d.finality.verifier) : undefined
      if (entry !== undefined) r.registry.set(d.finality.verifier, [{ from: GENESIS_POSITION, ...entry }])
    }
    r.authorityRules = [{ from: GENESIS_POSITION, rules: genesis.authorityRules }]
    seedSigners(r, genesis)
    r.tookGuests = opensGuestWrites(r)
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
      returned: this.returned,
      revoked: this.revoked,
      grants: this.grants,
      roleDefs: this.roleDefs,
      capabilities: this.capabilities,
      groupMembers: this.groupMembers,
      cuts: this.cuts,
      defaultRole: this.defaultRole,
      guestLimits: this.guestLimits,
      timeMs: this.timeMs,
      groups: this.groups,
      imports: this.imports,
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
      seats: this.seats,
      cohorts: this.cohorts,
      audiences: this.audiences,
      signers: this.signers,
      signerLists: this.signerLists,
      signersEnded: this.signersEnded,
      signerSteps: this.signerSteps,
      signersAsks: this.signersAsks,
      quorum: this.quorum,
      proposals: this.proposals,
      delegations: this.delegations,
      tracks: this.tracks,
      guardians: this.guardians,
      recoveryRequests: this.recoveryRequests,
      historyRetention: this.historyRetention,
      tookGuests: this.tookGuests,
      banned: this.banned,
      withdrawn: this.withdrawn,
      hidden: this.hidden,
      displayNames: this.displayNames,
      domainFinality: this.domainFinality,
      domainPrivacy: this.domainPrivacy,
      domainUses: this.domainUses,
      registry: this.registry,
      authorityRules: this.authorityRules,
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
    for (const [k, v] of record.returned) r.returned.set(k, v)
    for (const v of record.revoked) r.revoked.add(v)
    for (const [k, v] of record.grants) r.grants.set(k, v)
    for (const [k, v] of record.roleDefs) r.roleDefs.set(k, v)
    for (const [k, v] of record.capabilities) r.capabilities.set(k, v)
    for (const [k, v] of record.groupMembers) r.groupMembers.set(k, v)
    for (const v of record.cuts) r.cuts.add(v)
    r.defaultRole = record.defaultRole
    r.guestLimits = record.guestLimits
    r.timeMs = record.timeMs
    for (const [k, v] of record.groups) r.groups.set(k, v)
    for (const [k, v] of record.imports) r.imports.set(k, v)
    for (const [k, v] of record.bindings) r.bindings.set(k, v)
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
    for (const [k, v] of record.seats) r.seats.set(k, v)
    for (const [k, v] of record.cohorts) r.cohorts.set(k, v)
    for (const [k, v] of record.audiences) r.audiences.set(k, v)
    r.signers = record.signers
    for (const [k, v] of record.signerLists) r.signerLists.set(k, v)
    for (const [k, v] of record.signersEnded) r.signersEnded.set(k, v)
    for (const [k, v] of record.signerSteps) r.signerSteps.set(k, v)
    for (const [k, v] of record.signersAsks) r.signersAsks.set(k, v)
    r.quorum = record.quorum
    for (const [k, v] of record.proposals) r.proposals.set(k, v)
    for (const [k, v] of record.delegations) r.delegations.set(k, v)
    if (record.tracks !== undefined) {
      for (const [k, v] of record.tracks) {
        r.tracks.set(k, {
          id: v.id,
          rule: v.rule,
          activeEntries: new Map(v.activeEntries),
        activeSeqs: new Map(v.activeSeqs),
          soaking: new Map(v.soaking),
          detachedTargets: new Set(v.detachedTargets),
        })
      }
    }
    r.guardians = record.guardians
    for (const [k, v] of record.recoveryRequests) r.recoveryRequests.set(k, v)
    r.historyRetention = record.historyRetention
    r.tookGuests = record.tookGuests
    for (const v of record.banned) r.banned.add(v)
    for (const v of record.withdrawn) r.withdrawn.add(v)
    for (const [k, v] of record.hidden) r.hidden.set(k, v)
    for (const [k, v] of record.displayNames) r.displayNames.set(k, v)
    for (const [k, v] of record.domainFinality) r.domainFinality.set(k, v)
    for (const [k, v] of record.domainPrivacy) r.domainPrivacy.set(k, v)
    for (const [k, v] of record.domainUses) r.domainUses.set(k, v)
    for (const [k, v] of record.registry) r.registry.set(k, v)
    r.authorityRules = record.authorityRules
    return r
  }

  /** Account a device acts for, when one is known. */
  accountOf(deviceHex: string): string | undefined {
    return this.accounts.get(deviceHex)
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
function targetParentsOf(genesis: AuthorityGenesis, regs: AuthorityRegisters): (readonly [string, string])[] {
  const domainOfTopic = topicDomains(genesis, regs)
  const parents = new Map<string, string>()
  const add = (target: string): void => {
    for (let t = target; !parents.has(t);) {
      const parent = targetParent(t, domainOfTopic)
      if (parent === null) return
      parents.set(t, parent)
      t = parent
    }
  }
  for (const d of genesis.domains ?? []) { add(domainTarget(d.domain)); for (const t of d.topics) add(topicTarget(t)) }
  for (const b of regs.bindings.values()) for (const t of b.topics) add(topicTarget(t))
  // A right on one topic that a command made
  for (const g of regs.grants.values()) add(g.target)
  for (const [, , target] of delegatedGrants(regs)) add(target)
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
    targetParents: targetParentsOf(genesis, regs),
  }
  return { program: rules.analyzed, facts: authorityInputFacts(data, rules.inputs) }
}

export type AuthorityRejection =
  | 'AUTHORITY_INVALID_SIGNATURE'
  | 'AUTHORITY_WRONG_TARGET'
  | 'AUTHORITY_MALFORMED'
  | 'AUTHORITY_UNAUTHORIZED'
  /** Somebody would have more devices, groups and roles of their own than a seat has room for (`MAX_SLOTS`). */
  | 'AUTHORITY_SEAT_FULL'
  | 'AUTHORITY_SEAT_SECRET'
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
  /** Attempt to redirect or alter a governed `track` alias without `govern`. */
  | 'AUTHORITY_TRACK_PINNED'
  /** Imported cut auth mode does not satisfy the track's `authPolicy`. */
  | 'AUTHORITY_TRACK_AUTH_POLICY'
  /** Public authority `import` attempted to carry decrypted private-channel proofs. */
  | 'AUTHORITY_PRIVATE_CHANNEL_LEAK'
  /** Private release channel import targeting a public destination without explicit `declassify: true`. */
  | 'TRACK_PRIVATE_TO_PUBLIC_FORBIDDEN'
  /** One or more Prolly inclusion/range proofs in `import` failed verification. */
  | 'AUTHORITY_IMPORT_PROOF_INVALID'
  /** Conflicting chunk digest for a staged partial `import`. */
  | 'AUTHORITY_IMPORT_CHUNK_CONFLICT'
  /** Import cut is missing chunks or required tracked key/prefix proofs. */
  | 'AUTHORITY_IMPORT_INCOMPLETE'
  /** `track_activate` submitted before the soaking entry's `readyAtMs` elapsed. */
  | 'TRACK_SOAK_NOT_ELAPSED'
  /** A pinned hook of the rule set in force (`authorize` or `post`) answered anything but 1. */
  | 'AUTHORITY_HOOK_REFUSED'
  | 'AUTHORITY_SEALED'
  /** A `withdraw` in a domain that is, or was, on the `settled-sequence` lane: `hide` is what it takes. */
  | 'AUTHORITY_WITHDRAW_ORDERED'
  /** A `hide` in a domain that never was on the `settled-sequence` lane: `withdraw` is what it takes. */
  | 'AUTHORITY_HIDE_UNORDERED'
  | 'REGISTRY_NAME_UNKNOWN'
  | 'REGISTRY_NAME_UNLISTED'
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
  | 'AUTHORITY_PROPOSAL_UNKNOWN'
  | 'AUTHORITY_PROPOSAL_EXPIRED'
  /** No guardians are set (`guardians`). */
  | 'AUTHORITY_RECOVERY_NOT_SET'
  /** A `recovery_share` from a key the current guardians do not list. */
  | 'AUTHORITY_RECOVERY_NOT_GUARDIAN'
  /** No pending recovery request for that device (never made, cancelled, used, or the guardians changed). */
  | 'AUTHORITY_RECOVERY_REQUEST_UNKNOWN'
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

type AuthorityRejected = Extract<AuthorityApplyResult, { readonly ok: false }>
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
function interpreterRefusal(regs: AuthorityRegisters, name: string, domain: string, position: number): AuthorityRejected | null {
  return registryNameRefusal(regs, name, 'interpreter', position) ?? usesRefusal(domainUsesAt(regs, domain, position), name, domain)
}

/** Why a domain whose listed names are `uses` cannot name `name` (`REGISTRY_NAME_UNLISTED`), or null. */
function usesRefusal(uses: readonly string[] | undefined, name: string, domain: string): AuthorityRejected | null {
  return uses?.includes(name) === true ? null : reject('REGISTRY_NAME_UNLISTED', `${domain} does not list ${name}`)
}

/** Why `domain` cannot become final under `binding` from `position` on, or null. */
function finalityRefusal(regs: AuthorityRegisters, domain: string, { verifier, policy }: VerifierBinding, position: number): AuthorityRejected | null {
  if (domain === AUTHORITY_DOMAIN && isSequencePolicy(policy)) return reject('AUTHORITY_MALFORMED', 'the authority domain stays in authored order')
  // The verifier is a 'finality' registry name, listed by the domain, where the binding starts
  const named = registryNameRefusal(regs, verifier, 'finality', position) ?? usesRefusal(domainUsesAt(regs, domain, position), verifier, domain)
  if (named !== null) return named
  // The program that name runs judges certificates of the policy's kind, or anchor statements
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
  const who = actsAs(state, author)
  return {
    ...state,
    directOf: w => (w === who ? [...state.directOf(w), [QUORUM, NEVER] as const] : state.directOf(w)),
    subjectCap: (s, cap, t) => (s === QUORUM ? (t === PAGE && gated.includes(cap) ? [NEVER] : []) : state.subjectCap(s, cap, t)),
    subjectCapsOn: (s, t) => (s === QUORUM ? (t === PAGE ? gated.map(c => [c, NEVER] as const) : []) : state.subjectCapsOn(s, t)),
    subjectCapsOf: s => (s === QUORUM ? gated.map(c => [c, PAGE, NEVER] as const) : state.subjectCapsOf(s)),
  }
}
/** What the approvers of a proposal hold together. No list gives a role without a name, so nobody is in it otherwise. */
const QUORUM = listCohort('', 'quorum')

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
  const { people, ways } = members.changes
  return settleSeats(next, before === undefined ? { state: after, knows: () => false } : seatSide(before), { ...seatSide(next), state: after }, members, {
    id: fact.id,
    atMs: next.timeMs,
    people: new Set([...people, ...fact.again ?? [], ...fact.secrets?.keys() ?? [], ...fact.offered?.keys() ?? [], ...fact.anew ?? []]),
    secrets: fact.secrets ?? new Map(),
    offered: fact.offered ?? new Map(),
    anew: fact.anew ?? new Set(),
    ways: ways || before === undefined || leadsElsewhere(genesis, before, next),
    fresh: fact.fresh,
    declared: fact.declared ?? new Map(),
    roles: next.roleDefs,
  })
}

/** Whether what a set of people is granted may count for something else now: by a role, a cut, a rule set, or the domain of a topic and who reads it. */
function leadsElsewhere(genesis: AuthorityGenesis, before: AuthorityRegisters, next: AuthorityRegisters): boolean {
  const some = <K>(keys: Iterable<K>, differs: (key: K) => boolean = () => true): boolean => { for (const key of keys) if (differs(key)) return true; return false }
  const [was, is] = [topicDomains(genesis, before), topicDomains(genesis, next)]
  const isPrivate = (regs: AuthorityRegisters, domain: string): boolean => (domainPrivacyAt(regs, domain, regs.timeMs)?.content ?? 'public') !== 'public'
  return some(keysChanged(before.roleDefs, next.roleDefs)) || some(keysChanged(before.cuts, next.cuts)) || authorityRulesOf(before) !== authorityRulesOf(next) ||
    some(keysChanged(before.bindings, next.bindings), key => [before, next].some(regs => regs.bindings.get(key)?.topics.some(t => was(t) !== is(t)) === true)) ||
    some(next.domainPrivacy.keys(), d => isPrivate(before, d) !== isPrivate(next, d))
}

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
 * their authority state (built only when an expiry lies in range). Only the current epoch is judged (an older one is past `minWriteEpoch`, a newer
 * one started after `t`): it expired when some device that could read the keys when it started
 * cannot after a grant's or a membership's `until` that came since, however quiet the log was
 * meanwhile. Revocations mark the group stale instead (`staleGroups`). A writer starts the next
 * epoch first (any writer may, `group_epoch`), so content sealed under an expired epoch comes only
 * from a stale client: the service and peers refuse it (`EPOCH_EXPIRED`) and the writer rewraps it.
 * Costs a search of the sorted expiries unless one lies in range; the roster check is memoized.
 */
export function epochReaderExpired(stateOf: () => AuthorityState, regs: AuthorityRegisters, group: string, epoch: number, t: number): boolean {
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

/** Assertions that can take `read` away from someone (then key groups may need a new epoch). */
const NARROWING: ReadonlySet<string> = new Set([
  'admit', 'revoke_device', 'revoke_keyring', 'grant', 'revoke_grant', 'role', 'group_member', 'target_policy', 'ban', 'delegate', 'import',
  'guardians', 'authority_rules', 'recover', 'domain_privacy', 'propose', 'endorse', 'remove_person',
])

/** Whether some device of `account` is in already. */
const isIn = (state: AuthorityState, account: string): boolean => state.devicesOf(account).some(d => !state.isRevoked(d))

/** Whose capabilities `a` takes away without the author having to govern, and from when on: at once, or from a nearer end. */
function endedBy(regs: AuthorityRegisters, a: AuthorityAssertion, at: number): readonly { readonly subject: string; readonly fromMs: number }[] {
  const nearer = (subject: string, prior: { readonly untilMs?: number } | undefined, untilMs: number | undefined) =>
    prior === undefined || untilMs === undefined || untilMs >= (prior.untilMs ?? Infinity) ? [] : [{ subject, fromMs: Math.max(at, untilMs + 1) }]
  // An account's rights are no keyring's, and what a key of an account is given is the account's
  const ends = a.relation === 'revoke_grant' ? [{ subject: a.subject, fromMs: at }]
    : a.relation === 'grant' ? nearer(a.subject, regs.grants.get(grantKey(a.subject, a.role, a.target)), a.untilMs)
    : a.relation === 'group_member' ? (a.remove === true ? [{ subject: a.member, fromMs: at }] : nearer(a.member, regs.groupMembers.get(groupMemberKey(a.group, a.member)), a.untilMs))
    : a.relation === 'ban' && a.banned && !a.subject.startsWith('account:') ? [{ subject: deviceSubjectOf(a.subject), fromMs: at }] : []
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
// Both chunked and single-fact imports use the same transition. A delayed activation
// rereads the latest authenticated entry and reevaluates every guard at this position.
function applyTrackedCut(regs: AuthorityRegisters, tr: TrackRegister, now: number, author: string,
  delayed?: { key: string; seq: number; through: number }): void {
  const rule = tr.rule
  const cut = regs.imports.get(rule.alias)
  if (!cut || cut.sourceLogId !== rule.sourceLogId || cut.sourceDomain !== rule.sourceDomain || cut.viewName !== rule.viewName ||
      rule.policy !== 'auto' || rule.targetPrivateDomain !== undefined || regs.isSealed('govern', PAGE)) return
  const items = new Map(cut.entries)
  for (const range of cut.ranges?.values() ?? []) for (const [key, bytes] of range) items.set(key, bytes)
  const activeSeqs = new Map(tr.activeSeqs)
  const activeEntries = new Map(tr.activeEntries)
  const soaking = new Map(delayed ? tr.soaking : [])
  for (const key of [...items.keys()].sort()) {
    if (delayed && key !== delayed.key) continue
    if (!rule.keys.some(k => k.endsWith('*') ? key.startsWith(k.slice(0, -1)) : key === k)) continue
    const scope = rule.scopes.find(k => key.startsWith(k + '/'))
    if (!scope) continue
    const name = key.slice(scope.length + 1)
    const raw = items.get(key)
    const entry = raw && parseReleaseChannelEntry(raw)
    if (!entry || (delayed && entry.seq !== delayed.seq)) continue
    const bound = scope === 'std' ? regs.bindingOf(name) : undefined
    const current = activeEntries.get(key)
    const config = bound?.config as { version?: unknown; stateSchemaVersion?: unknown } | undefined
    const currentVersion = current?.version ?? (typeof config?.version === 'string' ? config.version : undefined)
    const currentSchemaVersion = current?.stateSchemaVersion ?? (typeof config?.stateSchemaVersion === 'string' ? config.stateSchemaVersion : undefined)
    const target = scope === 'template' ? 'branch:' + name : 'topic:' + name
    const decision = evaluateTrackedEntryActivation({
      rule, entry, currentSeq: activeSeqs.get(key) ?? 0,
      ...(currentVersion ? { currentVersion } : {}),
      ...(currentSchemaVersion ? { currentSchemaVersion } : {}),
      ...(bound ? { currentInterpreterRef: bound.interpreterRef } : {}),
      authorityFinalThroughMs: delayed?.through ?? -1,
      isSealed: regs.isSealed('track', tr.id) || regs.isSealed('track', PAGE) ||
        (scope === 'std' && regs.isBindSealed(name)) || (scope === 'template' && regs.isSealed('release', name)),
      isDetached: tr.detachedTargets.has(target) || tr.detachedTargets.has(key),
    })
    if (decision.action === 'soaking') {
      soaking.set(key, { seq: entry.seq, publishedAtMs: entry.publishedAtMs, readyAtMs: decision.readyAtMs })
      continue
    }
    if (decision.action !== 'activate') continue
    if (decision.mode === 'auto-drv' && (!rule.scopes.includes('migration') || !bound || !currentSchemaVersion)) continue
    if (!installTrackedEntry(regs, tr, name, scope, entry, now, author, currentSchemaVersion)) continue
    activeSeqs.set(key, entry.seq)
    activeEntries.set(key, entry)
    soaking.delete(key)
  }
  regs.tracks.set(tr.id, { ...tr, activeEntries, activeSeqs, soaking })
}

function installTrackedEntry(regs: AuthorityRegisters, tr: TrackRegister, name: string, scope: string,
  entry: ReleaseChannelEntry, now: number, author: string, currentSchema: string | undefined): boolean {
  if (scope === 'advisory') return true
  if (scope === 'template') {
    if (!entry.entry || !entry.treeRoot || !validRelease(name, entry.treeRoot, entry.entry, entry.files)) return false
    regs.releases.set(name, { treeRoot: entry.treeRoot, entry: entry.entry, files: entry.files, author })
    return true
  }
  if (scope === 'verifier') {
    const [kind, id, extra] = name.split('/')
    if (!id || extra !== undefined || (kind !== 'proof' && kind !== 'finality') || !entry.ref || !entry.profile ||
        !REGISTRY_NAME.test(id) || regs.isSealed(`registry:${id}`, AUTHORITY_DOMAIN)) return false
    const old = registryAt(regs, id, now + 1)
    if (!old || old.registry !== kind || old.profile !== entry.profile) return false
    for (const [domain, segments] of regs.domainFinality) {
      if (segments.at(-1)?.verifier.verifier === id && regs.isSealed('finality', domain)) return false
    }
    regs.registry.set(id, withSegment(regs.registry.get(id) ?? [], { from: now + 1, registry: kind, ref: entry.ref, profile: entry.profile }))
    return true
  }
  if (!entry.pkgRef || (scope !== 'std' && scope !== 'pkg')) return false
  const ref = entry.pkgRef
  const spec = scope === 'pkg' ? '/pkg/' + name : name.startsWith('chronolog/') ? name : 'chronolog/' + name
  const targets = [...regs.bindings.values()].filter(b => (scope === 'std' && b.topics.includes(name)) || Object.hasOwn(b.imports, spec))
  if (!targets.length || targets.some(b => b.topics.some(t => regs.isBindSealed(t) || tr.detachedTargets.has(topicTarget(t))) ||
      (entry.requiredInterpreter !== undefined && b.interpreterRef !== entry.requiredInterpreter))) return false
  const migration = entry.migration === 'auto-drv' ? entry.migrationProgram : undefined
  if (migration && (targets.length !== 1 || !currentSchema || !migration.fromSchemaVersions.includes(currentSchema) ||
      migration.toSchemaVersion !== entry.stateSchemaVersion || (migration.exportName && migration.exportName !== 'default'))) return false
  for (const bound of targets) {
    const updated = { ...bound, tracked: true,
      ...(migration && currentSchema ? { migrations: [...bound.migrations ?? [], { program: migration, from: currentSchema, config: bound.config ?? null }] } : {}),
      ...(migration || bound.migrations ? { migrationDepths: { ...bound.migrationDepths, [bound.programHash]: bound.migrations?.length ?? 0 } } : {}),
      module: scope === 'std' && bound.topics.includes(name) ? ref : bound.module,
      imports: Object.hasOwn(bound.imports, spec) ? { ...bound.imports, [spec]: ref } : bound.imports,
    }
    const programHash = bindingProgramHash(updated)
    if (programHash !== bound.programHash) regs.bindings.set(bound.topics[0]!, { ...updated, programHash, revision: bound.revision + 1, sinceMs: now })
  }
  return true
}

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

/** Refuse `regs`, which a fact made of `before`, where a key that orders a domain, or did, is or was a device, holds a role or a group, or signs anything else. */
function orderingKeyRefusal(genesis: AuthorityGenesis, before: AuthorityRegisters, regs: AuthorityRegisters): AuthorityRejected | null {
  const policies = [...regs.domainFinality.values()].flatMap(segments => segments.map(s => s.verifier.policy))
  const { memberOf } = memberIndex(regs), was = memberIndex(before)
  const holds = (subject: string): boolean => (memberOf.get(subject) ?? []).some(([set]) => directGrant(set) !== null || !isOwnCohort(set))
  const problem = orderingKeyProblem(policies, key => regs.devices.has(deviceSubjectOf(key)) || isListed(was, deviceSubjectOf(key)) ? 'is or was a device of this log'
    : genesis.trustedIssuers.includes(key) ? 'signs guests in' : holds(deviceSubjectOf(key)) ? 'holds a role or a group' : null)
  return problem === null ? null : reject('ORDERING_KEY_IN_USE', problem.slice('ORDERING_KEY_IN_USE: '.length))
}

export function applyAuthorityFact(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  current: ReferenceResult,
  fact: SignedFact,
  nowMs: number,
  /** The caller verified the fact's signature when it took the fact (a replica folding the facts it holds again). */
  signatureChecked = false,
  /** Optional per-fold incremental session (used by `evaluateLogAuthority` / `replayAuthority` for O(A) folds). */
  fold?: AuthorityFoldSession,
  /** The fact's id, from a caller that has it: making it encodes the whole fact. */
  factId?: string,
): AuthorityApplyResult {
  if (!signatureChecked && !verifySignedFact(fact)) return reject('AUTHORITY_INVALID_SIGNATURE', 'fact signature does not verify')
  if (fact.target.kind !== 'log' || fact.target.logId !== genesis.logId || fact.label !== 'public') {
    return reject('AUTHORITY_WRONG_TARGET', 'authority facts target exactly this log, in the public label')
  }
  const assertions: AuthorityAssertion[] = []
  for (const part of fact.parts) {
    const a = partToAssertion(part)
    if (a === null) return reject('AUTHORITY_MALFORMED', 'every part must be an authority assertion')
    assertions.push(a)
  }
  const selfJoins = assertions.filter(a => a.relation === 'join' || a.relation === 'open_join')
  // A join stands alone, except an attested join followed by the redemption of an invite bound to its
  // account, then the joining device's wrap key (so it is sealed keys without coming back), then the
  // commitment of its person's secret, then its display name (so the others know it by the name its
  // person confirmed), all without another fact
  const named = assertions.at(-1)?.relation === 'display_name' ? assertions.slice(0, -1) : assertions
  const secret = named.at(-1)
  const secretless = secret?.relation === 'seat_secret' ? named.slice(0, -1) : named
  const joinParts = secretless.at(-1)?.relation === 'wrap_key' ? secretless.slice(0, -1) : secretless
  const boundRedemption = joinParts.length === 2 && joinParts[0]!.relation === 'join' && joinParts[1]!.relation === 'redeem'
  const selfAdmission = joinParts.length === 1 && ['join', 'open_join', 'redeem'].includes(joinParts[0]!.relation)
  if (assertions.length === 0 || (selfJoins.length > 0 && !selfAdmission && !boundRedemption)) {
    return reject('AUTHORITY_MALFORMED', 'a join stands alone in its fact')
  }
  // The name a join carries is applied once the join is decided (below): to the member, or to its request
  const joinName = (selfAdmission || boundRedemption) && named !== assertions ? (assertions.at(-1) as Extract<AuthorityAssertion, { relation: 'display_name' }>).displayName : undefined
  if (joinName === null) return reject('AUTHORITY_MALFORMED', 'a join names its device, it does not clear a name')
  // So is its secret, which gives no new one to somebody who has one already
  const joinSecret = (selfAdmission || boundRedemption) && secret?.relation === 'seat_secret' ? secret : undefined
  const ruled = joinSecret !== undefined ? secretless : joinName === undefined ? assertions : named
  if (assertions.length > 1 && assertions.some(a => a.relation === 'propose' || a.relation === 'endorse' || a.relation === 'withdraw_proposal')) {
    return reject('AUTHORITY_MALFORMED', 'a proposal, endorsement or withdrawal stands alone in its fact')
  }
  // What a device that holds nothing yet (a recovering device, a guardian) signs stands alone
  if (assertions.length > 1 && assertions.some(a => a.relation === 'signers_ask' || a.relation === 'signers_say')) {
    return reject('AUTHORITY_MALFORMED', 'a word on who signs stands alone in its fact')
  }
  if (assertions.length > 1 && assertions.some(a => a.relation === 'recovery_request' || a.relation === 'recovery_share')) {
    return reject('AUTHORITY_MALFORMED', 'a recovery request or share stands alone in its fact')
  }

  const author = bytesToHex(fact.author)
  const me = deviceSubjectOf(author)
  const at = nowMs
  // The recovery keyring holds the page's keys for whoever rebuilds its secret: it signs nothing but `recover`
  if (regs.guardians !== null && author === regs.guardians.keyringHex && assertions.some(a => a.relation !== 'recover')) {
    return reject('AUTHORITY_RECOVERY_KEYRING', 'the recovery keyring only completes recoveries')
  }
  const before = fold !== undefined ? buildAuthorityState(genesis, regs, fold.liveLookup) : authorityStateOf(genesis, regs, current)
  const next = regs.clone()
  next.timeMs = nowMs
  const creator = deviceSubjectOf(genesis.creatorPublicKeyHex)
  const creatorSubjects = new Set([creator, ...(genesis.creatorAccountId !== undefined ? [`acct:${genesis.creatorAccountId}`] : [])])
  // Key groups this fact starts an epoch of (their keys go only to members entitled now)
  const rotated = new Set<string>()
  let narrowed = false
  let pendingJoin: PendingJoin | undefined
  /** An invitation redeemed together with the join before it: decided with that join, below. `given`: it gave the account its role before. */
  let redeemed: { readonly inviteId: string; readonly role: string; readonly given: boolean } | undefined
  // Whether this fact applied a proposal (then the quorum consented to what it changes)
  let appliedProposal = false
  // What this fact says of seats and audiences: secrets by person (those of joins only where none counts), seats to write anew, questions
  const secrets = new Map<string, SeatDigests>(), offered = new Map<string, SeatDigests>(), anew = new Set<string>()
  const again = new Set<string>()
  const declared = new Map<string, AudienceQuestion | undefined>()
  // Devices this fact recovered (`recover`): the guardians the page set decided their identity
  const recovered = new Set<string>()
  // Which keys came in by this fact, and whether it changed a finality: no key that orders may be among them
  const enrolled = new Set<string>()
  let refinalized = false
  const enrol = (subject: string, device: string): void => {
    next.devices.set(subject, device)
    enrolled.add(subject)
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
  /** Let `device` act for `account`. What it held itself is its person's from then on, as it would be had it been given after. */
  const bind = (device: string, account: string): void => {
    const [key, person] = [deviceSubjectOf(device), accountSubject(account)]
    // The usual device comes with nothing: then the index of members is not needed in the middle of the fact
    const held = given.has(key) || memberIndex(regs).memberOf.has(key) ? memberIndex(next).memberOf.get(key) ?? [] : []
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
        next.groupMembers.set(k, { group: set, member: person, ...later(until, own === undefined ? 0 : own.untilMs ?? NEVER) })
      }
    }
  }
  const removeDevice = (device: string): void => {
    const subject = deviceSubjectOf(device)
    // A removed key counts as one that was a device, so a key that orders cannot be removed this way: its rule is replaced
    enrol(subject, device)
    next.revoked.add(device)
    const owner = next.keyringOwners.get(device), scope = next.keyringScopes.get(device)
    if (owner?.accountId !== undefined && scope !== undefined) {
      next.removedKeyrings.set(device, { ...owner, accountId: owner.accountId, scope, removedByHex: bytesToHex(fact.author), removedAtMs: nowMs })
    }
    next.wrapKeys.delete(device)
    next.keyringScopes.delete(device)
    next.keyringOwners.delete(device)
    next.settledJoins.delete(device)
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
  const isKeyring = (device: string): boolean => next.guardians?.keyringHex === device
  // The keyring whose vote let a device in (a proposal's), and whether another account agreed to the proposal
  let votedKeyring: string | undefined
  let agreed = false
  /**
   * Note through which keyring `device` comes in, when `author` lets it in: its own, its vote's, or the one its
   * admitter came with. A device is a person come back; a keyring is nobody, and stands as whoever let it in.
   */
  const letIn = (device: string, author: string, asKeyring = false): void => {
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
  const outranked = (author: string, device: string): boolean => {
    const person = (d: string): string | undefined => next.accounts.get(d) ?? next.keyringOwners.get(d)?.accountId
    return !agreed && device !== author && !cameInThrough(next.returned, author).has(device) && person(device) !== undefined && person(device) === person(author) &&
      (next.returned.get(device)?.atMs ?? -1) > (next.returned.get(author)?.atMs ?? -1)
  }
  const refuseOutranked = (device: string): AuthorityRejected => {
    const scope = next.keyringScopes.get(next.returned.get(device)?.keyringHex ?? '')
    return reject('AUTHORITY_DEVICE_RETURNED', `this key came in through its person's keyring${scope !== undefined ? ` (${scope})` : ''} after the acting device: only that keyring, or a device that came in through it as late, removes it`)
  }
  const sealedGrants = (target: string): boolean => next.isSealed('grants', target)
  const governSealed = (): boolean => next.isSealed('govern', PAGE)
  // A device let in from its join request takes the name its join carried, for the identity it
  // claimed it for (an admitter binding it to another account names no one)
  const adoptRequestName = (device: string, request: JoinRequest | undefined): void => {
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

  /** How one run checks: the state it judges by, and the capability check (quorum-gated for a fact's own assertions). */
  interface Judge {
    readonly state: AuthorityState
    readonly holds: (cap: string, target?: string) => boolean
    /** Whether the page's quorum decided this: a proposal that reached it. */
    readonly byQuorum: boolean
  }
  // Apply `list` as `author` under `judge`: the fact's own assertions, or a proposal's once its
  // quorum is reached (then every gated capability counts as held)
  const run = (list: readonly AuthorityAssertion[], author: string, judge: Judge): AuthorityRejected | null => {
    const me = deviceSubjectOf(author)
    const { state, holds, byQuorum } = judge
    /** Domains whose lane or finality this run changed. */
    const need = (cap: string, target: string, what: string): AuthorityRejected | null =>
      holds(cap, target) ? null : reject('AUTHORITY_UNAUTHORIZED', `${what} needs ${cap}${target === PAGE ? '' : ` on ${target}`}`)
    const mayBind = (topics: readonly string[]): AuthorityRejected | null => {
      for (const t of topics) {
        const refused = need('bind', topicTarget(t), `binding ${t}`)
        if (refused !== null) return refused
        if (next.isBindSealed(t)) return reject('AUTHORITY_SEALED', `bind on ${t} is sealed`)
      }
      return null
    }
    // One topic of a kind never runs something else than the others: whoever may bind it alone could change its rules alone
    const madeByTemplate = (topics: readonly string[]): AuthorityRejected | null => {
      const of = topics.map(templateOf).find(t => t !== undefined && next.bindingOf(t) !== undefined)
      return of === undefined ? null : reject('AUTHORITY_BIND_EXISTS', `${of} is bound, and so is every topic of that name`)
    }
    // Dominance counts only what the author may exercise now: under a quorum, a gated capability
    // is a proposal's (`holds` says so), even for a holder
    const gated = regs.quorum === null ? [] : gatedCaps(regs.quorum)
    const dominate = (subject: string, what: string, judged: AuthorityState = state): AuthorityRejected | null => {
      const missing = undominated(judged, me, subject, at)
      if (missing !== null) return reject('AUTHORITY_UNAUTHORIZED', `${what} needs ${missing.cap}${missing.target === PAGE ? '' : ` on ${missing.target}`}, which ${subject} holds`)
      for (const cap of gated) if (canOn(judged, subject, cap, PAGE, at)) { const r = need(cap, PAGE, what); if (r !== null) return r }
      return null
    }
    /** A grant's dominance verdict, with `admit` and each capability of the role judged by `holds` where they are gated. */
    const grantable = (grant: { readonly subject: string; readonly role: string; readonly target: string }, what: string, revoke = false): AuthorityRejected | null => {
      const verdict = checkGrant(state, me, grant, at, { revoke })
      if (!verdict.ok) return reject(verdict.code === 'AUTHORITY_ROLE_UNKNOWN' ? 'AUTHORITY_MALFORMED' : verdict.code, verdict.reason)
      for (const cap of ['admit', ...state.roleCaps(grant.role) ?? []]) if (gated.includes(cap)) { const r = need(cap, grant.target, what); if (r !== null) return r }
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
    const governs = (what: string): AuthorityRejected | null =>
      governSealed() ? reject('AUTHORITY_SEALED', 'the authority is sealed') : need('govern', PAGE, what)
    const removes = (device: string, what: string): AuthorityRejected | null => need('admit', PAGE, what) ?? dominate(deviceSubjectOf(device), what)
    /**
     * Taking a keyring back, and with it `along`: its person's, or a governor's. One that lets nobody in
     * (the host's, say) goes like any key, and a keyring takes back those it let in: then `along` too
     * has to be the author's to remove.
     */
    const takesKeyring = (keyring: string, along: Iterable<string> = []): AuthorityRejected | null => {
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
    /**
     * Whether the author may remove the key that made the page as its person: where a sign-in lets devices
     * in, any admitting device signed in as the creator's account, or that account's Home keyring. The
     * account keeps its owner grant, and nobody else brings the key back (`admit`).
     */
    const creatorsOwn = (): boolean => {
      if (genesis.creatorAccountId === undefined || !trustsSignIn(next) || !holds('admit')) return false
      if (next.accounts.get(author) === genesis.creatorAccountId) return true
      const home = next.keyringScopes.get(author) === 'home' ? next.keyringOwners.get(author) : undefined
      // One that a device here by sign-in alone enrolled is nobody's; the sign-in's word for that device counts here as for a device itself
      return home !== undefined && (home.accountId ?? next.accounts.get(home.principalHex)) === genesis.creatorAccountId
    }
    for (const a of list) {
      switch (a.relation) {
        case 'admit': {
          if (a.principalHex === genesis.creatorPublicKeyHex && author !== genesis.creatorPublicKeyHex) {
            return reject('AUTHORITY_UNAUTHORIZED', 'only the creator changes the creator key')
          }
          if (isKeyring(a.principalHex)) return reject('AUTHORITY_RECOVERY_KEYRING', 'only guardians change the recovery keyring')
          const refused = need('admit', PAGE, 'admitting a key')
          if (refused !== null) return refused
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
            const undom = dominate(keyringSubject(a.keyringScope), `admitting a keyring for ${a.keyringScope}`)
            if (undom !== null) return undom
          }
          if (a.accountId !== undefined && a.accountId !== verified) {
            const undom = dominate(`acct:${a.accountId}`, `binding a key to account ${a.accountId}`)
            if (undom !== null) return undom
            // What the key holds itself goes to all the account's devices, and here the key did not ask for that
            const theirs = removed ? null : dominate(deviceSubjectOf(a.principalHex), `binding this key to account ${a.accountId}`)
            if (theirs !== null) return theirs
            if (outranked(author, a.principalHex)) return refuseOutranked(a.principalHex)
          }
          const request = next.joinRequests.get(a.principalHex)
          if (removed || request !== undefined || !next.devices.has(deviceSubjectOf(a.principalHex))) letIn(a.principalHex, author, a.keyringScope !== undefined || scope !== undefined)
          enrol(deviceSubjectOf(a.principalHex), a.principalHex)
          next.revoked.delete(a.principalHex)
          next.joinRequests.delete(a.principalHex)
          if (a.accountId !== undefined) {
            // Approved by somebody who holds what the account holds; else it still rests on the sign-in's word
            const approved = (!removed && approvedAccount(next, a.principalHex) === a.accountId) || undominated(state, me, `acct:${a.accountId}`, at) === null
            // Bound to another account than it signed in as, it is no longer the service's to vouch for
            if (!approved || (next.settledJoins.has(a.principalHex) && next.accounts.get(a.principalHex) === a.accountId)) next.settledJoins.set(a.principalHex, approved)
            else next.settledJoins.delete(a.principalHex)
            bind(a.principalHex, a.accountId)
          } else if (removed) {
            // Re-admitted as it was: it keeps its account only when the admitter dominates that
            // account (as binding it anew would need), else it comes back a bare key
            const prior = next.accounts.get(a.principalHex)
            if (prior !== undefined && undominated(state, me, `acct:${prior}`, at) !== null) next.accounts.delete(a.principalHex)
          }
          if (a.keyringScope !== undefined) {
            next.keyringScopes.set(a.principalHex, a.keyringScope)
            next.removedKeyrings.delete(a.principalHex)
            // It is its enroller's; one that is nobody's may be enrolled again by somebody the page approved
            if (next.keyringOwners.get(a.principalHex)?.accountId === undefined) {
              const accountId = approvedAccount(next, author) ?? next.keyringOwners.get(author)?.accountId
              next.keyringOwners.set(a.principalHex, { ...(accountId !== undefined ? { accountId } : {}), principalHex: author, atMs: nowMs })
            }
          }
          adoptRequestName(a.principalHex, request)
          break
        }
        case 'revoke_device': {
          if (isKeyring(a.principalHex)) return reject('AUTHORITY_RECOVERY_KEYRING', 'clearing the guardians removes the recovery keyring')
          if (outranked(author, a.principalHex)) return refuseOutranked(a.principalHex)
          // One's own devices are one's own to remove, with no proposal: it only takes something away
          const account = approvedAccount(next, author)
          const own = a.principalHex === author || (account !== undefined && next.accounts.get(a.principalHex) === account)
          if (!own && !(a.principalHex === genesis.creatorPublicKeyHex && creatorsOwn())) {
            if (a.principalHex === genesis.creatorPublicKeyHex) return reject('AUTHORITY_UNAUTHORIZED', 'only the creator removes the creator')
            const refused = next.keyringScopes.has(a.principalHex) ? takesKeyring(a.principalHex) : removes(a.principalHex, 'removing this key')
            if (refused !== null) return refused
          }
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
          const heir = regs.revoked.has(genesis.creatorPublicKeyHex) && genesis.creatorAccountId !== undefined &&
            (trustsSignIn(next) ? next.accounts.get(author) : approvedAccount(next, author)) === genesis.creatorAccountId
          if (held !== undefined && a.role === 'owner' && a.target === PAGE && creatorSubjects.has(subject) && author !== genesis.creatorPublicKeyHex && !heir) {
            return reject('AUTHORITY_UNAUTHORIZED', "only the creator changes the creator's owner grant")
          }
          const refused = grantable({ subject, role: a.role, target: a.target }, `${revoke ? 'revoking' : 'granting'} ${a.role}`, revoke)
          if (refused !== null) return refused
          if (!revoke && a.target === PAGE) { const taken = naming(a.subject, a.role); if (taken !== null) return taken }
          if (!revoke && subjectKind(a.subject) === 'device' && !next.devices.has(a.subject) && !/^pid:[0-9a-f]{64}$/u.test(a.subject)) {
            return reject('AUTHORITY_MALFORMED', `not a device key: ${a.subject}`)
          }
          if (revoke) next.grants.delete(key)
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
            const missing = need(cap, PAGE, `a role with ${cap}`)
            if (missing !== null) return missing
          }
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
              next.roleDefs.set(r, { ...def, caps: [...def.caps, a.name].sort() })
            }
          }
          next.capabilities.set(a.name, { label: a.label, ...(a.description !== undefined ? { description: a.description } : {}) })
          break
        }
        case 'group_member': {
          const refused = need('admit', PAGE, 'changing a group') ?? dominate(a.group, `changing ${a.group}`)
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
          if (a.inherit) next.cuts.delete(a.target)
          else next.cuts.add(a.target)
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
          // The role is the person's, on all their devices: their account's, or the key's if it signed in as none
          const device = deviceSubjectOf(a.principalHex)
          const subject = request.accountId !== undefined ? accountSubject(request.accountId) : device
          // An account that has a role here keeps it: another device of a reader does not make it what newcomers are by default
          const named = namedOnPage(state, subject)
          const had = request.inviteId !== undefined && next.invites.get(request.inviteId)?.redeemers.includes(subject) === true
          const role = a.role ?? (named && had ? undefined : request.role) ?? (named ? undefined : next.defaultRole ?? undefined)
          if (role === undefined && request.accountId === undefined) return reject('AUTHORITY_MALFORMED', 'approving a key that signed in as no account names a role')
          let refused = need('admit', PAGE, 'approving a join')
          // What it inherits through its account, and the role it is granted, are the approver's to give
          if (refused === null && request.accountId !== undefined) refused = dominate(`acct:${request.accountId}`, `letting in a device of ${request.accountId}`)
          if (refused === null && role !== undefined) refused = grantable({ subject, role, target: PAGE }, `approving a join as ${role}`) ?? naming(subject, role)
          if (refused !== null) return refused
          next.joinRequests.delete(a.principalHex)
          enrol(device, a.principalHex)
          letIn(a.principalHex, author)
          if (request.accountId !== undefined) {
            next.removedPeople.delete(request.accountId)
            bind(a.principalHex, request.accountId)
            next.settledJoins.set(a.principalHex, true)
            setOrganizations(request.accountId, request.groups ?? [])
          }
          if (role !== undefined && request.inviteId !== undefined) giveInvited(request.inviteId, subject, role)
          else if (role !== undefined) putGrant(subject, role, PAGE)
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
          }
          const second = list[1]
          if (a.inviteId !== undefined && !(second?.relation === 'redeem' && second.inviteId === a.inviteId)) {
            return reject('AUTHORITY_INVITE_INVALID', 'this account was attested for an invitation: the same fact redeems it')
          }
          if (!genesis.trustedIssuers.includes(a.issuerHex) || a.issuedAtMs - genesis.maxAttestationSkewMs > nowMs || nowMs > a.expiresAtMs) {
            return reject('AUTHORITY_SELF_ADMISSION_REJECTED', 'the attestation is not from a trusted issuer, or is not fresh at the authority clock')
          }
          if (!verifyJoinAttestation(a.issuerHex, body, a.signatureHex)) {
            return reject('AUTHORITY_ATTESTATION_INVALID', 'the issuer signature does not cover this device and log')
          }
          if (next.banned.has(author) || next.banned.has(accountBanSubject(a.accountId))) {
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
          }
          break
        }
        case 'open_join': {
          if (next.banned.has(author)) return reject('AUTHORITY_BANNED', 'this device is banned from the log')
          if (next.revoked.has(author) || !canOn(state, me, 'read', PAGE, at)) {
            return reject('AUTHORITY_OPEN_ROLE_REJECTED', 'this page is not open to anyone, or the device was removed')
          }
          // A page that requires approval holds open joins back too, as requests
          if (next.admissionMode === 'approval' && !next.devices.has(me)) {
            queueJoinRequest(next.joinRequests, author, { requestedAtMs: nowMs })
            break
          }
          enrol(me, author)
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
          const listed = isCircle(a.group) ? next.circles.get(a.group)?.has(me.slice(4)) === true : undefined
          if (listed === false || (listed === undefined && !holds('courier', target) && !healing)) return reject('AUTHORITY_UNAUTHORIZED', `starting an epoch of ${a.group} needs courier on ${target} (or write, for a stale group)`)
          // Whoever starts an epoch knows its key: only a holder of the group's keys
          if (listed === undefined && !canOn(state, me, 'read', target, at)) return reject('AUTHORITY_UNAUTHORIZED', `group ${a.group} is not this device's to key`)
          if (!validPseudonyms(a.pseudonyms)) return reject('AUTHORITY_MALFORMED', 'pseudonyms must be sorted distinct sha256 hex')
          rotated.add(a.group)
          const g = next.groups.get(a.group)
          // A group's first epoch may be any (a fork continues its parent's numbering); after
          // that, epochs advance one at a time.
          const expected = g === undefined ? a.epoch : g.currentEpoch + 1
          if (a.epoch !== expected) {
            return reject('AUTHORITY_MALFORMED', `group ${a.group} is at epoch ${expected - 1}; the next epoch is ${expected}`)
          }
          if (g === undefined) {
            next.groups.set(a.group, {
              currentEpoch: a.epoch,
              minWriteEpoch: a.epoch,
              startedMs: at,
              commitments: new Map([[a.epoch, a.keyCommitment]]),
              pseudonyms: new Map([[a.epoch, new Set(a.pseudonyms)]]),
            })
          } else {
            g.currentEpoch = a.epoch
            g.minWriteEpoch = a.epoch
            g.startedMs = at
            g.commitments.set(a.epoch, a.keyCommitment)
            g.pseudonyms.set(a.epoch, new Set(a.pseudonyms))
          }
          break
        }
        case 'circle': {
          const person = (hex: string | undefined): string | undefined => hex === undefined ? undefined : approvedAccount(next, hex) ?? next.keyringOwners.get(hex)?.accountId
          const mine = person(author)
          const circles = changeCircle(next.circles, me.slice(4), a, id => mine !== undefined && person(next.devices.get(`pid:${id}`)) === mine)
          if ('reason' in circles) return reject(circles.code, circles.reason)
          next.circles = circles
          break
        }
        case 'group_pseudonyms': {
          const refused = need('courier', `keys:${a.group}`, 'listing pseudonyms')
          if (refused !== null) return refused
          if (a.pseudonyms.length === 0 || !validPseudonyms(a.pseudonyms)) {
            return reject('AUTHORITY_MALFORMED', 'pseudonyms must be sorted distinct sha256 hex')
          }
          const listed = next.groups.get(a.group)?.pseudonyms.get(a.epoch)
          if (listed === undefined) return reject('AUTHORITY_MALFORMED', `group ${a.group} has no epoch ${a.epoch}`)
          if (a.pseudonyms.some(h => listed.has(h))) return reject('AUTHORITY_MALFORMED', 'a pseudonym is already listed')
          // Copy on write: earlier registers share this set
          next.groups.get(a.group)!.pseudonyms.set(a.epoch, new Set([...listed, ...a.pseudonyms]))
          break
        }
        case 'import': {
          // Declaring an alias, or pointing it at another source, is `bind`. Moving a declared alias
          // to a later cut of the same source only relays newer data (`read`).
          const declared = next.imports.get(a.alias)
          const relay =
            declared !== undefined && declared.sourceLogId === a.sourceLogId && declared.viewName === a.viewName
          const delegated = next.delegations.has(a.alias)
          const activeTracks = [...next.tracks.values()].filter(tr => tr.rule.alias === a.alias && tr.rule.policy !== 'off')
          // Governed source pinning: neither `delegate` nor `track` aliases can be redirected by `bind`.
          if (delegated && !relay) return reject('AUTHORITY_MALFORMED', `import ${a.alias} gives grants (delegate): remove its delegation before pointing it elsewhere`)
          if (delegated && a.grants === undefined) return reject('AUTHORITY_MALFORMED', `import ${a.alias} gives grants (delegate): it advances only with its grants`)
          for (const tr of activeTracks) {
            if (tr.rule.sourceLogId !== a.sourceLogId || tr.rule.viewName !== a.viewName || tr.rule.sourceDomain !== a.cut.domain) {
              return reject('AUTHORITY_TRACK_PINNED', `import ${a.alias} is pinned by governed track ${tr.id} to (${tr.rule.sourceLogId}, ${tr.rule.sourceDomain}, ${tr.rule.viewName})`)
            }
          }
          const source = a.sourceGenesis
          if (!relay && (source === undefined || !isGenesisOf(source, a.sourceLogId))) {
            return reject('AUTHORITY_MALFORMED', 'the import genesis is not the source log genesis')
          }
          const exporterHex = relay ? declared.exporterHex : source!.creatorPublicKeyHex
          const cut = a.cut
          if (cut.logId !== a.sourceLogId || cut.viewName !== a.viewName) {
            return reject('AUTHORITY_MALFORMED', 'invalid exported view signature')
          }
          let nextQuorum: QuorumState | undefined = relay ? declared.quorum : (source !== undefined ? deriveInitialQuorumFromGenesis(source, a.viewName) : undefined)
          let authKind: 'quorum' | 'observation'
          if (cut.v === 2 && cut.auth.kind === 'quorum') {
            const qres = verifyExportedViewCutQuorum(cut, importSigners(next, a, source)!)
            if (!qres.ok) return reject('AUTHORITY_MALFORMED', `invalid exported view signature: ${qres.reason}`)
            nextQuorum = qres.state
            authKind = 'quorum'
          } else if (cut.v === 2 && cut.auth.kind === 'observation') {
            if (!isWellFormedObservationCut(cut)) return reject('AUTHORITY_MALFORMED', 'malformed observation cut')
            if (preparedCut(fact, cut.auth.certificateRef, cut) === undefined) return reject('AUTHORITY_TRACK_AUTH_POLICY', 'unverified release observation')
            authKind = 'observation'
          } else {
            return reject('AUTHORITY_MALFORMED', 'invalid exported view signature')
          }
          // Check governed `authPolicy` for every active track rule on this alias
          for (const tr of activeTracks) {
            if (tr.rule.authPolicy === 'observation' && authKind !== 'observation') {
              return reject('AUTHORITY_TRACK_AUTH_POLICY', `track ${tr.id} requires observation-authenticated cuts`)
            }
          }
          if (relay && (cut.cutTimeMs < declared.cutTimeMs || (cut.cutTimeMs === declared.cutTimeMs && cut.viewRoot !== declared.root))) {
            return reject('AUTHORITY_MALFORMED', 'stale or conflicting exported view')
          }
          // As the source's service does: a cut dated ahead would make every true one after it stale
          if (cut.cutTimeMs > nowMs + REQUEST_FRESHNESS_MS) return reject('AUTHORITY_MALFORMED', 'the exported view is dated ahead')
          const refused = need(relay ? 'read' : 'bind', PAGE, relay ? 'relaying an import cut' : 'declaring an import')
          if (refused !== null) return refused

          // Private-channel confidentiality boundary (§4.1):
          const privateTracks = activeTracks.filter(tr => tr.rule.targetPrivateDomain !== undefined)
          const publicTracks = activeTracks.filter(tr => tr.rule.targetPrivateDomain === undefined)
          if (privateTracks.length > 0 && (a.proofs?.observation !== undefined || a.proofs?.entries !== undefined || a.proofs?.ranges !== undefined)) {
            return reject('AUTHORITY_PRIVATE_CHANNEL_LEAK', `import ${a.alias} targets a private domain: entries/ranges must stay in encrypted chronolog.track.<group>, not public authority`)
          }
          if (a.proofs?.opaquePrivateCommitment !== undefined && privateTracks.length === 0) {
            const declassified = publicTracks.some(tr => tr.rule.declassify === true)
            if (!declassified) {
              return reject('TRACK_PRIVATE_TO_PUBLIC_FORBIDDEN', `private channel import ${a.alias} requires targetPrivateDomain or explicit declassify: true`)
            }
          }

          const baseRegister: ImportRegister = {
            sourceLogId: a.sourceLogId,
            viewName: a.viewName,
            sourceDomain: cut.domain,
            exporterHex,
            ...(nextQuorum !== undefined ? { quorum: nextQuorum } : {}),
            authKind,
            cutTimeMs: cut.cutTimeMs,
            root: cut.viewRoot,
            ...(a.proofs?.opaquePrivateCommitment !== undefined ? { opaqueGroupId: a.proofs.opaquePrivateCommitment.sourceGroupId } : {}),
          }

          if (privateTracks.length && (!a.proofs?.opaquePrivateCommitment || a.grants)) {
            return reject('AUTHORITY_PRIVATE_CHANNEL_LEAK', 'private imports require a commitment only')
          }
          if (activeTracks.length && a.grants) return reject('AUTHORITY_MALFORMED', 'delegation and release proofs cannot share an alias')
          // Path A: Selective Prolly inclusion/range proof bundle with chunked pending-import state machine (§5.2)
          if (a.proofs !== undefined && a.proofs.opaquePrivateCommitment === undefined) {
            const verified = verifyImportProofBundle(cut.viewRoot, a.viewName, a.proofs)
            if (!verified.ok) return reject('AUTHORITY_IMPORT_PROOF_INVALID', verified.reason)
            const chunk = a.proofs.chunk
            const held = relay ? declared : undefined

            if (chunk !== undefined && chunk.chunkCount > 1) {
              const prevPendingMap = new Map(held?.pending ?? [])
              const prevAuthor = prevPendingMap.get(author)
              const sameTarget = prevAuthor !== undefined && prevAuthor.cutTimeMs === cut.cutTimeMs && prevAuthor.viewRoot === cut.viewRoot && prevAuthor.chunkCount === chunk.chunkCount
              const chunks = new Map<number, StagedImportChunk>(sameTarget ? prevAuthor.chunks : [])
              const existingChunk = chunks.get(chunk.chunkIndex)
              if (existingChunk !== undefined) {
                if (existingChunk.chunkDigest !== verified.chunkDigest) {
                  return reject('AUTHORITY_IMPORT_CHUNK_CONFLICT', `conflicting digest for chunk ${chunk.chunkIndex} of import ${a.alias}`)
                }
              } else {
                chunks.set(chunk.chunkIndex, { chunkDigest: verified.chunkDigest, entries: verified.entries, ranges: verified.ranges })
              }
              if (chunk.partial) {
                prevPendingMap.set(author, { cutTimeMs: cut.cutTimeMs, viewRoot: cut.viewRoot, chunkCount: chunk.chunkCount, chunks })
                // Incomplete import MUST leave the previous active cut completely intact!
                if (held !== undefined) {
                  next.imports.set(a.alias, { ...held, pending: prevPendingMap })
                } else {
                  next.imports.set(a.alias, { ...baseRegister, cutTimeMs: 0, root: '', pending: prevPendingMap })
                }
                break
              }
              // Final completing chunk: verify all 0..chunkCount-1 chunks exist before committing atomically
              if (chunks.size !== chunk.chunkCount) {
                return reject('AUTHORITY_IMPORT_INCOMPLETE', `completing chunk for ${a.alias} received with only ${chunks.size}/${chunk.chunkCount} chunks`)
              }
              const assembledEntries = new Map<string, Uint8Array | null>()
              const assembledRanges = new Map<string, ReadonlyMap<string, Uint8Array>>()
              for (let idx = 0; idx < chunk.chunkCount; idx++) {
                const c = chunks.get(idx)
                if (c === undefined) return reject('AUTHORITY_IMPORT_INCOMPLETE', `missing chunk ${idx} for ${a.alias}`)
                for (const [k, v] of c.entries) assembledEntries.set(k, v)
                for (const [p, m] of c.ranges) assembledRanges.set(p, m)
              }
              const complete = checkTrackedSubscriptionCompleteness(publicTracks.map(t => t.rule), assembledEntries, assembledRanges)
              if (!complete.ok) return reject('AUTHORITY_IMPORT_INCOMPLETE', complete.reason)
              next.imports.set(a.alias, { ...baseRegister, entries: assembledEntries, ranges: assembledRanges })
              for (const tr of publicTracks) applyTrackedCut(next, tr, nowMs, author)
              break
            }

            // Single-fact complete proof bundle
            const complete = checkTrackedSubscriptionCompleteness(publicTracks.map(t => t.rule), verified.entries, verified.ranges)
            if (!complete.ok) return reject('AUTHORITY_IMPORT_INCOMPLETE', complete.reason)
            next.imports.set(a.alias, { ...baseRegister, entries: verified.entries, ranges: verified.ranges })
            for (const tr of publicTracks) applyTrackedCut(next, tr, nowMs, author)
            break
          }

          // Path B: Public tracked alias without required proofs must fail closed
          if (publicTracks.length > 0) {
            return reject('AUTHORITY_IMPORT_INCOMPLETE', `tracked public import ${a.alias} requires selective Prolly proofs`)
          }

          if (a.grants === undefined) {
            next.imports.set(a.alias, baseRegister)
            break
          }
          let changes: DelegationViewChanges
          try {
            changes = canonicalChanges(a.grants)
          } catch (err) {
            return reject('AUTHORITY_MALFORMED', String(err instanceof Error ? err.message : err))
          }
          // Changes this author staged for this same cut come first; any other staging is dropped
          const held = relay ? declared : undefined
          const own = held?.staged !== undefined && held.staged.viewRoot === cut.viewRoot && held.staged.author === author
          const staged = new Map(own ? held.staged.changes : [])
          for (const g of changes.set) staged.set(delegationGrantKey(g), g)
          for (const key of changes.removed) staged.set(key, null)
          if (staged.size > MAX_DELEGATION_GRANTS) return reject('AUTHORITY_MALFORMED', `an import stages at most ${MAX_DELEGATION_GRANTS} changes`)
          if (changes.partial === true) {
            // Nothing holds until the cut is complete: the import keeps the cut it has (a new one holds none yet)
            next.imports.set(a.alias, { ...(held ?? baseRegister), staged: { viewRoot: cut.viewRoot, author, changes: staged } })
            break
          }
          // The held cut and the changes must give the root the source notary signed
          const grants = applyViewChanges(a.viewName, held?.grants ?? NO_GRANTS, staged, cut.viewRoot)
          if (grants === null) return reject('AUTHORITY_MALFORMED', `the changes of import ${a.alias} do not give the delegation view the cut commits to`)
          if (grants.size > MAX_DELEGATION_GRANTS) return reject('AUTHORITY_MALFORMED', `a delegation view holds at most ${MAX_DELEGATION_GRANTS} entries`)
          next.imports.set(a.alias, { ...baseRegister, grants })
          break
        }
        case 'track': {
          const refused = governs(`configuring release track ${a.id}`)
          if (refused !== null) return refused
          if (next.isSealed('track', PAGE) || next.isSealed('track', a.id)) {
            return reject('AUTHORITY_SEALED', `track ${a.id} is sealed`)
          }
          if (a.rule === null) {
            next.tracks.delete(a.id)
            break
          }
          const canonical = canonicalTrackRule(a.rule)
          if (!next.tracks.has(a.id) && next.tracks.size >= MAX_TRACK_RULES) {
            return reject('AUTHORITY_MALFORMED', `a log keeps at most ${MAX_TRACK_RULES} track rules`)
          }
          if (canonical.targetPrivateDomain !== undefined) {
            // Confirm the target private domain exists in domainPrivacy (if seeded)
            const privSegs = next.domainPrivacy.get(canonical.targetPrivateDomain)
            const latestPriv = privSegs?.[privSegs.length - 1]?.privacy
            if (!latestPriv || latestPriv.content === 'public') {
              return reject('TRACK_PRIVATE_TO_PUBLIC_FORBIDDEN', `targetPrivateDomain ${canonical.targetPrivateDomain} is not a private domain`)
            }
          }
          const existing = next.tracks.get(a.id)
          next.tracks.set(a.id, {
            id: a.id,
            rule: canonical,
            activeEntries: new Map(existing?.activeEntries),
            activeSeqs: new Map(existing?.activeSeqs),
            soaking: new Map(),
            detachedTargets: existing ? new Set(existing.detachedTargets) : new Set(),
          })
          break
        }
        case 'track_activate': {
          const refused = need('read', PAGE, `activating soaked release ${a.trackId}/${a.key}`)
          if (refused !== null) return refused
          if (next.isSealed('track', PAGE) || next.isSealed('track', a.trackId)) {
            return reject('AUTHORITY_SEALED', `track ${a.trackId} is sealed`)
          }
          const tr = next.tracks.get(a.trackId)
          if (tr === undefined) return reject('AUTHORITY_MALFORMED', `unknown track ${a.trackId}`)
          const soaked = tr.soaking.get(a.key)
          if (soaked === undefined || soaked.seq !== a.seq) {
            // Idempotent no-op if already activated at >= seq; reject otherwise
            if ((tr.activeSeqs.get(a.key) ?? 0) >= a.seq) break
            return reject('AUTHORITY_MALFORMED', `no soaking release ${a.key}@${a.seq} on track ${a.trackId}`)
          }
          const through = a.finality && preparedCut(fact, a.finality.ref)
          if (through === undefined || through < soaked.readyAtMs || through > nowMs) {
            return reject('TRACK_SOAK_NOT_ELAPSED', `${a.key}@${a.seq} requires target finality through ${soaked.readyAtMs}`)
          }
          applyTrackedCut(next, tr, nowMs, author, { key: a.key, seq: a.seq, through })
          if (next.tracks.get(tr.id)?.activeSeqs.get(a.key) !== a.seq) {
            return reject('AUTHORITY_MALFORMED', 'release is no longer eligible')
          }
          break
        }
        case 'delegate': {
          const refused = governs('delegating grants to another log')
          if (refused !== null) return refused
          if (a.delegation === null) {
            next.delegations.delete(a.alias)
            break
          }
          if (next.imports.get(a.alias)?.grants === undefined) {
            return reject('AUTHORITY_MALFORMED', `import ${a.alias} is not a delegation view imported with its grants`)
          }
          if (!next.delegations.has(a.alias) && next.delegations.size >= MAX_DELEGATIONS) {
            return reject('AUTHORITY_MALFORMED', `a log keeps at most ${MAX_DELEGATIONS} delegations`)
          }
          // The cap is a grant to whoever the source lists: the delegator holds all of it
          const max = next.roleDefs.get(a.delegation.max)
          if (max === undefined) return reject('AUTHORITY_MALFORMED', `no role ${a.delegation.max}`)
          for (const cap of max.caps) {
            const missing = need(cap, PAGE, `delegating up to ${a.delegation.max}`)
            if (missing !== null) return missing
          }
          next.delegations.set(a.alias, a.delegation)
          break
        }
        case 'bind': {
          const refused = mayBind(a.topics)
          if (refused !== null) return refused
          // A rebind keeps the domain, so refusing it here is enough: this one's state is the authority itself
          if (a.domain === AUTHORITY_DOMAIN) return reject('AUTHORITY_MALFORMED', 'the authority domain has no topics')
          const held = next.bindingsOf(a.topics)
          const elsewhere = held.find(b => b.domain !== a.domain)
          if (elsewhere !== undefined) return reject('AUTHORITY_MALFORMED', `${elsewhere.topics.join(', ')} is bound in domain ${elsewhere.domain}`)
          // The interpreter as its name resolves here: its ref is part of the program hash
          const interpreter = a.interpreter ?? DEFAULT_INTERPRETER
          const interpreterRef = registryAt(next, interpreter, nowMs + 1)?.ref ?? ''
          const programHash = bindingProgramHash({ ...a, interpreterRef })
          // A topic is created once: the same binding again changes nothing, a different one is a rebind's job
          if (held.length === 1 && sameNames(held[0]!.topics, a.topics) && held[0]!.programHash === programHash && sameInitialState(held[0]!.initialState, a.initialState)) break
          if (held.length > 0) return reject('AUTHORITY_BIND_EXISTS', `${held.flatMap(b => b.topics).join(', ')} is already bound; change its program with rebind`)
          const made = madeByTemplate(a.topics)
          if (made !== null) return made
          const named = interpreterRefusal(next, interpreter, a.domain, nowMs + 1)
          if (named !== null) return named
          next.bindings.set(a.topics[0]!, {
            topics: a.topics,
            domain: a.domain,
            module: a.module,
            exportName: a.exportName,
            imports: a.imports,
            builtins: a.builtins,
            initialState: a.initialState,
            ...(a.config === undefined || a.config === null ? {} : { config: a.config }),
            interpreter,
            interpreterRef,
            programHash,
            revision: 0,
            boundMs: a.topics.map(() => nowMs),
            sinceMs: nowMs,
          })
          break
        }
        case 'rebind': {
          const refused = mayBind(a.topics)
          if (refused !== null) return refused
          const held = next.bindingsOf(a.topics), bound = held[0]
          if (bound === undefined) return reject('AUTHORITY_REBIND_UNBOUND', `${a.topics.join(', ')} is not bound`)
          if (held.length > 1) return reject('AUTHORITY_BIND_EXISTS', `${held.map(b => b.topics.join(', ')).join(' and ')} are bound apart from each other`)
          const interpreter = a.interpreter ?? DEFAULT_INTERPRETER
          const interpreterRef = registryAt(next, interpreter, nowMs + 1)?.ref ?? ''
          const programHash = bindingProgramHash({ ...a, interpreterRef, ...(bound.migrations ? { migrations: bound.migrations } : {}) })
          // Already running it: a repeat or a raced twin changes nothing
          if (sameNames(bound.topics, a.topics) && bound.programHash === programHash && (a.initialState === undefined || sameInitialState(bound.initialState, a.initialState))) break
          if (bound.programHash !== a.from.programHash || bound.revision !== a.from.revision) {
            return reject('AUTHORITY_REBIND_STALE', `${bound.topics.join(', ')} is no longer ${a.from.programHash} at revision ${a.from.revision}`)
          }
          const left = bound.topics.filter(t => !a.topics.includes(t)), added = a.topics.filter(t => !bound.topics.includes(t))
          if (left.length > 0) return reject('AUTHORITY_MALFORMED', `what is bound together stays together: name ${left.join(', ')} too`)
          const made = madeByTemplate(added)
          if (made !== null) return made
          const named = interpreterRefusal(next, interpreter, bound.domain, nowMs + 1)
          if (named !== null) return named
          next.bindings.delete(bound.topics[0]!)
          next.bindings.set(a.topics[0]!, {
            topics: a.topics,
            domain: bound.domain,
            module: a.module,
            exportName: a.exportName,
            imports: a.imports,
            builtins: a.builtins,
            initialState: a.initialState === undefined ? bound.initialState : a.initialState,
            ...(a.config === undefined || a.config === null ? {} : { config: a.config }),
            interpreter,
            interpreterRef,
            programHash,
            ...(bound.migrations ? { migrations: bound.migrations, migrationDepths: { ...bound.migrationDepths, [bound.programHash]: bound.migrations.length } } : {}),
            revision: bound.revision + 1,
            boundMs: a.topics.map(t => bound.boundMs[bound.topics.indexOf(t)] ?? nowMs),
            sinceMs: nowMs,
          })
          // Local override auto-detaches these topics from any release track with `detachOnLocalOverride: true`.
          for (const [trackId, tr] of next.tracks) {
            if (!tr.rule.detachOnLocalOverride) continue
            next.tracks.set(trackId, { ...tr, detachedTargets: new Set([...tr.detachedTargets, ...a.topics.map(topicTarget)]) })
          }
          break
        }
        case 'wrap_key': {
          // A device that just joined in this fact, or waits as a join request, publishes it too: whoever
          // admits or approves it seals its keys at once
          const joinedHere = (selfAdmission || boundRedemption) && !next.revoked.has(author)
          if (!holds('read') && !joinedHere && !next.joinRequests.has(author)) return reject('AUTHORITY_UNAUTHORIZED', 'publishing a wrap key needs read')
          next.wrapKeys.set(author, a.wrapKeyHex)
          break
        }
        case 'member_wrap_key': {
          const refused = need('admit', PAGE, "stating a member's wrap key")
          if (refused !== null) return refused
          if (isKeyring(a.principalHex)) return reject('AUTHORITY_RECOVERY_KEYRING', 'only guardians change the recovery keyring')
          if (!next.devices.has(deviceSubjectOf(a.principalHex)) || next.revoked.has(a.principalHex)) return reject('AUTHORITY_MALFORMED', 'the wrap key must name a current member')
          if (!next.wrapKeys.has(a.principalHex)) next.wrapKeys.set(a.principalHex, a.wrapKeyHex)
          break
        }
        case 'seal': {
          if (!validSeal(a.action, a.resource)) return reject('AUTHORITY_MALFORMED', `${a.action} on ${a.resource} is not sealable`)
          const target = sealTarget(a.action, a.resource)
          let refused = need('seal', target, `sealing ${a.action}`)
          // Sealing freezes what it names: the sealer holds all of it
          const frozen = a.action === 'grants'
            ? [...next.grants.values()].filter(g => g.target === a.resource).flatMap(g => next.roleDefs.get(g.role)?.caps ?? [])
            : a.action === 'role' ? next.roleDefs.get(a.resource)?.caps ?? [] : a.action === 'govern' ? ['govern'] : []
          for (const cap of new Set(frozen)) refused ??= need(cap, target, `sealing ${a.action} on ${a.resource}`)
          if (refused !== null) return refused
          next.seals.add(`${a.action}:${a.resource}`)
          break
        }
        case 'release':
        case 'unrelease': {
          const refused = need('bind', `branch:${a.branch}`, a.relation === 'release' ? 'publishing a release' : 'withdrawing a release')
          if (refused !== null) return refused
          if (next.isSealed('release', a.branch)) return reject('AUTHORITY_SEALED', `branch ${a.branch} is sealed`)
          for (const [id, tr] of next.tracks) {
            next.tracks.set(id, { ...tr, detachedTargets: new Set([...tr.detachedTargets, 'branch:' + a.branch]) })
          }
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
          if (next.devices.has(me)) {
            if (!given) giveInvited(a.inviteId, who, inv.role)
            break
          }
          // A page that requires approval keeps the redemption as a request: a forwarded invite link
          // lets no one in unseen. An admitter approves it with the invite's role
          if (next.admissionMode === 'approval') {
            queueJoinRequest(next.joinRequests, author, { inviteId: a.inviteId, role: inv.role, requestedAtMs: nowMs })
            break
          }
          enrol(me, author)
          giveInvited(a.inviteId, who, inv.role)
          break
        }
        case 'guest_limits': {
          const refused = governs('setting guest limits')
          if (refused !== null) return refused
          next.guestLimits = a.limits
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
          const named = a.subject.startsWith('account:') ? a.subject.slice('account:'.length) : null
          // Banning an account stops its devices, and lifting the ban gives back what it holds
          const devices = named === null ? [a.subject] : [...(memberIndex(next).devices.get(accountSubject(named))?.keys() ?? [])].map(d => next.devices.get(d)!).filter(d => !next.revoked.has(d)).sort()
          const subject = named === null ? deviceSubjectOf(a.subject) : `acct:${named}`
          if (a.banned) {
            const account = named ?? next.accounts.get(a.subject)
            if (devices.includes(genesis.creatorPublicKeyHex) || (account !== undefined && account === genesis.creatorAccountId)) {
              return reject('AUTHORITY_MALFORMED', "the log's creator is never banned")
            }
          }
          if (a.banned || next.banned.has(a.subject)) {
            // Lifting one is judged as if it were lifted already (a banned principal acts as nothing)
            const judged: AuthorityState = a.banned ? state : { ...state, isBanned: s => s !== subject && state.isBanned(s) }
            for (const s of new Set([subject, ...devices.map(deviceSubjectOf)])) {
              const undom = dominate(s, `${a.banned ? 'banning' : 'lifting the ban on'} ${a.subject}`, judged)
              if (undom !== null) return undom
            }
          }
          if (a.banned) {
            if (outranked(author, a.subject)) return refuseOutranked(a.subject)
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
          for (const id of a.factIds) {
            const key = domainFactKey(a.domain, id)
            if (a.relation === 'withdraw') next.withdrawn.add(key)
            else next.hidden.set(key, a.height)
          }
          break
        }
        case 'quorum': {
          const refused = governs('setting a quorum')
          if (refused !== null) return refused
          if (regs.quorum !== null && !byQuorum) return reject('AUTHORITY_QUORUM_REQUIRED', 'only the quorum itself changes the quorum: propose it')
          next.quorum = a.quorum
          if (a.quorum === null) next.proposals.clear()
          break
        }
        case 'propose': {
          if (next.quorum === null) return reject('AUTHORITY_MALFORMED', 'this page has no quorum: its holders act directly')
          if (!quorumApproves(genesis, regs, author) && !keyringVotes(genesis, regs, author, a.assertions)) return reject('AUTHORITY_UNAUTHORIZED', "only an approver of the page's quorum proposes")
          if (a.expiresAtMs <= nowMs || a.expiresAtMs > nowMs + MAX_PROPOSAL_TTL_MS) {
            return reject('AUTHORITY_MALFORMED', `a proposal lapses after now and within ${MAX_PROPOSAL_TTL_MS} ms`)
          }
          const id = proposalIdOf(genesis.logId, a.nonce, a.assertions)
          if (next.proposals.has(id)) return reject('AUTHORITY_MALFORMED', 'this proposal is already pending')
          queueProposal(next.proposals, id, {
            assertions: a.assertions, nonce: a.nonce, proposer: author, proposerKey: approverKey(regs, author),
            proposedAtMs: nowMs, expiresAtMs: a.expiresAtMs, endorsers: [author],
          }, nowMs)
          const failed = settle(id)
          if (failed !== null) return failed
          break
        }
        case 'endorse': {
          const p = next.proposals.get(a.proposalId)
          if (p === undefined) return reject('AUTHORITY_PROPOSAL_UNKNOWN', 'no such pending proposal')
          if (nowMs > p.expiresAtMs) return reject('AUTHORITY_PROPOSAL_EXPIRED', 'the proposal lapsed')
          if (!quorumApproves(genesis, regs, author) && !keyringVotes(genesis, regs, author, p.assertions)) return reject('AUTHORITY_UNAUTHORIZED', "only an approver of the page's quorum endorses")
          if (!p.endorsers.includes(author)) next.proposals.set(a.proposalId, { ...p, endorsers: [...p.endorsers, author] })
          const failed = settle(a.proposalId)
          if (failed !== null) return failed
          break
        }
        case 'withdraw_proposal': {
          const p = next.proposals.get(a.proposalId)
          if (p === undefined) return reject('AUTHORITY_PROPOSAL_UNKNOWN', 'no such pending proposal')
          if (!isMember(genesis, regs, author, at) || approverKey(regs, author) !== p.proposerKey) {
            return reject('AUTHORITY_UNAUTHORIZED', 'only its proposer withdraws a proposal')
          }
          next.proposals.delete(a.proposalId)
          break
        }
        case 'guardians': {
          const refused = governs('setting recovery guardians')
          if (refused !== null) return refused
          const old = next.guardians
          // The previous keyring leaves as a removed device does (its groups need a new epoch), its requests with it
          if (old !== null) removeDevice(old.keyringHex)
          next.recoveryRequests.clear()
          next.guardians = null
          if (a.guardians === null) break
          const k = a.guardians.keyringHex
          if (next.revoked.has(k) || next.devices.has(deviceSubjectOf(k))) {
            return reject('AUTHORITY_MALFORMED', 'a recovery keyring is a fresh key')
          }
          const keyring = deviceSubjectOf(k)
          enrol(keyring, k)
          putGrant(keyring, 'reader', PAGE)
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
            const attested = t !== undefined && genesis.trustedIssuers.includes(t.issuerHex) &&
              t.issuedAtMs - genesis.maxAttestationSkewMs <= nowMs && nowMs <= t.expiresAtMs &&
              verifyJoinAttestation(t.issuerHex, { logId: genesis.logId, deviceHex: author, accountId: account, issuedAtMs: t.issuedAtMs, expiresAtMs: t.expiresAtMs, groups: t.groups ?? [] }, t.signatureHex)
            if (known !== account && !attested) {
              return reject('AUTHORITY_RECOVERY_ACCOUNT', 'only a device signed in as the recovered account asks its guardians')
            }
          }
          // A request already pending stays as it is: a retry neither restarts its delay nor drops its shares
          if (next.recoveryRequests.has(author)) break
          const queued = queueRecoveryRequest(next.recoveryRequests, author, {
            wrapKeyHex: a.wrapKeyHex, requestedAtMs: nowMs, ...(a.label !== undefined ? { label: a.label } : {}), shares: {},
          }, next.guardians.delayMs, nowMs)
          if (!queued) return reject('AUTHORITY_RECOVERY_REQUESTS_FULL', `the log holds ${MAX_RECOVERY_REQUESTS} pending recovery requests`)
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
          enrol(device, a.principalHex)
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
          const who = accountSubject(a.accountId)
          if (a.accountId === genesis.creatorAccountId || next.accounts.get(genesis.creatorPublicKeyHex) === a.accountId) {
            return reject('AUTHORITY_UNAUTHORIZED', 'nobody removes the person who made the page')
          }
          const devices = [...(memberIndex(next).devices.get(who)?.keys() ?? [])].map(d => next.devices.get(d)!).filter(d => !next.revoked.has(d)).sort()
          if (approvedAccount(next, author) !== a.accountId) {
            let refused = need('admit', PAGE, 'removing a person') ?? dominate(who, `removing ${a.accountId}`)
            for (const d of devices) refused ??= dominate(deviceSubjectOf(d), `removing ${a.accountId}`)
            if (refused !== null) return refused
          }
          for (const d of devices) if (outranked(author, d)) return refuseOutranked(d)
          if (devices.length === 0 && (memberIndex(next).memberOf.get(who) ?? []).length === 0) return reject('AUTHORITY_MALFORMED', `${a.accountId} is not on this page`)
          for (const d of devices) removeDevice(d)
          for (const [keyring, o] of [...next.keyringOwners]) if (o.accountId === a.accountId) removeDevice(keyring)
          takeAll(who)
          for (const [device, q] of [...next.joinRequests]) if (q.accountId === a.accountId) next.joinRequests.delete(device)
          next.joinGroups.delete(a.accountId)
          next.displayNames.delete(displayNameKey('', a.accountId))
          next.removedPeople.set(a.accountId, nowMs)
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
        case 'signers_ask':
        case 'signers_say': {
          const out = applySigners(genesis.logId, next, factId ?? computeFactId(fact), me.slice(4), a, nowMs)
          if (typeof out === 'string') break
          if ('code' in out) return reject(out.code, out.reason)
          const finality = ordersAfter(next, out.orders, out.step, nowMs)
          if ('code' in finality) return reject(finality.code, finality.reason)
          for (const [domain, segments] of finality) {
            const refused = Object.hasOwn(out.orders, domain) ? finalityRefusal(next, domain, segments.at(-1)!.verifier, nowMs + 1) : null
            if (refused !== null) return refused
            next.domainFinality.set(domain, segments)
          }
          if (Object.keys(out.orders).length > 0) refinalized = true
          break
        }
        case 'refresh': {
          if (!isJoined(next, author)) return reject('AUTHORITY_UNAUTHORIZED', 'only members write seats anew')
          for (const who of a.people.length > 0 ? a.people.map(holderOf) : [holderOf(me)]) again.add(who)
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
        case 'domain_finality': {
          const refused = governs("changing a domain's finality")
          if (refused !== null) return refused
          if (next.isSealed('finality', a.domain)) return reject('AUTHORITY_SEALED', `the finality of ${a.domain} is sealed`)
          const segments = next.domainFinality.get(a.domain)
          if (segments === undefined) return reject('AUTHORITY_UNKNOWN_DOMAIN', `no domain ${a.domain}`)
          const named = finalityRefusal(next, a.domain, a.verifier, nowMs + 1)
          if (named !== null) return named
          if (whoOrders(a.verifier) !== whoOrders(segments.at(-1)!.verifier)) return reject('SIGNERS_BY_STEP', `who orders ${a.domain} changes by a step of the log's signers`)
          next.domainFinality.set(a.domain, withSegment(segments, { from: nowMs + 1, verifier: a.verifier, step: { number: next.signers.step.number, hash: next.signers.step.hash } }))
          refinalized = true
          break
        }
        case 'domain_uses': {
          const refused = governs('changing the registry names a domain uses')
          if (refused !== null) return refused
          if (next.isSealed('uses', a.domain)) return reject('AUTHORITY_SEALED', `the registry names of ${a.domain} are sealed`)
          const finality = next.domainFinality.get(a.domain)
          if (finality === undefined) return reject('AUTHORITY_UNKNOWN_DOMAIN', `no domain ${a.domain}`)
          for (const name of a.uses) {
            if (registryAt(next, name, nowMs + 1) === undefined) return reject('REGISTRY_NAME_UNKNOWN', `no registry entry ${name}`)
          }
          // The finality verifier in force from then on stays listed
          const verifier = segmentAt(finality, nowMs + 1)?.verifier.verifier
          if (verifier !== undefined) {
            const unlisted = usesRefusal(a.uses, verifier, a.domain)
            if (unlisted !== null) return unlisted
          }
          next.domainUses.set(a.domain, withSegment(next.domainUses.get(a.domain) ?? [], { from: nowMs + 1, uses: [...a.uses] }))
          break
        }
        case 'domain_privacy': {
          const refused = governs("changing a domain's privacy")
          if (refused !== null) return refused
          if (next.isSealed('privacy', a.domain)) return reject('AUTHORITY_SEALED', `the privacy of ${a.domain} is sealed`)
          const segments = next.domainPrivacy.get(a.domain)
          if (segments === undefined) return reject('AUTHORITY_UNKNOWN_DOMAIN', `no domain ${a.domain}`)
          if (a.domain === AUTHORITY_DOMAIN) return reject('AUTHORITY_MALFORMED', 'the authority domain stays public')
          next.domainPrivacy.set(a.domain, withSegment(segments, { from: nowMs + 1, privacy: a.privacy }))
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
          // copy: the per-register caches (state, evaluation, indexes, delegations) must not keep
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
      }
    }
    return null
  }
  // A proposal whose endorsing approver accounts reached the threshold applies now, atomically with
  // the fact, judged with every gated capability held
  const settle = (id: string): AuthorityRejected | null => {
    const p = next.proposals.get(id)!
    if (next.quorum === null) return null
    const accounts = endorsing(genesis, regs, p)
    if (accounts.size < next.quorum.threshold) return null
    next.proposals.delete(id)
    votedKeyring = p.endorsers.find(d => keyringVotes(genesis, regs, d, p.assertions))
    agreed = [...accounts].some(k => k !== approverKey(regs, p.proposer))
    // The quorum's consent is what applies it: a proposer that has since left acts through the
    // approver whose endorsement reached the threshold
    const actor = isJoined(regs, p.proposer) ? p.proposer : author
    const proposer = deviceSubjectOf(actor)
    const state = withQuorumCaps(before, proposer, gatedCaps(next.quorum))
    const failed = run(p.assertions, actor, { state, holds: (cap, target = PAGE) => canOn(state, proposer, cap, target, at), byQuorum: true })
    votedKeyring = undefined
    agreed = false
    if (failed !== null) return reject(failed.code, `proposal ${id}: ${failed.reason}`)
    appliedProposal = true
    return null
  }
  // While the page has a quorum, a gated capability is a proposal's: a device that would exercise
  // it alone (a holder, or an approver) is told to propose it
  let quorumRequired = false
  const direct = (cap: string, target: string = PAGE): boolean => {
    const allowed = canOn(before, me, cap, target, at)
    if (regs.quorum === null || !regs.quorum.gated.includes(cap) || !(allowed || quorumApproves(genesis, regs, author))) return allowed
    quorumRequired = true
    return false
  }
  const failed = run(ruled, author, { state: before, holds: direct, byQuorum: false })
  if (failed !== null) {
    return quorumRequired ? reject('AUTHORITY_QUORUM_REQUIRED', `${failed.reason}: this page's governance acts by quorum, so propose it`) : failed
  }

  if (pendingJoin !== undefined) {
    const join = pendingJoin
    // What the device would hold once signed in as its account (its organization groups included)
    const signedIn = guestState(before, me, join.account, join.groups)
    const who = accountSubject(join.account)
    const named = namedOnPage(before, who)
    // An invitation gives its role once. Whoever lost that role since asks for approval, where the page has that, or needs a new invitation
    const gives = redeemed !== undefined && !redeemed.given
    const reads = canOn(signedIn, me, 'read', PAGE, at) || canOn(before, me, 'read', PAGE, at) || gives
    // Let in before for this very account: another one is a new question
    const settled = next.devices.has(me) && next.accounts.get(author) === join.account
    const held = !settled && joinWaits(next, signedIn, me, at)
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
      })
    } else {
      enrol(me, author)
      if (!settled) next.settledJoins.set(author, false)
      next.removedPeople.delete(join.account)
      bind(author, join.account)
      setOrganizations(join.account, join.groups)
      if (gives) giveInvited(redeemed!.inviteId, who, redeemed!.role)
    }
  }

  const shared = refinalized || [...enrolled, ...given].some(s => ordersDomain(next, s)) ? orderingKeyRefusal(genesis, regs, next) : null
  if (shared !== null) return shared
  // A passkey or recovery code that counts for who signs goes by a step only: else a stolen device would take both from the owner at once
  const gone = (r: AuthorityRegisters, key: string): boolean => { const hex = r.devices.get(`pid:${key}`); return hex !== undefined && (r.revoked.has(hex) || r.banned.has(hex)) }
  if (Object.keys(next.signers.proofs).some(key => gone(next, key) && !gone(regs, key))) return reject('SIGNERS_BY_STEP', "one of the owner's proofs goes by a step of who signs, and by nothing else")

  // What nobody lists gets more only by the quorum (see QuorumConfig). Most facts change nothing a right comes by
  const guarded = regs.quorum !== null && next.quorum !== null && !appliedProposal && regs.quorum.gated.some(isGatedSubject) && !sameWays(regs, next)
    ? unlisted(regs.quorum, regs, before, next) : null
  // Precompute pre-advance `before` queries while `fold.liveLookup` still reflects `regs`.
  const heldBefore = guarded === null ? null : heldBySubjects(before, guarded)
  const wasGovernable = !governSealed() && governable(before)
  // Whoever may not take another's keyring back does not do it by taking its `admit` away either, now
  // or from a nearer end on: it is what its person comes back with
  const lettingIn = regs.keyringOwners.size === 0 ? [] : ruled.flatMap(a => endedBy(regs, a, at)).flatMap(({ subject, fromMs }) => {
    const governs = canOn(before, me, 'govern', PAGE, at)
    if (governs && regs.quorum?.gated.includes('govern') !== true) return []
    const own = approvedAccount(regs, author), below = cameInThrough(regs.returned, author)
    const key = subjectKind(subject) === 'device' ? regs.devices.get(subject) : undefined
    return (key !== undefined ? [key] : subjectKind(subject) === 'device' ? [] : [...regs.keyringOwners.keys()]).filter(keyring => {
      const accountId = regs.keyringOwners.get(keyring)?.accountId
      return accountId !== undefined && accountId !== own && keyring !== author && !below.has(keyring) && next.keyringScopes.has(keyring) &&
        canOn(before, deviceSubjectOf(keyring), 'admit', PAGE, fromMs)
    }).map(keyring => ({ subject: deviceSubjectOf(keyring), fromMs, governs }))
  })
  for (const group of rotated) next.staleGroups.delete(group)
  // Readers before this fact are judged at the authority time of the last accepted one: a grant or
  // membership whose `until` passed since then narrowed read as a revocation does, and the first
  // fact past it marks the group, the same on every replica
  const beforeAt = Math.min(regs.timeMs, at)
  const mayNarrow = narrowed || ruled.some(a => NARROWING.has(a.relation)) || expiryPassed(endsOf(regs), beforeAt, at)
  const checkNarrowingGroups = next.groups.size > 0 && mayNarrow
  let priorGroupReaders: Map<string, string[]> | undefined
  if (checkNarrowingGroups && fold !== undefined) {
    priorGroupReaders = new Map()
    const principals = authorityPrincipals(regs)
    for (const group of next.groups.keys()) {
      if (rotated.has(group) || next.staleGroups.has(group) || isCircle(group)) continue
      const target = `keys:${group}`
      const readers: string[] = []
      for (const hex of principals) {
        const subject = deviceSubjectOf(hex)
        if (canOn(before, subject, 'read', target, beforeAt)) readers.push(subject)
      }
      if (readers.length > 0) priorGroupReaders.set(group, readers)
    }
  }

  if (!next.tookGuests) next.tookGuests = opensGuestWrites(next)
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
  // Who reads the page no longer is in no circle either. Each circle that lost or gained somebody needs a new key
  if (next.circles !== regs.circles || (next.circles.size > 0 && mayNarrow)) {
    const settled = settleCircles(regs.circles, next.circles, id => next.devices.has(`pid:${id}`) && canOn(after, `pid:${id}`, 'read', PAGE, at))
    if (settled.stranger !== undefined) return refuseAfter('AUTHORITY_UNAUTHORIZED', `${settled.stranger.slice(0, 16)} does not read this page, so it is in no circle`)
    next.circles = settled.circles
    // (a key its maker may not hold any more is no new one)
    for (const id of settled.changed) if (next.groups.has(id) && (!rotated.has(id) || next.circles.get(id)?.has(deviceSubjectOf(author).slice(4)) !== true)) next.staleGroups.add(id)
  }
  // The non-bricking probe: a fact that leaves no one governing for good is refused (unless the
  // authority is sealed: then nothing changes it anyway)
  if (wasGovernable && !governable(after)) {
    return refuseAfter('AUTHORITY_UNGOVERNABLE', 'this would leave no one governing the page')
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
  // (delegated cuts this fact relays, grants that expired) is never this fact's to refuse: it is
  // refused only for approvers its own assertions take away.
  if (next.quorum !== null) {
    const approvers = quorumApproverAccounts(genesis, next).size
    if (approvers < next.quorum.threshold && (regs.quorum !== next.quorum || approvers < sourcedApprovers(genesis, regs, next))) {
      return refuseAfter('AUTHORITY_QUORUM_LOCKOUT', `the quorum needs ${next.quorum.threshold} approvers' accounts and this would leave ${approvers}: a person counts once, with all their devices and keyrings`)
    }
  }
  if (guarded !== null) {
    const held = heldBySubjects(after, guarded), invites = guarded.invited ? openInvites(next, at) : []
    const more = widened(heldBefore!, held, at) ?? invitesMore(regs, next, before, after, guarded, invites, at) ??
      (letsInUnseen(regs, next) && (held.size > 0 || invites.length > 0) ? 'people nobody has listed entry without approval' : null)
    if (more !== null) return refuseAfter('AUTHORITY_QUORUM_REQUIRED', `this would give ${more}, which only the page's quorum does: propose it`)
  }
  // Making a device an approver is governance too (see QuorumConfig): outside a proposal, a device
  // becomes one, or counts for another account, only by an account the host attested for it (where
  // the page takes its word), or by the delegated cuts this fact relays (their source's decision)
  if (regs.quorum !== null && next.quorum !== null && !appliedProposal) {
    const relayed = withRelayedCuts(regs, next)
    const counts = (r: AuthorityRegisters, d: string, key: string): boolean => quorumApproves(genesis, r, d) && approverKey(r, d) === key
    for (const d of membersOf(genesis, next)) {
      if (!quorumApproves(genesis, next, d)) continue
      const key = approverKey(next, d)
      if (counts(regs, d, key) || counts(relayed, d, key) || recovered.has(d)) continue
      // (a request this fact answered: also where the device is let in as that account by hand)
      const attested = !trustsSignIn(next) ? undefined : next.settledJoins.has(d) ? next.accounts.get(d) : regs.joinRequests.get(d)?.accountId
      if (attested !== undefined && key === `account:${attested}`) continue
      return refuseAfter('AUTHORITY_QUORUM_REQUIRED', `this would make device ${d.slice(0, 16)} an approver of the page's quorum (${key}): propose it`)
    }
  }
  // A group whose current key a member held before this fact and does not now (removed, a grant
  // revoked or expired, a group left) needs a new epoch, unless this fact started one. Only a fact
  // that can narrow read, or the first one past an expiry, looks: a write never pays for the roster.
  if (checkNarrowingGroups) {
    if (priorGroupReaders !== undefined) {
      for (const [group, readers] of priorGroupReaders) {
        const target = `keys:${group}`
        for (const subject of readers) {
          if (!canOn(after, subject, 'read', target, at)) {
            next.staleGroups.add(group)
            break
          }
        }
      }
    } else {
      for (const group of next.groups.keys()) {
        if (rotated.has(group) || next.staleGroups.has(group) || isCircle(group)) continue
        const target = `keys:${group}`
        for (const hex of authorityPrincipals(regs)) {
          const subject = deviceSubjectOf(hex)
          if (canOn(before, subject, 'read', target, beforeAt) && !canOn(after, subject, 'read', target, at)) {
            next.staleGroups.add(group)
            break
          }
        }
      }
    }
  }
  const full = settleRights(genesis, regs, next, after, { id: hexToBytes(factId ?? computeFactId(fact)), fresh, again, secrets, offered, anew, declared })
  if (full !== null) return refuseAfter('AUTHORITY_SEAT_FULL', `${full} would have more than ${MAX_SLOTS} devices, groups and roles of its own`)
  if (assertions.every(a => a.relation === 'refresh') && [...again].every(who => next.seats.get(who) === regs.seats.get(who))) {
    return refuseAfter('AUTHORITY_MALFORMED', 'nothing has ended in these seats')
  }
  // The pinned hooks of the rule set in force at the fact's position narrow what the rules allowed:
  // each answers 1 or the fact is refused, the same way on every replica. Only a page that binds
  // hooks pays for them (compiled once per body, on first use).
  const hooks = segmentAt(regs.authorityRules, nowMs)?.hooks
  if (hooks !== undefined) {
    if (hooks.authorize !== undefined) {
      if (!hookAuthorizes(authorityHook('authorize', hooks.authorize), genesis.logId, regs, fact, nowMs)) {
        return refuseAfter('AUTHORITY_HOOK_REFUSED', 'the authority rules\' authorize hook refused this fact')
      }
    }
    if (hooks.post !== undefined) {
      if (!hookAcceptsPost(authorityHook('post', hooks.post), genesis.logId, regs, next, fact, nowMs)) {
        return refuseAfter('AUTHORITY_HOOK_REFUSED', 'the authority rules\' post hook refused the registers this fact leaves')
      }
    }
  }
  return { ok: true, registers: next, evaluation }
}

/**
 * Compile, asynchronously, the hook bodies `facts` bind (`authority_rules`) and `registers` hold, so
 * the fold (synchronous) finds each compiled instead of compiling it there (docs/KERNEL_WORKER.md,
 * "Compiling WebAssembly"). Only a body that stands for its ref is compiled (the cache is keyed by
 * ref); one the fold would refuse is left to it, since the fold decides every outcome. Throws only when this device could not check a
 * release's evidence (`HostFaultError`): the fold would take it for evidence that grants nothing.
 */
// Bound to the exact signed bytes. A decoded fact must prepare its evidence again after transport.
const preparedReleases = new WeakMap<SignedFact, { id: string; cuts: Map<string, number> }>()

function preparedCut(fact: SignedFact, ref: string, cut?: ExportedViewCut): number | undefined {
  const receipt = preparedReleases.get(fact)
  return receipt?.id === computeFactId(fact) ? receipt.cuts.get(bytesToHex(encodeKernelCbor([ref, cut ?? null]))) : undefined
}

async function prepareRelease(fact: SignedFact, a: AuthorityAssertion): Promise<void> {
  const cut = a.relation === 'import' && a.cut?.v === 2 && a.cut.auth?.kind === 'observation' ? a.cut : undefined
  const evidence = a.relation === 'track_activate' ? a.finality : a.relation === 'import' && cut ? a.proofs?.observation : undefined
  if (!evidence || fact.target.kind !== 'log') return
  const id = computeFactId(fact)
  const { verifyReleaseEvidence } = await import('./release-observation.js')
  try {
    const time = await verifyReleaseEvidence(evidence, fact.target.logId, cut)
    if (time === null || id !== computeFactId(fact)) return
    const previous = preparedReleases.get(fact)
    const cuts = previous?.id === id ? previous.cuts : new Map<string, number>()
    cuts.set(bytesToHex(encodeKernelCbor([evidence.ref, cut ?? null])), time)
    preparedReleases.set(fact, { id, cuts })
  } catch (error) {
    // An incomplete or malformed bundle of evidence grants nothing. One that this device could not check decides nothing
    throwHostFault(error)
  }
}

export async function prepareAuthorityHooks(source: {
  readonly facts?: readonly SignedFact[]
  readonly registers?: Pick<AuthorityRegistersRecord, 'authorityRules'>
}): Promise<void> {
  const bodies: [AuthorityHookKind, AuthorityHookBody][] = []
  const take = (hooks: { readonly authorize?: AuthorityHookBody; readonly post?: AuthorityHookBody } | undefined) => {
    if (hooks?.authorize !== undefined) bodies.push(['authorize', hooks.authorize])
    if (hooks?.post !== undefined) bodies.push(['post', hooks.post])
  }
  for (const segment of source.registers?.authorityRules ?? []) take(segment.hooks)
  for (const fact of source.facts ?? []) {
    for (const part of fact.parts) {
      if (part.kind !== 'assertion') continue
      if (part.relation === 'import' || part.relation === 'track_activate') {
        const assertion = partToAssertion(part)
        if (assertion) await prepareRelease(fact, assertion)
      }
      if (part.relation !== 'authority_rules') continue
      const a = partToAssertion(part)
      if (a?.relation === 'authority_rules') take(a.hooks)
    }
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
 * the delegated cuts it relays (what their sources decided) applied.
 */
function sourcedApprovers(genesis: AuthorityGenesis, base: AuthorityRegisters, next: AuthorityRegisters): number {
  return Math.min(quorumApproverAccounts(genesis, base).size, quorumApproverAccounts(genesis, withRelayedCuts(base, next)).size)
}

/** `base` with only the delegated cuts `next` relays applied: what the delegations' sources decided. */
function withRelayedCuts(base: AuthorityRegisters, next: AuthorityRegisters): AuthorityRegisters {
  const sourced = base.clone()
  for (const alias of base.delegations.keys()) {
    const imp = next.imports.get(alias)
    if (imp !== undefined) sourced.imports.set(alias, imp)
  }
  return sourced
}

/** What a right can come to a set of people by: where none of it changed, none holds more. */
const waysOf = (r: AuthorityRegisters) => [r.grants, r.groupMembers, r.roleDefs, r.cuts, r.imports, r.invites, r.bindings, r.domainPrivacy]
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

function unlisted(quorum: QuorumConfig, before: AuthorityRegisters, state: AuthorityState, after: AuthorityRegisters): Unlisted {
  // Every organization is each one the page names; one it does not name holds what everybody does
  const orgs = !quorum.gated.includes(EVERY_ORG) ? []
    : [...[...after.grants.values()].map(g => g.subject), ...[...after.groupMembers.values()].map(m => m.member)].filter(s => subjectKind(s) === 'org')
  // Elsewhere than where something is granted or cut off, or a topic changed its domain, somebody holds what they hold on the target above
  const targets = new Set<string>([PAGE])
  for (const r of [before, after]) {
    for (const g of r.grants.values()) targets.add(g.target)
    for (const t of r.cuts) targets.add(t)
  }
  for (const [topic, b] of after.bindings) {
    const was = state.domainOfTopic(topic)
    if (was !== undefined && was !== b.domain) targets.add(`topic:${topic}`)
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

/** Rebuild the registers from a log's authority facts in settled order, skipping rejected ones. */
export function replayAuthority(
  genesis: AuthorityGenesis,
  facts: readonly { readonly fact: SignedFact; readonly timeMs: number }[],
): { readonly registers: AuthorityRegisters; readonly evaluation: ReferenceResult; readonly rejected: number } {
  let regs = AuthorityRegisters.initial(genesis)
  const fold = new AuthorityFoldSession(genesis, regs)
  const placeholder = undefined as unknown as ReferenceResult
  let rejected = 0
  for (const { fact, timeMs } of facts) {
    const res = applyAuthorityFact(genesis, regs, placeholder, fact, timeMs, false, fold)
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
// means (lockbox storage, checkpoints, subscriptions, notice delivery, exported views, deletion).
// The signer must hold the capability the action names; each nonce is accepted once.
// ---------------------------------------------------------------------------

export type HostRequestAction =
  | 'store_lockboxes'
  | 'pull'
  | 'publish_export'
  | 'delete_log'
  | 'restore_log'
  | 'put_content'
  | 'boot'
  | 'signal_poll'
  | 'fetch_lockbox'
  | 'list_lockboxes'
  | 'lockbox_presence'

export interface SignedHostRequest<B = unknown> {
  readonly action: HostRequestAction
  readonly logId: string
  readonly body: B
  readonly issuedAtMs: number
  readonly nonce: string
  readonly signer: Uint8Array
  readonly signature: Uint8Array
}

const HOST_REQUEST_DOMAIN = utf8('chronolog/host-request/v3:')

function hostRequestMessage(req: Omit<SignedHostRequest, 'signature'>): Uint8Array {
  const encoded = encodeKernelCbor({
    action: req.action,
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

export function signHostRequest<B>(params: {
  readonly action: HostRequestAction
  readonly logId: string
  readonly body: B
  readonly issuedAtMs: number
  readonly signer: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }
}): SignedHostRequest<B> {
  const unsigned = {
    action: params.action,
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
