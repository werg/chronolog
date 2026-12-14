import { verifyExportedViewCut, type ExportedViewCut } from './log-signatures.js'
/** Authority changes are signed facts with notary receipts. Replay in receipt-time and fact-id order derives the registers used by admission. */
import { bytesToHex, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import {
  analyzeProgram,
  ATTESTED_ADMISSION_RULES,
  DatalogEnginePoisonedError,
  IncrementalDatalogViews,
  OPEN_ADMISSION_RULES,
  parseProgram,
  vInt,
  vString,
} from '@chronolog/datalog'
import type { AnalyzedProgram, DatalogTuple, DatalogValue, EvaluatorHooks, ReferenceResult } from '@chronolog/datalog'
import { decodeKernelCbor, encodeKernelCbor, signFact, verifySignedFact } from '@chronolog/kernel'
import type { FactPart, SignedFact } from '@chronolog/kernel'
import { ProllyMemoryTree, prollyTreeRoot } from '@chronolog/prolly'
import {
  domainPrivacyProblem,
  GENESIS_POSITION,
  laneProblem,
  presetOf,
  RULE_SOURCE_MAX_BYTES,
  segmentAt,
  STANDARD_RULES,
  verifierBindingProblem,
} from './domain-records.js'
import { checkInlineProgram, PROGRAM_INLINE_MAX_BYTES } from './program-bodies.js'
import type { DomainPrivacy, DomainRecord, OrderingLane, VerifierBinding } from './log-session-types.js'

export const AUTHORITY_DOMAIN = 'authority' as const

export type AuthorityRole = 'owner' | 'admin' | 'key-courier' | 'writer' | 'reader'
const ROLES: ReadonlySet<string> = new Set(['owner', 'admin', 'key-courier', 'writer', 'reader'])
/** The role order of the preset's `role_implies` chain: a role holds every weaker one. */
const ROLE_RANK: Readonly<Record<AuthorityRole, number>> = { owner: 4, admin: 3, 'key-courier': 2, writer: 1, reader: 0 }
/**
 * Capabilities a seal can freeze. `bind` and `release` seal a topic or branch; `lane`, `finality` and
 * `privacy` a domain's declaration; `registry:<name>` a registry entry and `authority_rules` the rule
 * set, both on the resource `authority` (the authority domain they live in).
 */
export type SealableAction = 'bind' | 'release' | 'lane' | 'finality' | 'privacy' | 'authority_rules' | `registry:${string}`
const SEALABLE: ReadonlySet<string> = new Set(['bind', 'release', 'lane', 'finality', 'privacy', 'authority_rules'])
/** A registry entry's name. */
const REGISTRY_NAME = /^[a-z0-9][a-z0-9._/-]{0,127}$/u
/** Whether `action` on `resource` is a seal a log may state. */
function validSeal(action: string, resource: string): boolean {
  if (action.startsWith('registry:')) return REGISTRY_NAME.test(action.slice('registry:'.length)) && resource === AUTHORITY_DOMAIN
  if (action === 'authority_rules') return resource === AUTHORITY_DOMAIN
  return SEALABLE.has(action)
}
const MODULE_REF = /^cas:sha256-[0-9a-f]{64}$/u

/** A topic's on-log program binding. */
export interface BindRegister {
  readonly topic: string
  readonly domain: string
  readonly module: string
  readonly exportName: string
  readonly imports: Readonly<Record<string, string>>
  readonly builtins: Readonly<Record<string, string>>
  readonly initialState: unknown
  /** The binding's configuration (a JSON value), deep-frozen into the program's `ctx.config`; absent: `null`. */
  readonly config?: unknown
  /** The program's identity: the hash of its module, export, imports, builtins and config. */
  readonly programHash: string
}

/** The program hash a binding names: equal bindings run the same program with the same `ctx.config`. */
export function bindingProgramHash(b: Pick<BindRegister, 'module' | 'exportName' | 'imports' | 'builtins' | 'config'>): string {
  const sorted = (r: Readonly<Record<string, string>>): [string, string][] => Object.entries(r).sort(([a], [b2]) => (a < b2 ? -1 : a > b2 ? 1 : 0))
  const config = b.config ?? null
  return bytesToHex(sha256Sync(encodeKernelCbor(['chronolog/bind/v1', b.module, b.exportName, sorted(b.imports), sorted(b.builtins), ...(config === null ? [] : [config])])))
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
const STRONG_ROLES: ReadonlySet<string> = new Set(['owner', 'admin'])
/** Roles a log may open to anyone (`open_roles`). */
const OPEN_ROLES: ReadonlySet<string> = new Set(['reader', 'writer'])
/** Organization group rules a log keeps at most (`org_group_role`). */
const MAX_ORG_GROUP_RULES = 256

/** The parts of a log's genesis that its authority rules read. */
export interface AuthorityGenesis {
  readonly logId: string
  readonly creatorPublicKeyHex: string
  readonly creatorAccountId?: string
  /** The rule set the log starts under (a CAS ref, `STANDARD_RULES`). */
  readonly authorityRules: string
  /**
   * The initial domain records (the authority domain's included): they seed the lane, finality and
   * privacy registers. Absent: no domain is declared, and domain relations name unknown domains.
   */
  readonly domains?: readonly DomainRecord[]
  readonly trustedIssuers: readonly string[]
  /** Role of a self-admitted account that has no on-log `account_role` (attested admission). */
  readonly defaultSelfAdmitRole: AuthorityRole
  /** Roles any device may take by joining (open admission). */
  readonly openRoles: readonly AuthorityRole[]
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
   * Workspace domain, …): sorted, distinct. A log's `org_group_role` rules give them roles.
   */
  readonly groups?: readonly string[]
}

/** Guest standing permitted to decide derivations (`derivation_deciders`). */
export type DerivationDeciderGuests = 'none' | 'signed-in' | 'anyone'

/**
 * Who may decide derivations on this log (`derivation_deciders`): tied to log roles, optional
 * explicit accounts/principals, and optional guest standing.
 */
export interface DerivationDecidersRegister {
  /** Roles allowed to decide derivations (each role includes every stronger role: owner > admin > key-courier > writer > reader). */
  readonly roles: readonly AuthorityRole[]
  /** Whether guests may decide derivations: `'none'` (default), `'signed-in'`, or `'anyone'` (public free-for-all demos). */
  readonly guests: DerivationDeciderGuests
  /** Optional explicit account IDs allowed to decide derivations. */
  readonly accounts?: readonly string[]
  /** Optional explicit device public keys (lowercase hex) allowed to decide derivations. */
  readonly principals?: readonly string[]
}

/** Input form for `derivation_deciders`: omitted `roles` defaults to `[]`, omitted `guests` defaults to `'none'`. */
export interface DerivationDecidersInput {
  readonly roles?: readonly AuthorityRole[]
  readonly guests?: DerivationDeciderGuests
  readonly accounts?: readonly string[]
  readonly principals?: readonly string[]
}

/** Default per-log derivation decider policy: `writer`+ roles only, all guests excluded. */
export const DEFAULT_DERIVATION_DECIDERS: DerivationDecidersRegister = Object.freeze({
  roles: Object.freeze(['writer'] as const),
  guests: 'none',
})

/** Who may write without joining (`guest_writes`), where, and how much. */
export interface GuestWritesRegister {
  /** `signed-in`: facts carrying a sign-in credential for their key; `anyone`: any key. */
  readonly who: 'signed-in' | 'anyone'
  /** Topics guests may write; null: every topic. */
  readonly topics: readonly string[] | null
  /** Service-enforced intake limits (the sequencer refuses past them); absent fields take defaults. */
  readonly limits?: GuestLimits
}

/** How much guests may write per `windowMs` (counted by the sequencer, `INGRESS_RATE_LIMITED`). */
export interface GuestLimits {
  readonly windowMs?: number
  /** Facts per guest key. A guest's `putContent` batch counts as one fact. */
  readonly perKey?: number
  /** Facts per signed-in account, over all its keys (content batches included). */
  readonly perAccount?: number
  /** Facts by all guests of the log together (content batches included). */
  readonly perLog?: number
  /** Largest guest fact, in encoded bytes. */
  readonly maxFactBytes?: number
}

export const DEFAULT_GUEST_LIMITS: Required<GuestLimits> = Object.freeze({
  windowMs: 60_000,
  perKey: 30,
  perAccount: 60,
  perLog: 600,
  maxFactBytes: 64 * 1024,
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

/** Most fact ids one `withdraw` names. */
export const MAX_WITHDRAW_FACTS = 256
/** Most topics a `guest_writes` names. */
const MAX_GUEST_TOPICS = 256

/** The ban subject of an account. */
export const accountBanSubject = (accountId: string): string => `account:${accountId}`

/** A join attestation as a device carries it to the log (`LogService.issueJoinAttestation`). */
export interface JoinAttestation {
  readonly issuerHex: string
  readonly issuedAtMs: number
  readonly expiresAtMs: number
  readonly signatureHex: string
  readonly groups?: readonly string[]
}

const JOIN_ATTESTATION_DOMAIN = utf8('chronolog/join-attestation/v4:')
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
  })
  const out = new Uint8Array(JOIN_ATTESTATION_DOMAIN.length + encoded.length)
  out.set(JOIN_ATTESTATION_DOMAIN, 0)
  out.set(encoded, JOIN_ATTESTATION_DOMAIN.length)
  return out
}

/**
 * A guest's sign-in credential, carried in each fact it writes as a `credential` evidence part: a
 * join attestation for its key and this log (`LogService.issueJoinAttestation`), which never makes
 * it a member. Evidence, so the fact's intent id is the same with or without it.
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
 * Whether `fact`'s author may write a command to `topic` as a guest under `regs` (`guest_writes`),
 * at authority time `timeMs`: the account its credential names, `null` for anyone's write, or
 * `undefined` when it may not. Replicas decide this from the fact itself; the service only checks first.
 */
/** Clock-skew tolerance on guest attestation `issuedAtMs` across stateless edge PoPs (expiry remains strict). */
const GUEST_ATTESTATION_CLOCK_SKEW_MS = 30_000

/**
 * Whether `fact` carries valid guest standing to write `topic` under `regs` (`guest_writes`) at
 * authority time `timeMs`: returns `{ account, displayName? }` (`account: null` for anonymous
 * `anyone` writes) or `undefined` when not permitted.
 */
export function guestStanding(
  genesis: Pick<AuthorityGenesis, 'logId' | 'trustedIssuers'>,
  regs: Pick<AuthorityRegisters, 'guestWrites' | 'banned'>,
  fact: Pick<SignedFact, 'author' | 'parts' | 'target'>,
  topic: string,
  timeMs: number,
): { readonly account: string | null; readonly displayName?: string } | undefined {
  const g = regs.guestWrites
  if (g === null || (g.topics !== null && !g.topics.includes(topic))) return undefined
  if (fact.target.kind !== 'log' || fact.target.logId !== genesis.logId) return undefined
  const authorHex = bytesToHex(fact.author)
  if (regs.banned.has(authorHex)) return undefined
  const c = credentialOf(fact)
  if (c !== null && timeMs + GUEST_ATTESTATION_CLOCK_SKEW_MS >= c.issuedAtMs && timeMs <= c.expiresAtMs && credentialVerifies(genesis, authorHex, c)) {
    if (regs.banned.has(accountBanSubject(c.accountId))) return undefined
    // A signed-in guest may write under a name it chose (or stay anonymous: none)
    const name = guestNameOf(fact)
    return { account: c.accountId, ...(name !== null ? { displayName: name } : {}) }
  }
  return g.who === 'anyone' ? { account: null } : undefined
}

/**
 * Whether `authorHex` may upload public CAS content (`putContent`) as a guest under `regs`
 * (`guest_writes`) at authority time `timeMs`: returns the verified account (`null` for `anyone`)
 * or `undefined` when not permitted.
 */
export function guestContentStanding(
  genesis: Pick<AuthorityGenesis, 'logId' | 'trustedIssuers'>,
  regs: Pick<AuthorityRegisters, 'guestWrites' | 'banned'>,
  authorHex: string,
  rawCredential: unknown,
  timeMs: number,
): { readonly account: string | null } | undefined {
  const g = regs.guestWrites
  if (g === null) return undefined
  if (regs.banned.has(authorHex)) return undefined
  if (rawCredential !== null && typeof rawCredential === 'object') {
    const r = rawCredential as Record<string, unknown>
    const groups = r['groups'] === undefined ? [] : r['groups']
    if (
      isStr(r['accountId']) && isStr(r['issuerHex']) && isInt(r['issuedAtMs']) && isInt(r['expiresAtMs']) &&
      isStr(r['signatureHex']) && Array.isArray(groups) && groups.every(isStr) && validOrgGroups(groups)
    ) {
      const c: { readonly accountId: string } & JoinAttestation = {
        accountId: r['accountId'],
        issuerHex: r['issuerHex'],
        issuedAtMs: r['issuedAtMs'],
        expiresAtMs: r['expiresAtMs'],
        signatureHex: r['signatureHex'],
        ...(groups.length > 0 ? { groups } : {}),
      }
      if (timeMs + GUEST_ATTESTATION_CLOCK_SKEW_MS >= c.issuedAtMs && timeMs <= c.expiresAtMs && credentialVerifies(genesis, authorHex, c)) {
        if (regs.banned.has(accountBanSubject(c.accountId))) return undefined
        return { account: c.accountId }
      }
    }
  }
  return g.who === 'anyone' ? { account: null } : undefined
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
  } catch {
    return false
  }
}

// ---------------------------------------------------------------------------
// Authority assertions
// ---------------------------------------------------------------------------

export type AuthorityAssertion =
  /** Admit a principal directly with a role (needs `admit`; `admin` for owner and admin roles). */
  | { readonly relation: 'admit'; readonly principalHex: string; readonly role: AuthorityRole; readonly accountId?: string }
  /** Remove a device (itself, or with `admit`; `admin` to remove an owner or admin). */
  | { readonly relation: 'revoke_device'; readonly principalHex: string }
  /** Set the role a self-admitting account receives. */
  /**
   * Give an account a role for every device it signs in with, or take it away (`role: null`). An
   * account's devices then hold what their other sources give them (delegation, org groups, the
   * default join role).
   */
  | { readonly relation: 'account_role'; readonly accountId: string; readonly role: AuthorityRole | null }
  /** Self-admission by the signing device, carrying an issuer's join attestation. */
  | {
      readonly relation: 'join'
      readonly accountId: string
      readonly issuerHex: string
      readonly issuedAtMs: number
      readonly expiresAtMs: number
      readonly signatureHex: string
      /** The organization groups the attestation names (sorted, distinct). */
      readonly groups?: readonly string[]
    }
  /** Join by the signing device with one of the log's open roles (`open_roles`). */
  | { readonly relation: 'open_join'; readonly role: AuthorityRole }
  /**
   * The roles any device may take by joining (needs `admin`): `reader` and `writer` at most. A
   * device that joined openly holds its role only while that role stays open.
   */
  | { readonly relation: 'open_roles'; readonly roles: readonly AuthorityRole[] }
  /**
   * Writes without joining (needs `admin`): a device that holds no `write` may still send commands
   * to `topics` (null: every topic) as a guest, `signed-in` when its fact carries a credential (a
   * join attestation for its key, `credential` evidence part), `anyone` without one. `null` stops
   * them. Guests never bind, upgrade or assert authority, and folds tell them apart (`ctx.guest`).
   */
  | { readonly relation: 'guest_writes'; readonly guestWrites: GuestWritesRegister | null }
  /**
   * Who may decide derivations on this log (needs `admin`): roles (with hierarchy), optional
   * explicit accounts/principals, and optional guest standing (`none` | `signed-in` | `anyone`).
   * `null` resets to the default (`writer`+ roles only, guests excluded).
   */
  | { readonly relation: 'derivation_deciders'; readonly derivationDeciders: DerivationDecidersInput | null }
  | { readonly relation: 'history_retention'; readonly retention: HistoryRetention | null }
  /**
   * Stop a guest key or an account (`account:<id>`) from writing as a guest or joining (needs
   * `admin`), or lift the ban (`banned: false`). Members leave with `revoke_device`.
   */
  | { readonly relation: 'ban'; readonly subject: string; readonly banned: boolean }
  /**
   * Withdraw facts (needs `admin`): replicas fold them as if never sent, the service stops serving
   * and keeping them, and they are never sequenced again. State they changed already is restored
   * by an administrator's checkpoint that leaves them out (`rebase`).
   */
  | { readonly relation: 'withdraw'; readonly factIds: readonly string[] }
  /**
   * The role devices of accounts in organization group `group` get when they join with an
   * attestation naming the group (needs `admin`; `admin` and `owner` are never given this way).
   * `null` removes the rule, and with it the role it gave.
   */
  | { readonly relation: 'org_group_role'; readonly group: string; readonly role: AuthorityRole | null }
  /**
   * An invitation (needs `admit`; `admin` for strong roles): whoever holds the secret seed of
   * `publicKeyHex` admits up to `maxUses` devices with `role` until `expiresAtMs` (authority time).
   */
  /** `accountDigest` (sha256 hex of an account id, `inviteAccountDigest`) binds it to whoever signs in as that account. */
  | { readonly relation: 'invite'; readonly publicKeyHex: string; readonly role: AuthorityRole; readonly maxUses: number; readonly expiresAtMs: number; readonly accountDigest?: string }
  /** Withdraw an invitation (needs `admit`). */
  | { readonly relation: 'revoke_invite'; readonly inviteId: string }
  /** Join with an invitation: the invite key's signature over this log, the invite and the signing device. */
  | { readonly relation: 'redeem'; readonly inviteId: string; readonly signatureHex: string }
  /**
   * Start epoch `epoch` of key group `group` (needs `admit`). `epoch` is the next one (a new group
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
  /**
   * List more pseudonyms for a started epoch (needs `admit`), for members added mid-epoch. The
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
      /** The source log's genesis (`{ logId, creatorPublicKeyHex, ... }`); required to declare. Its creator signs every cut. */
      readonly sourceGenesis?: SourceGenesis
      readonly cut: ExportedViewCut
      /**
       * What changed in a `chronolog-delegation-view/v1` view since the cut the import holds (since
       * an empty view when it holds none, or is declared afresh): applied to the held grants they
       * must give the cut's view root. `partial` stages them for the same cut, to be completed by a
       * later fact (a large first import spans several). An import a `delegate` rule names
       * advances only with them.
       */
      readonly grants?: DelegationViewChanges
    }
  /**
   * Let the current cut of import `alias` (a delegation view, imported with its grants) give roles
   * on this log (needs `admin`): each device it lists holds its listed role, at most `maxRole`,
   * while it stays listed and this log has not removed it. `maxStalenessMs` lapses the delegation
   * while the cut's source time is older than that at authority time. `null` removes the rule.
   */
  | { readonly relation: 'delegate'; readonly alias: string; readonly maxRole: DelegableRole | null; readonly maxStalenessMs?: number }
  /**
   * Bind `topic` in `domain` to a pinned program (needs `bind`; refused once `bind` on the topic is
   * sealed). `module` is a content address (`cas:sha256-<hex>`) resolved against `imports`;
   * `initialState` is the topic's state before its first command.
   */
  | {
      readonly relation: 'bind'
      readonly topic: string
      readonly domain: string
      readonly module: string
      readonly exportName: string
      readonly imports: Readonly<Record<string, string>>
      readonly builtins: Readonly<Record<string, string>>
      readonly initialState: unknown
      /** The program's `ctx.config` (`isBindConfig`); part of its program hash. */
      readonly config?: unknown
    }
  /**
   * Seal a capability on a resource for good (needs `admin`): `bind` on a topic freezes its
   * program, so no later `bind` or `upgrade` of it is accepted. Seals are never lifted.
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
  /** Report a notice whose tags do not match its pinned notification view (needs `read`). */
  | { readonly relation: 'bad_notice'; readonly group: string; readonly senderHex: string; readonly factHash: string; readonly viewHash: string }
  /** Confirm a reported bad notice after recomputing it (needs `read`). */
  | { readonly relation: 'bad_notice_confirm'; readonly group: string; readonly senderHex: string; readonly factHash: string }
  /**
   * Publish a release on a branch (needs `bind`: it deploys code): the `chronolog-tree/v1` root of
   * its files, its HTML entry, and each file's content hash, size and media type. It replaces the
   * branch's release; a later one replaces it.
   */
  | { readonly relation: 'release'; readonly branch: string; readonly treeRoot: string; readonly entry: string; readonly files: Readonly<Record<string, ReleaseFile>> }
  /** Withdraw a branch's release (needs `bind`). */
  | { readonly relation: 'unrelease'; readonly branch: string }
  /**
   * Route a participant key to a branch (needs `admin`): `account:<id>`, `pk:<hex>`, `invite:<id>`,
   * `link:<id>`, or `default` for everyone else. `branch` null removes the route.
   */
  | { readonly relation: 'route'; readonly key: string; readonly branch: string | null }
  /**
   * How signed-in devices join: `attested` admits a device on its host attestation; `approval`
   * turns each attested device into a join request an admitter approves (`admit`) or declines.
   * Requiring approval needs `admit`; lifting it needs `admin` on a person's device (not an agent
   * or hosted account).
   */
  | { readonly relation: 'admission_mode'; readonly mode: AdmissionMode }
  /** The role the owner account's self-admitted devices get (needs `admin`, an owner's; `owner` by default). */
  | { readonly relation: 'owner_grant'; readonly role: AuthorityRole }
  | { readonly relation: 'approval_scope'; readonly scope: ApprovalScope }
  /** Decline a device's join request (needs `admit`). */
  | { readonly relation: 'decline_join'; readonly principalHex: string }
  /**
   * Let a signed-in device's join request in with no fixed role (needs `admit`; `admin` when what
   * it inherits now is admin or owner): it becomes a settled join of its attested account (and the
   * organization groups its attestation named), so it holds whatever its sources give it now and
   * later (its account's role, a delegation, an organization group rule, the default join role) and
   * nothing once they give none. An invite's role on the request is not applied. `admit` with a
   * role approves with that fixed role instead.
   */
  | { readonly relation: 'approve_join'; readonly principalHex: string }
  /**
   * The role a host-attested sign-in gets when nothing names its account (needs `admin`, so it is
   * quorum-gated; never `owner`). The genesis `defaultSelfAdmitRole` until set. `null`: a sign-in
   * gets a role only from its account's role, the owner grant, a delegation, an organization group
   * rule or an open role; one none of them gives a role waits as a join request, as under
   * approval, and a device whose sources stop giving a role holds none.
   */
  | { readonly relation: 'default_join_role'; readonly role: AuthorityRole | null }
  /**
   * Who holds a key group's keys (needs `admin`): members delivering keys seal the group's epochs
   * only to members its policy admits, a group's epoch is started only by such a member, and a
   * narrower policy marks the group for rotation. `null` removes the policy (every reader holds the
   * group again). A group without a policy is every reader's.
   */
  | { readonly relation: 'group_policy'; readonly group: string; readonly policy: GroupPolicy | null }
  /**
   * Who may read a published branch (needs `admin`), as a page host serves it: everyone, signed-in
   * members, or the readers it names (accounts, device keys, links and invites); `hidden` answers
   * others as if the branch did not exist. `null` removes the policy (everyone reads the branch).
   * The host enforces it (a service-enforced read rule); a branch's data is the log's either way.
   */
  | { readonly relation: 'branch_policy'; readonly branch: string; readonly policy: BranchPolicy | null }
  /**
   * Put the log's governance under a quorum, change it, or (`null`) let administrators act alone
   * again (needs `admin`; while a quorum is set, only a proposal changes it). A quorum the log's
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
   * Name the log's recovery guardians, replace them, or (`null`) clear them (needs `admit`, and
   * `admin` when the recovery role, or the role of the guardians it replaces, is admin; the role is
   * never more than the setter's own). See `LogGuardiansConfig`. The previous recovery keyring is
   * removed in the same fact, its pending requests with it.
   */
  | { readonly relation: 'guardians'; readonly guardians: LogGuardiansConfig | null }
  /**
   * Ask the guardians to recover the log's recovery role onto the signing device (any device the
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
   * secret can sign as): the requesting device gets the recovery role (an existing stronger role
   * stays), the guardians' account and its wrap key, once the request holds shares of at least the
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
   * Rotate a domain's ordering lane (needs `admin`; refused once `lane` on the domain is sealed).
   * Only `authored-order` is supported so far (`DOMAIN_LANE_UNSUPPORTED`).
   */
  | { readonly relation: 'domain_lane'; readonly domain: string; readonly lane: OrderingLane }
  /** Rotate what makes a domain final (needs `admin`; refused once `finality` on the domain is sealed). */
  | { readonly relation: 'domain_finality'; readonly domain: string; readonly verifier: VerifierBinding }
  /**
   * Rotate what an application domain exposes, for facts authored after it (needs `admin`; refused
   * once `privacy` on the domain is sealed). The authority domain stays public.
   */
  | { readonly relation: 'domain_privacy'; readonly domain: string; readonly privacy: DomainPrivacy }
  /**
   * Name a program in one of the log's registries (needs `admin`; refused once `registry:<name>` is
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
   * Bind the authority rule set and its hooks (needs `admin`; refused once `authority_rules` is
   * sealed on `authority`). A non-standard rule set carries its source inline, hooks their wasm.
   */
  | {
      readonly relation: 'authority_rules'
      readonly rules: string
      readonly source?: string
      readonly hooks?: { readonly authorize?: AuthorityHookBody; readonly post?: AuthorityHookBody }
    }

/** The log's program registries (docs/SOVEREIGN_DOMAINS.md §4). */
export type RegistryKind = 'interpreter' | 'proof' | 'finality' | 'rules' | 'hook'
const REGISTRY_KINDS: ReadonlySet<string> = new Set(['interpreter', 'proof', 'finality', 'rules', 'hook'])
/** A hook's program, inline in its `authority_rules` fact. */
export interface AuthorityHookBody { readonly ref: string; readonly wasm: Uint8Array }

/** A domain's lane from `from` on (`domain_lane`; the genesis seeds the first). */
export interface LaneSegment { readonly from: number; readonly lane: OrderingLane }
/** A domain's finality binding from `from` on (`domain_finality`). */
export interface FinalitySegment { readonly from: number; readonly verifier: VerifierBinding }
/** A domain's privacy from `from` on (`domain_privacy`). */
export interface PrivacySegment { readonly from: number; readonly privacy: DomainPrivacy }
/** A registry entry from `from` on (`registry_entry`). */
export interface RegistrySegment { readonly from: number; readonly registry: RegistryKind; readonly ref: string; readonly profile: string }
/** The authority rule set (and its hooks' refs) from `from` on (`authority_rules`). */
export interface AuthorityRulesSegment {
  readonly from: number
  readonly rules: string
  readonly hooks?: { readonly authorize?: string; readonly post?: string }
}

/** The finality binding in force for `domain` at `position`, or undefined for a domain the registers do not know. */
export function domainFinalityAt(regs: Pick<AuthorityRegistersRecord, 'domainFinality'>, domain: string, position: number): VerifierBinding | undefined {
  return segmentAt(regs.domainFinality?.get(domain), position)?.verifier
}
/** The privacy in force for `domain` at `position`. */
export function domainPrivacyAt(regs: Pick<AuthorityRegistersRecord, 'domainPrivacy'>, domain: string, position: number): DomainPrivacy | undefined {
  return segmentAt(regs.domainPrivacy?.get(domain), position)?.privacy
}
/** The lane in force for `domain` at `position`. */
export function domainLaneAt(regs: Pick<AuthorityRegistersRecord, 'domainLane'>, domain: string, position: number): OrderingLane | undefined {
  return segmentAt(regs.domainLane?.get(domain), position)?.lane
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
 * Who approves governance under a quorum: members holding one of `roles` or a stronger role, members
 * signed in as one of `accounts`, and the device keys `principals`. Removed devices never approve.
 *
 * `roles` are `admin` or `owner` only (`QUORUM_APPROVER_ROLES`; a lower role is malformed): only
 * granting those is governance, so day-to-day admissions, invites and open joins never mint an
 * approver. A role a delegation gives makes an approver only of a device signed in with a
 * host-attested account, counted as that account: the gated `delegate` lets the source name who
 * holds it, and a source listing device keys mints no votes.
 */
export interface QuorumApprovers {
  readonly roles?: readonly AuthorityRole[]
  readonly accounts?: readonly string[]
  readonly principals?: readonly string[]
}

/**
 * M-of-N governance (`quorum`), off by default: then a device holding `admin` acts alone, as ever.
 *
 * While a quorum is set, every assertion whose check needs the `admin` capability is a proposal's
 * to make, never one device's: `admit`, `account_role` and `invite` of the owner or admin role (and
 * re-admitting a removed device, or binding a device to an account the log grants by name),
 * `revoke_device` and `revoke_invite` of an owner or admin, lifting `admission_mode` approval,
 * widening `approval_scope`, `owner_grant`, `default_join_role`, `open_roles`, `org_group_role`,
 * `group_policy`, `branch_policy`, `route`, `seal`, `delegate`, `approve_join` of a device that
 * inherits owner or admin, and `quorum` itself. Day-to-day work stays direct: attested,
 * open and invited joins, admitting, inviting and removing readers, writers and key couriers,
 * declining join requests, requiring approval, key group epochs and wrap keys, and what `bind`
 * covers (bindings, imports and releases; seal a topic's `bind` to freeze its program).
 *
 * A `propose` by an approver records the assertions; approvers `endorse` it. At the endorsement
 * (or proposal) that brings the distinct accounts among its currently eligible endorsers to
 * `threshold` (a device without an account counts as itself, so several devices of one person count
 * once), its assertions apply atomically in that fact, each checked as if an administrator (the
 * proposer's device) authored it: the approvers together act as one administrator, whatever their own
 * roles. A fact that would leave fewer eligible approver accounts than `threshold` is refused.
 *
 * Making a device an approver is governance too. An ordinary fact (one that applies no proposal) is
 * refused (`AUTHORITY_QUORUM_REQUIRED`) if a device becomes an approver, or counts for another
 * account, unless it counts for the account the sign-in service attested for that very device (its
 * own attested join, or the attested join request an admitter approves), the quorum names its
 * device key, or the delegated cuts the fact relays made it one (the source's decision, which the
 * gated `delegate` consented to). So `admit` binding a key to an approver account is a proposal's.
 *
 * Residual trust: the quorum counts accounts as the sign-in service attests them. A host attesting
 * a device for an approver account casts that account's vote (one person's devices still count
 * once). A log that trusts no host for its votes names its approvers by device key (`principals`).
 */
export interface QuorumConfig {
  readonly threshold: number
  readonly approvers: QuorumApprovers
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

/** The roles a quorum may name as approvers: those only governance grants. */
const QUORUM_APPROVER_ROLES: readonly AuthorityRole[] = ['admin', 'owner']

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
  'join', 'open_join', 'redeem', 'wrap_key', 'bad_notice', 'bad_notice_confirm', 'group_epoch', 'group_pseudonyms',
  'propose', 'endorse', 'withdraw_proposal',
  'recovery_request', 'recovery_share', 'recover', 'display_name',
])
/** Whether `a` may be part of a proposal. */
export function isProposable(a: AuthorityAssertion): boolean {
  return !NOT_PROPOSABLE.has(a.relation)
}

/** A proposal's id: the hash of the log, its nonce and its canonical assertions. */
export function proposalIdOf(logId: string, nonce: string, assertions: readonly AuthorityAssertion[]): string {
  return bytesToHex(sha256Sync(encodeKernelCbor(['chronolog/proposal/v1', logId, nonce, assertions.map(assertionToPart)])))
}

/** A quorum in canonical form (sorted, deduplicated, empty lists left out), or null when malformed. */
export function parseQuorum(raw: unknown): QuorumConfig | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const v = raw as Record<string, unknown>
  if (Object.keys(v).some(k => k !== 'threshold' && k !== 'approvers')) return null
  if (!isInt(v.threshold) || v.threshold < 1 || v.threshold > MAX_QUORUM_THRESHOLD) return null
  const a = v.approvers
  if (a === null || typeof a !== 'object' || Array.isArray(a)) return null
  const r = a as Record<string, unknown>
  if (Object.keys(r).some(k => k !== 'roles' && k !== 'accounts' && k !== 'principals')) return null
  const approvers: { -readonly [K in keyof QuorumApprovers]: QuorumApprovers[K] } = {}
  for (const key of ['roles', 'accounts', 'principals'] as const) {
    if (r[key] === undefined) continue
    if (key === 'roles' && (!Array.isArray(r[key]) || (r[key] as unknown[]).some(x => !QUORUM_APPROVER_ROLES.includes(x as AuthorityRole)))) return null
    // Device keys are ML-DSA-65 public keys in hex
    const list = key === 'principals' ? sortedStrings(r[key], x => /^[0-9a-f]+$/u.test(x), 4096) : sortedStrings(r[key], key === 'roles' ? x => isRole(x) : undefined)
    if (list === null) return null
    if (list.length > 0) (approvers as Record<string, unknown>)[key] = list
  }
  if (Object.keys(approvers).length === 0) return null
  return { threshold: v.threshold, approvers }
}

function canonicalQuorum(quorum: QuorumConfig): QuorumConfig {
  const parsed = parseQuorum(quorum)
  if (parsed === null) {
    const roles = (quorum as { readonly approvers?: { readonly roles?: unknown } }).approvers?.roles
    const lower = Array.isArray(roles) && roles.some(r => !QUORUM_APPROVER_ROLES.includes(r as AuthorityRole))
    throw new Error(lower ? `AUTHORITY_MALFORMED: a quorum's approver roles are ${QUORUM_APPROVER_ROLES.join(' or ')}` : 'AUTHORITY_MALFORMED: invalid quorum')
  }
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
 * derived from a 32-byte recovery secret, `deriveRecoveryKeyring`) is a reader member, sealed every
 * epoch's keys like any member, and the secret is Shamir-split `threshold`-of-N among the guardians,
 * each share sealed to its guardian. A device that lost everything asks (`recovery_request`); each
 * guardian, after checking the request's match code with the person out of band, reseals its share
 * to the device (`recovery_share`), no sooner than `delayMs` after the request settled, so live
 * devices of the account (or an admitter) can `cancel_recovery` first. With `threshold` shares the
 * device rebuilds the secret, derives the keyring, signs `recover` as it (gaining `role`) and adopts
 * the keys sealed to it.
 *
 * The keyring itself only reads and signs `recover` (any other fact it signs is refused,
 * `AUTHORITY_RECOVERY_KEYRING`); `role` is what a recovered device gets, never `owner`. Guardians
 * never see application data. Residual trust: `threshold` guardians together can rebuild the secret
 * and read what the log seals to the keyring; recovering a role still takes the on-log request and
 * its delay, which the account's devices see and can cancel.
 */
export interface LogGuardiansConfig {
  readonly threshold: number
  /** The recovery keyring's ML-DSA-65 key and ML-KEM-768 public key (hex). */
  readonly keyringHex: string
  readonly keyringWrapKeyHex: string
  /** The role a recovered device gets (never `owner`). */
  readonly role: AuthorityRole
  /** How long after a request settles (authority time) guardians may answer it. */
  readonly delayMs: number
  /** Ordered by `shareIndex`. */
  readonly guardians: readonly LogGuardian[]
}

/** The `guardians` register: the config, and the account a recovered device is bound to (the setter's, if any). */
export interface LogGuardiansRegister extends LogGuardiansConfig {
  readonly accountId?: string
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
  const keys = ['threshold', 'keyringHex', 'keyringWrapKeyHex', 'role', 'delayMs', 'guardians']
  if (Object.keys(v).length !== keys.length || keys.some(k => !Object.hasOwn(v, k))) return null
  if (typeof v.keyringHex !== 'string' || !DEVICE_HEX.test(v.keyringHex)) return null
  if (typeof v.keyringWrapKeyHex !== 'string' || !WRAP_KEY_HEX.test(v.keyringWrapKeyHex)) return null
  if (!isRole(v.role) || v.role === 'owner') return null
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
  return { threshold: v.threshold, keyringHex: v.keyringHex, keyringWrapKeyHex: v.keyringWrapKeyHex, role: v.role, delayMs: v.delayMs, guardians }
}

function canonicalGuardians(guardians: LogGuardiansConfig): LogGuardiansConfig {
  const parsed = parseGuardians(guardians)
  if (parsed === null) throw new Error('AUTHORITY_MALFORMED: invalid guardians')
  return parsed
}

/** A `derivation_deciders` register in canonical form, or null when malformed. */
export function parseDerivationDeciders(raw: unknown): DerivationDecidersRegister | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const v = raw as Record<string, unknown>
  if (Object.keys(v).some(k => k !== 'roles' && k !== 'guests' && k !== 'accounts' && k !== 'principals')) return null
  let roles: AuthorityRole[] = []
  if (v['roles'] !== undefined) {
    if (!Array.isArray(v['roles']) || v['roles'].length > 16 || !v['roles'].every(isRole)) return null
    roles = [...new Set(v['roles'])].sort()
  }
  const guestsRaw = v['guests'] ?? 'none'
  if (guestsRaw !== 'none' && guestsRaw !== 'signed-in' && guestsRaw !== 'anyone') return null
  let accounts: string[] | undefined
  if (v['accounts'] !== undefined) {
    if (!Array.isArray(v['accounts']) || v['accounts'].length > 4096 ||
        !v['accounts'].every(a => typeof a === 'string' && a.length > 0 && a.length <= 256)) return null
    const sorted = [...new Set(v['accounts'] as string[])].sort()
    if (sorted.length > 0) accounts = sorted
  }
  let principals: string[] | undefined
  if (v['principals'] !== undefined) {
    if (!Array.isArray(v['principals']) || v['principals'].length > 4096 ||
        !v['principals'].every(p => typeof p === 'string' && DEVICE_HEX.test(p.toLowerCase()))) return null
    const sorted = [...new Set((v['principals'] as string[]).map(p => p.toLowerCase()))].sort()
    if (sorted.length > 0) principals = sorted
  }
  return {
    roles,
    guests: guestsRaw,
    ...(accounts !== undefined ? { accounts } : {}),
    ...(principals !== undefined ? { principals } : {}),
  }
}

function canonicalDerivationDeciders(d: DerivationDecidersInput): DerivationDecidersRegister {
  const parsed = parseDerivationDeciders(d)
  if (parsed === null) throw new Error('AUTHORITY_MALFORMED: invalid derivation_deciders')
  return parsed
}

/** The effective derivation deciders register for `regs` (defaults to `writer`+ roles, no guests). */
export function derivationDecidersOf(regs: Pick<AuthorityRegistersRecord, 'derivationDeciders'>): DerivationDecidersRegister {
  return regs.derivationDeciders ?? DEFAULT_DERIVATION_DECIDERS
}

/**
 * Whether `signerHex` may decide derivations on this log under `regs.derivationDeciders`
 * (defaults to `writer`+ roles only; anonymous and signed-in guests are excluded unless opted in).
 */
export function canDecideDerivation(
  genesis: Pick<AuthorityGenesis, 'logId' | 'trustedIssuers' | 'defaultSelfAdmitRole' | 'creatorPublicKeyHex'>,
  regs: AuthorityRegistersRecord,
  signerHex: string,
  opts?: { readonly fact?: Pick<SignedFact, 'author' | 'parts' | 'target'>; readonly timeMs?: number },
): boolean {
  const key = signerHex.toLowerCase()
  if (regs.banned?.has(key)) return false
  const memberAccount = regs.accounts.get(key) ?? regs.settledJoins.get(key)
  if (memberAccount !== undefined && regs.banned?.has(accountBanSubject(memberAccount))) return false
  let guestAccount: string | null = null
  if (opts?.fact !== undefined) {
    if (bytesToHex(opts.fact.author) !== key) return false
    const c = credentialOf(opts.fact)
    if (opts.timeMs !== undefined && c !== null && opts.timeMs >= c.issuedAtMs &&
        opts.timeMs <= c.expiresAtMs && credentialVerifies(genesis, key, c)) {
      if (regs.banned?.has(accountBanSubject(c.accountId))) return false
      guestAccount = c.accountId
    }
  }
  const policy = derivationDecidersOf(regs)
  if (policy.principals?.includes(key)) return true
  if (memberAccount !== undefined && policy.accounts?.includes(memberAccount)) return true
  const role = effectiveRole(regs, genesis, key)
  if (role !== null && policy.roles.some(r => ROLE_RANK[role] >= ROLE_RANK[r])) return true
  if (regs.guestWrites === null || regs.guestWrites === undefined) return false
  if (opts?.fact !== undefined && (opts.fact.target.kind !== 'log' || opts.fact.target.logId !== genesis.logId)) return false
  if (guestAccount !== null && policy.accounts?.includes(guestAccount)) return true
  if (policy.guests === 'none') return false
  if (policy.guests === 'signed-in') return guestAccount !== null
  if (guestAccount !== null) return true
  return regs.guestWrites.who === 'anyone'
}

/** A `guest_writes` register in canonical form (topics sorted and distinct, limits within range), or null when malformed. */
export function parseGuestWrites(raw: unknown): GuestWritesRegister | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const v = raw as Record<string, unknown>
  if (Object.keys(v).some(k => k !== 'who' && k !== 'topics' && k !== 'limits')) return null
  if (v.who !== 'signed-in' && v.who !== 'anyone') return null
  let topics: string[] | null = null
  if (v.topics !== null && v.topics !== undefined) {
    if (!Array.isArray(v.topics) || v.topics.length === 0 || v.topics.length > MAX_GUEST_TOPICS) return null
    if (!v.topics.every(t => typeof t === 'string' && t.length > 0 && t.length <= 256)) return null
    topics = [...new Set(v.topics as string[])].sort()
  }
  let limits: GuestLimits | undefined
  if (v.limits !== undefined && v.limits !== null) {
    if (typeof v.limits !== 'object' || Array.isArray(v.limits)) return null
    const l = v.limits as Record<string, unknown>
    const out: Record<string, number> = {}
    for (const [k, value] of Object.entries(l)) {
      if (!(k in DEFAULT_GUEST_LIMITS) || !isInt(value) || value < 0) return null
      if (k === 'windowMs' && (value < 1_000 || value > 86_400_000)) return null
      if (k === 'maxFactBytes' && value > 4 * 1024 * 1024) return null
      out[k] = value
    }
    if (Object.keys(out).length > 0) limits = Object.fromEntries(Object.entries(out).sort(([a], [b]) => (a < b ? -1 : 1)))
  }
  return { who: v.who, topics, ...(limits !== undefined ? { limits } : {}) }
}

function canonicalGuestWrites(g: GuestWritesRegister): GuestWritesRegister {
  const parsed = parseGuestWrites(g)
  if (parsed === null) throw new Error('AUTHORITY_MALFORMED: invalid guest_writes')
  return parsed
}

/** A guest's limits with the defaults filled in. */
export function guestLimitsOf(g: GuestWritesRegister): Required<GuestLimits> {
  return { ...DEFAULT_GUEST_LIMITS, ...(g.limits ?? {}) }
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
  readonly role?: AuthorityRole
  /** The organization groups the device's attestation named, for whoever approves it. */
  readonly groups?: readonly string[]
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
function queueJoinRequest(requests: Map<string, JoinRequest>, device: string, request: JoinRequest): void {
  requests.delete(device)
  requests.set(device, request)
  if (request.accountId !== undefined) {
    const key = requesterOf(request)
    const mine = [...requests].filter(([, r]) => requesterOf(r) === key)
    for (const [d] of mine.slice(0, Math.max(0, mine.length - MAX_JOIN_REQUESTS_PER_ACCOUNT))) requests.delete(d)
  }
  while (requests.size > MAX_JOIN_REQUESTS) {
    // Requests are in arrival order: the first requester to reach the top count has the oldest request among them
    const counts = new Map<string, number>()
    for (const r of requests.values()) counts.set(requesterOf(r), (counts.get(requesterOf(r)) ?? 0) + 1)
    const top = Math.max(...counts.values())
    for (const [d, r] of requests) {
      if (counts.get(requesterOf(r)) === top) { requests.delete(d); break }
    }
  }
}

function assertionToPart(a: AuthorityAssertion): FactPart {
  switch (a.relation) {
    case 'admit':
      return { kind: 'assertion', relation: 'admit', tuple: [a.principalHex, a.role, a.accountId ?? null] }
    case 'revoke_device':
      return { kind: 'assertion', relation: 'revoke_device', tuple: [a.principalHex] }
    case 'account_role':
      return { kind: 'assertion', relation: 'account_role', tuple: [a.accountId, a.role ?? ''] }
    case 'join':
      return {
        kind: 'assertion',
        relation: 'join',
        tuple: [a.accountId, a.issuerHex, a.issuedAtMs, a.expiresAtMs, a.signatureHex, (a.groups ?? []).join(',')],
      }
    case 'open_join':
      return { kind: 'assertion', relation: 'open_join', tuple: [a.role] }
    case 'open_roles':
      return { kind: 'assertion', relation: 'open_roles', tuple: [[...a.roles].sort().join(',')] }
    case 'history_retention': {
      const r = a.retention === null ? null : parseHistoryRetention(a.retention)
      if (a.retention !== null && r === null) throw new Error('AUTHORITY_MALFORMED: invalid history_retention')
      return { kind: 'assertion', relation: 'history_retention', tuple: [r === null ? '' : bytesToHex(encodeKernelCbor(r))] }
    }
    case 'guest_writes':
      return { kind: 'assertion', relation: 'guest_writes', tuple: [a.guestWrites === null ? '' : bytesToHex(encodeKernelCbor(canonicalGuestWrites(a.guestWrites)))] }
    case 'derivation_deciders':
      return { kind: 'assertion', relation: 'derivation_deciders', tuple: [a.derivationDeciders === null ? '' : bytesToHex(encodeKernelCbor(canonicalDerivationDeciders(a.derivationDeciders)))] }
    case 'ban':
      return { kind: 'assertion', relation: 'ban', tuple: [a.subject, a.banned ? 1 : 0] }
    case 'withdraw':
      return { kind: 'assertion', relation: 'withdraw', tuple: [[...new Set(a.factIds)].sort().join(',')] }
    case 'org_group_role':
      return { kind: 'assertion', relation: 'org_group_role', tuple: [a.group, a.role ?? ''] }
    case 'invite':
      return { kind: 'assertion', relation: 'invite', tuple: [a.publicKeyHex, a.role, a.maxUses, a.expiresAtMs, ...(a.accountDigest !== undefined ? [a.accountDigest] : [])] }
    case 'revoke_invite':
      return { kind: 'assertion', relation: 'revoke_invite', tuple: [a.inviteId] }
    case 'redeem':
      return { kind: 'assertion', relation: 'redeem', tuple: [a.inviteId, a.signatureHex] }
    case 'group_epoch':
      return { kind: 'assertion', relation: 'group_epoch', tuple: [a.group, a.epoch, a.keyCommitment, a.pseudonyms.join(',')] }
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
          a.sourceGenesis === undefined ? '' : bytesToHex(encodeKernelCbor(a.sourceGenesis)),
          bytesToHex(encodeKernelCbor(a.cut)),
          ...(a.grants !== undefined ? [bytesToHex(encodeKernelCbor(changesToCbor(canonicalChanges(a.grants))))] : []),
        ],
      }
    case 'delegate':
      return { kind: 'assertion', relation: 'delegate', tuple: [a.alias, a.maxRole ?? '', ...(a.maxStalenessMs !== undefined ? [a.maxStalenessMs] : [])] }
    case 'bind':
      return {
        kind: 'assertion',
        relation: 'bind',
        tuple: [a.topic, a.domain, a.module, a.exportName, bytesToHex(encodeKernelCbor({ imports: a.imports, builtins: a.builtins, initialState: a.initialState ?? null, ...(a.config === undefined || a.config === null ? {} : { config: a.config }) }))],
      }
    case 'seal':
      return { kind: 'assertion', relation: 'seal', tuple: [a.action, a.resource] }
    case 'wrap_key':
      return { kind: 'assertion', relation: 'wrap_key', tuple: [a.wrapKeyHex] }
    case 'member_wrap_key':
      return { kind: 'assertion', relation: 'member_wrap_key', tuple: [a.principalHex, a.wrapKeyHex] }
    case 'bad_notice':
      return { kind: 'assertion', relation: 'bad_notice', tuple: [a.group, a.senderHex, a.factHash, a.viewHash] }
    case 'bad_notice_confirm':
      return { kind: 'assertion', relation: 'bad_notice_confirm', tuple: [a.group, a.senderHex, a.factHash] }
    case 'release':
      return { kind: 'assertion', relation: 'release', tuple: [a.branch, a.treeRoot, a.entry, bytesToHex(encodeKernelCbor(sortedFiles(a.files)))] }
    case 'unrelease':
      return { kind: 'assertion', relation: 'unrelease', tuple: [a.branch] }
    case 'route':
      return { kind: 'assertion', relation: 'route', tuple: [a.key, a.branch] }
    case 'admission_mode':
      return { kind: 'assertion', relation: 'admission_mode', tuple: [a.mode] }
    case 'owner_grant':
      return { kind: 'assertion', relation: 'owner_grant', tuple: [a.role] }
    case 'approval_scope':
      return { kind: 'assertion', relation: 'approval_scope', tuple: [a.scope] }
    case 'decline_join':
      return { kind: 'assertion', relation: 'decline_join', tuple: [a.principalHex] }
    case 'approve_join':
      return { kind: 'assertion', relation: 'approve_join', tuple: [a.principalHex] }
    case 'default_join_role':
      if (a.role === 'owner') throw new Error('AUTHORITY_MALFORMED: the default join role is never owner')
      return { kind: 'assertion', relation: 'default_join_role', tuple: [a.role ?? ''] }
    case 'group_policy':
      return { kind: 'assertion', relation: 'group_policy', tuple: [a.group, a.policy === null ? '' : bytesToHex(encodeKernelCbor(canonicalGroupPolicy(a.policy)))] }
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
    case 'display_name':
      return { kind: 'assertion', relation: 'display_name', tuple: [a.displayName ?? ''] }
    case 'domain_lane':
      return { kind: 'assertion', relation: 'domain_lane', tuple: [a.domain, a.lane] }
    case 'domain_finality':
      return { kind: 'assertion', relation: 'domain_finality', tuple: [a.domain, bytesToHex(encodeKernelCbor(a.verifier))] }
    case 'domain_privacy':
      return { kind: 'assertion', relation: 'domain_privacy', tuple: [a.domain, bytesToHex(encodeKernelCbor(a.privacy))] }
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
    out[path] = { hash: f.hash, size: f.size, type: f.type }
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
const isRole = (v: unknown): v is AuthorityRole => typeof v === 'string' && ROLES.has(v)

/** Decode one fact part into an authority assertion, or null when it is not one. */
export function partToAssertion(part: FactPart): AuthorityAssertion | null {
  if (part.kind !== 'assertion') return null
  const t = part.tuple
  switch (part.relation) {
    case 'admit':
      if (t.length !== 3 || !isStr(t[0]) || !isRole(t[1]) || !(t[2] === null || isStr(t[2]))) return null
      return { relation: 'admit', principalHex: t[0], role: t[1], ...(isStr(t[2]) ? { accountId: t[2] } : {}) }
    case 'revoke_device':
      if (t.length !== 1 || !isStr(t[0])) return null
      return { relation: 'revoke_device', principalHex: t[0] }
    case 'account_role':
      if (t.length !== 2 || !isStr(t[0]) || (t[1] !== '' && !isRole(t[1]))) return null
      return { relation: 'account_role', accountId: t[0], role: t[1] === '' ? null : t[1] }
    case 'join': {
      if (t.length !== 6 || !isStr(t[0]) || !isStr(t[1]) || !isInt(t[2]) || !isInt(t[3]) || !isStr(t[4]) || typeof t[5] !== 'string') return null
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
      }
    }
    case 'open_join':
      if (t.length !== 1 || !isRole(t[0])) return null
      return { relation: 'open_join', role: t[0] }
    case 'open_roles': {
      if (t.length !== 1 || typeof t[0] !== 'string') return null
      const roles = t[0] === '' ? [] : t[0].split(',')
      if (!roles.every((r, i) => OPEN_ROLES.has(r) && (i === 0 || roles[i - 1]! < r))) return null
      return { relation: 'open_roles', roles: roles as AuthorityRole[] }
    }
    case 'history_retention': {
      if (t.length !== 1 || typeof t[0] !== 'string') return null
      if (t[0] === '') return { relation: 'history_retention', retention: null }
      let retention: HistoryRetention | null
      try { retention = parseHistoryRetention(decodeKernelCbor(hexToBytes(t[0]))) } catch { return null }
      return retention === null ? null : { relation: 'history_retention', retention }
    }
    case 'guest_writes': {
      if (t.length !== 1 || typeof t[0] !== 'string') return null
      if (t[0] === '') return { relation: 'guest_writes', guestWrites: null }
      let guestWrites: GuestWritesRegister | null
      try { guestWrites = parseGuestWrites(decodeKernelCbor(hexToBytes(t[0]))) } catch { return null }
      return guestWrites === null ? null : { relation: 'guest_writes', guestWrites }
    }
    case 'derivation_deciders': {
      if (t.length !== 1 || typeof t[0] !== 'string') return null
      if (t[0] === '') return { relation: 'derivation_deciders', derivationDeciders: null }
      let derivationDeciders: DerivationDecidersRegister | null
      try { derivationDeciders = parseDerivationDeciders(decodeKernelCbor(hexToBytes(t[0]))) } catch { return null }
      return derivationDeciders === null ? null : { relation: 'derivation_deciders', derivationDeciders }
    }
    case 'ban':
      if (t.length !== 2 || !validBanSubject(t[0]) || (t[1] !== 0 && t[1] !== 1)) return null
      return { relation: 'ban', subject: t[0], banned: t[1] === 1 }
    case 'withdraw': {
      if (t.length !== 1 || typeof t[0] !== 'string' || t[0] === '') return null
      const ids = t[0].split(',')
      if (ids.length > MAX_WITHDRAW_FACTS || !ids.every((id, i) => HEX32.test(id) && (i === 0 || ids[i - 1]! < id))) return null
      return { relation: 'withdraw', factIds: ids }
    }
    case 'org_group_role':
      if (t.length !== 2 || !isStr(t[0]) || !ORG_GROUP.test(t[0]) || !(t[1] === '' || (isRole(t[1]) && !STRONG_ROLES.has(t[1])))) return null
      return { relation: 'org_group_role', group: t[0], role: t[1] === '' ? null : t[1] }
    case 'group_epoch':
      if (t.length !== 4 || !isStr(t[0]) || !isInt(t[1]) || t[1] < 1 || !isStr(t[2]) || typeof t[3] !== 'string') return null
      return { relation: 'group_epoch', group: t[0], epoch: t[1], keyCommitment: t[2], pseudonyms: splitPseudonyms(t[3]) }
    case 'group_pseudonyms':
      if (t.length !== 3 || !isStr(t[0]) || !isInt(t[1]) || !isStr(t[2])) return null
      return { relation: 'group_pseudonyms', group: t[0], epoch: t[1], pseudonyms: splitPseudonyms(t[2]) }
    case 'import':
      if ((t.length !== 5 && t.length !== 6) || !isStr(t[0]) || !isStr(t[1]) || !isStr(t[2]) || typeof t[3] !== 'string' || !isStr(t[4])) return null
      if (t.length === 6 && typeof t[5] !== 'string') return null
      try {
        const cut = decodeKernelCbor(hexToBytes(t[4])) as ExportedViewCut
        const sourceGenesis = t[3] === '' ? undefined : (decodeKernelCbor(hexToBytes(t[3])) as SourceGenesis)
        const grants = t.length === 6 ? changesFromCbor(decodeKernelCbor(hexToBytes(t[5] as string))) : undefined
        if (grants === null) return null
        return {
          relation: 'import',
          alias: t[0],
          sourceLogId: t[1],
          viewName: t[2],
          ...(sourceGenesis !== undefined ? { sourceGenesis } : {}),
          cut,
          ...(grants !== undefined ? { grants } : {}),
        }
      } catch {
        return null
      }
    case 'delegate':
      if ((t.length !== 2 && t.length !== 3) || !isStr(t[0]) || !(t[1] === '' || isDelegableRole(t[1]))) return null
      if (t.length === 3 && (!isInt(t[2]) || t[2] < 1)) return null
      return { relation: 'delegate', alias: t[0], maxRole: t[1] === '' ? null : t[1], ...(t.length === 3 ? { maxStalenessMs: t[2] as number } : {}) }
    case 'bind': {
      if (t.length !== 5 || !isStr(t[0]) || !isStr(t[1]) || !isStr(t[2]) || !MODULE_REF.test(t[2]) || !isStr(t[3]) || !isStr(t[4])) return null
      try {
        const rest = decodeKernelCbor(hexToBytes(t[4])) as { imports?: unknown; builtins?: unknown; initialState?: unknown; config?: unknown }
        if (!isStringRecord(rest.imports) || !isStringRecord(rest.builtins)) return null
        if (rest.config !== undefined && (rest.config === null || !isBindConfig(rest.config))) return null
        return {
          relation: 'bind',
          topic: t[0],
          domain: t[1],
          module: t[2],
          exportName: t[3],
          imports: rest.imports,
          builtins: rest.builtins,
          initialState: rest.initialState ?? null,
          ...(rest.config !== undefined ? { config: rest.config } : {}),
        }
      } catch {
        return null
      }
    }
    case 'invite':
      if ((t.length !== 4 && t.length !== 5) || typeof t[0] !== 'string' || !/^[0-9a-f]{3904}$/u.test(t[0]) || !isStr(t[1]) || !ROLES.has(t[1])
        || !isInt(t[2]) || t[2] < 1 || !isInt(t[3]) || (t.length === 5 && (typeof t[4] !== 'string' || !HEX32.test(t[4])))) return null
      return { relation: 'invite', publicKeyHex: t[0], role: t[1] as AuthorityRole, maxUses: t[2], expiresAtMs: t[3], ...(t.length === 5 ? { accountDigest: t[4] as string } : {}) }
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
    case 'bad_notice':
      if (t.length !== 4 || !t.every(isStr)) return null
      return {
        relation: 'bad_notice',
        group: t[0] as string,
        senderHex: t[1] as string,
        factHash: t[2] as string,
        viewHash: t[3] as string,
      }
    case 'bad_notice_confirm':
      if (t.length !== 3 || !t.every(isStr)) return null
      return { relation: 'bad_notice_confirm', group: t[0] as string, senderHex: t[1] as string, factHash: t[2] as string }
    case 'admission_mode':
      if (t.length !== 1 || (t[0] !== 'attested' && t[0] !== 'approval')) return null
      return { relation: 'admission_mode', mode: t[0] }
    case 'owner_grant':
      if (t.length !== 1 || !isRole(t[0])) return null
      return { relation: 'owner_grant', role: t[0] }
    case 'approval_scope':
      if (t.length !== 1 || (t[0] !== 'unnamed' && t[0] !== 'every')) return null
      return { relation: 'approval_scope', scope: t[0] }
    case 'decline_join':
      if (t.length !== 1 || !isStr(t[0])) return null
      return { relation: 'decline_join', principalHex: t[0] }
    case 'approve_join':
      if (t.length !== 1 || !isStr(t[0])) return null
      return { relation: 'approve_join', principalHex: t[0] }
    case 'default_join_role':
      if (t.length !== 1 || !(t[0] === '' || (isRole(t[0]) && t[0] !== 'owner'))) return null
      return { relation: 'default_join_role', role: t[0] === '' ? null : t[0] }
    case 'group_policy': {
      if (t.length !== 2 || !isStr(t[0]) || typeof t[1] !== 'string') return null
      if (t[1] === '') return { relation: 'group_policy', group: t[0], policy: null }
      let policy: GroupPolicy | null
      try { policy = parseGroupPolicy(decodeKernelCbor(hexToBytes(t[1]))) } catch { return null }
      return policy === null ? null : { relation: 'group_policy', group: t[0], policy }
    }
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
    case 'display_name':
      if (t.length !== 1 || typeof t[0] !== 'string' || (t[0] !== '' && !validDisplayName(t[0]))) return null
      return { relation: 'display_name', displayName: t[0] === '' ? null : t[0] }
    case 'domain_lane':
      // A lane the protocol does not name is malformed; a named but unsupported one is refused when applied
      if (t.length !== 2 || !isStr(t[0]) || (t[1] !== 'authored-order' && t[1] !== 'settled-sequence')) return null
      return { relation: 'domain_lane', domain: t[0], lane: t[1] }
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
  readonly commitments: Map<number, string>
  /** Pseudonym hashes of each epoch: the only keys hidden-author envelopes verify under. */
  readonly pseudonyms: Map<number, ReadonlySet<string>>
}

/** The fields of a log genesis the authority reads; the whole record hashes to the log id. */
export interface SourceGenesis {
  readonly logId: string
  readonly creatorPublicKeyHex: string
  readonly [field: string]: unknown
}

/** A log's id: the hash of every genesis field but `logId`, so no field can be swapped under the same id. */
export function genesisLogId(genesis: { readonly logId?: string; readonly [field: string]: unknown }): string {
  const { logId: _ignored, ...body } = genesis
  return bytesToHex(sha256Sync(concatGenesis(encodeKernelCbor(body))))
}

const GENESIS_DOMAIN = utf8('chronolog/genesis/v3:')
function concatGenesis(body: Uint8Array): Uint8Array {
  const out = new Uint8Array(GENESIS_DOMAIN.length + body.length)
  out.set(GENESIS_DOMAIN, 0)
  out.set(body, GENESIS_DOMAIN.length)
  return out
}

export interface ImportRegister {
  readonly sourceLogId: string
  readonly viewName: string
  /** The key every cut must be signed by: the source log's creator. */
  readonly exporterHex: string
  readonly cutTimeMs: number
  readonly root: string
  /** A delegation view's grants that hold, by view key (imported with its `grants`): the cut's, less those lapsed. */
  readonly grants?: ReadonlyMap<string, DelegationGrant>
  /** The cut's whole grants once some lapsed (else `grants` is the cut): the next import's changes apply to it. */
  readonly cut?: ReadonlyMap<string, DelegationGrant>
  /** The earliest `expiresAtMs` of `grants` (none: no grant expires), so a fact that lapses none looks at none. */
  readonly nextExpiryMs?: number

  /**
   * Changes `author` staged by `partial` imports of the signed export cut (a removal is `null`).
   * Another author's staging, or another cut's, replaces them: one relayer cannot spoil another's.
   */
  readonly staged?: { readonly viewRoot: string; readonly author: string; readonly changes: ReadonlyMap<string, DelegationGrant | null> }
}

// ---------------------------------------------------------------------------
// Delegation views: one log's authority gives roles to devices another log lists
// ---------------------------------------------------------------------------

/** The roles a delegation gives: every role but `owner`. */
export type DelegableRole = Exclude<AuthorityRole, 'owner'>
const isDelegableRole = (v: unknown): v is DelegableRole => isRole(v) && v !== 'owner'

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
  | { readonly accountId: string; readonly deviceHex?: undefined; readonly role: DelegableRole; readonly expiresAtMs?: number }
  | { readonly deviceHex: string; readonly accountId?: undefined; readonly role: DelegableRole; readonly expiresAtMs?: number }

/** A `delegate` rule: the import's grants give roles up to `maxRole`. */
export interface DelegationRegister {
  readonly maxRole: DelegableRole
  readonly maxStalenessMs?: number
}

/** A grant's view key: `account:<id>`, or the device key. */
export function delegationGrantKey(g: DelegationGrant): string {
  return g.accountId !== undefined ? `${ACCOUNT_KEY}${g.accountId}` : g.deviceHex
}

const DEVICE_HEX = /^[0-9a-f]{3904}$/u
const validGrant = (g: DelegationGrant): boolean =>
  typeof g === 'object' && g !== null && isDelegableRole(g.role) &&
  (g.accountId !== undefined
    ? g.deviceHex === undefined && typeof g.accountId === 'string' && g.accountId.length > 0 && g.accountId.length <= 256
    : typeof g.deviceHex === 'string' && DEVICE_HEX.test(g.deviceHex)) &&
  (g.expiresAtMs === undefined || (isInt(g.expiresAtMs) && g.expiresAtMs >= 0))

const grantOf = (key: string, role: DelegableRole, expiresAtMs: number | undefined): DelegationGrant => ({
  ...(key.startsWith(ACCOUNT_KEY) ? { accountId: key.slice(ACCOUNT_KEY.length) } : { deviceHex: key }),
  role,
  ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
})

/** Grants sorted by key, checked: distinct, well formed, at most `MAX_DELEGATION_GRANTS`. Throws otherwise. */
function canonicalGrants(grants: readonly DelegationGrant[]): DelegationGrant[] {
  if (grants.length > MAX_DELEGATION_GRANTS) throw new Error(`AUTHORITY_MALFORMED: a delegation view holds at most ${MAX_DELEGATION_GRANTS} entries`)
  const keyed = grants.map(g => {
    if (!validGrant(g)) throw new Error('AUTHORITY_MALFORMED: a delegation grant names an account or an ML-DSA-65 device key, and a role other than owner')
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
    if (key === null || !isDelegableRole(role) || !(expiresAtMs === null || isInt(expiresAtMs))) return null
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

/** The earliest expiry of `grants` (undefined: none expires). */
function nextExpiry(grants: Iterable<DelegationGrant>): number | undefined {
  let min: number | undefined
  for (const g of grants) if (g.expiresAtMs !== undefined && (min === undefined || g.expiresAtMs < min)) min = g.expiresAtMs
  return min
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
  const k = typeof key === 'string' ? key : new TextDecoder().decode(key)
  let v: unknown
  try {
    v = decodeKernelCbor(value)
  } catch {
    throw new Error(`DELEGATION_VIEW_INVALID: the value for ${k.slice(0, 24)} is not CBOR`)
  }
  const r = (v ?? {}) as { role?: unknown; expiresAtMs?: unknown }
  const g = grantOf(k, r.role as DelegableRole, r.expiresAtMs as number | undefined)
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
const joinedAccountOf = (regs: AuthorityRegistersRecord, principalHex: string): string | undefined =>
  regs.settledJoins.get(principalHex) ?? regs.delegatedJoins?.get(principalHex)

/**
 * The role delegations give `principalHex` (null if none): the strongest of the grants for its
 * device key and for the account it joined as, in the current cuts of delegated imports, each
 * capped at its delegation's `maxRole`. A device this log removed holds none, whatever the source lists.
 */
export function delegatedRole(regs: AuthorityRegistersRecord, principalHex: string): AuthorityRole | null {
  if (regs.delegations === undefined || regs.delegations.size === 0 || regs.revoked.has(principalHex)) return null
  const account = joinedAccountOf(regs, principalHex)
  let best: AuthorityRole | null = null
  for (const [alias, d] of regs.delegations) {
    const grants = regs.imports.get(alias)?.grants
    if (grants === undefined) continue
    for (const g of [grants.get(principalHex), account !== undefined ? grants.get(`${ACCOUNT_KEY}${account}`) : undefined]) {
      if (g !== undefined) best = strongerRole(best, ROLE_ORDER[g.role] <= ROLE_ORDER[d.maxRole] ? g.role : d.maxRole)
    }
  }
  return best
}

/** The role delegations give devices that sign in as `accountId` (null if none). */
export function delegatedAccountRole(regs: AuthorityRegistersRecord, accountId: string): AuthorityRole | null {
  let best: AuthorityRole | null = null
  for (const [alias, d] of regs.delegations ?? []) {
    const g = regs.imports.get(alias)?.grants?.get(`${ACCOUNT_KEY}${accountId}`)
    if (g !== undefined) best = strongerRole(best, ROLE_ORDER[g.role] <= ROLE_ORDER[d.maxRole] ? g.role : d.maxRole)
  }
  return best
}

/** A device holding a role through a delegation: its key, the account it signed in as, and the delegated role. */
export interface DelegatedMember {
  readonly principalHex: string
  readonly accountId?: string
  readonly role: AuthorityRole
}

/**
 * The devices delegations give a role on this log now (listed by key, or signed in as a listed
 * account), with that role (capped at each delegation's `maxRole`); removed devices hold none.
 */
export function delegatedMembers(regs: AuthorityRegistersRecord): DelegatedMember[] {
  const out: DelegatedMember[] = []
  for (const principalHex of [...delegatedDevices(regs)].sort()) {
    const role = delegatedRole(regs, principalHex)
    if (role === null) continue
    const accountId = joinedAccountOf(regs, principalHex)
    out.push({ principalHex, ...(accountId !== undefined ? { accountId } : {}), role })
  }
  return out
}

/** Devices a delegation may give a role: listed device keys, and devices that joined as an account. */
function delegatedDevices(regs: AuthorityRegistersRecord): Set<string> {
  const out = new Set<string>()
  if (regs.delegations === undefined || regs.delegations.size === 0) return out
  let accounts = false
  for (const alias of regs.delegations.keys()) {
    for (const key of regs.imports.get(alias)?.grants?.keys() ?? []) {
      if (key.startsWith(ACCOUNT_KEY)) accounts = true
      else out.add(key)
    }
  }
  if (accounts) {
    for (const device of regs.settledJoins.keys()) out.add(device)
    for (const device of regs.delegatedJoins?.keys() ?? []) out.add(device)
  }
  return out
}

/**
 * Delegated imports whose grants lapsed at authority time `nowMs`: a grant past its `expiresAtMs`,
 * or every grant of a delegation whose cut is older than its `maxStalenessMs`. Returns the imports
 * as they stand without them.
 */
function lapsedImports(regs: AuthorityRegistersRecord, nowMs: number): [string, ImportRegister][] {
  const out: [string, ImportRegister][] = []
  for (const [alias, d] of regs.delegations ?? []) {
    const imp = regs.imports.get(alias)
    if (imp?.grants === undefined || imp.grants.size === 0) continue
    const stale = d.maxStalenessMs !== undefined && nowMs - (imp.cutTimeMs ?? 0) > d.maxStalenessMs
    // Nothing expires before the earliest expiry: a fact looks at no grant until then
    if (!stale && (imp.nextExpiryMs === undefined || nowMs <= imp.nextExpiryMs)) continue
    const kept = stale ? [] : [...imp.grants].filter(([, g]) => g.expiresAtMs === undefined || nowMs <= g.expiresAtMs)
    if (kept.length === imp.grants.size) continue
    const { nextExpiryMs: _, ...rest } = imp
    const later = nextExpiry(kept.map(([, g]) => g))
    out.push([alias, { ...rest, grants: new Map(kept), cut: imp.cut ?? imp.grants, ...(later !== undefined ? { nextExpiryMs: later } : {}) }])
  }
  return out
}

export function keyFingerprint(publicKeyHex: string): string {
  return bytesToHex(sha256Sync(hexToBytes(publicKeyHex)))
}

export interface BadNoticeRecord {
  readonly group: string
  readonly sender: string
  readonly factHash: string
  /** Reporter or confirmer. */
  readonly by: string
}

/** `AuthorityRegisters` as plain maps and sets. */
export interface AuthorityRegistersRecord {
  readonly roles: ReadonlyMap<string, AuthorityRole>
  readonly accounts: ReadonlyMap<string, string>
  readonly accountRoles: ReadonlyMap<string, AuthorityRole>
  readonly settledJoins: ReadonlyMap<string, string>
  readonly openJoins: ReadonlyMap<string, AuthorityRole>
  readonly revoked: ReadonlySet<string>
  readonly groups: ReadonlyMap<string, GroupEpochRegister>
  readonly imports: ReadonlyMap<string, ImportRegister>
  readonly badNotices: ReadonlyMap<string, BadNoticeRecord>
  readonly badNoticeConfirms: ReadonlyMap<string, BadNoticeRecord>
  readonly bindings?: ReadonlyMap<string, BindRegister>
  readonly seals?: ReadonlySet<string>
  readonly wrapKeys?: ReadonlyMap<string, string>
  readonly invites?: ReadonlyMap<string, InviteRegister>
  readonly releases?: ReadonlyMap<string, ReleaseRegister>
  readonly routes?: ReadonlyMap<string, string>
  readonly admissionMode?: AdmissionMode
  readonly ownerGrant?: AuthorityRole
  readonly approvalScope?: ApprovalScope
  readonly joinRequests?: ReadonlyMap<string, JoinRequest>
  readonly groupPolicies?: ReadonlyMap<string, GroupPolicy>
  readonly staleGroups?: ReadonlySet<string>
  readonly branchPolicies?: ReadonlyMap<string, BranchPolicy>
  /** Roles anyone may join with (`open_roles`); the genesis's until changed. */
  readonly openRoles?: readonly AuthorityRole[]
  /** Organization group rules (`org_group_role`): group to role. */
  readonly orgGroupRoles?: ReadonlyMap<string, AuthorityRole>
  /** The organization groups each self-admitted device's attestation named when it joined. */
  readonly joinGroups?: ReadonlyMap<string, readonly string[]>
  /** The log's governance quorum (`quorum`); none: administrators act alone. */
  readonly quorum?: QuorumConfig | null
  /** Pending governance proposals by id. */
  readonly proposals?: ReadonlyMap<string, ProposalRegister>
  /** Delegation rules (`delegate`) by import alias. */
  readonly delegations?: ReadonlyMap<string, DelegationRegister>
  /**
   * Devices whose attested join a delegation let in past approval, with their account: they hold a
   * role only while a delegation lists the account (or their key).
   */
  readonly delegatedJoins?: ReadonlyMap<string, string>
  /** The role a sign-in gets when nothing names its account (`default_join_role`); absent: the genesis's. */
  readonly defaultJoinRole?: AuthorityRole | null | undefined
  /** The log's recovery guardians (`guardians`); absent: none. */
  readonly guardians?: LogGuardiansRegister | null
  /** Pending recovery requests by requesting device. */
  readonly recoveryRequests?: ReadonlyMap<string, RecoveryRequestRegister>
  /** Writes without joining (`guest_writes`); absent: none. */
  readonly guestWrites?: GuestWritesRegister | null
  /** Who may decide derivations (`derivation_deciders`); absent: `writer`+ roles only, no guests. */
  readonly derivationDeciders?: DerivationDecidersRegister | null
  /** How much history the service keeps (`history_retention`); absent: the default. */
  readonly historyRetention?: HistoryRetention | null
  /** Banned guest keys and accounts (`ban`). */
  readonly banned?: ReadonlySet<string>
  /** Withdrawn facts (`withdraw`). */
  readonly withdrawn?: ReadonlySet<string>
  /** Members' display names, by `displayNameKey`. */
  readonly displayNames?: ReadonlyMap<string, string>
  /** Each domain's lane segments (`domain_lane`), seeded from the genesis. */
  readonly domainLane?: ReadonlyMap<string, readonly LaneSegment[]>
  /** Each domain's finality segments (`domain_finality`), seeded from the genesis. */
  readonly domainFinality?: ReadonlyMap<string, readonly FinalitySegment[]>
  /** Each domain's privacy segments (`domain_privacy`), seeded from the genesis. */
  readonly domainPrivacy?: ReadonlyMap<string, readonly PrivacySegment[]>
  /** Registry entries' segments by name (`registry_entry`). */
  readonly registry?: ReadonlyMap<string, readonly RegistrySegment[]>
  /** The authority rule set's segments (`authority_rules`), seeded from the genesis. */
  readonly authorityRules?: readonly AuthorityRulesSegment[]
}

/**
 * Who holds a key group (`group_policy`). A member is admitted when no `excludeAccountPrefixes`
 * entry prefixes its account and any of the rest names it: its role or a weaker one (`roles`: owner >
 * admin > key-courier > writer > reader), the log's owner
 * account (`owners`: an account with the on-log owner role, and the creator), its account
 * (`accounts`), its device key (`principals`, by `keyFingerprint`: an ML-DSA-65 key is 3,904 hex,
 * its fingerprint 64), or a prefix of its account (`accountPrefixes`).
 */
export interface GroupPolicy {
  readonly roles?: readonly AuthorityRole[]
  readonly owners?: boolean
  readonly accounts?: readonly string[]
  readonly principals?: readonly string[]
  readonly accountPrefixes?: readonly string[]
  readonly excludeAccountPrefixes?: readonly string[]
}

const MAX_POLICY_ENTRIES = 64
const FINGERPRINT = /^[0-9a-f]{64}$/u
const sortedStrings = (v: unknown, valid: (x: string) => boolean = () => true, maxLength = 256): string[] | null =>
  Array.isArray(v) && v.length <= MAX_POLICY_ENTRIES && v.every(x => typeof x === 'string' && x.length > 0 && x.length <= maxLength && valid(x))
    ? [...new Set(v as string[])].sort()
    : null

/** A policy in canonical form (sorted, deduplicated, empty fields left out), or null when malformed. */
export function parseGroupPolicy(raw: unknown): GroupPolicy | null {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return null
  const v = raw as Record<string, unknown>
  const known = new Set(['roles', 'owners', 'accounts', 'principals', 'accountPrefixes', 'excludeAccountPrefixes'])
  if (Object.keys(v).some(k => !known.has(k))) return null
  const out: { -readonly [K in keyof GroupPolicy]: GroupPolicy[K] } = {}
  for (const key of ['roles', 'accounts', 'principals', 'accountPrefixes', 'excludeAccountPrefixes'] as const) {
    if (v[key] === undefined) continue
    const list = sortedStrings(v[key], key === 'roles' ? x => isRole(x) : key === 'principals' ? x => FINGERPRINT.test(x) : undefined)
    if (list === null) return null
    if (list.length > 0) (out as Record<string, unknown>)[key] = list
  }
  if (v.owners !== undefined) {
    if (typeof v.owners !== 'boolean') return null
    if (v.owners) out.owners = true
  }
  return out
}

function canonicalGroupPolicy(policy: GroupPolicy): GroupPolicy {
  const parsed = parseGroupPolicy(policy)
  if (parsed === null) throw new Error('AUTHORITY_MALFORMED: invalid group policy')
  return parsed
}

/**
 * Who may read a published branch (`branch_policy`), in the shape `@chronolog/protocol`'s
 * `evaluateBranchRead` reads: `read.mode` `all` (everyone), `members` (signed-in participants) or
 * `restricted` (administrators, the owner and the readers named: `accounts`, device `keys`,
 * `links` such as `invite:<id>`, attested org `groups`); `hidden` answers others as not found. A
 * `personal` branch belongs to `owner` (its account or device key), who always reads it.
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

/** The role a member holds: admitted, joined openly, self-admitted for its account, or delegated (the strongest). */
export function effectiveRole(regs: AuthorityRegistersRecord, genesis: Pick<AuthorityGenesis, 'defaultSelfAdmitRole'>, principalHex: string): AuthorityRole | null {
  return roleOf(regs, defaultJoinRoleOf(regs, genesis), principalHex, true)
}

/** The role a sign-in gets when nothing names its account: the `default_join_role` register, else the genesis's (null: none). */
export function defaultJoinRoleOf(regs: AuthorityRegistersRecord, genesis: Pick<AuthorityGenesis, 'defaultSelfAdmitRole'>): AuthorityRole | null {
  return regs.defaultJoinRole === undefined ? genesis.defaultSelfAdmitRole : regs.defaultJoinRole
}

/**
 * The role a device signing in as `account` (with organization `groups`) would hold now: its
 * account's (the owner grant for an owner account) or the default join role, an organization group
 * rule, a delegation (of its key or its account), an open join, or an admitted role. Null: none.
 */
function signInRole(regs: AuthorityRegistersRecord, defaultRole: AuthorityRole | null, device: string, account: string, groups: readonly string[]): AuthorityRole | null {
  const named = regs.accountRoles.get(account)
  let best = named === 'owner' ? (regs.ownerGrant ?? 'owner') : (named ?? defaultRole)
  for (const group of groups) best = strongerRole(best, regs.orgGroupRoles?.get(group) ?? null)
  best = strongerRole(best, delegatedAccountRole(regs, account))
  best = strongerRole(best, delegatedRole(regs, device))
  best = strongerRole(best, openJoinRole(regs, device))
  return strongerRole(best, regs.roles.get(device) ?? null)
}

function roleOf(regs: AuthorityRegistersRecord, defaultRole: AuthorityRole | null, principalHex: string, withDelegated: boolean): AuthorityRole | null {
  const delegated = withDelegated ? delegatedRole(regs, principalHex) : null
  const direct = regs.roles.get(principalHex)
  if (direct !== undefined) return strongerRole(direct, delegated)
  let best = strongerRole(openJoinRole(regs, principalHex), delegated)
  const account = regs.settledJoins.get(principalHex)
  if (account !== undefined) {
    const role = regs.accountRoles.get(account)
    best = strongerRole(best, role === 'owner' ? (regs.ownerGrant ?? 'owner') : (role ?? defaultRole))
    best = strongerRole(best, orgGroupRole(regs, principalHex))
  }
  return best
}

const ROLE_ORDER: Readonly<Record<AuthorityRole, number>> = { owner: 4, admin: 3, 'key-courier': 2, writer: 1, reader: 0 }
function strongerRole(a: AuthorityRole | null, b: AuthorityRole | null): AuthorityRole | null {
  if (a === null) return b
  if (b === null) return a
  return ROLE_ORDER[b] > ROLE_ORDER[a] ? b : a
}

/** The role a device joined openly with, while that role stays open. */
function openJoinRole(regs: AuthorityRegistersRecord, principalHex: string): AuthorityRole | null {
  const role = regs.openJoins.get(principalHex)
  return role !== undefined && (regs.openRoles ?? []).includes(role) ? role : null
}

/** The strongest role the log's organization group rules give a self-admitted device for the groups it joined with. */
function orgGroupRole(regs: AuthorityRegistersRecord, principalHex: string): AuthorityRole | null {
  let best: AuthorityRole | null = null
  for (const group of regs.joinGroups?.get(principalHex) ?? []) best = strongerRole(best, regs.orgGroupRoles?.get(group) ?? null)
  return best
}

/** Every device the registers may give a capability: admitted, joined (openly, attested, or through a delegation), or listed by a delegation. */
export function authorityPrincipals(regs: AuthorityRegistersRecord): Set<string> {
  return new Set([...regs.roles.keys(), ...regs.openJoins.keys(), ...regs.settledJoins.keys(), ...delegatedDevices(regs)])
}

function membersOf(regs: AuthorityRegistersRecord): Set<string> {
  return new Set([...authorityPrincipals(regs)].filter(p => isMemberOf(regs, p)))
}
// A settled join is a member while it holds a role: always, unless the log has no default join role
const isMemberOf = (regs: AuthorityRegistersRecord, principalHex: string): boolean =>
  !regs.revoked.has(principalHex) &&
  (regs.roles.has(principalHex) || openJoinRole(regs, principalHex) !== null || delegatedRole(regs, principalHex) !== null ||
    (regs.settledJoins.has(principalHex) && (regs.defaultJoinRole !== null || roleOf(regs, null, principalHex, true) !== null)))

/** Whether the log grants `account` anything by name: an account role, a key group policy naming it, or its quorum's approval. */
function accountCarriesGrants(regs: AuthorityRegistersRecord, account: string): boolean {
  if (regs.accountRoles.has(account) || regs.quorum?.approvers.accounts?.includes(account) === true) return true
  for (const policy of regs.groupPolicies?.values() ?? []) {
    if (policy.accounts?.includes(account) || policy.accountPrefixes?.some(p => account.startsWith(p))) return true
  }
  return false
}

// Fingerprints of the keys group policies were last asked about (a key is hashed once, not per check)
const fingerprints = new Map<string, string>()
const fingerprintOf = (principalHex: string): string => {
  let f = fingerprints.get(principalHex)
  if (f === undefined) {
    // Not a key (no hex bytes): a fingerprint nothing is listed under
    f = /^(?:[0-9a-f]{2})+$/u.test(principalHex) ? keyFingerprint(principalHex) : ''
    if (fingerprints.size >= 4096) fingerprints.clear()
    fingerprints.set(principalHex, f)
  }
  return f
}

/** Whether `group`'s policy admits a member (a group without a policy admits every member). */
export function groupAdmits(
  regs: AuthorityRegistersRecord,
  genesis: Pick<AuthorityGenesis, 'defaultSelfAdmitRole' | 'creatorPublicKeyHex'>,
  group: string,
  principalHex: string,
): boolean {
  const policy = regs.groupPolicies?.get(group)
  if (policy === undefined) return true
  // The recovery keyring holds what the device it recovers will hold, the role and the account it
  // recovers (an owner account's groups too): a recovered device opens it all
  const keyring = regs.guardians?.keyringHex === principalHex ? regs.guardians : null
  const account = keyring !== null ? keyring.accountId : regs.accounts.get(principalHex) ?? regs.settledJoins.get(principalHex)
  if (account !== undefined && policy.excludeAccountPrefixes?.some(p => account.startsWith(p))) return false
  const role = keyring !== null ? keyring.role : effectiveRole(regs, genesis, principalHex)
  // A role admits every stronger role too (`roles: ['writer']` includes admins and owners), as everywhere else
  if (role !== null && policy.roles?.some(r => ROLE_RANK[role] >= ROLE_RANK[r])) return true
  if (policy.owners && (principalHex === genesis.creatorPublicKeyHex || (account !== undefined && regs.accountRoles.get(account) === 'owner'))) return true
  if (account !== undefined && policy.accounts?.includes(account)) return true
  if (policy.principals !== undefined && policy.principals.includes(fingerprintOf(principalHex))) return true
  if (account !== undefined && policy.accountPrefixes?.some(p => account.startsWith(p))) return true
  return false
}

/** The account a device counts for under a quorum: `account:<id>`, or `pk:<device>` for a device without one. */
function approverKey(regs: AuthorityRegistersRecord, principalHex: string): string {
  const account = regs.accounts.get(principalHex) ?? regs.settledJoins.get(principalHex)
  return account !== undefined ? `account:${account}` : `pk:${principalHex}`
}

/** Whether `principalHex` is a current member the log's quorum names as an approver (false without a quorum). */
export function quorumApproves(
  regs: AuthorityRegistersRecord,
  genesis: Pick<AuthorityGenesis, 'defaultSelfAdmitRole'>,
  principalHex: string,
): boolean {
  const approvers = regs.quorum?.approvers
  if (approvers === undefined || !isMemberOf(regs, principalHex)) return false
  // A delegated role counts only for a device signed in with a host-attested account (see QuorumApprovers)
  const role = roleOf(regs, defaultJoinRoleOf(regs, genesis), principalHex, joinedAccountOf(regs, principalHex) !== undefined)
  if (role !== null && approvers.roles?.some(r => ROLE_RANK[role] >= ROLE_RANK[r])) return true
  if (approvers.principals?.includes(principalHex)) return true
  const account = regs.accounts.get(principalHex) ?? regs.settledJoins.get(principalHex)
  return account !== undefined && approvers.accounts?.includes(account) === true
}

/** The accounts (`approverKey`) of the log's current approvers: a quorum's threshold is at most their number. */
export function quorumApproverAccounts(regs: AuthorityRegistersRecord, genesis: Pick<AuthorityGenesis, 'defaultSelfAdmitRole'>): Set<string> {
  const out = new Set<string>()
  if (regs.quorum === undefined || regs.quorum === null) return out
  for (const p of membersOf(regs)) if (quorumApproves(regs, genesis, p)) out.add(approverKey(regs, p))
  return out
}

/** The distinct accounts among a proposal's endorsers that are approvers now: it applies once they reach the threshold. */
export function proposalEndorsements(
  regs: AuthorityRegistersRecord,
  genesis: Pick<AuthorityGenesis, 'defaultSelfAdmitRole'>,
  proposal: Pick<ProposalRegister, 'endorsers'>,
): number {
  return new Set(proposal.endorsers.filter(d => quorumApproves(regs, genesis, d)).map(d => approverKey(regs, d))).size
}

/** Drop lapsed proposals, then queue `proposal`, within the per-account and per-log bounds (as join requests). */
function queueProposal(proposals: Map<string, ProposalRegister>, id: string, proposal: ProposalRegister, nowMs: number): void {
  for (const [k, p] of proposals) if (p.expiresAtMs < nowMs) proposals.delete(k)
  proposals.set(id, proposal)
  const mine = [...proposals].filter(([, p]) => p.proposerKey === proposal.proposerKey)
  for (const [k] of mine.slice(0, Math.max(0, mine.length - MAX_PROPOSALS_PER_ACCOUNT))) proposals.delete(k)
  while (proposals.size > MAX_PROPOSALS) {
    // In arrival order: the first proposal of an account holding the most is that account's oldest
    const counts = new Map<string, number>()
    for (const p of proposals.values()) counts.set(p.proposerKey, (counts.get(p.proposerKey) ?? 0) + 1)
    const top = Math.max(...counts.values())
    for (const [k, p] of proposals) {
      if (counts.get(p.proposerKey) === top) { proposals.delete(k); break }
    }
  }
}

export interface InviteRegister {
  readonly publicKeyHex: string
  readonly role: AuthorityRole
  readonly maxUses: number
  readonly expiresAtMs: number
  readonly uses: number
  readonly revoked: boolean
  /** Devices that redeemed it: redeeming again (a retried join) is a no-op, never a second use. */
  readonly redeemers: readonly string[]
  /** Bound to one account (`inviteAccountDigest`): it redeems only with that account's attested join. */
  readonly accountDigest?: string
}

/** The digest an invite bound to `accountId` carries (no account id appears on the log). */
export function inviteAccountDigest(logId: string, accountId: string): string {
  return bytesToHex(sha256Sync(utf8(`chronolog/invite-account/v1\u0000${logId}\u0000${accountId}`)))
}

export class AuthorityRegisters {
  readonly roles = new Map<string, AuthorityRole>()
  readonly accounts = new Map<string, string>()
  readonly accountRoles = new Map<string, AuthorityRole>()
  readonly settledJoins = new Map<string, string>()
  readonly openJoins = new Map<string, AuthorityRole>()
  readonly revoked = new Set<string>()
  /** Key groups: current epoch, the oldest epoch still writable, and each epoch's key commitment. */
  readonly groups = new Map<string, GroupEpochRegister>()
  /** Active imports by alias. */
  readonly imports = new Map<string, ImportRegister>()
  /** Bad-notice evidence, keyed `${group}|${sender}|${factHash}|${reporter}`. */
  readonly badNotices = new Map<string, BadNoticeRecord>()
  readonly badNoticeConfirms = new Map<string, BadNoticeRecord>()
  /** On-log program bindings by topic. */
  readonly bindings = new Map<string, BindRegister>()
  /** Seals, as `${action}:${resource}`; never removed. */
  readonly seals = new Set<string>()
  /** Each device's published ML-KEM wrap public key (hex). */
  readonly wrapKeys = new Map<string, string>()
  /** Invitations by id (sha256 of the invite key). */
  readonly invites = new Map<string, InviteRegister>()
  /** Each branch's current release. */
  readonly releases = new Map<string, ReleaseRegister>()
  /** Participant routes: key (`account:…`, `pk:…`, `invite:…`, `link:…`, `default`) to branch. */
  readonly routes = new Map<string, string>()
  /** How signed-in devices join (`admission_mode`). */
  admissionMode: AdmissionMode = 'attested'
  /** The role the owner account's self-admitted devices get (`owner_grant`). */
  ownerGrant: AuthorityRole = 'owner'
  /** Whom approval mode holds back (`approval_scope`). */
  approvalScope: ApprovalScope = 'unnamed'
  /** Attested devices waiting for approval while `admissionMode` is `approval`, by device. */
  readonly joinRequests = new Map<string, JoinRequest>()
  /** Who holds each key group's keys (`group_policy`); a group without one is every reader's. */
  readonly groupPolicies = new Map<string, GroupPolicy>()
  /** Who may read each published branch (`branch_policy`); a branch without one is everyone's. */
  readonly branchPolicies = new Map<string, BranchPolicy>()
  /**
   * Key groups whose current epoch a member no longer entitled to it may hold (a device was
   * removed, or the group's policy narrowed) until a new epoch starts: an entitled admitter rotates them.
   */
  readonly staleGroups = new Set<string>()
  /** Roles anyone may join with (`open_roles`). */
  openRoles: readonly AuthorityRole[] = []
  /** Organization group rules (`org_group_role`): group to role. */
  readonly orgGroupRoles = new Map<string, AuthorityRole>()
  /** The organization groups each self-admitted device's attestation named when it joined. */
  readonly joinGroups = new Map<string, readonly string[]>()
  /** The log's governance quorum (`quorum`); null: administrators act alone. */
  quorum: QuorumConfig | null = null
  /** Pending governance proposals by id, oldest first. */
  readonly proposals = new Map<string, ProposalRegister>()
  /** Delegation rules (`delegate`) by import alias. */
  readonly delegations = new Map<string, DelegationRegister>()
  /** Devices a delegation let in past approval, with the account they signed in as. */
  readonly delegatedJoins = new Map<string, string>()
  /** The role a sign-in gets when nothing names its account (`default_join_role`); undefined: the genesis's. */
  defaultJoinRole: AuthorityRole | null | undefined = undefined
  /** The log's recovery guardians (`guardians`); null: none. */
  guardians: LogGuardiansRegister | null = null
  /** Pending recovery requests by requesting device, oldest first. */
  readonly recoveryRequests = new Map<string, RecoveryRequestRegister>()
  /** Writes without joining (`guest_writes`); null: none. */
  guestWrites: GuestWritesRegister | null = null
  /** Who may decide derivations (`derivation_deciders`); null: default (`writer`+ roles, no guests). */
  derivationDeciders: DerivationDecidersRegister | null = null
  /** How much history the service keeps (`history_retention`); null: the default (`historyRetentionOf`). */
  historyRetention: HistoryRetention | null = null
  /** Banned guest keys and accounts (`ban`: a key's hex, or `account:<id>`). */
  readonly banned = new Set<string>()
  /** Withdrawn facts (`withdraw`), by fact id. */
  readonly withdrawn = new Set<string>()
  /** Members' display names (`display_name`), by `displayNameKey`. */
  readonly displayNames = new Map<string, string>()
  /** Each domain's lane segments, oldest first (`domain_lane`; the genesis seeds the first). */
  readonly domainLane = new Map<string, readonly LaneSegment[]>()
  /** Each domain's finality segments, oldest first (`domain_finality`). */
  readonly domainFinality = new Map<string, readonly FinalitySegment[]>()
  /** Each domain's privacy segments, oldest first (`domain_privacy`). */
  readonly domainPrivacy = new Map<string, readonly PrivacySegment[]>()
  /** Registry entries' segments by name, oldest first (`registry_entry`). */
  readonly registry = new Map<string, readonly RegistrySegment[]>()
  /** The authority rule set's segments, oldest first (`authority_rules`; the genesis seeds the first). */
  authorityRules: readonly AuthorityRulesSegment[] = []

  isSealed(action: string, resource: string): boolean {
    return this.seals.has(`${action}:${resource}`)
  }

  static initial(genesis: AuthorityGenesis): AuthorityRegisters {
    const r = new AuthorityRegisters()
    r.openRoles = [...genesis.openRoles].sort()
    r.roles.set(genesis.creatorPublicKeyHex, 'owner')
    if (genesis.creatorAccountId !== undefined) {
      r.accounts.set(genesis.creatorPublicKeyHex, genesis.creatorAccountId)
      r.accountRoles.set(genesis.creatorAccountId, 'owner')
    }
    for (const d of genesis.domains ?? []) {
      r.domainLane.set(d.domain, [{ from: GENESIS_POSITION, lane: d.lane }])
      r.domainFinality.set(d.domain, [{ from: GENESIS_POSITION, verifier: d.finality }])
      r.domainPrivacy.set(d.domain, [{ from: GENESIS_POSITION, privacy: d.privacy }])
    }
    r.authorityRules = [{ from: GENESIS_POSITION, rules: genesis.authorityRules }]
    return r
  }

  clone(): AuthorityRegisters {
    const r = new AuthorityRegisters()
    for (const [k, v] of this.roles) r.roles.set(k, v)
    for (const [k, v] of this.accounts) r.accounts.set(k, v)
    for (const [k, v] of this.accountRoles) r.accountRoles.set(k, v)
    for (const [k, v] of this.settledJoins) r.settledJoins.set(k, v)
    for (const [k, v] of this.openJoins) r.openJoins.set(k, v)
    for (const v of this.revoked) r.revoked.add(v)
    for (const [k, v] of this.groups) {
      r.groups.set(k, { currentEpoch: v.currentEpoch, minWriteEpoch: v.minWriteEpoch, commitments: new Map(v.commitments), pseudonyms: new Map(v.pseudonyms) })
    }
    for (const [k, v] of this.imports) r.imports.set(k, v)
    for (const [k, v] of this.badNotices) r.badNotices.set(k, v)
    for (const [k, v] of this.badNoticeConfirms) r.badNoticeConfirms.set(k, v)
    for (const [k, v] of this.bindings) r.bindings.set(k, v)
    for (const v of this.seals) r.seals.add(v)
    for (const [k, v] of this.wrapKeys) r.wrapKeys.set(k, v)
    for (const [k, v] of this.invites) r.invites.set(k, v)
    for (const [k, v] of this.releases) r.releases.set(k, v)
    for (const [k, v] of this.routes) r.routes.set(k, v)
    r.admissionMode = this.admissionMode
    r.ownerGrant = this.ownerGrant
    r.approvalScope = this.approvalScope
    for (const [k, v] of this.joinRequests) r.joinRequests.set(k, v)
    for (const [k, v] of this.groupPolicies) r.groupPolicies.set(k, v)
    for (const [k, v] of this.branchPolicies) r.branchPolicies.set(k, v)
    for (const v of this.staleGroups) r.staleGroups.add(v)
    r.openRoles = this.openRoles
    for (const [k, v] of this.orgGroupRoles) r.orgGroupRoles.set(k, v)
    for (const [k, v] of this.joinGroups) r.joinGroups.set(k, v)
    r.quorum = this.quorum
    for (const [k, v] of this.proposals) r.proposals.set(k, v)
    for (const [k, v] of this.delegations) r.delegations.set(k, v)
    for (const [k, v] of this.delegatedJoins) r.delegatedJoins.set(k, v)
    r.defaultJoinRole = this.defaultJoinRole
    r.guardians = this.guardians
    for (const [k, v] of this.recoveryRequests) r.recoveryRequests.set(k, v)
    r.guestWrites = this.guestWrites
    r.derivationDeciders = this.derivationDeciders
    r.historyRetention = this.historyRetention
    for (const v of this.banned) r.banned.add(v)
    for (const v of this.withdrawn) r.withdrawn.add(v)
    for (const [k, v] of this.displayNames) r.displayNames.set(k, v)
    for (const [k, v] of this.domainLane) r.domainLane.set(k, v)
    for (const [k, v] of this.domainFinality) r.domainFinality.set(k, v)
    for (const [k, v] of this.domainPrivacy) r.domainPrivacy.set(k, v)
    for (const [k, v] of this.registry) r.registry.set(k, v)
    r.authorityRules = this.authorityRules
    return r
  }

  /** The registers as plain maps and sets, for a store (`fromRecord` reads them back). */
  toRecord(): AuthorityRegistersRecord {
    return {
      roles: this.roles,
      accounts: this.accounts,
      accountRoles: this.accountRoles,
      settledJoins: this.settledJoins,
      openJoins: this.openJoins,
      revoked: this.revoked,
      groups: this.groups,
      imports: this.imports,
      badNotices: this.badNotices,
      badNoticeConfirms: this.badNoticeConfirms,
      bindings: this.bindings,
      seals: this.seals,
      wrapKeys: this.wrapKeys,
      invites: this.invites,
      releases: this.releases,
      routes: this.routes,
      admissionMode: this.admissionMode,
      ownerGrant: this.ownerGrant,
      ...(this.approvalScope !== 'unnamed' ? { approvalScope: this.approvalScope } : {}),
      joinRequests: this.joinRequests,
      groupPolicies: this.groupPolicies,
      staleGroups: this.staleGroups,
      branchPolicies: this.branchPolicies,
      openRoles: this.openRoles,
      orgGroupRoles: this.orgGroupRoles,
      joinGroups: this.joinGroups,
      // Left out while unset, so a log without a quorum commits the registers it always did
      ...(this.quorum !== null ? { quorum: this.quorum } : {}),
      ...(this.proposals.size > 0 ? { proposals: this.proposals } : {}),
      ...(this.delegations.size > 0 ? { delegations: this.delegations } : {}),
      ...(this.delegatedJoins.size > 0 ? { delegatedJoins: this.delegatedJoins } : {}),
      ...(this.defaultJoinRole !== undefined ? { defaultJoinRole: this.defaultJoinRole } : {}),
      ...(this.guardians !== null ? { guardians: this.guardians } : {}),
      ...(this.recoveryRequests.size > 0 ? { recoveryRequests: this.recoveryRequests } : {}),
      ...(this.guestWrites !== null ? { guestWrites: this.guestWrites } : {}),
      ...(this.derivationDeciders !== null ? { derivationDeciders: this.derivationDeciders } : {}),
      ...(this.historyRetention !== null ? { historyRetention: this.historyRetention } : {}),
      ...(this.banned.size > 0 ? { banned: this.banned } : {}),
      ...(this.withdrawn.size > 0 ? { withdrawn: this.withdrawn } : {}),
      ...(this.displayNames.size > 0 ? { displayNames: this.displayNames } : {}),
      domainLane: this.domainLane,
      domainFinality: this.domainFinality,
      domainPrivacy: this.domainPrivacy,
      ...(this.registry.size > 0 ? { registry: this.registry } : {}),
      authorityRules: this.authorityRules,
    }
  }

  static fromRecord(record: AuthorityRegistersRecord): AuthorityRegisters {
    const r = new AuthorityRegisters()
    for (const [k, v] of record.roles) r.roles.set(k, v)
    for (const [k, v] of record.accounts) r.accounts.set(k, v)
    for (const [k, v] of record.accountRoles) r.accountRoles.set(k, v)
    for (const [k, v] of record.settledJoins) r.settledJoins.set(k, v)
    for (const [k, v] of record.openJoins) r.openJoins.set(k, v)
    for (const v of record.revoked) r.revoked.add(v)
    for (const [k, v] of record.groups) r.groups.set(k, v)
    for (const [k, v] of record.imports) r.imports.set(k, v)
    for (const [k, v] of record.badNotices) r.badNotices.set(k, v)
    for (const [k, v] of record.badNoticeConfirms) r.badNoticeConfirms.set(k, v)
    for (const [k, v] of record.bindings ?? []) r.bindings.set(k, v)
    for (const v of record.seals ?? []) r.seals.add(v)
    for (const [k, v] of record.wrapKeys ?? []) r.wrapKeys.set(k, v)
    for (const [k, v] of record.invites ?? []) r.invites.set(k, v)
    for (const [k, v] of record.releases ?? []) r.releases.set(k, v)
    for (const [k, v] of record.routes ?? []) r.routes.set(k, v)
    r.admissionMode = record.admissionMode ?? 'attested'
    r.ownerGrant = record.ownerGrant ?? 'owner'
    r.approvalScope = record.approvalScope ?? 'unnamed'
    for (const [k, v] of record.joinRequests ?? []) r.joinRequests.set(k, v)
    for (const [k, v] of record.groupPolicies ?? []) r.groupPolicies.set(k, v)
    for (const [k, v] of record.branchPolicies ?? []) r.branchPolicies.set(k, v)
    for (const v of record.staleGroups ?? []) r.staleGroups.add(v)
    r.openRoles = [...(record.openRoles ?? [])]
    for (const [k, v] of record.orgGroupRoles ?? []) r.orgGroupRoles.set(k, v)
    for (const [k, v] of record.joinGroups ?? []) r.joinGroups.set(k, v)
    r.quorum = record.quorum ?? null
    for (const [k, v] of record.proposals ?? []) r.proposals.set(k, v)
    for (const [k, v] of record.delegations ?? []) r.delegations.set(k, v)
    for (const [k, v] of record.delegatedJoins ?? []) r.delegatedJoins.set(k, v)
    r.defaultJoinRole = record.defaultJoinRole
    r.guardians = record.guardians ?? null
    for (const [k, v] of record.recoveryRequests ?? []) r.recoveryRequests.set(k, v)
    r.guestWrites = record.guestWrites ?? null
    r.derivationDeciders = record.derivationDeciders ?? null
    r.historyRetention = record.historyRetention ?? null
    for (const v of record.banned ?? []) r.banned.add(v)
    for (const v of record.withdrawn ?? []) r.withdrawn.add(v)
    for (const [k, v] of record.displayNames ?? []) r.displayNames.set(k, v)
    for (const [k, v] of record.domainLane ?? []) r.domainLane.set(k, v)
    for (const [k, v] of record.domainFinality ?? []) r.domainFinality.set(k, v)
    for (const [k, v] of record.domainPrivacy ?? []) r.domainPrivacy.set(k, v)
    for (const [k, v] of record.registry ?? []) r.registry.set(k, v)
    r.authorityRules = record.authorityRules ?? []
    return r
  }

  /** Account a device acts for, when one is known. */
  accountOf(deviceHex: string): string | undefined {
    return this.accounts.get(deviceHex)
  }
}

const ANALYZED_OPEN_ADMISSION: AnalyzedProgram = analyzeProgram(parseProgram(OPEN_ADMISSION_RULES))
const ANALYZED_ATTESTED_ADMISSION: AnalyzedProgram = analyzeProgram(parseProgram(ATTESTED_ADMISSION_RULES))

const authorityEngines = new Map<string, IncrementalDatalogViews>()

// Device keys are 3904 hex characters: `vString` scans each one, so every register string becomes a
// Datalog value once (bounded: the cache starts over past its size)
const STRING_VALUES = new Map<string, DatalogValue>()
const MAX_STRING_VALUES = 1 << 16
function sv(s: string): DatalogValue {
  let v = STRING_VALUES.get(s)
  if (v === undefined) {
    if (STRING_VALUES.size >= MAX_STRING_VALUES) STRING_VALUES.clear()
    v = vString(s)
    STRING_VALUES.set(s, v)
  }
  return v
}

function getIncrementalAuthorityEngine(rules: string, logId: string): IncrementalDatalogViews {
  const preset = presetOf(rules)
  const key = `${preset}:${logId}`
  let engine = authorityEngines.get(key)
  if (engine === undefined) {
    if (authorityEngines.size >= 128) {
      const oldest = authorityEngines.keys().next().value
      if (oldest !== undefined) authorityEngines.delete(oldest)
    }
    engine = new IncrementalDatalogViews(
      preset === 'openAdmission' ? ANALYZED_OPEN_ADMISSION : ANALYZED_ATTESTED_ADMISSION,
      {},
    )
    authorityEngines.set(key, engine)
  }
  return engine
}

/**
 * Evaluate the log's admission rules over the registers at authority time `nowMs`
 * using the live Semi-Naive + DRed incremental Datalog engine (reusing parsed strata
 * and applying only minimal base-fact deltas on each step). An engine left inconsistent by a
 * failed step is dropped and rebuilt from the registers; any other failure leaves it as it was.
 */
export function evaluateAuthority(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  nowMs: number,
  pendingJoin?: PendingJoin,
): ReferenceResult {
  try {
    return evaluateAuthorityOnce(genesis, regs, nowMs, pendingJoin)
  } catch (err) {
    if (!(err instanceof DatalogEnginePoisonedError)) throw err
    authorityEngines.delete(`${presetOf(genesis.authorityRules)}:${genesis.logId}`)
    return evaluateAuthorityOnce(genesis, regs, nowMs, pendingJoin)
  }
}

/** Without a pending join no signature is verified: `attests` holds for nothing. */
const NO_PENDING_JOIN_HOOKS: EvaluatorHooks = Object.freeze({ attests: () => false })

function evaluateAuthorityOnce(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  nowMs: number,
  pendingJoin?: PendingJoin,
): ReferenceResult {
  const input = authorityEvaluationInput(genesis, regs, nowMs, pendingJoin)
  return getIncrementalAuthorityEngine(genesis.authorityRules, genesis.logId).syncBaseFactsSync(input.facts, input.options)
}

/**
 * The admission program and the base facts and options `evaluateAuthority` maintains it with: a
 * from-scratch `evaluateProgram(program, { facts, ...options })` is the oracle its incremental
 * result must equal.
 */
export function authorityEvaluationInput(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  nowMs: number,
  pendingJoin?: PendingJoin,
): {
  readonly program: AnalyzedProgram
  readonly facts: Record<string, DatalogTuple[]>
  readonly options: { readonly hooks?: EvaluatorHooks; readonly currentTime: bigint }
} {
  const logId = genesis.logId
  const admitted: DatalogTuple[] = [...regs.roles].map(([d, r]) => [sv(d), sv(r)])
  // Roles the log's organization group rules give self-admitted devices are direct roles too
  for (const device of regs.joinGroups.keys()) {
    const role = regs.settledJoins.has(device) ? orgGroupRole(regs, device) : null
    if (role !== null) admitted.push([sv(device), sv(role)])
  }
  // Roles delegations give are direct roles too, in either preset
  for (const device of delegatedDevices(regs)) {
    const role = delegatedRole(regs, device)
    if (role !== null) admitted.push([sv(device), sv(role)])
  }
  const revoked: DatalogTuple[] = [...regs.revoked].map(d => [sv(d)])

  if (presetOf(genesis.authorityRules) === 'openAdmission') {
    return {
      program: ANALYZED_OPEN_ADMISSION,
      facts: {
        config: [[sv('log_id'), sv(logId)]],
        open_role: regs.openRoles.map(r => [sv(r)]),
        admitted,
        open_join: [...regs.openJoins].map(([d, r]) => [sv(d), sv(r), vInt(0), sv(logId)]),
        revoked_device: revoked,
      },
      options: { currentTime: BigInt(nowMs) },
    }
  }
  // On an attested log a device that joined openly holds its role directly, while the role is open
  for (const device of regs.openJoins.keys()) {
    const role = openJoinRole(regs, device)
    if (role !== null) admitted.push([sv(device), sv(role)])
  }

  const verifiedSignatures = new Set<string>()
  const joinAttestations: DatalogTuple[] = []
  if (pendingJoin !== undefined) {
    // The fact's issuer signature was checked before evaluation; the rules decide trust and freshness.
    verifiedSignatures.add(pendingJoin.signatureHex)
    joinAttestations.push([
      sv(pendingJoin.device),
      sv(pendingJoin.account),
      sv(pendingJoin.issuer),
      sv(pendingJoin.signatureHex),
      vInt(pendingJoin.issuedAt),
      vInt(pendingJoin.expires),
      sv(logId),
    ])
  }

  const defaultRole = defaultJoinRoleOf(regs, genesis)
  // Only vary `authority_time` when checking a pending join attestation so ordinary
  // admit/revoke/role updates keep `join_requestable` clean and skip non-incremental strata!
  const effectiveAuthTime = pendingJoin !== undefined ? nowMs : 0

  return {
    program: ANALYZED_ATTESTED_ADMISSION,
    facts: {
      config: [
        [sv('log_id'), sv(logId)],
        // Shared compiled rule's name for a trusted service clock, not a page-log protocol mode.
        [sv('clock_mode'), sv('sequenced')],
        [sv('authority_time'), vInt(effectiveAuthTime)],
        [sv('max_attestation_skew'), vInt(genesis.maxAttestationSkewMs)],
        // No default join role: a sign-in nothing names holds no role (the rule finds no tuple)
        ...(defaultRole !== null ? [[sv('default_self_admit_role'), sv(defaultRole)]] : []),
        [sv('admission_mode'), sv(regs.admissionMode)],
        [sv('owner_grant'), sv(regs.ownerGrant)],
        [sv('approval_scope'), sv(regs.approvalScope)],
      ],
      trusted_issuer: genesis.trustedIssuers.map(i => [sv(i)]),
      resource_item: [[sv(logId)]],
      admitted,
      account_role: [...regs.accountRoles].map(([a, r]) => [sv(a), sv(r)]),
      settled_join: [...regs.settledJoins].map(([d, a]) => [sv(d), sv(a)]),
      join_attestation: joinAttestations,
      revoked_device: revoked,
    },
    options: {
      // One hooks object while no join is pending, so the engine sees no hook change between facts
      hooks: pendingJoin === undefined
        ? NO_PENDING_JOIN_HOOKS
        : { attests: (_issuer, payload) => payload.kind === 'string' && verifiedSignatures.has(payload.value) },
      currentTime: BigInt(nowMs),
    },
  }
}

export type AuthorityRejection =
  | 'AUTHORITY_INVALID_SIGNATURE'
  | 'AUTHORITY_WRONG_TARGET'
  | 'AUTHORITY_MALFORMED'
  | 'AUTHORITY_UNAUTHORIZED'
  /** The device or account is banned (`ban`). */
  | 'AUTHORITY_BANNED'
  | 'AUTHORITY_ATTESTATION_INVALID'
  | 'AUTHORITY_SELF_ADMISSION_REJECTED'
  | 'AUTHORITY_OPEN_ROLE_REJECTED'
  | 'AUTHORITY_SEALED'
  | 'AUTHORITY_INVITE_INVALID'
  | 'AUTHORITY_INVITE_EXPIRED'
  | 'AUTHORITY_INVITE_EXHAUSTED'
  | 'AUTHORITY_INVITE_ACCOUNT'
  | 'AUTHORITY_QUORUM_REQUIRED'
  | 'AUTHORITY_QUORUM_LOCKOUT'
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
  /** A domain relation names a domain the log does not declare. */
  | 'AUTHORITY_UNKNOWN_DOMAIN'
  /** A lane the runtime cannot fold yet (`settled-sequence`). */
  | 'DOMAIN_LANE_UNSUPPORTED'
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

/** Segments with `segment` appended; a later change from the same position replaces the earlier one. */
function withSegment<S extends { readonly from: number }>(segments: readonly S[], segment: S): readonly S[] {
  return segments.at(-1)?.from === segment.from ? [...segments.slice(0, -1), segment] : [...segments, segment]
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
 * Apply one authority fact at authority time `nowMs`. `current` is the evaluation of `regs`;
 * every permission is checked against it, so all parts of a fact are judged by the state before
 * the fact. Pure: `regs` is not modified.
 */
export function applyAuthorityFact(
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
  current: ReferenceResult,
  fact: SignedFact,
  nowMs: number,
  /** The caller verified the fact's signature when it took the fact (a replica folding the facts it holds again). */
  signatureChecked = false,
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
  // account, then the joining device's wrap key (so it is sealed keys without coming back), then its
  // display name (so the others know it by the name its person confirmed, without another fact)
  const named = assertions.at(-1)?.relation === 'display_name' ? assertions.slice(0, -1) : assertions
  const joinParts = named.at(-1)?.relation === 'wrap_key' ? named.slice(0, -1) : named
  const boundRedemption = joinParts.length === 2 && joinParts[0]!.relation === 'join' && joinParts[1]!.relation === 'redeem'
  const selfAdmission = joinParts.length === 1 && ['join', 'open_join', 'redeem'].includes(joinParts[0]!.relation)
  if (assertions.length === 0 || (selfJoins.length > 0 && !selfAdmission && !boundRedemption)) {
    return reject('AUTHORITY_MALFORMED', 'a join stands alone in its fact')
  }
  // The name a join carries is applied once the join is decided (below): to the member, or to its request
  const joinName = (selfAdmission || boundRedemption) && named !== assertions ? (assertions.at(-1) as Extract<AuthorityAssertion, { relation: 'display_name' }>).displayName : undefined
  if (joinName === null) return reject('AUTHORITY_MALFORMED', 'a join names its device, it does not clear a name')
  const ruled = joinName === undefined ? assertions : named
  if (assertions.length > 1 && assertions.some(a => a.relation === 'propose' || a.relation === 'endorse' || a.relation === 'withdraw_proposal')) {
    return reject('AUTHORITY_MALFORMED', 'a proposal, endorsement or withdrawal stands alone in its fact')
  }
  // What a device that holds no role (a recovering device, a guardian) signs stands alone
  if (assertions.length > 1 && assertions.some(a => a.relation === 'recovery_request' || a.relation === 'recovery_share')) {
    return reject('AUTHORITY_MALFORMED', 'a recovery request or share stands alone in its fact')
  }

  const author = bytesToHex(fact.author)
  const logId = vString(genesis.logId)
  // The recovery keyring holds the log's keys for whoever rebuilds its secret: it signs nothing but `recover`
  if (regs.guardians !== null && author === regs.guardians.keyringHex && assertions.some(a => a.relation !== 'recover')) {
    return reject('AUTHORITY_RECOVERY_KEYRING', 'the recovery keyring only completes recoveries')
  }
  // Delegated grants that lapsed by now (expired, or a stale cut) are gone before the fact is judged
  const lapsed = lapsedImports(regs, nowMs)
  const base = lapsed.length === 0 ? regs : regs.clone()
  for (const [alias, imp] of lapsed) base.imports.set(alias, imp)
  const before = lapsed.length === 0 ? current : evaluateAuthority(genesis, base, nowMs)
  // Membership in `can` only: a provenance proof (`queryCan`) would search every rule for nothing
  const has = (action: string): boolean => before.contains('can', [vString(author), vString(action), logId])
  const isStrong = (principalHex: string): boolean =>
    before.contains('can', [vString(principalHex), vString('admin'), logId]) ||
    before.contains('can', [vString(principalHex), vString('admit'), logId])

  const next = base.clone()
  // Key groups this fact starts an epoch of (their keys go only to members entitled now)
  const rotated = new Set<string>()
  let pendingJoin: PendingJoin | undefined
  let boundInvite: { readonly inviteId: string; readonly role: AuthorityRole } | undefined
  let openJoinRole: AuthorityRole | undefined
  // Whether this fact applied a proposal (then the quorum consented to what it changes)
  let appliedProposal = false
  // Devices this fact recovered (`recover`): the guardians the log set decided their role and account
  const recovered = new Set<string>()
  const removeDevice = (device: string): void => {
    next.revoked.add(device)
    next.wrapKeys.delete(device)
    next.roles.delete(device)
    next.settledJoins.delete(device)
    next.openJoins.delete(device)
    next.joinGroups.delete(device)
    next.joinRequests.delete(device)
    next.delegatedJoins.delete(device)
    next.recoveryRequests.delete(device)
    next.displayNames.delete(displayNameKey(device, undefined))
  }
  const isKeyring = (device: string): boolean => next.guardians?.keyringHex === device
  // A device let in from its join request takes the name its join carried, for the identity it
  // claimed it for (an admitter binding it to another account names no one)
  const adoptRequestName = (device: string, request: JoinRequest | undefined): void => {
    if (request?.displayName === undefined || next.accounts.get(device) !== request.accountId) return
    next.displayNames.set(displayNameKey(device, request.accountId), request.displayName)
  }

  // Apply `list` as authored by `author` holding what `has` grants: the fact's own assertions, or a
  // proposal's once its quorum is reached (each checked as if an administrator authored it)
  const run = (list: readonly AuthorityAssertion[], author: string, has: (action: string) => boolean): AuthorityRejected | null => {
    for (const a of list) {
      switch (a.relation) {
        case 'admit': {
          if (a.principalHex === genesis.creatorPublicKeyHex && author !== genesis.creatorPublicKeyHex) {
            return reject('AUTHORITY_UNAUTHORIZED', 'only the creator changes the creator role')
          }
          if (isKeyring(a.principalHex)) return reject('AUTHORITY_RECOVERY_KEYRING', 'only guardians change the recovery keyring')
          // Account roles and group policies follow accounts: binding a device to an account that
          // carries anything by name (other than the one its attested join request or its earlier
          // binding verified) needs the owner's admin. A fresh account (an invite keyring's) needs admit
          const verifiedAccount = next.joinRequests.get(a.principalHex)?.accountId ?? next.accounts.get(a.principalHex) ?? next.settledJoins.get(a.principalHex)
          const unverifiedAccount = a.accountId !== undefined && a.accountId !== verifiedAccount && accountCarriesGrants(next, a.accountId)
          const need = (STRONG_ROLES.has(a.role) || isStrong(a.principalHex) || next.revoked.has(a.principalHex) || unverifiedAccount) ? 'admin' : 'admit'
          if (!has(need)) return reject('AUTHORITY_UNAUTHORIZED', `admitting a ${a.role} needs ${need}`)
          const request = next.joinRequests.get(a.principalHex)
          next.roles.set(a.principalHex, a.role)
          next.revoked.delete(a.principalHex)
          next.joinRequests.delete(a.principalHex)
          if (a.accountId !== undefined) next.accounts.set(a.principalHex, a.accountId)
          adoptRequestName(a.principalHex, request)
          break
        }
        case 'revoke_device': {
          if (a.principalHex === genesis.creatorPublicKeyHex && author !== genesis.creatorPublicKeyHex) {
            return reject('AUTHORITY_UNAUTHORIZED', 'only the creator removes the creator')
          }
          if (a.principalHex !== author) {
            const need = isStrong(a.principalHex) ? 'admin' : 'admit'
            if (!has(need)) return reject('AUTHORITY_UNAUTHORIZED', `removing this device needs ${need}`)
          }
          if (isKeyring(a.principalHex)) return reject('AUTHORITY_RECOVERY_KEYRING', 'clearing the guardians removes the recovery keyring')
          removeDevice(a.principalHex)
          break
        }
        case 'admission_mode': {
          // Requiring approval tightens admission: any admitter may. Lifting it needs an owner's
          // device; an agent or a hosted connection may require approval, never lift it.
          const lifting = a.mode === 'attested' && next.admissionMode === 'approval'
          if (!has(lifting ? 'admin' : 'admit')) return reject('AUTHORITY_UNAUTHORIZED', `changing how devices join needs ${lifting ? 'admin' : 'admit'}`)
          if (lifting && /^(?:agent|mcp):/u.test(next.accounts.get(author) ?? '')) {
            return reject('AUTHORITY_UNAUTHORIZED', "only a person's device turns approval off")
          }
          next.admissionMode = a.mode
          if (a.mode === 'attested') next.joinRequests.clear()
          break
        }
        case 'approval_scope': {
          // Holding every account back tightens admission: any admitter may. Widening it again
          // needs an owner's device, as lifting approval does
          const widening = a.scope === 'unnamed' && next.approvalScope === 'every'
          if (!has(widening ? 'admin' : 'admit')) return reject('AUTHORITY_UNAUTHORIZED', `changing whom approval holds back needs ${widening ? 'admin' : 'admit'}`)
          if (widening && /^(?:agent|mcp):/u.test(next.accounts.get(author) ?? '')) {
            return reject('AUTHORITY_UNAUTHORIZED', "only a person's device lets named accounts skip approval again")
          }
          next.approvalScope = a.scope
          break
        }
        case 'owner_grant': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'changing the owner grant needs admin')
          next.ownerGrant = a.role
          break
        }
        case 'decline_join': {
          if (!has('admit')) return reject('AUTHORITY_UNAUTHORIZED', 'declining a join request needs admit')
          next.joinRequests.delete(a.principalHex)
          break
        }
        case 'approve_join': {
          const request = next.joinRequests.get(a.principalHex)
          if (request === undefined) return reject('AUTHORITY_MALFORMED', 'no such join request')
          if (request.accountId === undefined) return reject('AUTHORITY_MALFORMED', "only a signed-in device's request inherits its account's roles: admit it with a role")
          // What it inherits now decides who may approve it, as admitting that role would
          const inherited = signInRole(next, defaultJoinRoleOf(next, genesis), a.principalHex, request.accountId, request.groups ?? [])
          const need = inherited !== null && STRONG_ROLES.has(inherited) ? 'admin' : 'admit'
          if (!has(need)) return reject('AUTHORITY_UNAUTHORIZED', `approving a device that inherits ${inherited} needs ${need}`)
          next.joinRequests.delete(a.principalHex)
          next.delegatedJoins.delete(a.principalHex)
          next.settledJoins.set(a.principalHex, request.accountId)
          next.accounts.set(a.principalHex, request.accountId)
          if (request.groups !== undefined && request.groups.length > 0) next.joinGroups.set(a.principalHex, request.groups)
          else next.joinGroups.delete(a.principalHex)
          adoptRequestName(a.principalHex, request)
          break
        }
        case 'default_join_role': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'setting the default join role needs admin')
          next.defaultJoinRole = a.role
          break
        }
        case 'branch_policy': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'setting who reads a branch needs admin')
          if (a.policy === null) next.branchPolicies.delete(a.branch)
          else next.branchPolicies.set(a.branch, a.policy)
          break
        }
        case 'group_policy': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'setting who holds a key group needs admin')
          if (a.policy === null) next.groupPolicies.delete(a.group)
          else next.groupPolicies.set(a.group, a.policy)
          break
        }
        case 'account_role': {
          const existingRole = next.accountRoles.get(a.accountId)
          if (a.accountId === genesis.creatorAccountId && existingRole === 'owner' && a.role !== 'owner' && author !== genesis.creatorPublicKeyHex) {
            return reject('AUTHORITY_UNAUTHORIZED', 'only the creator changes the creator account role')
          }
          const need = ((a.role !== null && STRONG_ROLES.has(a.role)) || (existingRole !== undefined && STRONG_ROLES.has(existingRole))) ? 'admin' : 'admit'
          if (!has(need)) return reject('AUTHORITY_UNAUTHORIZED', `${a.role === null ? 'taking an account role away' : `giving an account the ${a.role} role`} needs ${need}`)
          if (a.role === null) next.accountRoles.delete(a.accountId)
          else next.accountRoles.set(a.accountId, a.role)
          break
        }
        case 'join': {
          if (presetOf(genesis.authorityRules) !== 'attestedAdmission') {
            return reject('AUTHORITY_MALFORMED', 'this log does not take attested joins')
          }
          const body: JoinAttestationBody = {
            logId: genesis.logId,
            deviceHex: author,
            accountId: a.accountId,
            issuedAtMs: a.issuedAtMs,
            expiresAtMs: a.expiresAtMs,
            groups: a.groups ?? [],
          }
          if (!verifyJoinAttestation(a.issuerHex, body, a.signatureHex)) {
            return reject('AUTHORITY_ATTESTATION_INVALID', 'the issuer signature does not cover this device and log')
          }
          if (next.banned.has(author) || next.banned.has(accountBanSubject(a.accountId))) {
            return reject('AUTHORITY_BANNED', 'this device or account is banned from the log')
          }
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
        case 'group_epoch': {
          // A group a removed device still reads (stale) may be rekeyed by any writer the group
          // admits too: a group only writers hold would otherwise keep writing to the removed one
          const healing = next.staleGroups.has(a.group) && has('write')
          if (!has('admit') && !has('deliver_keys') && !healing) return reject('AUTHORITY_UNAUTHORIZED', 'starting a group epoch needs admit or deliver_keys (or write, for a stale group)')
          // Whoever starts an epoch knows its key: only a member the group's policy admits
          if (!groupAdmits(next, genesis, a.group, author)) return reject('AUTHORITY_UNAUTHORIZED', `group ${a.group} is not this device's to key`)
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
              commitments: new Map([[a.epoch, a.keyCommitment]]),
              pseudonyms: new Map([[a.epoch, new Set(a.pseudonyms)]]),
            })
          } else {
            g.currentEpoch = a.epoch
            g.minWriteEpoch = a.epoch
            g.commitments.set(a.epoch, a.keyCommitment)
            g.pseudonyms.set(a.epoch, new Set(a.pseudonyms))
          }
          break
        }
        case 'group_pseudonyms': {
          if (!has('admit') && !has('deliver_keys')) return reject('AUTHORITY_UNAUTHORIZED', 'listing pseudonyms needs admit or deliver_keys')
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
          // Declaring an alias, or pointing it at another source, is governance (`bind`). Moving a
          // declared alias to a later cut of the same source only relays newer data (`read`).
          const declared = next.imports.get(a.alias)
          const relay =
            declared !== undefined && declared.sourceLogId === a.sourceLogId && declared.viewName === a.viewName
          const delegated = next.delegations.has(a.alias)
          // Who a delegation's source is decides who holds roles here: changing it is the delegation's (admin) business
          if (delegated && !relay) return reject('AUTHORITY_MALFORMED', `import ${a.alias} gives roles (delegate): remove its delegation before pointing it elsewhere`)
          if (delegated && a.grants === undefined) return reject('AUTHORITY_MALFORMED', `import ${a.alias} gives roles (delegate): it advances only with its grants`)
          const source = a.sourceGenesis
          if (!relay && (!source || source.logId !== a.sourceLogId || genesisLogId(source) !== a.sourceLogId)) {
            return reject('AUTHORITY_MALFORMED', 'the import genesis is not the source log genesis')
          }
          const exporterHex = relay ? declared.exporterHex : source!.creatorPublicKeyHex
          const cut = a.cut
          if (!verifyExportedViewCut(cut, exporterHex) || cut.logId !== a.sourceLogId || cut.viewName !== a.viewName) return reject('AUTHORITY_MALFORMED', 'invalid exported view signature')
          if (relay && (cut.cutTimeMs < declared.cutTimeMs || (cut.cutTimeMs === declared.cutTimeMs && cut.viewRoot !== declared.root))) return reject('AUTHORITY_MALFORMED', 'stale or conflicting exported view')
          if (!has(relay ? 'read' : 'bind')) {
            return reject('AUTHORITY_UNAUTHORIZED', relay ? 'relaying an import cut needs read' : 'declaring an import needs bind')
          }
          const register: ImportRegister = {
            sourceLogId: a.sourceLogId,
            viewName: a.viewName,
            exporterHex, cutTimeMs: cut.cutTimeMs, root: cut.viewRoot,
          }
          if (a.grants === undefined) {
            next.imports.set(a.alias, register)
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
            next.imports.set(a.alias, { ...(held ?? register), staged: { viewRoot: cut.viewRoot, author, changes: staged } })
            break
          }
          // The held cut and the changes must give the root the source notary signed
          const grants = applyViewChanges(a.viewName, held?.cut ?? held?.grants ?? NO_GRANTS, staged, cut.viewRoot)
          if (grants === null) return reject('AUTHORITY_MALFORMED', `the changes of import ${a.alias} do not give the delegation view the cut commits to`)
          if (grants.size > MAX_DELEGATION_GRANTS) return reject('AUTHORITY_MALFORMED', `a delegation view holds at most ${MAX_DELEGATION_GRANTS} entries`)
          const expiry = nextExpiry(grants.values())
          next.imports.set(a.alias, { ...register, grants, ...(expiry !== undefined ? { nextExpiryMs: expiry } : {}) })
          break
        }
        case 'delegate': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'delegating roles to another log needs admin')
          if (a.maxRole === null) {
            next.delegations.delete(a.alias)
            break
          }
          if (next.imports.get(a.alias)?.grants === undefined) {
            return reject('AUTHORITY_MALFORMED', `import ${a.alias} is not a delegation view imported with its grants`)
          }
          if (!next.delegations.has(a.alias) && next.delegations.size >= MAX_DELEGATIONS) {
            return reject('AUTHORITY_MALFORMED', `a log keeps at most ${MAX_DELEGATIONS} delegations`)
          }
          next.delegations.set(a.alias, { maxRole: a.maxRole, ...(a.maxStalenessMs !== undefined ? { maxStalenessMs: a.maxStalenessMs } : {}) })
          break
        }
        case 'bind': {
          if (!has('bind')) return reject('AUTHORITY_UNAUTHORIZED', 'binding a topic needs bind')
          if (next.isSealed('bind', a.topic)) return reject('AUTHORITY_SEALED', `bind on ${a.topic} is sealed`)
          const bound = next.bindings.get(a.topic)
          if (bound !== undefined && bound.domain !== a.domain) {
            return reject('AUTHORITY_MALFORMED', `${a.topic} is bound in domain ${bound.domain}`)
          }
          next.bindings.set(a.topic, {
            topic: a.topic,
            domain: a.domain,
            module: a.module,
            exportName: a.exportName,
            imports: a.imports,
            builtins: a.builtins,
            initialState: a.initialState,
            ...(a.config === undefined || a.config === null ? {} : { config: a.config }),
            programHash: bindingProgramHash(a),
          })
          break
        }
        case 'wrap_key': {
          // A device that just joined in this fact, or waits as a join request, publishes it too: whoever
          // admits or approves it seals its keys at once
          // (its join came first in this fact and was accepted, as a member or a request, or the fact fails)
          const joinedHere = (selfAdmission || boundRedemption) && !next.revoked.has(author)
          if (!has('read') && !joinedHere && !next.joinRequests.has(author)) return reject('AUTHORITY_UNAUTHORIZED', 'publishing a wrap key needs read')
          next.wrapKeys.set(author, a.wrapKeyHex)
          break
        }
        case 'member_wrap_key': {
          if (!has('admit')) return reject('AUTHORITY_UNAUTHORIZED', "stating a member's wrap key needs admit")
          if (isKeyring(a.principalHex)) return reject('AUTHORITY_RECOVERY_KEYRING', 'only guardians change the recovery keyring')
          if (!next.roles.has(a.principalHex) || next.revoked.has(a.principalHex)) return reject('AUTHORITY_MALFORMED', 'the wrap key must name a current member')
          if (!next.wrapKeys.has(a.principalHex)) next.wrapKeys.set(a.principalHex, a.wrapKeyHex)
          break
        }
        case 'seal': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'sealing needs admin')
          next.seals.add(`${a.action}:${a.resource}`)
          break
        }
        case 'release': {
          if (!has('bind')) return reject('AUTHORITY_UNAUTHORIZED', 'publishing a release needs bind')
          if (next.isSealed('release', a.branch)) return reject('AUTHORITY_UNAUTHORIZED', `branch ${a.branch} is sealed`)
          next.releases.set(a.branch, { treeRoot: a.treeRoot, entry: a.entry, files: a.files, author })
          break
        }
        case 'unrelease': {
          if (!has('bind')) return reject('AUTHORITY_UNAUTHORIZED', 'withdrawing a release needs bind')
          if (next.isSealed('release', a.branch)) return reject('AUTHORITY_UNAUTHORIZED', `branch ${a.branch} is sealed`)
          next.releases.delete(a.branch)
          break
        }
        case 'route': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'routing participants needs admin')
          if (a.branch === null) next.routes.delete(a.key)
          else next.routes.set(a.key, a.branch)
          break
        }
        case 'bad_notice':
        case 'bad_notice_confirm': {
          if (!has('read')) return reject('AUTHORITY_UNAUTHORIZED', 'reporting a notice needs read')
          if (a.senderHex === author) return reject('AUTHORITY_MALFORMED', 'a sender cannot report its own notice')
          const record: BadNoticeRecord = { group: a.group, sender: a.senderHex, factHash: a.factHash, by: author }
          const key = `${a.group}|${a.senderHex}|${a.factHash}|${author}`
          if (a.relation === 'bad_notice') next.badNotices.set(key, record)
          else next.badNoticeConfirms.set(key, record)
          break
        }
        case 'invite': {
          const need = STRONG_ROLES.has(a.role) ? 'admin' : 'admit'
          if (!has(need)) return reject('AUTHORITY_UNAUTHORIZED', `inviting a ${a.role} needs ${need}`)
          const id = inviteIdOf(a.publicKeyHex)
          if (next.invites.has(id)) return reject('AUTHORITY_MALFORMED', 'this invite key is already used')
          next.invites.set(id, { publicKeyHex: a.publicKeyHex, role: a.role, maxUses: a.maxUses, expiresAtMs: a.expiresAtMs, uses: 0, revoked: false, redeemers: [], ...(a.accountDigest !== undefined ? { accountDigest: a.accountDigest } : {}) })
          break
        }
        case 'revoke_invite': {
          const inv = next.invites.get(a.inviteId)
          if (inv === undefined) return reject('AUTHORITY_MALFORMED', 'no such invite')
          if (!has(STRONG_ROLES.has(inv.role) ? 'admin' : 'admit')) return reject('AUTHORITY_UNAUTHORIZED', 'withdrawing this invite needs admit')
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
          // A device that redeemed it already (a join retried after its answer was lost, or waiting
          // for approval) spends nothing again
          if (!inv.redeemers.includes(author) || next.revoked.has(author)) {
            if (nowMs > inv.expiresAtMs) return reject('AUTHORITY_INVITE_EXPIRED', 'the invite expired')
            if (next.revoked.has(author)) return reject('AUTHORITY_UNAUTHORIZED', 'this device was removed; an admin re-admits it')
            let valid: boolean
            try {
              valid = verifyMLDSA65Sync(hexToBytes(inv.publicKeyHex), inviteRedeemMessage({ logId: genesis.logId, inviteId: a.inviteId, deviceHex: author }), hexToBytes(a.signatureHex))
            } catch {
              valid = false
            }
            if (!valid) return reject('AUTHORITY_INVITE_INVALID', 'the invite signature does not cover this device and log')
            if (inv.uses >= inv.maxUses) return reject('AUTHORITY_INVITE_EXHAUSTED', 'the invite has no uses left')
            next.invites.set(a.inviteId, { ...inv, uses: inv.uses + 1, redeemers: [...inv.redeemers, author] })
          }
          // A bound invite's role follows once the rules accept its join (below)
          if (inv.accountDigest !== undefined) {
            boundInvite = { inviteId: a.inviteId, role: inv.role }
            break
          }
          // An existing stronger role stays
          if (next.roles.has(author)) break
          // A log that requires approval keeps the redemption as a request: a forwarded invite link
          // lets no one in unseen. An admitter approves it with the invite's role
          if (next.admissionMode === 'approval') {
            queueJoinRequest(next.joinRequests, author, { inviteId: a.inviteId, role: inv.role, requestedAtMs: nowMs })
            break
          }
          next.roles.set(author, inv.role)
          break
        }
        case 'open_join': {
          if (next.banned.has(author)) return reject('AUTHORITY_BANNED', 'this device is banned from the log')
          if (!next.openRoles.includes(a.role) || next.revoked.has(author)) {
            return reject('AUTHORITY_OPEN_ROLE_REJECTED', `${a.role} is not an open role, or the device was removed`)
          }
          // A log that requires approval holds open joins back too, as requests with their role
          if (next.admissionMode === 'approval' && !next.roles.has(author) && !next.settledJoins.has(author)) {
            queueJoinRequest(next.joinRequests, author, { role: a.role, requestedAtMs: nowMs })
            break
          }
          openJoinRole = a.role
          next.openJoins.set(author, a.role)
          break
        }
        case 'open_roles': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'opening or closing roles needs admin')
          next.openRoles = [...a.roles]
          break
        }
        case 'guest_writes': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'letting guests write, or stopping them, needs admin')
          next.guestWrites = a.guestWrites
          break
        }
        case 'derivation_deciders': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'configuring derivation deciders needs admin')
          next.derivationDeciders = a.derivationDeciders === null ? null : canonicalDerivationDeciders(a.derivationDeciders)
          break
        }
        case 'history_retention': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'setting how much history the log keeps needs admin')
          next.historyRetention = a.retention
          break
        }
        case 'ban': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'banning needs admin')
          if (a.banned) {
            const account = a.subject.startsWith('account:') ? a.subject.slice('account:'.length) : next.accounts.get(a.subject)
            if (a.subject === genesis.creatorPublicKeyHex || (account !== undefined && account === genesis.creatorAccountId)) {
              return reject('AUTHORITY_MALFORMED', "the log's creator is never banned")
            }
            next.banned.add(a.subject)
          } else next.banned.delete(a.subject)
          break
        }
        case 'withdraw': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'withdrawing facts needs admin')
          for (const id of a.factIds) next.withdrawn.add(id)
          break
        }
        case 'org_group_role': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'setting an organization group rule needs admin')
          if (a.role === null) next.orgGroupRoles.delete(a.group)
          else {
            if (!next.orgGroupRoles.has(a.group) && next.orgGroupRoles.size >= MAX_ORG_GROUP_RULES) {
              return reject('AUTHORITY_MALFORMED', `a log keeps at most ${MAX_ORG_GROUP_RULES} organization group rules`)
            }
            next.orgGroupRoles.set(a.group, a.role)
          }
          break
        }
        case 'quorum': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'setting a quorum needs admin')
          next.quorum = a.quorum
          if (a.quorum === null) next.proposals.clear()
          break
        }
        case 'propose': {
          if (next.quorum === null) return reject('AUTHORITY_MALFORMED', 'this log has no quorum: its administrators act directly')
          if (!quorumApproves(next, genesis, author)) return reject('AUTHORITY_UNAUTHORIZED', 'only an approver of the log\'s quorum proposes')
          if (a.expiresAtMs <= nowMs || a.expiresAtMs > nowMs + MAX_PROPOSAL_TTL_MS) {
            return reject('AUTHORITY_MALFORMED', `a proposal lapses after now and within ${MAX_PROPOSAL_TTL_MS} ms`)
          }
          const id = proposalIdOf(genesis.logId, a.nonce, a.assertions)
          if (next.proposals.has(id)) return reject('AUTHORITY_MALFORMED', 'this proposal is already pending')
          queueProposal(next.proposals, id, {
            assertions: a.assertions, nonce: a.nonce, proposer: author, proposerKey: approverKey(next, author),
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
          if (!quorumApproves(next, genesis, author)) return reject('AUTHORITY_UNAUTHORIZED', 'only an approver of the log\'s quorum endorses')
          if (!p.endorsers.includes(author)) next.proposals.set(a.proposalId, { ...p, endorsers: [...p.endorsers, author] })
          const failed = settle(a.proposalId)
          if (failed !== null) return failed
          break
        }
        case 'withdraw_proposal': {
          const p = next.proposals.get(a.proposalId)
          if (p === undefined) return reject('AUTHORITY_PROPOSAL_UNKNOWN', 'no such pending proposal')
          if (!isMemberOf(next, author) || approverKey(next, author) !== p.proposerKey) {
            return reject('AUTHORITY_UNAUTHORIZED', 'only its proposer withdraws a proposal')
          }
          next.proposals.delete(a.proposalId)
          break
        }
        case 'guardians': {
          const old = next.guardians
          // Whoever could admit the recovery role (or the one it replaces) sets it, never above its own role
          const strong = (a.guardians !== null && STRONG_ROLES.has(a.guardians.role)) || (old !== null && STRONG_ROLES.has(old.role))
          if (!has(strong ? 'admin' : 'admit')) return reject('AUTHORITY_UNAUTHORIZED', `setting recovery guardians for this role needs ${strong ? 'admin' : 'admit'}`)
          const own = effectiveRole(next, genesis, author)
          if (a.guardians !== null && (own === null || ROLE_RANK[a.guardians.role] > ROLE_RANK[own])) {
            return reject('AUTHORITY_UNAUTHORIZED', `guardians recover at most the setter's own role (${own ?? 'none'})`)
          }
          // The previous keyring leaves as a removed device does (its groups need a new epoch), its requests with it
          if (old !== null) removeDevice(old.keyringHex)
          next.recoveryRequests.clear()
          next.guardians = null
          if (a.guardians === null) break
          const k = a.guardians.keyringHex
          if (next.revoked.has(k) || next.roles.has(k) || authorityPrincipals(next).has(k)) {
            return reject('AUTHORITY_MALFORMED', 'a recovery keyring is a fresh key')
          }
          next.roles.set(k, 'reader')
          next.wrapKeys.set(k, a.guardians.keyringWrapKeyHex)
          const accountId = next.accounts.get(author) ?? next.settledJoins.get(author)
          next.guardians = { ...a.guardians, ...(accountId !== undefined ? { accountId } : {}), setAtMs: nowMs }
          break
        }
        case 'recovery_request': {
          if (next.guardians === null) return reject('AUTHORITY_RECOVERY_NOT_SET', 'this log has no recovery guardians')
          if (next.revoked.has(author)) return reject('AUTHORITY_UNAUTHORIZED', 'this device was removed; an admin re-admits it')
          // Guardians of an account recover it onto a device signed in as that account, so other accounts'
          // devices cannot crowd its request out: one the log knows as the account, or one carrying a fresh
          // attestation of it from a trusted issuer
          const account = next.guardians.accountId
          if (account !== undefined) {
            const known = next.settledJoins.get(author) ?? next.delegatedJoins.get(author) ?? next.joinRequests.get(author)?.accountId ?? next.accounts.get(author)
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
          const ofAccount = account !== undefined && isMemberOf(next, author) && (next.accounts.get(author) ?? next.settledJoins.get(author)) === account
          if (author !== a.principalHex && !ofAccount && !has('admit')) {
            return reject('AUTHORITY_UNAUTHORIZED', 'cancelling a recovery needs admit, or a device of the recovered account')
          }
          next.recoveryRequests.delete(a.principalHex)
          break
        }
        case 'recover': {
          const g = next.guardians
          if (g === null) return reject('AUTHORITY_RECOVERY_NOT_SET', 'this log has no recovery guardians')
          if (author !== g.keyringHex) return reject('AUTHORITY_UNAUTHORIZED', 'only the recovery keyring completes a recovery')
          const request = next.recoveryRequests.get(a.principalHex)
          if (request === undefined) return reject('AUTHORITY_RECOVERY_REQUEST_UNKNOWN', 'no pending recovery request for this device')
          if (nowMs < request.requestedAtMs + g.delayMs) return reject('AUTHORITY_RECOVERY_DELAY', 'the recovery delay has not passed')
          const shares = recoveryShareCount(g, request)
          if (shares < g.threshold) return reject('AUTHORITY_RECOVERY_BELOW_THRESHOLD', `${shares} of ${g.threshold} guardians answered`)
          const current = next.roles.get(a.principalHex)
          if (current === undefined || ROLE_RANK[current] < ROLE_RANK[g.role]) next.roles.set(a.principalHex, g.role)
          if (g.accountId !== undefined && !next.accounts.has(a.principalHex)) next.accounts.set(a.principalHex, g.accountId)
          next.wrapKeys.set(a.principalHex, request.wrapKeyHex)
          next.joinRequests.delete(a.principalHex)
          next.recoveryRequests.delete(a.principalHex)
          recovered.add(a.principalHex)
          break
        }
        case 'display_name': {
          if (!has('read')) return reject('AUTHORITY_UNAUTHORIZED', 'naming oneself needs read')
          const key = displayNameKey(author, next.accounts.get(author))
          if (a.displayName === null) next.displayNames.delete(key)
          else next.displayNames.set(key, a.displayName)
          break
        }
        case 'domain_lane': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', "changing a domain's lane needs admin")
          if (next.isSealed('lane', a.domain)) return reject('AUTHORITY_SEALED', `the lane of ${a.domain} is sealed`)
          const segments = next.domainLane.get(a.domain)
          if (segments === undefined) return reject('AUTHORITY_UNKNOWN_DOMAIN', `no domain ${a.domain}`)
          if (a.domain === AUTHORITY_DOMAIN) return reject('AUTHORITY_MALFORMED', 'the authority domain stays in authored order')
          const unsupported = laneProblem(a.lane)
          if (unsupported !== null) return reject('DOMAIN_LANE_UNSUPPORTED', unsupported)
          next.domainLane.set(a.domain, withSegment(segments, { from: nowMs + 1, lane: a.lane }))
          break
        }
        case 'domain_finality': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', "changing a domain's finality needs admin")
          if (next.isSealed('finality', a.domain)) return reject('AUTHORITY_SEALED', `the finality of ${a.domain} is sealed`)
          const segments = next.domainFinality.get(a.domain)
          if (segments === undefined) return reject('AUTHORITY_UNKNOWN_DOMAIN', `no domain ${a.domain}`)
          next.domainFinality.set(a.domain, withSegment(segments, { from: nowMs + 1, verifier: a.verifier }))
          break
        }
        case 'domain_privacy': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', "changing a domain's privacy needs admin")
          if (next.isSealed('privacy', a.domain)) return reject('AUTHORITY_SEALED', `the privacy of ${a.domain} is sealed`)
          const segments = next.domainPrivacy.get(a.domain)
          if (segments === undefined) return reject('AUTHORITY_UNKNOWN_DOMAIN', `no domain ${a.domain}`)
          if (a.domain === AUTHORITY_DOMAIN) return reject('AUTHORITY_MALFORMED', 'the authority domain stays public')
          next.domainPrivacy.set(a.domain, withSegment(segments, { from: nowMs + 1, privacy: a.privacy }))
          break
        }
        case 'registry_entry': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'changing a registry needs admin')
          if (next.isSealed(`registry:${a.name}`, AUTHORITY_DOMAIN)) return reject('AUTHORITY_SEALED', `registry entry ${a.name} is sealed`)
          const evaluated = a.registry === 'rules' || a.registry === 'hook'
          if (evaluated && a.body === undefined) return reject('PROGRAM_BODY_NOT_INLINE', `a ${a.registry} entry carries its body inline`)
          if (a.body !== undefined) {
            const refused = inlineBodyRefusal(a.ref, a.body, a.registry === 'rules' ? RULE_SOURCE_MAX_BYTES : PROGRAM_INLINE_MAX_BYTES)
            if (refused !== null) return refused
          }
          next.registry.set(a.name, withSegment(next.registry.get(a.name) ?? [], { from: nowMs + 1, registry: a.registry, ref: a.ref, profile: a.profile }))
          break
        }
        case 'authority_rules': {
          if (!has('admin')) return reject('AUTHORITY_UNAUTHORIZED', 'binding the authority rules needs admin')
          if (next.isSealed('authority_rules', AUTHORITY_DOMAIN)) return reject('AUTHORITY_SEALED', 'the authority rules are sealed')
          const standard = Object.values(STANDARD_RULES).includes(a.rules)
          if (a.source === undefined && !standard) return reject('PROGRAM_BODY_NOT_INLINE', 'a rule set that is not standard carries its source inline')
          if (a.source !== undefined) {
            const refused = inlineBodyRefusal(a.rules, utf8(a.source), RULE_SOURCE_MAX_BYTES)
            if (refused !== null) return refused
          }
          for (const hook of [a.hooks?.authorize, a.hooks?.post]) {
            if (hook === undefined) continue
            const refused = inlineBodyRefusal(hook.ref, hook.wasm, PROGRAM_INLINE_MAX_BYTES)
            if (refused !== null) return refused
          }
          const hooks = a.hooks === undefined ? undefined : {
            ...(a.hooks.authorize !== undefined ? { authorize: a.hooks.authorize.ref } : {}),
            ...(a.hooks.post !== undefined ? { post: a.hooks.post.ref } : {}),
          }
          next.authorityRules = withSegment(next.authorityRules, { from: nowMs + 1, rules: a.rules, ...(hooks !== undefined ? { hooks } : {}) })
          break
        }
      }
    }
    return null
  }
  // A proposal whose endorsing approver accounts reached the threshold applies now, atomically with the fact
  const settle = (id: string): AuthorityRejected | null => {
    const p = next.proposals.get(id)!
    if (next.quorum === null || proposalEndorsements(next, genesis, p) < next.quorum.threshold) return null
    next.proposals.delete(id)
    const failed = run(p.assertions, p.proposer, () => true)
    if (failed !== null) return reject(failed.code, `proposal ${id}: ${failed.reason}`)
    appliedProposal = true
    return null
  }
  // While the log has a quorum, what needs `admin` is a proposal's: a device that would act alone
  // (an administrator, or an approver) is told to propose it
  let quorumRequired = false
  const direct = (action: string): boolean => {
    const allowed = has(action)
    if (action !== 'admin' || regs.quorum === null || !(allowed || quorumApproves(regs, genesis, author))) return allowed
    quorumRequired = true
    return false
  }
  const failed = run(ruled, author, direct)
  if (failed !== null) {
    return quorumRequired ? reject('AUTHORITY_QUORUM_REQUIRED', `${failed.reason}: this log's administrators act by quorum, so propose it`) : failed
  }

  if (pendingJoin !== undefined) {
    const decided = evaluateAuthority(genesis, next, nowMs, pendingJoin)
    const held =
      next.admissionMode === 'approval' &&
      !decided.contains('self_admitted', [vString(author), vString(pendingJoin.account)]) &&
      decided.contains('join_requestable', [vString(author), vString(pendingJoin.account)])
    // An account a delegation lists skips approval as a named account does (not where approval holds
    // every account back): the device holds a role only through the delegation, while it lists the account
    if (held && next.approvalScope !== 'every' && boundInvite === undefined && delegatedAccountRole(next, pendingJoin.account) !== null) {
      next.delegatedJoins.set(author, pendingJoin.account)
      next.accounts.set(author, pendingJoin.account)
      next.joinRequests.delete(author)
      pendingJoin = undefined
    } else if (held) {
      // A log that requires approval keeps a valid attested join as a request for an admitter
      queueJoinRequest(next.joinRequests, author, {
        accountId: pendingJoin.account,
        requestedAtMs: nowMs,
        ...(boundInvite !== undefined ? boundInvite : {}),
        ...(pendingJoin.groups.length > 0 ? { groups: pendingJoin.groups } : {}),
      })
      pendingJoin = undefined
      boundInvite = undefined
    }
  }
  if (pendingJoin !== undefined) {
    const decided = evaluateAuthority(genesis, next, nowMs, pendingJoin)
    if (!decided.contains('self_admitted', [vString(author), vString(pendingJoin.account)])) {
      return reject(
        'AUTHORITY_SELF_ADMISSION_REJECTED',
        'the attestation is not from a trusted issuer, is not fresh at the authority clock, or the device was removed',
      )
    }
  }
  // With no default join role, a sign-in nothing gives a role waits for an admitter, as under approval
  if (pendingJoin !== undefined && boundInvite === undefined && defaultJoinRoleOf(next, genesis) === null &&
    signInRole(next, null, author, pendingJoin.account, pendingJoin.groups) === null) {
    queueJoinRequest(next.joinRequests, author, {
      accountId: pendingJoin.account,
      requestedAtMs: nowMs,
      ...(pendingJoin.groups.length > 0 ? { groups: pendingJoin.groups } : {}),
    })
    pendingJoin = undefined
  }
  if (pendingJoin !== undefined) {
    next.settledJoins.set(author, pendingJoin.account)
    next.delegatedJoins.delete(author)
    next.accounts.set(author, pendingJoin.account)
    if (pendingJoin.groups.length > 0) next.joinGroups.set(author, pendingJoin.groups)
    else next.joinGroups.delete(author)
    // An existing stronger role stays
    if (boundInvite !== undefined && !next.roles.has(author)) next.roles.set(author, boundInvite.role)
  }

  // Grants this fact brought in may have lapsed already
  for (const [alias, imp] of lapsedImports(next, nowMs)) next.imports.set(alias, imp)
  const evaluation = evaluateAuthority(genesis, next, nowMs)
  if (openJoinRole !== undefined && !evaluation.contains('member_role', [vString(author), vString(openJoinRole)])) {
    return reject('AUTHORITY_OPEN_ROLE_REJECTED', `${openJoinRole} is not an open role, or the device was removed`)
  }
  // The name a join carried: the member's now, else its request's (names are not authority inputs)
  if (joinName !== undefined) {
    const request = next.joinRequests.get(author)
    if (evaluation.contains('can', [vString(author), vString('read'), logId])) {
      next.displayNames.set(displayNameKey(author, next.accounts.get(author)), joinName)
    } else if (request !== undefined) {
      next.joinRequests.set(author, { ...request, displayName: joinName })
    }
  }
  // A quorum its approvers cannot reach would lock governance for good. What other logs decide
  // (delegated cuts this fact relays, grants that lapsed) is never this fact's to refuse: it is
  // refused only for approvers its own assertions take away.
  if (next.quorum !== null) {
    const approvers = quorumApproverAccounts(next, genesis).size
    if (approvers < next.quorum.threshold && (base.quorum !== next.quorum || approvers < sourcedApprovers(genesis, base, next))) {
      return reject('AUTHORITY_QUORUM_LOCKOUT', `the quorum needs ${next.quorum.threshold} approvers' accounts and this would leave ${approvers}`)
    }
  }
  // Making a device an approver is governance too (see QuorumConfig): outside a proposal, a device
  // becomes one, or counts for another account, only by an account the host attested for it, by
  // its key the quorum names, or by the delegated cuts this fact relays (their source's decision)
  if (regs.quorum !== null && next.quorum !== null && !appliedProposal) {
    const relayed = withRelayedCuts(base, next)
    const counts = (r: AuthorityRegistersRecord, d: string, key: string): boolean => quorumApproves(r, genesis, d) && approverKey(r, d) === key
    for (const d of membersOf(next)) {
      if (!quorumApproves(next, genesis, d)) continue
      const key = approverKey(next, d)
      if (counts(base, d, key) || counts(relayed, d, key) || next.quorum.approvers.principals?.includes(d) === true || recovered.has(d)) continue
      const attested = joinedAccountOf(next, d) ?? base.joinRequests.get(d)?.accountId
      if (attested !== undefined && key === `account:${attested}`) continue
      return reject('AUTHORITY_QUORUM_REQUIRED', `this would make device ${d.slice(0, 16)} an approver of the log's quorum (${key}): propose it`)
    }
  }
  // A group whose current key a member was entitled to before this fact and is not now (removed,
  // demoted, left out by a narrower policy) needs a new epoch, unless this fact started one
  for (const group of rotated) next.staleGroups.delete(group)
  for (const group of next.groups.keys()) {
    if (rotated.has(group) || next.staleGroups.has(group)) continue
    for (const principal of membersOf(regs)) {
      if (groupAdmits(regs, genesis, group, principal) && !(isMemberOf(next, principal) && groupAdmits(next, genesis, group, principal))) {
        next.staleGroups.add(group)
        break
      }
    }
  }
  return { ok: true, registers: next, evaluation }
}

/**
 * The fewest approver accounts the log had before a fact's own assertions: before it, or with only
 * the delegated cuts it relays (what their sources decided) applied.
 */
function sourcedApprovers(genesis: AuthorityGenesis, base: AuthorityRegisters, next: AuthorityRegisters): number {
  return Math.min(quorumApproverAccounts(base, genesis).size, quorumApproverAccounts(withRelayedCuts(base, next), genesis).size)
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

/** Rebuild the registers from a log's authority facts in settled order, skipping rejected ones. */
export function replayAuthority(
  genesis: AuthorityGenesis,
  facts: readonly { readonly fact: SignedFact; readonly timeMs: number }[],
): { readonly registers: AuthorityRegisters; readonly evaluation: ReferenceResult; readonly rejected: number } {
  let regs = AuthorityRegisters.initial(genesis)
  let evaluation = evaluateAuthority(genesis, regs, 0)
  let rejected = 0
  for (const { fact, timeMs } of facts) {
    const current = evaluateAuthority(genesis, regs, timeMs)
    const res = applyAuthorityFact(genesis, regs, current, fact, timeMs)
    if (!res.ok) {
      rejected += 1
      evaluation = current
      continue
    }
    regs = res.registers
    evaluation = res.evaluation
  }
  return { registers: regs, evaluation, rejected }
}

// ---------------------------------------------------------------------------
// Signed service requests: actions that change what a service holds or sends, not what the log
// means (lockbox storage, checkpoints, subscriptions, notice delivery, exported views, deletion).
// The signer must hold the capability the action names; each nonce is accepted once.
// ---------------------------------------------------------------------------

export type HostRequestAction =
  | 'store_lockboxes'
  | 'pull'
  | 'subscribe'
  | 'update_subscription'
  | 'unsubscribe'
  | 'deliver_notices'
  | 'publish_export'
  | 'delete_log'
  | 'restore_log'
  | 'put_content'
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
  } catch {
    return false
  }
}
