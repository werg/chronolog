/**
 * How the authority's statements are written (docs/ENTRY_FORMAT.md §4): each is its relation and a map of its fields. Keys go
 * by their ids, hashes and signatures are bytes, and everything else is the plain value. A field that has nothing to say is left
 * out. An unknown field, a wrong value or a missing one makes the whole statement none (`readStatement` gives null).
 *
 * One table does both ways, so that whatever is written can be read.
 */
import { areSignerChanges, capabilityProblem, fromOf, isRuntimeCapability, isSignersWord, isSomebody, ROLE_NAME, roleProblem, subjectKind, targetKind, type Says } from '@chronolog/authority'
import { bytesToHex, equalBytes, hexToBytes, isBindName, KEY_SCHEME, principalOf, setOwn, utf8, type KeyHex, type PrincipalId, type StepName } from '@chronolog/canonical'
import { encodeKernelCbor, isOrigin, type GuestLimits, readSealing, readShownRequest, sealingValues } from '@chronolog/kernel'
import { isCircle } from '@chronolog/protocol'
import { CIRCLE_MAX_MEMBERS, type CircleAssertion } from './circles.js'
import type { AudienceQuestion } from './authority-seats.js'
import type { SeatShown } from './authority-sources.js'
import {
  canonicalOrgGroups, isBindConfig, isKeyringScope, isProposable, isStringRecord, parseBranchPolicy, policyByIds, parseGuestLimits, parseHistoryRetention, parseQuorum, MAX_BIND_TOPICS, validDisplayName, validOrgGroups, validSeal,
} from './authority-values.js'
import type { ApprovalRule, AuthorityAssertion, AuthorityHookBody, BranchPolicy, HistoryRetention, JoinAttestation, LogGuardian, LogGuardiansConfig, QuorumConfig, ReleaseFile, SealableAction, SealedRecoveryShare, KeyLimit, WithdrawnRequest, WithdrawnSealings } from './datalog-authority.js'
import { isLaw, lawId, MAX_BIND_LAWS, MAX_LAW_ASK_BYTES, MAX_LAW_CHECKERS, MAX_LAW_REASON_BYTES, type Law, type LawClaim, type LawPolicy } from './laws.js'
import { readHosts, writeHosts } from './log-hosts.js'
import { MAX_FACT_FUEL, settingsProblem } from './domain-records.js'
import type { DomainPrivacy, TopicSettings, VerifierBinding } from './log-session-types.js'
import type { MigrationProgramSpec } from './binding-sync.js'
import type { FollowedLine, SaidRelease } from './release-lines.js'
import { DEFAULT_INTERPRETER, REGISTRY_NAME } from './program-registry.js'

const MAX_PROPOSAL_ASSERTIONS = 32
const MAX_GUARDIANS = 16
/** Who confirms accounts at once: each is another one whose stolen key lets people in. */
const MAX_ISSUERS = 8
/** The longest delay a guardian set may impose before shares are accepted. */
const MAX_RECOVERY_DELAY_MS = 30 * 24 * 60 * 60 * 1000
const MAX_RELEASE_FILES = 10_000
/** Steps to a release in another log's state, the name of a form of the state, and why a release was taken back. */
const MAX_LINE_PATH = 16, MAX_FORM = 128, MAX_REASON = 512
/** Grants a key brings along that comes in to work for somebody. */
export const MAX_LIMIT_GRANTS = 16
const MAX_PROFILE = 256
/** Most entries one `withdraw` or `hide` names. */
export const MAX_WITHDRAW_FACTS = 256
/** Sealings of one withdrawn entry. */
export const MAX_WITHDRAWN_SEALINGS = 16
/** Seats one `refresh` writes anew, and capabilities one audience asks for together. */
export const MAX_REFRESH = 256
/** What one `present` says of those asked, a bit for each device, and the numbers of some. */
const MAX_THERE = 4_096, MAX_NUMBERS = 262_144
const MAX_AUDIENCE_CAPS = 8
/** Topics and branches one `approval` names at most. */
const MAX_GUARDED = 64
const MAX_APPROVERS = 64
/** People one entry shows the seats of: as many as rows go into it. */
export const MAX_SEATED = 1024
/** Two slots of a seat, opened: a salt, a place and at most 11 digests each. */
const MAX_SLOT_BYTES = 1024
/** Principals one `revoke_keyring` keeps at most. */
export const MAX_KEYRING_KEEPS = 4096
export const MODULE_REF = /^cas:sha256-[0-9a-f]{64}$/u

/** How one value is written, and read again: undefined where it is none. */
export interface Kind<T> { readonly write: (v: T) => unknown; readonly read: (v: unknown) => T | undefined }
/** A field by its name in the statement. `none` is what a missing one means in the assertion: nothing at all, or null. `usual` is written where the assertion leaves it out. */
interface Field<T> extends Kind<T> { readonly name: string; readonly none?: 'left out' | 'null'; readonly usual?: T }

type Relation = AuthorityAssertion['relation']
type Of<R extends Relation> = Extract<AuthorityAssertion, { readonly relation: R }>
/** Every field of a record: one that is forgotten doesn't compile. */
type Fields<T> = { readonly [K in keyof T]-?: Field<NonNullable<T[K]>> }

// Kinds of values

const of = <T>(is: (v: unknown) => v is T): Kind<T> => ({ write: v => v, read: v => (is(v) ? v : undefined) })
const matching = (is: (v: string) => boolean): Kind<string> => of((v): v is string => typeof v === 'string' && is(v))
export const text = (most = Infinity, least = 1): Kind<string> => matching(v => v.length >= least && v.length <= most)
const count = (least = 0, most = Number.MAX_SAFE_INTEGER): Kind<number> => of((v): v is number => Number.isSafeInteger(v) && (v as number) >= least && (v as number) <= most)
const yes: Kind<boolean> = of((v): v is boolean => typeof v === 'boolean')
const one = <T extends string>(...words: readonly T[]): Kind<T> => of((v): v is T => (words as readonly unknown[]).includes(v))
/** Bytes, hex in the assertion. */
const bytes = (length?: number): Kind<string> => ({
  write: hexToBytes,
  read: v => (v instanceof Uint8Array && (length === undefined ? v.length > 0 : v.length === length) ? bytesToHex(v) : undefined),
})
const hash = bytes(32)
/** Bytes that stay bytes, `most` of them. */
const raw = (most: number): Kind<Uint8Array> => ({ write: v => v, read: v => v instanceof Uint8Array && v.length <= most ? v : undefined })
/** A whole key, as `[scheme, bytes]`. */
const wholeKey: Kind<string> = {
  write: v => [KEY_SCHEME, hexToBytes(v)],
  read: v => (Array.isArray(v) && v.length === 2 && v[0] === KEY_SCHEME && v[1] instanceof Uint8Array && v[1].length === 1952 ? bytesToHex(v[1]) : undefined),
}
const key: Kind<string> = { write: v => hexToBytes(principalOf(v)), read: hash.read }
const keyId: Kind<PrincipalId> = { write: hexToBytes, read: v => hash.read(v) as PrincipalId | undefined }
/** Somebody a grant can name: a key as its id in bytes, all others as they are called. */
const subject = (is: (subject: string) => boolean = s => subjectKind(s) !== null): Kind<string> => ({
  write: v => (subjectKind(v) === 'device' ? hexToBytes(v.slice(4)) : v),
  read: v => {
    const s = v instanceof Uint8Array ? `pid:${bytesToHex(v)}` : typeof v === 'string' && subjectKind(v) !== 'device' ? v : ''
    return is(s) ? s : undefined
  },
})
const isTarget = (v: unknown): v is string => targetKind(v) !== null
const target = of(isTarget)
/** A set, in the order of its text, each value once. */
const set = <T extends string>(kind: Kind<T>, most: number, least = 0): Kind<readonly T[]> => ({
  write: v => [...new Set(v)].sort().map(kind.write),
  read: v => {
    if (!Array.isArray(v) || v.length < least || v.length > most) return undefined
    const out = v.map(kind.read)
    return out.every((x, i) => x !== undefined && (i === 0 || out[i - 1]! < x)) ? out as T[] : undefined
  },
})
/** A value with a form of its own: written as `canonical` has it, and read in that form only. */
const own = <T>(canonical: (v: T) => unknown, read: (v: unknown) => T | null): Kind<T> => ({
  write: canonical,
  read: v => {
    try {
      const out = read(v)
      return out !== null && equalBytes(encodeKernelCbor(canonical(out)), encodeKernelCbor(v)) ? out : undefined
    } catch { return undefined }
  },
})
const must = <T>(name: string, kind: Kind<T>): Field<T> => ({ name, ...kind })
const may = <T>(name: string, kind: Kind<T>): Field<T> => ({ name, ...kind, none: 'left out' })
/** A setting on its own, checked as the genesis's are. */
const setting = <T>(name: keyof TopicSettings): Kind<T> => of((v): v is T => settingsProblem({ [name]: v }) === null)
/** Null takes it back, and is written. */
const orBack = <T>(kind: Kind<T>): Kind<T> => ({ write: v => (v === null ? null : kind.write(v)), read: v => (v === null ? null as T : kind.read(v)) })
const orNull = <T>(name: string, kind: Kind<T>): Field<T> => ({ name, ...kind, none: 'null' })

/** A map of named fields. `fits` is what they have to be together. */
function record<T extends object>(fields: NoInfer<Fields<T>>, fits: (v: T) => boolean = () => true): Kind<T> {
  const all = Object.entries(fields) as unknown as readonly (readonly [keyof T & string, Field<unknown>])[]
  const names = new Set(all.map(([, f]) => f.name))
  return {
    write: v => {
      const out: Record<string, unknown> = {}
      for (const [k, f] of all) {
        const value: unknown = v[k] ?? f.usual ?? v[k]
        if (value === undefined || (value === null && f.none === 'null')) {
          if (f.none === undefined) throw new TypeError(`${f.name} is missing`)
        } else out[f.name] = f.write(value)
      }
      return out
    },
    read: raw => {
      if (raw === null || typeof raw !== 'object' || Array.isArray(raw) || raw instanceof Uint8Array || Object.keys(raw).some(name => !names.has(name))) return undefined
      const out: Record<string, unknown> = {}
      for (const [k, f] of all) {
        if (Object.hasOwn(raw, f.name)) {
          const value = out[k] = f.read((raw as Record<string, unknown>)[f.name])
          // Null is said by leaving the field out
          if (value === undefined || (value === null && f.none === 'null')) return undefined
        } else if (f.none === undefined) return undefined
        else if (f.none === 'null') out[k] = null
      }
      return fits(out as T) ? out as T : undefined
    },
  }
}
const list = <T>(kind: Kind<T>, least: number, most: number): Kind<readonly T[]> => ({
  write: v => v.map(kind.write),
  read: v => {
    if (!Array.isArray(v) || v.length < least || v.length > most) return undefined
    const out = v.map(kind.read)
    return out.every(x => x !== undefined) ? out : undefined
  },
})
const sealingDigests = set(hash, MAX_WITHDRAWN_SEALINGS, 1)
/** By entry, in the order of their ids. */
const withdrawnSealings: Kind<readonly WithdrawnSealings[]> = list({
  write: ({ factId, digests }) => [hexToBytes(factId), sealingDigests.write(digests)],
  read: v => {
    if (!Array.isArray(v) || v.length !== 2) return undefined
    const factId = hash.read(v[0]), digests = sealingDigests.read(v[1])
    return factId === undefined || digests === undefined ? undefined : { factId, digests }
  },
}, 1, MAX_WITHDRAW_FACTS)
const withdrawnRequests: Kind<readonly WithdrawnRequest[]> = list({
  write: ({ factId, shown }) => [hexToBytes(factId), shown instanceof Uint8Array ? shown : sealingValues(shown)],
  read: v => {
    if (!Array.isArray(v) || v.length !== 2) return undefined
    const factId = hash.read(v[0]), shown: unknown = v[1], request = shown instanceof Uint8Array ? shown : readSealing(shown)
    return factId === undefined || request === null ? undefined : { factId, shown: request }
  },
}, 1, MAX_WITHDRAW_FACTS)
/** Any plain value, null too. */
const any: Kind<NonNullable<unknown>> = { write: v => v, read: v => v as NonNullable<unknown> | undefined }

// What the relations are made of

const BRANCH = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/u
const ROUTE_KEY = /^(?:default|(?:acct|pid|invite|link):[^\s]{1,4096})$/u
const MEDIA_TYPE = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+(?:;[ -~]{0,200})?$/iu
/** Relative, without `.` and `..`, backslash or control characters. */
const isReleasePath = (path: string): boolean => path.length >= 1 && path.length <= 512 && !path.startsWith('/') && !path.includes('\\')
  && [...path].every(c => c.charCodeAt(0) >= 0x20) && path.split('/').every(part => part !== '.' && part !== '..' && part !== '')
const validRecoveryLabel = (v: string): boolean => v.length >= 1 && v.length <= 64 && [...v].every(c => c.charCodeAt(0) >= 0x20 && c.charCodeAt(0) !== 0x7f)
const IN_GROUPS: ReadonlySet<string> = new Set(['device', 'account', 'group', 'org', 'keyring'])

const module = matching(v => MODULE_REF.test(v))
const account = text(256)
const role = matching(v => ROLE_NAME.test(v))
const name = text(256)
/** A number of 32 bits: of a seat or a cohort, or minutes. */
const minutes = count(0, 0xffff_ffff)
const SOURCE_NAME = /^[A-Za-z0-9._-]{1,64}$/u, sourceName = matching(v => SOURCE_NAME.test(v))
const time = count()
const wrapKey = bytes(1184)
/** What one binding names. */
const topics = must('topics', set(matching(isBindName), MAX_BIND_TOPICS, 1))
const member: Kind<PrincipalId> = { write: key.write, read: key.read as Kind<PrincipalId>['read'] }
const inCircle = set(member, CIRCLE_MAX_MEMBERS)
const names: Kind<Readonly<Record<string, string>>> = of(isStringRecord)
/** The page a key is for, by its address: at most 255 bytes, and compared byte by byte. */
const page = matching(v => { const length = utf8(v).length; return length > 0 && length <= 255 })
const step = record<StepName>({ number: must('number', count()), hash: must('hash', hash) })
/** What a key may do that comes in to work for somebody, and the page it is for. */
export const keyLimit = record<KeyLimit>({
  grants: must('grants', list(record<KeyLimit['grants'][number]>({ role: must('role', role), target: must('target', target), untilMs: may('until', time) }), 1, MAX_LIMIT_GRANTS)), page: may('page', page),
})
const attestation = {
  issuerHex: must('issuer', key), issuedAtMs: must('from', time), expiresAtMs: must('until', time), signatureHex: must('signature', bytes()),
  groups: may('groups', own<readonly string[]>(canonicalOrgGroups, v => (Array.isArray(v) && v.length > 0 && validOrgGroups(v) ? v : null))), inviteId: may('invite', hash),
  limit: may('limit', keyLimit),
} satisfies Fields<JoinAttestation>
/** A guest's sign-in credential and the name it writes under, which come with its entry and say nothing of the log. */
export const credential = record<{ readonly accountId: string } & Omit<JoinAttestation, 'inviteId' | 'limit'>>({ accountId: must('account', account), issuerHex: attestation.issuerHex, issuedAtMs: attestation.issuedAtMs, expiresAtMs: attestation.expiresAtMs, signatureHex: attestation.signatureHex, groups: attestation.groups })
export const guestName = record<{ readonly displayName: string }>({ displayName: must('name', matching(validDisplayName)) })
const sealedShare = record<SealedRecoveryShare>({ encapsulatedKeyHex: must('key', bytes(1088)), ciphertextHex: must('sealed', bytes(48)) })
const label = matching(validRecoveryLabel)
const guardian = record<LogGuardian>({
  principalHex: must('key', key), wrapKeyHex: must('wrapKey', wrapKey), shareIndex: must('index', count(1, 255)), shareCommitment: must('commitment', hash),
  sealedShare: must('share', sealedShare), label: may('label', label),
})
const guardians = record<LogGuardiansConfig>({
  threshold: must('threshold', count(1)), keyringHex: must('keyring', key), keyringWrapKeyHex: must('wrapKey', wrapKey), delayMs: must('delayMs', count(0, MAX_RECOVERY_DELAY_MS)),
  guardians: must('guardians', list(guardian, 1, MAX_GUARDIANS)),
}, ({ threshold, keyringHex, guardians: all }) => threshold <= all.length && all.every((g, i) => g.principalHex !== keyringHex && (i === 0 || g.shareIndex > all[i - 1]!.shareIndex))
  && new Set(all.map(g => g.principalHex)).size === all.length)
const file = record<ReleaseFile>({ hash: must('hash', hash), size: must('size', count()), type: must('type', matching(v => MEDIA_TYPE.test(v))) })
const files: Kind<Readonly<Record<string, ReleaseFile>>> = {
  write: v => Object.fromEntries(Object.entries(v).map(([path, f]) => [path, file.write(f)])),
  read: v => {
    if (v === null || typeof v !== 'object' || Array.isArray(v) || v instanceof Uint8Array) return undefined
    const out: Record<string, ReleaseFile> = {}, entries = Object.entries(v)
    if (entries.length === 0 || entries.length > MAX_RELEASE_FILES) return undefined
    for (const [path, raw] of entries) {
      const f = isReleasePath(path) ? file.read(raw) : undefined
      if (f === undefined) return undefined
      setOwn(out, path, f)
    }
    return out
  },
}
const hook = record<AuthorityHookBody>({ ref: must('ref', module), wasm: must('wasm', of((v): v is Uint8Array => v instanceof Uint8Array)) })
/** A word on a proposal, or whose word counts for one's own: their name as a voter (`voterName`). */
const says: Kind<Says> = {
  write: v => (typeof v === 'string' ? v : { for: hexToBytes(v.for) }),
  read: v => {
    if (v === 'yes' || v === 'no' || v === 'abstain') return v
    const name = v !== null && typeof v === 'object' && Object.keys(v).join() === 'for' ? hash.read((v as { readonly for: unknown }).for) : undefined
    return name === undefined ? undefined : { for: name }
  },
}
const branch = matching(v => BRANCH.test(v))
const program = {
  module: must('module', module), exportName: must('export', name), imports: must('imports', names), builtins: must('builtins', names),
  config: may('config', of((v): v is NonNullable<unknown> => v !== null && v !== undefined && isBindConfig(v))), interpreter: { ...must('interpreter', matching(v => REGISTRY_NAME.test(v))), usual: DEFAULT_INTERPRETER },
}
/** Where something stands in another log's state. */
const path = of((v): v is readonly (string | number)[] => Array.isArray(v) && v.length > 0 && v.length <= MAX_LINE_PATH && v.every(p => (typeof p === 'string' ? p.length > 0 && p.length <= 256 : Number.isSafeInteger(p) && p >= 0)))
const follows = may('follows', record<Omit<FollowedLine, 'withdrawn'>>({ source: must('source', sourceName), path: must('path', path), seq: must('seq', count()), stateSchemaVersion: orNull('form', text(MAX_FORM)) }))
const forms = list(text(MAX_FORM), 0, 64)
const release = record<SaidRelease>({
  seq: must('seq', count(1)), withdrawn: orNull('withdrawn', text(MAX_REASON, 0)), builtins: must('builtins', names), requiredInterpreter: orNull('interpreter', text(MAX_FORM)), stateSchemaVersion: orNull('form', text(MAX_FORM)),
  compatibleSchemaVersions: must('takes', forms),
  migrationProgram: orNull('converter', record<MigrationProgramSpec>({
    pkgRef: must('module', module), exportName: may('export', text(64)), profile: must('profile', one('quickjs-inline', 'wasi-proc-v3')), maxFuel: may('fuel', count(1)), maxMemoryBytes: may('memory', count(1)),
    testPkgRef: may('test', module), fromSchemaVersions: must('from', forms), toSchemaVersion: must('to', text(MAX_FORM)),
  })),
}, r => r.migrationProgram === null || r.migrationProgram.toSchemaVersion === r.stateSchemaVersion)
const caps = (most: number, least = 0) => set(matching(v => capabilityProblem(v) === null), most, least)
const domainOf = name

/** Keys, in ascending order. */
const keys: Kind<readonly string[]> = {
  write: v => v.map(key.write),
  read(v) {
    const ids = Array.isArray(v) && v.length > 0 && v.length <= MAX_APPROVERS ? v.map(key.read) : [undefined]
    return ids.every((id, i): id is string => id !== undefined && (i === 0 || ids[i - 1]! < id)) ? ids : undefined
  },
}
/** Topics and branches that an approval guards, in ascending order. */
const guarded: Kind<readonly string[]> = of((v): v is readonly string[] => Array.isArray(v) && v.length > 0 && v.length <= MAX_GUARDED &&
  v.every((t, i) => ['topic', 'branch'].includes(targetKind(t) ?? '') && (i === 0 || v[i - 1] < t)))

const TABLE: { readonly [R in Relation]: Kind<Omit<Of<R>, 'relation'>> } = {
  admit: record({
    principalHex: must('key', key), accountId: may('account', account), keyringScope: may('keyring', matching(isKeyringScope)), hostHeld: may('hostHeld', of((v): v is false => v === false)), hostKeyHex: may('hostKey', wholeKey),
    worksFor: may('worksFor', account), page: may('page', page),
  }, a => [a.accountId, a.keyringScope, a.worksFor].filter(v => v !== undefined).length <= 1 && (a.hostHeld === undefined || a.keyringScope !== undefined) && (a.page === undefined || a.worksFor !== undefined)),
  responsible: record({ job: must('job', account), person: may('person', account) }, a => a.job !== a.person),
  accept: record({ job: must('job', account), keyHex: must('key', wholeKey), signatureHex: must('signature', bytes(3309)) }),
  revoke_device: record({ principalHex: must('key', key) }),
  revoke_keyring: record({ principalHex: must('key', key), keeps: must('keeps', set(hash, MAX_KEYRING_KEEPS)) }),
  grant: record({ subject: must('who', subject()), role: must('role', role), target: must('target', target), untilMs: may('until', time) }),
  revoke_grant: record({ subject: must('who', subject()), role: must('role', role), target: must('target', target) }),
  role: record({ name: must('name', role), label: must('label', text(Infinity, 0)), caps: orNull('caps', caps(Infinity)) }, r => r.caps === null || roleProblem(r) === null),
  capability: record({
    name: must('name', matching(v => !isRuntimeCapability(v) && capabilityProblem(v) === null)), label: must('label', text(64)), description: may('about', text(512)), defaultRoles: may('roles', set(role, Infinity, 1)),
  }),
  group_member: record({
    group: must('group', matching(v => subjectKind(v) === 'group' && fromOf(v) === null)), member: must('who', subject(s => IN_GROUPS.has(subjectKind(s) ?? ''))), untilMs: may('until', time), remove: may('remove', yes),
  }, m => m.member !== m.group && m.remove !== false && (m.remove === undefined || m.untilMs === undefined)),
  target_policy: record({ target: must('target', matching(v => isTarget(v) && targetKind(v) !== 'page')), inherit: must('inherit', yes) }),
  join: record({ accountId: must('account', account), ...attestation }, a => a.limit === undefined || a.inviteId === undefined),
  open_join: record({}),
  issuers: record({ issuers: must('issuers', set(wholeKey, MAX_ISSUERS)), outFromMs: may('outFrom', count()) }),
  hosts: record({ hosts: orNull('hosts', { write: writeHosts, read: v => readHosts(v, key.read) ?? undefined }) }),
  approval: record({ approval: orNull('approval', record<ApprovalRule>({ origin: must('origin', matching(isOrigin)), on: must('on', guarded), by: may('by', keys), need: may('need', count(2, 2)) })) }),
  history_retention: record({ retention: orNull('retention', own<HistoryRetention>(parseHistoryRetention, parseHistoryRetention)) }),
  ban: record({ subject: must('who', subject(s => ['device', 'account'].includes(subjectKind(s) ?? ''))), banned: must('banned', yes) }),
  remove_person: record({ accountId: may('account', account), seat: may('seat', of((v): v is readonly [string, number] => Array.isArray(v) && v.length === 2 && typeof v[0] === 'string' && SOURCE_NAME.test(v[0]) && Number.isSafeInteger(v[1]) && v[1] >= 0)) }, a => (a.accountId === undefined) !== (a.seat === undefined)),
  audience: record({ name: must('name', role), question: orNull('question', record<AudienceQuestion>({ caps: must('caps', caps(MAX_AUDIENCE_CAPS, 1)), target: must('target', target) })) }),
  source: record({ name: must('name', sourceName), domain: may('domain', domainOf), rule: orNull('rule', of((v): v is Readonly<Record<string, unknown>> => v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Uint8Array) && !Object.hasOwn(v, 'name'))) }),
  seated: record({
    source: must('source', sourceName), audience: must('audience', role),
    people: must('people', list(record<SeatShown>({ deviceHex: must('device', keyId), seat: must('seat', minutes), cohort: must('cohort', minutes), until: must('until', minutes), slots: must('slots', of((v): v is Uint8Array => v instanceof Uint8Array && v.length > 0 && v.length <= MAX_SLOT_BYTES)) }), 1, MAX_SEATED)),
  }),
  signers_ask: record({ changes: must('changes', of(areSignerChanges)), step: must('step', step) }),
  signers_say: record({ ask: must('ask', hash), word: must('word', of(isSignersWord)), step: must('step', step) }),
  refresh: record({ people: must('people', set(subject(isSomebody), MAX_REFRESH)) }),
  stands: record({ from: must('from', time), number: must('number', hash) }),
  present: record({ from: must('from', time), there: must('there', raw(MAX_THERE)), numbers: must('numbers', raw(MAX_NUMBERS)) }),
  seat_secret: record({ changingHex: must('changing', hash), lastingHex: orNull('lasting', hash) }),
  new_seat: record({ person: must('who', subject(isSomebody)) }),
  withdraw: record({ domain: must('domain', domainOf), factIds: must('entries', set(hash, MAX_WITHDRAW_FACTS, 1)), sealings: may('sealings', withdrawnSealings), requests: may('requests', withdrawnRequests) },
    ({ factIds, sealings = [], requests = [] }) => sealings.every(({ factId }, i) => factIds.includes(factId) && (i === 0 || sealings[i - 1]!.factId < factId)) && requests.every(({ factId, shown }, i) => factIds.includes(factId) && (i === 0 || requests[i - 1]!.factId < factId) && (!(shown instanceof Uint8Array) || readShownRequest(hexToBytes(factId), shown) !== null))),
  hide: record({ domain: must('domain', domainOf), height: must('height', count()), factIds: must('entries', set(hash, MAX_WITHDRAW_FACTS, 1)) }),
  invite: record({ publicKeyHex: must('key', bytes(1952)), role: must('role', role), maxUses: must('uses', count(1)), expiresAtMs: must('until', time), accountDigest: may('account', hash) }),
  revoke_invite: record({ inviteId: must('invite', hash) }),
  redeem: record({ inviteId: must('invite', hash), signatureHex: must('signature', bytes()) }),
  group_epoch: record({ group: must('group', name), epoch: must('epoch', hash), pseudonyms: must('pseudonyms', set(hash, Infinity)), left: may('left', hash), pending: may('pending', set(key, Infinity, 1)), number: may('number', count(2)) }),
  group_pseudonyms: record({ group: must('group', name), epoch: must('epoch', hash), pseudonyms: must('pseudonyms', set(hash, Infinity)) }),
  circle: record<Omit<CircleAssertion, 'relation'>>({
    circle: must('circle', matching(isCircle)), keepers: must('keepers', inCircle), members: must('members', inCircle), gone: must('gone', inCircle),
  }, ({ keepers, members, gone }) => { const all = [...keepers, ...members, ...gone]; return all.length > 0 && new Set(all).size === all.length }),
  bind: record({ topics, ...program, initialState: orNull('state', any), follows, laws: may('laws', set(hash, MAX_BIND_LAWS, 1)) }),
  rebind: record({
    topics, ...program, initialState: may('state', any),
    from: must('from', record<{ readonly programHash: string; readonly revision: number }>({ programHash: must('program', hash), revision: must('revision', count()) })),
    follows, release: may('release', release), laws: may('laws', set(hash, MAX_BIND_LAWS, 1)),
  }, a => a.release === undefined || (a.follows === undefined && a.initialState === undefined)),
  seal: record({ action: must('action', text() as Kind<SealableAction>), resource: must('resource', name) }, s => validSeal(s.action, s.resource)),
  wrap_key: record({ wrapKeyHex: must('wrapKey', wrapKey) }),
  member_wrap_key: record({ principalHex: must('key', key), wrapKeyHex: must('wrapKey', wrapKey) }),
  release: record({ branch: must('branch', branch), treeRoot: must('tree', module), entry: must('entry', matching(isReleasePath)), files: must('files', files), replaces: may('replaces', hash) }, r => Object.hasOwn(r.files, r.entry)),
  unrelease: record({ branch: must('branch', branch) }),
  route: record({ key: must('who', matching(v => ROUTE_KEY.test(v))), branch: orNull('branch', branch) }),
  admission_mode: record({ mode: must('mode', one('attested', 'approval')) }),
  approval_scope: record({ scope: must('scope', one('unnamed', 'every')) }),
  decline_join: record({ principalHex: must('key', key) }),
  approve_join: record({ principalHex: must('key', key), role: may('role', role) }),
  default_role: record({ role: orNull('role', role) }),
  branch_policy: record({ branch: must('branch', branch), policy: orNull('policy', own<BranchPolicy>(p => parseBranchPolicy(policyByIds(p)), parseBranchPolicy)) }),
  quorum: record({ quorum: orNull('quorum', own<QuorumConfig>(parseQuorum, parseQuorum)) }),
  propose: record({ nonce: must('nonce', bytes(16)), expiresAtMs: must('until', time), assertions: must('statements', list<AuthorityAssertion>({
    write: writeStatement,
    read: v => { const a = Array.isArray(v) && v.length === 2 ? readStatement(v[0], v[1]) : null; return a !== null && isProposable(a) ? a : undefined },
  }, 1, MAX_PROPOSAL_ASSERTIONS)), fallback: may('fallback', of((v): v is true => v === true)) }),
  voice: record({ proposalId: must('proposal', hash), says: must('says', says) }),
  carry_out: record({ proposalId: must('proposal', hash) }),
  outcome: record({ proposalId: must('proposal', hash) }),
  withdraw_proposal: record({ proposalId: must('proposal', hash) }),
  guardians: record({ guardians: orNull('guardians', guardians) }),
  recovery_request: record({ wrapKeyHex: must('wrapKey', wrapKey), commitments: must('commitments', list(hash, MAX_GUARDIANS, MAX_GUARDIANS)), label: may('label', label), attestation: may('attestation', record<JoinAttestation>(attestation, a => a.inviteId === undefined && a.limit === undefined)) }),
  recovery_number: record({ deviceHex: must('device', key), guardianHex: must('guardian', key), valueHex: must('value', hash) }),
  recovery_share: record({ principalHex: must('key', key), sealedShare: must('share', sealedShare) }),
  cancel_recovery: record({ principalHex: must('key', key) }),
  recover: record({ principalHex: must('key', key) }),
  display_name: record({ displayName: orNull('name', matching(validDisplayName)) }),
  settings: record({
    topic: must('topic', domainOf),
    order: may('order', setting<VerifierBinding>('order')),
    readers: may('readers', setting<DomainPrivacy['content']>('readers')),
    authorTime: may('authorTime', setting<DomainPrivacy['authorTime']>('authorTime')),
    limits: may('limits', record<NonNullable<Of<'settings'>['limits']>>({
      fuel: may('fuel', orBack(count(1, MAX_FACT_FUEL))),
      guests: may('guests', orBack(own<Partial<GuestLimits>>(parseGuestLimits, parseGuestLimits))),
    }, v => Object.keys(v).length > 0)),
    allows: may('allows', setting<readonly string[]>('allows')),
    rulesMs: may('rulesMs', orBack(setting<number>('rulesMs'))),
  }),
  registry_entry: record({
    registry: must('registry', one('interpreter', 'proof', 'finality', 'rules', 'hook')), name: must('name', matching(v => REGISTRY_NAME.test(v))), ref: must('ref', module), profile: must('profile', text(MAX_PROFILE)),
    body: may('body', of((v): v is Uint8Array => v instanceof Uint8Array)),
  }),
  authority_rules: record({
    rules: must('rules', module), source: may('source', text(Infinity, 0)),
    hooks: may('hooks', record<{ readonly authorize?: AuthorityHookBody; readonly post?: AuthorityHookBody }>({ authorize: may('authorize', hook), post: may('post', hook) }, h => h.authorize !== undefined || h.post !== undefined)),
  }),
  law_policy: record({
    policy: orNull('policy', record<LawPolicy>({
      liars: must('liars', count(0, MAX_LAW_CHECKERS - 1)),
      checkers: must('checkers', set<KeyHex>({ write: wholeKey.write, read: v => wholeKey.read(v) as KeyHex | undefined }, MAX_LAW_CHECKERS, 1)),
    }, p => p.liars + 1 <= p.checkers.length)),
  }),
  law_commit: record({
    program: must('program', hash),
    law: must('law', hash),
    commitment: must('commitment', hash),
  }),
  law_show: record({
    program: must('program', hash),
    law: must('law', hash),
    by: must('by', one('proof', 'claims', 'lemma')),
    from: may('from', hash),
    output: may('output', hash),
    marks: may('marks', hash),
    claims: may('claims', list(record<LawClaim>({ checker: must('checker', keyId), signatureHex: must('signature', bytes(3309)) }), 1, MAX_LAW_CHECKERS)),
    lawSpec: may('lawSpec', record<Law>({
      checker: must('checker', hash),
      asks: must('asks', list(text(MAX_LAW_ASK_BYTES, 0), 2, 2) as unknown as Kind<readonly [string, string]>),
      shell: orNull('shell', hash),
      of: must('of', one('answer', 'whole')),
    })),
    bound: may('bound', hash),
  }, a => {
    if (a.by !== 'proof' && a.bound !== undefined) return false
    if (a.by === 'claims') {
      return a.from !== undefined && a.marks !== undefined && a.claims !== undefined
        && a.lawSpec === undefined
        && a.claims.every((c, i) => i === 0 || a.claims![i - 1]!.checker < c.checker)
    }
    if (a.by === 'lemma') {
      return a.from !== undefined && a.from !== a.law && a.marks === undefined && a.claims === undefined && a.output === undefined
        && a.lawSpec === undefined
    }
    // by === 'proof': MUST carry proof hash and exact Law descriptor matching `law`; checker descriptors and args come from `lawSpec.checker` in CAS, never from the submitter.
    return a.from !== undefined && a.marks === undefined && a.claims === undefined
      && a.lawSpec !== undefined && isLaw(a.lawSpec) && lawId(a.lawSpec) === a.law
  }),
  law_convict: record({
    program: must('program', hash),
    law: must('law', hash),
    proof: must('proof', hash),
    reason: must('reason', text(MAX_LAW_REASON_BYTES, 1)),
    refuters: must('refuters', set(keyId, MAX_LAW_CHECKERS, 1)),
    signatures: must('signatures', list(bytes(3309), 1, MAX_LAW_CHECKERS)),
  }, a => a.refuters.length === a.signatures.length),
}

/** `[relation, fields]`, as a signed entry has it. */
export function writeStatement(a: AuthorityAssertion): readonly [string, unknown] {
  // One this version doesn't write (misspelt, or gone) is refused by name before anything is signed
  if (!Object.hasOwn(TABLE, a.relation)) throw new TypeError(`AUTHORITY_RELATION_UNKNOWN:${String(a.relation)}`)
  try { return [a.relation, (TABLE[a.relation] as unknown as Kind<AuthorityAssertion>).write(a)] } catch (cause) { throw new TypeError(`AUTHORITY_MALFORMED: ${a.relation}`, { cause }) }
}

/** An assertion as it was read: whoever it names by a key is named by the key's id. */
export type Said = Exclude<AuthorityAssertion, { readonly principalHex: string } | { readonly relation: 'propose' }> | Named<Extract<AuthorityAssertion, { readonly principalHex: string }>> | SaidProposal
type Named<A> = A extends unknown ? Omit<A, 'principalHex'> & { readonly principalHex: PrincipalId } : never
interface SaidProposal extends Omit<Of<'propose'>, 'assertions'> { readonly assertions: readonly Said[] }

/** The assertion that a statement makes, or null: it is none. */
export function readStatement(relation: unknown, fields: unknown): Said | null {
  if (typeof relation !== 'string' || !Object.hasOwn(TABLE, relation)) return null
  const read = (TABLE[relation as Relation] as Kind<object>).read(fields)
  return read === undefined ? null : { relation, ...read } as Said
}

/** Whether a value from outside can be written by `kind`, and read again. */
export function isWritten<T>(kind: Kind<T>, v: unknown): v is T {
  try { return kind.read(kind.write(v as T)) !== undefined } catch { return false }
}
/** Whether an assertion can be written, and read again. */
export function isWritable(a: AuthorityAssertion): boolean {
  try { return readStatement(...writeStatement(a)) !== null } catch { return false }
}
