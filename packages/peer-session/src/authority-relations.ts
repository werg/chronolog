/**
 * How the authority's statements are written (docs/ENTRY_FORMAT.md §4): each is its relation and a map of its fields. Keys go
 * by their ids, hashes and signatures are bytes, and everything else is the plain value. A field that has nothing to say is left
 * out. An unknown field, a wrong value or a missing one makes the whole statement none (`readStatement` gives null).
 *
 * One table does both ways, so that whatever is written can be read.
 */
import {
  areSignerChanges, GUEST, isFilled, isFullName, isPlace, isSignersWord, isSomebody, MAX_LOANS, MAX_MADE, MAX_ONLY_LENGTH, MAX_ONLY_VALUES, MAX_POWER_LAWS, MAX_POWER_ONLY, MAX_POWER_WORDS, MAX_USES_MS, MIN_USES_MS, nameAt, powerProblem, readRule, ROLE_NAME, SOURCE_NAME,
  subjectKind, wordsProblem, type Condition, type EndRow, type May, type Narrowing, type Place, type Power, type PowerIn, type RowId, type Rule, type Says, type Uses,
} from '@chronolog/authority'
import { bytesToHex, equalBytes, hexToBytes, isBindName, KEY_SCHEME, principalOf, setOwn, utf8, type KeyHex, type PrincipalId, type StepName } from '@chronolog/canonical'
import { encodeKernelCbor, type GuestLimits, readSealing, readShownRequest, sealingValues } from '@chronolog/kernel'
import { isCircle, isWord, PROGRAM_WORD, type DeclaredWord, type DeclaredWords } from '@chronolog/protocol'
import { CIRCLE_MAX_MEMBERS, type CircleAssertion } from './circles.js'
import type { SeatShown } from './authority-sources.js'
import {
  canonicalOrgGroups, isBindConfig, isKeyringScope, isProposable, isStringRecord, parseGuestLimits, parseHistoryRetention, MAX_BIND_TOPICS, readSignersRule, validDisplayName, validOrgGroups,
} from './authority-values.js'
import type {
  AdmittedAs, AgentKey, AgentSignIn, AuthorityAssertion, HistoryRetention, JoinAttestation, LogGuardian, LogGuardiansConfig, ReleaseFile, SealedRecoveryShare, SignersRule,
  Removed, WithdrawnRequest, WithdrawnSealings,
} from './authority-statements.js'
import { isLaw, lawId, MAX_BIND_LAWS, MAX_LAW_ASK_BYTES, MAX_LAW_CHECKERS, MAX_LAW_REASON_BYTES, type Law, type LawClaim, type LawPolicy } from './laws.js'
import { readHosts, writeHosts } from './log-hosts.js'
import { MAX_FACT_FUEL, settingsProblem } from './domain-records.js'
import type { DomainPrivacy, TopicSettings, VerifierBinding } from './log-session-types.js'
import type { MigrationProgramSpec } from './binding-sync.js'
import type { FollowedLine, SaidRelease } from './release-lines.js'
import { DEFAULT_INTERPRETER, REGISTRY_NAME } from './program-registry.js'

const MAX_PROPOSAL_ASSERTIONS = 32
const MAX_GUARDIANS = 16
/** The longest delay a guardian set may impose before shares are accepted. */
const MAX_RECOVERY_DELAY_MS = 30 * 24 * 60 * 60 * 1000
const MAX_RELEASE_FILES = 10_000
/** Steps to a release in another log's state, the name of a form of the state, and why a release was taken back. */
const MAX_LINE_PATH = 16, MAX_FORM = 128, MAX_REASON = 512
/** Powers that one invitation, answer or sign-in of an agent names. */
const MAX_GIVES = 16
/** Words that one program declares. */
const MAX_DECLARED = 64
const MAX_PROFILE = 256
/** Most entries one `withdraw` or `hide` names. */
export const MAX_WITHDRAW_FACTS = 256
/** Sealings of one withdrawn entry. */
export const MAX_WITHDRAWN_SEALINGS = 16
/** Seats one `refresh` writes anew, and words one audience asks for together. */
export const MAX_REFRESH = 256
/** What one `present` says of those asked, a bit for each device, and the numbers of some. */
const MAX_THERE = 4_096, MAX_NUMBERS = 262_144
const MAX_AUDIENCE_WORDS = 8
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
/** What a relation says. Of one with several forms each by itself. */
type FieldsOf<A> = A extends unknown ? Omit<A, 'relation'> : never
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
/** The same by its type. */
const wholeKeyHex: Kind<KeyHex> = { write: wholeKey.write, read: v => wholeKey.read(v) as KeyHex | undefined }
const key: Kind<string> = { write: v => hexToBytes(principalOf(v)), read: hash.read }
const keyId: Kind<PrincipalId> = { write: hexToBytes, read: v => hash.read(v) as PrincipalId | undefined }
/** Somebody a power can name: a key as its id in bytes, all others as they are called. */
const subject = (is: (subject: string) => boolean = s => subjectKind(s) !== null): Kind<string> => ({
  write: v => (subjectKind(v) === 'device' ? hexToBytes(v.slice(4)) : v),
  read: v => {
    const s = v instanceof Uint8Array ? `pid:${bytesToHex(v)}` : typeof v === 'string' && subjectKind(v) !== 'device' ? v : ''
    return is(s) ? s : undefined
  },
})
const isTrue: Kind<true> = of((v): v is true => v === true)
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
/** One of several forms, each told by a field that it alone has, by the same name in the statement and here. */
function either<T extends object>(forms: Readonly<Record<string, { readonly write: (v: never) => unknown; readonly read: (v: unknown) => object | undefined }>>): Kind<T> {
  const formOf = (v: unknown) => (v === null || typeof v !== 'object' ? undefined : Object.entries(forms).find(([name]) => Object.hasOwn(v, name))?.[1])
  return {
    write: v => {
      const form = formOf(v)
      if (form === undefined) throw new TypeError(`one of ${Object.keys(forms).join(', ')} is missing`)
      return (form.write as (v: unknown) => unknown)(v)
    },
    read: v => formOf(v)?.read(v) as T | undefined,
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
/** A group of a statement's own place. */
const shortGroup = must('group', matching(v => subjectKind(v) === 'group' && !v.includes('@')))
const IN_GROUPS: ReadonlySet<string> = new Set(['device', 'account', 'group'])

const module = matching(v => MODULE_REF.test(v))
const account = text(256)
const role = matching(v => ROLE_NAME.test(v))
const name = text(256)
/** A number of 32 bits: of a seat or a cohort, or minutes. */
const minutes = count(0, 0xffff_ffff)
const sourceName = matching(v => SOURCE_NAME.test(v))
/** What stands at a place, by its full name (`nameAt`). */
const fullSource = matching(v => isFullName(v, SOURCE_NAME)), fullAudience = matching(v => isFullName(v, ROLE_NAME))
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
/** Words, or roles where they can stand: that is for `powerProblem` and `wordsProblem`. */
const mays = set<May>(text(), MAX_POWER_WORDS)
const from: Kind<RowId> = { write: v => (v === 'me' ? v : hexToBytes(v)), read: v => (v === 'me' ? v : hash.read(v)) }
/** In the one order that `powerProblem` takes. */
const only = list(either<Condition>({
  of: record<Narrowing>({ of: must('of', text()), any: must('any', set(text(MAX_ONLY_LENGTH), MAX_ONLY_VALUES, 1)) }),
  n: record<Uses>({ n: must('n', count()), per: may('per', count(MIN_USES_MS, MAX_USES_MS)), each: may('each', one('key', 'person')) }),
}), 1, MAX_POWER_ONLY)
const powerFields: Fields<Power> = {
  who: must('who', subject(who => who === GUEST || subjectKind(who) !== null)), may: must('may', mays), at: must('at', of(isPlace)), until: may('until', time), except: may('except', mays),
  lends: may('lends', count(0, MAX_LOANS)), laws: may('laws', set(hash, MAX_POWER_LAWS)), only: may('only', only), endsWithPerson: may('endsWithPerson', isTrue), from: may('from', from), tied: may('tied', isTrue),
}
/** A power in the only form it has (`powerProblem`). */
const power = (as: PowerIn): Kind<Power> => record<Power>(powerFields, p => powerProblem(p, as) === null)
/** What is given to whoever comes, or lent. */
const powers = (as: PowerIn): Kind<readonly Power[]> => list(power(as), 1, MAX_GIVES)
/** What an agent's sign-in says (`AgentSignIn`). Also what the service signs of it. */
export const agentSignIn = record<AgentSignIn>({ page: may('page', page), lends: must('lends', powers('lends')) })
/** Who issued it is named by the whole key: the log has its id only. */
const attestation = {
  issuerHex: must('issuer', wholeKey), issuedAtMs: must('from', time), expiresAtMs: must('until', time), signatureHex: must('signature', bytes()),
  groups: may('groups', own<readonly string[]>(canonicalOrgGroups, v => (Array.isArray(v) && v.length > 0 && validOrgGroups(v) ? v : null))), inviteId: may('invite', hash),
  agent: may('agent', agentSignIn),
} satisfies Fields<JoinAttestation>
/** A guest's sign-in credential and the name it writes under, which come with its entry and say nothing of the log. */
export const credential = record<{ readonly accountId: string } & Omit<JoinAttestation, 'inviteId' | 'agent'>>({ accountId: must('account', account), issuerHex: attestation.issuerHex, issuedAtMs: attestation.issuedAtMs, expiresAtMs: attestation.expiresAtMs, signatureHex: attestation.signatureHex, groups: attestation.groups })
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
/** A word on a proposal, or whose word counts for one's own: their name as a voter (`voterName`). `stop`: on one that is decided and waits. */
const says: Kind<Says | 'stop'> = {
  write: v => (typeof v === 'string' ? v : { for: hexToBytes(v.for) }),
  read: v => {
    if (v === 'yes' || v === 'no' || v === 'abstain' || v === 'stop') return v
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
const follows = may('follows', record<Omit<FollowedLine, 'withdrawn'>>({ source: must('source', fullSource), path: must('path', path), seq: must('seq', count()), stateSchemaVersion: orNull('form', text(MAX_FORM)) }))
const forms = list(text(MAX_FORM), 0, 64)
const release = record<SaidRelease>({
  seq: must('seq', count(1)), withdrawn: orNull('withdrawn', text(MAX_REASON, 0)), builtins: must('builtins', names), requiredInterpreter: orNull('interpreter', text(MAX_FORM)), stateSchemaVersion: orNull('form', text(MAX_FORM)),
  compatibleSchemaVersions: must('takes', forms),
  migrationProgram: orNull('converter', record<MigrationProgramSpec>({
    pkgRef: must('module', module), exportName: may('export', text(64)), profile: must('profile', one('quickjs-inline', 'wasi-proc-v3')), maxFuel: may('fuel', count(1)), maxMemoryBytes: may('memory', count(1)),
    testPkgRef: may('test', module), fromSchemaVersions: must('from', forms), toSchemaVersion: must('to', text(MAX_FORM)),
  })),
}, r => r.migrationProgram === null || r.migrationProgram.toSchemaVersion === r.stateSchemaVersion)
const domainOf = name
/** The powers that an entry goes by (docs/POWERS.md §4.2), which comes with it as the note `by`: no others of its author count. */
export const goesBy = record<{ readonly powers: readonly RowId[] }>({ powers: must('powers', set(hash, MAX_MADE, 1)) })
const declaredWord = record<DeclaredWord>({ label: may('label', text(64)), lend: may('lend', one('never', 'once')) })
/** The words of a program, by name. One without any leaves the field out. */
const declared: Kind<DeclaredWords> = {
  write: v => Object.fromEntries(Object.entries(v).map(([word, says]) => [word, declaredWord.write(says)])),
  read: v => {
    if (v === null || typeof v !== 'object' || Array.isArray(v) || v instanceof Uint8Array) return undefined
    const out: Record<string, DeclaredWord> = {}, entries = Object.entries(v)
    if (entries.length === 0 || entries.length > MAX_DECLARED) return undefined
    for (const [word, raw] of entries) {
      const says = PROGRAM_WORD.test(word) ? declaredWord.read(raw) : undefined
      if (says === undefined) return undefined
      setOwn(out, word, says)
    }
    return out
  },
}

/** Where settings and names stand: `/`, a topic, or a name like `games/*`. */
const place = of((v): v is Place => isPlace(v) && !v.includes(' '))
/** A rule in the only form it has (`ruleProblem`), and the id of the one that it takes the place of. */
const rule: Kind<Rule & { readonly instead?: string }> = {
  write: v => { const { relation: _, instead, ...of } = v as Partial<Of<'rule'>>; return { ...of, ...(instead === undefined ? {} : { instead: hexToBytes(instead) }) } },
  read: v => {
    if (v === null || typeof v !== 'object' || Array.isArray(v) || v instanceof Uint8Array) return undefined
    const { instead, ...rest } = v as Readonly<Record<string, unknown>>, of = readRule(rest), id = hash.read(instead)
    return of === null || (Object.hasOwn(v, 'instead') && id === undefined) ? undefined : { ...of, ...(id === undefined ? {} : { instead: id }) }
  },
}

const TABLE: { readonly [R in Relation]: Kind<FieldsOf<Of<R>>> } = {
  power: record<Power & { readonly instead?: RowId }>({ ...powerFields, instead: may('instead', hash) }, ({ instead: _, ...p }) => powerProblem(p) === null),
  words: record({ at: must('at', place), name: must('name', role), may: orNull('may', mays) }, w => w.may === null || wordsProblem({ at: w.at, name: w.name, may: w.may }) === null),
  admit: record({
    key: must('key', keyId), at: must('at', of(isPlace)), hostKeyHex: may('hostKey', wholeKey),
    as: may('as', either<AdmittedAs>({
      account: record<{ readonly account: string }>({ account: must('account', account) }),
      keyring: record<{ readonly keyring: string; readonly hostHeld?: false }>({ keyring: must('keyring', matching(isKeyringScope)), hostHeld: may('hostHeld', of((v): v is false => v === false)) }),
      device: record<{ readonly device: true }>({ device: must('device', isTrue) }),
    })),
  }, a => a.at === '/' || a.as === undefined || 'device' in a.as),
  agent: record({ id: must('id', account), person: orNull('person', account), at: must('at', of(isPlace)), page: may('page', page) }, a => a.id !== a.person),
  rekey: record({ id: must('id', account), key: orNull('key', record<AgentKey>({ keyHex: must('key', wholeKeyHex), signatureHex: must('signature', bytes(3309)) })) }),
  revoke_device: record({ principalHex: must('key', key) }),
  revoke_keyring: record({ principalHex: must('key', key), keeps: must('keeps', set(hash, MAX_KEYRING_KEEPS)) }),
  group: record({ at: must('at', place), group: shortGroup, filled: must('filled', of(isFilled)) }),
  group_member: record({
    at: must('at', place), group: shortGroup, member: must('who', subject(s => IN_GROUPS.has(subjectKind(s) ?? ''))),
    until: may('until', time), remove: may('remove', isTrue),
  }, m => m.member !== m.group && m.member !== nameAt(m.group, m.at) && (m.remove === undefined || m.until === undefined)),
  join: record({ attestation: may('attestation', record<JoinAttestation & { readonly accountId: string }>({ accountId: must('account', account), ...attestation }, a => a.agent === undefined || a.inviteId === undefined)) }),
  hosts: record({ hosts: orNull('hosts', { write: writeHosts, read: v => readHosts(v, key.read) ?? undefined }) }),
  rule,
  end: either<EndRow>({
    id: record<{ readonly id: RowId }>({ id: must('id', hash) }),
    madeBy: record<Extract<EndRow, { readonly since: number }>>({ madeBy: must('madeBy', hash), since: must('since', time) }),
  }),
  signers_rule: record({ rule: orNull('rule', own<SignersRule>(v => v, readSignersRule)) }),
  history_retention: record({ at: must('at', place), retention: orNull('retention', own<HistoryRetention>(parseHistoryRetention, parseHistoryRetention)) }),
  ban: record({ subject: must('who', subject(s => ['device', 'account'].includes(subjectKind(s) ?? ''))), banned: must('banned', yes) }),
  remove_person: record({
    at: must('at', of(isPlace)),
    who: must('who', either<Removed>({
      account: record<{ readonly account: string }>({ account: must('account', account) }),
      seat: record<Extract<Removed, { readonly seat: unknown }>>({
        seat: must('seat', of((v): v is readonly [string, number] => Array.isArray(v) && v.length === 2 && typeof v[0] === 'string' && isFullName(v[0], SOURCE_NAME) && Number.isSafeInteger(v[1]) && v[1] >= 0)),
      }),
    })),
  }),
  audience: record({ at: must('at', place), name: must('name', role), may: orNull('may', set<May>(matching(isWord), MAX_AUDIENCE_WORDS, 1)) }),
  source: record({ at: must('at', place), name: must('name', sourceName), domain: may('domain', domainOf), rule: orNull('rule', of((v): v is Readonly<Record<string, unknown>> => v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Uint8Array) && !Object.hasOwn(v, 'name'))) }),
  seated: record({
    source: must('source', fullSource), audience: must('audience', fullAudience),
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
  invite: record({ publicKeyHex: must('key', bytes(1952)), people: must('people', count(1)), until: must('until', time), gives: must('gives', powers('gives')), accountDigest: may('account', hash) }),
  redeem: record({ inviteId: must('invite', hash), signatureHex: must('signature', bytes()) }),
  group_epoch: record({ group: must('group', name), epoch: must('epoch', hash), pseudonyms: must('pseudonyms', set(hash, Infinity)), left: may('left', hash), pending: may('pending', set(key, Infinity, 1)), number: may('number', count(2)) }),
  group_pseudonyms: record({ group: must('group', name), epoch: must('epoch', hash), pseudonyms: must('pseudonyms', set(hash, Infinity)) }),
  circle: record<Omit<CircleAssertion, 'relation'>>({
    circle: must('circle', matching(isCircle)), keepers: must('keepers', inCircle), members: must('members', inCircle), gone: must('gone', inCircle),
  }, ({ keepers, members, gone }) => { const all = [...keepers, ...members, ...gone]; return all.length > 0 && new Set(all).size === all.length }),
  bind: record({ topics, ...program, initialState: orNull('state', any), follows, laws: may('laws', set(hash, MAX_BIND_LAWS, 1)), words: may('words', declared) }),
  rebind: record({
    topics, ...program, initialState: may('state', any),
    from: must('from', record<{ readonly programHash: string; readonly revision: number }>({ programHash: must('program', hash), revision: must('revision', count()) })),
    follows, release: may('release', release), laws: may('laws', set(hash, MAX_BIND_LAWS, 1)), words: may('words', declared),
  }, a => a.release === undefined || (a.follows === undefined && a.initialState === undefined)),
  wrap_key: record({ wrapKeyHex: must('wrapKey', wrapKey) }),
  member_wrap_key: record({ principalHex: must('key', key), wrapKeyHex: must('wrapKey', wrapKey) }),
  release: record({ branch: must('branch', branch), treeRoot: must('tree', module), entry: must('entry', matching(isReleasePath)), files: must('files', files), replaces: may('replaces', hash) }, r => Object.hasOwn(r.files, r.entry)),
  unrelease: record({ branch: must('branch', branch) }),
  route: record({ key: must('who', matching(v => ROUTE_KEY.test(v))), branch: orNull('branch', branch) }),
  answer_join: record({ key: must('key', keyId), yes: must('yes', yes), gives: may('gives', powers('gives')) }, a => a.yes || a.gives === undefined),
  propose: record({ nonce: must('nonce', bytes(16)), expiresAtMs: must('until', time), assertions: must('statements', list<AuthorityAssertion>({
    write: writeStatement,
    read: v => { const a = Array.isArray(v) && v.length === 2 ? readStatement(v[0], v[1]) : null; return a !== null && isProposable(a) ? a : undefined },
  }, 1, MAX_PROPOSAL_ASSERTIONS)), at: may('at', of(isPlace)), fallback: may('fallback', isTrue) }),
  voice: record({ proposalId: must('proposal', hash), says: must('says', says) }),
  carry_out: record({ proposalId: must('proposal', hash) }),
  withdraw_proposal: record({ proposalId: must('proposal', hash) }),
  guardians: record({ guardians: orNull('guardians', guardians) }),
  recovery_request: record({ wrapKeyHex: must('wrapKey', wrapKey), commitments: must('commitments', list(hash, MAX_GUARDIANS, MAX_GUARDIANS)), label: may('label', label), attestation: may('attestation', record<JoinAttestation>(attestation, a => a.inviteId === undefined && a.agent === undefined)) }),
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
      proposals: may('proposals', orBack(count(1))),
    }, v => Object.keys(v).length > 0)),
    allows: may('allows', setting<readonly string[]>('allows')),
    rulesMs: may('rulesMs', orBack(setting<number>('rulesMs'))),
  }),
  registry_entry: record({
    at: must('at', place),
    registry: must('registry', one('interpreter', 'proof', 'finality', 'builtin')), name: must('name', matching(v => REGISTRY_NAME.test(v))), ref: must('ref', module), profile: must('profile', text(MAX_PROFILE)),
    body: may('body', of((v): v is Uint8Array => v instanceof Uint8Array)),
  }),
  law_policy: record({
    at: must('at', place),
    policy: orNull('policy', record<LawPolicy>({
      liars: must('liars', count(0, MAX_LAW_CHECKERS - 1)), checkers: must('checkers', subject(who => isSomebody(who) || subjectKind(who) === 'group')),
    })),
  }),
  law_commit: record({
    at: must('at', place),
    program: must('program', hash),
    law: must('law', hash),
    commitment: must('commitment', hash),
  }),
  law_show: record({
    at: must('at', place),
    program: must('program', hash),
    law: must('law', hash),
    by: must('by', one('proof', 'claims', 'lemma')),
    from: may('from', hash),
    output: may('output', hash),
    marks: may('marks', hash),
    claims: may('claims', list(record<LawClaim>({ checker: must('checker', wholeKeyHex), signatureHex: must('signature', bytes(3309)) }), 1, MAX_LAW_CHECKERS)),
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
    at: must('at', place),
    program: must('program', hash),
    law: must('law', hash),
    proof: must('proof', hash),
    reason: must('reason', text(MAX_LAW_REASON_BYTES, 1)),
    refuters: must('refuters', set(wholeKeyHex, MAX_LAW_CHECKERS, 1)),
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
