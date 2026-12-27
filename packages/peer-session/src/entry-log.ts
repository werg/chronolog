/**
 * The entries a session holds (docs/ENTRY_FORMAT.md), by domain: the bytes of each copy, and what it says once this
 * device can read it. The votes on a domain are the entries of `votes/<domain>`, which isn't in the genesis and follows
 * from the domain's own record (`votesRecord`). A service stores them like any other entry, by the digest of the copy,
 * and hands them out along with the domain's own page. Over links they are a domain of their own.
 *
 * What an entry says is no business of this file: it checks that one belongs where it is, that its author's
 * signature holds, and opens it.
 */
import { concatBytes, utf8, bytesToHex, equalBytes, hexToBytes, throwHostFault, type PrincipalId } from '@chronolog/canonical'
import { epochKeyCommitment, decryptEpochPayload, encryptEpochPayload } from '@chronolog/crypto'
import {
  copyBySealing, decodeAnyEntry, encodeEntry, encodeKernelCbor, encodeSentEntry, entryCopy, EntryError, entryFromPart, entryId, entryRoot, readContents, readEntry, sealChecks, sealEntries, sealingDigest, shownSigners,
  signatureHolds, signsOf, withoutSeal, type Entry, type EntryHead, type EntryPart, type EntrySeal, type EntrySealing, type FactLabel, type LogEntry, type MaybeSealed, type SentEntry, type SignatureCheck,
} from '@chronolog/kernel'
import type { AuthoredEntry } from './datalog-authority.js'
import { domainLabel } from './domain-records.js'
import { keysBeside, type KeyOf, wholeKeys, type WholeKey } from './log-keys.js'
import type { ResultNode } from './log-result-nodes.js'
import type { GroupLockbox } from './log-session-identity.js'
import type { DomainRecord, GivenEntry, JointEntry, StoredLogEntry, SubmitEntryResult } from './log-session-types.js'

const VOTES = 'votes/'
/** The domain that holds the votes on `domain`. No topic can have such a name. */
export const votesDomain = (domain: string): string => VOTES + domain
const VOTES_ON_AUTHORITY = votesDomain('authority')
/** The domain whose votes `domain` holds, or null for any other. Nobody votes on votes. */
export const votedOn = (domain: string): string | null => domain.startsWith(VOTES) && !domain.startsWith(VOTES + VOTES) ? domain.slice(VOTES.length) : null
/** The record of the votes on `record`'s domain: the same people read them. Who votes and when is always shown, since every reader counts them. */
export const votesRecord = (record: DomainRecord): DomainRecord =>
  ({ ...record, domain: votesDomain(record.domain), privacy: { ...record.privacy, authorTime: 'shown' }, uses: [] })

/**
 * An entry opened for somebody who lacks the group's key: its encoding in clear, and for one that was sealed the digest of its
 * sealing, which leads to the copy that its author signed and lists name.
 */
export interface OpenedEntry { readonly entry: Uint8Array; readonly sealing: Uint8Array | null }

/** What an opened entry is known by. Throws where it is none of this domain. The signature is not looked at. */
export function readOpened(logId: string, domain: string, { entry: bytes, sealing }: OpenedEntry): OuterEntry & { readonly entry: MaybeSealed<Entry> } {
  const entry = decodeAnyEntry(bytes), { head } = entry
  if ('sealing' in entry) throw new Error('ENTRY_ELSEWHERE: it is sealed')
  if (bytesToHex(head.log) !== logId || head.domain !== domain) throw new Error('ENTRY_ELSEWHERE: it names another log or domain')
  const id = entryId(head, entryRoot(entry.seed, entry.parts))
  return { entry, id, copy: sealing === null ? id : copyBySealing(id, sealing) }
}

/** The group `label` as an entry names it: `default` is 32 zero bytes. */
const groupOf = (label: FactLabel): Uint8Array => label === 'default' ? new Uint8Array(32) : hexToBytes(label)

/** A sealed copy as somebody without the group's key sees it. `at` is null where its author hides, and `by` a pseudonym then. */
export interface SealedCopy { readonly row: KeptEntry; readonly by: PrincipalId; readonly at: number | null; readonly epoch: string }

export interface OuterEntry { readonly entry: MaybeSealed<Entry> | MaybeSealed<SentEntry>; readonly id: Uint8Array; readonly copy: Uint8Array }

/** An entry's bytes as anybody finds them, whatever log or domain it names. */
export const outerEntry = (bytes: Uint8Array): OuterEntry => { const entry = decodeAnyEntry(bytes); return { entry, ...entryIds(entry) } }

function entryIds(entry: OuterEntry['entry']): { readonly id: Uint8Array; readonly copy: Uint8Array } {
  const sealed = 'sealing' in entry, id = entryId(entry.head, sealed ? entry.root : entryRoot(entry.seed, entry.parts))
  return { id, copy: entryCopy(id, sealed ? entry.sealing : null) }
}

/** What `checksOf` found of entries that are about to be taken: `entryRow` hashes them no second time. */
const AHEAD = new WeakMap<Uint8Array, OuterEntry>()

/** The row of an entry in `record`'s domain, and what everybody can read of it. Throws where it doesn't belong there. The signature is not looked at. */
export function entryRow(logId: string, record: DomainRecord, bytes: Uint8Array): { readonly row: StoredLogEntry; readonly outer: OuterEntry } {
  const outer = AHEAD.get(bytes) ?? outerEntry(bytes), { entry } = outer, sealing = 'sealing' in entry ? entry.sealing : null, label = domainLabel(record), { head } = entry
  if (bytesToHex(head.log) !== logId || head.domain !== record.domain) throw new Error('ENTRY_ELSEWHERE: it names another log or domain')
  if (head.at === null && (sealing === null || votedOn(record.domain) !== null)) throw new Error('ENTRY_HIDDEN: this domain shows who writes and when')
  // A voter that can't read the domain votes openly: it only knows what everybody may see
  if (sealing === null ? label !== 'public' && votedOn(record.domain) === null : label === 'public' || !equalBytes(sealing.group, groupOf(label))) throw new Error(`ENTRY_GROUP: this domain holds entries for ${label}`)
  AHEAD.delete(bytes)
  return { row: { domain: record.domain, label, id: bytesToHex(outer.id), copy: bytesToHex(outer.copy), at: head.at ?? 0, entry: bytes }, outer }
}

/** What has to hold of an entry's signatures: null where none could, `missing` where a signer's key isn't known here. */
export type Checks = readonly SignatureCheck[] | { readonly missing: Uint8Array } | null

/** The signatures of an entry that is open: its author's, of those who sign along, and the same of an entry it takes over. The keys of its `signers` are its programs' to use, and have to be here too. */
function sealsOf(entry: LogEntry, seal: EntrySeal | null, ids: { readonly id: Uint8Array; readonly copy: Uint8Array }, keyOf: KeyOf): Checks {
  const checks: SignatureCheck[] = [], taken = entry.takes
  const all: (readonly [LogEntry, EntrySeal | null, typeof ids])[] = [[entry, seal, ids]]
  if (taken !== null) { const id = hexToBytes(taken.entry.id); all.push([taken.entry, taken.signed.seal, { id, copy: id }]) }
  for (const [{ head, along, signers, shown }, seal, ids] of all) {
    // An entry that shows a word waits for the keys behind it too, or the fold couldn't judge it
    const missing = [head.by, ...along, ...signers, ...shownSigners(shown)].find(by => keyOf(by) === null)
    if (missing !== undefined) return { missing }
    const own = seal === null ? null : sealChecks(seal, ids, keyOf(head.by)!, along.map(by => keyOf(by)!))
    if (own === null) return null
    checks.push(...own)
  }
  return checks
}

/** The signatures of an entry that everybody can check: of a sealed one its author's alone. `keyOf`: whole keys by id. */
export function outerChecks({ entry, id, copy }: OuterEntry, keyOf: KeyOf): Checks {
  if (!('sealing' in entry)) return sealsOf(readEntry(entry, { id, copy }), entry.seal, { id, copy }, keyOf)
  const author = keyOf(entry.head.by)
  return author === null ? { missing: entry.head.by } : entry.seal === null ? null : sealChecks(entry.seal, { id, copy }, author, null)
}

/** The signatures of `entries` that can be checked ahead, with whole keys that came along. */
export function checksOf(logId: string, record: DomainRecord, entries: readonly Uint8Array[], keys: readonly WholeKey[]): SignatureCheck[] {
  const keyOf = keysBeside(keys)
  return entries.flatMap(bytes => {
    try {
      const { outer } = entryRow(logId, record, bytes), checks = outerChecks(outer, keyOf)
      AHEAD.set(bytes, outer)
      return checks === null || 'missing' in checks ? [] : checks
    } catch (err) { throwHostFault(err); return [] }
  })
}

/** The signatures of an entry as somebody gave it, wherever it belongs. None where a key is missing. */
export function checksGiven({ entry: bytes, keys }: GivenEntry): SignatureCheck[] {
  const entry = decodeAnyEntry(bytes), checks = outerChecks({ entry, ...entryIds(entry) }, keysBeside(keys))
  return checks === null || 'missing' in checks ? [] : [...checks]
}

const hold = (checks: Checks): boolean => checks !== null && !('missing' in checks) && checks.every(signatureHolds)

/** Whether they hold with `keys`: each has to be the whole key of whom the entry names. */
export const entryHolds = (outer: OuterEntry, keyOf: KeyOf): boolean => hold(outerChecks(outer, keyOf))

// ── One signature for a voter's whole chain (docs/ENTRY_FORMAT.md §3, §11) ──

/** A vote as those after it name it. */
export const voteName = (by: Uint8Array, id: Uint8Array): string => `${bytesToHex(by)}/${bytesToHex(id)}`
/** The votes that this one stands for too, where anybody can read which: the one before it by the same voter, by its id, and those on other domains that it names, by their copies (`signsOf`). */
export function votesBehind(vote: Pick<Entry, 'head' | 'parts'>): readonly string[] {
  const after = idBefore(vote)
  return [...after === null ? [] : [after], ...signsOf(vote)].map(id => voteName(vote.head.by, id))
}
/** Both names a vote can stand under there. */
export const votesNames = ({ entry, id, copy }: OuterEntry): readonly string[] => [voteName(entry.head.by, id), ...'sealing' in entry ? [voteName(entry.head.by, copy)] : []]
/** Its id, which is its copy as well where votes are open. */
export function idBefore({ parts }: Pick<Entry, 'parts'>): Uint8Array | null {
  const after = parts.find(([name]) => name === 'after')?.[1]
  return after instanceof Uint8Array ? after : null
}

/**
 * Those of `votes` that a signature stands for: their own, or without one that of a later vote of the same voter that names
 * them, directly or through others. `named`: what votes name that were taken before (`votesBehind`).
 */
export function votesStanding(votes: readonly OuterEntry[], keyOf: KeyOf, named: (name: string) => boolean = () => false): ReadonlySet<OuterEntry> {
  const out = new Set<OuterEntry>(), here = new Set<string>(), onAuthority = ({ entry }: OuterEntry) => Number(entry.head.domain === VOTES_ON_AUTHORITY)
  // Those on the authority stand for some on other domains, and a later one for those before it
  for (const vote of [...votes].sort((a, b) => onAuthority(b) - onAuthority(a) || b.entry.head.at! - a.entry.head.at!)) {
    const { entry } = vote
    if (entry.seal === null ? !votesNames(vote).some(name => here.has(name) || named(name)) : !entryHolds(vote, keyOf)) continue
    out.add(vote)
    if ('parts' in entry) for (const name of votesBehind(entry)) here.add(name)
  }
  return out
}

/**
 * Rows of votes as they go out in one answer: without the signature where a later one in it stands for them. It is most of a vote's bytes, and
 * whoever gets them checks one for each voter. One with a root keeps its own, since a checkpoint shows it alone. So does one whose follower is
 * sealed: nobody here can tell. Whoever needs one all the same asks for it by name (`entriesNamed`). `signed`: those that keep theirs, which
 * are by all the voters there are in `rows`. `bare`: those that came without one.
 */
export function votesTogether<T extends Pick<StoredLogEntry, 'entry' | 'copy'>>(rows: readonly T[]): { readonly rows: T[]; readonly signed: T[]; readonly bare: (readonly [by: Uint8Array, copy: string])[] } {
  const bare: (readonly [Uint8Array, string])[] = [], read = rows.map(({ entry, copy }) => {
    const vote = entry === undefined ? null : decodeAnyEntry(entry)
    if (vote?.seal === null) bare.push([vote.head.by, copy])
    return vote === null || 'sealing' in vote ? null : vote
  })
  const named = new Set(read.flatMap(vote => (vote === null ? [] : votesBehind(vote))))
  const signed: T[] = []
  const all = rows.map((row, i) => {
    const vote = read[i]
    // Of what is open the copy is the entry
    if (vote == null || vote.parts.some(([name]) => name === 'root') || !named.has(`${bytesToHex(vote.head.by)}/${row.copy}`)) { signed.push(row); return row }
    return { ...row, entry: withoutSeal(row.entry!, vote.seal) }
  })
  return { rows: all, signed, bare }
}

/** What an entry of a private domain says, opened. */
export interface InnerEntry {
  /** A hidden author's is the one inside, with its own id. */
  readonly entry: LogEntry
  /** What was sealed (`entryContents`), and the keys that came in it. */
  readonly contents?: Uint8Array
  /** The whole keys of those who signed inside. */
  readonly keys?: readonly WholeKey[]
}
/**
 * Why one can't be read. `locked`: a key isn't here. `broken`: this copy is none, for everybody.
 * `unsigned`: a signature under it doesn't hold, which says nothing about another one of the same copy.
 */
export type NotOpened = 'locked' | 'broken' | 'unsigned'

/** `outer` for whoever can read it. `contents`: what it opened to before. */
export async function openEntry({ entry, id, copy }: OuterEntry, groupKey: (epoch: string) => Promise<Uint8Array | null>, keyOf: KeyOf, contents: Uint8Array | null = null): Promise<InnerEntry | NotOpened> {
  if (!('sealing' in entry)) return { entry: readEntry(entry, { id, copy }) }
  if (contents === null) {
    const key = await groupKey(bytesToHex(entry.sealing.epoch))
    if (key === null) return 'locked'
    contents = await openSealing(entry, id, key)
  }
  const inside = contents === null ? null : readContents(entry, contents)
  if (inside === null) return 'broken'
  const { seed, parts, keys } = inside, known = keysBeside(keys, keyOf)
  if (entry.head.at === null) return withKeys(hiddenEntry({ head: entry.head, copy }, parts, contents!, known), keys)
  const read = readEntry({ head: entry.head, seed, parts }, { id, copy })
  // The service couldn't check who signed along
  return withKeys(signedAlong(read, entry.seal, { id, copy }, known) ?? { entry: read, contents: contents! }, keys)
}

const withKeys = (opened: InnerEntry | NotOpened, keys: readonly WholeKey[]): InnerEntry | NotOpened => keys.length > 0 && typeof opened !== 'string' ? { ...opened, keys } : opened

/** Whether what nobody but the group could check holds too: who signs along, and an entry taken over. */
function signedAlong(entry: LogEntry, seal: EntrySeal | null, ids: { readonly id: Uint8Array; readonly copy: Uint8Array }, keyOf: KeyOf): NotOpened | null {
  // Of a vote without one another stands for it, or a tag: that was checked with this copy too
  if (entry.along.length === 0 && entry.takes === null) return seal === null || seal.signatures.length === 1 ? null : 'unsigned'
  const checks = sealsOf(entry, seal, ids, keyOf)
  // Those inside are always here with it. Its author's was, when this copy was checked
  return checks !== null && 'missing' in checks ? 'locked' : hold(checks) ? null : 'unsigned'
}

/** The entry of an author whom only the group's members see: the one signed inside, which can be shown to others without the one around it. */
function hiddenEntry({ head, copy }: { readonly head: EntryHead; readonly copy: Uint8Array }, parts: readonly EntryPart[], contents: Uint8Array, keyOf: KeyOf): InnerEntry | NotOpened {
  const [content, open] = parts[0]?.[0] === 'content' ? parts : [undefined, parts[0]]
  if (open?.[0] !== 'entry' || parts.length !== (content === undefined ? 1 : 2)) return 'broken'
  let inner: Entry
  try { inner = entryFromPart(open) } catch (err) { if (err instanceof EntryError) return 'broken'; throw err }
  const named = inner.parts.find(([name]) => name === 'content')
  // The service has kept what stands outside, the fold reads what stands inside: one list
  if (!equalBytes(inner.head.log, head.log) || inner.head.domain !== head.domain || inner.head.at === null || !equalBytes(encodeKernelCbor(content ?? null), encodeKernelCbor(named ?? null))) return 'broken'
  const id = entryId(inner.head, entryRoot(inner.seed, inner.parts)), entry = readEntry(inner, { id, copy }), checks = sealsOf(entry, inner.seal, { id, copy: id }, keyOf)
  // Its seal is part of what the id outside covers: no other copy has a better one
  return hold(checks) ? { entry, contents } : 'broken'
}

/** What is in a sealing, or null where the key doesn't open it: then this copy is none, for every reader alike. */
export async function openSealing({ sealing }: Pick<SentEntry, 'sealing'>, id: Uint8Array, key: Uint8Array): Promise<Uint8Array | null> {
  try { return await decryptEpochPayload(key, sealing, id) } catch (err) { throwHostFault(err); return null }
}

/** Seals an entry's contents (`entryContents`) for the holders of a group's key. What is sealed is bound to the entry's id. */
export async function sealFor(label: FactLabel, key: Uint8Array, contents: Uint8Array, id: Uint8Array): Promise<EntrySealing> {
  const { nonce, ciphertext } = await encryptEpochPayload(key, contents, id)
  return { group: groupOf(label), epoch: hexToBytes(epochKeyCommitment(key)), nonce, ciphertext }
}

/** What the request of the withdrawn entry `id` is sealed to, beside the key: it opens as nothing else. */
export const requestOf = (id: Uint8Array): Uint8Array => concatBytes(utf8('chronolog/withdrawn-request/v1'), id)

/** What is sealed in `bytes`, sealed under `newest`, for its author to sign: null if it is. `along`: the signatures that stay. */
export async function sealAgain(label: FactLabel, bytes: Uint8Array, contents: Uint8Array, newest: { readonly epoch: string; readonly key: Uint8Array }): Promise<{ readonly sent: Omit<SentEntry, 'seal'>; readonly copy: Uint8Array; readonly along: readonly Uint8Array[] } | null> {
  const old = decodeAnyEntry(bytes)
  if (!('sealing' in old) || newest.epoch === bytesToHex(old.sealing.epoch)) return null
  const { seal, ...rest } = old, id = entryId(old.head, old.root), sealing = await sealFor(label, newest.key, contents, id)
  return { sent: { ...rest, sealing }, copy: entryCopy(id, sealing), along: seal?.signatures.slice(1) ?? [] }
}

/** What this device has to do with a change of the authority that it made (`LogSession.ownChanges`). */
export interface MadeHere {
  /** The lockboxes of the epochs it starts, while no service has it. */
  readonly boxes?: readonly GroupLockbox[]
  /** Somebody was given it: its date can't move any more. */
  readonly given?: true
  /** Its date was asked for: it isn't written again with another one. */
  readonly dated?: true
  /** It has no effect and isn't written again. Its person hasn't heard so yet. */
  readonly refused?: { readonly code: string; readonly reason?: string }
}

/** An entry as a session keeps it on the device. `unchecked`: its author's key wasn't known here yet. `unsent`: this device's own, and nobody else has it yet. */
export interface KeptEntry extends StoredLogEntry {
  readonly unchecked?: true
  readonly unsent?: true
  /** A change of the authority made here, until it is final and a service has it. */
  readonly mine?: MadeHere
  /** A vote that no signature stands for yet: its author's tag showed this device whose it is, or it is this device's own. Nobody else could tell, so nobody is offered it. */
  readonly tagged?: true
  /** What was sealed, once this device could open it: it needs no key to read it again. */
  readonly contents?: Uint8Array
  /** This device's own for a private domain, in clear and signed, while it has no key of the domain's group: `entry` is missing then. */
  readonly unsealed?: Uint8Array
}

/** Whose whole keys go beside entries: of all whom everybody can see to have signed in them, each once. */
export function signersOf(entries: readonly Uint8Array[]): Uint8Array[] {
  return [...new Map(entries.flatMap(bytes => outerSigners(decodeAnyEntry(bytes))).map(id => [bytesToHex(id), id])).values()]
}

function outerSigners(outer: OuterEntry['entry']): Uint8Array[] {
  return !('sealing' in outer) && outer.parts.some(([name]) => name === 'with' || name === 'signers' || name === 'entry' || name === 'shown/0') ? namedIn(readEntry(outer)) : [outer.head.by]
}

/** Those keys, as far as they are here. */
export const signerKeys = (entries: readonly Uint8Array[], keyOf: KeyOf): WholeKey[] => wholeKeys(signersOf(entries), keyOf)

const eachOnce = (ids: readonly Uint8Array[]): Uint8Array[] => [...new Map(ids.map(id => [bytesToHex(id), id])).values()]
/** Who signed an entry that was read, its author first, one it takes over, and those whose word it shows. */
export const signersIn = ({ head, along, shown, takes }: LogEntry): Uint8Array[] => eachOnce([head.by, ...along, ...shownSigners(shown), ...takes === null ? [] : signersIn(takes.entry)])
/** Everybody whose key it needs: those, and whoever signed something that only its programs check. */
export const namedIn = (entry: LogEntry): Uint8Array[] => eachOnce([...signersIn(entry), ...entry.signers, ...entry.takes?.entry.signers ?? []])

/** What the log has of an entry: nothing this device alone could add. */
export const asSent = ({ domain, label, id, copy, at, entry, pruned }: StoredLogEntry): StoredLogEntry =>
  ({ domain, label, id, copy, at, ...(entry === undefined ? {} : { entry }), ...(pruned === true ? { pruned } : {}) })

/** A kept entry as anybody can read and check it. What stood under a hidden name is shown without the entry around it. */
export function shownOpenly(row: KeptEntry): { readonly entry: Uint8Array; readonly contents?: Uint8Array } {
  if (row.unsealed !== undefined) return { entry: row.unsealed }
  const entry = decodeAnyEntry(row.entry!)
  if (!('sealing' in entry)) return { entry: row.entry! }
  return entry.head.at === null ? { entry: encodeEntry(entryFromPart(readContents(entry, row.contents!)!.parts.at(-1)!)) } : { entry: row.entry!, contents: row.contents! }
}

/** An entry with all that somebody without this log needs to read and check it: whose keys it takes, and what a private domain's copy has sealed. */
export interface WholeEntry extends AuthoredEntry { readonly contents?: Uint8Array }

/** What a kept entry says. It was checked before it was kept. Null where this device couldn't read it yet. */
export function keptEntry(row: KeptEntry): LogEntry | null {
  const ids = { id: hexToBytes(row.id), copy: hexToBytes(row.copy) }, entry = decodeAnyEntry(row.unsealed ?? row.entry!)
  if (!('sealing' in entry)) return readEntry(entry, ids)
  const inside = row.contents === undefined ? null : readContents(entry, row.contents)
  if (inside === null) return null
  if (entry.head.at !== null) return readEntry({ head: entry.head, seed: inside.seed, parts: inside.parts }, ids)
  const inner = entryFromPart(inside.parts.at(-1)!)
  return readEntry(inner, { id: entryId(inner.head, entryRoot(inner.seed, inner.parts)), copy: ids.copy })
}

export interface EntryLogHost {
  readonly logId: string
  /** The record of a domain that holds entries; none where the rules held here name no such domain (yet). */
  record(domain: string): DomainRecord | undefined
  /** The whole key behind an author's id, or null where this device doesn't know it (yet). */
  readonly keyOf: KeyOf
  /** What these signed is held from now on, and their signatures held with the keys of `keyOf`. `there`: the service has it too. */
  learn(ids: readonly Uint8Array[], keyOf: KeyOf, there: boolean): void
  /** The signing seed for one of this device's own keys. */
  seedOf(by: Uint8Array): Uint8Array | null
  /** The key of a group's epoch, or null where nobody gave it to this device yet. `ask`: also the service. */
  groupKey(label: FactLabel, epoch: string, ask: boolean): Promise<Uint8Array | null>
  /** The newest epoch this device holds a key of. */
  newestKey(label: FactLabel): { readonly epoch: string; readonly key: Uint8Array } | null
  /** Dated further ahead than this device takes entries: it waits. */
  isFuture(domain: string, atMs: number): boolean
  /** Whether the log settles what becomes of a copy that nobody takes for its own sake (`unsettled`): a vote or a batch names it, or they are past its date. */
  settled(domain: string, copy: string, atMs: number): boolean
  /** The state this device starts from has everything of this date already. */
  behind(domain: string, atMs: number): boolean
  /** These are about to be checked, new here and from somebody else. */
  coming(domain: string, rows: readonly StoredLogEntry[], checks: readonly SignatureCheck[]): Promise<void>
  /** Its signatures hold and it can be read: `leave` it because this device has or wants none of it, `refuse` it, or `later`, when this device can judge it. */
  judge(domain: string, entry: LogEntry, epoch: string | null, source: EntrySource): Promise<Verdict>
  /** Those of `entries` to take, by their copies: each was tried behind all that is held (`EntryTrials`). `from`: the link that brought them. */
  tried(domain: string, entries: readonly LogEntry[], from: object | undefined): Promise<ReadonlySet<string>>
  /** Strict wire + signature checks for a C4 self-sealed batch entry (`seal === null && ownSeal !== null`). */
  ownChecks?(domain: string, outer: OuterEntry, entry: LogEntry, keyOf: KeyOf): Checks
  /** Before an entry is held, wherever it came from: whatever a fold of it needs is loaded (`LogSession.#readyFor`). */
  ready(entries: readonly LogEntry[]): Promise<void>
  /** A copy is held now. `isNew`: its entry can be read and wasn't here in any copy. */
  held(domain: string, row: KeptEntry, entry: LogEntry | null, isNew: boolean): void
  /** Somebody gave one that is here already. */
  again(domain: string, entry: LogEntry, source: EntrySource): void
  /** `entry`: what it says, where this device can read it. */
  keep(row: KeptEntry, entry: LogEntry | null): void
  drop(row: StoredLogEntry, entry: LogEntry | null): void
  /** The service or a link gave one that no reader can read (`broken`), or that somebody it names did not sign. */
  unreadable(row: StoredLogEntry, why: 'broken' | 'unsigned'): void
  /** Resolves once everything kept so far is durable. */
  stored(): Promise<void>
  /** These copies are new here, or a signature stands for them now: others may have them. */
  taken(domain: string, copies: readonly string[], source: EntrySource, options: TakeOptions): Promise<void>
}
export type EntrySource = 'author' | 'service' | 'peer' | 'store'
/**
 * `try`: its author's key has no right here, and the domain's programs alone say what it may do, so it is taken only if something comes of it.
 * `unsettled`: such a one that nobody tries here, or one sealed under a key that was over by its date. It waits for the log to settle it (`settled`).
 */
export type Verdict = 'take' | 'leave' | 'refuse' | 'later' | 'try' | 'unsettled'

/** One that somebody gave. `signed`: this device found its signatures right before. */
export type IncomingEntry = Pick<KeptEntry, 'entry' | 'unchecked' | 'unsent' | 'mine' | 'contents' | 'tagged'> & { readonly signed?: true }

/** What came along with entries. */
export interface TakeOptions {
  /** The link they came by. */
  readonly from?: object
  /** Whole keys of those who signed them. */
  readonly keys?: readonly WholeKey[]
  /** Content they name. */
  readonly results?: readonly ResultNode[]
}

/** What became of entries that were given, by their copies. */
export interface TakenEntries {
  /** Held here now, or behind the state this device starts from. */
  readonly accepted: readonly string[]
  /** New here. */
  readonly added: readonly string[]
  /** None of this domain, or not signed by those they name. */
  readonly rejected: number
  /** Of the rejected those that only the group's members could tell. */
  readonly broken: number
}

/**
 * What waits of what links brought (`EntryLogs.#waiting`): at most so many entries and bytes, of one link and of all. The oldest go first.
 * They come again with the link's next comparison, or when a vote lists them (`listedAgain`).
 */
export const MAX_WAITING = { link: { entries: 1024, bytes: 8 << 20 }, all: { entries: 4096, bytes: 32 << 20 } } as const

/** `unsettled`: its date, where it waits for the log to settle it. `from`: the link, of one from a link. */
interface Waiting { readonly row: KeptEntry; readonly source: EntrySource; readonly from: object | null; readonly unsettled?: number }

/** `byPeer`: links alone brought it so far. */
interface Held { row: KeptEntry; entry: LogEntry | null; byPeer?: boolean }

/** Where entries go: those of one domain, each with its answer; or those of several in one request, and false if one of them was refused, which leaves none there. */
export interface EntryTaker {
  one(domain: string, items: readonly GivenEntry[]): Promise<readonly SubmitEntryResult[]>
  all(entries: readonly JointEntry[]): Promise<boolean>
}

/** The entries of a session, by domain. */
export class EntryLogs {
  readonly #host: EntryLogHost
  readonly #held = new Map<string, Map<string, Held>>()
  /** Each entry's copies, by the id its readers know it by. */
  readonly #copies = new Map<string, Map<string, string[]>>()
  /** What this device has and can read of the domains it folds (`start`), by domain and id: of several copies the first. */
  readonly known = new Map<string, ReadonlyMap<string, LogEntry>>()
  readonly #known = new Map<string, Map<string, LogEntry>>()
  /** Whose author's key isn't known here, whose time has not come, or that is sealed under a key that is over (`judge`). */
  readonly #waiting = new Map<string, Waiting>()
  /** Copies that waited until there was no more room, and those from links that nothing came of, by name with their domain. */
  readonly #letGo = new Map<string, string>()
  readonly #unsent = new Map<string, KeptEntry>()
  /** Changes made here that this device still has something to do with, by domain and copy. */
  readonly #mine = new Map<string, Map<string, KeptEntry>>()
  /** Held for others, by copy: this device lacks the group's key to read it. */
  readonly #unread = new Map<string, { readonly domain: string; head?: SealedCopy }>()
  /** By domain, the votes that a signature held here stands for through a later one (`votesBehind`): read once one without a signature comes. */
  readonly #stoodFor = new Map<string, Set<string>>()
  /** By domain, the votes not here that a tag for this device showed whose they are, by themselves (`named`) or through a later one (`votesBehind`). */
  readonly #tagFor = new Map<string, Set<string>>()
  /** The vote on the authority that each of these on another domain is signed by (`Vote.signs`): both by their copies. */
  readonly #signedBy = new Map<string, string>()
  #sending: Promise<unknown> = Promise.resolve()
  readonly #listeners = new Set<(domain: string, entries: readonly LogEntry[]) => void>()

  constructor(host: EntryLogHost) { this.#host = host }

  #of(domain: string): Map<string, Held> { return within(this.#held, domain) }

  /** Everything here that was checked and could be read, in no order. */
  of(domain: string): readonly LogEntry[] { return [...this.#known.get(domain)?.values() ?? []] }

  /** `domain` is one that this device folds. */
  start(domain: string): void { this.known.set(domain, within(this.#known, domain)) }

  /** Holds a copy that was checked; `entry` is what it says, null where it can't be read here yet. Whether the entry is new here. */
  hold(domain: string, row: KeptEntry, entry: LogEntry | null): boolean {
    const known = within(this.#known, domain), isNew = entry !== null && !known.has(entry.id)
    this.#of(domain).set(row.copy, { row, entry })
    if (entry !== null && row.tagged !== true) this.#standsFor(domain, entry)
    if (entry !== null && row.tagged === true) {
      const names = setIn(this.#tagFor, domain), before = idBefore(entry)
      names.delete(voteName(entry.head.by, hexToBytes(entry.id)))
      if (before !== null && !this.#of(domain).has(bytesToHex(before))) names.add(voteName(entry.head.by, before))
    }
    if (entry === null) { this.#host.held(domain, row, null, false); return false }
    const copies = within(this.#copies, domain), of = copies.get(entry.id)
    if (of === undefined) copies.set(entry.id, [row.copy])
    else if (!of.includes(row.copy)) of.push(row.copy)
    if (isNew) known.set(entry.id, entry)
    this.#host.held(domain, row, entry, isNew)
    return isNew
  }

  #standsFor(domain: string, vote: LogEntry): void {
    for (const copy of signsOf(vote)) this.#signedBy.set(bytesToHex(copy), vote.copy)
    const of = this.#stoodFor.get(domain)
    if (of !== undefined) for (const name of votesBehind(vote)) of.add(name)
  }
  #stoodForIn(domain: string): ReadonlySet<string> {
    let of = this.#stoodFor.get(domain)
    if (of === undefined) this.#stoodFor.set(domain, of = new Set([...this.#held.get(domain)?.values() ?? []].flatMap(({ row, entry }) => (entry === null || row.tagged === true ? [] : votesBehind(entry)))))
    return of
  }
  /** A signature stands for the vote `copy`, and so for all before it in its chain. Those of them that only this device could tell until now. */
  #stand(domain: string, copy: string): LogEntry[] {
    const held = this.#of(domain), out: LogEntry[] = []
    for (let next: string | null = copy, by: string | null = null; next !== null;) {
      const one = held.get(next)
      if (one?.entry == null || (by !== null && (one.row.tagged !== true || bytesToHex(one.entry.head.by) !== by))) break
      if (one.row.tagged === true) {
        const { tagged: _, ...row } = one.row
        this.#noted(domain, one, row)
        this.#host.keep(row, one.entry)
        this.#standsFor(domain, one.entry)
        out.push(one.entry)
      }
      const before = idBefore(one.entry)
      by = bytesToHex(one.entry.head.by)
      next = before === null ? null : bytesToHex(before)
    }
    return out
  }

  /** The copies held of the entry its readers know as `id`, the first one first. */
  rows(domain: string, id: string): readonly KeptEntry[] {
    return (this.#copies.get(domain)?.get(id) ?? []).map(copy => this.#held.get(domain)!.get(copy)!.row)
  }
  row(domain: string, copy: string): KeptEntry | undefined { return this.#held.get(domain)?.get(copy)?.row }
  /** Whether this copy is here, or came and waits for something. A vote that no signature stands for yet is still wanted with one. */
  knows(domain: string, copy: string): boolean { const row = this.row(domain, copy); return row === undefined ? this.#waiting.has(copy) : row.tagged !== true }
  /** What a copy says, where it is here and can be read. */
  entry(domain: string, copy: string): LogEntry | undefined { return this.#held.get(domain)?.get(copy)?.entry ?? undefined }

  /** The first entry of `domain` here that this device can't read yet. */
  unread(domain: string): StoredLogEntry | undefined {
    for (const [copy, of] of this.#unread) if (of.domain === domain) return this.row(domain, copy)
    return undefined
  }

  /** The group's key that `domain` has an entry here for and this device lacks. `named`: whether the log has such an epoch. Without one, it's the epoch that is awaited. */
  awaiting(domain: string, named: (group: string, epoch: string) => boolean): { readonly group: string; readonly epoch: string } | undefined {
    for (const [copy, of] of this.#unread) {
      if (of.domain !== domain) continue
      const row = this.row(domain, copy)!, outer = decodeAnyEntry(row.entry!)
      if (!('sealing' in outer)) continue
      const epoch = bytesToHex(outer.sealing.epoch)
      if (named(row.label, epoch)) return { group: row.label, epoch }
    }
    return undefined
  }

  /** The entries of `domain` here that this device can't open for want of the group's key: what anybody sees of them. */
  * sealed(domain: string): Generator<SealedCopy> {
    for (const [copy, of] of this.#unread) {
      if (of.domain !== domain) continue
      if (of.head === undefined) {
        const row = this.row(domain, copy)!, outer = decodeAnyEntry(row.entry!)
        if (!('sealing' in outer)) continue
        of.head = { row, by: bytesToHex(outer.head.by) as PrincipalId, at: outer.head.at, epoch: bytesToHex(outer.sealing.epoch) }
      }
      yield of.head
    }
  }

  /** One of them. */
  sealedCopy(domain: string, copy: string): KeptEntry | undefined { return this.#unread.has(copy) ? this.row(domain, copy) : undefined }

  /** Whose keys those that wait may need. */
  keysMissing(): string[] {
    return signersOf([...this.#waiting.values()].map(({ row }) => row.entry!)).filter(id => this.#host.keyOf(id) === null).map(bytesToHex)
  }

  /** What the service knows the entry `id` by: the same, or the ids around it where its author is hidden. */
  outerIds(domain: string, id: string): readonly string[] {
    const ids = [...new Set(this.rows(domain, id).map(row => row.id))]
    return ids.length === 0 ? [id] : ids
  }

  /** Forgets an entry with all its copies, here only. */
  drop(domain: string, id: string): void { for (const { copy } of this.rows(domain, id)) this.#remove(domain, copy) }

  #remove(domain: string, copy: string): void {
    const held = this.#held.get(domain)?.get(copy)
    if (held === undefined) return
    this.#held.get(domain)!.delete(copy)
    const { entry } = held
    if (entry === null) return
    const copies = this.#copies.get(domain)!, left = copies.get(entry.id)!.filter(c => c !== copy)
    if (left.length === 0) { copies.delete(entry.id); this.#known.get(domain)!.delete(entry.id); return }
    copies.set(entry.id, left)
    const known = this.#known.get(domain)!.get(entry.id)!
    if (known.copy === copy) this.#known.get(domain)!.set(entry.id, this.#held.get(domain)!.get(left[0]!)!.entry!)
  }

  /** The same as somebody can check them who lacks the group's key: all, or those of `only` by their ids. */
  opened(domain: string, only?: ReadonlySet<string>): Promise<OpenedEntry[]> {
    return this.open(domain, [...this.#held.get(domain)?.values() ?? []].flatMap(({ row, entry }) => (entry === null || only?.has(entry.id) === false ? [] : [row.entry!])))
  }

  /** These entries of `domain`, as `opened` gives those held here. One whose key isn't here is left out. */
  async open(domain: string, entries: readonly Uint8Array[]): Promise<OpenedEntry[]> {
    const record = this.#host.record(domain)!, keyOf = this.#keysOf(record, false), out: OpenedEntry[] = []
    for (const entry of entries) {
      const { entry: sent, id } = entryRow(this.#host.logId, record, entry).outer
      if (!('sealing' in sent)) { out.push({ entry, sealing: null }); continue }
      const secret = await keyOf(bytesToHex(sent.sealing.epoch)), contents = secret === null ? null : await openSealing(sent, id, secret), inside = contents === null ? null : readContents(sent, contents)
      if (inside !== null) out.push({ entry: encodeEntry({ head: sent.head, seed: inside.seed, parts: inside.parts, seal: sent.seal }), sealing: sealingDigest(sent.sealing) })
    }
    return out
  }

  /** Calls `listener` with what is new and readable. An entry whose group's key comes later is given out then, and a vote again once a signature stands for it. */
  on(listener: (domain: string, entries: readonly LogEntry[]) => void): () => void {
    this.#listeners.add(listener)
    return () => this.#listeners.delete(listener)
  }

  /** The vote `copy` is by `by`, as a tag for this device showed. Whether it is here; if it waited, it is from now on. */
  async named(domain: string, copy: string, by: string): Promise<boolean> {
    if (this.row(domain, copy) !== undefined) return true
    setIn(this.#tagFor, domain).add(voteName(hexToBytes(by), hexToBytes(copy)))
    if (this.#waiting.has(copy)) await this.takeWaiting(domain)
    return this.row(domain, copy) !== undefined
  }
  /** `copies` for somebody who gets this domain's votes by tag: also those that only tags show, each with the ones right before it, up to `most`. The tag on a later one shows them whose they are. */
  withThoseBehind(domain: string, copies: readonly string[], most = 32): Uint8Array[] {
    const held = this.#of(domain), out = new Map<string, Uint8Array>()
    for (const copy of copies) for (let next: string | null = copy, left = most; next !== null && left-- > 0 && !out.has(next);) {
      const one: Held | undefined = held.get(next)
      // One that anybody can check comes with the others, or by name
      if (one?.row.entry === undefined || (next !== copy && one.row.tagged !== true)) break
      out.set(next, one.row.entry)
      const before = one.row.tagged === true && one.entry !== null ? idBefore(one.entry) : null
      next = before === null ? null : bytesToHex(before)
    }
    return [...out.values()]
  }

  /** What this device can give to others. */
  items(domain: string): { readonly timestamp: number; readonly id: string }[] {
    return [...this.#held.get(domain) ?? []].flatMap(([id, { row }]) => (row.tagged === true ? [] : [{ timestamp: row.at, id }]))
  }
  /** The votes on the authority that those of `copies` are signed by which have no signature of their own: whoever gets these needs those too. */
  signing(domain: string, copies: readonly string[]): string[] {
    return [...new Set(copies.flatMap(copy => {
      const entry = this.row(domain, copy)?.entry, by = entry === undefined || decodeAnyEntry(entry).seal !== null ? undefined : this.#signedBy.get(copy)
      return by !== undefined && this.row(VOTES_ON_AUTHORITY, by) !== undefined ? [by] : []
    }))]
  }
  bytes(domain: string, copies: readonly string[]): Uint8Array[] {
    return copies.flatMap(copy => { const row = this.#held.get(domain)?.get(copy)?.row; return row?.entry === undefined || row.tagged === true ? [] : [row.entry] })
  }

  /**
   * Takes entries. One that doesn't belong here or is not signed by its author is left out and counted
   * (`rejected`): nobody's junk stops the others. One whose author's key isn't known here waits, and so do those of a domain that
   * the rules held here don't name: its beginning may only be on its way.
   */
  async take(domain: string, given: readonly IncomingEntry[], source: EntrySource, options: TakeOptions = {}): Promise<TakenEntries> {
    const record = this.#host.record(domain)
    if (record === undefined) return this.#awaitRules(domain, given, source, options)
    const { keys = [] } = options, { logId } = this.#host, held = this.#of(domain), accepted: string[] = [], added: string[] = [], readable: LogEntry[] = [], stood: LogEntry[] = []
    const groupKey = this.#keysOf(record, source !== 'store'), keyOf = keysBeside(keys, this.#host.keyOf)
    const coming: { readonly one: IncomingEntry; readonly row: StoredLogEntry; readonly outer: OuterEntry; readonly checks: Checks | 'stored' }[] = []
    let rejected = 0, broken = 0
    const holdHere = async (row: StoredLogEntry, kept: KeptEntry, outer: OuterEntry, opened: InnerEntry | 'locked', stored: boolean, waited: boolean): Promise<boolean> => {
      const { copy } = row, entry = opened === 'locked' ? null : opened.entry
      if (entry !== null) await this.#host.ready([entry])
      this.#waiting.delete(copy)
      this.#letGo.delete(copy)
      accepted.push(copy)
      // It may have come twice while it was opened
      if (held.has(copy)) return false
      this.#learn(outer, opened, keyOf, source === 'service' || (stored && kept.unsent !== true))
      this.hold(domain, kept, entry)
      if (source === 'peer') held.get(copy)!.byPeer = true
      if (entry === null) this.#unread.set(copy, { domain })
      if (kept.unsent === true) this.#unsent.set(copy, kept)
      if (kept.mine !== undefined) within(this.#mine, domain).set(copy, kept)
      // What waited stood somewhere else
      if (waited) this.#host.drop(row, null)
      if (!stored) this.#host.keep(kept, entry)
      added.push(copy)
      if (entry !== null) readable.push(entry)
      return true
    }
    /** Of keys without a right here, to be tried together once the others are held. */
    const tries: { readonly entry: LogEntry; readonly refuse: () => void; readonly take: () => Promise<unknown> }[] = []
    for (const one of given) {
      let placed: ReturnType<typeof entryRow>
      try { placed = entryRow(logId, record, one.entry!) } catch (err) { throwHostFault(err); rejected++; continue }
      const { row, outer } = placed
      const here = held.get(row.copy)
      if (here !== undefined) {
        // It came without its signature, and somebody has it
        if (here.row.entry !== undefined && here.row.entry.length < one.entry!.length && decodeAnyEntry(here.row.entry).seal === null && hold(outerChecks(outer, keyOf))) { here.row = { ...here.row, entry: one.entry! }; this.#host.keep(here.row, here.entry); added.push(row.copy); stood.push(...this.#stand(domain, row.copy)) }
        // Another tab knows of a signature that stands for it
        else if (source === 'store' && one.tagged !== true) stood.push(...this.#stand(domain, row.copy))
        if (source === 'service') here.byPeer = false; accepted.push(row.copy); if (here.entry !== null && (source === 'service' || source === 'peer')) this.#host.again(domain, here.entry, source)
        continue
      }
      if (source !== 'store' && row.at > 0 && this.#host.behind(domain, row.at)) { accepted.push(row.copy); continue }
      let checks: Checks | 'stored'
      if (source === 'store' && one.unchecked !== true) checks = 'stored'
      else if (one.signed === true) checks = []
      else if (!('sealing' in outer.entry) && outer.entry.seal === null && votedOn(domain) === null && this.#host.ownChecks !== undefined) {
        const parsed = readEntry(outer.entry, { id: outer.id, copy: outer.copy })
        checks = parsed.ownSeal !== null ? this.#host.ownChecks(domain, outer, parsed, keyOf) : null
      } else checks = outerChecks(outer, keyOf)
      coming.push({ one, row, outer, checks })
    }
    if (coming.length > 0 && (source === 'service' || source === 'peer')) {
      await this.#host.coming(domain, coming.map(({ row }) => row), coming.flatMap(({ checks }) => checks === null || checks === 'stored' || 'missing' in checks ? [] : checks))
    }
    // Votes stand for those before them, also for some that came earlier and wait
    const votes = votedOn(domain) === null || coming.length === 0 ? null : coming.filter(({ checks }) => checks !== 'stored').map(({ outer }) => outer)
    const standing = votes === null ? null : votesStanding(votes, keyOf, votes.every(({ entry }) => entry.seal !== null) ? undefined : name => this.#stoodForIn(domain).has(name) || this.#stoodForIn(VOTES_ON_AUTHORITY).has(name))
    // The same of those that a tag shows: only this device can tell
    const direct = new Set(coming.flatMap(({ one, outer }) => (one.tagged === true ? votesNames(outer) : []))), names = this.#tagFor.get(domain)
    const byTag = votes === null || (direct.size === 0 && (names?.size ?? 0) === 0) ? null : votesStanding(votes.filter(vote => vote.entry.seal === null && !standing!.has(vote)), keyOf, name => direct.has(name) || names?.has(name) === true)
    try {
      for (const { one, row, outer, checks } of coming) {
        const { copy } = row, stored = checks === 'stored', waited = this.#waiting.has(copy) || one.unchecked === true
        const tagged = (one.tagged === true || byTag?.has(outer) === true) && outer.entry.seal === null && standing?.has(outer) !== true
        const unsent = { ...one.unsent === true ? { unsent: true as const } : {}, ...tagged ? { tagged } : {}, ...one.mine === undefined ? {} : { mine: one.mine } }, refuse = () => { rejected++; if (source === 'store' || waited) this.#leave(row) }
        if (!stored) {
          const keyMissing = checks !== null && 'missing' in checks
          const alone = outer.entry.seal === null && standing !== null && !standing.has(outer) && !tagged
          if (!keyMissing && !alone && !tagged && !(standing?.has(outer) ?? hold(checks))) { refuse(); continue }
          if (keyMissing || alone || this.#host.isFuture(domain, row.at)) { this.#wait({ ...row, ...unsent, unchecked: true }, source, options.from); continue }
        }
        const opened = await openEntry(outer, groupKey, keyOf, one.contents)
        if (opened === 'broken' || opened === 'unsigned') { this.#host.unreadable(row, opened); broken++; refuse(); continue }
        const entry = opened === 'locked' ? null : opened.entry, contents = opened !== 'locked' && opened.contents !== undefined ? { contents: opened.contents } : {}
        // The time of a hidden author's is known only now
        if (!stored && entry !== null) {
          const verdict = this.#host.isFuture(domain, entry.head.at!) ? 'later' : await this.#host.judge(domain, entry, 'sealing' in outer.entry ? bytesToHex(outer.entry.sealing.epoch) : null, source)
          // Whoever can't open it couldn't tell, so nobody who passed it on is to blame
          if (verdict === 'refuse') { if ('sealing' in outer.entry) { this.#host.unreadable(row, 'broken'); broken++ } refuse(); continue }
          const wait = (unsettled?: number) => { this.#wait({ ...row, ...unsent, ...contents, unchecked: true }, source, options.from, unsettled) }
          if (verdict === 'later' || verdict === 'unsettled') { wait(verdict === 'unsettled' ? entry.head.at! : undefined); continue }
          if (verdict === 'try') {
            tries.push({
              entry,
              take: () => holdHere(row, { ...row, ...unsent, ...contents }, outer, opened, stored, waited),
              // The service gives it once, a link again with its next comparison
              refuse: () => { if (source === 'service') wait(entry.head.at!); else { if (waited) this.#leave(row); this.#noteGone(copy, domain) } accepted.push(copy) },
            })
            continue
          }
          if (verdict === 'leave') { if (waited) this.#leave(row); accepted.push(copy); continue }
        }
        const came = await holdHere(row, { ...row, ...unsent, ...contents }, outer, opened, stored, waited)
        if (came && standing !== null && !tagged) stood.push(...this.#stand(domain, copy))
      }
      const good = tries.length === 0 ? null : await this.#host.tried(domain, tries.map(t => t.entry), options.from)
      for (const { entry, take, refuse } of tries) { if (good!.has(entry.copy)) await take(); else refuse() }
    } finally {
      // Also where this device failed at one: those before it are here
      if (source === 'author') await this.#host.stored()
      const shown = stood.length === 0 && given.every(one => one.tagged !== true) ? added : [...new Set([...added, ...stood.map(({ copy }) => copy)])].filter(copy => held.get(copy)?.row.tagged !== true)
      if (shown.length > 0) await this.#host.taken(domain, shown, source, options)
      this.#tell(domain, stood.length === 0 ? readable : [...readable, ...stood])
    }
    if (standing !== null && added.length > 0 && [...this.#waiting.values()].some(({ row }) => row.domain === domain && decodeAnyEntry(row.entry!).seal === null)) await this.takeWaiting(domain)
    if (domain === VOTES_ON_AUTHORITY) await this.#signedElsewhere([...added.flatMap(copy => (held.get(copy)?.row.tagged === true ? [] : held.get(copy)?.entry ?? [])), ...stood], source)
    return { accepted, added, rejected, broken }
  }

  /** Entries of a domain that the rules held here don't name wait for the rules, as they came. */
  #awaitRules(domain: string, given: readonly IncomingEntry[], source: EntrySource, { from }: TakeOptions): TakenEntries {
    let rejected = 0
    for (const { entry: bytes, unsent } of given) {
      let outer: OuterEntry
      try { outer = outerEntry(bytes!) } catch (err) { throwHostFault(err); rejected++; continue }
      const { head } = outer.entry
      if (bytesToHex(head.log) !== this.#host.logId || head.domain !== domain) { rejected++; continue }
      // Under whose key it is sealed shows once the domain is known: `take` places it then
      this.#wait({ domain, label: 'public', id: bytesToHex(outer.id), copy: bytesToHex(outer.copy), at: head.at ?? 0, entry: bytes!, unchecked: true, ...unsent === true ? { unsent } : {} }, source, from)
    }
    return { accepted: [], added: [], rejected, broken: 0 }
  }

  /** Votes on other domains that these on the authority are signed for too: those here that only this device could tell until now, and those that waited. */
  async #signedElsewhere(signed: readonly LogEntry[], source: EntrySource): Promise<void> {
    const copies = signed.flatMap(vote => signsOf(vote).map(bytesToHex))
    if (copies.length === 0) return
    const wait = new Set<string>()
    for (const copy of copies) { const waits = this.#waiting.get(copy); if (waits !== undefined) wait.add(waits.row.domain) }
    for (const [domain, held] of this.#held) {
      if (votedOn(domain) === null) continue
      const stood = copies.flatMap(copy => (held.get(copy)?.row.tagged === true ? this.#stand(domain, copy) : []))
      if (stood.length === 0) continue
      await this.#host.taken(domain, stood.map(({ copy }) => copy), source, {})
      this.#tell(domain, stood)
    }
    for (const domain of wait) await this.takeWaiting(domain)
  }

  /** Holds copies of the store that nobody could read here yet. */
  restoreUnread(domain: string, rows: readonly KeptEntry[]): void {
    for (const row of rows) if (this.row(domain, row.copy) === undefined) { this.hold(domain, row, null); this.#unread.set(row.copy, { domain }) }
  }

  /** Whether links alone brought it so far, and it isn't by `except`. */
  cameByLink(domain: string, copy: string, except: string | undefined): boolean {
    const held = this.#held.get(domain)?.get(copy)
    return held?.byPeer === true && (held.entry === null || bytesToHex(held.entry.head.by) !== except)
  }

  /** Drops copies nobody needs any more, here and in the store. A link or the service may bring one again. */
  forget(domain: string, copies: readonly string[]): void {
    for (const copy of copies) {
      const held = this.#held.get(domain)?.get(copy)
      if (held === undefined) continue
      this.#remove(domain, copy)
      this.#leave(held.row, held.entry)
    }
  }

  /** An entry of this device's own. It is durable here before anybody gets it, also when it is given again. */
  async give(domain: string, bytes: Uint8Array): Promise<void> {
    const { row, outer } = entryRow(this.#host.logId, this.#host.record(domain)!, bytes), tagged = votedOn(domain) !== null && outer.entry.seal === null ? { tagged: true as const } : {}
    const { accepted } = await this.take(domain, [{ entry: bytes, unsent: true, ...tagged }], 'author')
    if (accepted.length === 0) { if (this.#waiting.has(row.copy)) this.#leave(row); throw new Error('ENTRY_NOT_TAKEN: its signature is wrong, its author is unknown here, or it is dated too far ahead') }
  }

  /** What links alone brought of `domain` and `over` says of the key it is sealed under waits from now on, like one that comes now. */
  setAside(domain: string, over: (copy: string, epoch: string, atMs: number) => boolean): void {
    for (const [copy, { row, entry, byPeer }] of [...this.#held.get(domain) ?? []]) {
      if (byPeer !== true || entry === null || row.entry === undefined) continue
      const sent = decodeAnyEntry(row.entry)
      if (!('sealing' in sent) || !over(copy, bytesToHex(sent.sealing.epoch), entry.head.at!)) continue
      this.#remove(domain, copy)
      this.#leave(row, entry)
      this.#wait({ ...row, unchecked: true }, 'peer', undefined, entry.head.at!)
    }
  }

  /**
   * Judges again what waits, of `only` or of every domain. What waits for the log to settle it: once that is so, or where
   * `rights` say that the authority went on. Returns the domains that have more to show.
   */
  async takeWaiting(only?: string, rights = false): Promise<Set<string>> {
    const more = new Set<string>()
    if (this.#waiting.size === 0) return more
    for (const by of ['service', 'peer'] as const) {
      const again = new Map<string, IncomingEntry[]>()
      // Who gave one of the store isn't known any more: it is judged as from anybody
      for (const { row, source, unsettled } of this.#waiting.values()) {
        if ((source === 'service') !== (by === 'service') || (only !== undefined && row.domain !== only)) continue
        if (unsettled !== undefined && !rights && !this.#host.settled(row.domain, row.copy, unsettled)) continue
        const of = again.get(row.domain) ?? []
        again.set(row.domain, of)
        of.push(unsettled === undefined ? row : { ...row, signed: true })
      }
      for (const [domain, rows] of again) if ((await this.take(domain, rows, by)).added.length > 0) more.add(domain)
    }
    return more
  }

  /** Copies of `domain` that were let go here, and that a vote or a batch names since: a link is asked for them again, once. */
  listedAgain(domain: string): string[] {
    const again = [...this.#letGo].flatMap(([copy, of]) => (of === domain && this.#host.settled(domain, copy, Number.POSITIVE_INFINITY) ? [copy] : []))
    for (const copy of again) this.#letGo.delete(copy)
    return again
  }

  /** The authority went on, a key came, or time did: looks again at what waits. `ask`: the service too, for the groups' keys missing. Returns the domains that have more to show. */
  async lookAgain(ask = false): Promise<Set<string>> {
    const more = await this.takeWaiting()
    if (this.#unread.size === 0) return more
    for (const domain of new Set([...this.#unread.values()].map(({ domain }) => domain))) {
      const readable: LogEntry[] = [], record = this.#host.record(domain)!, groupKey = this.#keysOf(record, ask), held = this.#of(domain)
      for (const [copy, of] of [...this.#unread]) {
        const one = of.domain === domain ? held.get(copy) : undefined
        if (one === undefined) continue
        const { outer } = entryRow(this.#host.logId, record, one.row.entry!), opened = await openEntry(outer, groupKey, this.#host.keyOf)
        // Somebody else may have looked meanwhile
        if (held.get(copy) !== one || one.entry !== null) continue
        if (opened === 'locked') continue
        this.#unread.delete(copy)
        if (typeof opened === 'string') { this.#host.unreadable(one.row, opened); held.delete(copy); this.#leave(one.row); continue }
        const verdict = await this.#host.judge(domain, opened.entry, 'sealing' in outer.entry ? bytesToHex(outer.entry.sealing.epoch) : null, 'service')
        if (verdict === 'later' || verdict === 'try' || verdict === 'unsettled') { this.#unread.set(copy, of); continue }
        if (verdict !== 'take') { held.delete(copy); this.#leave(one.row); continue }
        await this.#host.ready([opened.entry])
        const row = { ...one.row, ...opened.contents === undefined ? {} : { contents: opened.contents } }
        this.#learn(outer, opened, this.#host.keyOf, false)
        this.hold(domain, row, opened.entry)
        // It may have stood under another id until now
        this.#host.drop(one.row, null)
        this.#host.keep(row, opened.entry)
        readable.push(opened.entry)
      }
      if (readable.length > 0) more.add(domain)
      this.#tell(domain, readable)
    }
    return more
  }

  /** What was made here of `domain` and isn't done with, oldest first. */
  mine(domain: string): KeptEntry[] { return [...this.#mine.get(domain)?.values() ?? []].sort((a, b) => a.at - b.at || (a.id < b.id ? -1 : 1)) }

  /** Whether this device made something in `domain` that nobody else has yet. */
  anyUnsent(domain: string): boolean { return [...this.#unsent.values()].some(row => row.domain === domain) }

  /** Changes what this device keeps beside a copy it made: `unsent`, `mine`. */
  note(domain: string, copy: string, change: (row: KeptEntry) => KeptEntry): void {
    const held = this.#held.get(domain)?.get(copy)
    if (held === undefined) return
    this.#noted(domain, held, change(held.row))
    this.#host.keep(held.row, held.entry)
  }

  #noted(domain: string, held: Held, row: KeptEntry): void {
    held.row = row
    if (row.unsent === true) this.#unsent.set(row.copy, row)
    else this.#unsent.delete(row.copy)
    if (row.mine === undefined) this.#mine.get(domain)?.delete(row.copy)
    else within(this.#mine, domain).set(row.copy, row)
  }

  /** What a sibling tab has noted since of changes that `made` lists, by what is in the store now. Answers those that it took back or wrote again. */
  heedStore(domain: string, made: readonly KeptEntry[], stored: readonly KeptEntry[]): string[] {
    const now = new Map(stored.map(row => [row.copy, row])), gone: string[] = []
    for (const { copy } of made) {
      const held = this.#held.get(domain)?.get(copy), row = now.get(copy)
      if (held?.row.mine === undefined) continue
      if (row === undefined) gone.push(copy)
      else if (stage(row) > stage(held.row)) { const { unsent: _, mine: __, ...kept } = held.row; this.#noted(domain, held, { ...kept, ...row.unsent === true ? { unsent: true } : {}, ...row.mine === undefined ? {} : { mine: row.mine } }) }
    }
    return gone
  }

  /** Whose signatures are held with an entry is known by key from now on. Of those inside a sealed one the service knows nothing. */
  #learn(outer: OuterEntry, opened: InnerEntry | 'locked', keyOf: KeyOf, there: boolean): void {
    this.#host.learn(outerSigners(outer.entry), keyOf, there)
    if (opened !== 'locked' && 'sealing' in outer.entry) this.#host.learn(namedIn(opened.entry), keysBeside(opened.keys ?? [], keyOf), false)
  }

  /** The service gave `given` of a domain, and that was all it has: what is held here beside them goes to it again, at best effort. */
  again(domain: string, given: ReadonlySet<string>): void {
    for (const [copy, { row }] of this.#held.get(domain) ?? []) if (!given.has(copy)) this.#unsent.set(copy, row)
  }

  /** Gives the service the votes it has not got yet. What it refuses for now stays for the next time; what was sealed for an epoch that is over is sealed again. */
  send(to: EntryTaker): Promise<void> {
    const run = this.#sending.then(() => this.#send(to))
    this.#sending = run.catch(() => undefined)
    return run
  }

  async #send(to: EntryTaker): Promise<void> {
    const byDomain = new Map<string, { row: KeptEntry; keys: readonly WholeKey[] }[]>()
    for (const row of this.#unsent.values()) {
      if (votedOn(row.domain) === null || row.tagged === true) continue
      const keys = signerKeys([row.entry!], this.#host.keyOf)
      if (keys.length > 0) byDomain.set(row.domain, [...byDomain.get(row.domain) ?? [], { row, keys }])
    }
    // Whoever takes one that came here without its signature has to have the one that is signed for it first: a later one, or one on the authority
    const onAuthority = byDomain.get(VOTES_ON_AUTHORITY)
    if (onAuthority !== undefined) { const others = [...byDomain].filter(([domain]) => domain !== VOTES_ON_AUTHORITY); byDomain.clear(); for (const [domain, items] of [[VOTES_ON_AUTHORITY, onAuthority] as const, ...others]) byDomain.set(domain, items) }
    for (const [domain, items] of byDomain) {
      const bare = new Set(items.filter(({ row }) => decodeAnyEntry(row.entry!).seal === null))
      if (bare.size > 0) byDomain.set(domain, [...items.filter(item => !bare.has(item)), ...[...bare].sort((a, b) => b.row.at - a.row.at)])
    }
    const all = [...byDomain].flatMap(([domain, items]) => items.map(({ row, keys }) => ({ row, given: { domain, entry: row.entry!, keys } })))
    if (byDomain.size > 1 && all.length <= SENT_TOGETHER && await to.all(all.map(e => e.given))) {
      for (const { row } of all) this.#sent(row)
      return
    }
    for (const [domain, items] of byDomain) {
      for (let from = 0; from < items.length; from += SENT_TOGETHER) {
        const some = items.slice(from, from + SENT_TOGETHER), results = await to.one(domain, some.map(({ row, keys }) => ({ entry: row.entry!, keys })))
        for (const [i, { row }] of some.entries()) {
          const result = results[i]
          if (result?.ok === true) this.#sent(row)
          else if (result?.code === 'EPOCH_ROTATION_REQUIRED' || result?.code === 'EPOCH_EXPIRED') await this.#sealAgain(row)
        }
      }
    }
  }

  #sent({ domain, copy }: KeptEntry): void { this.note(domain, copy, ({ unsent: _, ...sent }) => sent) }

  /** The same entry for the readers of now: its id stays, its copy is another. */
  async #sealAgain(row: KeptEntry): Promise<void> {
    const seed = this.#host.seedOf(decodeAnyEntry(row.entry!).head.by), newest = this.#host.newestKey(row.label)
    if (seed === null || newest === null || row.contents === undefined) return
    const again = await sealAgain(row.label, row.entry!, row.contents, newest)
    if (again === null) return
    const [seal] = sealEntries([again.copy], seed)
    await this.give(row.domain, encodeSentEntry({ ...again.sent, seal: { signatures: [seal!.signatures[0]!, ...again.along] } }))
    this.forget(row.domain, [row.copy])
  }

  /** The keys of a domain's group, each asked for once: a missing one costs a question to the service. */
  #keysOf(record: DomainRecord, ask: boolean): (epoch: string) => Promise<Uint8Array | null> {
    const asked = new Map<string, Promise<Uint8Array | null>>()
    return epoch => {
      let key = asked.get(epoch)
      if (key === undefined) asked.set(epoch, key = this.#host.groupKey(domainLabel(record), epoch, ask))
      return key
    }
  }

  #wait(row: KeptEntry, source: EntrySource, from: object | null = null, unsettled?: number): void {
    const there = this.#waiting.get(row.copy)
    // A copy's digest leaves its signature out, so one from a link may stand there with a false one: the service has checked its own
    if (source === 'peer' && there !== undefined && (there.source === 'service' || there.unsettled !== undefined || unsettled === undefined)) return
    this.#waiting.set(row.copy, { row, source, from: from ?? there?.from ?? null, ...unsettled === undefined ? {} : { unsettled } })
    this.#letGo.delete(row.copy)
    if (source !== 'store' && (there === undefined || there.row.contents !== row.contents)) this.#host.keep(row, null)
    if (source !== 'service') this.#makeRoom(from)
  }

  /** Lets go the oldest of what links brought: of `from` where that link has too much waiting, and of all. */
  #makeRoom(from: object | null): void {
    const inAll = [...this.#waiting.values()].filter(({ source, row }) => source !== 'service' && row.unsent !== true)
    for (const [some, most] of [[from === null ? [] : inAll.filter(w => w.from === from), MAX_WAITING.link], [inAll, MAX_WAITING.all]] as const) {
      let { length: entries } = some, bytes = some.reduce((n, { row }) => n + sizeOf(row), 0)
      for (const { row } of some) {
        if (entries <= most.entries && bytes <= most.bytes) break
        if (!this.#waiting.has(row.copy)) continue
        entries--
        bytes -= sizeOf(row)
        this.#leave(row)
        this.#noteGone(row.copy, row.domain)
      }
    }
  }

  #noteGone(copy: string, domain: string): void {
    this.#letGo.delete(copy)
    this.#letGo.set(copy, domain)
    if (this.#letGo.size > MAX_WAITING.all.entries) this.#letGo.delete(this.#letGo.keys().next().value!)
  }

  #leave(row: StoredLogEntry, entry: LogEntry | null = null): void {
    this.#unsent.delete(row.copy)
    this.#mine.get(row.domain)?.delete(row.copy)
    this.#waiting.delete(row.copy)
    this.#unread.delete(row.copy)
    this.#host.drop(row, entry)
  }

  #tell(domain: string, entries: readonly LogEntry[]): void {
    if (entries.length === 0) return
    for (const listener of this.#listeners) { try { listener(domain, entries) } catch { /* its own trouble */ } }
  }
}

/** How far a change made here has come: it never goes back. */
const stage = ({ mine, unsent }: KeptEntry): number => mine === undefined ? 3 : mine.refused !== undefined ? 2 : unsent === true ? 0 : 1

const sizeOf = ({ entry, contents }: KeptEntry): number => (entry?.length ?? 0) + (contents?.length ?? 0)


/** Entries one call to a service carries. */
const SENT_TOGETHER = 64

function setIn(of: Map<string, Set<string>>, domain: string): Set<string> {
  let set = of.get(domain)
  if (set === undefined) of.set(domain, set = new Set())
  return set
}
function within<V>(of: Map<string, Map<string, V>>, domain: string): Map<string, V> {
  let map = of.get(domain)
  if (map === undefined) of.set(domain, map = new Map<string, V>())
  return map
}
