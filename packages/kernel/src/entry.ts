/**
 * The signed entry (docs/ENTRY_FORMAT.md): its hashes, its one id, and what its author and those who
 * sign along sign. An entry is none by what stands here alone: its format, its names and their order,
 * its root. What the values have to be, and what they mean, is for whoever reads them (`vote.ts`).
 */
import { blake3Key, blake3Keyed, blake3Sync, type Blake3Key, bytesToHex, compareBytes, placeOf, utf8, type Path, type Step } from '@chronolog/canonical'
import { signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import { decodeKernelCbor, encodeKernelCbor } from './cbor-helper.js'
import { idOfKey, type KeyOf, wholeKeys, type WholeKey } from './keys.js'

export const ENTRY_FORMAT = 2
/** Entries signed together at most, and so the parts' and their way's bound too. */
export const MAX_ENTRIES_TOGETHER = 1024
export const MAX_ENTRY_PARTS = 1024
const MAX_WAY = 10
const DIGEST = 32
const SIGNATURE = 3309

export interface EntryHead {
  readonly log: Uint8Array
  readonly domain: string
  /** The author's id. */
  readonly by: Uint8Array
  /** The author's date; `null` only for the pseudonym's entry around a hidden author's. */
  readonly at: number | null
}

/** A part: its name, then its values. */
export type EntryPart = readonly [name: string, ...values: unknown[]]

/** One part with what connects it to the entry's root: its salt, its place among the sorted leaves, and the digests beside its way up. */
export interface ShownPart {
  readonly part: EntryPart
  readonly salt: Uint8Array
  readonly place: number
  readonly way: readonly Uint8Array[]
}

export interface EntrySeal {
  /** The author's, then one for each of the part `with`, in its order. */
  readonly signatures: readonly Uint8Array[]
  /** Set for one of several entries the author signed together. */
  readonly together?: { readonly count: number; readonly index: number; readonly path: readonly Uint8Array[] }
}

/** What a private entry's contents were sealed into. */
export interface EntrySealing {
  readonly group: Uint8Array
  /** The public commitment to its key (32 bytes): by it the log names an epoch. */
  readonly epoch: Uint8Array
  readonly nonce: Uint8Array
  readonly ciphertext: Uint8Array
}

export class EntryError extends Error {
  constructor(readonly code: string, message: string) {
    super(`${code}: ${message}`)
    this.name = 'EntryError'
  }
}

/** The key of one use of BLAKE3 in this format. */
export const entryUse = (name: string) => blake3Key(blake3Sync(utf8(`chronolog/entry/v2/${name}`)))
const SALT = entryUse('salt'), PART = entryUse('part'), EMPTY = entryUse('empty'), INNER = entryUse('inner'), ID = entryUse('id'),
  REQUEST = entryUse('request'), ONCE = entryUse('once'), EFFECT = entryUse('effect'), SENT = entryUse('sent'), TOGETHER = entryUse('together'), COMMAND = entryUse('command')
const ENTRIES = utf8('chronolog/entries/v2'), ALONG = utf8('chronolog/entry-with/v2')

export const isDigest = (value: unknown): value is Uint8Array => value instanceof Uint8Array && value.length === DIGEST

/** One hash step over two digests. */
export function hashPair(key: Blake3Key, left: Uint8Array, right: Uint8Array): Uint8Array {
  const block = new Uint8Array(2 * DIGEST)
  block.set(left)
  block.set(right, DIGEST)
  return blake3Keyed(key, block)
}

/** A head as it stands in an entry's bytes. */
export function headValues(head: EntryHead): unknown[] {
  if (!isDigest(head.log) || !isDigest(head.by)) throw new EntryError('ENTRY_HEAD', 'log and author are ids of 32 bytes')
  if (typeof head.domain !== 'string' || head.domain.length === 0) throw new EntryError('ENTRY_HEAD', 'an entry names its domain')
  if (head.at !== null && (!Number.isSafeInteger(head.at) || head.at < 0)) throw new EntryError('ENTRY_HEAD', 'the date is in whole ms since 1970')
  return [ENTRY_FORMAT, head.log, head.domain, head.by, head.at]
}

/** The head's bytes as they are hashed. */
export const headBytes = (head: EntryHead): Uint8Array => encodeKernelCbor(headValues(head))

/** The salt of part `index`: whoever knows it can test guesses for this part only, whoever knows the seed for all. */
export function entrySalt(seed: Uint8Array, index: number): Uint8Array {
  const block = new Uint8Array(2 * DIGEST)
  block.set(seed)
  new DataView(block.buffer).setUint32(DIGEST, index, true)
  return blake3Keyed(SALT, block)
}

/** A part's leaf: what the way starts at, and what `approved` names a command by. */
export const partDigest = (part: EntryPart, salt: Uint8Array): Uint8Array => hashPair(PART, salt, blake3Sync(encodeKernelCbor(part)))

const NAMES: ReadonlySet<string> = new Set(['request', 'expects', 'content', 'approved', 'with', 'signers', 'entry', 'family', 'after', 'clock', 'under', 'also', 'closed', 'root', 'out', 'seen', 'came', 'signs', 'seal'])
const NUMBERED: ReadonlySet<string> = new Set(['do', 'say', 'note', 'shown', 'list', 'place', 'agree'])

/** This format's names, each at most once, and the numbered ones in their order. Another name needs another `ENTRY_FORMAT`. */
function assertNames(parts: readonly EntryPart[]): void {
  const names = new Set<string>(), next = new Map<string, number>()
  for (const [index, part] of parts.entries()) {
    const name: unknown = part[0]
    if (typeof name !== 'string' || names.has(name)) throw new EntryError('ENTRY_PARTS', 'parts have names, each its own')
    names.add(name)
    const kind = name.slice(0, Math.max(0, name.indexOf('/')))
    if (NUMBERED.has(kind)) {
      const n = next.get(kind) ?? 0
      if (name !== `${kind}/${n}`) throw new EntryError('ENTRY_PARTS', `${kind}/${n} comes next, not ${name}`)
      next.set(kind, n + 1)
    } else if (!NAMES.has(name)) throw new EntryError('ENTRY_PARTS', `format ${ENTRY_FORMAT} has no part ${name}`)
    if (name === 'content' && index > 0) throw new EntryError('ENTRY_PARTS', '`content` is the first part')
  }
}

function assertTree(seed: Uint8Array, parts: readonly EntryPart[]): void {
  if (!isDigest(seed)) throw new EntryError('ENTRY_SEED', 'a seed has 32 bytes')
  if (parts.length === 0 || parts.length > MAX_ENTRY_PARTS) throw new EntryError('ENTRY_PARTS', `there are 1 to ${MAX_ENTRY_PARTS} parts`)
}

/** What an entry's seed and parts have to be, without hashing any: whoever wants the root computes it once (`entryRoot`). */
function assertOpen(seed: Uint8Array, parts: readonly EntryPart[]): void {
  assertNames(parts)
  assertTree(seed, parts)
}

/**
 * The parts' tree, level by level from the sorted leaves to the root, and each part's place among the
 * leaves. Whoever calls it checks the names: an entry and a genesis have different ones.
 */
export function partsTree(seed: Uint8Array, parts: readonly EntryPart[]): { readonly levels: Uint8Array[][]; readonly places: number[] } {
  assertTree(seed, parts)
  let size = 4
  while (size < parts.length) size *= 2
  const leaves = Array.from({ length: size }, (_, index) => {
    const salt = entrySalt(seed, index)
    return { index, digest: index < parts.length ? partDigest(parts[index]!, salt) : hashPair(EMPTY, salt, new Uint8Array(DIGEST)) }
  }).sort((a, b) => compareBytes(a.digest, b.digest))
  const places = new Array<number>(parts.length)
  for (const [place, { index }] of leaves.entries()) if (index < parts.length) places[index] = place
  const levels = [leaves.map(l => l.digest)]
  for (let below = levels[0]!; below.length > 1; levels.push(below)) {
    const next: Uint8Array[] = []
    for (let i = 0; i < below.length; i += 2) next.push(hashPair(INNER, below[i]!, below[i + 1]!))
    below = next
  }
  return { levels, places }
}

/** What `approved` holds for these parts: the leaf of each `do/n` and `say/n`, and of a vote's `root` and `out`, in their order. Salted, so whoever is shown it learns nothing of a part they aren't shown. */
export const approvalOf = (seed: Uint8Array, parts: readonly EntryPart[]): Uint8Array[] =>
  parts.flatMap((part, i) => /^(?:(?:do|say)\/|(?:root|out)$)/u.test(part[0]) ? [partDigest(part, entrySalt(seed, i))] : [])

/** The root over all parts: in a private entry it stands in clear, and the parts don't. */
export function entryRoot(seed: Uint8Array, parts: readonly EntryPart[]): Uint8Array {
  assertNames(parts)
  return partsTree(seed, parts).levels.at(-1)![0]!
}

/** The entry's id: over its head and its parts' root, and neither its signature nor its sealing. */
export function entryId(head: EntryHead, root: Uint8Array): Uint8Array {
  if (!isDigest(root)) throw new EntryError('ENTRY_ROOT', 'a root has 32 bytes')
  return hashPair(ID, blake3Sync(headBytes(head)), root)
}

/** What an entry asks for. */
export interface EntryRequest {
  /** Random, or made of the name its author gave it (`requestId`). */
  readonly id: string
  /** With an end it counts once: up to then (ms), or `null` for good. Without one the log remembers nothing of it. */
  readonly ends?: number | null
}

/** How long after an entry's date its request may end. */
export const MAX_REQUEST_MS = 32 * 24 * 60 * 60_000

/**
 * The id of a request that its author named, on every device of `person` the same (`requestMark` says who
 * that is). Two people, or two pseudonyms of one, get different ones for the same name. Whoever can
 * guess the name can check the guess.
 */
export const requestId = (log: Uint8Array, person: string | Uint8Array, name: string, ends: number | null): string =>
  bytesToHex(hashPair(REQUEST, blake3Sync(encodeKernelCbor([log, person, name, ends])), new Uint8Array(DIGEST)))

/**
 * What programs know a command by (`tx.opId`): made of who wrote it, in which log and domain, the request it carries and all its
 * entry's commands. So nobody gets somebody else's, nor their own a second time for something different, and an entry signed again has the
 * same. `place`: which command it is, then which one that command sent on.
 */
export const commandsBase = ({ log, domain, by }: Pick<EntryHead, 'log' | 'domain' | 'by'>, request: EntryRequest, commands: readonly (readonly [topic: string, command: string, input: unknown])[]): Uint8Array =>
  hashPair(COMMAND, blake3Sync(encodeKernelCbor([log, domain, by, request.id, ...(request.ends === undefined ? [] : [request.ends])])), blake3Sync(encodeKernelCbor(commands)))
export const commandId = (base: Uint8Array, place: readonly number[]): string => bytesToHex(hashPair(COMMAND, base, blake3Sync(encodeKernelCbor(place))))

/** The part `request`, or null: there is none, or its values are wrong, and the entry is refused. */
export function readRequest(parts: readonly EntryPart[]): EntryRequest | null {
  const part = parts.find(p => p[0] === 'request')
  if (part === undefined || part.length < 2 || part.length > 3) return null
  const [, id, ends] = part as readonly unknown[]
  if (typeof id !== 'string' || id.length === 0 || id.length > 128) return null
  if (part.length === 2) return { id }
  if (ends !== null && !(Number.isSafeInteger(ends) && (ends as number) >= 0)) return null
  return { id, ends: ends as number | null }
}

/** Why a request with an end can't count in an entry dated `at`, or null. */
export function onceRefusal({ ends }: EntryRequest, at: number): 'operation:over' | 'operation:too_far' | null {
  if (ends === undefined || ends === null) return null
  return ends < at ? 'operation:over' : ends > at + MAX_REQUEST_MS ? 'operation:too_far' : null
}

/** A place of a state that can be taken once: the row `key` of the map at `map`, from the top of the domain. */
export interface OnceRow {
  readonly log: Uint8Array
  readonly domain: string
  /** No path has a null in it: only a request's has (`requestMark`). */
  readonly map: readonly (Step | null)[]
  readonly key: Step
}

const TAG_KEY = /* @__PURE__ */ blake3Key(blake3Sync(utf8('chronolog/state-tree/v1/tag')))

/**
 * Canonical 32-byte purpose context binding `(taker, [log, domain], map)` for dual-blind
 * `out/<receiver>/<id>` nullifiers (`docs/PROOFS_BY_DESIGN.md §3.3`).
 */
export const outboxPurposeContext = (
  taker: Path | string | Uint8Array,
  { log, domain, map }: Omit<OnceRow, 'key'>,
): Uint8Array => blake3Sync(encodeKernelCbor([taker, [log, domain], map]))

/**
 * Salt-derived nullifier mark (`BLAKE3_KEYED(K_TAG, rowSalt || context)`), shared identically by
 * open `shown` on private `out/<receiver>/<id>` rows and hidden ZK `Shape::MapMessage` claims.
 */
export function saltOnceMark(rowSalt: Uint8Array, context: Uint8Array): Uint8Array {
  if (rowSalt.length !== 32 || context.length !== 32) throw new Error('ONCE_SALT_MARK: 32-byte salt and context required')
  const block = new Uint8Array(64)
  block.set(rowSalt, 0)
  block.set(context, 32)
  return blake3Keyed(TAG_KEY, block)
}

/**
 * What a domain keeps of a row it took once. `taker`: where the state of whoever takes it lies in this domain, so nobody uses up a row that another may use too.
 * It goes by the row's place and not by what stands there: a private state is written anew under each new key of its group.
 */
export const onceMark = (taker: Path | string | Uint8Array, { log, domain, map, key }: OnceRow): Uint8Array =>
  hashPair(ONCE, blake3Sync(encodeKernelCbor([taker, [log, domain], map])), placeOf(key))

/** A request that counts once is such a row of its own domain, and `person` takes it: the account at the entry's date, or the key's id, as the authority names it. */
export const requestMark = (person: string | Uint8Array, { log, domain }: Pick<EntryHead, 'log' | 'domain'>, { id, ends }: { readonly id: string; readonly ends: number | null }): Uint8Array =>
  onceMark(person, { log, domain, map: ['request', ends], key: id })

/** The id of an effect: which command of which entry it comes from (`do/n`), and the slot its program names it by. */
export const effectId = (entry: Uint8Array, command: number, slot: string): Uint8Array => hashPair(EFFECT, entry, blake3Sync(encodeKernelCbor([command, slot])))

/** What lists, votes and stores name: a private entry's copy, so its every byte. In a public domain that is the id itself. */
export function entryCopy(id: Uint8Array, sealing: EntrySealing | null): Uint8Array {
  return sealing === null ? id : copyBySealing(id, sealingDigest(sealing))
}

/** What stands for a sealing where the entry is shown opened. */
export const sealingDigest = ({ group, epoch, nonce, ciphertext }: EntrySealing): Uint8Array =>
  blake3Sync(encodeKernelCbor([group, epoch, nonce, blake3Sync(ciphertext)]))

/** The same for somebody who gets only the sealing's digest. */
export const copyBySealing = (id: Uint8Array, sealing: Uint8Array): Uint8Array => hashPair(SENT, id, sealing)

/** The parts at `indexes`, each as somebody is shown it who doesn't get the others. */
export function showParts(seed: Uint8Array, parts: readonly EntryPart[], indexes: readonly number[]): ShownPart[] {
  assertNames(parts)
  const { levels, places } = partsTree(seed, parts)
  return indexes.map(index => {
    const place = places[index]
    if (place === undefined) throw new EntryError('ENTRY_PARTS', `no part ${index}`)
    return { part: parts[index]!, salt: entrySalt(seed, index), place, way: levels.slice(0, -1).map((level, up) => level[place >> up ^ 1]!) }
  })
}

/** One of them. */
export const showPart = (seed: Uint8Array, parts: readonly EntryPart[], index: number): ShownPart => showParts(seed, parts, [index])[0]!

/** The root a shown part leads to, or null if it isn't one, or not the one called `name`. */
export function shownPartRoot(shown: ShownPart, name: string): Uint8Array | null {
  const { part, salt, place, way } = shown
  if (part[0] !== name || !isDigest(salt) || way.length < 2 || way.length > MAX_WAY || !way.every(isDigest)) return null
  if (!Number.isSafeInteger(place) || place < 0 || place >= 2 ** way.length) return null
  return way.reduce((digest, beside, up) => (place >> up & 1) === 1 ? hashPair(INNER, beside, digest) : hashPair(INNER, digest, beside), partDigest(part, salt))
}

// ── Signing ──

/** The largest power of two below `n` (n ≥ 2). */
function split(n: number): number {
  let k = 1
  while (k * 2 < n) k *= 2
  return k
}

/** The root over copies in their order: of those signed together, and of those a closing takes in. */
export function copiesRoot(copies: readonly Uint8Array[]): Uint8Array {
  if (copies.length === 1) return copies[0]!
  const k = split(copies.length)
  return hashPair(TOGETHER, copiesRoot(copies.slice(0, k)), copiesRoot(copies.slice(k)))
}

/** The way from one of them to that root, from below. */
export function copyPath(copies: readonly Uint8Array[], index: number): Uint8Array[] {
  if (copies.length === 1) return []
  const k = split(copies.length)
  return index < k
    ? [...copyPath(copies.slice(0, k), index), copiesRoot(copies.slice(k))]
    : [...copyPath(copies.slice(k), index - k), copiesRoot(copies.slice(0, k))]
}

/** The root over `count` copies that `path` leads to from `copy`, or null if it doesn't fit. */
export function copiesRootBy(copy: Uint8Array, index: number, count: number, path: readonly Uint8Array[]): Uint8Array | null {
  if (count === 1) return path.length === 0 ? copy : null
  const beside = path.at(-1)
  if (beside === undefined) return null
  const k = split(count), rest = path.slice(0, -1)
  const own = index < k ? copiesRootBy(copy, index, k, rest) : copiesRootBy(copy, index - k, count - k, rest)
  return own === null ? null : index < k ? hashPair(TOGETHER, own, beside) : hashPair(TOGETHER, beside, own)
}

/** What an author signs: `count` entries by the root over their copies. */
export function entriesMessage(count: number, root: Uint8Array): Uint8Array {
  const out = new Uint8Array(ENTRIES.length + 4 + DIGEST)
  out.set(ENTRIES)
  new DataView(out.buffer).setUint32(ENTRIES.length, count, true)
  out.set(root, ENTRIES.length + 4)
  return out
}

/** What somebody signs who signs along: the id alone, so a new sealing doesn't need them again. */
export function alongMessage(id: Uint8Array): Uint8Array {
  const out = new Uint8Array(ALONG.length + DIGEST)
  out.set(ALONG)
  out.set(id, ALONG.length)
  return out
}

/** One author's entries under one signature, each with a seal that holds alone. */
export function sealEntries(copies: readonly Uint8Array[], signingSeed: Uint8Array): EntrySeal[] {
  const count = copies.length
  if (count === 0) return []
  if (count > MAX_ENTRIES_TOGETHER) throw new EntryError('ENTRY_TOGETHER', `at most ${MAX_ENTRIES_TOGETHER} entries are signed together`)
  const signatures = [signMLDSA65Sync(signingSeed, entriesMessage(count, copiesRoot(copies)))]
  return copies.map((_, index) => count === 1 ? { signatures } : { signatures, together: { count, index, path: copyPath(copies, index) } })
}

/** One ML-DSA-65 signature to check. */
export interface SignatureCheck { readonly publicKey: Uint8Array; readonly message: Uint8Array; readonly signature: Uint8Array }

/**
 * The signatures that make `seal` hold for an entry: the author's over its copy, and one over its id by each of `along`, in that order. Null: none could.
 * `along` null: whoever asks can't read who signs along, and checks the author's alone.
 */
export function sealChecks(seal: EntrySeal, entry: { readonly id: Uint8Array; readonly copy: Uint8Array }, authorKey: Uint8Array, along: readonly Uint8Array[] | null = []): SignatureCheck[] | null {
  if (along !== null && seal.signatures.length !== 1 + along.length) return null
  const { count, index, path } = seal.together ?? { count: 1, index: 0, path: [] }
  const root = copiesRootBy(entry.copy, index, count, path)
  return root === null ? null : [authorKey, ...along ?? []].map((publicKey, i) => ({ publicKey, message: i === 0 ? entriesMessage(count, root) : alongMessage(entry.id), signature: seal.signatures[i]! }))
}

export const signatureHolds = ({ publicKey, message, signature }: SignatureCheck): boolean => verifyMLDSA65Sync(publicKey, message, signature)
export const sealHolds = (...seal: Parameters<typeof sealChecks>): boolean => sealChecks(...seal)?.every(signatureHolds) ?? false

// ── Bytes ──

const bad = (why: string) => new EntryError('ENTRY_BYTES', why)

/** A seal as it stands in an entry's bytes. */
export function sealValues(seal: EntrySeal): unknown[] {
  return seal.together === undefined ? [seal.signatures] : [seal.signatures, seal.together.count, seal.together.index, seal.together.path]
}

function sealOf(value: unknown): EntrySeal {
  if (!Array.isArray(value) || (value.length !== 1 && value.length !== 4)) throw bad('a seal has its signatures, and its place among entries signed together')
  const [signatures, count, index, path] = value as unknown[]
  if (!Array.isArray(signatures) || signatures.length === 0 || !signatures.every(s => s instanceof Uint8Array && s.length === SIGNATURE)) throw bad('a signature has the wrong length')
  if (value.length === 1) return { signatures: signatures as Uint8Array[] }
  if (!Number.isSafeInteger(count) || (count as number) < 2 || (count as number) > MAX_ENTRIES_TOGETHER || !Number.isSafeInteger(index) || (index as number) < 0 || (index as number) >= (count as number) ||
      !Array.isArray(path) || path.length > MAX_WAY || !path.every(isDigest)) throw bad('no place among entries signed together')
  return { signatures: signatures as Uint8Array[], together: { count: count as number, index: index as number, path: path } }
}

function headOf(value: unknown): EntryHead {
  if (!Array.isArray(value)) throw bad('an entry starts with its head')
  if (value[0] !== ENTRY_FORMAT) throw new EntryError('ENTRY_FORMAT_UNKNOWN', `this version reads format ${ENTRY_FORMAT}, the entry has ${String(value[0])}`)
  if (value.length !== 5) throw bad('a head has five values')
  const [, log, domain, by, at] = value as [unknown, Uint8Array, string, Uint8Array, number | null]
  const head = { log, domain, by, at }
  headValues(head)
  return head
}

/** The head of an entry of which only that and single parts are shown. Throws where it is none. */
export const readHead = headOf

/** Head and seal of an entry that is shown in parts. Throws where they are none. */
export const readHeadAndSeal = (head: unknown, seal: unknown): { readonly head: EntryHead; readonly seal: EntrySeal } => ({ head: headOf(head), seal: sealOf(seal) })

/** An entry in clear: what a public domain holds, and what a private one holds sealed. */
export interface Entry {
  readonly head: EntryHead
  readonly seed: Uint8Array
  readonly parts: readonly EntryPart[]
  readonly seal: EntrySeal
}

/** An entry whose signature may have been left out, since a later one of its author's stands for it (`null`). */
export type MaybeSealed<T extends { readonly seal: EntrySeal }> = Omit<T, 'seal'> & { readonly seal: EntrySeal | null }

function entryValue(entry: Omit<Entry, 'seal'>, seal: EntrySeal | null): unknown[] {
  assertOpen(entry.seed, entry.parts)
  return [headValues(entry.head), entry.seed, entry.parts, seal === null ? null : sealValues(seal)]
}

export function encodeEntry(entry: MaybeSealed<Entry>): Uint8Array { return encodeKernelCbor(entryValue(entry, entry.seal)) }

/** Only canonical bytes are read, so an entry has one encoding. */
export function decodeEntry(bytes: Uint8Array): Entry {
  const value = decodeKernelCbor(bytes)
  return { ...entryOf(value), seal: sealOf((value as unknown[])[3]) }
}

/** A whole entry as another one's part `entry`: one taken over from another log of the family, or a hidden author's own. */
export const entryPart = (entry: Entry): EntryPart => ['entry', ...entryValue(entry, entry.seal)]
export function entryFromPart(part: EntryPart): Entry {
  const value = part.slice(1)
  return { ...entryOf(value), seal: sealOf(value[3]) }
}

function entryOf(value: unknown): Omit<Entry, 'seal'> {
  if (!Array.isArray(value)) throw bad('an entry is a list')
  const head = headOf(value[0])
  if (value.length !== 4) throw bad('an entry has head, seed, parts and seal')
  const [, seed, parts] = value as unknown[]
  if (!Array.isArray(parts) || !parts.every(Array.isArray)) throw bad('parts are lists')
  assertOpen(seed as Uint8Array, parts as unknown as EntryPart[])
  return { head, seed: seed as Uint8Array, parts: parts as unknown as EntryPart[] }
}

/** An entry as everybody gets it who stores or carries it and can't read it: a private domain's. */
export interface SentEntry {
  readonly head: EntryHead
  readonly root: Uint8Array
  /** The part `content`, in clear so the service can hold what it names. Always the entry's first. */
  readonly content: ShownPart | null
  readonly sealing: EntrySealing
  readonly seal: EntrySeal
}

/** Whose signatures a word for another log's root shows (`["shown/n", of, root, word, …]`, docs/SHOWN.md): the authors of its votes and of what made its steps. What is no word names nobody. */
export function signersOfWord(word: unknown): Uint8Array[] {
  const list = (v: unknown): readonly unknown[] => (Array.isArray(v) ? v : []), items = list(word)
  // Sibling-domain compact word: `['votes', ...voteEntries]`
  if (items[0] === 'votes') {
    return items.slice(1).flatMap(entry => { const by = list(list(entry)[0])[3]; return isDigest(by) ? [by] : [] })
  }
  const [, steps, votes] = items
  const shown = [...list(steps).flatMap(step => { const [ask, words] = list(step); return [ask, ...list(words)] }), ...list(votes).slice(1)]
  return shown.flatMap(entry => { const by = list(list(entry)[0])[3]; return isDigest(by) ? [by] : [] })
}
/** Who signed something inside an entry besides whoever seals it: whom it names in `with` and `signers`, whose word it shows, and those of an entry it takes over or that a hidden author signed. */
const signersInside = (parts: readonly EntryPart[]): Uint8Array[] => parts.flatMap(part => {
  if (part[0].startsWith('shown/')) return signersOfWord(part[3])
  if (part[0] === 'with' || part[0] === 'signers') return Array.isArray(part[1]) ? (part[1] as unknown[]).filter(isDigest) : []
  if (part[0] !== 'entry') return []
  const by = Array.isArray(part[1]) ? (part[1] as unknown[])[3] : null, inner = part[3]
  return [...isDigest(by) ? [by] : [], ...Array.isArray(inner) && inner.every(Array.isArray) ? signersInside(inner as unknown as EntryPart[]) : []]
})

/**
 * What gets sealed: the seed, all parts but `content`, and the whole key of everybody who signed inside. Those can't go beside it as elsewhere: the
 * service would learn who they are. And it could not tell that one is missing, so voters who can't read the domain would order an entry that all others
 * wait for in vain. Hence each is here, always.
 */
export function entryContents(seed: Uint8Array, parts: readonly EntryPart[], keyOf: KeyOf = () => null): Uint8Array {
  assertNames(parts)
  const inside = new Set(signersInside(parts).map(bytesToHex)), keys = wholeKeys(inside, keyOf).sort((a, b) => compareBytes(a[1], b[1]))
  if (keys.length !== inside.size) throw new EntryError('ENTRY_KEY', `the key of ${[...inside].find(id => keyOf(id) === null)} isn't here, who signed in this entry`)
  return encodeKernelCbor([seed, parts[0]?.[0] === 'content' ? parts.slice(1) : parts, keys])
}

/** What was sealed in `sent`, or null if it doesn't give the root in clear: then this copy is none, for every member alike. */
export function readContents(sent: Pick<SentEntry, 'root' | 'content'>, contents: Uint8Array): { readonly seed: Uint8Array; readonly parts: readonly EntryPart[]; readonly keys: readonly WholeKey[] } | null {
  try {
    const value = decodeKernelCbor(contents)
    if (!Array.isArray(value) || value.length !== 3) return null
    const [seed, sealed, keys] = value as [Uint8Array, EntryPart[], WholeKey[]]
    if (!Array.isArray(keys) || !Array.isArray(sealed) || !sealed.every(Array.isArray) || sealed.some(([name]) => name === 'content')) return null
    const parts = sent.content === null ? sealed : [sent.content.part, ...sealed], inside = new Set(signersInside(parts).map(bytesToHex))
    // The keys of all who signed in it, each once, and nothing else
    if (keys.length !== inside.size || keys.some((key, i) => { const id = idOfKey(key); return id === null || !inside.has(id) || (i > 0 && compareBytes(keys[i - 1]![1], key[1]) >= 0) })) return null
    return compareBytes(entryRoot(seed, parts), sent.root) === 0 ? { seed, parts, keys } : null
  } catch { return null }
}

/** A sealing as it is written down. */
export const sealingValues = ({ group, epoch, nonce, ciphertext }: EntrySealing): readonly unknown[] => [group, epoch, nonce, ciphertext]
export function readSealing(value: unknown): EntrySealing | null {
  if (!Array.isArray(value) || value.length !== 4) return null
  const [group, epoch, nonce, ciphertext] = value as unknown[]
  if (!isDigest(group) || !isDigest(epoch) || !(nonce instanceof Uint8Array) || nonce.length !== 24 || !(ciphertext instanceof Uint8Array)) return null
  return { group, epoch, nonce, ciphertext }
}

function sentValue(sent: Omit<SentEntry, 'seal'>, seal: EntrySeal | null): unknown[] {
  const open = sent.content
  return [headValues(sent.head), sent.root, open === null ? null : [open.part, open.salt, open.place, open.way], sealingValues(sent.sealing), seal === null ? null : sealValues(seal)]
}

export function encodeSentEntry(sent: MaybeSealed<SentEntry>): Uint8Array { return encodeKernelCbor(sentValue(sent, sent.seal)) }

export function decodeSentEntry(bytes: Uint8Array): SentEntry {
  const value = decodeKernelCbor(bytes)
  return { ...sentOf(value), seal: sealOf((value as unknown[])[4]) }
}

function sentOf(value: unknown): Omit<SentEntry, 'seal'> {
  if (!Array.isArray(value)) throw bad('an entry is a list')
  const head = headOf(value[0])
  if (value.length !== 5) throw bad('a sealed entry has head, root, content, sealing and seal')
  const [, root, open, sealing] = value as unknown[]
  if (!isDigest(root)) throw bad('a root has 32 bytes')
  let content: ShownPart | null = null
  if (open !== null) {
    if (!Array.isArray(open) || open.length !== 4 || !Array.isArray(open[0]) || !Array.isArray(open[3])) throw bad('an open part has its salt, place and way')
    content = { part: open[0] as unknown as EntryPart, salt: open[1] as Uint8Array, place: open[2] as number, way: open[3] as Uint8Array[] }
    const leadsTo = shownPartRoot(content, 'content')
    if (leadsTo === null || compareBytes(leadsTo, root) !== 0) throw bad('the open part is not in this entry')
  }
  const sealed = readSealing(sealing)
  if (sealed === null) throw bad('a sealing has group, epoch, nonce and ciphertext')
  return { head, root, content, sealing: sealed }
}

type AnyEntry = MaybeSealed<Entry> | MaybeSealed<SentEntry>
/** What was read last, by its bytes: on its way into a log an entry is asked for its author, its time, its content and its signers, each in another place. At most twice so many, and none longer than its bytes are held. */
const ENTRIES_READ = 512
let entriesRead = new WeakMap<Uint8Array, AnyEntry>(), readBefore = entriesRead, readNow = 0

/** An entry as it lies in a store or came from somebody: open, or sealed (`'sealing' in entry`), and maybe without its signature. The bytes of an entry are never written to. */
export function decodeAnyEntry(bytes: Uint8Array): AnyEntry {
  const known = entriesRead.get(bytes)
  if (known !== undefined) return known
  const entry = readBefore.get(bytes) ?? readAnyEntry(bytes)
  if (++readNow > ENTRIES_READ) { readBefore = entriesRead; entriesRead = new WeakMap(); readNow = 1 }
  entriesRead.set(bytes, entry)
  return entry
}

function readAnyEntry(bytes: Uint8Array): AnyEntry {
  const value = decodeKernelCbor(bytes), open = !Array.isArray(value) || value.length !== 5, entry = open ? entryOf(value) : sentOf(value), seal = (value as unknown[]).at(-1)
  return { ...entry, seal: seal === null ? null : sealOf(seal) }
}

/** The bytes of an entry without its signature, for whoever gets a later one beside it that names it (`after`). */
export function withoutSeal(bytes: Uint8Array, seal = decodeAnyEntry(bytes).seal): Uint8Array {
  if (seal === null) return bytes
  // It is the last there is in them
  const out = bytes.slice(0, bytes.length - sealLength(seal) + 1)
  out[out.length - 1] = 0xf6
  return out
}

/** How many bytes a seal takes: nothing is encoded for it. */
function sealLength({ signatures, together }: EntrySeal): number {
  const number = (n: number): number => n < 24 ? 1 : n < 256 ? 2 : 3
  return 1 + number(signatures.length) + signatures.length * (3 + SIGNATURE) +
    (together === undefined ? 0 : number(together.count) + number(together.index) + number(together.path.length) + together.path.length * (2 + 32))
}

// ── One signature for many of one author's entries ──

/**
 * The entries their author stands for, by id: one whose own signature is right (`signed`), and each
 * that such a one names by `after`, directly or through others of the same author in the same domain.
 * An id covers all its entry says, so whoever signs the later one stands for the earlier. The later
 * one needn't count itself, and the answer doesn't depend on the order they came in. Any other entry
 * is missing, not wrong. Signatures of those who sign along are checked for each entry.
 */
export function stoodFor(entries: readonly { readonly id: Uint8Array; readonly head: EntryHead; readonly parts: readonly EntryPart[]; readonly signed: boolean }[]): ReadonlySet<string> {
  const known = new Map(entries.map(entry => [bytesToHex(entry.id), entry])), out = new Set<string>()
  for (const { signed, id, head } of entries) {
    let at: string | null = signed ? bytesToHex(id) : null
    while (at !== null && !out.has(at)) {
      const entry = known.get(at)
      if (entry === undefined || entry.head.domain !== head.domain || compareBytes(entry.head.by, head.by) !== 0 || compareBytes(entry.head.log, head.log) !== 0) break
      out.add(at)
      const after = entry.parts.find(([name]) => name === 'after')?.[1]
      at = isDigest(after) ? bytesToHex(after) : null
    }
  }
  return out
}
