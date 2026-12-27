import { bytesToHex, compareBytes, equalBytes, hexToBytes, principalIdSync, type PrincipalId, type StepName } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor } from './cbor-helper.js'
import { signMLDSA65Sync } from '@chronolog/crypto'
import { headValues, onceRefusal, readHead, shownPartRoot, showParts, alongMessage, approvalOf, entryCopy, EntryError, entryFromPart, entryId, entryPart, entryRoot, isDigest, readRequest, sealEntries, type Entry, type EntryHead, type EntryPart, type EntryRequest, commandId, commandsBase } from './entry.js'
import { readVoteRoot, voteParts, type RootAt, type VoteOut } from './vote.js'
import { readShown, shownFits, shownPart, type ShownRows } from './shown.js'

/** One command of an entry (`do/n`). */
export interface EntryCommand {
  readonly topic: string
  readonly command: string
  readonly input: unknown
  /** The most fuel its author gives it. */
  readonly fuel?: number
}
/** What an entry states to the authority (`say/n`), or shows beside what it asks for (`note/n`). */
export interface EntryStatement { readonly relation: string; readonly value: unknown }
/** The author relied on `topic`'s last accepted write being `entry`; `null`: on there being none yet. */
export interface EntryExpectation { readonly topic: string; readonly entry: string | null }

/** A vote for one root and nothing else, as somebody can approve it. `after`: the vote of the same key before it, null for its first. */
export interface RootVote { readonly after: Uint8Array | null; readonly under: StepName; readonly root: Omit<RootAt, 'picture'> & { readonly root: Uint8Array }; readonly out?: VoteOut }

/** An entry as a log holds it once it is open, with what its parts say. */
export interface LogEntry {
  /** Hex: the entry, and these bytes of it. */
  readonly id: string
  readonly copy: string
  readonly head: EntryHead
  /** `head.by` in hex. */
  readonly by: PrincipalId
  /** What hides its parts from whoever isn't shown them. */
  readonly seed: Uint8Array
  readonly parts: readonly EntryPart[]
  /** Null only where its value is wrong. */
  readonly request: EntryRequest | null
  readonly commands: readonly EntryCommand[]
  readonly says: readonly EntryStatement[]
  readonly notes: readonly EntryStatement[]
  readonly expects: readonly EntryExpectation[]
  /** What its programs may read beside what its commands name: hex ids, ascending. */
  readonly content: readonly string[]
  /** What it shows of other logs (docs/SHOWN.md), not checked yet. */
  readonly shown: readonly ShownRows[]
  /**
   * The author was asked about exactly these commands or statements, by an app that doesn't leave it to a page (part `approved`). It holds for this
   * log alone: one that takes the entry over asks for itself.
   */
  readonly approved: boolean
  /** The origin of the page that asked for it, as the browser told the window that signed (part `approved`). Null: none is named. */
  readonly askedFrom: string | null
  /** Those who sign along, ascending. */
  readonly along: readonly Uint8Array[]
  /** Whose signatures its programs check beside its author's, by the ids of their keys, ascending. The log looks at none of them, and has all their keys before it takes the entry. */
  readonly signers: readonly Uint8Array[]
  /** The family's root log, in hex, if its other logs may take the entry over. */
  readonly family: string | null
  /** An entry of another log of the family that this one takes over. Its own seal is the session's to check. */
  readonly takes: { readonly entry: LogEntry; readonly signed: Entry } | null
  /** Where it is a vote for one root and nothing else. */
  readonly vote: RootVote | null
  /** What its author's clock said when its programs ran, where that isn't its date: earlier. No rule goes by it. */
  readonly clock: number | null
  /** Seal bytes of an entry whose signature is its payload's own (`BatchEntry`, C4). Null for ordinary entries. */
  readonly ownSeal: Uint8Array | null
  /** The first part whose value isn't of the kind its name asks for. The entry has its place, and is refused as a whole. */
  readonly wrong: string | null
}

export const MAX_ENTRY_CONTENT = 256
export const MAX_ENTRY_EXPECTATIONS = 64
export const MAX_ENTRY_SIGNERS = 512

class WrongValue extends Error {}
const must = (holds: boolean): void => { if (!holds) throw new WrongValue() }
/** An origin as browsers write it: scheme, host, and a port that isn't the scheme's own. */
export const isOrigin = (value: unknown): value is string => typeof value === 'string' && value.length <= 255 && /^https?:\/\/[a-z0-9.-]+(?::[1-9][0-9]{0,4})?$/u.test(value)
const isName = (value: unknown): value is string => typeof value === 'string' && value.length > 0
const only = (part: EntryPart, count: number) => { must(part.length === count + 1); return part.slice(1) }

function commandOf(part: EntryPart): EntryCommand {
  must(part.length === 4 || part.length === 5)
  const [, topic, command, input, fuel] = part as readonly unknown[]
  must(isName(topic) && isName(command) && (part.length === 4 || (Number.isSafeInteger(fuel) && (fuel as number) > 0)))
  return { topic: topic as string, command: command as string, input, ...(part.length === 5 ? { fuel: fuel as number } : {}) }
}
function statementOf(part: EntryPart): EntryStatement {
  const [relation, value] = only(part, 2)
  must(isName(relation))
  return { relation: relation as string, value }
}
/** Ascending, each once: a list with one form only. */
function digestsOf(part: EntryPart, most: number): Uint8Array[] {
  const [ids] = only(part, 1)
  must(Array.isArray(ids) && ids.length > 0 && ids.length <= most && ids.every(isDigest) && ids.every((id, i) => i === 0 || compareBytes(ids[i - 1] as Uint8Array, id) < 0))
  return ids as Uint8Array[]
}
function expectationsOf(part: EntryPart): EntryExpectation[] {
  const [list] = only(part, 1)
  must(Array.isArray(list) && list.length > 0 && list.length <= MAX_ENTRY_EXPECTATIONS)
  const topics = new Set<string>()
  return (list as unknown[]).map(item => {
    must(Array.isArray(item) && item.length === 2)
    const [topic, entry] = item as unknown[]
    must(isName(topic) && !topics.has(topic) && (entry === null || isDigest(entry)))
    topics.add(topic as string)
    return { topic: topic as string, entry: entry === null ? null : bytesToHex(entry as Uint8Array) }
  })
}
function takenOf(part: EntryPart, parts: readonly EntryPart[]): NonNullable<LogEntry['takes']> {
  // Its commands come from the other entry alone, and so does what they rest on
  must(parts.every(([name]) => ['request', 'after', 'entry', 'with'].includes(name)))
  let signed: Entry
  try { signed = entryFromPart(part) } catch (err) { if (err instanceof EntryError) throw new WrongValue(); throw err }
  must(!signed.parts.some(([name]) => name === 'entry'))
  const entry = readEntry(signed)
  must(entry.wrong === null && entry.family !== null && entry.commands.length > 0 && entry.says.length === 0)
  return { entry, signed }
}

const ROOT_VOTE: ReadonlySet<string> = new Set(['request', 'after', 'under', 'root', 'out', 'approved', 'with'])
function rootVoteOf(parts: readonly EntryPart[]): RootVote | null {
  const said = parts.every(([name]) => ROOT_VOTE.has(name)) ? readVoteRoot(parts) : null, after = parts.find(([name]) => name === 'after')?.[1]
  return said === null || said.root.picture !== undefined || after === undefined ? null : { after: after as Uint8Array | null, ...said }
}

/**
 * What the parts of an entry say. Its names were checked when it was decoded. An entry with a wrong
 * value says nothing but that. `known`: its id and that of the copy it was opened from, by default its own for one in clear.
 */
export function readEntry(entry: Pick<Entry, 'head' | 'seed' | 'parts'>, known?: { readonly id: Uint8Array; readonly copy: Uint8Array }): LogEntry {
  const { head, parts } = entry, id = known?.id ?? entryId(head, entryRoot(entry.seed, parts))
  const commands: EntryCommand[] = [], says: EntryStatement[] = [], notes: EntryStatement[] = []
  const base = { id: bytesToHex(id), copy: bytesToHex(known?.copy ?? entryCopy(id, null)), head, by: bytesToHex(head.by) as PrincipalId, seed: entry.seed, parts, request: readRequest(parts) }
  const nothing = { commands: [], says: [], notes: [], expects: [], content: [], shown: [], approved: false, askedFrom: null, along: [], signers: [], family: null, takes: null, vote: null, clock: null, ownSeal: null }
  let expects: EntryExpectation[] = [], content: string[] = [], approved = false, askedFrom: string | null = null, along: Uint8Array[] = [], signers: Uint8Array[] = [], family: string | null = null, takes: LogEntry['takes'] = null, clock: number | null = null, ownSeal: Uint8Array | null = null
  const shown: ShownRows[] = []
  if (base.request === null) return { ...base, ...nothing, wrong: 'request' }
  if (!shownFits(parts)) return { ...base, ...nothing, wrong: 'shown' }
  for (const part of parts) {
    const [name] = part, kind = name.slice(0, name.indexOf('/') >>> 0)
    try {
      if (kind === 'do') commands.push(commandOf(part))
      else if (kind === 'say') says.push(statementOf(part))
      else if (kind === 'note') notes.push(statementOf(part))
      else if (kind === 'shown') { const rows = readShown(part); must(rows !== null); shown.push(rows!) }
      else if (name === 'expects') expects = expectationsOf(part)
      else if (name === 'content') content = digestsOf(part, MAX_ENTRY_CONTENT).map(bytesToHex)
      else if (name === 'approved') {
        const [, named, from] = part, asked = approvalOf(entry.seed, parts)
        must(part.length === 2 || (part.length === 3 && isOrigin(from)))
        must(Array.isArray(named) && asked.length > 0 && named.length === asked.length && asked.every((digest, i) => isDigest(named[i]) && equalBytes(digest, named[i])))
        approved = true
        if (part.length === 3) askedFrom = from as string
      }
      else if (name === 'with') along = digestsOf(part, MAX_ENTRY_CONTENT)
      else if (name === 'signers') signers = digestsOf(part, MAX_ENTRY_SIGNERS)
      else if (name === 'family') { const [root] = only(part, 1); must(isDigest(root)); family = bytesToHex(root as Uint8Array) }
      else if (name === 'clock') { const [ms] = only(part, 1); must(Number.isSafeInteger(ms) && (ms as number) >= 0 && head.at !== null && (ms as number) < head.at); clock = ms as number }
      else if (name === 'after') { const [before] = only(part, 1); must(before === null || isDigest(before)) }
      else if (name === 'entry') takes = takenOf(part, parts)
      else if (name === 'seal') { const [bytes] = only(part, 1); must(bytes instanceof Uint8Array && bytes.length > 0); ownSeal = bytes as Uint8Array }
    } catch (err) {
      if (!(err instanceof WrongValue)) throw err
      return { ...base, ...nothing, wrong: name }
    }
  }
  return { ...base, commands, says, notes, expects, content, shown, approved, askedFrom, along, signers, family, takes, vote: rootVoteOf(parts), clock, ownSeal, wrong: null }
}

/**
 * What stays to be read of an entry that counted once and was withdrawn: its head and its request, and with them the note by which a
 * guest signed in (`signedIn`), since that says who the person is.
 */
export function showRequest({ head, seed, parts }: Pick<Entry, 'head' | 'seed' | 'parts'>, signedIn: string): Uint8Array {
  const at = parts.flatMap(([name, relation], i) => (name === 'request' || (name.startsWith('note/') && relation === signedIn) ? [i] : []))
  return encodeKernelCbor([headValues(head), showParts(seed, parts, at).map(({ part, salt, place, way }) => [part, salt, place, way])])
}

/** The entry `id` as far as `shown` shows it: whose request it was, and until when it counts. Null where that isn't of this entry, or it counts no request once. */
export function readShownRequest(id: Uint8Array, shown: Uint8Array): LogEntry | null {
  try {
    const value = decodeKernelCbor(shown)
    if (!Array.isArray(value) || value.length !== 2 || !Array.isArray(value[1]) || value[1].length < 1 || value[1].length > 2) return null
    const head = readHead(value[0]), parts = (value[1] as unknown[]).map(item => {
      const [part, salt, place, way] = item as [EntryPart, Uint8Array, number, Uint8Array[]], root = shownPartRoot({ part, salt, place, way }, part[0])
      return root !== null && equalBytes(entryId(head, root), id) ? part : null
    })
    const [first, note] = parts, request = first == null || head.at === null ? null : readRequest([first])
    if (first == null || first[0] !== 'request' || request?.ends === undefined || onceRefusal(request, head.at!) !== null) return null
    if (note === null || (note !== undefined && !note[0].startsWith('note/'))) return null
    const hex = bytesToHex(id)
    return {
      id: hex, copy: hex, head, by: bytesToHex(head.by) as PrincipalId, seed: new Uint8Array(), parts: [first, ...note === undefined ? [] : [note]], request, notes: note === undefined ? [] : [statementOf(note)],
      commands: [], says: [], expects: [], content: [], shown: [], approved: false, askedFrom: null, along: [], signers: [], family: null, takes: null, vote: null, clock: null, ownSeal: null, wrong: null,
    }
  } catch { return null }
}

/** What an author wants an entry to say. */
export interface EntryDraft {
  /** Without one it gets a random id. */
  readonly request?: EntryRequest
  readonly commands?: readonly EntryCommand[]
  readonly says?: readonly EntryStatement[]
  readonly notes?: readonly EntryStatement[]
  readonly expects?: readonly EntryExpectation[]
  readonly shown?: readonly ShownRows[]
  /** Hex ids, in any order. */
  readonly content?: Iterable<string>
  /** Its author was shown its commands or statements and agreed to them. Never set for what a page alone asked for. `from`: the origin of the page that asked. */
  readonly approved?: boolean | { readonly from: string }
  readonly along?: readonly Uint8Array[]
  /** In any order. */
  readonly signers?: readonly Uint8Array[]
  readonly family?: string | null
  readonly clock?: number | null
  /** Seal bytes of an entry whose signature is its payload's own (`BatchEntry`, C4). */
  readonly ownSeal?: Uint8Array | null
  /** The id of the author's entry before this one. */
  readonly after?: Uint8Array | null
  readonly takes?: Entry
  /** It says nothing else. */
  readonly vote?: RootVote
}

/** What `entry` says, for one that says it again. */
export function draftOf(entry: LogEntry): EntryDraft {
  const { request, commands, says, notes, expects, content, shown, approved, askedFrom, along, signers, family, takes, vote, clock, ownSeal } = entry
  return { request: request!, commands, says, notes, expects, content, shown, approved: askedFrom === null ? approved : { from: askedFrom }, along, signers, family, clock, ...(ownSeal === null ? {} : { ownSeal }), ...(takes === null ? {} : { takes: takes.signed }), ...(vote === null ? {} : { vote }) }
}

const random = (): Uint8Array => globalThis.crypto.getRandomValues(new Uint8Array(32))

/** What an entry asks for, as if whoever asked had written it here: one that takes another over reads as that one, at its own place. */
export function writingOf(entry: LogEntry): LogEntry {
  const taken = entry.takes?.entry
  return taken === undefined ? entry : { ...taken, head: { ...taken.head, log: entry.head.log, at: entry.head.at }, family: null }
}

const BASES = new WeakMap<LogEntry, Uint8Array>()

/**
 * `tx.opId` of an entry's command, or of the one it sent on at the further places. An entry that was taken over has those of the
 * log it was written in. The fuel its author gives is no part of it: a write that ran out may come again with more.
 */
export function commandIdOf(entry: LogEntry, ...place: readonly number[]): string {
  const written = entry.takes?.entry ?? entry
  let base = BASES.get(written)
  if (base === undefined) {
    BASES.set(written, base = commandsBase(written.head, written.request!, written.commands.map(c => [c.topic, c.command, c.input])))
  }
  return commandId(base, place)
}

/** The parts that say it, in an entry with this seed. */
export function draftParts(draft: EntryDraft, seed: Uint8Array): EntryPart[] {
  const { request = { id: bytesToHex(random()) } } = draft, content = [...new Set(draft.content ?? [])].sort()
  if (draft.vote !== undefined) {
    const { request: _, approved: __, along: ___, vote, ...more } = draft
    if (Object.values(more).some(v => v !== null && v !== undefined && !(Array.isArray(v) && v.length === 0))) throw new Error('VOTE_ALONE: a vote for a root says nothing else')
  }
  const parts: EntryPart[] = [
    ...(content.length > 0 ? [['content', content.map(hexToBytes)] as const] : []),
    'ends' in request ? ['request', request.id, request.ends] : ['request', request.id],
    ...(draft.commands ?? []).map((c, i) => [`do/${i}`, c.topic, c.command, c.input, ...(c.fuel === undefined ? [] : [c.fuel])] as const),
    ...(draft.says ?? []).map((s, i) => [`say/${i}`, s.relation, s.value] as const),
    ...(draft.notes ?? []).map((s, i) => [`note/${i}`, s.relation, s.value] as const),
    ...(draft.shown ?? []).map((s, i) => shownPart(i, s)),
    ...((draft.expects?.length ?? 0) > 0 ? [['expects', draft.expects!.map(e => [e.topic, e.entry === null ? null : hexToBytes(e.entry)])] as const] : []),
    ...((draft.along?.length ?? 0) > 0 ? [['with', [...draft.along!].sort(compareBytes)] as const] : []),
    ...((draft.signers?.length ?? 0) > 0 ? [['signers', [...draft.signers!].sort(compareBytes)] as const] : []),
    ...(draft.takes !== undefined ? [entryPart(draft.takes)] : []),
    ...(typeof draft.family === 'string' ? [['family', hexToBytes(draft.family)] as const] : []),
    ...(draft.after !== undefined ? [['after', draft.after] as const] : []),
    ...(draft.vote !== undefined ? [['after', draft.vote.after] as const, ...voteParts({ under: draft.vote.under, root: draft.vote.root, ...(draft.vote.out === undefined ? {} : { out: draft.vote.out }) })] : []),
    ...(draft.clock != null ? [['clock', draft.clock] as const] : []),
    ...(draft.ownSeal != null ? [['seal', draft.ownSeal] as const] : []),
  ]
  // What the entry of another log asks for was agreed to there, if at all
  const { approved } = draft
  if (approved !== undefined && approved !== false && (draft.commands?.length ?? 0) + (draft.says?.length ?? 0) + (draft.vote === undefined ? 0 : 1) > 0) parts.push(['approved', approvalOf(seed, parts), ...(approved === true ? [] : [approved.from])])
  return parts
}

/** Somebody who signs. */
export interface EntrySigner { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }

/** `drafts` as entries in clear by one author, under one signature. Each of `along` signs every one of them, too. */
export function signDrafts(author: EntrySigner, drafts: readonly (Omit<EntryDraft, 'along'> & Omit<EntryHead, 'by'>)[], along: readonly EntrySigner[] = []): Entry[] {
  const by = principalIdSync(author.publicKey), others = along.map(({ publicKey, signingSeed }) => ({ id: principalIdSync(publicKey), signingSeed })).sort((a, b) => compareBytes(a.id, b.id))
  const open = drafts.map(({ log, domain, at, ...draft }) => { const seed = random(); return { head: { log, domain, by, at }, seed, parts: draftParts({ ...draft, along: others.map(o => o.id) }, seed) } })
  const ids = open.map(e => entryId(e.head, entryRoot(e.seed, e.parts))), seals = sealEntries(ids, author.signingSeed)
  return open.map((e, i) => ({ ...e, seal: { ...seals[i]!, signatures: [...seals[i]!.signatures, ...others.map(o => signMLDSA65Sync(o.signingSeed, alongMessage(ids[i]!)))] } }))
}
