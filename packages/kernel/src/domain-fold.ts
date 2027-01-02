import { SharedMap, SharedSet } from './shared-map.js'
import { namesAbove, SET_REDUCER, type OwnTopic, type TopicIntroducer } from './own-topics.js'
import { guestLeft, spendGuest, type GuestLimits, type Spent } from './allowance.js'
import { askReason } from './log-rules.js'
import type { Ballot, BoundWords, ByPower, GuestStanding, Lacks, LawStands, LogRules, ProgramWords, Standing, WhoMay } from './log-rules.js'
import { TopicState, TopicPage, TopicPageMiss, residentValue } from './topic-state.js'
import { EMPTY_TREE, TopicTree, type BatchCommand, type BatchCommandBound, type BatchCommandDone, type BatchDomainProgram, type TreeState } from './topic-tree.js'
import { topicView } from './topic-view.js'
import { bytesToHex, CanonicalError, equalBytes, hexToBytes, templateOf, type PrincipalId } from '@chronolog/canonical'
import { encodeKernelCbor } from './cbor-helper.js'
import { storable, TextKeysMergedError, wellFormedText } from './recordable-text.js'
import type { FactLabel } from './codec.js'
import { onceRefusal, requestMark, type EntryRequest } from './entry.js'
import { isSelfSource, isZkShownProof, type Given, type ShownRows } from './shown.js'
import { ACK_OUTBOX, ackedRows, APPLY_OUTBOX, outboxOrigin, outboxRows, refusedDelivery, type OutboxEmission, type OutboxRow } from './outbox.js'
import { EntryHistory, partOutcome } from './entry-history.js'
import { markName, OnceMarks, type OnceMark } from './once-marks.js'
import { commandIdOf, writingOf, type EntryExpectation, type LogEntry } from './log-entry.js'
import {
  DEFAULT_COST_SCHEDULE,
  SovereignFuelExhaustedError,
  SovereignFuelMeter,
  ZERO_USAGE,
  type CostSchedule,
  type UsageVector,
} from './fuel.js'

const HEX64 = /^[0-9a-f]{64}$/u

/** What an author's head is kept under: their id. Anything else names no author. */
export const authorHeadKey = (author: string): string | null => (HEX64.test(author) ? author : null)

export interface CommandOutcomeRecord {
  readonly factId: string
  /** Which of its entry's commands it is about (`do/n`). */
  readonly index: number
  readonly topic: string
  readonly status: 'accepted' | 'rejected' | 'fuel_exhausted'
  readonly reason?: string
  /** The topic whose program refused it, where that is another one than `topic`: a program below the one that was called. */
  readonly at?: string
  /** The right that was missing, where that is why (`AUTHORITY_ASK`). */
  readonly lacks?: Lacks
  readonly usage: UsageVector
  readonly totalFuel: number
  /** What the command returned as its `result`, while its topic keeps it. */
  readonly result?: unknown
  /** What a batch program answered. */
  readonly answer?: Uint8Array
  /** What it sent to other topics, where the row asked (`FoldRow.applies`). The engine keeps none of it. */
  readonly applies?: readonly TopicCommands[]
  /** The times to come that it set as deadlines, and the first of all that it went by (`Deadlines`). */
  readonly deadlines?: { readonly set: readonly number[]; readonly first: number }
}

/** A value, or a promise of one: sandboxed programs (QuickJS, WASM, SQLite-CAS) answer asynchronously. */
export type MaybePromise<T> = T | Promise<T>

/** Why a batch program refused what was written to `topic`, and which program below it did. */
const refusedBy = (topic: string, { code, at }: BatchCommandDone): Pick<CommandOutcomeRecord, 'reason' | 'at'> => ({ reason: code, ...(at === undefined || at === topic ? {} : { at }) })

/** One run of a fact's programs. */
interface FactRun {
  /** What it read, by key (`headKey` and the like; a topic by its name), as it was then (`valueIn`). It stands wherever all of it is the same. */
  readonly reads: Map<string, unknown>
  /** The keys its commit writes. */
  writes: readonly string[]
  readonly outcomes: CommandOutcomeRecord[]
  /** What its commit changes: in the ordered engine at its turn, in the view ahead before that. None when it is refused. */
  change?: FactChange
}

/** What a fact changes in its domain: plain data, so whoever keeps it keeps nothing else of the run. A refused one changes something only where a batch program says so (a fee), and what a guest has spent. */
export interface FactChange {
  /** The fact's id and time, and the principal id of its author, whose last write it is from now on. Null: it is no accepted write. */
  readonly head: DomainAuthorHead
  readonly author: string | null
  /** The new state of each topic it changed. */
  readonly states: Map<string, unknown>
  /** What it added to topics of a batch program whose state it did not see. */
  readonly adds?: ReadonlyMap<string, readonly Uint8Array[]>
  /** The topics it wrote: those it changed, and those it kept as they are. */
  readonly written: readonly string[]
  /** The topics that are there from now on, and the programs topics run from now on. */
  readonly topics: ReadonlySet<string>
  readonly bindings: ReadonlyMap<string, string>
  /** What stands beside topics that somebody introduced (`setReducer`). */
  readonly own?: ReadonlyMap<string, OwnTopic>
  readonly results: readonly { readonly topic: string; readonly keep: number; readonly record: WriteResult }[]
  /** The family fact it takes over. */
  readonly importedId: string | null
  /** What it changed of the counts of guests' entries, also as a refused one. Null: the row goes. */
  readonly guests?: ReadonlyMap<string, Uint8Array | null>
  /** What counts once by it, and never again (`markName`). */
  readonly marks: readonly string[]
  /** The deadlines it set, by topic. */
  readonly deadlines?: ReadonlyMap<string, readonly number[]>
  /** Cross-domain / cross-log outbox rows emitted by this fact (`out/<receiver>/<id>`). */
  readonly outbox?: readonly OutboxRow[]
  /** Outbox rows pruned by verified `ackOutbox` (`once` mark shown from receiver). */
  readonly ackOutbox?: readonly { readonly receiver: string; readonly id: string }[]
}

/**
 * What folding a fact came to. An engine that judges it the same and on which everything it read is as
 * it was takes this over and runs no program (`FoldRow.folded`). It keeps the topic states the fact read and
 * wrote alive.
 */
export interface FoldedFact {
  readonly reads: ReadonlyMap<string, unknown>
  readonly outcomes: readonly CommandOutcomeRecord[]
  readonly change?: FactChange
}

/** What a fact says of itself before it runs. */
interface FactPlan {
  /** A program of it is not `parallel`: it runs at its turn only. */
  readonly alone: boolean
  /** What its run starts from: it waits for unfinished facts that claim any of these. */
  readonly needs: readonly string[]
  /** What it will write, as far as it says. */
  readonly claims: readonly string[]
  /** The topics it writes commands to, each with that command of its program (`#keeps`). */
  readonly own: readonly { readonly topic: string; readonly command: string }[]
  /** A command of a batch program: it runs together with its neighbours, whatever they do to each other's topics. */
  readonly batch?: BatchPlan
}
/** A command of an entry that is for a batch program. */
interface BatchAsked { readonly program: BatchDomainProgram; readonly index: number; readonly topic: string; readonly input: unknown }
interface BatchPlan {
  readonly program: BatchDomainProgram
  readonly index: number
  readonly topic: string
  readonly input: Uint8Array
  readonly bound: BatchCommandBound
  /** Why no such command can count, from its bytes alone. */
  readonly refused?: string
}
/** Checked `shown` parts carried by one batch command, and what they update on acceptance. */
interface BatchShownState {
  readonly given: readonly Given[]
  readonly records: ReadonlyMap<string, unknown>
  readonly topics: ReadonlySet<string>
  readonly bindings: ReadonlyMap<string, string>
  readonly marks: readonly string[]
}
/** Commands of one batch program that run together. */
interface BatchGroup {
  readonly program: BatchDomainProgram
  readonly jobs: FoldJob[]
  readonly shown: (BatchShownState | undefined)[]
  /** The states they start from, of the topics one of them reads or writes. */
  readonly topics: Map<string, TopicTree>
  /** What one of them writes or adds to, the topics among it. */
  readonly claims: Set<string>
  readonly sinceMs: number
}

/** A fact being folded, from `fold` until it is committed in log order. */
interface FoldJob {
  readonly row: FoldRow
  readonly call: FoldCall
  /** `null`: a barrier (an entry taken over, a topic not bound yet): nothing after it starts before it is committed. */
  plan?: FactPlan | null
  /** What its batch program says of its bytes. */
  bound?: BatchCommandBound | null
  state: 'waiting' | 'running' | 'done' | 'failed'
  run?: FactRun
  error?: unknown
  /** Its interruption is past recovering: the fold stops at its turn. */
  final?: boolean
  told?: boolean
  /** It doubted what it read (`beforeWork(true)`): it runs again once every fact before it is finished. */
  wary?: boolean
  /** It is in the view ahead. */
  shown?: boolean
  /** It hasn't run: `run` is what `row.folded` says. */
  taken?: boolean
}

/** One `fold`: its facts may interleave with no other's, and end together. */
interface FoldCall {
  readonly outcomes: CommandOutcomeRecord[]
  facts: number
  /** Rows still to fold. */
  left: number
  readonly recover: ((interruption: FoldInterruptedError) => Promise<boolean>) | undefined
  resolve(outcomes: readonly CommandOutcomeRecord[]): void
  reject(error: unknown): void
}

/** How many facts run at once, and how far past the oldest unfinished one (bounds: no result depends on them). */
const FOLD_RUNS = 32

/** Whether `a` comes before `b` in the log: by author time, then fact id. */
function inLogOrder(a: FoldRow, b: FoldRow): boolean {
  const ta = timeOf(a), tb = timeOf(b)
  return ta !== tb ? ta < tb : a.entry.id < b.entry.id
}

const FOLD_AHEAD = 128
/** The date its author gave it. */
const timeOf = (row: FoldRow): number => row.entry.head.at ?? 0
/** The time that counts for it: its batch's, or that date. */
const clockOf = (row: FoldRow): number => row.atMs ?? timeOf(row)
/** The time up to which the authority counts for it. */
const placeOf = (row: FoldRow): number => row.placeMs ?? timeOf(row)
/** Most fuel all commands of a fact may spend together, where one may spend so much. */
const factFuel = (part: number, schedule: CostSchedule): number => Math.max(schedule.perFactMaxFuel, part)

const NOTHING: ReadonlySet<string> = new Set()

/** Never a value: a run that read one key before and after a change of it stands nowhere. */
const TORN = Symbol('torn')
/** The mark by which the request of `writing` counts once, where it has an end and asks for something. */
function requestMarks({ rules, withdrawn }: FoldRow, writing: LogEntry): readonly string[] {
  const { by, head, request, commands } = writing
  if (request?.ends === undefined || (commands.length === 0 && withdrawn !== true)) return []
  const { id, ends } = request, person = rules.standsAs(writing).account ?? hexToBytes(by)
  return [markName({ place: `${bytesToHex(head.log)}/${head.domain}`, mark: requestMark(person, head, { id, ends }), ends })]
}

/** What a batch program is given of `row`: the same whether its command runs in a group or beside others, since every device has to come to the same. */
const batchCommandOf = (row: FoldRow, topic: string, input: Uint8Array, shown: readonly Given[] = []): BatchCommand => ({
  entry: row.entry, input, atMs: clockOf(row), placeMs: placeOf(row), ...(shown.length > 0 ? { shown } : {}),
  ...(row.rules.lawShown === undefined ? {} : { lawShown: (program: string, law: string) => row.rules.lawShown!(program, law, topic) !== null }),
})

/** What the log itself says to a part that shows a domain of its own, or a proof that hides what it is about. */
function mayOf({ rules }: FoldRow, { of, proof }: ShownRows): ShownMay | undefined {
  const own = isSelfSource(of), hidden = isZkShownProof(proof)
  if (!own && !hidden) return undefined
  return { early: false, barred: [], ...(own ? { selfSigners: rules.signers?.() ?? null } : {}), ...(hidden && rules.proven !== undefined ? { verifyZk: rules.proven.bind(rules) } : {}) }
}

/** The log's rights. Of an author whose key hasn't joined, or whose entry names the powers that it goes by, those that `Standing.may` says. */
const rightsFor = (rules: LogRules, author: string, may: Standing['may']): WhoMay => may === undefined ? rules : {
  can: (who, word, at, reads) => (who === author ? may : rules).can(who, word, at, reads),
  words: (who, at) => (who === author ? may : rules).words(who, at),
  holders: (word, at) => [...rules.holders(word, at).filter(who => who !== author), ...(may.can(author, word, at) === true ? [author] : [])].sort(),
  inCircle: (who, circle) => rules.inCircle(who, circle),
  via: (who, word, at, reads) => (who === author ? may : rules).via(who, word, at, reads),
  only: (who, word, at, reads) => (who === author ? may : rules).only(who, word, at, reads),
  ...(rules.narrowed === undefined ? {} : { narrowed: rules.narrowed }),
}
/** `rights`, which remembers by which power somebody has a word: what is asked before a command runs costs no second question when its program wants to know. */
function rememberingVia(rights: WhoMay): WhoMay {
  const known = new Map<string, ByPower | null>()
  return {
    can: (who, word, at, reads) => rights.can(who, word, at, reads),
    words: (who, at) => rights.words(who, at),
    holders: (word, at) => rights.holders(word, at),
    inCircle: (who, circle) => rights.inCircle(who, circle),
    only: (who, word, at, reads) => rights.only(who, word, at, reads),
    ...(rights.narrowed === undefined ? {} : { narrowed: rights.narrowed }),
    via: (who, word, at, reads = []) => {
      const key = [who, word, at, ...reads].join('\0')
      let found = known.get(key)
      if (found === undefined) known.set(key, found = rights.via(who, word, at, reads))
      return found
    },
  }
}
/** What the log lets an author introduce, who may do no more in this entry than `may` says. */
const introducingBy = (rules: LogRules, may: Standing['may']): LogRules => may === undefined || rules.introduces === undefined ? rules : {
  ...rules,
  introduces: (author, account, topic) => {
    const said = rules.introduces!(author, account, topic), at = `topic:${topic}`
    return { ...said, holds: said.holds && may.can(author, 'introduce', at) === true, binds: said.binds && may.can(author, 'bind', at) === true }
  },
}
/**
 * Whether the log's rules know the words of a program as it declares them itself (docs/POWERS.md §4): they go by what its binding says, since they run no
 * program. A topic may run another program than the one that is bound there now, as it does where its template was bound again, or where somebody introduced
 * it. Then only how far a word can be lent has to be the same.
 */
function declaredAlike(said: ProgramWords, hash: string, bound: BoundWords | null): boolean {
  const its = bound?.programHash === hash, there: ProgramWords = bound?.words ?? {}
  return Object.entries(said).every(([word, { label, lend }]) => {
    const known = Object.hasOwn(there, word) ? there[word] : undefined
    return known?.lend === lend && (!its || (known !== undefined && known.label === label))
  }) && (!its || Object.keys(there).length === Object.keys(said).length)
}
/** What an outcome says where a right was missing. */
const refusedFor = (lacks: Lacks): Pick<CommandOutcomeRecord, 'lacks'> & { readonly reason: string } => ({ reason: askReason(lacks), lacks })
/** The right to write `topic`. */
const toWrite = (topic: string): Lacks => ({ word: 'write', at: `topic:${topic}` })

/** What `entry` asks for that counts once: another with the same waits for it. */
const askedOnce = ({ request, shown }: LogEntry): string[] => [
  ...(request?.ends === undefined ? [] : [askedKey([request.id, request.ends])]),
  ...shown.flatMap(({ rows }) => rows.flatMap(({ path, taker }) => (taker === null ? [] : [askedKey([path, taker])]))),
]

/** What a topic reads as that isn't there. */
const ABSENT = Symbol('absent')
/** All heads, all topics' names, all their programs, all that guests have spent: what reads as a whole (`DomainRows`). */
const HEADS = '\0heads', NAMES = '\0names', PROGRAMS = '\0programs', GUESTS = '\0guests'
const headKey = (topic: string): string => `${topic}\0head`
const programKey = (topic: string): string => `${topic}\0program`
const ownKey = (topic: string): string => `${topic}\0own`
/** That something stands below `topic`. */
const belowKey = (topic: string): string => `${topic}\0below`
const authorKey = (principal: string): string => `${principal}\0author`
const importKey = (factId: string): string => `${factId}\0import`
const onceKey = (name: string): string => `${name}\0once`
const deadlinesKey = (topic: string): string => `${topic}\0deadlines`
const outKey = (receiver: string): string => `${receiver}\0out`
/** Entries that may ask for the same mark, as far as that shows before one is judged. */
const askedKey = (what: unknown): string => `${bytesToHex(encodeKernelCbor(what))}\0asked`
/** The keys committing `change` writes. */
const keysOf = (change: FactChange | undefined): readonly string[] => change === undefined ? [] : [
  ...change.states.keys(), ...change.adds?.keys() ?? [],
  ...(change.author !== null ? [...change.written.map(headKey), authorKey(change.author), HEADS] : []),
  ...(change.bindings.size > 0 ? [...[...change.bindings.keys()].map(programKey), PROGRAMS] : []),
  ...[...change.own?.keys() ?? []].map(ownKey),
  ...new Set([...change.topics].flatMap(topic => [...namesAbove(topic)].map(belowKey))),
  ...(change.topics.size > 0 ? [NAMES] : []),
  ...(change.importedId !== null ? [importKey(change.importedId)] : []),
  ...(change.guests !== undefined ? [GUESTS] : []),
  ...change.marks.map(onceKey), ...[...change.deadlines?.keys() ?? []].map(deadlinesKey),
  ...[...new Set([...change.outbox?.map(r => r.receiver) ?? [], ...change.ackOutbox?.map(r => r.receiver) ?? []])].map(outKey),
]

/** Materialized state-tree export committed under `export/<topic>/<name>` (docs/STATE_TREE.md §5). */
export type DomainExportData =
  | { readonly layout: 'value'; readonly value: unknown }
  | { readonly layout: 'record64'; readonly kind: 'list'; readonly records: readonly Uint8Array[] }
  | { readonly layout: 'record64'; readonly kind: 'map'; readonly records: ReadonlyMap<string, Uint8Array> }

/**
 * Everything a domain holds at some point, and all that stands under its root
 * (peer-session/src/domain-tree.ts). Values may still be in storage. A copy costs nothing, and later facts don't change it.
 */
export interface DomainRows {
  /** The topics, but for those of batch programs: they are there as long as they have a state. */
  readonly topics: SharedSet
  /** By topic, by `raw`. */
  readonly states: TopicState
  /** Topics of batch programs with something added that is not merged yet (`TopicTree`). */
  readonly unmerged: SharedSet
  /** By topic, and by the name of every template and of every binding of a batch program. */
  readonly programs: SharedMap<string>
  /** By topic: what stands beside those that somebody introduced (`setReducer`). */
  readonly own: SharedMap<OwnTopic>
  /** Each written topic's last accepted write. */
  readonly writes: SharedMap<string>
  /** Each author's last accepted write, by principal id. */
  readonly authors: SharedMap<DomainAuthorHead>
  /** Ids of the family facts folded as imports: each folds once, however many imports carry it. */
  readonly imported: SharedSet
  /** What guests have spent of their limits (`spendGuest`). */
  readonly guests: SharedMap<Uint8Array>
  /** What was taken or asked for once. */
  readonly once: OnceMarks
  /** Each topic's newest results. */
  readonly results: SharedMap<TopicResults | TopicPage<TopicResults>>
  /** What came of every entry. */
  readonly history: EntryHistory
  /** Each topic's deadlines (`ctx.before`), ascending, those long past left out. The voters close the domain past each (docs/FINALITY.md). */
  readonly deadlines: SharedMap<readonly number[]>
  /** Materialized state-tree exports per topic (`export/<topic>/<name>`), populated lazily on root/checkpoint build. */
  readonly exports: SharedMap<ReadonlyMap<string, DomainExportData>>
  /** Open cross-domain / cross-log outbox messages (`out/<receiver>/<id>`), absent from tree when empty. */
  readonly out: SharedMap<ReadonlyMap<string, OutboxRow>>
}
/** The rows of a domain that begins. */
export const noRows = (): DomainRows => ({ topics: new SharedSet(), states: new TopicState(), unmerged: new SharedSet(), programs: new SharedMap(), own: new SharedMap(), writes: new SharedMap(), authors: new SharedMap(), imported: new SharedSet(), guests: new SharedMap(), once: new OnceMarks(), results: new SharedMap(), history: EntryHistory.none(), deadlines: new SharedMap(), exports: new SharedMap(), out: new SharedMap() })
const copyRows = (cut: DomainRows): DomainRows => ({
  topics: cut.topics.copy(), states: cut.states.snapshot(), unmerged: cut.unmerged.copy(), programs: cut.programs.copy(), own: cut.own.copy(),
  writes: cut.writes.copy(), authors: cut.authors.copy(), imported: cut.imported.copy(), guests: cut.guests.copy(), once: cut.once.copy(), results: cut.results.copy(), history: cut.history.copy(), deadlines: cut.deadlines.copy(), exports: cut.exports.copy(), out: cut.out.copy(),
})
/** The state of a batch program's topic. One with nothing in it is as one that never was. */
const treeAt = (cut: DomainRows, topic: string): TopicTree => { const state = cut.states.raw(topic); return state instanceof TopicTree ? state : EMPTY_TREE }
function setTree(cut: DomainRows, topic: string, tree: TopicTree): void {
  if (tree.merged) cut.unmerged.delete(topic)
  else cut.unmerged.add(topic)
  if (tree.merged && tree.empty) cut.states.delete(topic)
  else cut.states.set(topic, tree)
}
/** Put `change` into `cut`. */
function applyTo(cut: DomainRows, change: FactChange): void {
  for (const t of change.topics) cut.topics.add(t)
  for (const [t, state] of change.states) {
    if (state instanceof TopicTree) { setTree(cut, t, state); continue }
    cut.states.set(t, state)
  }
  for (const [t, added] of change.adds ?? []) setTree(cut, t, treeAt(cut, t).with(added))
  for (const [t, hash] of change.bindings) cut.programs.set(t, hash)
  for (const [t, own] of change.own ?? []) cut.own.set(t, own)
  for (const t of change.written) cut.writes.set(t, change.head.opId)
  if (change.author !== null) cut.authors.set(change.author, change.head)
  if (change.importedId !== null) cut.imported.add(change.importedId)
  for (const [who, row] of change.guests ?? []) if (row === null) cut.guests.delete(who); else cut.guests.set(who, row)
  for (const name of change.marks) cut.once.set(name, change.head.opId)
  for (const { topic, keep, record } of change.results) {
    const before = cut.results.get(topic), { first, kept } = before === undefined ? { first: 0, kept: [] } : residentValue(before)
    const all = [...kept, record], gone = Math.max(0, all.length - keep)
    cut.results.set(topic, { first: first + gone, kept: all.slice(gone) })
  }
  for (const [t, set] of change.deadlines ?? []) {
    const open = (cut.deadlines.get(t) ?? []).filter(at => at > change.head.authorTimestampMs - DEADLINE_KEPT_MS)
    cut.deadlines.set(t, [...new Set([...open, ...set])].sort((a, b) => a - b))
  }
  for (const row of change.outbox ?? []) {
    const prev = cut.out.get(row.receiver)
    const next = new Map(prev)
    next.set(row.id, row)
    cut.out.set(row.receiver, next)
  }
  for (const { receiver, id } of change.ackOutbox ?? []) {
    const prev = cut.out.get(receiver)
    if (prev === undefined || !prev.has(id)) continue
    const next = new Map(prev)
    next.delete(id)
    if (next.size === 0) cut.out.delete(receiver)
    else cut.out.set(receiver, next)
  }
}
/** An order may take an entry that is dated before the one ahead of it: so long a topic knows what its deadlines were. */
const DEADLINE_KEPT_MS = 86_400_000
/** Whether there is a topic of this name. Everything that asks goes through here, so a name can be loaded when it is asked for. */
const isTopic = (rows: DomainRows, topic: string): boolean => rows.topics.has(topic)
/** Tables read as a whole: the same while they hold the same. */
class WholeRead { constructor(readonly tables: readonly (SharedMap<unknown> | SharedSet)[]) {} }
/** A receiver's rows: the same while it holds the same ones. */
class PendingRows { constructor(readonly rows: ReadonlyMap<string, OutboxRow> | undefined) {} }
/**
 * What `key` reads as at `cut`: `sameValue` compares it. A topic's state is compared as the object it is, so nobody goes through one.
 * What `applyTo` builds anew each time (deadlines, a receiver's rows) is compared by what it holds: a run that read it from a copy
 * would otherwise never stand, and run for ever.
 */
function valueIn(cut: DomainRows, key: string): unknown {
  const at = key.indexOf('\0')
  if (at < 0) return cut.states.has(key) ? cut.states.raw(key) : isTopic(cut, key) ? undefined : ABSENT
  const name = key.slice(0, at)
  switch (key.slice(at)) {
    case '\0head': return cut.writes.get(name) ?? null
    case '\0program': return cut.programs.get(name) ?? null
    case '\0own': return cut.own.get(name)
    case '\0author': return cut.authors.get(name)?.opId ?? null
    case '\0import': return cut.imported.has(name)
    case '\0once': return cut.once.peek(name)
    case '\0deadlines': return cut.deadlines.get(name)?.join()
    case '\0out': return new PendingRows(cut.out.get(name))
    case HEADS: return new WholeRead([cut.writes.copy(), cut.authors.copy()])
    case NAMES: return new WholeRead([cut.topics.copy()])
    case GUESTS: return new WholeRead([cut.guests.copy()])
    default: return new WholeRead([cut.programs.copy()])
  }
}
function sameValue(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true
  if (a instanceof TopicTree || b instanceof TopicTree) return (b === ABSENT || b instanceof TopicTree) && (a === ABSENT || a instanceof TopicTree) && (a === ABSENT ? EMPTY_TREE : a).same(b === ABSENT ? EMPTY_TREE : b)
  if (a instanceof PendingRows && b instanceof PendingRows) return (a.rows?.size ?? 0) === (b.rows?.size ?? 0) && [...a.rows ?? []].every(([id, row]) => b.rows!.get(id) === row)
  return a instanceof WholeRead && b instanceof WholeRead && a.tables.every((table, i) => table.changedSince(b.tables[i] as never).next().done === true)
}

/** A shared map whose every read is noted: one key, or all of them. */
class NotedMap<V> implements ReadonlyMap<string, V> {
  readonly #map: ReadonlyMap<string, V>
  readonly #note: (key: string | null) => void
  constructor(map: ReadonlyMap<string, V>, note: (key: string | null) => void) { this.#map = map; this.#note = note }
  get(key: string): V | undefined { this.#note(key); return this.#map.get(key) }
  has(key: string): boolean { this.#note(key); return this.#map.has(key) }
  get size(): number { this.#note(null); return this.#map.size }
  keys() { this.#note(null); return this.#map.keys() }
  values() { this.#note(null); return this.#map.values() }
  entries() { this.#note(null); return this.#map.entries() }
  [Symbol.iterator]() { return this.entries() }
  forEach(fn: (value: V, key: string, map: ReadonlyMap<string, V>) => void, receiver?: unknown): void {
    this.#note(null)
    this.#map.forEach((v, k) => fn.call(receiver, v, k, this))
  }
}

export interface DomainProgram {
  /** Bound to a name with `*` (`templateOf`): the commands that make a topic of that name. They still need the right to write. */
  readonly instanceCommands?: readonly string[]
  /** A pure, reentrant reducer whose result can be discarded and retried.
   * Bindings with effectful hosts or derivation evidence must leave this off. */
  readonly parallel?: boolean
  /**
   * The topics whose writes its topics take (`applies`), by name or by template (`procs/*`); without it none. What they send is
   * still judged as its author's.
   */
  readonly takesFrom?: readonly string[]
  /** What it says of the writes to all topics below its own (`Phase`); without it, nothing. */
  readonly phases?: readonly Phase[]
  /**
   * Allowed cross-domain / cross-log outbox senders (`applyOutbox`), e.g. `'self:ledger/payments'`, `'self:ledger/*'`, or `'<logId>:app/payments'`.
   */
  readonly takesOutboxFrom?: readonly string[]
  /**
   * Its topics take only entries whose author was asked (`LogEntry.approved`), also from other topics' programs. Where a device serves its pages over a port
   * (`serveLogApplication`), that is only what the app beside the key sends, and nothing that a page's own code does.
   */
  readonly approves?: boolean
  /** What it returns holds no half of a character (a module's: the sandbox sees to it), so the fold needn't look. */
  readonly wellFormed?: boolean
  /** How much older than an entry's date the clock may be that its author's run saw (`LogEntry.clock`), in ms; without it, not at all. */
  readonly clockBehindMs?: number
  /** How many of its topic's newest results the fold keeps (`result`; default `RESULTS_KEPT`, 0: none). */
  readonly results?: number
  readonly hash: string
  /**
   * The words that a command needs besides `write`, as the program declares them, for each name the command goes by. Asked before the program runs, at no
   * cost to the entry. A program that doesn't declare them readably refuses (`ProgramRejectedError`).
   */
  needsOf?(command: string, input: unknown, label: string): MaybePromise<readonly string[]>
  /** The kinds of narrowings that the program reads as it runs this command, as it declares them (`WhoMay`): its needs are asked with these. Without it, none. */
  readsOf?(command: string, input: unknown, label: string): MaybePromise<readonly string[]>
  /** The words that the program declares (`describe().words`), read and refused as its needs are. Where the log is told others, it answers nothing (`COMMAND_WORDS_NOT_AS_BOUND`). */
  wordsOf?(label: string): MaybePromise<ProgramWords>
  /** `state`, and what `ctx` reads of other topics, are the fold's own objects and never change: a new state shares with the old one whatever stayed as it was. */
  reduce(
    state: unknown,
    command: string,
    input: unknown,
    ctx: DomainFoldContext,
  ): MaybePromise<{
    readonly state: unknown
    /**
     * Commands for other topics of this domain, run right after this part as the same author in the
     * same fact (derived applies). Each topic gets its own with one `applyFrom`, in the order it is
     * first named. The part's outcome covers them, and a refused one refuses the whole fact.
     */
    readonly applies?: readonly TopicCommands[]
    /** Asynchronous outbox messages for other domains or logs, committed under `out/<receiver>/<id>`. */
    readonly outbox?: readonly OutboxEmission[]
    /** The state is as it was (`state` is ignored). Commands that only answer then fold at once. */
    readonly keep?: boolean
    /**
     * What the command answers its author with, as data: part of its outcome, and among its topic's
     * results (`getTopicResults`) for every replica to query. A command reads results only of
     * earlier updates of its own fact (`ctx.resultOf`).
     */
    readonly result?: unknown
    /** The times it compared the entry's date with (`Deadlines`). */
    readonly deadlines?: Deadlines
  }>
}

/**
 * What a command did with times that are still to come at its entry's date. `set`: from now on they are deadlines of its topic. `relied`: it did what it did because they
 * hadn't passed. Anybody can date an entry back, so that holds only where the voters close the domain past such a time: one that nobody set before refuses the command.
 */
export interface Deadlines { readonly set: readonly number[]; readonly relied: readonly number[] }
/** So many deadlines a command may set: each stays in the topic until it has passed. */
export const DEADLINES_PER_COMMAND = 256

/** The command by which the fold hands a topic what another one sent it. No entry may carry it. */
export const APPLY = 'applyFrom'

/**
 * The two commands by which the fold asks a topic about an entry that writes below it (docs/TOPIC_TREE.md, "What stands above has a say"). No entry may carry one.
 * - `admit` comes before anything runs, from the top down: its input is `{ below: [{ index, topic, command, input }] }`. What it writes stays, whatever comes of the entry.
 *   Its result may say `refuse` (a reason: nothing of the entry runs then) and `given`, which the programs below are told (`tx.above`).
 * - `settle` comes when all has run, from the bottom up: each of `below` has its `result` too, and `sent` is what topics below sent on. What it writes counts together with
 *   the work or not at all, and its `refuse` drops both.
 */
export type Phase = 'admit' | 'settle'
export const PHASES: readonly Phase[] = ['admit', 'settle']

/** Commands that one topic's program sends to another topic (`applies`). */
export interface TopicCommands {
  readonly topic: string
  readonly commands: readonly { readonly command: string; readonly arguments: unknown }[]
}

/** One command's `result`, as its topic keeps it. */
export interface WriteResult<T = unknown> {
  readonly factId: string
  /** The request it answers (`DomainFoldContext.request`). */
  readonly operationId: string
  /** Who wrote it, by the id of their key. */
  readonly authorHex: string
  readonly timeMs: number
  readonly result: T
}

/** How many results a topic keeps unless its program says (`DomainProgram.results`). */
export const RESULTS_KEPT = 32
/** The most it may ask to keep. */
export const RESULTS_MAX = 4096
/** The largest result, encoded: what is larger belongs in content, referenced. */
export const RESULT_MAX_BYTES = 1 << 20

/** An author's last accepted write in a domain fold: its fact id and effective time. Kept by principal id (`authorHeadKey`). */
export interface DomainAuthorHead {
  readonly opId: string
  readonly authorTimestampMs: number
}

/**
 * What a domain fold knows of its own history, as programs read it (`ctx.topicLastOpId`,
 * `ctx.authorLastOpId`, `ctx.authorLastOpTime`, SQL `chronolog_topic_last_op`,
 * `chronolog_author_last_op`). Ids are fact ids, as `expects` names them and
 * programs see their own write's as `tx.factId`. `known` says whether a topic or author missing
 * from a map never wrote (`true`, a domain fold) or is unknown (`false`, a fold that keeps no
 * history), which a program must not take for "never wrote".
 */
export interface DomainFoldHeads {
  readonly topics: ReadonlyMap<string, string>
  /** By principal id (lowercase hex); look up with `authorHeadKey`. */
  readonly authors: ReadonlyMap<string, DomainAuthorHead>
  readonly known: boolean
}

export interface DomainFoldContext {
  /** Who wrote it, by the id of their key. */
  readonly authorHex: PrincipalId
  readonly factId: string
  /** What it asks for (`tx.operationId`, and `tx.ends` if it may count only once). Whoever signs a request again keeps it. */
  readonly request: EntryRequest
  /** This command's own id, the same however often its request is signed (`tx.opId`, `commandIdOf`). */
  readonly opId: string
  /** With `applyFrom` alone: the topic whose program sent these commands, that program's hash, and the id of the command it sent them with (`tx.from`). */
  readonly from?: { readonly topic: string; readonly program: string; readonly opId: string }
  /**
   * The fact's command parts in order (`tx.updates`), and which of them this one is
   * (`tx.updateIndex`): two updates of one topic in one write are two updates.
   */
  readonly updates: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
  readonly updateIndex: number
  /** The topics the entry expects something of (`LogEntry.expects`). */
  readonly expects: readonly string[]
  /**
   * What an earlier update of this fact answered (`result`), by its place in `updates`; undefined
   * for one that answered nothing, this one or a later one. (Shared: callers must not change it.)
   */
  resultOf(updateIndex: number): unknown
  /** Content the entry names beside what its commands do (`LogEntry.content`). */
  readonly content: readonly string[]
  /** What the topics above say to the write, the highest first: those whose `admit` gave something (`tx.above`). */
  readonly above: readonly { readonly topic: string; readonly given: unknown }[]
  /** What the entry shows of other logs, checked (`tx.shown`). */
  readonly shown: readonly Given[]
  /** The entry's date (`tx.authorTimestampMs`): all rules go by it. */
  readonly effectiveTimeMs: number
  /** What the author's clock said when this ran for them (`tx.clockMs`): the date, or up to `DomainProgram.clockBehindMs` before it. */
  readonly clockMs: number
  /** The domain the command folds in, and its label. */
  readonly domain: string
  readonly label: FactLabel
  /** The topic the command targets. */
  readonly topic: string
  readonly meter: SovereignFuelMeter
  /** Every topic this command may read under the flow rule, by name (states are copies). */
  readableTopics(): Readonly<Record<string, unknown>>
  /** Rights at the entry's place in the log. About the author it goes by what the entry says: its own sign-in where the key hasn't joined, and the powers that it names. */
  readonly whoMay: WhoMay
  /** The program hash each topic of this domain runs, for nested reads of other topics. */
  topicPrograms(): ReadonlyMap<string, string>
  /** The domain's topic and author heads before this write (the whole fact: its parts commit together). */
  foldHeads(): DomainFoldHeads
  /** Whether `program` is shown to keep `law` at the place of `topic` when this command counts (`LogRules.lawShown`). */
  lawShown?(program: string, law: string): LawStands | null
  /** Present when the author wrote as a guest: a key that has not joined the log. */
  readonly guest?: GuestStanding
  /**
   * The account the author signed in as (`tx.account`): a member device's account, or a signed-in
   * guest's. Absent for a device that joined without one and for anyone's write.
   */
  readonly account?: string
  /** Its account is an agent's (`Standing.agent`). */
  readonly agent?: true
  /** Who answers for that agent, by account (`Standing.answers`). */
  readonly answers?: string
  /** More than a sign-in says whose the key is (`Standing.confirmed`). */
  readonly confirmed?: true
  /** Where some of what the topic holds changes only with an approval: whether this entry has one that counts (`Standing.approved`). Absent elsewhere. */
  readonly approved?: boolean
  /** Where voices on the log's own proposals stand: which vote the topic is of, and who speaks (`Standing.ballot`). */
  readonly ballot?: Ballot
  readTopic(topic: string): unknown
  /**
   * For a host to call before work that costs more than running the command again (a derivation):
   * throws, to be passed on, when a fact before this one may still change what the command read.
   * The command then runs again once none can. A fact before it that is expected to change nothing
   * (`keep`) does not count, unless `doubted`: the host has a sign that what the command read is not
   * what it will read at its turn. Then every fact before it is to be finished first.
   */
  beforeWork(doubted?: boolean): void
}

/**
 * How a domain goes by other logs (docs/SHOWN.md). It decides from the entry and the source's record alone; what a signature check said once may be remembered.
 * A key that isn't here is a fault of this device: it throws a `FoldInterruptedError`.
 */
/** What an authority lets a word do beside what everybody does. */
export interface ShownMay {
  /** It takes an early word too. */
  readonly early: boolean
  /** Signers of the source whose word counts here no more. */
  readonly barred: readonly string[]
  /** Same-log signer context for sibling-domain `shown` (`of: ['self', domain]`), avoiding `source/<name>` mutations. */
  readonly selfSigners?: { readonly log: Uint8Array; readonly signers: unknown } | null
  /** Pinned ZK proof verifier callback (`proof: ['zk', verifier, statement, stark, ...]`). */
  readonly verifyZk?: (verifier: string, statement: Uint8Array, stark: Uint8Array) => boolean | 'unlisted' | 'not-loaded'
}
export interface ShownCheck {
  /** One shown part against the record of its source, undefined where the domain has none. `ended`: by this very part the source stopped counting, and only that is kept. */
  readonly take: (shown: ShownRows, record: unknown, atMs: number, may?: ShownMay) => { readonly refused: string } | { readonly given: Given; readonly record: unknown; readonly takes: readonly OnceMark[]; readonly ended: boolean; readonly settled?: true }
  /** What the log's rule for a source makes: its record, which is `held` where that began by the same rule, and else a new one. Null where it says none. */
  readonly source: (value: unknown, held?: unknown) => { readonly name: string; readonly record: unknown } | null
  /** Whether a seat's record, 64 bytes from another log's authority, has this device and this cohort until then, by the two slots shown. */
  readonly seated: (record: Uint8Array, device: Uint8Array, cohort: number, until: number, slots: Uint8Array) => boolean
}
/** The record of the source `name` is this topic of the domain. Nothing binds such a name. */
export const SOURCE_TOPICS = 'source/'
/** Runs those topics: no command changes one. SHA-256 of `chronolog/source/v1`. */
const SOURCE_PROGRAM: DomainProgram = { hash: '0190dbb10361c099085b5295dfda3b614b79b14bd766e8919cdaa341f082192c', parallel: true, reduce: () => { throw new ProgramRejectedError('SOURCE_RECORD') } }
/** What a fact that brings a word or a rule claims of a record, beside its commands. */
const BRINGS = '\0brings'

/** One fact to fold, and the log's rules as of its place. */
export interface FoldRow {
  readonly entry: LogEntry
  readonly rules: LogRules
  /** The time that counts for it, where a batch settled it: the batch's. Else the date its author gave it. */
  readonly atMs?: number
  /** It was withdrawn with its request shown (`readShownRequest`): it leaves its mark, where no earlier entry has it, and nothing else. No fact is counted for it. */
  readonly withdrawn?: true
  /** Its place in the log, where that isn't its author's date (`BatchCommand.placeMs`): what the log bound by then is bound for it. */
  readonly placeMs?: number
  /** Up to when every date is decided once it is folded, where the order isn't that of the dates: no entry dated up to then comes after it. */
  readonly decidedMs?: number
  /**
   * What it is judged by besides its place, as one value (the authority's version). A fact that
   * finished behind one the last fold stopped at is not run again when it comes back with the same.
   */
  readonly basis?: number
  /** Called whenever its programs are about to run: again when a run ahead of its turn went stale. What it throws counts as their fault, and they don't run. */
  readonly begin?: () => void
  /** Called when it is folded in order: the engine holds exactly the facts up to it. */
  readonly committed?: (folded: FoldedFact) => void
  /** What it came to before. It is taken over, and given to `committed` as that very object, where all it read is as it was; else the fact runs. */
  readonly folded?: FoldedFact
  /** Its outcomes say what each command sent to other topics (`CommandOutcomeRecord.applies`): for a trial, never for a log's own entry. */
  readonly applies?: true
  /** Its outcomes, once it is folded: at its turn, or ahead of it when it rests on nothing unfinished. */
  readonly shown?: (outcomes: readonly CommandOutcomeRecord[]) => void
}

export class FlowRuleViolationError extends Error {
  readonly code = 'flow_rule_violation' as const
  constructor(message: string) {
    super(`flow_rule_violation: ${message}`)
    this.name = 'FlowRuleViolationError'
  }
}

/**
 * A command's deterministic refusal: every replica folding the same fact from the same state
 * refuses it alike, so the fold commits it as a `rejected` outcome whose `reason` is this message.
 * A program refuses a command only by throwing this (or by running out of fuel,
 * `SovereignFuelExhaustedError`); the fold's own checks (postconditions, upgrades) throw it
 * too. Any other error a program throws is a host fault: it interrupts the fold
 * (`FoldInterruptedError`) and never becomes an outcome.
 */
export class ProgramRejectedError extends Error {
  constructor(readonly code: string, readonly detail?: string, readonly lacks?: Lacks) {
    super(detail === undefined ? code : `${code}: ${detail}`)
    this.name = 'ProgramRejectedError'
  }
}
/** Refused because a right is missing. */
export const lacking = (lacks: Lacks): ProgramRejectedError => new ProgramRejectedError(askReason(lacks), undefined, lacks)

/**
 * What `program` made, as the fold keeps it: cutting a title in the middle of an emoji is ordinary
 * code, and a value nobody can write down would stop the domain on every device (`wellFormedText`, `storable`).
 */
function keptOutput(program: DomainProgram, value: unknown, topic: string): unknown {
  let kept = value
  try { if (program.wellFormed !== true) kept = wellFormedText(value) } catch (error) {
    if (error instanceof TextKeysMergedError) throw new ProgramRejectedError('vm:invalid_output', topic)
    throw error
  }
  if (!storable(kept)) throw new ProgramRejectedError('vm:invalid_output', topic)
  return kept
}

/** A result's encoded size. */
function resultBytes(result: unknown, topic: string): number {
  try { return encodeKernelCbor(result).length } catch (error) {
    if (error instanceof CanonicalError || (error instanceof Error && error.message.startsWith('CBOR_'))) throw new ProgramRejectedError('vm:invalid_output', topic)
    throw error
  }
}

/**
 * Why a fold stopped before a fact without deciding it:
 * - `missing-content`: a content node the fact's program reads is not on this device (`missing`
 *   names it); the fold goes on once the node is fetched.
 * - `host-fault`: anything else that depends on this device rather than on the log (a sandbox or
 *   runtime crash, a failed fetch, a local inconsistency, an unexpected exception); the fold is
 *   tried again by itself once that is over.
 * - `derivation-pending`: the fact's program asked for a derivation (`derivation` names it) that
 *   nobody has claimed yet and that this replica leaves unexecuted until a claim arrives or its
 *   user needs it; the fold goes on from this fact when either happens.
 * - `key-missing`: the fact's program reads or seals private content under a group epoch key this
 *   device does not hold yet (`key` names it), typically an older epoch's key another member still
 *   has to share; the fold goes on from this fact once the key arrives (tried again on every sync).
 * - `fact-unfinished`: the fact, tried on a copy (`DomainFoldEngine.trial`), rests on one that is
 *   not folded yet. Never why a domain's own fold stops.
 */
export type FoldInterruptionReason = 'missing-content' | 'host-fault' | 'derivation-pending' | 'key-missing' | 'fact-unfinished'

/** A step a fact folded ahead waits for: it rests on nothing unfinished, so the step is the fact's own. */
export interface PendingStep {
  readonly factId: string
  readonly derivation: string
}

/** A private group's epoch key (`key-missing`). */
export interface FoldInterruptionKey {
  readonly group: string
  readonly epoch: string
}

/** What stopped a domain's fold before a fact (as `LogSession.interruptedFolds` reports it). */
export interface FoldInterruption {
  readonly reason: FoldInterruptionReason
  /** Content hashes (lowercase hex) to fetch before a retry can get further; empty for a host fault. */
  readonly missing: readonly string[]
  /** The fact the fold stopped before: it has no outcome and changed no state. Absent until the fold names it. */
  readonly factId?: string
  /** The derivation hash the fold waits for (`derivation-pending`). */
  readonly derivation?: string
  /** The epoch key the fold waits for (`key-missing`), when the reader could name it. */
  readonly key?: FoldInterruptionKey
  /** After several tries the device lets it rest: it tries again after a long while, once something changed, or when asked (`LogSession.retryFold`). */
  readonly resting?: true
  /** What went wrong, for people: never part of any state or outcome. */
  readonly message: string
}


/** What of a fold's rows was folded before an interruption (their outcomes and state are committed). */
export interface FoldedPrefix {
  readonly facts: number
  readonly outcomes: readonly CommandOutcomeRecord[]
}

/**
 * The fold stopped before a fact on a fault of this device, not of the log: nothing of that fact
 * (and nothing after it in the batch) is committed, so the fact stays pending and is folded when
 * a retry gets past the fault (after fetching `missing`, a while later, or on the next open).
 * Every replica that does get past it decides it alike; no replica decides it differently because
 * it lacked something.
 *
 * A program raises it for a fault it detects itself, e.g. a content node it needs and cannot read:
 * `throw new FoldInterruptedError({ reason: 'missing-content', missing: [hash] })`. The fold also
 * raises it for every error that is not a deterministic outcome (`ProgramRejectedError`, fuel
 * exhaustion): `fold` rejects with it, `factId` and `folded` set.
 */
export class FoldInterruptedError extends Error implements FoldInterruption {
  readonly code = 'FOLD_INTERRUPTED' as const
  readonly reason: FoldInterruptionReason
  readonly missing: readonly string[]
  /**
   * Content trees the missing nodes belong to, when the reader knows it reads them whole (a WASI
   * run's package, drive file or program): fetching each tree at once spares a restart per node.
   */
  readonly trees: readonly string[]
  /**
   * Nodes the reader reads alone, without what they link (a WASI run's mounted package roots):
   * the missing node and those it will likely read next, fetched together in one request.
   */
  readonly nodes: readonly string[]
  readonly factId?: string
  readonly derivation?: string
  readonly key?: FoldInterruptionKey
  /** The fault, as the error that raised it described it. */
  readonly detail?: string
  /**
   * Set by `fold`: what it folded before this fact. A retry goes on with `rows.slice(folded.facts)`.
   */
  readonly folded?: FoldedPrefix
  /** Set by `fold`: the steps that facts after this one wait for, which wait for nothing before them. */
  readonly behind: readonly PendingStep[]

  constructor(init: {
    readonly reason: FoldInterruptionReason
    readonly missing?: readonly string[]
    readonly trees?: readonly string[]
    readonly nodes?: readonly string[]
    readonly factId?: string
    readonly derivation?: string
    readonly key?: FoldInterruptionKey
    readonly folded?: FoldedPrefix
    readonly behind?: readonly PendingStep[]
    /** A description of the fault (defaults to one from `reason` and `missing`). */
    readonly detail?: string
    readonly cause?: unknown
  }) {
    const missing = [...new Set(init.missing ?? [])].sort()
    const trees = [...new Set(init.trees ?? [])].sort()
    const nodes = [...new Set(init.nodes ?? [])].sort()
    for (const h of [...missing, ...trees, ...nodes]) if (!HEX64.test(h)) throw new Error(`FOLD_INTERRUPTION_INVALID_HASH:${h}`)
    if (init.derivation !== undefined && !HEX64.test(init.derivation)) throw new Error(`FOLD_INTERRUPTION_INVALID_HASH:${init.derivation}`)
    if ((init.reason === 'derivation-pending') !== (init.derivation !== undefined)) throw new Error('FOLD_INTERRUPTION_DERIVATION_MISMATCH')
    if (init.key !== undefined && (init.reason !== 'key-missing' || typeof init.key.group !== 'string' || !HEX64.test(init.key.epoch))) throw new Error('FOLD_INTERRUPTION_KEY_MISMATCH')
    const what = init.reason === 'missing-content'
      ? `waiting for content ${missing.length > 0 ? missing.join(', ') : '(unnamed)'}`
      : init.reason === 'derivation-pending' ? `waiting for a claim of derivation ${init.derivation}`
      : init.reason === 'fact-unfinished' ? 'it rests on a fact that is not folded yet'
      // The detail's code (CONTENT_KEY_MISSING) stays in the text, for pages that explain codes
      : init.reason === 'key-missing' ? `waiting for the key of ${init.key !== undefined ? `group ${init.key.group} epoch ${init.key.epoch}` : 'older private content'}${init.detail !== undefined ? ` (${init.detail})` : ''}`
      : `host fault${init.detail !== undefined ? `: ${init.detail}` : ''}`
    super(`FOLD_INTERRUPTED: ${what}${init.factId !== undefined ? ` (before fact ${init.factId})` : ''}`, init.cause === undefined ? undefined : { cause: init.cause })
    this.name = 'FoldInterruptedError'
    this.reason = init.reason
    this.behind = init.behind ?? []
    this.missing = missing
    this.trees = trees
    this.nodes = nodes
    if (init.factId !== undefined) this.factId = init.factId
    if (init.derivation !== undefined) this.derivation = init.derivation
    if (init.key !== undefined) this.key = { group: init.key.group, epoch: init.key.epoch }
    if (init.detail !== undefined) this.detail = init.detail
    if (init.folded !== undefined) this.folded = init.folded
  }

  /** The same interruption, `folded` counting what a caller folded before it too. */
  after(folded: FoldedPrefix): FoldInterruptedError {
    return new FoldInterruptedError({ ...this, folded, cause: this })
  }
}

/**
 * Whether an error a fold caught is a deterministic outcome of the fact (a refusal, fuel
 * exhaustion, a flow-rule violation) rather than a fault of this device.
 */
function isDeterministicOutcome(err: unknown): boolean {
  return err instanceof ProgramRejectedError || err instanceof SovereignFuelExhaustedError || err instanceof FlowRuleViolationError
}

/**
 * The interruption an error that is not a deterministic outcome stands for. A missing content
 * node is recognized by its code (`MISSING_DEPENDENCY` from the reducer sandbox, `CAS_MISSING_NODE`
 * from a content store, `PROLLY_NODE_MISSING` from a prolly tree) and hash, since the kernel
 * depends on none of those packages.
 */
function interruptionOf(err: unknown, factId: string, folded: FoldInterruptedError['folded']): FoldInterruptedError {
  const at = { factId, ...(folded !== undefined ? { folded } : {}), cause: err }
  if (err instanceof FoldInterruptedError) {
    return new FoldInterruptedError({ reason: err.reason, missing: err.missing, trees: err.trees, nodes: err.nodes, ...(err.derivation !== undefined ? { derivation: err.derivation } : {}), ...(err.key !== undefined ? { key: err.key } : {}), ...(err.detail !== undefined ? { detail: err.detail } : {}), ...at })
  }
  const rec = err !== null && typeof err === 'object' ? err as { readonly code?: unknown; readonly hash?: unknown; readonly treeRoot?: unknown; readonly nodes?: unknown } : {}
  if ((rec.code === 'MISSING_DEPENDENCY' || rec.code === 'CAS_MISSING_NODE' || rec.code === 'PROLLY_NODE_MISSING') && typeof rec.hash === 'string' && HEX64.test(rec.hash)) {
    // A node of a tree read whole (`MissingContentTreeError`) names its tree, fetched at once;
    // one read alone (`MissingContentNodesError`) names the nodes fetched alone with it.
    const trees = typeof rec.treeRoot === 'string' && HEX64.test(rec.treeRoot) ? [rec.treeRoot] : []
    const nodes = Array.isArray(rec.nodes) && rec.nodes.every(h => typeof h === 'string' && HEX64.test(h)) ? rec.nodes as string[] : []
    return new FoldInterruptedError({ reason: 'missing-content', missing: [rec.hash], trees, nodes, ...at })
  }
  return new FoldInterruptedError({ reason: 'host-fault', detail: err instanceof Error ? err.message : String(err), ...at })
}


/** Whether two states are the same to every program, the order of their keys included. */
function sameState(a: unknown, b: unknown): boolean {
  if (a instanceof TopicTree || b instanceof TopicTree) return sameValue(a, b)
  if (Object.is(a, b)) return true
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false
  const proto = Object.getPrototypeOf(a) as unknown
  if (proto !== Object.getPrototypeOf(b)) return false
  if (a instanceof Uint8Array) return equalBytes(a, b as Uint8Array)
  if (Array.isArray(a)) return a.length === (b as unknown[]).length && a.every((v, i) => sameState(v, (b as unknown[])[i]))
  if (proto !== Object.prototype && proto !== null) return false
  const keys = Object.keys(a), others = Object.keys(b)
  return keys.length === others.length && keys.every((key, i) => key === others[i] && sameState((a as Record<string, unknown>)[key], (b as Record<string, unknown>)[key]))
}

/** Where a fact that ran again came to the same as `earlier`, it keeps those very values: what read them then still stands. */
function keepSame(run: FactRun, earlier: FactChange): void {
  if (run.change === undefined) return
  for (const [topic, state] of run.change.states) {
    const before = earlier.states.get(topic)
    if (before !== undefined && sameState(before, state)) run.change.states.set(topic, before)
  }
  const adds = run.change.adds === undefined ? undefined : new Map([...run.change.adds].map(([topic, added]) => {
    const before = earlier.adds?.get(topic)
    return [topic, before?.length === added.length && before.every((b, i) => equalBytes(b, added[i]!)) ? before : added] as const
  }))
  run.change = { ...run.change, ...(adds !== undefined ? { adds } : {}), head: earlier.head }
}

/** What a topic starts with when its binding says nothing: one object, for `firstState`. */
const NO_STATE: Readonly<Record<string, never>> = Object.freeze({})
const FIRST_STATES = new WeakMap<object, unknown>()
/** A copy of what a topic starts with: the same for every engine it is given to, so the first fact finds the same there. One that cannot be kept (`storable`) counts as none given. */
function firstState(initial: unknown): unknown {
  if (initial === null || typeof initial !== 'object') return storable(initial) ? initial : NO_STATE
  if (!FIRST_STATES.has(initial)) FIRST_STATES.set(initial, storable(initial) ? structuredClone(initial) : NO_STATE)
  return FIRST_STATES.get(initial)
}

/**
 * The Flow Rule (§3.3):
 *  - A participant evaluates every label it holds keys for.
 *  - A zero-key service holds `{ 'public' }` and evaluates public folds identically (no `blindHostMode`!).
 *  - A fold in partition L reads only partitions whose label <= L (`public` and L itself).
 */
export function flowRulePermitsRead(readerLabel: FactLabel, targetLabel: FactLabel): boolean {
  if (targetLabel === 'public') return true
  return readerLabel === targetLabel
}

/** How many topics one part may apply to (`applies`). */
const MAX_APPLIES = 64

/** What a part sends to other topics, by topic: a program may name one several times, and gets its commands together. Anything else is refused. */
function appliesOf(applies: unknown, source: string): ReadonlyMap<string, TopicCommands['commands']> {
  const byTopic = new Map<string, TopicCommands['commands'][number][]>()
  if (applies === undefined) return byTopic
  const must = (holds: boolean): void => { if (!holds) throw new ProgramRejectedError('APPLY_INVALID', source) }
  must(Array.isArray(applies))
  for (const item of applies as readonly (Partial<TopicCommands> | null)[]) {
    const topic = item?.topic, commands = item?.commands
    must(typeof topic === 'string' && topic.length > 0 && topic !== source && Array.isArray(commands))
    const list = byTopic.get(topic!) ?? []
    for (const c of commands as readonly (Partial<TopicCommands['commands'][number]> | null)[]) {
      must(typeof c?.command === 'string' && c.command.length > 0 && c.command !== APPLY)
      list.push({ command: c!.command!, arguments: c!.arguments ?? {} })
    }
    if (list.length > 0) byTopic.set(topic!, list)
    must(byTopic.size <= MAX_APPLIES)
  }
  return byTopic
}

/** A domain's settled state as data (`DomainFoldEngine.exportState`). */
export interface DomainFoldState {
  /** `[topic, programHash or null, state]`, by topic. */
  readonly topics: readonly (readonly [string, string | null, unknown])[]
  /** `[topic, factId]`: each written topic's last accepted write (what `expects` names), by topic. */
  readonly lastOps: readonly (readonly [string, string])[]
  /** `[principalId, factId, effectiveTimeMs]`: each author's last accepted write, by principal id. */
  readonly authorLastOps: readonly (readonly [string, string, number])[]
  /**
   * The ids of the family facts this log folded as imports (ascending; absent when none): each one
   * folds once, however many imports carry it and whichever replica, checkpoint or reopen folds them.
   */
  readonly imported?: readonly string[]
  /** `[who, row]`: what guests have spent (`DomainRows.guests`; absent when nothing). */
  readonly guests?: readonly (readonly [string, Uint8Array])[]
  /** `[topic, what stands beside it]` (`DomainRows.own`; absent when nothing). */
  readonly own?: readonly (readonly [string, OwnTopic])[]
  /** `[map, [mark, entry id][]]`: what counted once, by the map it stands in (absent when there is none). */
  readonly once?: readonly (readonly [string, readonly (readonly [string, string])[]])[]
  /** `[topic, results]`: the results each topic keeps, oldest first, by topic (absent when none does). */
  readonly results?: readonly (readonly [string, TopicResults])[]
  /** `[topic, times]`: each topic's deadlines (absent when none has one). */
  readonly deadlines?: readonly (readonly [string, readonly number[]])[]
  /** `[receiver, rows]`: what waits for other domains and logs (`DomainRows.out`; absent when nothing). */
  readonly out?: readonly (readonly [string, readonly OutboxRow[]])[]
  /** `[topic, state]` of batch programs' topics, by topic (absent when none has one). */
  readonly trees?: readonly (readonly [string, TreeState | null])[]
}

/** The results a topic keeps, oldest first, and which number the first has among all it ever had. */
export interface TopicResults { readonly first: number; readonly kept: readonly WriteResult[] }

/**
 * Core Domain Fold Engine (§3.3, §3.4, §6.1–§6.5).
 *
 * Implements:
 *  - strict flow rule & domain isolation (`cross_domain_write`),
 *  - intra-batch deterministic ordering,
 *  - 3-layer sovereign fuel/gas (`SovereignFuelMeter` + `CostSchedule` + `perFactMaxFuel`),
 *  - built-in `outcome(FactId, PartIdx, Status, Usage)` lookup map,
 */
export class DomainFoldEngine {
  readonly domain: string
  readonly label: FactLabel
  /**
   * The log this fold belongs to: a family command enters it as itself only when it is the
   * command's home (the copy its target names, else the root), and an import never carries one of
   * its own commands, so no command reaches the fold both ways.
   */
  readonly logId: string
  /** The log's fork family root (`familyRootOf` its genesis), when known: family facts of another family are refused. */
  readonly familyRootLogId: string | undefined
  readonly #programs = new Map<string, DomainProgram>()
  readonly #batches = new Map<string, BatchDomainProgram>()
  /**
   * When each topic was first bound on-log (author time; `setBoundSince`): a command dated before it
   * finds the topic unbound (`TOPIC_UNBOUND_AT_TIME`), whatever binding this engine holds now and
   * whether or not the fold has reached the binding. Configuration from the log's authority, like
   * the bindings: not part of the state.
   */
  #boundSince = new SharedMap<number>()
  /** What the caller last brought the bindings to, as it noted it; a copy of this engine stands there too. */
  broughtTo: unknown = undefined
  /** By name, the last change of a batch program's binding that was tried here, and why that program couldn't take the topics over; null: it did. Whoever starts from a state says it anew. */
  followed: ReadonlyMap<string, { readonly revision: number; readonly refused: string | null; readonly form?: string | null | undefined }> = new Map()
  #at = noRows()
  readonly #outcomes = new Map<string, CommandOutcomeRecord>() // `${factId}:${index}` -> outcome
  #under: DomainFoldEngine | null = null // where the outcomes this one lacks are (`#copy`)
  readonly #costSchedule: CostSchedule
  readonly #shown: ShownCheck | undefined
  readonly #introducer: TopicIntroducer | undefined
  readonly #privateOutboxMarks: ((receiver: string, id: string, row: OutboxRow, targetTopic: string, ownLog: Uint8Array) => readonly Uint8Array[]) | undefined

  constructor(options: {
    readonly domain: string
    readonly label: FactLabel
    readonly logId: string
    readonly familyRootLogId?: string
    readonly costSchedule?: CostSchedule
    /** Without it an entry that shows something stops the fold: this host cannot judge it. */
    readonly shown?: ShownCheck
    /** Decides who may give a topic a reducer of its own. Without it nobody may. */
    readonly introducer?: TopicIntroducer
    /** Candidate dual-blind salt-derived `once` marks for private outbox rows (`docs/PROOFS_BY_DESIGN.md §3.3`). */
    readonly privateOutboxMarks?: (receiver: string, id: string, row: OutboxRow, targetTopic: string, ownLog: Uint8Array) => readonly Uint8Array[]
  }) {
    this.domain = options.domain
    this.label = options.label
    this.logId = options.logId
    this.familyRootLogId = options.familyRootLogId
    this.#costSchedule = options.costSchedule ?? DEFAULT_COST_SCHEDULE
    this.#shown = options.shown
    this.#introducer = options.introducer
    this.#privateOutboxMarks = options.privateOutboxMarks
    this.#programs.set(SOURCE_PROGRAM.hash, SOURCE_PROGRAM)
  }

  /** The topics whose programs run once for each command (`batchTopics` has the others). */
  get topics(): ReadonlySet<string> { return this.#at.topics }
  hasTopic(topic: string): boolean { return isTopic(this.#at, topic) }

  registerProgram(program: DomainProgram | BatchDomainProgram): void {
    // It stands in the state's root as bytes
    if (!/^[0-9a-f]{64}$/u.test(program.hash)) throw new Error(`PROGRAM_HASH_INVALID: ${program.hash}`)
    if ('bound' in program) this.#batches.set(program.hash, program)
    else this.#programs.set(program.hash, program)
  }

  /**
   * Bind `names` (topics, or templates) to a batch program, all at once. `states`: those that are another
   * one from now on, the first ones or converted ones. The others stay as they are.
   */
  bindBatch(names: readonly string[], programHash: string, states: Iterable<readonly [string, TopicTree]> = []): void {
    this.#left.clear()
    for (const name of names) this.#at.programs.set(name, programHash)
    for (const [topic, tree] of states) setTree(this.#at, topic, tree)
  }

  /** Whether commands to `topic` count only with their author's approval, as far as this engine's bindings say. */
  approves(topic: string): boolean {
    const hash = this.programAt(topic) ?? this.programAt(templateOf(topic, this.domain) ?? '') ?? ''
    return (this.#batches.get(hash) ?? this.#programs.get(hash))?.approves === true
  }

  /** Whose signatures `entry` holds beside its author's, as this engine's batch programs say: it has to name them (`LogEntry.signers`). */
  signersOf(entry: LogEntry): readonly Uint8Array[] {
    const command = this.#batchCommand(entry)
    return command?.input instanceof Uint8Array ? command.program.bound([command.input])[0]?.signers ?? [] : []
  }

  /** The topics of batch programs, in order, each with its state. Merges what was added first (`mergeAdds`). */
  async batchTopics(): Promise<(readonly [string, TopicTree])[]> {
    await this.mergeAdds()
    return this.#trees()
  }

  #trees(): (readonly [string, TopicTree])[] {
    return [...this.#at.states.keys()].flatMap(t => { const tree = this.#at.states.raw(t); return tree instanceof TopicTree ? [[t, tree] as const] : [] })
  }

  /** The state of a batch program's topic with all that was added to it; undefined where there is none. */
  async batchTopic(topic: string): Promise<TopicTree | undefined> {
    const tree = this.#at.states.raw(topic)
    if (!(tree instanceof TopicTree)) return undefined
    await this.#merged(topic, tree)
    return tree
  }

  /** While this engine folds: as it was when nothing in it waited to be merged (`mergeAdds`), so it has a root and can be exported. Never fold onto it. */
  get whole(): DomainFoldEngine { return this.#at.unmerged.size === 0 ? this : this.#whole! }
  #whole: DomainFoldEngine | null = null

  /** Merge what commands only added to topics. The state's root and an exported state need it. */
  async mergeAdds(names?: Iterable<string>): Promise<void> {
    for (const topic of [...names ?? this.#at.unmerged]) await this.#merged(topic, treeAt(this.#at, topic))
    for (const topic of [...this.#at.unmerged]) { const tree = treeAt(this.#at, topic); if (tree.merged) setTree(this.#at, topic, tree) }
  }

  /** The program `hash`. That of an introduced topic stands in the state, so an engine that took the state over from another one gets it with the first command that needs it. */
  async #programOf(hash: string, own: OwnTopic | undefined): Promise<DomainProgram | undefined> {
    const held = this.#programs.get(hash)
    if (held !== undefined || own?.programHash !== hash || this.#introducer === undefined) return held
    const program = await this.#introducer.program(own, this.domain)
    this.#programs.set(hash, program)
    return program
  }

  /** The topics above `topic` whose programs have a say in what is written there, the highest first. `note`: those that it looked at. */
  async #having(topic: string, own: (topic: string) => OwnTopic | undefined, note: (key: string) => void): Promise<readonly { readonly topic: string; readonly program: DomainProgram }[]> {
    const having: { topic: string; program: DomainProgram }[] = []
    for (const name of namesAbove(topic)) {
      note(programKey(name))
      const hash = this.hasTopic(name) ? this.#at.programs.get(name) : undefined
      if (hash === undefined || this.#batches.has(hash)) continue
      const program = await this.#programOf(hash, own(name))
      if (program === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: `TOPIC_PROGRAM_MISSING:${name}@${hash}` })
      if (program.phases !== undefined) having.unshift({ topic: name, program })
    }
    return having
  }

  async #merged(topic: string, tree: TopicTree): Promise<TreeState | null> {
    if (tree.merged) return tree.state
    const hash = this.programAt(topic), program = hash === undefined ? undefined : this.#batches.get(hash)
    if (program === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: `TOPIC_PROGRAM_MISSING:${topic}@${hash ?? 'unbound'}` })
    await tree.merge((state, adds) => program.merge(topic, state, adds))
    return tree.state
  }

  /** The program of `topic`, whether it is there or could be made. */
  programAt(topic: string): string | undefined {
    const own = this.#at.programs.get(topic), template = own === undefined ? templateOf(topic, this.domain) : undefined
    return template === undefined ? own : this.#at.programs.get(template)
  }

  bindInitial(topic: string, programHash: string, initialState: unknown = NO_STATE): void {
    this.#at.results.delete(topic)
    this.#left.clear()
    if (!this.hasTopic(topic)) this.#at.topics.add(topic)
    this.#at.programs.set(topic, programHash)
    this.#at.states.set(topic, firstState(initialState))
  }

  /**
   * Bind the names that fit `template` (`account/*`) to `programHash`. It is no topic and has no
   * state. Those made by it that nothing else binds (`exact`) and that run its last program go on
   * with this one, their state as it is. Once it is first bound, those that somebody introduced before with this very program are
   * its own from then on, as `rebind` takes over one that is named.
   */
  bindTemplate(template: string, programHash: string, exact: Pick<ReadonlySet<string>, 'has'> = NOTHING): void {
    const before = this.#at.programs.get(template)
    if (before === programHash) return
    this.#left.clear()
    this.#at.programs.set(template, programHash)
    if (before === undefined) for (const topic of [...this.topicsOf(template)]) {
      if (this.#at.own.get(topic)?.programHash === programHash && !exact.has(topic)) this.#at.own.delete(topic)
    }
    else for (const topic of [...this.topicsOf(template)]) {
      if (this.#at.programs.get(topic) !== before || exact.has(topic) || this.#at.own.has(topic)) continue
      this.#at.programs.set(topic, programHash)
    }
  }

  /** The topics whose names fit `template`, in order, whatever bound them. */
  * topicsOf(template: string): Generator<string, undefined> {
    for (const topic of this.#at.topics.with(template.slice(0, template.indexOf('*')))) if (templateOf(topic, this.domain) === template) yield topic
  }

  /** The bound template that makes `topic`, which isn't there yet. */
  instanceTemplate(topic: string): string | undefined {
    const template = this.hasTopic(topic) ? undefined : templateOf(topic, this.domain), hash = template === undefined ? undefined : this.#at.programs.get(template)
    return hash !== undefined && this.#programs.get(hash)?.instanceCommands?.length ? template : undefined
  }

  /**
   * Bind `topic` to another program outside a command (an on-log `bind` register changed). The
   * topic keeps its state when it has one, and starts from `initialState` when it has none.
   */
  rebind(topic: string, programHash: string, initialState: unknown = {}): void {
    if (this.#at.programs.get(topic) !== programHash) this.#left.clear()
    if (!this.hasTopic(topic)) this.#at.topics.add(topic)
    this.#at.programs.set(topic, programHash)
    this.#at.own.delete(topic)
    if (!this.#at.states.has(topic)) this.#at.states.set(topic, firstState(initialState))
  }

  /** Install a verified on-log migration atomically. */
  bindMigrated(topic: string, programHash: string, state: unknown): void {
    if (!this.hasProgram(programHash)) throw new ProgramRejectedError('UPGRADE_PROGRAM_MISSING')
    this.bindInitial(topic, programHash, state)
  }

  hasProgram(programHash: string): boolean {
    return this.#programs.has(programHash) || this.#batches.has(programHash)
  }

  /** All currently open outbox rows in this domain, by receiver key. */
  outboxRows(): ReadonlyMap<string, ReadonlyMap<string, OutboxRow>> { return this.#at.out }
  /** Currently recorded once-marks in this domain. */
  onceMarks(): OnceMarks { return this.#at.once }

  /** Every topic's state, by name (shared values: callers must not change them). */
  topicStates(copyValues = false): TopicState {
    return this.#at.states.snapshot(copyValues)
  }

  /** What stands beside a topic that somebody introduced, and all of those. */
  ownTopic(topic: string): OwnTopic | undefined { return this.#at.own.get(topic) }
  ownTopics(): ReadonlyMap<string, OwnTopic> { return this.#at.own.copy() }

  getBinding(topic: string): string | undefined {
    return this.#at.programs.get(topic)
  }

  /**
   * Tell the engine that the log first binds `topic` at author time `ms` (an on-log `bind`, known
   * before the fold reaches it): a command on it dated earlier is refused (`TOPIC_UNBOUND_AT_TIME`).
   */
  setBoundSince(topic: string, ms: number): void {
    this.#boundSince.set(topic, ms)
  }

  /** When `topic` was first bound on-log, as `setBoundSince` was told (undefined: from the genesis, or not told). */
  boundSince(topic: string): number | undefined {
    return this.#boundSince.get(topic)
  }

  /** The program hash each bound topic runs, as a write's `ctx.topicPrograms()` sees it: as it is now, the caller's own. */
  topicPrograms(): SharedMap<string> {
    return this.#at.programs.copy()
  }

  /** The topics whose names begin with `prefix`, in order. */
  topicsWith(prefix: string): Iterable<string> { return this.#at.topics.with(prefix) }

  /** The topics whose state, program or last write is another one than `then`, whatever else there is. Never reads a page. */
  changedSince(then: DomainRows): Set<string> {
    return new Set([...this.#at.states.changedSince(then.states), ...this.#at.programs.changedSince(then.programs), ...this.#at.writes.changedSince(then.writes)])
  }

  /** Load all of the state that is in storage. */
  async hydrate(): Promise<void> { await Promise.all([this.hydrateTopics(this.topics), this.#at.once.load()]) }

  /** Load the states and results of these topics, as far as they are in storage. */
  async hydrateTopics(names: Iterable<string>): Promise<void> {
    const pending = new Set<TopicPage>()
    for (const name of names) {
      for (const value of [this.#at.states.raw(name), this.#at.results.get(name)]) if (value instanceof TopicPage && !value.resident) pending.add(value)
    }
    await Promise.all([...pending].map(page => page.hydrate()))
  }

  getTopicState(topic: string): unknown {
    return this.#at.states.get(topic)
  }

  /** The fact id of `topic`'s last accepted write; `null` while no write changed it. */
  getTopicLastOp(topic: string): string | null {
    return this.#at.writes.get(topic) ?? null
  }

  /**
   * The topic and author heads as they are now. Facts change them only when a fact commits.
   */
  foldHeads(): DomainFoldHeads {
    return { topics: this.#at.writes.copy(), authors: this.#at.authors.copy(), known: true }
  }

  /** What came of a part. Its result is only with it while the topic keeps it, and is loaded (`hydrateTopics`). */
  getOutcome(factId: string, index: number): CommandOutcomeRecord | undefined {
    let outcome: CommandOutcomeRecord | undefined
    for (let engine: DomainFoldEngine | null = this; engine !== null && outcome === undefined; engine = engine.#under) outcome = engine.#outcomes.get(`${factId}:${index}`)
    const results = outcome === undefined ? undefined : this.#at.results.get(outcome.topic)
    const kept = results === undefined || (results instanceof TopicPage && !results.resident) ? undefined : residentValue(results).kept.findLast(r => r.factId === factId)
    return kept === undefined ? outcome : { ...outcome!, result: kept.result }
  }

  /** The newest results of `topic`'s commands, oldest first (shared values: callers must not change them). */
  getTopicResults(topic: string): readonly WriteResult[] {
    const results = this.#at.results.get(topic)
    return results === undefined ? [] : residentValue(results).kept
  }

  #deadlines: { readonly of: DomainRows['deadlines']; readonly times: readonly number[] } | null = null
  /** The deadlines of all topics, ascending. */
  get deadlines(): readonly number[] {
    const now = this.#at.deadlines
    if (now.size === 0) return []
    if (this.#deadlines === null || now.changedSince(this.#deadlines.of).next().done !== true) this.#deadlines = { of: now.copy(), times: [...new Set([...now].flatMap(([, times]) => times))].sort((a, b) => a - b) }
    return this.#deadlines.times
  }

  /** `getTopicResults` of every topic, as they are now. */
  topicResults(): (topic: string) => readonly WriteResult[] {
    const results = this.#at.results.copy()
    return topic => { const held = results.get(topic); return held === undefined ? [] : residentValue(held).kept }
  }

  listOutcomes(): readonly CommandOutcomeRecord[] {
    return [...(this.#under?.listOutcomes() ?? []), ...this.#outcomes.values()]
  }

  /**
   * The domain's settled state as data: each topic's binding, state and results.
   * `importState` puts it into a fresh engine. What came of the facts before it stays out, so that engine has no root to sign (`start` goes on with one that has).
   */
  exportState(): DomainFoldState {
    const topics: Array<readonly [string, string | null, unknown]> = []
    for (const topic of this.topics) topics.push([topic, this.#at.programs.get(topic) ?? null, this.#at.states.get(topic) ?? null])
    const trees = this.#trees()
    return {
      topics,
      lastOps: [...this.#at.writes],
      authorLastOps: this.#authorHeadEntries(),
      ...(this.#at.imported.size > 0 ? { imported: [...this.#at.imported] } : {}),
      ...(this.#at.own.size > 0 ? { own: [...this.#at.own] } : {}),
      ...(this.#at.guests.size > 0 ? { guests: [...this.#at.guests] } : {}),
      ...(this.#at.once.size > 0 ? { once: [...this.#at.once.entries()].map(([map, marks]) => [map, [...marks]] as const) } : {}),
      ...(this.#at.results.size > 0 ? { results: [...this.#at.results].map(([topic, results]) => [topic, residentValue(results)] as const) } : {}),
      ...(this.#at.deadlines.size > 0 ? { deadlines: [...this.#at.deadlines] } : {}),
      ...(this.#at.out.size > 0 ? { out: [...this.#at.out].map(([receiver, rows]) => [receiver, [...rows.values()]] as const) } : {}),
      ...(trees.length > 0 ? { trees: trees.map(([topic, tree]) => [topic, tree.state] as const) } : {}),
    }
  }

  /** What the domain holds now, for the tree that gives its root and for `changedSince`. */
  rows(): DomainRows { return copyRows(this.#at) }

  /** Go on from `rows` (its programs must be registered by the caller). */
  start(rows: DomainRows): void {
    this.#clear()
    this.#at = copyRows(rows)
    this.broughtTo = undefined
    this.followed = new Map()
  }

  /** How many entries this guest can still write in the window of `atMs`, and when the next one begins. */
  guestLeft(atMs: number, who: { readonly key: string; readonly account: string | null }, limits: GuestLimits): Pick<Spent, 'left' | 'again'> {
    return guestLeft(this.#at.guests, atMs, who, limits)
  }

  /** Whether this fold took family fact `factId` as an import (`DomainFoldState.imported`). */
  hasImported(factId: string): boolean {
    return this.#at.imported.has(factId)
  }

  #authorHeadEntries(): (readonly [string, string, number])[] {
    return Array.from(this.#at.authors, ([a, h]) => [a, h.opId, h.authorTimestampMs] as const)
  }

  /**
   * Put back the outcomes recorded with an exported state: a device keeping its own fold across
   * reopen (after `importState`), so the facts before it read as folded here.
   */
  restoreHistory(history: { readonly outcomes: readonly CommandOutcomeRecord[] }): void {
    for (const r of history.outcomes) this.#outcomes.set(`${r.factId}:${r.index}`, r)
  }

  #clear(): void {
    this.#left.clear()
    this.#at = { ...noRows(), topics: this.#at.topics, programs: this.#at.programs }
    this.#outcomes.clear()
    this.#under = null
    this.#whole = null
  }

  /** Put an exported state into this engine (its programs must be registered by the caller). */
  importState(state: DomainFoldState): void {
    this.#clear()
    for (const [topic, results] of state.results ?? []) this.#at.results.set(topic, results)
    for (const [topic, times] of state.deadlines ?? []) this.#at.deadlines.set(topic, times)
    for (const id of state.imported ?? []) {
      if (!HEX64.test(id)) throw new Error('FOLD_STATE_INVALID: imported lists fact ids')
      this.#at.imported.add(id)
    }
    for (const [topic, own] of state.own ?? []) this.#at.own.set(topic, own)
    for (const [who, row] of state.guests ?? []) this.#at.guests.set(who, row)
    for (const [, marks] of state.once ?? []) for (const [name, entry] of marks) this.#at.once.set(name, entry)
    for (const [receiver, rows] of state.out ?? []) this.#at.out.set(receiver, new Map(rows.map(row => [row.id, row])))
    for (const [topic, tree] of state.trees ?? []) this.#at.states.set(topic, new TopicTree(tree))
    for (const [topic, factId] of state.lastOps) this.#at.writes.set(topic, factId)
    for (const [principal, opId, authorTimestampMs] of state.authorLastOps) {
      if (!HEX64.test(principal)) throw new Error('FOLD_STATE_INVALID: authorLastOps is keyed by principal id')
      this.#at.authors.set(principal, { opId, authorTimestampMs })
    }
    for (const [topic, binding, value] of state.topics) {
      if (!this.hasTopic(topic)) this.#at.topics.add(topic)
      // A topic nothing was bound to has no state yet: its first binding brings the initial one
      if (binding === null && value === null) continue
      if (binding !== null) this.#at.programs.set(topic, binding)
      this.#at.states.set(topic, structuredClone(value))
    }
  }

  /**
   * Fold facts in log order, each judged at its own position. The state, outcomes and fuel are those
   * of folding them one by one; facts that share nothing run at once (docs/PARALLEL_FOLDS.md).
   * Facts given while others still fold go among them by `(author time, fact id)`, without waiting
   * for them; the caller gives none that belongs before one already folded.
   *
   * Rejects with `FoldInterruptedError` (and only with it) when folding a fact fails on a fault of
   * this device rather than with an outcome of the fact, and `recover` does not get past it: the
   * facts before it stay folded (`folded`), and nothing of it or after it is. `ahead` keeps showing
   * what does not depend on it, and a fold that goes on from there runs none of that again
   * (`FoldRow.basis`).
   */
  fold(rows: readonly FoldRow[], recover?: (interruption: FoldInterruptedError) => Promise<boolean>): Promise<readonly CommandOutcomeRecord[]> {
    if (rows.length === 0) return Promise.resolve([])
    return new Promise((resolve, reject) => {
      const left = this.#jobs.length === 0 ? new Map(this.#left) : null
      if (left !== null) {
        this.#left.clear()
        if (left.size === 0) this.#ahead = null
      }
      const call: FoldCall = { outcomes: [], facts: 0, left: rows.length, recover, resolve, reject }
      const held = this.#jobs.length
      let at = 0
      for (const row of rows) {
        const kept = left?.get(row.entry.id)
        const job: FoldJob = row.folded !== undefined ? { row, call, state: 'done', taken: true, run: { ...row.folded, outcomes: [...row.folded.outcomes], writes: keysOf(row.folded.change), reads: new Map(row.folded.reads) } } : kept !== undefined && kept.basis === row.basis ? { row, call, state: 'done', run: kept.run } : { row, call, state: 'waiting' }
        while (at < this.#jobs.length && (at >= held || inLogOrder(this.#jobs[at]!.row, row))) at++
        this.#jobs.splice(at++, 0, job)
      }
      this.#advance()
    })
  }

  /** Whether facts are being folded now. */
  get folding(): boolean {
    return this.#jobs.length > 0
  }

  /**
   * This engine with every finished fact that rests on nothing unfinished, folded as if the
   * unfinished ones had not arrived yet: what to show, and to go on from, while a long run holds
   * the log order up. The engine itself holds only what is folded in order. Never fold onto it.
   */
  get ahead(): DomainFoldEngine {
    return this.#ahead ?? this
  }

  /**
   * A copy of `ahead` to try facts on, one at a time. A fact that rests on what is not folded yet is
   * no outcome there: the fold rejects (`fact-unfinished`), before its programs run where the fact
   * says so itself.
   */
  trial(): DomainFoldEngine {
    const copy = this.ahead.#copy()
    copy.#missing = this.#open
    return copy
  }

  /** The work that batch programs say these entries may cost at most, in fuel: 0 for one that is refused before it runs, no end where the program finds none. */
  announced(entries: readonly LogEntry[]): number[] {
    const commands = entries.map(entry => this.#batchCommand(entry)), asked = new Map<BatchDomainProgram, Uint8Array[]>()
    for (const c of commands) if (c?.input instanceof Uint8Array) asked.set(c.program, [...asked.get(c.program) ?? [], c.input])
    const answers = new Map([...asked].map(([program, inputs]) => [program, program.bound(inputs)[Symbol.iterator]()]))
    return commands.map(c => {
      if (!(c?.input instanceof Uint8Array)) return 0
      const bound = answers.get(c.program)!.next().value as BatchCommandBound | null
      return bound === null ? Number.POSITIVE_INFINITY : bound.fuel
    })
  }

  /** Whether `entry` says of itself that it rests on a fact that is not folded yet (what its programs read besides shows when they run). */
  waits(entry: LogEntry): boolean {
    return this.#rests(this.#open, entry)
  }

  /** Whether a fact that is not folded yet may still change any of `topics`. */
  unfinished(topics: readonly string[]): boolean {
    return this.#open === 'all' || topics.some(t => (this.#open as ReadonlySet<string>).has(t))
  }

  /** Whether every fact that is not folded yet is one of `facts` or rests on one: until one of these is done, nothing more shows. */
  restsOn(facts: ReadonlySet<string>): boolean {
    if (this.#jobs.length === 0) return false
    const open = new Set<string>()
    let rests = false
    for (const [i, job] of this.#jobs.entries()) {
      // Nothing past these starts before the oldest is done, and that is one of `facts`
      if (i === FOLD_AHEAD) return true
      if (job.shown === true) continue
      const { plan } = job, ended = job.state === 'done' || job.state === 'failed'
      if (!facts.has(job.row.entry.id)) {
        if (!rests) return false
        // A barrier, one that runs alone, and one that doubted what it read wait for all before them
        const waits = plan == null || plan.alone || job.wary === true || plan.needs.some(k => open.has(k)) || plan.own.some(o => open.has(o.topic))
          || (ended && [...job.run!.reads.keys()].some(k => open.has(k)))
        if (!waits) return false
      }
      if (plan == null) return true
      rests = true
      for (const k of [...plan.claims, ...this.#changes(plan), ...(ended ? job.run!.writes : [])]) open.add(k)
    }
    return true
  }

  /** Called whenever its schedule moved on: a fact finished, stopped, or began to wait. A copy has none of its own. */
  moved: (() => void) | null = null

  #rests(open: ReadonlySet<string> | 'all', entry: LogEntry): boolean {
    if (open !== 'all' && open.size === 0) return false
    const plan = this.#planOf(entry)
    return open === 'all' || plan === null || plan.alone || plan.needs.some(k => open.has(k)) || plan.own.some(o => open.has(o.topic))
  }

  /** What the facts that are not folded yet may still write, as far as they say; `'all'` when one says nothing. */
  #open: ReadonlySet<string> | 'all' = NOTHING
  /** On a `trial`: what the engine it copies had `#open`. */
  #missing: ReadonlySet<string> | 'all' = NOTHING
  /** Facts the last fold finished behind the one it stopped at, by id. */
  readonly #left = new Map<string, { readonly run: FactRun; readonly basis: number }>()
  readonly #jobs: FoldJob[] = []
  #ahead: DomainFoldEngine | null = null
  #active = 0
  /** How often it was halted: what runs from before counts for nothing (`halt`). */
  #round = 0

  #stands(run: FactRun): boolean {
    for (const [key, value] of run.reads) if (!sameValue(valueIn(this.#at, key), value)) return false
    return true
  }

  #apply(run: FactRun, row: FoldRow): void {
    if ((run.change?.adds?.size ?? 0) > 0 && this.#at.unmerged.size === 0) this.#whole = this.#copy()
    if (run.change !== undefined) applyTo(this.#at, run.change)
    // Only with an accepted write, so that every device drops the same ones with the same entry
    if (run.change?.author != null) this.#at.once.pass(row.decidedMs ?? timeOf(row))
    // A withdrawn entry comes to nothing
    if (run.outcomes.length > 0) this.#at.history.add({ id: row.entry.id, seed: this.label === 'public' ? null : row.entry.seed, parts: run.outcomes.map(partOutcome) })
    for (const rec of run.outcomes) {
      // Its result is the topic's to keep, or to let go
      const { result, applies, ...outcome } = rec
      this.#outcomes.set(`${rec.factId}:${rec.index}`, result === undefined && applies === undefined ? rec : outcome)
    }
  }

  #start(job: FoldJob, base: DomainFoldEngine): void {
    const earlier = (job.run ?? job.row.folded)?.change
    const run: FactRun = { reads: new Map(), writes: [], outcomes: [] }
    job.state = 'running'
    job.run = run
    job.taken = false
    const round = this.#round
    this.#active++
    const end = (state: 'done' | 'failed', error?: unknown) => {
      job.state = state
      job.error = error
      if (round === this.#round) this.#active--
      this.#advance()
    }
    const missing = this.#missing, tried = missing === 'all' || missing.size > 0
    const unfinished = () => { throw new FoldInterruptedError({ reason: 'fact-unfinished' }) }
    const beforeWork = (doubted = false) => {
      if (doubted && this.#mayChange(job, run, true)) job.wary = true
      if (job.wary === true && this.#mayChange(job, run, true) || this.#mayChange(job, run) || (tried && [...run.reads.keys()].some(k => (missing as ReadonlySet<string>).has(k)))) unfinished()
    }
    void (async () => {
      if (tried && this.#rests(missing, job.row.entry)) unfinished()
      job.row.begin?.()
      try { await base.#foldFact(job.row, run, beforeWork) } finally {
        // Whatever came of it, it read what is not there yet
        if (tried && [...run.reads.keys()].some(k => (missing as ReadonlySet<string>).has(k))) unfinished()
      }
    })().then(() => {
      if (earlier !== undefined) keepSame(run, earlier)
      end('done')
    }, (error: unknown) => { end('failed', error) })
  }

  /**
   * Whether what `run` of `job` read so far is not what the facts before it leave, or may not be yet:
   * by what those still to finish are expected to write or, `whatever`, by anything they could.
   */
  #mayChange(job: FoldJob, run: FactRun, whatever = false): boolean {
    if (run.reads.size === 0) return false
    let cut: DomainRows | null = null
    const open = new Set<string>()
    for (const before of this.#jobs) {
      if (before === job) break
      if (before.shown === true) { if (before.run!.change !== undefined) applyTo(cut ??= copyRows(this.#at), before.run!.change) }
      else if (before.plan === null || whatever) return true
      else for (const k of [...before.plan === undefined ? [] : [...before.plan.claims, ...this.#changes(before.plan)], ...before.state === 'done' ? before.run!.writes : []]) open.add(k)
    }
    for (const [key, value] of run.reads) if (open.has(key) || !sameValue(valueIn(cut ?? this.#at, key), value)) return true
    return false
  }

  /**
   * Take `job` into `group` (or a new one), which starts from this engine's states: a command may
   * read what an earlier one of the group writes. `judged`: it is refused without a run. A page: that has to be loaded first. Null: it has to wait.
   */
  #join(group: BatchGroup | null, job: FoldJob, batch: BatchPlan, plan: FactPlan, free: (key: string) => boolean, sinceMs: number): BatchGroup | TopicPage | 'judged' | null {
    // Heads change only where a command counts, and that shows after the run
    if (!plan.needs.every(k => free(k) && (!k.includes('\0') || group?.claims.has(k) !== true))) return null
    if (group !== null && (plan.alone || group.jobs.some(j => j.plan?.alone === true))) return null
    const missing = this.#missing, { row } = job, run: FactRun = { reads: new Map(), writes: [], outcomes: [] }
    const { id: factId } = row.entry
    if ((missing === 'all' || missing.size > 0) && this.#rests(missing, row.entry)) {
      job.state = 'failed'
      job.run = run
      job.error = new FoldInterruptedError({ reason: 'fact-unfinished' })
      job.final = true
      return 'judged'
    }
    const note = (key: string): void => { run.reads.set(key, valueIn(this.#at, key)) }
    let refused: string | null
    let batchShown: BatchShownState | undefined
    try {
      refused = this.#refusedBefore(row, batch, note)
      if (refused === null && row.entry.shown.length > 0) {
        if (this.#shown === undefined) {
          job.state = 'failed'
          job.run = run
          job.error = new FoldInterruptedError({ reason: 'host-fault', detail: 'SHOWN_CHECK_MISSING' })
          job.final = true
          return 'judged'
        }
        const checked = this.#checkBatchShown(row, note)
        if (typeof checked === 'string') refused = checked
        else batchShown = checked
      }
    } catch (error) {
      if (error instanceof TopicPageMiss) return error.page
      throw error
    }
    if (refused !== null) {
      run.outcomes.push({ factId, index: batch.index, topic: batch.topic, status: 'rejected', reason: refused, usage: ZERO_USAGE, totalFuel: 0 })
      job.run = run
      job.state = 'done'
      job.taken = false
      return 'judged'
    }
    const seen = batch.bound.uses.filter(u => u.how !== 'add' && group?.claims.has(u.name) !== true).map(u => [u.name, treeAt(this.#at, u.name)] as const)
    // Something that is finished already changed one of its topics after another of the group read it
    if (seen.some(([t, tree]) => { const held = group?.topics.get(t); return held !== undefined && !held.same(tree) })) return null
    group ??= { program: batch.program, jobs: [], shown: [], topics: new Map(), claims: new Set(), sinceMs }
    for (const u of batch.bound.uses) if (u.how !== 'add' && !group.topics.has(u.name)) group.topics.set(u.name, treeAt(this.#at, u.name))
    for (const k of plan.claims) group.claims.add(k)
    group.jobs.push(job)
    group.shown.push(batchShown)
    job.run = run
    return group
  }

  /** The record by which `row` is shown this: `held`, what the domain has of that source, as long as the log's authority still has the rule it began by. Undefined: it goes by no such source. */
  #sourceFor({ rules }: FoldRow, { of }: ShownRows, held: unknown): unknown {
    if (typeof of !== 'string') return undefined
    const rule = rules.source?.(of)
    return rule === undefined ? held : rule === null ? undefined : this.#shown!.source(rule, held)?.record
  }

  /** Check `entry.shown` parts for a batch command before the batch program runs. */
  #checkBatchShown(row: FoldRow, note: (key: string) => void): BatchShownState | string {
    const given: Given[] = [], records = new Map<string, unknown>(), topics = new Set<string>(), bindings = new Map<string, string>()
    const marks = new Set(requestMarks(row, row.entry)), addedMarks: string[] = []
    for (const shown of row.entry.shown) {
      const topic = typeof shown.of === 'string' ? SOURCE_TOPICS + shown.of : null
      if (topic !== null) note(topic)
      const held = topic === null ? undefined : records.has(topic) ? records.get(topic) : this.hasTopic(topic) ? this.#at.states.get(topic) : undefined
      const taken = this.#shown!.take(shown, this.#sourceFor(row, shown, held), clockOf(row), mayOf(row, shown))
      if ('refused' in taken) return taken.refused
      if (taken.ended) return 'shown:ended'
      for (const taking of taken.takes) {
        const name = markName(taking)
        note(onceKey(name))
        if (marks.has(name) || this.#at.once.get(name) !== null) return 'shown:taken'
        marks.add(name)
        addedMarks.push(name)
      }
      if (topic !== null && taken.record !== held) {
        if (!this.hasTopic(topic)) { topics.add(topic); bindings.set(topic, SOURCE_PROGRAM.hash) }
        records.set(topic, taken.record)
      }
      given.push(taken.given)
    }
    return { given, records, topics, bindings, marks: addedMarks }
  }

  /** Why the domain refuses an entry with nothing but a batch program's command before it runs, or null. */
  #refusedBefore(row: FoldRow, batch: BatchPlan, note: (key: string) => void): string | null {
    const { entry } = row, assumed = (entry.says.length > 0 ? 'ENTRY_SAYS' : null) ?? this.#refusedRequest(row, entry, note) ?? this.#refusedClock(entry, note) ?? this.#failedExpectation(entry.expects, note)
    return assumed ?? this.#refusedBatch(row, batch)
  }

  /** Why nothing writes `topic` here at the place of `row`, or null: it is in another domain there, which began since or hadn't begun yet (docs/ONE_TREE.md). */
  #elsewhere(row: FoldRow, topic: string): string | null {
    const domain = row.rules.domainOf?.(topic) ?? this.domain
    return domain === this.domain ? null : `TOPIC_IN_DOMAIN:${topic}:${domain}`
  }

  /** Why the program `hash` doesn't answer for `topic` at the place of `row`, or null: a law that the topic is held to isn't shown of it, or no longer. */
  #unshown(row: FoldRow, topic: string, hash: string): string | null {
    return row.rules.unshown?.(topic, hash) === true ? `PROGRAM_NOT_SHOWN:${topic}` : null
  }

  /** Why it refuses the command itself, or null. */
  #refusedBatch(row: FoldRow, batch: BatchPlan): string | null {
    const { entry } = row
    for (const { name, how } of batch.bound.uses) {
      const elsewhere = how === 'read' ? null : this.#elsewhere(row, name)
      if (elsewhere !== null) return elsewhere
    }
    if (batch.refused !== undefined) return batch.refused
    const unshown = this.#unshown(row, batch.topic, batch.program.hash)
    if (unshown !== null) return unshown
    if (batch.program.approves === true && !entry.approved) return `ENTRY_NEEDS_APPROVAL:${batch.topic}`
    const { by: authorHex } = entry
    // Without a key nobody can tell whether it signed. The log has those of all whom the entry names
    if (batch.bound.signers.length > 0) {
      const named = new Set([authorHex, ...entry.signers.map(bytesToHex)])
      if (batch.bound.signers.some(id => !named.has(bytesToHex(id)))) return `ENTRY_NEEDS_KEY:${batch.topic}`
    }
    const since = this.#boundSince.get(this.#at.programs.has(batch.topic) ? batch.topic : templateOf(batch.topic, this.domain) ?? '')
    if (since !== undefined && placeOf(row) < since) return `TOPIC_UNBOUND_AT_TIME:${batch.topic}`
    // Who may do what is the program's to say, so nobody can freeze through the page what somebody has in it
    return batch.bound.fuel > row.rules.fuel(batch.topic) ? 'FACT_FUEL_EXCEEDED' : null
  }

  /** Look at `job` again once `loading`, what it is judged by, is there. */
  #load(job: FoldJob, loading: Promise<unknown>): void {
    job.state = 'running'
    const round = this.#round
    this.#active++
    void loading.then(() => { job.state = 'waiting' }, (error: unknown) => {
      job.state = 'failed'
      job.run = { reads: new Map(), writes: [], outcomes: [] }
      job.error = error
    }).then(() => {
      if (round === this.#round) this.#active--
      this.#advance()
    })
  }

  #startBatch(group: BatchGroup): void {
    const earlier = group.jobs.map(job => job.row.folded?.change)
    for (const job of group.jobs) { job.state = 'running'; job.taken = false; delete job.final }
    const round = this.#round
    this.#active++
    // The states as they are after the commands done so far, of the topics any of them reads or writes
    const now = new Map(group.topics)
    let done = 0
    void (async () => {
      const states = new Map<string, TreeState | null>()
      for (const [topic, tree] of group.topics) states.set(topic, await this.#merged(topic, tree))
      const commands = group.jobs.map(({ row, plan }, i) => batchCommandOf(row, plan!.batch!.topic, plan!.batch!.input, group.shown[i]?.given))
      // One that may not run ends the run before it
      let held: { readonly error: unknown } | null = null
      for (const [i, { row }] of group.jobs.entries()) {
        try { row.begin?.() } catch (error) {
          commands.length = i
          held = { error }
          break
        }
      }
      if (commands.length > 0) await group.program.run(commands, states, group.sinceMs, result => {
        const job = group.jobs[done]!, shown = group.shown[done], { id: factId, by } = job.row.entry, { index, topic, bound: { uses } } = job.plan!.batch!, run = job.run!
        const accepted = result.code === 'accepted', next = new Map<string, unknown>(), adds = new Map<string, Uint8Array[]>()
        for (const u of uses) if (u.how !== 'add') run.reads.set(u.name, now.get(u.name)!)
        for (const [name, state] of result.states) next.set(name, new TopicTree(state))
        for (const [name, add] of result.adds) if (!next.has(name)) adds.set(name, [...adds.get(name) ?? [], add])
        if (accepted && shown !== undefined) for (const [name, record] of shown.records) next.set(name, record)
        run.outcomes.push({ factId, index, topic, status: accepted ? 'accepted' : 'rejected', ...(accepted ? {} : refusedBy(topic, result)), usage: ZERO_USAGE, totalFuel: result.fuel, ...(result.answer.length > 0 ? { answer: result.answer } : {}) })
        if (accepted || next.size > 0 || adds.size > 0) {
          const written = accepted ? [...uses.filter(u => u.how === 'write').map(u => u.name), ...(shown !== undefined ? shown.records.keys() : [])] : []
          const marks = accepted ? [...requestMarks(job.row, job.row.entry), ...(shown?.marks ?? [])] : []
          run.change = {
            head: { opId: factId, authorTimestampMs: timeOf(job.row) }, author: accepted ? by : null, states: next, adds, written,
            topics: accepted && shown !== undefined ? shown.topics : NOTHING, bindings: accepted && shown !== undefined ? shown.bindings : new Map(),
            results: [], importedId: null, marks,
          }
          const before = earlier[done]
          if (before !== undefined) keepSame(run, before)
          for (const [name, tree] of run.change.states) if (tree instanceof TopicTree) now.set(name, tree)
          for (const [name, added] of run.change.adds!) if (now.has(name)) now.set(name, now.get(name)!.with(added))
        }
        run.writes = keysOf(run.change)
        job.state = 'done'
        done++
      })
      if (done < commands.length) throw new Error('BATCH_RUN_INCOMPLETE')
      if (held !== null) throw held.error
    })().catch((error: unknown) => {
      // It stopped at one of them; those after it did not run
      for (const [i, job] of group.jobs.slice(done).entries()) { job.state = i === 0 ? 'failed' : 'waiting'; if (i === 0) job.error = error }
    }).then(() => {
      if (round === this.#round) this.#active--
      this.#advance()
    })
  }

  /** Get past the fault a run failed on (fetch what it lacked), then run it again; else it is final. */
  #recover(job: FoldJob): void {
    const interruption = interruptionOf(job.error, job.row.entry.id, undefined)
    if (job.call.recover === undefined) { job.final = true; return }
    job.state = 'running'
    const round = this.#round
    this.#active++
    void job.call.recover(interruption).catch(() => false).then(recovered => {
      if (round === this.#round) this.#active--
      job.state = recovered ? 'waiting' : 'failed'
      job.final = !recovered
      this.#advance()
    })
  }

  /** Commit what is finished in log order, show what is finished ahead of it, and start what can run. */
  #advance(): void {
    const jobs = this.#jobs
    for (let head = jobs[0]; head !== undefined && head.state === 'done' && this.#stands(head.run!); head = jobs[0]) {
      const { call, run, row } = head
      this.#apply(run!, row)
      call.outcomes.push(...run!.outcomes)
      jobs.shift()
      row.committed?.(head.taken === true ? row.folded! : { reads: run!.reads, outcomes: run!.outcomes, ...(run!.change !== undefined ? { change: run!.change } : {}) })
      if (!head.told) row.shown?.(run!.outcomes)
      if (row.withdrawn !== true) call.facts++
      if (--call.left === 0) call.resolve(call.outcomes)
    }
    let ahead: DomainFoldEngine | null = null
    const blocked = new Set<string>()
    let all = false, finished = true
    const tried = this.#missing === 'all' || this.#missing.size > 0
    let group: BatchGroup | null = null, judged = false, sinceMs = 0
    const free = (keys: Iterable<string>) => { for (const k of keys) if (blocked.has(k) || group?.claims.has(k) === true) return false; return true }
    for (let i = 0; i < jobs.length; i++) {
      if (i === FOLD_AHEAD) { all = true; break }
      const job = jobs[i]!, base = ahead ?? this
      job.shown = false
      const above = i === 0 && job.state === 'waiting' && job.plan == null ? this.#unloadedAbove(job.row.entry) : []
      if (above.length > 0) { this.#load(job, this.#loadPrograms(above)); all = true; break }
      const plan = job.plan ??= this.#planAt(i)
      if (plan === null && i > 0) { delete job.plan; all = true; break }
      const ended = job.state === 'done' || job.state === 'failed'
      // It read what an unfinished fact may still write: whether it stands shows once that is done
      const open = ended && !free(job.run!.reads.keys())
      const stands = ended && !open && base.#stands(job.run!)
      if (job.state === 'done' && stands && i > 0) {
        ahead ??= this.#copy()
        ahead.#apply(job.run!, job.row)
        job.shown = true
        if (!job.told) { job.told = true; job.row.shown?.(job.run!.outcomes) }
        sinceMs = clockOf(job.row)
        continue
      }
      // It stopped before costly work (`beforeWork`), for what is finished now
      const early = job.state === 'failed' && !open && job.error instanceof FoldInterruptedError && job.error.reason === 'fact-unfinished' && !tried
      if (job.state === 'failed' && stands && !early && !job.final) this.#recover(job)
      else if ((job.state === 'waiting' || (ended && !open && !stands)) && plan?.batch !== undefined) {
        const base = ahead ?? this
        if (group === null || group.program === plan.batch.program) {
          const joined = base.#join(group, job, plan.batch, plan, k => !blocked.has(k), sinceMs)
          if (joined instanceof TopicPage) this.#load(job, joined.hydrate())
          if (joined === 'judged' || joined instanceof TopicPage) { judged = true; break }
          if (joined !== null) { group = joined; finished = false; sinceMs = clockOf(job.row); continue }
        }
      } else if (job.state === 'waiting' || early || (ended && !open && !stands)) {
        if (this.#active < FOLD_RUNS && (job.wary !== true || finished) && (plan === null || ((!plan.alone || i === 0) && free(plan.needs) && free(plan.own.map(o => o.topic))))) {
          delete job.final
          // A run keeps the view it started from, however far the view ahead goes on meanwhile
          this.#start(job, ahead === null ? this : ahead.#copy())
        }
      }
      if (plan === null) { all = true; break }
      finished = false
      for (const k of plan.claims) blocked.add(k)
      for (const k of this.#changes(plan)) blocked.add(k)
      if (job.state === 'done') for (const k of job.run!.writes) blocked.add(k)
    }
    if (group !== null) {
      this.#startBatch(group)
      for (const k of group.claims) blocked.add(k)
    }
    if (judged) { this.#advance(); return }
    this.#ahead = ahead
    // Where a fact stopped, what it would have changed is not known
    for (const job of jobs) if (job.state === 'failed') for (const o of job.plan?.own ?? []) blocked.add(o.topic)
    this.#open = all ? 'all' : blocked
    this.moved?.()
    const head = jobs[0]
    if (head === undefined) return
    // Stopped: what still runs behind it may finish and show first
    if (head.state !== 'failed' || !head.final || this.#active > 0) return
    this.#stop(head.error)
  }

  /**
   * Stops at its first unfinished fact, as where that lacks something: its calls reject with `fact-unfinished`, and what is finished behind it stays shown.
   * What still runs goes on for nobody here; a derivation in it is there for whoever asks for it next (`DerivationTable`).
   */
  halt(): void {
    if (this.#jobs.length === 0) return
    this.#round++
    this.#active = 0
    this.#stop(new FoldInterruptedError({ reason: 'fact-unfinished' }))
  }

  /** Ends every fold going on at the oldest unfinished fact, which `error` stopped. */
  #stop(error: unknown): void {
    const jobs = this.#jobs, head = jobs[0]!
    const calls = new Set(jobs.map(j => j.call))
    const behind: PendingStep[] = []
    for (const job of jobs.slice(1)) {
      const id = job.row.entry.id
      if (job.state === 'done' && job.told && job.row.basis !== undefined) this.#left.set(id, { run: job.run!, basis: job.row.basis })
      if (job.state === 'failed' && job.final && job.error instanceof FoldInterruptedError && job.error.derivation !== undefined) behind.push({ factId: id, derivation: job.error.derivation })
    }
    jobs.length = 0
    const factId = head.row.entry.id
    for (const call of calls) call.reject(new FoldInterruptedError({ ...interruptionOf(error, factId, { facts: call.facts, outcomes: call.outcomes }), behind, cause: error }))
  }

  /**
   * Whether each command of a program left its state as it was the last time (`keep`), of this engine
   * and its copies. Those after one that did, on its topic, do not wait
   * for it: where it changes the state after all, they run again.
   */
  #keeps = new Map<string, boolean>()

  /** The topics whose state `plan` is expected to change. */
  #changes(plan: FactPlan): readonly string[] {
    return plan.own.filter(o => this.#keeps.get(o.command) !== true).map(o => o.topic)
  }

  /** The first command of `entry` to a topic of a batch program, and that program. Beside others it runs in `#foldFact`. */
  #batchCommand(entry: LogEntry): BatchAsked | null {
    if (this.#batches.size === 0) return null
    for (const [index, { topic, input }] of entry.commands.entries()) {
      const program = this.#batches.get(this.programAt(topic) ?? '')
      if (program !== undefined) return { program, index, topic, input }
    }
    return null
  }

  #batchOf(entry: LogEntry, known: BatchCommandBound | null | undefined): FactPlan | null {
    const command = this.#batchCommand(entry)
    if (command === null || entry.commands.length !== 1 || this.#mayHave(command.topic) !== false) return null
    const batch = this.#boundOf(command, known), once = askedOnce(entry), used = batch.refused === undefined ? batch.bound.uses : [], changed = used.filter(u => u.how !== 'read').map(u => u.name)
    const shownNeeds: string[] = [], shownClaims: string[] = []
    let shownAlone = false
    for (const { of, word, rows } of entry.shown) {
      if (typeof of === 'string') {
        const name = SOURCE_TOPICS + of
        shownNeeds.push(name)
        if (word !== null) { shownClaims.push(name, headKey(name)); shownAlone = true }
      }
      if (rows.some(r => r.taker !== null)) shownAlone = true
    }
    return {
      alone: shownAlone,
      needs: [...used.filter(u => u.how !== 'add').map(u => u.name), ...entry.expects.map(e => headKey(e.topic)), ...once, ...shownNeeds],
      claims: [...once, ...changed, ...used.filter(u => u.how === 'write').map(u => headKey(u.name)), ...shownClaims, authorKey(entry.by), HEADS],
      own: [],
      batch,
    }
  }

  /** What a command of a batch program says of itself: it names everything it uses. */
  #boundOf({ program, index, topic, input: given }: BatchAsked, known?: BatchCommandBound | null): BatchPlan {
    const input = given instanceof Uint8Array ? given : new Uint8Array(), bound = known !== undefined ? known : given instanceof Uint8Array ? program.bound([input])[0] : null, uses = bound?.uses ?? []
    const refused = bound == null ? 'program:work_limit' : !uses.some(u => u.name === topic) ? 'topic:not_named' : uses.some(u => this.programAt(u.name) !== program.hash) ? 'topic:other_program' : undefined
    return { program, index, topic, input, bound: bound ?? { fuel: 0, uses: [], signers: [] }, ...(refused !== undefined ? { refused } : {}) }
  }

  /** The plan of job `at`. The program is asked about all commands in reach at once. */
  #planAt(at: number): FactPlan | null {
    const command = this.#batchCommand(this.#jobs[at]!.row.entry)
    if (command !== null && this.#jobs[at]!.bound === undefined) {
      const asked = this.#jobs.slice(at, FOLD_AHEAD).flatMap(job => {
        const c = job.plan !== undefined || job.bound !== undefined ? null : this.#batchCommand(job.row.entry)
        return c?.program === command.program && c.input instanceof Uint8Array ? [{ job, input: c.input }] : []
      })
      if (asked.length > 1) for (const [i, bound] of command.program.bound(asked.map(a => a.input)).entries()) asked[i]!.job.bound = bound
    }
    const { row, bound } = this.#jobs[at]!
    return this.#planOf(row.entry, bound, this.#guestOf(row) !== undefined)
  }

  /** Who writes `row` as a guest that is counted, or undefined. An entry for batch programs alone is not: they count by themselves (docs/FINALITY.md, "Guest limits"). */
  #guestOf(row: FoldRow): (GuestStanding & { readonly limits: GuestLimits }) | undefined {
    const writing = writingOf(row.entry)
    if (this.#batches.size > 0 && writing.commands.every(c => this.#batches.has(this.programAt(c.topic) ?? ''))) return undefined
    const topic = writing.commands[0]?.topic, guest = topic === undefined ? undefined : row.rules.admit(writing, topic)?.guest
    return guest?.limits === undefined ? undefined : { ...guest, limits: guest.limits }
  }

  /** Whether a topic above this one has a say in what is written to it. Undefined: a program of theirs isn't loaded yet. */
  #mayHave(topic: string): boolean | undefined {
    let may: boolean | undefined = false
    for (const name of namesAbove(topic)) {
      const hash = this.hasTopic(name) ? this.#at.programs.get(name) : undefined
      if (hash === undefined || this.#batches.has(hash)) continue
      const program = this.#programs.get(hash)
      if (program === undefined) may = undefined
      else if (program.phases !== undefined) return true
    }
    return may
  }

  /**
   * The topics above the one command of `entry`, for a batch program, where it takes their programs to tell whether one has a say. An engine that took a
   * state over hasn't all of them loaded (`#programOf`), and it must not judge the entry another way than one that has: not every refusal comes first in both.
   */
  #unloadedAbove(entry: LogEntry): readonly string[] {
    const command = entry.commands.length === 1 ? this.#batchCommand(entry) : null
    if (command === null || this.#mayHave(command.topic) !== undefined) return []
    return [...namesAbove(command.topic)].filter(name => { const hash = this.hasTopic(name) ? this.#at.programs.get(name) : undefined; return hash !== undefined && !this.hasProgram(hash) })
  }

  async #loadPrograms(topics: readonly string[]): Promise<void> {
    for (const topic of topics) {
      const hash = this.#at.programs.get(topic)!
      if (await this.#programOf(hash, this.#at.own.get(topic)) === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: `TOPIC_PROGRAM_MISSING:${topic}@${hash}` })
    }
  }

  /** What `entry` says of itself, or `null` for a barrier. `counted`: a guest wrote it. */
  #planOf(entry: LogEntry, bound?: BatchCommandBound | null, counted = false): FactPlan | null {
    const batch = this.#batchOf(entry, bound)
    if (batch !== null) return batch
    if (entry.takes !== null) return null
    let alone = false
    const own: { topic: string; command: string }[] = [], once = askedOnce(entry)
    const needs = new Set<string>(once), claims = new Set<string>([authorKey(entry.by), HEADS, ...once])
    const beside = this.#batchCommand(entry)
    if (beside !== null) {
      const { refused, bound: { uses } } = this.#boundOf(beside)
      for (const { name, how } of refused === undefined ? uses : []) {
        if (how !== 'add') needs.add(name)
        if (how !== 'read') claims.add(name)
        if (how === 'write') claims.add(headKey(name))
      }
    }
    for (const { topic, command } of entry.commands) {
      for (const name of namesAbove(topic)) {
        const hash = this.#at.programs.get(name)
        if (hash === undefined || this.#batches.has(hash)) continue
        const program = this.#programs.get(hash)
        if (program === undefined) return null
        if (program.phases === undefined) continue
        if (program.parallel !== true) alone = true
        for (const phase of program.phases) own.push({ topic: name, command: `${hash}\0${phase}` })
      }
      if (this.#batches.has(this.programAt(topic) ?? '')) continue
      const made = !this.hasTopic(topic), name = made ? templateOf(topic, this.domain) : topic, hash = name === undefined ? undefined : this.#at.programs.get(name)
      // No topic, and none that this command could make: it is refused, or an earlier fact makes it
      if (made && hash === undefined) { own.push({ topic, command: '' }); continue }
      const program = this.#programs.get(hash ?? '')
      if (program === undefined) return null
      if (program.parallel !== true) alone = true
      claims.add(headKey(topic))
      // Only what lists all topics or programs waits for it
      if (made) for (const k of [programKey(topic), NAMES, PROGRAMS]) claims.add(k)
      own.push({ topic, command: `${program.hash}\0${command}` })
    }
    for (const e of entry.expects) needs.add(headKey(e.topic))
    // Guests' entries count one after the other
    if (counted) for (const keys of [needs, claims]) keys.add(GUESTS)
    // Who goes by a root that a record holds waits for those that bring one, and for no other reader
    for (const { of, word } of entry.shown) if (typeof of === 'string') { if (word === null) needs.add(SOURCE_TOPICS + of); else own.push({ topic: SOURCE_TOPICS + of, command: BRINGS }) }
    for (const { topic, command } of own) if (command === BRINGS) claims.add(headKey(topic))
    return { alone, needs: [...needs], claims: [...claims], own }
  }

  /** Why what the author relied on doesn't hold here (`ASSUMPTION_FAILED:<topic>`), or null. */
  #failedExpectation(expects: readonly EntryExpectation[], note: (key: string) => void): string | null {
    for (const e of expects) {
      note(headKey(e.topic))
      note(programKey(e.topic))
      // One that a command could still make has no last write
      const known = this.hasTopic(e.topic) ? e.topic : templateOf(e.topic, this.domain)
      if (known !== undefined && known !== e.topic) note(programKey(known))
      if (known === undefined || !(this.hasTopic(known) || this.#at.programs.has(known)) || (this.#at.writes.get(e.topic) ?? null) !== e.entry) return `ASSUMPTION_FAILED:${e.topic}`
    }
    return null
  }

  /** How much older than its date the clock of an entry may be that writes these topics: 0 where none of them allows one. Those that don't are given the date, and leave the others alone. */
  clockBehindMs(topics: readonly string[]): number {
    const most = topics.map(topic => this.#programs.get(this.programAt(topic) ?? '')?.clockBehindMs ?? 0).filter(ms => ms > 0)
    return most.length === 0 ? 0 : Math.min(...most)
  }

  /** Why the clock that `written` saw is too old for what it writes, or null. */
  #refusedClock(written: LogEntry, note: (key: string) => void): string | null {
    if (written.clock === null) return null
    for (const { topic } of written.commands) {
      const name = this.#at.programs.has(topic) ? topic : templateOf(topic, this.domain) ?? topic, hash = this.#at.programs.get(name)
      note(programKey(name))
      // It is refused for that, or this device lacks the program and can't decide
      if (hash === undefined || !(this.#programs.has(hash) || this.#batches.has(hash))) continue
      const most = this.clockBehindMs([topic])
      if (most > 0 && written.head.at! - written.clock > most) return `CLOCK_BEHIND:${topic}`
    }
    return null
  }

  /** Why the request of `writing` can't count, if it may count only once. */
  #refusedRequest(row: FoldRow, writing: LogEntry, note: (key: string) => void): string | null {
    for (const mark of requestMarks(row, writing)) {
      const refused = onceRefusal(writing.request!, timeOf(row))
      if (refused !== null) return refused
      note(onceKey(mark))
      const counted = this.#at.once.get(mark)
      if (counted !== null) return `operation:counted:${counted}`
    }
    return null
  }

  /** Why `row` can't take `taken` over from another log of the family, or null. */
  #refusedTaking(row: FoldRow, taken: LogEntry, note: (key: string) => void): string | null {
    const { entry, rules } = row
    if (this.familyRootLogId !== undefined && taken.family !== this.familyRootLogId) return `FAMILY_IMPORT_TARGET:${taken.id}`
    // A log's own entry is never taken over into it: held as itself, it never applies twice
    if (bytesToHex(taken.head.log) === this.logId) return `FAMILY_IMPORT_OWN:${taken.id}`
    // It folds once here, as the first one that takes it over (a checkpoint carries which were)
    note(importKey(taken.id))
    if (this.#at.imported.has(taken.id)) return `FAMILY_IMPORT_DUPLICATE:${taken.id}`
    // Taking over is writing: whoever does it writes each topic as a joined member, never as a guest
    for (const { topic } of taken.commands) {
      const standing = rules.admit(entry, topic)
      if (standing === null || standing.guest !== undefined || standing.joins !== undefined) return `UNAUTHORIZED_IMPORT:${topic}`
    }
    return null
  }

  /** Run one fact's programs on this engine's state into `run`: nothing changes until it commits. */
  async #foldFact(row: FoldRow, run: FactRun, beforeWork: () => void): Promise<void> {
    /** The run reads `key`, as it is at `cut`. */
    const note = (key: string, cut: DomainRows = this.#at): void => {
      const value = valueIn(cut, key)
      run.reads.set(key, run.reads.has(key) && !sameValue(run.reads.get(key), value) ? TORN : value)
    }
    // One taken over from another log is folded as its author's, at the place of the entry that takes it
    const { entry, rules } = row, { id: factId } = entry, taken = entry.takes?.entry ?? null, writing = writingOf(entry)
    for (;;) {
      run.reads.clear()
      const outcomes = run.outcomes
      outcomes.length = 0
      let fuelUsed = 0
      // Only a deterministic outcome of the fact is committed. Anything else that goes wrong while
      // folding it is a fault of this device (a missing content node, a crashed sandbox, a failed
      // fetch): the fold stops before it with nothing of it committed, and the fact stays pending
      // until a retry gets past the fault. Committing a refusal here would split replicas that
      // lack something from replicas that do not.
      try {
        const { by: authorHex } = writing, effectiveTimeMs = timeOf(row)
        if (row.withdrawn === true) {
          const marks = requestMarks(row, entry)
          for (const mark of marks) { note(onceKey(mark)); if (this.#at.once.get(mark) !== null) return }
          run.change = { head: { opId: factId, authorTimestampMs: effectiveTimeMs }, author: null, states: new Map(), written: [], topics: NOTHING, bindings: new Map(), results: [], importedId: null, marks }
          run.writes = keysOf(run.change)
          return
        }
        const refusal = entry.wrong !== null ? `ENTRY_VALUE_WRONG:${entry.wrong}` : (taken === null ? null : this.#refusedTaking(row, taken, note)) ?? this.#refusedRequest(row, writing, note) ?? this.#refusedClock(taken ?? entry, note) ?? this.#failedExpectation(writing.expects, note)
        if (refusal !== null) {
          for (const [index, { topic }] of (entry.wrong !== null ? [{ topic: '' }] : writing.commands).entries()) outcomes.push({ factId, index, topic, status: 'rejected', reason: refusal, usage: ZERO_USAGE, totalFuel: 0 })
          return
        }

        // A guest's entry is counted before anything of it runs, by the time that counts in this domain, whatever comes of it then
        const guestStanding = this.#guestOf(row)
        let guests: ReadonlyMap<string, Uint8Array | null> | undefined
        if (guestStanding !== undefined) {
          note(GUESTS)
          const { account, limits } = guestStanding
          const spent = spendGuest(this.#at.guests, clockOf(row), { key: authorHex, account, bytes: encodeKernelCbor(writing.parts).length }, limits)
          if ('refused' in spent) {
            const reason = spent.refused === 'limit' ? `GUEST_LIMIT:${spent.again}` : `GUEST_ENTRY_TOO_LARGE:${limits.maxEntryBytes}`
            for (const [index, { topic }] of writing.commands.entries()) outcomes.push({ factId, index, topic, status: 'rejected', reason, usage: ZERO_USAGE, totalFuel: 0 })
            return
          }
          guests = spent.rows
        }

        // Stage all commands of an entry before committing so failure in any later one
        // rolls back earlier ones atomically (zero partial state or binding commits).
        const stagedState = new Map<string, unknown>()
        const stagedBindings = new Map<string, string>()
        const stagedOwn = new Map<string, OwnTopic>()
        const stagedDynamicTopics = new Set<string>()
        const stagedOutbox: OutboxRow[] = []
        const stagedAckOutbox: { readonly receiver: string; readonly id: string }[] = []
        const stagedOutcomes: CommandOutcomeRecord[] = []
        let factFailed = false

        /** The clock that a program is given (`tx.clockMs`): one that goes by the date alone gets nothing else. */
        const clockFor = (hash: string | undefined): number =>
          writing.clock !== null && (entry.takes?.entry ?? entry).head.at! - writing.clock <= (this.#programs.get(hash ?? '')?.clockBehindMs ?? 0) ? writing.clock : effectiveTimeMs
        const getStagedState = (topic: string): unknown =>
          stagedState.has(topic) ? stagedState.get(topic) : this.#at.states.get(topic)
        const getStagedBinding = (topic: string): string | undefined =>
          stagedBindings.has(topic) ? stagedBindings.get(topic) : this.#at.programs.get(topic)
        /** The topics whose state its commands left as it was: written, with nothing changed. */
        const kept = new Set<string>()
        /** Those that ran a command of the entry, or what another topic sent. Only they were written by its author. */
        const worked = new Set<string>()
        const stagedResults: { readonly topic: string; readonly keep: number; readonly record: WriteResult }[] = []
        const stagedDeadlines = new Map<string, readonly number[]>()
        /** Those of the part that runs. */
        let asked: CommandOutcomeRecord['deadlines']
        const reduceStaged = async (prog: DomainProgram, topic: string, before: unknown, command: string, input: unknown, rctx: DomainFoldContext, phase = false) => {
          let res = await prog.reduce(before, command, input, rctx)
          // What a program says to a phase is for the fold
          const keep = phase ? 0 : prog.results ?? RESULTS_KEPT
          if (res.result !== undefined) {
            const result = keptOutput(prog, res.result, topic)
            res = { ...res, result }
            if (resultBytes(result, topic) > RESULT_MAX_BYTES) throw new ProgramRejectedError('RESULT_TOO_LARGE', topic)
            // Those before it are there when this fact commits
            if (keep > 0) this.getTopicResults(topic)
            if (keep > 0) stagedResults.push({ topic, keep, record: { factId, operationId: rctx.request.id, authorHex: rctx.authorHex, timeMs: rctx.effectiveTimeMs, result } })
          }
          if (res.deadlines !== undefined) {
            note(deadlinesKey(topic))
            const { set, relied } = res.deadlines, known = [...set, ...stagedDeadlines.get(topic) ?? [], ...this.#at.deadlines.get(topic) ?? []]
            const lacking = relied.find(t => !known.includes(t))
            if (lacking !== undefined) throw new ProgramRejectedError(`DEADLINE_NOT_SET:${topic}`, `nobody set ${new Date(lacking).toISOString()} as a deadline, so an entry could still be dated before it after it has passed. The command that puts a time into the state sets it: ctx.before(time) where the time is in its input, ctx.deadline(time) where it is worked out`)
            const ahead = set.filter(t => t > rctx.effectiveTimeMs)
            asked = { set: [...asked?.set ?? [], ...ahead], first: [...ahead, ...relied].reduce((a, b) => Math.min(a, b), asked?.first ?? Number.POSITIVE_INFINITY) }
            if (ahead.length > 0) stagedDeadlines.set(topic, [...stagedDeadlines.get(topic) ?? [], ...ahead])
          }
          this.#keeps.set(`${prog.hash}\0${command}`, res.keep === true)
          const next = res.keep === true ? before : keptOutput(prog, res.state, topic)
          return { res, commit: () => { if (!phase) worked.add(topic); if (res.keep !== true) stagedState.set(topic, next); else if (!phase) kept.add(topic) } }
        }

        /** The records of other logs that this fact changes, and what it shows, before any command runs. */
        const given: Given[] = [], marks = new Set(requestMarks(row, writing))
        const refuseShown = (index: number, topic: string, reason: string, lacks?: Lacks): void => {
          for (const [i, c] of (writing.commands.length > 0 ? writing.commands.map((c, i) => [i, c.topic] as const) : [[index, topic] as const])) outcomes.push({ factId, index: i, topic: c, status: 'rejected', reason, ...(lacks === undefined ? {} : { lacks }), usage: ZERO_USAGE, totalFuel: 0 })
          // To check what it shows is the most work of all, so a guest's entry counts for that too
          if (guests === undefined) return
          run.change = { head: { opId: factId, authorTimestampMs: effectiveTimeMs }, author: null, states: new Map(), written: [], topics: NOTHING, bindings: new Map(), results: [], importedId: null, marks: [], guests }
          run.writes = keysOf(run.change)
        }
        const keepRecord = (name: string, record: unknown): void => {
          const topic = SOURCE_TOPICS + name
          if (!this.hasTopic(topic)) { stagedDynamicTopics.add(topic); stagedBindings.set(topic, SOURCE_PROGRAM.hash) }
          stagedState.set(topic, record)
        }
        const ownOutcome = (index: number, topic: string): void => { stagedOutcomes.push({ factId, index, topic, status: 'accepted', usage: ZERO_USAGE, totalFuel: 0 }) }
        // Whom the domain goes by is for the authority to say, like its programs: there it takes whoever decides about those
        if (writing.says.length > 0) { refuseShown(0, '', 'ENTRY_SAYS'); return }
        if (writing.shown.length > 0) {
          if (this.#shown === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: 'SHOWN_CHECK_MISSING' })
          for (const [i, shown] of writing.shown.entries()) {
            const topic = typeof shown.of === 'string' ? SOURCE_TOPICS + shown.of : null
            if (topic !== null) note(topic)
            const held = topic === null ? undefined : getStagedState(topic)
            const taken = this.#shown.take(shown, this.#sourceFor(row, shown, held), clockOf(row), mayOf(row, shown))
            const refused = 'refused' in taken ? taken.refused : taken.ended && writing.commands.length > 0 ? 'shown:ended' : null
            // Without a command nothing else asks whether its author may write here
            const mayWrite = (rights: Pick<WhoMay, 'can'> | undefined): boolean => rights === undefined || rights.can(authorHex, 'write', `topic:${topic}`) === true
            const mayNot = writing.commands.length > 0 || topic === null || (mayWrite(rules) && mayWrite(rules.standsAs(writing).may)) ? null : toWrite(topic)
            if (refused !== null) { refuseShown(i, topic ?? '', refused); return }
            if (mayNot !== null) { refuseShown(i, topic ?? '', askReason(mayNot), mayNot); return }
            if ('refused' in taken) return
            for (const taking of taken.takes) {
              const name = markName(taking)
              note(onceKey(name))
              if (marks.has(name) || this.#at.once.get(name) !== null) { refuseShown(i, topic ?? '', 'shown:taken'); return }
              marks.add(name)
            }
            if (topic !== null && taken.record !== held) keepRecord(shown.of as string, taken.record)
            given.push(taken.given)
            if (writing.commands.length === 0) ownOutcome(i, topic ?? '')
          }
        }

        const there = (topic: string): boolean => this.hasTopic(topic) || stagedDynamicTopics.has(topic)
        /** Why `command` can't write `topic`, or null. Its first use makes a topic of a template, empty, which stays only if the fact is accepted. */
        const openTopic = (topic: string, command: string): string | null => {
          const here = there(topic), template = here || this.#boundSince.has(topic) ? undefined : templateOf(topic, this.domain), since = stagedBindings.has(topic) ? undefined : this.#boundSince.get(template ?? topic)
          // Whether this device knows of a later binding or of none, it says the same
          if (since !== undefined && placeOf(row) < since) return `TOPIC_UNBOUND_AT_TIME:${topic}`
          if (here) return null
          if (template !== undefined) note(programKey(template))
          const hash = template === undefined ? undefined : this.#at.programs.get(template)
          if (hash === undefined && since === undefined && rules.unread !== true) return `TOPIC_UNBOUND_AT_TIME:${topic}`
          // The log bound it, or may have, and this device has no program for it
          if (hash === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: `TOPIC_PROGRAM_MISSING:${topic}@unbound` })
          const program = this.#programs.get(hash)
          if (this.#batches.has(hash)) return `TOPIC_UNBOUND_AT_TIME:${topic}`
          // The log bound it: a device that does not have the program cannot decide
          if (program === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: `TOPIC_PROGRAM_MISSING:${template!}@${hash}` })
          if (program.instanceCommands?.includes(command) !== true || rules.reserved?.(topic) === true) return `UNAUTHORIZED_DYNAMIC_TOPIC_BIND:${topic}`
          stagedDynamicTopics.add(topic)
          stagedBindings.set(topic, hash)
          stagedState.set(topic, {})
          return null
        }

        const getOwn = (topic: string): OwnTopic | undefined => { note(ownKey(topic)); return stagedOwn.get(topic) ?? this.#at.own.get(topic) }
        /** Gives `topic` the reducer that is asked for, or says why not. It reads what stands beside the topic and those above it, and writes that of the topic alone. */
        const setReducer = async (topic: string, input: unknown, author: string, { account, may }: Standing): Promise<string | null> => {
          if (this.#introducer === undefined) return `TOPIC_NOT_INTRODUCED:${topic}`
          note(topic)
          let above: OwnTopic | undefined
          for (const name of namesAbove(topic)) if ((above = getOwn(name)) !== undefined) break
          const was = getOwn(topic)
          note(belowKey(topic))
          const over = this.#at.programs.keysWith(`${topic}/`).next().done !== true || [...stagedBindings.keys()].some(name => name.startsWith(`${topic}/`))
          const decided = await this.#introducer.decide({ topic, domain: this.domain, input, author, account: account ?? null, rules: introducingBy(rules, may), there: there(topic), has: name => { note(name); return there(name) }, over, was, above })
          if ('refused' in decided) return `${decided.refused}:${topic}`
          const { own, state } = decided
          await this.#programOf(own.programHash, own)
          stagedOwn.set(topic, own)
          stagedBindings.set(topic, own.programHash)
          if (there(topic)) kept.add(topic)
          else {
            stagedDynamicTopics.add(topic)
            stagedState.set(topic, state)
          }
          return null
        }

        /** Rights as this entry has them, the same ones for all that is asked while it is folded. */
        const rightsBy = new Map<Standing['may'], WhoMay>()
        const rightsOf = (may: Standing['may']): WhoMay => {
          let rights = rightsBy.get(may)
          if (rights === undefined) rightsBy.set(may, rights = rememberingVia(rightsFor(rules, authorHex, may)))
          return rights
        }
        /** Why `program` answers nothing in `topic`, or null: the log is told other words of it than it declares. Every device comes to the same, by the rules at the entry's place. */
        const misdeclared = async (program: DomainProgram, topic: string): Promise<string | null> => {
          if (program.wordsOf === undefined || rules.declares === undefined) return null
          return declaredAlike(await program.wordsOf(this.label), program.hash, rules.declares(topic)) ? null : `COMMAND_WORDS_NOT_AS_BOUND:${topic}`
        }
        /**
         * What the author lacks at `topic` of the needs that `program` declares for this command, as a refusal, or null. `runs`: the command that it is handed to, which has to
         * read a kind too, or nobody would look at what is narrowed by it.
         */
        const unmet = async (program: DomainProgram, command: string, input: unknown, topic: string, { may }: Standing, runs?: string): Promise<ProgramRejectedError | null> => {
          const needs = await program.needsOf?.(command, input, this.label) ?? [], rights = rightsOf(may), at = `topic:${topic}`
          if (needs.length === 0) return null
          const own = await program.readsOf?.(command, input, this.label) ?? [], theirs = runs === undefined ? own : await program.readsOf?.(runs, null, this.label) ?? []
          const reads = own.filter(kind => theirs.includes(kind))
          for (const word of needs) {
            // By which power says that they have it, too. Only where there is none does it matter whether the log knows the word
            if (rights.via(authorHex, word, at, reads) !== null) continue
            const held = rights.can(authorHex, word, at, reads)
            if (held === null) return new ProgramRejectedError(`COMMAND_NEED_UNKNOWN:${word}`, topic)
            if (!held) return lacking({ word, at })
          }
          return null
        }
        /** What the program of `topic` is told, whoever's turn it is: a command of the entry, or what another topic sent it. */
        const contextOf = (topic: string, { guest, account, may, agent, answers, confirmed, approved, ballot }: Standing, part: Pick<DomainFoldContext, 'opId' | 'from' | 'updates' | 'updateIndex' | 'resultOf' | 'clockMs' | 'meter'>): DomainFoldContext => ({
          ...part,
          beforeWork,
          authorHex,
          factId,
          request: writing.request!,
          expects: writing.expects.map(e => e.topic),
          content: writing.content,
          above: above.get(topic) ?? [],
          shown: given,
          effectiveTimeMs,
          domain: this.domain,
          label: this.label,
          topic,
          whoMay: rightsOf(may),
          lawShown: (program, law) => rules.lawShown?.(program, law, topic) ?? null,
          // Each of these is of the moment it is asked for, whatever commits while the program runs
          foldHeads: () => {
            const cut = copyRows(this.#at)
            return {
              known: true,
              topics: new NotedMap(cut.writes, t => { note(t === null ? HEADS : headKey(t), cut) }),
              authors: new NotedMap(cut.authors, a => { note(a === null ? HEADS : authorKey(a), cut) }),
            }
          },
          topicPrograms: () => {
            const cut = copyRows(this.#at), programs = cut.programs.copy()
            for (const [t, h] of stagedBindings) programs.set(t, h)
            return new NotedMap(programs, t => { note(t === null ? PROGRAMS : programKey(t), cut) })
          },
          readableTopics: () => {
            const cut = copyRows(this.#at)
            return topicView({
              has: t => stagedDynamicTopics.has(t) || isTopic(cut, t),
              get size() { note(NAMES, cut); let n = cut.topics.size; for (const t of stagedDynamicTopics) if (!isTopic(cut, t)) n++; return n },
              names: () => { note(NAMES, cut); const all = cut.topics.copy(); for (const t of stagedDynamicTopics) all.add(t); return all },
              raw: t => stagedState.has(t) ? stagedState.get(t) : cut.states.raw(t),
              note: t => { note(t, cut) },
            }, residentValue)
          },
          ...(guest !== undefined ? { guest } : {}),
          ...(account !== undefined ? { account } : {}),
          ...(agent === true ? { agent } : {}),
          ...(answers !== undefined ? { answers } : {}),
          ...(confirmed === true ? { confirmed } : {}),
          ...(approved !== undefined ? { approved } : {}),
          ...(ballot !== undefined ? { ballot } : {}),
          readTopic: target => {
            note(target)
            if (there(target)) return getStagedState(target)
            // Domain isolation (§3.3, §3.4): a domain reads only its own topics
            throw new FlowRuleViolationError(`Domain ${this.domain} cannot read topic ${target}`)
          },
        })

        /** The command of a batch program among them. It runs last, so that a refusal of another costs that program no work. */
        const beside = this.#batchCommand(writing), batch = beside === null ? null : this.#boundOf(beside)
        /** What each topic is told by those above it. */
        const above = new Map<string, { readonly topic: string; readonly given: unknown }[]>()
        /** The topics above that have a say, with what the entry asks below them. */
        const asking = new Map<string, { readonly program: DomainProgram; readonly below: { readonly index: number; readonly topic: string; readonly command: string; readonly input: unknown }[] }>()
        const sent: (TopicCommands & { readonly from: string })[] = []
        for (const [index, { topic, command, input }] of writing.commands.entries()) for (const { topic: name, program } of await this.#having(topic, getOwn, note)) {
          if (!asking.has(name)) asking.set(name, { program, below: [] })
          asking.get(name)!.below.push({ index, topic, command, input: input instanceof Uint8Array ? bytesToHex(input) : input })
        }
        /** Asks those above of one phase, a layer at a time: a layer is finished, and after a no in it the next isn't asked. Returns why not, or null. */
        const askAbove = async (phase: Phase, more: (topic: string, index?: number) => object): Promise<Pick<CommandOutcomeRecord, 'reason' | 'lacks'> | null> => {
          const depth = (topic: string): number => topic.split('/').length, layers = [...new Set([...asking.keys()].map(depth))].sort((a, b) => (phase === 'admit' ? a - b : b - a))
          for (const layer of layers) {
            let no: Pick<CommandOutcomeRecord, 'reason' | 'lacks'> | null = null
            for (const [topic, { program, below }] of [...asking].filter(([topic, { program }]) => depth(topic) === layer && program.phases!.includes(phase)).sort(([a], [b]) => (a < b ? -1 : 1))) {
              const most = Math.min(rules.fuel(topic), factFuel(rules.fuel(topic), this.#costSchedule) - fuelUsed), why = (reason: string, lacks?: Lacks) => ({ reason: `${phase === 'admit' ? 'NOT_ADMITTED' : 'NOT_SETTLED'}:${topic}: ${reason}`, ...(lacks === undefined ? {} : { lacks }) })
              if (most <= 0) { no ??= why('FACT_FUEL_EXCEEDED'); continue }
              const meter = new SovereignFuelMeter({ budget: most, schedule: this.#costSchedule })
              const unshown = this.#unshown(row, topic, program.hash)
              if (unshown !== null) { no ??= why(unshown); continue }
              note(topic)
              try {
                const unlike = await misdeclared(program, topic)
                if (unlike !== null) throw new ProgramRejectedError(unlike)
                meter.charge('jsTicks', 5)
                const asks = below.filter(b => phase === 'admit' || !stagedOutcomes.some(o => o.index === b.index && o.status !== 'accepted'))
                const ctx = contextOf(topic, rules.admit(writing, topic) ?? rules.standsAs(writing), {
                  opId: commandIdOf(entry, writing.commands.length + PHASES.indexOf(phase), layer, [...asking.keys()].indexOf(topic)), updates: writing.commands, updateIndex: 0, resultOf: () => undefined, clockMs: clockFor(program.hash), meter,
                })
                const { res, commit } = await reduceStaged(program, topic, getStagedState(topic), phase, { command: phase, arguments: { below: asks.map(b => ({ ...b, ...more(b.topic, b.index) })), ...more(topic) } }, ctx, true)
                if ((res.applies?.length ?? 0) > 0 || (res.outbox?.length ?? 0) > 0) throw new ProgramRejectedError('PHASE_SENDS', topic)
                commit()
                const { refuse, given } = (res.result ?? {}) as { readonly refuse?: unknown; readonly given?: unknown }
                if (refuse !== undefined) no ??= why(typeof refuse === 'string' ? refuse : 'REFUSED')
                if (given !== undefined) for (const b of below) above.set(b.topic, [...above.get(b.topic) ?? [], ...above.get(b.topic)?.some(a => a.topic === topic) === true ? [] : [{ topic, given }]])
              } catch (error) {
                if (!isDeterministicOutcome(error)) throw error
                no ??= why(error instanceof Error ? error.message : String(error), error instanceof ProgramRejectedError ? error.lacks : undefined)
              }
              fuelUsed += meter.totalFuel
            }
            if (no !== null) return no
          }
          return null
        }
        const noAdmission = asking.size === 0 ? null : await askAbove('admit', () => ({})), notAdmitted = noAdmission !== null
        /** What the admission wrote stays, whatever comes of the rest: that and nothing else staged by now. */
        const admitted = { states: new Map([...stagedState].filter(([topic]) => asking.has(topic))), deadlines: new Map([...stagedDeadlines].filter(([topic]) => asking.has(topic))) }
        if (noAdmission !== null) {
          factFailed = true
          for (const [index, { topic }] of writing.commands.entries()) stagedOutcomes.push({ factId, index, topic, status: 'rejected', ...noAdmission, usage: ZERO_USAGE, totalFuel: 0 })
        }

        /** What it made of its topics. Of a refused one that is all that stays of the entry. */
        let batchLeft: (Pick<FactChange, 'states' | 'adds' | 'written'> & { readonly refused: boolean }) | undefined
        const skipped = (index: number, topic: string): void => {
          stagedOutcomes.push({ factId, index, topic, status: 'rejected', reason: 'ATOMIC_FACT_SKIPPED_AFTER_FAILURE', usage: ZERO_USAGE, totalFuel: 0 })
        }

        for (const [index, { topic, command, input, fuel }] of writing.commands.entries()) {
          if (index === batch?.index || notAdmitted) continue
          if (factFailed) { skipped(index, topic); continue }

          note(programKey(topic))
          if (batch !== null && this.#batches.has(this.programAt(topic) ?? '')) {
            stagedOutcomes.push({ factId, index, topic, status: 'rejected', reason: 'topic:one_command', usage: ZERO_USAGE, totalFuel: 0 })
            factFailed = true
            continue
          }
          const closed = command === APPLY ? `APPLY_ONLY_BY_FOLD:${topic}` : this.#elsewhere(row, topic) ?? (command === SET_REDUCER ? null : openTopic(topic, command))
          if (closed !== null) {
            stagedOutcomes.push({ factId, index, topic, status: 'rejected', reason: closed, usage: ZERO_USAGE, totalFuel: 0 })
            factFailed = true
            continue
          }

          // Whose entry was taken over is judged as if it wrote here
          const standing = rules.admit(writing, topic)
          if (standing === null) {
            stagedOutcomes.push({
              factId,
              index,
              topic,
              status: 'rejected',
              ...refusedFor(toWrite(topic)),
              usage: ZERO_USAGE,
              totalFuel: 0,
            })
            factFailed = true
            continue
          }

          if (command === SET_REDUCER) {
            const reason = await setReducer(topic, input, authorHex, standing)
            stagedOutcomes.push({ factId, index, topic, status: reason === null ? 'accepted' : 'rejected', ...(reason === null ? {} : { reason }), usage: ZERO_USAGE, totalFuel: 0 })
            if (reason !== null) factFailed = true
            continue
          }

          const most = rules.fuel(topic), budget = fuel === undefined ? most : Math.min(most, fuel)
          if (fuelUsed + budget > factFuel(most, this.#costSchedule)) {
            stagedOutcomes.push({
              factId,
              index,
              topic,
              status: 'rejected',
              reason: 'FACT_FUEL_EXCEEDED',
              usage: ZERO_USAGE,
              totalFuel: 0,
            })
            factFailed = true
            continue
          }

          const meter = new SovereignFuelMeter({ budget, schedule: this.#costSchedule })

          const ctx = contextOf(topic, standing, {
            opId: commandIdOf(entry, index), updates: writing.commands, updateIndex: index, resultOf: i => stagedOutcomes.find(o => o.index === i)?.result, clockMs: clockFor(getStagedBinding(topic)), meter,
          })

          // The reducer works on a copy, so staged state stays intact until the part succeeds.
          note(topic)
          const prevState = getStagedState(topic)

          let outcome: CommandOutcomeRecord
          try {
            const progHash = getStagedBinding(topic)
            // The log binds the topic only after the command's place: every replica answers
            // the same (the live fold holding the binding, the settled fold not yet), so the
            // command is refused and the fold goes on
            const prog = progHash ? await this.#programOf(progHash, getOwn(topic)) : undefined
            // The log bound the topic to this program: a device that does not have it cannot decide
            if (!prog) throw new FoldInterruptedError({ reason: 'host-fault', detail: `TOPIC_PROGRAM_MISSING:${topic}@${progHash ?? 'unbound'}` })
            const unshown = this.#unshown(row, topic, prog.hash)
            if (unshown !== null) throw new ProgramRejectedError(unshown)
            if (prog.approves === true && !row.entry.approved) throw new ProgramRejectedError(`ENTRY_NEEDS_APPROVAL:${topic}`)
            if (prog.phases?.includes(command as Phase) === true) throw new ProgramRejectedError(`PHASE_ONLY_BY_FOLD:${topic}`)
            // What the program declares is asked before it runs, and costs the entry nothing: whether this device has looked already must not show
            if (command !== ACK_OUTBOX) {
              const unlike = await misdeclared(prog, topic)
              if (unlike !== null) throw new ProgramRejectedError(unlike)
              const unmetHere = await unmet(prog, command, input, topic, standing)
              if (unmetHere !== null) throw unmetHere
            }
            if (command === ACK_OUTBOX || command === APPLY_OUTBOX) {
              const items = (input as { readonly items?: unknown } | null)?.items
              const shownFrom = given.map(({ of, rows }) => ({ from: outboxOrigin(of, name => { note(SOURCE_TOPICS + name); return getStagedState(SOURCE_TOPICS + name) }), rows }))
              if (command === APPLY_OUTBOX) {
                const refused = refusedDelivery({ items, shown: shownFrom, topic, domain: this.domain, logId: this.logId, takes: prog.takesOutboxFrom })
                if (refused !== null) throw new ProgramRejectedError(refused.code, refused.detail)
              } else {
                // The fold takes the rows out itself: no program sees it
                const acked = ackedRows({
                  items, shown: shownFrom, domain: this.domain, log: writing.head.log, atMs: clockOf(row),
                  rowAt: (receiver, id) => { note(outKey(receiver)); return this.#at.out.get(receiver)?.get(id) },
                  ...(this.label === 'public' ? {} : { privateMarks: this.#privateOutboxMarks ?? (() => []) }),
                })
                if ('refused' in acked) throw new ProgramRejectedError(acked.refused, topic)
                stagedAckOutbox.push(...acked.rows)
                kept.add(topic)
                outcome = { factId, index, topic, status: 'accepted', usage: meter.snapshotUsage(), totalFuel: meter.totalFuel }
                fuelUsed += outcome.totalFuel
                stagedOutcomes.push(outcome)
                continue
              }
            }
            meter.charge('jsTicks', 5)
            asked = undefined
            const { res, commit } = await reduceStaged(prog, topic, prevState, command, input, ctx)
            commit()
            const sends = outboxRows(res.outbox, { factId, command: index, topic, author: authorHex, logId: this.logId, kept: value => keptOutput(prog, value, topic) })
            if (sends === null) throw new ProgramRejectedError('OUTBOX_INVALID', topic)
            for (const rowOut of sends) {
              note(outKey(rowOut.receiver))
              stagedOutbox.push(rowOut)
            }
            // Derived applies (docs/PARALLEL_FOLDS.md): the commands this part sends to other topics of
            // the domain, applied right after it by their own programs, as its author, on its meter.
            // They go from hand to hand and never through the state, where a later write could take
            // them up again. They are part of this part: its outcome covers them, and one refused refuses it.
            const applies = appliesOf(res.applies === undefined ? undefined : keptOutput(prog, res.applies, topic), topic)
            const applyUpdates = [...ctx.updates]
            for (const [target, commands] of applies) {
              note(programKey(target))
              note(target)
              const closedTarget = this.#elsewhere(row, target) ?? openTopic(target, APPLY)
              if (closedTarget !== null) throw new ProgramRejectedError(closedTarget)
              const targetStanding = rules.admit(writing, target)
              if (targetStanding === null) throw lacking(toWrite(target))
              const targetSince = stagedBindings.has(target) ? undefined : this.#boundSince.get(target)
              const targetHash = getStagedBinding(target)
              // The log binds it later or not at all: a part may name any topic, so that is a refusal
              if (targetSince !== undefined ? placeOf(row) < targetSince : targetHash === undefined) throw new ProgramRejectedError(`TOPIC_UNBOUND_AT_TIME:${target}`)
              const targetProg = targetHash ? await this.#programOf(targetHash, getOwn(target)) : undefined
              if (!targetProg) throw new FoldInterruptedError({ reason: 'host-fault', detail: `TOPIC_PROGRAM_MISSING:${target}@${targetHash ?? 'unbound'}` })
              const targetUnshown = this.#unshown(row, target, targetProg.hash)
              if (targetUnshown !== null) throw new ProgramRejectedError(targetUnshown)
              if (targetProg.approves === true && !row.entry.approved) throw new ProgramRejectedError(`ENTRY_NEEDS_APPROVAL:${target}`)
              // A topic says whose writes it takes: the author's rights alone would let any program they run write anywhere
              const taken = targetProg.takesFrom, sender = templateOf(topic, this.domain)
              // The program of a family is known. One that somebody introduced writes elsewhere only for its owner, or where it is named itself
              const ownSender = getOwn(topic), ofFamily = ownSender === undefined || rules.introduces?.(authorHex, standing.account ?? null, topic).owner === ownSender.owner
              if (taken?.includes(topic) !== true && (!ofFamily || sender === undefined || taken?.includes(sender) !== true)) throw new ProgramRejectedError(`APPLY_NOT_TAKEN:${target}`, `from ${topic}`)
              if (commands.some(c => targetProg.phases?.includes(c.command as Phase) === true)) throw new ProgramRejectedError(`PHASE_ONLY_BY_FOLD:${target}`)
              const unlikeThere = await misdeclared(targetProg, target)
              if (unlikeThere !== null) throw new ProgramRejectedError(unlikeThere)
              // Taking them in is a command of its own, and each of them is one
              for (const c of [{ command: APPLY, arguments: null }, ...commands]) {
                const unmetThere = await unmet(targetProg, c.command, c.arguments, target, targetStanding, APPLY)
                if (unmetThere !== null) throw unmetThere
              }
              // Whoever stands above it was asked about this entry before anything ran, or it doesn't get there
              for (const { topic: name } of await this.#having(target, getOwn, note)) if (!asking.has(name)) throw new ProgramRejectedError(`APPLY_NOT_ADMITTED:${target}`, `${name} was not asked`)
              sent.push({ from: topic, topic: target, commands })
              const before = getStagedState(target)
              const applyInput = { command: APPLY, arguments: { commands } }
              applyUpdates.push({ topic: target, command: APPLY, input: applyInput })
              const applyCtx = contextOf(target, targetStanding, {
                opId: commandIdOf(entry, index, applyUpdates.length - 1), from: { topic, program: progHash!, opId: ctx.opId }, updates: [...applyUpdates], updateIndex: applyUpdates.length - 1,
                resultOf: i => i === ctx.updateIndex ? res.result : ctx.resultOf(i), clockMs: clockFor(targetHash), meter,
              })
              meter.charge('jsTicks', 5)
              const { res: applied, commit: commitApplied } = await reduceStaged(targetProg, target, before, APPLY, applyInput, applyCtx).catch((error: unknown) => {
                // The part's outcome is all its author sees of it: it says which topic refused. A missing right says so itself (`Lacks.by`), and its reason ends with the place
                throw error instanceof ProgramRejectedError && error.lacks === undefined ? new ProgramRejectedError(error.message, `topic ${target}`) : error
              })
              // An apply is final: it sends nothing further, neither in this domain nor out of it
              if ((applied.applies?.length ?? 0) > 0 || (applied.outbox?.length ?? 0) > 0) throw new ProgramRejectedError('APPLY_NOT_FINAL', target)
              commitApplied()
            }
            outcome = {
              factId,
              index,
              topic: topic,
              status: 'accepted',
              ...(res.result !== undefined ? { result: res.result } : {}),
              ...(row.applies === true && applies.size > 0 ? { applies: [...applies].map(([topic, commands]) => ({ topic, commands })) } : {}),
              ...(asked !== undefined ? { deadlines: asked } : {}),
              usage: meter.snapshotUsage(),
              totalFuel: meter.totalFuel,
            }
          } catch (err) {
            // A fault of this device: the batch stops before this fact (see the fact's `catch`)
            if (!isDeterministicOutcome(err)) throw err
            factFailed = true
            if (err instanceof SovereignFuelExhaustedError) {
              outcome = {
                factId,
                index,
                topic: topic,
                status: 'fuel_exhausted',
                reason: err.message,
                usage: err.usage,
                totalFuel: err.totalFuel,
              }
            } else {
              outcome = {
                factId,
                index,
                topic: topic,
                status: 'rejected',
                reason: err instanceof Error ? err.message : String(err),
                ...(err instanceof ProgramRejectedError && err.lacks !== undefined ? { lacks: err.lacks } : {}),
                usage: meter.snapshotUsage(),
                totalFuel: meter.totalFuel,
              }
            }
          }

          fuelUsed += outcome.totalFuel
          stagedOutcomes.push(outcome)
        }

        if (batch !== null) {
          const { topic, index, bound: { fuel, uses } } = batch
          note(programKey(topic))
          for (const { name } of uses) note(programKey(templateOf(name, this.domain) ?? name))
          if (notAdmitted) { /* it was told so already */ } else if (factFailed) skipped(index, topic)
          else {
            const refused = taken !== null ? `UNAUTHORIZED_IMPORT:${topic}` : this.#refusedBatch(row, batch) ?? (fuelUsed + fuel > factFuel(rules.fuel(topic), this.#costSchedule) ? 'FACT_FUEL_EXCEEDED' : null)
            let done: BatchCommandDone | undefined
            if (refused === null) {
              const trees = new Map<string, TopicTree>(), states = new Map<string, TreeState | null>()
              for (const { name, how } of uses) if (how !== 'add') { note(name); trees.set(name, treeAt(this.#at, name)) }
              for (const [name, tree] of trees) states.set(name, await this.#merged(name, tree))
              beforeWork()
              const atMs = clockOf(row)
              await batch.program.run([batchCommandOf(row, batch.topic, batch.input, given)], states, atMs, result => { done = result })
              if (done === undefined) throw new Error('BATCH_RUN_INCOMPLETE')
              const next = new Map<string, unknown>(), adds = new Map<string, Uint8Array[]>()
              for (const [name, state] of done.states) next.set(name, new TopicTree(state))
              for (const [name, add] of done.adds) if (!next.has(name)) adds.set(name, [...adds.get(name) ?? [], add])
              batchLeft = { states: next, adds, written: done.code === 'accepted' ? uses.filter(u => u.how === 'write').map(u => u.name) : [], refused: done.code !== 'accepted' }
            }
            const no = refused !== null ? { reason: refused } : done!.code === 'accepted' ? undefined : refusedBy(topic, done!)
            if (no !== undefined) factFailed = true
            stagedOutcomes.push({
              factId, index, topic, status: no === undefined ? 'accepted' : 'rejected', ...no,
              usage: ZERO_USAGE, totalFuel: done?.fuel ?? 0, ...((done?.answer.length ?? 0) > 0 ? { answer: done!.answer } : {}),
            })
          }
          stagedOutcomes.sort((a, b) => a.index - b.index)
        }

        if (!factFailed && asking.size > 0) {
          const refused = await askAbove('settle', (topic, index) => (index === undefined ? { sent: sent.filter(s => s.topic.startsWith(`${topic}/`)) } : { result: stagedOutcomes.find(o => o.index === index)?.result ?? null }))
          if (refused !== null) {
            factFailed = true
            // An accepted batch command's mutations must not commit when `settle` refuses the fact;
            // only a fee charged by a batch command that refused itself stays.
            if (batchLeft !== undefined && !batchLeft.refused) batchLeft = undefined
            for (const [i, o] of stagedOutcomes.entries()) stagedOutcomes[i] = { factId, index: o.index, topic: o.topic, status: 'rejected', ...refused, usage: o.usage, totalFuel: o.totalFuel }
          }
        }

        if (!factFailed) {
          // What the fact writes: its parts' topics and their derived applies' (every one staged), and not what those above noted of it
          const written = [...new Set([...stagedState.keys(), ...kept, ...batchLeft?.written ?? []])].filter(topic => !asking.has(topic) || worked.has(topic))
          for (const [name, tree] of batchLeft?.states ?? []) stagedState.set(name, tree)
          run.change = { head: { opId: factId, authorTimestampMs: effectiveTimeMs }, author: written.length > 0 || batchLeft !== undefined ? authorHex : null, states: stagedState, ...(batchLeft === undefined ? {} : { adds: batchLeft.adds }), written, topics: stagedDynamicTopics, bindings: stagedBindings, ...(stagedOwn.size > 0 ? { own: stagedOwn } : {}), results: stagedResults, importedId: taken?.id ?? null, marks: [...marks], ...(guests === undefined ? {} : { guests }), ...(stagedDeadlines.size === 0 ? {} : { deadlines: stagedDeadlines }), ...(stagedOutbox.length === 0 ? {} : { outbox: stagedOutbox }), ...(stagedAckOutbox.length === 0 ? {} : { ackOutbox: stagedAckOutbox }) }
          run.writes = keysOf(run.change)
        } else if (guests !== undefined || admitted.states.size + admitted.deadlines.size + (batchLeft?.states.size ?? 0) + (batchLeft?.adds?.size ?? 0) > 0) {
          run.change = {
            head: { opId: factId, authorTimestampMs: effectiveTimeMs }, author: null, states: new Map([...admitted.states, ...batchLeft?.states ?? []]), ...(admitted.deadlines.size > 0 ? { deadlines: admitted.deadlines } : {}), ...(batchLeft === undefined ? {} : { adds: batchLeft.adds }), written: [],
            topics: NOTHING, bindings: new Map(), results: [], importedId: null, marks: [], ...(guests === undefined ? {} : { guests }),
          }
          run.writes = keysOf(run.change)
        }

        for (const rec of stagedOutcomes) {
          const finalRec: CommandOutcomeRecord = factFailed && rec.status === 'accepted'
            ? {
                factId: rec.factId,
                index: rec.index,
                topic: rec.topic,
                status: 'rejected',
                reason: 'ATOMIC_FACT_ROLLED_BACK',
                usage: rec.usage,
                totalFuel: rec.totalFuel,
              }
            : rec
          outcomes.push(finalRec)
        }
        return
      } catch (err) {
        // No part has committed (they commit together, after the last one): state still in storage
        // is read in, and the fact folds again
        if (!(err instanceof TopicPageMiss)) throw err
        await err.page.hydrate()
      }
    }
  }

  /**
   * Unified Fork Primitive (§8.4):
   * Supports BOTH `local` (possibly provisional, including unsynced offline writes for `simulate`/`forkSql`)
   * and `settled` cuts!
   */
  /**
   * An engine in exactly this one's state, to go on from separately (a settled prefix kept apart
   * from the provisional facts applied on top of it). Topic states are shared: commands never
   * change a state in place (a reducer gets a copy, and the result replaces the state), unless a
   * fee policy might, in which case they are copied.
   */
  clone(): DomainFoldEngine {
    const copy = this.#copy()
    for (let from: DomainFoldEngine | null = this; from !== null; from = from.#under) {
      for (const [key, outcome] of from.#outcomes) if (!copy.#outcomes.has(key)) copy.#outcomes.set(key, outcome)
    }
    copy.#under = null
    return copy
  }

  /** A copy that reads earlier outcomes from this engine. It costs the same however many topics and authors there are. */
  #copy(): DomainFoldEngine {
    const copy = new DomainFoldEngine({
      domain: this.domain,
      label: this.label,
      logId: this.logId,
      ...(this.familyRootLogId !== undefined ? { familyRootLogId: this.familyRootLogId } : {}),
      costSchedule: this.#costSchedule,
      ...(this.#shown !== undefined ? { shown: this.#shown } : {}),
      ...(this.#introducer !== undefined ? { introducer: this.#introducer } : {}),
      ...(this.#privateOutboxMarks !== undefined ? { privateOutboxMarks: this.#privateOutboxMarks } : {}),
    })
    for (const [hash, prog] of this.#programs) copy.#programs.set(hash, prog)
    for (const [hash, prog] of this.#batches) copy.#batches.set(hash, prog)
    copy.#at = copyRows(this.#at)
    copy.#boundSince = this.#boundSince.copy()
    copy.broughtTo = this.broughtTo
    copy.followed = this.followed
    copy.#under = this
    copy.#whole = this.#whole
    copy.#missing = this.#missing
    copy.#keeps = this.#keeps
    return copy
  }
}
