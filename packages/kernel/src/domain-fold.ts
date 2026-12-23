import { SharedMap, SharedSet } from './shared-map.js'
import { TopicState, TopicPage, TopicPageMiss, residentValue } from './topic-state.js'
import { EMPTY_TREE, TopicTree, type BatchCommandBound, type BatchDomainProgram, type TreeState } from './topic-tree.js'
import { topicView } from './topic-view.js'
import { bytesToHex, CanonicalError, equalBytes, principalIdOfKeyHex, setOwn, templateOf } from '@chronolog/canonical'
import { encodeKernelCbor } from './cbor-helper.js'
import { storable, TextKeysMergedError, wellFormedText } from './recordable-text.js'
import { computeFactId, computeIntentId, importedFactOf, type FactLabel, type SignedFact } from './codec.js'
import type { DurableContinuation } from './contracts.js'
import {
  DEFAULT_COST_SCHEDULE,
  SovereignFuelExhaustedError,
  SovereignFuelMeter,
  ZERO_USAGE,
  type CostSchedule,
  type UsageVector,
} from './fuel.js'

const HEX64 = /^[0-9a-f]{64}$/u
const HEX_KEY = /^[0-9a-f]{3904}$/u

/**
 * The key an author's head is kept under: its 32-byte principal id (`principalIdOfKeyHex`), as
 * lowercase hex. A program may ask by ML-DSA-65 public key (hex) or by principal id; anything else
 * names no author.
 */
export function authorHeadKey(author: string): string | null {
  if (HEX64.test(author)) return author
  if (HEX_KEY.test(author)) return principalIdOfKeyHex(author)
  return null
}

export interface CommandOutcomeRecord {
  readonly factId: string
  readonly partIndex: number
  readonly topic: string
  readonly status: 'accepted' | 'rejected' | 'fuel_exhausted' | 'yielded'
  readonly reason?: string
  readonly continuation?: DurableContinuation
  readonly usage: UsageVector
  readonly totalFuel: number
  /** What the command returned as its `result`, while its topic keeps it. */
  readonly result?: unknown
  /** What a batch program answered. */
  readonly answer?: Uint8Array
}

/** A value, or a promise of one: sandboxed programs (QuickJS, WASM, SQLite-CAS) answer asynchronously. */
export type MaybePromise<T> = T | Promise<T>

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

/** What a fact changes in its domain: plain data, so whoever keeps it keeps nothing else of the run. A refused one changes something only where a batch program says so (a fee). */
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
  readonly results: readonly { readonly topic: string; readonly keep: number; readonly record: WriteResult }[]
  /** The family fact it takes over. */
  readonly importedId: string | null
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
interface BatchPlan {
  readonly program: BatchDomainProgram
  readonly partIndex: number
  readonly topic: string
  readonly input: Uint8Array
  readonly bound: BatchCommandBound
  /** Why no such command can count, from its bytes alone. */
  readonly refused?: string
}
/** Commands of one batch program that run together. */
interface BatchGroup {
  readonly program: BatchDomainProgram
  readonly jobs: FoldJob[]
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
  /** `null`: a barrier (an upgrade, an import, a topic not bound yet): nothing after it starts before it is committed. */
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
  readonly total: number
  readonly recover: ((interruption: FoldInterruptedError) => Promise<boolean>) | undefined
  resolve(outcomes: readonly CommandOutcomeRecord[]): void
  reject(error: unknown): void
}

/** How many facts run at once, and how far past the oldest unfinished one (bounds: no result depends on them). */
const FOLD_RUNS = 32

/** Whether `a` comes before `b` in the log: by author time, then fact id. */
function inLogOrder(a: FoldRow, b: FoldRow): boolean {
  const ta = a.fact.authorTime ?? a.timeMs, tb = b.fact.authorTime ?? b.timeMs
  return ta !== tb ? ta < tb : computeFactId(a.fact) < computeFactId(b.fact)
}

const FOLD_AHEAD = 128
/** The time that counts for a fact. */
const timeOf = (row: FoldRow): number => row.fact.authorTime ?? row.timeMs

const NOTHING: ReadonlySet<string> = new Set()

/** Never a value: a run that read one key before and after a change of it stands nowhere. */
const TORN = Symbol('torn')
/** What a topic reads as that isn't there. */
const ABSENT = Symbol('absent')
/** All heads, all topics' names, all their programs: what reads as a whole (`DomainRows`). */
const HEADS = '\0heads', NAMES = '\0names', PROGRAMS = '\0programs'
const headKey = (topic: string): string => `${topic}\0head`
const programKey = (topic: string): string => `${topic}\0program`
const authorKey = (principal: string): string => `${principal}\0author`
const importKey = (factId: string): string => `${factId}\0import`
/** The keys committing `change` writes. */
const keysOf = (change: FactChange | undefined): readonly string[] => change === undefined ? [] : [
  ...change.states.keys(), ...change.adds?.keys() ?? [],
  ...(change.author !== null ? [...change.written.map(headKey), authorKey(change.author), HEADS] : []),
  ...(change.bindings.size > 0 ? [...[...change.bindings.keys()].map(programKey), PROGRAMS] : []),
  ...(change.topics.size > 0 ? [NAMES] : []),
  ...(change.importedId !== null ? [importKey(change.importedId)] : []),
]

/**
 * Everything a domain holds at some point but its outcomes, and all that stands under its root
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
  /** Each written topic's last accepted write. */
  readonly writes: SharedMap<string>
  /** Each author's last accepted write, by principal id. */
  readonly authors: SharedMap<DomainAuthorHead>
  /** Ids of the family facts folded as imports: each folds once, however many imports carry it. */
  readonly imported: SharedSet
  /** Each topic's newest results. */
  readonly results: SharedMap<TopicResults | TopicPage<TopicResults>>
}
/** The rows of a domain that begins. */
export const noRows = (): DomainRows => ({ topics: new SharedSet(), states: new TopicState(), unmerged: new SharedSet(), programs: new SharedMap(), writes: new SharedMap(), authors: new SharedMap(), imported: new SharedSet(), results: new SharedMap() })
const copyRows = (cut: DomainRows): DomainRows => ({
  topics: cut.topics.copy(), states: cut.states.snapshot(), unmerged: cut.unmerged.copy(), programs: cut.programs.copy(),
  writes: cut.writes.copy(), authors: cut.authors.copy(), imported: cut.imported.copy(), results: cut.results.copy(),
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
  for (const t of change.written) cut.writes.set(t, change.head.opId)
  if (change.author !== null) cut.authors.set(change.author, change.head)
  if (change.importedId !== null) cut.imported.add(change.importedId)
  for (const { topic, keep, record } of change.results) {
    const before = cut.results.get(topic), { first, kept } = before === undefined ? { first: 0, kept: [] } : residentValue(before)
    const all = [...kept, record], gone = Math.max(0, all.length - keep)
    cut.results.set(topic, { first: first + gone, kept: all.slice(gone) })
  }
}
/** Whether there is a topic of this name. Everything that asks goes through here, so a name can be loaded when it is asked for. */
const isTopic = (rows: DomainRows, topic: string): boolean => rows.topics.has(topic)
/** Tables read as a whole: the same while they hold the same. */
class WholeRead { constructor(readonly tables: readonly (SharedMap<unknown> | SharedSet)[]) {} }
/** What `key` reads as at `cut`: `sameValue` compares it. A topic's state is compared as the object it is, so nobody goes through one. */
function valueIn(cut: DomainRows, key: string): unknown {
  const at = key.indexOf('\0')
  if (at < 0) return cut.states.has(key) ? cut.states.raw(key) : isTopic(cut, key) ? undefined : ABSENT
  const name = key.slice(0, at)
  switch (key.slice(at)) {
    case '\0head': return cut.writes.get(name) ?? null
    case '\0program': return cut.programs.get(name) ?? null
    case '\0author': return cut.authors.get(name)?.opId ?? null
    case '\0import': return cut.imported.has(name)
    case HEADS: return new WholeRead([cut.writes.copy(), cut.authors.copy()])
    case NAMES: return new WholeRead([cut.topics.copy()])
    default: return new WholeRead([cut.programs.copy()])
  }
}
function sameValue(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true
  if (a instanceof TopicTree || b instanceof TopicTree) return (b === ABSENT || b instanceof TopicTree) && (a === ABSENT || a instanceof TopicTree) && (a === ABSENT ? EMPTY_TREE : a).same(b === ABSENT ? EMPTY_TREE : b)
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
  /** What it returns holds no half of a character (a module's: the sandbox sees to it), so the fold needn't look. */
  readonly wellFormed?: boolean
  /** How many of its topic's newest results the fold keeps (`result`; default `RESULTS_KEPT`, 0: none). */
  readonly results?: number
  readonly hash: string
  reduce(
    state: unknown,
    command: string,
    input: unknown,
    ctx: DomainFoldContext,
  ): MaybePromise<{
    readonly state: unknown
    readonly continuation?: DurableContinuation
    /**
     * Topics of this domain to run `applyFrom { topic: <this part's topic> }` on right after this
     * part, as the same author in the same fact (derived applies): the writes it staged for them.
     * The part's outcome covers them, and a refused apply refuses the part.
     */
    readonly applies?: readonly string[]
    /** The state is as it was (`state` is ignored). Commands that only answer then fold at once. */
    readonly keep?: boolean
    /**
     * What the command answers its author with, as data: part of its outcome, and among its topic's
     * results (`getTopicResults`) for every replica to query. A command reads results only of
     * earlier updates of its own fact (`ctx.resultOf`).
     */
    readonly result?: unknown
  }>
  migrate?(
    prevState: unknown,
    migrationInput: unknown,
    ctx: DomainFoldContext,
  ): MaybePromise<unknown>
  verify?(before: unknown, after: unknown, ctx: DomainFoldContext): MaybePromise<boolean>
}

/** One command's `result`, as its topic keeps it. */
export interface WriteResult<T = unknown> {
  readonly factId: string
  /** The request it answers (`DomainFoldContext.commandId`). */
  readonly operationId: string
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
 * `chronolog_author_last_op`). Ids are fact ids, as `UnsignedFact.assumes` names them and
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
  readonly author: Uint8Array
  readonly authorHex: string
  /** `principalIdOfKeyHex(author)`: the key of the author's head. */
  readonly authorPrincipalIdHex: string
  readonly factId: string
  /** Semantic invocation identity independent of hedged signatures and optional evidence parts. */
  readonly intentId: string
  /**
   * The request this command belongs to: the fact's signed `commandId`, else its `intentId`.
   * Retries of one request share it (programs' `tx.operationId` and effect identity).
   */
  readonly commandId: string
  /**
   * The fact's command parts in order (`tx.updates`), and which of them this one is
   * (`tx.updateIndex`): two updates of one topic in one write are two updates.
   */
  readonly updates: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
  readonly updateIndex: number
  /** The topics the fact expects something of (`UnsignedFact.assumes`). */
  readonly expects: readonly string[]
  /**
   * What an earlier update of this fact answered (`result`), by its place in `updates`; undefined
   * for one that answered nothing, this one or a later one. (Shared: callers must not change it.)
   */
  resultOf(updateIndex: number): unknown
  /** Content the fact declares beyond its parts (`UnsignedFact.content`; a private fact's only declarations). */
  readonly content: readonly string[]
  readonly effectiveTimeMs: number
  /** The domain the command folds in, and its label. */
  readonly domain: string
  readonly label: FactLabel
  /** The topic the command targets. */
  readonly topic: string
  readonly meter: SovereignFuelMeter
  /** Every topic this command may read under the flow rule, by name (states are copies). */
  readableTopics(): Readonly<Record<string, unknown>>
  /** Each principal's capabilities at the command's authority position (absent: no authority). */
  authorityGrants(): Readonly<Record<string, readonly string[]>> | undefined
  /** The capabilities the log declares at that position, which programs may ask for (absent: no authority). */
  declaredCapabilities(): readonly string[] | undefined
  /** The program hash each topic of this domain runs, for nested reads of other topics. */
  topicPrograms(): ReadonlyMap<string, string>
  /** The domain's topic and author heads before this write (the whole fact: its parts commit together). */
  foldHeads(): DomainFoldHeads
  can(action: string, resource: string, principalHex?: string): boolean
  /** Present when the author wrote as a guest: a key that has not joined the log. */
  readonly guest?: GuestStanding
  /**
   * The account the author signed in as (`tx.account`): a member device's account, or a signed-in
   * guest's. Absent for a device that joined without one and for anyone's write.
   */
  readonly account?: string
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

/** One fact to fold, and where it is judged: the authority as of its place in the log, and its time. */
export interface FoldRow {
  readonly fact: SignedFact
  readonly authority: AuthorityOracle
  readonly authorityPosition: number
  /** The time of a fact that names none itself (`authorTime`). */
  readonly timeMs: number
  /** Its place in the log, where that isn't the time that counts (`BatchCommand.placeMs`). */
  readonly placeMs?: number
  /**
   * What it is judged by besides its place, as one value (the authority's version). A fact that
   * finished behind one the last fold stopped at is not run again when it comes back with the same.
   */
  readonly basis?: number
  /** Called whenever its programs are about to run: again when a run ahead of its turn went stale. */
  readonly begin?: () => void
  /** Called when it is folded in order: the engine holds exactly the facts up to it. */
  readonly committed?: (folded: FoldedFact) => void
  /** What it came to before. It is taken over, and given to `committed` as that very object, where all it read is as it was; else the fact runs. */
  readonly folded?: FoldedFact
  /** Its outcomes, once it is folded: at its turn, or ahead of it when it rests on nothing unfinished. */
  readonly shown?: (outcomes: readonly CommandOutcomeRecord[]) => void
}

export interface AuthorityOracle {
  /** Whether a binding or the genesis names it exactly, in any domain: then no template makes it. */
  reservedTopic?(name: string, position: number): boolean
  can(principalHex: string, action: string, resource: string, position: number): boolean
  isSealed(capability: string, resource: string, position: number): boolean
  fuelBudget(
    principalHex: string,
    topic: string,
    position: number,
  ): { readonly mode: 'metered'; readonly max: number } | { readonly mode: 'unmetered' }
  /** Each principal's capabilities at `position`, as data for sandboxed programs (`ctx.can`). */
  grants?(position: number): Readonly<Record<string, readonly string[]>>
  /** The program capabilities the log declares at `position`, sorted. */
  declaredCapabilities?(position: number): readonly string[]
  /**
   * The standing of `fact`'s author, a key that has not joined, writing a command to `topic` at
   * `position`: its sign-in account when its fact carries a valid credential (`null` without one),
   * and `joins` where the page is open to it (its write joins the page: a member's write). Without
   * `joins` it is a guest: a grant to `@anyone`, `@signed-in` or its key gives `write` on the topic.
   * `undefined`: neither, and always for a joined device.
   */
  guest?(fact: SignedFact, topic: string, position: number, timeMs: number): GuestStanding | undefined
  /** The account member device `principalHex` signed in as at `position` (absent: none). */
  account?(principalHex: string, position: number): string | undefined
}

/** A guest writer's standing: the account its credential names, or `null` (anyone's write). */
export interface GuestStanding {
  readonly account: string | null
  /** The name a signed-in guest writes under (`guest_name`); absent when it stays anonymous. */
  readonly displayName?: string
  /**
   * Present where the page is open to this key (a grant to `@anyone` or `@signed-in` on the page
   * gives it `write` there): its write joins the page, so it writes as a member under its role,
   * never as a guest, and programs see the words that role gives it (`ctx.can`).
   */
  readonly joins?: { readonly words: readonly string[] }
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
  constructor(readonly code: string, readonly detail?: string) {
    super(detail === undefined ? code : `${code}: ${detail}`)
    this.name = 'ProgramRejectedError'
  }
}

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
 *   tried again on the next sync or open.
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
  readonly epoch: number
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
 * a retry gets past the fault (after fetching `missing`, on the next sync, or on the next open).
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
    if (init.key !== undefined && (init.reason !== 'key-missing' || typeof init.key.group !== 'string' || !Number.isSafeInteger(init.key.epoch))) throw new Error('FOLD_INTERRUPTION_KEY_MISMATCH')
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

function cloneTopicState(value: unknown): unknown {
  if (value === null || typeof value !== 'object') return value
  const proto = Object.getPrototypeOf(value) as unknown
  if (proto === Object.prototype) {
    const rec = value as Record<string, unknown>
    const copy: Record<string, unknown> = {}
    for (const key of Object.keys(rec)) {
      const v = rec[key]
      if (v !== null && typeof v === 'object') {
        return structuredClone(value)
      }
      setOwn(copy, key, v)
    }
    return copy
  }
  return structuredClone(value)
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

/** A part's derived applies as the fold takes them: distinct topics other than its own, else it is refused. */
function appliesOf(applies: unknown, source: string): readonly string[] {
  if (applies === undefined) return []
  if (!Array.isArray(applies) || applies.length > MAX_APPLIES || applies.some(t => typeof t !== 'string' || t.length === 0 || t === source) ||
    new Set(applies).size !== applies.length) throw new ProgramRejectedError('APPLY_INVALID', source)
  return applies as readonly string[]
}

/**
 * Core Domain Fold Engine (§3.3, §3.4, §6.1–§6.5).
 *
 * Implements:
 *  - strict flow rule & domain isolation (`cross_domain_write`),
 *  - intra-batch deterministic ordering,
 *  - atomic `upgrade(topic, newProgramHash, migrationInput)` + `verify(before, after)`,
 *  - 3-layer sovereign fuel/gas (`SovereignFuelMeter` + `CostSchedule` + `perFactMaxFuel`),
 *  - built-in `outcome(FactId, PartIdx, Status, Usage)` lookup map,
 */
/** A domain's settled state as data (`DomainFoldEngine.exportState`). */
export interface DomainFoldState {
  /** `[topic, programHash or null, state]`, by topic. */
  readonly topics: readonly (readonly [string, string | null, unknown])[]
  /** `[topic, factId]`: each written topic's last accepted write (what `UnsignedFact.assumes` names), by topic. */
  readonly lastOps: readonly (readonly [string, string])[]
  /** `[principalId, factId, effectiveTimeMs]`: each author's last accepted write, by principal id. */
  readonly authorLastOps: readonly (readonly [string, string, number])[]
  /**
   * The ids of the family facts this log folded as imports (ascending; absent when none): each one
   * folds once, however many imports carry it and whichever replica, checkpoint or reopen folds them.
   */
  readonly imported?: readonly string[]
  /** `[topic, results]`: the results each topic keeps, oldest first, by topic (absent when none does). */
  readonly results?: readonly (readonly [string, TopicResults])[]
  /** `[topic, state, what waits]` of batch programs' topics, by topic (absent when none has one). */
  readonly trees?: readonly (readonly [string, TreeState | null, readonly Uint8Array[]])[]
}

/** The results a topic keeps, oldest first, and which number the first has among all it ever had. */
export interface TopicResults { readonly first: number; readonly kept: readonly WriteResult[] }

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
  followed: ReadonlyMap<string, { readonly revision: number; readonly refused: string | null }> = new Map()
  #at = noRows()
  readonly #outcomes = new Map<string, CommandOutcomeRecord>() // `${factId}:${partIdx}` -> outcome
  #under: DomainFoldEngine | null = null // where the outcomes this one lacks are (`#copy`)
  readonly #costSchedule: CostSchedule

  constructor(options: {
    readonly domain: string
    readonly label: FactLabel
    readonly topics: Iterable<string>
    readonly logId: string
    readonly familyRootLogId?: string
    readonly costSchedule?: CostSchedule
  }) {
    this.domain = options.domain
    this.label = options.label
    this.#at = { ...this.#at, topics: new SharedSet(options.topics) }
    this.logId = options.logId
    this.familyRootLogId = options.familyRootLogId
    this.#costSchedule = options.costSchedule ?? DEFAULT_COST_SCHEDULE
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

  async #merged(topic: string, tree: TopicTree): Promise<TreeState | null> {
    if (tree.merged) return tree.state
    const hash = this.programAt(topic), program = hash === undefined ? undefined : this.#batches.get(hash)
    if (program === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: `TOPIC_PROGRAM_MISSING:${topic}@${hash ?? 'unbound'}` })
    await tree.merge((state, adds) => program.merge(topic, state, adds))
    return tree.state
  }

  /** The program of `topic`, whether it is there or could be made. */
  programAt(topic: string): string | undefined {
    const own = this.#at.programs.get(topic), template = own === undefined ? templateOf(topic) : undefined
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
   * with this one, their state as it is.
   */
  bindTemplate(template: string, programHash: string, exact: Pick<ReadonlySet<string>, 'has'> = NOTHING): void {
    const before = this.#at.programs.get(template)
    if (before === programHash) return
    this.#left.clear()
    this.#at.programs.set(template, programHash)
    if (before !== undefined) for (const topic of [...this.topicsOf(template)]) {
      if (this.#at.programs.get(topic) !== before || exact.has(topic)) continue
      this.#at.programs.set(topic, programHash)
    }
  }

  /** The topics whose names fit `template`, in order, whatever bound them. */
  * topicsOf(template: string): Generator<string, undefined> {
    for (const topic of this.#at.topics.with(template.slice(0, template.indexOf('*')))) if (templateOf(topic) === template) yield topic
  }

  /** The bound template that makes `topic`, which isn't there yet. */
  instanceTemplate(topic: string): string | undefined {
    const template = this.hasTopic(topic) ? undefined : templateOf(topic), hash = template === undefined ? undefined : this.#at.programs.get(template)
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

  /** Every topic's state, by name (shared values: callers must not change them). */
  topicStates(copyValues = false): TopicState {
    return this.#at.states.snapshot(copyValues)
  }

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

  /** Load the states and results of these topics, as far as they are in storage. */
  async hydrateTopics(names: Iterable<string> = this.topics): Promise<void> {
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
  getOutcome(factId: string, partIndex: number): CommandOutcomeRecord | undefined {
    let outcome: CommandOutcomeRecord | undefined
    for (let engine: DomainFoldEngine | null = this; engine !== null && outcome === undefined; engine = engine.#under) outcome = engine.#outcomes.get(`${factId}:${partIndex}`)
    const results = outcome === undefined ? undefined : this.#at.results.get(outcome.topic)
    const kept = results === undefined || (results instanceof TopicPage && !results.resident) ? undefined : residentValue(results).kept.findLast(r => r.factId === factId)
    return kept === undefined ? outcome : { ...outcome!, result: kept.result }
  }

  /** The newest results of `topic`'s commands, oldest first (shared values: callers must not change them). */
  getTopicResults(topic: string): readonly WriteResult[] {
    const results = this.#at.results.get(topic)
    return results === undefined ? [] : residentValue(results).kept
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
   * `importState` puts it into a fresh engine. Outcomes of the facts before it are history, not state, and stay out.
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
      ...(this.#at.results.size > 0 ? { results: [...this.#at.results].map(([topic, results]) => [topic, residentValue(results)] as const) } : {}),
      ...(trees.length > 0 ? { trees: trees.map(([topic, tree]) => [topic, tree.state, tree.waiting] as const) } : {}),
    }
  }

  /** What the domain holds now, for the tree that gives its root and for `changedSince`. */
  rows(): DomainRows { return copyRows(this.#at) }

  /** Go on from `rows` (its programs must be registered by the caller). */
  start(rows: DomainRows): void {
    // What the domain names and nothing is bound to stands in no state
    const named = this.#at.topics
    this.#clear()
    this.#at = copyRows(rows)
    for (const topic of named) this.#at.topics.add(topic)
    this.broughtTo = undefined
    this.followed = new Map()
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
    for (const r of history.outcomes) this.#outcomes.set(`${r.factId}:${r.partIndex}`, r)
  }

  #clear(): void {
    this.#left.clear()
    this.#at = { ...noRows(), topics: this.#at.topics, programs: this.#at.programs }
    this.#outcomes.clear()
    this.#under = null
  }

  /** Put an exported state into this engine (its programs must be registered by the caller). */
  importState(state: DomainFoldState): void {
    this.#clear()
    for (const [topic, results] of state.results ?? []) this.#at.results.set(topic, results)
    for (const id of state.imported ?? []) {
      if (!HEX64.test(id)) throw new Error('FOLD_STATE_INVALID: imported lists fact ids')
      this.#at.imported.add(id)
    }
    for (const [topic, tree, waiting] of state.trees ?? []) this.#at.states.set(topic, new TopicTree(tree, waiting))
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
      const call: FoldCall = { outcomes: [], facts: 0, total: rows.length, recover, resolve, reject }
      const held = this.#jobs.length
      let at = 0
      for (const row of rows) {
        const kept = left?.get(computeFactId(row.fact))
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
    const copy = this.ahead.clone()
    copy.#missing = this.#open
    return copy
  }

  /** Whether `fact` says of itself that it rests on a fact that is not folded yet (what its programs read besides shows when they run). */
  waits(fact: SignedFact): boolean {
    return this.#rests(this.#open, fact)
  }

  /** Whether a fact that is not folded yet may still change any of `topics`. */
  unfinished(topics: readonly string[]): boolean {
    return this.#open === 'all' || topics.some(t => (this.#open as ReadonlySet<string>).has(t))
  }

  #rests(open: ReadonlySet<string> | 'all', fact: SignedFact): boolean {
    if (open !== 'all' && open.size === 0) return false
    const plan = this.#planOf(fact)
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

  #stands(run: FactRun): boolean {
    for (const [key, value] of run.reads) if (!sameValue(valueIn(this.#at, key), value)) return false
    return true
  }

  #apply(run: FactRun): void {
    if ((run.change?.adds?.size ?? 0) > 0 && this.#at.unmerged.size === 0) this.#whole = this.#copy()
    if (run.change !== undefined) applyTo(this.#at, run.change)
    for (const rec of run.outcomes) {
      // Its result is the topic's to keep, or to let go
      const { result, ...outcome } = rec
      this.#outcomes.set(`${rec.factId}:${rec.partIndex}`, result === undefined ? rec : outcome)
    }
  }

  #start(job: FoldJob, base: DomainFoldEngine): void {
    const earlier = (job.run ?? job.row.folded)?.change
    const run: FactRun = { reads: new Map(), writes: [], outcomes: [] }
    job.state = 'running'
    job.run = run
    job.taken = false
    this.#active++
    const end = (state: 'done' | 'failed', error?: unknown) => {
      job.state = state
      job.error = error
      this.#active--
      this.#advance()
    }
    const missing = this.#missing, tried = missing === 'all' || missing.size > 0
    const unfinished = () => { throw new FoldInterruptedError({ reason: 'fact-unfinished' }) }
    const beforeWork = (doubted = false) => {
      if (doubted && this.#mayChange(job, run, true)) job.wary = true
      if (job.wary === true && this.#mayChange(job, run, true) || this.#mayChange(job, run) || (tried && [...run.reads.keys()].some(k => (missing as ReadonlySet<string>).has(k)))) unfinished()
    }
    void (async () => {
      if (tried && this.#rests(missing, job.row.fact)) unfinished()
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
   * read what an earlier one of the group writes. `judged`: it is refused without a run. Null: it has to wait.
   */
  #join(group: BatchGroup | null, job: FoldJob, batch: BatchPlan, plan: FactPlan, free: (key: string) => boolean, sinceMs: number): BatchGroup | 'judged' | null {
    // Heads change only where a command counts, and that shows after the run
    if (!plan.needs.every(k => free(k) && (!k.includes('\0') || group?.claims.has(k) !== true))) return null
    const missing = this.#missing, { row } = job, run: FactRun = { reads: new Map(), writes: [], outcomes: [] }
    const factId = computeFactId(row.fact)
    if ((missing === 'all' || missing.size > 0) && this.#rests(missing, row.fact)) {
      job.state = 'failed'
      job.run = run
      job.error = new FoldInterruptedError({ reason: 'fact-unfinished' })
      job.final = true
      return 'judged'
    }
    const refused = this.#refusedBefore(row, batch, key => { run.reads.set(key, valueIn(this.#at, key)) })
    if (refused !== null) {
      run.outcomes.push({ factId, partIndex: batch.partIndex, topic: batch.topic, status: 'rejected', reason: refused, usage: ZERO_USAGE, totalFuel: 0 })
      job.run = run
      job.state = 'done'
      job.taken = false
      return 'judged'
    }
    const seen = batch.bound.uses.filter(u => u.how !== 'add' && group?.claims.has(u.name) !== true).map(u => [u.name, treeAt(this.#at, u.name)] as const)
    // Something that is finished already changed one of its topics after another of the group read it
    if (seen.some(([t, tree]) => { const held = group?.topics.get(t); return held !== undefined && !held.same(tree) })) return null
    group ??= { program: batch.program, jobs: [], topics: new Map(), claims: new Set(), sinceMs }
    for (const u of batch.bound.uses) if (u.how !== 'add' && !group.topics.has(u.name)) group.topics.set(u.name, treeAt(this.#at, u.name))
    for (const k of plan.claims) group.claims.add(k)
    group.jobs.push(job)
    job.run = run
    return group
  }

  /** Why the domain refuses a batch program's command before it runs, or null. */
  #refusedBefore(row: FoldRow, batch: BatchPlan, note: (key: string) => void): string | null {
    const { fact } = row
    if (fact.label !== this.label) return `FLOW_RULE_VIOLATION:label ${fact.label} is not ${this.label}`
    if (fact.target.kind === 'family') return `FAMILY_NOT_HOME:${computeFactId(fact)}`
    const assumed = fact.assumes === undefined ? null : this.#failedAssumption(fact.assumes, note)
    if (assumed !== null) return assumed
    if (batch.refused !== undefined) return batch.refused
    const authorHex = bytesToHex(fact.author), since = this.#boundSince.get(this.#at.programs.has(batch.topic) ? batch.topic : templateOf(batch.topic) ?? '')
    if (since !== undefined && timeOf(row) < since) return `TOPIC_UNBOUND_AT_TIME:${batch.topic}`
    if (row.authority.guest?.(fact, batch.topic, row.authorityPosition, timeOf(row)) === undefined && !row.authority.can(authorHex, 'write', batch.topic, row.authorityPosition)) return `UNAUTHORIZED_WRITE:${batch.topic}`
    const budget = row.authority.fuelBudget(authorHex, batch.topic, row.authorityPosition)
    return batch.bound.fuel > Math.min(budget.mode === 'unmetered' ? Infinity : budget.max, this.#costSchedule.perPartMaxFuel) ? 'FACT_FUEL_EXCEEDED' : null
  }

  #startBatch(group: BatchGroup): void {
    const earlier = group.jobs.map(job => job.row.folded?.change)
    for (const job of group.jobs) { job.state = 'running'; job.taken = false; delete job.final }
    this.#active++
    // The states as they are after the commands done so far, of the topics any of them reads or writes
    const now = new Map(group.topics)
    let done = 0
    void (async () => {
      const states = new Map<string, TreeState | null>(), waiting = new Map<string, readonly Uint8Array[]>()
      for (const [topic, tree] of group.topics) { states.set(topic, await this.#merged(topic, tree)); waiting.set(topic, tree.waiting) }
      const commands = group.jobs.map(({ row, plan }) => ({ fact: row.fact, factId: computeFactId(row.fact), input: plan!.batch!.input, atMs: timeOf(row), placeMs: row.placeMs ?? timeOf(row) }))
      for (const job of group.jobs) job.row.begin?.()
      await group.program.run(commands, states, group.sinceMs, result => {
        const job = group.jobs[done]!, { factId, atMs } = commands[done]!, { partIndex, topic, bound: { uses } } = job.plan!.batch!, run = job.run!
        const accepted = result.code === 'accepted', next = new Map<string, unknown>(), adds = new Map<string, Uint8Array[]>()
        for (const u of uses) if (u.how !== 'add') run.reads.set(u.name, now.get(u.name)!)
        // What it failed to put in stays beside the states from here on
        for (const [name, add] of result.waiting) waiting.set(name, [...waiting.get(name)!, add])
        for (const [name, state] of result.states) next.set(name, new TopicTree(state, waiting.get(name)))
        for (const [name, add] of result.adds) if (!next.has(name)) adds.set(name, [...adds.get(name) ?? [], add])
        run.outcomes.push({ factId, partIndex, topic, status: accepted ? 'accepted' : 'rejected', ...(accepted ? {} : { reason: result.code }), usage: ZERO_USAGE, totalFuel: result.fuel, ...(result.answer.length > 0 ? { answer: result.answer } : {}) })
        if (accepted || next.size > 0 || adds.size > 0) {
          run.change = { head: { opId: factId, authorTimestampMs: atMs }, author: accepted ? principalIdOfKeyHex(bytesToHex(job.row.fact.author)) : null, states: next, adds, written: accepted ? uses.filter(u => u.how === 'write').map(u => u.name) : [], topics: NOTHING, bindings: new Map(), results: [], importedId: null }
          const before = earlier[done]
          if (before !== undefined) keepSame(run, before)
          for (const [name, tree] of run.change.states) now.set(name, tree as TopicTree)
          for (const [name, added] of run.change.adds!) if (now.has(name)) now.set(name, now.get(name)!.with(added))
        }
        run.writes = keysOf(run.change)
        job.state = 'done'
        done++
      })
      if (done < group.jobs.length) throw new Error('BATCH_RUN_INCOMPLETE')
    })().catch((error: unknown) => {
      // It stopped at one of them; those after it did not run
      for (const [i, job] of group.jobs.slice(done).entries()) { job.state = i === 0 ? 'failed' : 'waiting'; if (i === 0) job.error = error }
    }).then(() => {
      this.#active--
      this.#advance()
    })
  }

  /** Get past the fault a run failed on (fetch what it lacked), then run it again; else it is final. */
  #recover(job: FoldJob): void {
    const interruption = interruptionOf(job.error, computeFactId(job.row.fact), undefined)
    if (job.call.recover === undefined) { job.final = true; return }
    job.state = 'running'
    this.#active++
    void job.call.recover(interruption).catch(() => false).then(recovered => {
      this.#active--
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
      this.#apply(run!)
      call.outcomes.push(...run!.outcomes)
      jobs.shift()
      row.committed?.(head.taken === true ? row.folded! : { reads: run!.reads, outcomes: run!.outcomes, ...(run!.change !== undefined ? { change: run!.change } : {}) })
      if (!head.told) row.shown?.(run!.outcomes)
      if (++call.facts === call.total) call.resolve(call.outcomes)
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
      const plan = job.plan ??= this.#planAt(i)
      if (plan === null && i > 0) { delete job.plan; all = true; break }
      const ended = job.state === 'done' || job.state === 'failed'
      // It read what an unfinished fact may still write: whether it stands shows once that is done
      const open = ended && !free(job.run!.reads.keys())
      const stands = ended && !open && base.#stands(job.run!)
      if (job.state === 'done' && stands && i > 0) {
        ahead ??= this.#copy()
        ahead.#apply(job.run!)
        job.shown = true
        if (!job.told) { job.told = true; job.row.shown?.(job.run!.outcomes) }
        sinceMs = timeOf(job.row)
        continue
      }
      // It stopped before costly work (`beforeWork`), for what is finished now
      const early = job.state === 'failed' && !open && job.error instanceof FoldInterruptedError && job.error.reason === 'fact-unfinished' && !tried
      if (job.state === 'failed' && stands && !early && !job.final) this.#recover(job)
      else if ((job.state === 'waiting' || (ended && !open && !stands)) && plan?.batch !== undefined) {
        const base = ahead ?? this
        if (group === null || group.program === plan.batch.program) {
          const joined = base.#join(group, job, plan.batch, plan, k => !blocked.has(k), sinceMs)
          if (joined === 'judged') { judged = true; break }
          if (joined !== null) { group = joined; finished = false; sinceMs = timeOf(job.row); continue }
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
    const head = jobs[0]
    if (head === undefined) return
    // Stopped: what still runs behind it may finish and show first
    if (head.state !== 'failed' || !head.final || this.#active > 0) return
    const calls = new Set(jobs.map(j => j.call))
    const behind: PendingStep[] = []
    for (const job of jobs.slice(1)) {
      const id = computeFactId(job.row.fact)
      if (job.state === 'done' && job.told && job.row.basis !== undefined) this.#left.set(id, { run: job.run!, basis: job.row.basis })
      if (job.state === 'failed' && job.final && job.error instanceof FoldInterruptedError && job.error.derivation !== undefined) behind.push({ factId: id, derivation: job.error.derivation })
    }
    jobs.length = 0
    const factId = computeFactId(head.row.fact)
    for (const call of calls) call.reject(new FoldInterruptedError({ ...interruptionOf(head.error, factId, { facts: call.facts, outcomes: call.outcomes }), behind, cause: head.error }))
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

  /** The first command of `fact` to a topic of a batch program, and that program. */
  #batchCommand(fact: SignedFact): { readonly program: BatchDomainProgram; readonly partIndex: number; readonly topic: string; readonly input: unknown } | null {
    if (this.#batches.size === 0) return null
    for (const [partIndex, part] of fact.parts.entries()) {
      if (part.kind !== 'command' && part.kind !== 'upgrade') continue
      const program = this.#batches.get(this.programAt(part.topic) ?? '')
      if (program !== undefined) return { program, partIndex, topic: part.topic, input: part.kind === 'command' ? part.input : undefined }
    }
    return null
  }

  #batchOf(fact: SignedFact, known: BatchCommandBound | null | undefined): FactPlan | null {
    const command = this.#batchCommand(fact)
    if (command === null) return null
    const { program, partIndex, topic } = command, input = command.input instanceof Uint8Array ? command.input : new Uint8Array()
    const alone = fact.parts.every((p, i) => p.kind === 'assertion' || i === partIndex) && command.input instanceof Uint8Array
    const bound = !alone ? undefined : known !== undefined ? known : program.bound([input])[0]
    const uses = bound?.uses ?? []
    // A batch program is called with one command that names everything it uses, and with nothing else beside it
    const refused = !alone ? 'topic:one_command' : bound === null ? 'program:work_limit'
      : !uses.some(u => u.name === topic) ? 'topic:not_named'
      : uses.some(u => this.programAt(u.name) !== program.hash) ? 'topic:other_program' : undefined
    const used = refused === undefined ? uses : [], changed = used.filter(u => u.how !== 'read').map(u => u.name)
    return {
      alone: false,
      needs: [...used.filter(u => u.how !== 'add').map(u => u.name), ...(fact.assumes ?? []).map(a => headKey(a.topic))],
      claims: [...changed, ...used.filter(u => u.how === 'write').map(u => headKey(u.name)), authorKey(principalIdOfKeyHex(bytesToHex(fact.author))), HEADS],
      own: [],
      batch: { program, partIndex, topic, input, bound: bound ?? { fuel: 0, uses: [] }, ...(refused !== undefined ? { refused } : {}) },
    }
  }

  /** The plan of job `at`. The program is asked about all commands in reach at once. */
  #planAt(at: number): FactPlan | null {
    const command = this.#batchCommand(this.#jobs[at]!.row.fact)
    if (command !== null && this.#jobs[at]!.bound === undefined) {
      const asked = this.#jobs.slice(at, FOLD_AHEAD).flatMap(job => {
        const c = job.plan !== undefined || job.bound !== undefined ? null : this.#batchCommand(job.row.fact)
        return c?.program === command.program && c.input instanceof Uint8Array ? [{ job, input: c.input }] : []
      })
      if (asked.length > 1) for (const [i, bound] of command.program.bound(asked.map(a => a.input)).entries()) asked[i]!.job.bound = bound
    }
    return this.#planOf(this.#jobs[at]!.row.fact, this.#jobs[at]!.bound)
  }

  /** What `fact` says of itself, or `null` for a barrier. */
  #planOf(fact: SignedFact, bound?: BatchCommandBound | null): FactPlan | null {
    const batch = this.#batchOf(fact, bound)
    if (batch !== null) return batch
    let alone = false
    const own: { topic: string; command: string }[] = []
    const needs = new Set<string>(), claims = new Set<string>([authorKey(principalIdOfKeyHex(bytesToHex(fact.author))), HEADS])
    for (const part of fact.parts) {
      // A claim or another assertion changes no state
      if (part.kind === 'assertion') continue
      if (part.kind !== 'command') return null
      const made = !this.hasTopic(part.topic), name = made ? templateOf(part.topic) : part.topic, hash = name === undefined ? undefined : this.#at.programs.get(name)
      // No topic, and none that this command could make: it is refused, or an earlier fact makes it
      if (made && hash === undefined) { own.push({ topic: part.topic, command: '' }); continue }
      const program = this.#programs.get(hash ?? '')
      if (program === undefined) return null
      if (program.parallel !== true) alone = true
      claims.add(headKey(part.topic))
      // Only what lists all topics or programs waits for it
      if (made) for (const k of [programKey(part.topic), NAMES, PROGRAMS]) claims.add(k)
      own.push({ topic: part.topic, command: `${program.hash}\0${part.command}` })
    }
    for (const a of fact.assumes ?? []) needs.add(headKey(a.topic))
    return { alone, needs: [...needs], claims: [...claims], own }
  }

  /** Whether this log is the home of a family target: the copy it names, else its root, in this log's family. */
  #isHome(target: { readonly rootLogId: string; readonly logId?: string }): boolean {
    return (target.logId ?? target.rootLogId) === this.logId && (this.familyRootLogId === undefined || target.rootLogId === this.familyRootLogId)
  }

  /** Why `assumes` fails here (`ASSUMPTION_FAILED:<topic>`), or null when every assumption holds. */
  #failedAssumption(assumes: readonly { readonly topic: string; readonly lastOpId: string | null }[], note: (key: string) => void): string | null {
    for (const a of assumes) {
      note(headKey(a.topic))
      note(programKey(a.topic))
      // One that a command could still make has no last write
      const known = this.hasTopic(a.topic) ? a.topic : templateOf(a.topic)
      if (known !== undefined && known !== a.topic) note(programKey(known))
      if (known === undefined || !(this.hasTopic(known) || this.#at.programs.has(known)) || (this.#at.writes.get(a.topic) ?? null) !== a.lastOpId) return `ASSUMPTION_FAILED:${a.topic}`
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
    const { fact } = row
    for (;;) {
      run.reads.clear()
      const outcomes = run.outcomes
      outcomes.length = 0
      let fuelUsed = 0
      const factId = computeFactId(fact)
      // An import folds the family command it carries, as its author's, at the import's own place
      const imported = importedFactOf(fact)
      const writing = imported ?? fact
      const importedId = imported === null ? null : computeFactId(imported)
      // Only a deterministic outcome of the fact is committed. Anything else that goes wrong while
      // folding it is a fault of this device (a missing content node, a crashed sandbox, a failed
      // fetch): the fold stops before it with nothing of it committed, and the fact stays pending
      // until a retry gets past the fault. Committing a refusal here would split replicas that
      // lack something from replicas that do not.
      try {
        // A fact this domain must not fold (another label, or a family command of another home) is
        // refused on its own: the rest of the batch folds as usual, so no peer can stop a rebuild
        let refusal: string | null = null
        const taken = (id: string): boolean => { note(importKey(id)); return this.#at.imported.has(id) }
        if (fact.label !== this.label) {
          refusal = `FLOW_RULE_VIOLATION:label ${fact.label} is not ${this.label}`
        } else if (imported === null && fact.target.kind === 'family' && !this.#isHome(fact.target)) {
          // A family command enters as itself only its home; every other log imports it
          refusal = `FAMILY_NOT_HOME:${factId}`
        } else if (imported !== null && imported.target.kind === 'family' && this.familyRootLogId !== undefined && imported.target.rootLogId !== this.familyRootLogId) {
          refusal = `FAMILY_IMPORT_TARGET:${importedId}`
        } else if (imported !== null && imported.target.kind === 'family' && (imported.target.logId ?? imported.target.rootLogId) === this.logId) {
          // A log's own command is never imported into it: held as itself, it never applies twice
          refusal = `FAMILY_IMPORT_OWN:${importedId}`
        } else if ((imported !== null || fact.target.kind === 'family') && taken(importedId ?? factId)) {
          // A family fact folds once here: as the first import of it, never again by another
          // import of it or as itself (a checkpoint carries which were imported)
          refusal = `FAMILY_IMPORT_DUPLICATE:${importedId ?? factId}`
        }
        if (refusal === null && imported !== null) {
          // Importing is writing: the importer writes each topic as a joined member, never as a guest
          const importerHex = bytesToHex(fact.author)
          for (const part of imported.parts) {
            if (part.kind !== 'command') continue
            const standing = row.authority.guest?.(fact, part.topic, row.authorityPosition, fact.authorTime ?? row.timeMs)
            if (standing !== undefined || !row.authority.can(importerHex, 'write', part.topic, row.authorityPosition)) {
              refusal = `UNAUTHORIZED_IMPORT:${part.topic}`
              break
            }
          }
        }
        if (refusal !== null) {
          for (let partIndex = 0; partIndex < writing.parts.length; partIndex++) {
            const part = writing.parts[partIndex]!
            if (part.kind === 'assertion' || part.kind === 'import') continue
            const rec: CommandOutcomeRecord = { factId, partIndex, topic: part.topic, status: 'rejected', reason: refusal, usage: ZERO_USAGE, totalFuel: 0 }
            outcomes.push(rec)
          }
          return
        }

        const intentId = computeIntentId(writing)
        const authorHex = bytesToHex(writing.author)
        const authorPrincipalIdHex = principalIdOfKeyHex(authorHex)
        const effectiveTimeMs = fact.authorTime ?? row.timeMs

        // Optimistic concurrency: a fact assuming a topic's last write is refused whole once it moved
        const failedAssumption = writing.assumes === undefined ? null : this.#failedAssumption(writing.assumes, note)
        if (failedAssumption !== null) {
          for (let partIndex = 0; partIndex < writing.parts.length; partIndex++) {
            const part = writing.parts[partIndex]!
            if (part.kind === 'assertion' || part.kind === 'import') continue
            const rec: CommandOutcomeRecord = { factId, partIndex, topic: part.topic, status: 'rejected', reason: failedAssumption, usage: ZERO_USAGE, totalFuel: 0 }
            outcomes.push(rec)
          }
          return
        }

        // Stage all parts of a multi-part SignedFact before committing so failure in any later part
        // rolls back earlier parts atomically (zero partial state or binding commits).
        const stagedState = new Map<string, unknown>()
        const stagedBindings = new Map<string, string>()
        const stagedDynamicTopics = new Set<string>()
        const stagedOutcomes: CommandOutcomeRecord[] = []
        let factFailed = false

        const getStagedState = (topic: string): unknown =>
          stagedState.has(topic) ? stagedState.get(topic) : this.#at.states.get(topic)
        const getStagedBinding = (topic: string): string | undefined =>
          stagedBindings.has(topic) ? stagedBindings.get(topic) : this.#at.programs.get(topic)
        /** The topics whose state its commands left as it was: written, with nothing changed. */
        const kept = new Set<string>()
        const stagedResults: { readonly topic: string; readonly keep: number; readonly record: WriteResult }[] = []
        const reduceStaged = async (prog: DomainProgram, topic: string, before: unknown, command: string, input: unknown, rctx: DomainFoldContext) => {
          let res = await prog.reduce(cloneTopicState(before), command, input, rctx)
          const keep = prog.results ?? RESULTS_KEPT
          if (res.result !== undefined) {
            const result = keptOutput(prog, res.result, topic)
            res = { ...res, result }
            if (resultBytes(result, topic) > RESULT_MAX_BYTES) throw new ProgramRejectedError('RESULT_TOO_LARGE', topic)
            // Those before it are there when this fact commits
            if (keep > 0) this.getTopicResults(topic)
            if (keep > 0) stagedResults.push({ topic, keep, record: { factId, operationId: rctx.commandId, authorHex: rctx.authorHex, timeMs: rctx.effectiveTimeMs, result } })
          }
          this.#keeps.set(`${prog.hash}\0${command}`, res.keep === true)
          const next = res.keep === true ? before : keptOutput(prog, res.state, topic)
          return { res, next, commit: () => { if (res.keep === true) kept.add(topic); else stagedState.set(topic, next) } }
        }

        const there = (topic: string): boolean => this.hasTopic(topic) || stagedDynamicTopics.has(topic)
        /** Why `command` can't write `topic`, or null. Its first use makes a topic of a template, empty, which stays only if the fact is accepted. */
        const openTopic = (topic: string, command: string): string | null => {
          if (there(topic)) return null
          const template = templateOf(topic), hash = template === undefined ? undefined : this.#at.programs.get(template)
          if (template !== undefined) note(programKey(template))
          if (hash === undefined) return `UNKNOWN_TOPIC_IN_DOMAIN:${topic}`
          const program = this.#programs.get(hash)
          if (this.#batches.has(hash)) return `UNKNOWN_TOPIC_IN_DOMAIN:${topic}`
          // The log bound it: a device that does not have the program cannot decide
          if (program === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: `TOPIC_PROGRAM_MISSING:${template!}@${hash}` })
          if (program.instanceCommands?.includes(command) !== true || row.authority.reservedTopic?.(topic, row.authorityPosition) === true ||
            effectiveTimeMs < (this.#boundSince.get(template!) ?? 0)) return `UNAUTHORIZED_DYNAMIC_TOPIC_BIND:${topic}`
          stagedDynamicTopics.add(topic)
          stagedBindings.set(topic, hash)
          stagedState.set(topic, {})
          return null
        }

        // The command's author is judged as if it wrote to this log, here (an import's guest counts as one)
        const standingOf: SignedFact = imported === null ? fact : { ...imported, target: fact.target }
        let updates: DomainFoldContext['updates'] | undefined
        for (let partIndex = 0; partIndex < writing.parts.length; partIndex++) {
          const part = writing.parts[partIndex]!
          if (part.kind === 'assertion' || part.kind === 'import') continue

          if (factFailed) {
            stagedOutcomes.push({
              factId,
              partIndex,
              topic: part.topic,
              status: 'rejected',
              reason: 'ATOMIC_FACT_SKIPPED_AFTER_FAILURE',
              usage: ZERO_USAGE,
              totalFuel: 0,
            })
            continue
          }

          note(programKey(part.topic))
          const closed = part.kind === 'upgrade' ? there(part.topic) ? null : `UNKNOWN_TOPIC_IN_DOMAIN:${part.topic}` : openTopic(part.topic, part.command)
          if (closed !== null) {
            stagedOutcomes.push({ factId, partIndex, topic: part.topic, status: 'rejected', reason: closed, usage: ZERO_USAGE, totalFuel: 0 })
            factFailed = true
            continue
          }

          // Every replica checks the writer against the log's authority at the fact's position: a
          // sequencer (which cannot read an encrypted fact's inner author) is never what decides. A
          // key that has not joined (the oracle's `guest` answers nothing for a joined device) writes
          // as a member only where the page is open to it (`joins`: its write joins the page), else
          // only as a guest, even where `@anyone` holds `write` on the topic; a guest writes commands
          // only: never an upgrade, never a binding
          const standing = part.kind === 'command' ? row.authority.guest?.(standingOf, part.topic, row.authorityPosition, effectiveTimeMs) : undefined
          const joins = standing?.joins
          const guest = joins !== undefined ? undefined : standing
          const writer = joins !== undefined || (guest === undefined && (part.kind !== 'command' || row.authority.can(authorHex, 'write', part.topic, row.authorityPosition)))
          const account = standing !== undefined ? (standing.account ?? undefined) : row.authority.account?.(authorHex, row.authorityPosition)
          if (!writer && guest === undefined) {
            stagedOutcomes.push({
              factId,
              partIndex,
              topic: part.topic,
              status: 'rejected',
              reason: `UNAUTHORIZED_WRITE:${part.topic}`,
              usage: ZERO_USAGE,
              totalFuel: 0,
            })
            factFailed = true
            continue
          }

          // Resolve fuel budget from Datalog authority (§6.5)
          const resolvedBudget = row.authority.fuelBudget(authorHex, part.topic, row.authorityPosition)
          let rawBudget =
            resolvedBudget.mode === 'unmetered'
              ? this.#costSchedule.perPartMaxFuel
              : Math.min(resolvedBudget.max, this.#costSchedule.perPartMaxFuel)
          if (part.kind === 'command' && part.gasLimit !== undefined) {
            rawBudget = Math.min(rawBudget, part.gasLimit)
          }

          if (fuelUsed + rawBudget > this.#costSchedule.perFactMaxFuel) {
            stagedOutcomes.push({
              factId,
              partIndex,
              topic: part.topic,
              status: 'rejected',
              reason: 'FACT_FUEL_EXCEEDED',
              usage: ZERO_USAGE,
              totalFuel: 0,
            })
            factFailed = true
            continue
          }

          const meter = new SovereignFuelMeter({
            budget: rawBudget,
            schedule: this.#costSchedule,
            unmetered: resolvedBudget.mode === 'unmetered',
          })

          updates ??= writing.parts.flatMap(p => p.kind === 'command' ? [{ topic: p.topic, command: p.command, input: p.input }] : [])
          const ctx: DomainFoldContext = {
            beforeWork,
            author: writing.author,
            authorHex,
            authorPrincipalIdHex,
            factId,
            intentId,
            commandId: writing.commandId ?? intentId,
            updates,
            updateIndex: writing.parts.slice(0, partIndex).filter(p => p.kind === 'command').length,
            expects: (writing.assumes ?? []).map(a => a.topic),
            resultOf: i => {
              const at = writing.parts.flatMap((p, index) => p.kind === 'command' ? [index] : [])[i]
              return at === undefined ? undefined : stagedOutcomes.find(o => o.partIndex === at)?.result
            },
            content: writing.content ?? [],
            effectiveTimeMs,
            domain: this.domain,
            label: this.label,
            topic: part.topic,
            meter,
            declaredCapabilities: () => row.authority.declaredCapabilities?.(row.authorityPosition),
            authorityGrants: () => {
              const table = row.authority.grants?.(row.authorityPosition)
              // A key whose write joins an open page holds its role's words from this write on
              return joins === undefined || joins.words.length === 0 ? table : { ...(table ?? {}), [authorHex]: joins.words }
            },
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
              }, value => cloneTopicState(residentValue(value)))
            },
            can: (action, resource, pHex) =>
              row.authority.can(pHex ?? authorHex, action, resource, row.authorityPosition),
            ...(guest !== undefined ? { guest } : {}),
            ...(account !== undefined ? { account } : {}),
            readTopic: targetTopic => {
              note(targetTopic)
              if (this.hasTopic(targetTopic) || stagedDynamicTopics.has(targetTopic)) return cloneTopicState(getStagedState(targetTopic))
              // Domain isolation (§3.3, §3.4): a domain reads only its own topics
              throw new FlowRuleViolationError(`Domain ${this.domain} cannot read topic ${targetTopic}`)
            },
          }

          // The reducer works on a copy, so staged state stays intact until the part succeeds.
          note(part.topic)
          const prevState = getStagedState(part.topic)

          let outcome: CommandOutcomeRecord
          try {
            if (part.kind === 'upgrade') {
              // Atomic in-app reducer upgrade + migration + verify(before, after) (§3.2, §6.1)
              if (!row.authority.can(authorHex, 'bind', part.topic, row.authorityPosition)) {
                throw new ProgramRejectedError(`UPGRADE_UNAUTHORIZED:${part.topic}`)
              }
              if (row.authority.isSealed('bind', part.topic, row.authorityPosition)) {
                throw new ProgramRejectedError(`UPGRADE_SEALED:${part.topic}`)
              }
              // The fact names the program: one this engine does not run is refused alike everywhere
              const nextProgram = this.#programs.get(part.newProgramHash)
              if (!nextProgram) throw new ProgramRejectedError(`UPGRADE_PROGRAM_MISSING:${part.newProgramHash}`)
              meter.charge('jsTicks', 10)
              const migrated = nextProgram.migrate
                ? keptOutput(nextProgram, await nextProgram.migrate(cloneTopicState(prevState), part.migrationInput, ctx), part.topic)
                : prevState
              if (nextProgram.verify && !(await nextProgram.verify(cloneTopicState(prevState), migrated, ctx))) {
                throw new ProgramRejectedError(`UPGRADE_POSTCONDITION_FAILED:${part.topic}`)
              }
              stagedBindings.set(part.topic, part.newProgramHash)
              stagedState.set(part.topic, migrated)
              outcome = {
                factId,
                partIndex,
                topic: part.topic,
                status: 'accepted',
                usage: meter.snapshotUsage(),
                totalFuel: meter.totalFuel,
              }
            } else {
              const progHash = getStagedBinding(part.topic)
              // The log binds the topic only after the command's author time: every replica answers
              // the same (the live fold holding the binding, the settled fold not yet), so the
              // command is refused and the fold goes on
              const since = stagedBindings.has(part.topic) ? undefined : this.#boundSince.get(part.topic)
              if (since !== undefined && effectiveTimeMs < since) throw new ProgramRejectedError(`TOPIC_UNBOUND_AT_TIME:${part.topic}`)
              const prog = progHash ? this.#programs.get(progHash) : undefined
              // The log bound the topic to this program: a device that does not have it cannot decide
              if (!prog) throw new FoldInterruptedError({ reason: 'host-fault', detail: `TOPIC_PROGRAM_MISSING:${part.topic}@${progHash ?? 'unbound'}` })
              meter.charge('jsTicks', 5)
              const { res, next, commit } = await reduceStaged(prog, part.topic, prevState, part.command, part.input, ctx)
              if (prog.verify && !(await prog.verify(cloneTopicState(prevState), next, ctx))) {
                throw new ProgramRejectedError(`POSTCONDITION_FAILED:${part.topic}`)
              }
              commit()
              // Derived applies (docs/PARALLEL_FOLDS.md): the writes this part staged for other topics
              // of the domain, applied right after it by their own programs, as its author, on its
              // meter. They are part of this part: its outcome covers them, and one refused refuses it.
              const applies = appliesOf(res.applies, part.topic)
              if (applies.length > 0 && res.continuation !== undefined) throw new ProgramRejectedError('APPLY_YIELDED', part.topic)
              const applyUpdates = [...ctx.updates]
              for (const target of applies) {
                note(programKey(target))
                note(target)
                const closedTarget = openTopic(target, 'applyFrom')
                if (closedTarget !== null) throw new ProgramRejectedError(closedTarget)
                const targetStanding = row.authority.guest?.(standingOf, target, row.authorityPosition, effectiveTimeMs)
                const targetJoins = targetStanding?.joins
                const targetGuest = targetJoins !== undefined ? undefined : targetStanding
                if (targetJoins === undefined && targetGuest === undefined && !row.authority.can(authorHex, 'write', target, row.authorityPosition)) {
                  throw new ProgramRejectedError(`UNAUTHORIZED_WRITE:${target}`)
                }
                const targetSince = stagedBindings.has(target) ? undefined : this.#boundSince.get(target)
                const targetHash = getStagedBinding(target)
                // The log binds it later or not at all: a part may name any topic, so that is a refusal
                if (targetSince !== undefined ? effectiveTimeMs < targetSince : targetHash === undefined) throw new ProgramRejectedError(`TOPIC_UNBOUND_AT_TIME:${target}`)
                const targetProg = targetHash ? this.#programs.get(targetHash) : undefined
                if (!targetProg) throw new FoldInterruptedError({ reason: 'host-fault', detail: `TOPIC_PROGRAM_MISSING:${target}@${targetHash ?? 'unbound'}` })
                const before = getStagedState(target)
                const applyInput = { command: 'applyFrom', arguments: { topic: part.topic } }
                applyUpdates.push({ topic: target, command: 'applyFrom', input: applyInput })
                const targetAccount = targetStanding !== undefined ? (targetStanding.account ?? undefined) : row.authority.account?.(authorHex, row.authorityPosition)
                const applyCtx: DomainFoldContext = {
                  author: ctx.author,
                  authorHex: ctx.authorHex,
                  authorPrincipalIdHex: ctx.authorPrincipalIdHex,
                  factId: ctx.factId,
                  intentId: ctx.intentId,
                  commandId: ctx.commandId,
                  updates: [...applyUpdates],
                  updateIndex: applyUpdates.length - 1,
                  expects: ctx.expects,
                  resultOf: i => i === ctx.updateIndex ? res.result : ctx.resultOf(i),
                  content: ctx.content,
                  effectiveTimeMs: ctx.effectiveTimeMs,
                  domain: ctx.domain,
                  label: ctx.label,
                  topic: target,
                  meter,
                  declaredCapabilities: () => row.authority.declaredCapabilities?.(row.authorityPosition),
                  authorityGrants: () => {
                    const table = row.authority.grants?.(row.authorityPosition)
                    return targetJoins === undefined || targetJoins.words.length === 0 ? table : { ...(table ?? {}), [authorHex]: targetJoins.words }
                  },
                  foldHeads: () => ctx.foldHeads(),
                  topicPrograms: () => ctx.topicPrograms(),
                  readableTopics: () => ctx.readableTopics(),
                  can: (action, resource, pHex) => ctx.can(action, resource, pHex),
                  ...(targetGuest !== undefined ? { guest: targetGuest } : {}),
                  ...(targetAccount !== undefined ? { account: targetAccount } : {}),
                  readTopic: topic => ctx.readTopic(topic),
                  beforeWork,
                }
                meter.charge('jsTicks', 5)
                const { res: applied, next: appliedState, commit: commitApplied } = await reduceStaged(targetProg, target, before, 'applyFrom', applyInput, applyCtx).catch((error: unknown) => {
                  // The part's outcome is all its author sees of it: it says which topic refused
                  throw error instanceof ProgramRejectedError ? new ProgramRejectedError(error.message, `topic ${target}`) : error
                })
                // An apply is final: it neither yields nor applies further
                if (applied.continuation !== undefined || (applied.applies?.length ?? 0) > 0) throw new ProgramRejectedError('APPLY_NOT_FINAL', target)
                if (targetProg.verify && !(await targetProg.verify(cloneTopicState(before), appliedState, applyCtx))) {
                  throw new ProgramRejectedError(`POSTCONDITION_FAILED:${target}`)
                }
                commitApplied()
              }
              outcome = {
                factId,
                partIndex,
                topic: part.topic,
                status: res.continuation !== undefined ? 'yielded' : 'accepted',
                ...(res.continuation !== undefined ? { continuation: res.continuation } : {}),
                ...(res.result !== undefined ? { result: res.result } : {}),
                usage: meter.snapshotUsage(),
                totalFuel: meter.totalFuel,
              }
            }
          } catch (err) {
            // A fault of this device: the batch stops before this fact (see the fact's `catch`)
            if (!isDeterministicOutcome(err)) throw err
            factFailed = true
            if (err instanceof SovereignFuelExhaustedError) {
              outcome = {
                factId,
                partIndex,
                topic: part.topic,
                status: 'fuel_exhausted',
                reason: err.message,
                usage: err.usage,
                totalFuel: err.totalFuel,
              }
            } else {
              outcome = {
                factId,
                partIndex,
                topic: part.topic,
                status: 'rejected',
                reason: err instanceof Error ? err.message : String(err),
                usage: meter.snapshotUsage(),
                totalFuel: meter.totalFuel,
              }
            }
          }

          fuelUsed += outcome.totalFuel
          stagedOutcomes.push(outcome)
        }

        if (!factFailed) {
          // What the fact writes: its parts' topics and their derived applies' (every one staged)
          const written = [...new Set([...stagedState.keys(), ...kept])]
          run.change = { head: { opId: factId, authorTimestampMs: effectiveTimeMs }, author: written.length > 0 ? authorPrincipalIdHex : null, states: stagedState, written, topics: stagedDynamicTopics, bindings: stagedBindings, results: stagedResults, importedId }
          run.writes = keysOf(run.change)
        }

        for (const rec of stagedOutcomes) {
          const finalRec: CommandOutcomeRecord = factFailed && (rec.status === 'accepted' || rec.status === 'yielded')
            ? {
                factId: rec.factId,
                partIndex: rec.partIndex,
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
      topics: [],
      logId: this.logId,
      ...(this.familyRootLogId !== undefined ? { familyRootLogId: this.familyRootLogId } : {}),
      costSchedule: this.#costSchedule,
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
