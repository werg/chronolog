/**
 * The runner of batch programs (batch-types.ts has what callers see, batch-messages.ts the messages, batch-words.ts what a program can ask, batch-state.ts what it is
 * answered from, batch-machine.ts the instances).
 *
 * ## A fact
 * The program gets one fact at a time, always on the memory it was compiled with, and asks for all it wants to know of the topics. So what comes of a fact depends on the
 * fact, the config, its place and the topics it uses, and on nothing that this device did before. Whatever saves time is on this side: the nodes that are in memory,
 * the instances, and that the facts of a batch go into the tree together.
 *
 * - **What isn't in memory** ends the call, and nothing that it had come to counts, not even a refusal. The facts after it run ahead, without effect, to find out what they
 *   lack too. All of that is thrown in one `MissingPartsError`. The next call first follows each of these ways to its end, and only then asks the program again.
 * - **What it took** is counted here: the program's instructions, its words and the bytes of its messages, all in instructions. A fact may take what its `bound` says, and at
 *   most `limits.maxGuard`. With less than enough it is refused, has taken all of that, and leaves no trace in the topics.
 * - **Whatever else the program does wrong** with a fact comes to the same refusal (`WORK_LIMIT`), and the log goes on. No mistake of a program stops a log.
 *
 * ## What was added
 * `add` and `offer` say what is to be put in and where, and the runner puts it in (`putIn`). In a topic that a fact only adds to this never fails: that a path leads to an amount
 * stands in its bytes, and nothing else ever stands there. So it can be done at any time after the fact counted, in any order.
 */
import { bytesToHex, concatBytes, decodeCanonicalCbor, encodeCanonicalCbor, equalBytes, principalIdSync, sha256Sync, type CborValue } from '@chronolog/canonical'
import { WASM_INSTRUCTIONS_PER_FUEL, wasmFuel } from '@chronolog/kernel'
import { verifyMLDSA65Sync } from '@chronolog/protocol'
import { computeCasHash } from '@chronolog/records'
import { stateParts, WitnessError, type NotShown, type PartsTree, type StateParts, type TreeWords, type WordEdits } from '@chronolog/state-tree'
import { batchCounters } from './batch-counters.js'
import { BatchMachine, BatchMachines } from './batch-machine.js'
import { ABOUT, adoptMessage, changesMessage, factMessages, MESSAGE_LIMITS, queryMessage, readJudge, startMessage, verdictMessage, type BatchAnswer, type FactMessages, type SaidOutcome } from './batch-messages.js'
import { Lacks, readPath, ROOT_PATH, tableOf, TopicMemory, TopicNow, type TreeSource, type WordPath } from './batch-state.js'
import { Stopped } from './batch-stopped.js'
import {
  ASKED_MEMORY_BYTES, BatchFaultError, BatchInterruptedError, BatchProgramError, MAX_ASKED_ANSWER_BYTES, MAX_ADOPT_STEPS, MissingPartsError, PROGRAM_FAILED, WORK_LIMIT, WORK_LIMIT_STAGE,
  type BatchAbout, type BatchAdd, type BatchAdopted, type BatchAdoptStep, type BatchBefore, type BatchBound, type BatchBytes, type BatchChanges, type BatchContext, type BatchFact, type BatchHost, type BatchHow, type BatchKey, type BatchLimits, type BatchMerged, type BatchNode, type BatchOutcome,
  type BatchPlaceToGoOn, type BatchProgram, type BatchRefused, type BatchResult, type BatchRun, type BatchStarted, type BatchState, type BatchStep, type BatchTopic, type BatchTrace, type BatchTraceKind, type BatchVerdict,
} from './batch-types.js'
import { BATCH_WORDS, type WordHost } from './batch-words.js'
import { compilePinnedWasm } from './pinned-wasm-compile.js'
import { compilePinnedWasmAsync, PinnedWasmRejectedError, type PinnedWasm } from './pinned-wasm.js'
import { HostFaultError, MissingContentNodesError } from './sandbox-errors.js'
import { assertWasmCompilable } from './wasm-compile-budget.js'
import { WasmModuleRejectedError } from './wasm-instrumentation.js'

export * from './batch-types.js'
export { MissingContentNodesError } from './sandbox-errors.js'
export { batchCounters, resetBatchCounters } from './batch-counters.js'
export { MAX_BATCH_ANSWER_BYTES, MAX_BATCH_MESSAGE_BYTES } from './batch-messages.js'

/** What `about` and `bound` may take, in instructions, for each fact. */
const READING = 2 ** 29
/** What a call may take that has no fact: a question, one step of a conversion, one part of what differs. */
const ASKING = 2 ** 32
/** What a program begins with has no bound: so much more for each of its bytes. */
const STARTING_FOR_BYTE = 20_000

/** So many facts run ahead of one that lacks something. */
const MAX_AHEAD = 1_024
/** Beyond so many nodes or topics in memory, those that were used least lately go. */
const MAX_NODES = 50_000, MAX_TOPICS = 20_000
const MAX_VERDICTS = 256

const NOTHING = new Uint8Array(0)

/** No verdict can be given on this step, on any device. That convicts nobody. */
class NoVerdict extends Error {}
/** The evidence shows too little, or comes with keys that do not fit. */
class Shown extends Error {
  constructor(readonly says: 'none' | 'short' | 'keys') { super(says) }
}

/** What stands behind a fact. `declared`: the content its author declares. `signers`: its author and all whose signatures it holds, in hex. */
interface Behind { readonly declared: readonly string[]; readonly signers: Pick<ReadonlySet<string>, 'has'> }
const behind = (bound: BatchBound, fact: BatchFact): Behind => ({ declared: fact.content ?? [], signers: new Set([...bound.signers, ...fact.author === undefined ? [] : [fact.author]].map(bytesToHex)) })
/** `asked`: about whose signatures the other module asked, in hex. */
interface Verdict { readonly bytes: Uint8Array | null; readonly asked: ReadonlySet<string> }

const unexpected = (answer: BatchAnswer): Stopped => new Stopped('message', answer.kind === 'fault' ? `it says ${answer.reason}` : `${answer.kind} is no answer here`)
const sameRoot = (a: BatchState | null, b: PartsTree | null): boolean => a === null || b === null ? a === b : equalBytes(a.root, b.root)

/** What a program says to one question, in an instance of its own. It may import the words, and none of them has anything to say here. Null for all that is no answer: it traps, or takes or says more than it may. */
function answerOf(program: PinnedWasm, message: Uint8Array, instructions: number): Uint8Array | null {
  try {
    return new BatchMachine(program).say(message, instructions, MAX_ASKED_ANSWER_BYTES).said.slice()
  } catch (error) {
    if (error instanceof Stopped) return null
    throw error
  }
}

// ---- what a program's words are about ----

/** Puts in what was added or offered. */
const putIn = (now: TopicNow, path: WordPath, value: Uint8Array, bounded = false): void => { if (path.is === 'amount') now.addIn(path, value, bounded); else now.offer(path, value) }
type Tables = Pick<WordHost, 'tables' | 'leaving'>

/** The words of a call without a fact, about topics by number. */
class Asking implements WordHost {
  readonly verdictPrice: number = 0
  readonly tables: ReadonlySet<string>
  readonly leaving: ReadonlySet<string> | null
  constructor({ tables, leaving }: Tables, readonly topics: TopicNow[], readonly find: (name: string) => number, readonly writes = false) { this.tables = tables; this.leaving = leaving }
  topic(name: string): number { return this.find(name) }
  read(topic: number): TopicNow {
    const now = this.topics[topic]
    if (now === undefined) throw new Stopped('message', 'it asks about a topic that is none')
    return now
  }
  /** The topic at 1 is one as it was before. */
  write(topic: number): TopicNow {
    if (!this.writes || topic === 1 && this.find === NO_NAMES) throw new Stopped('message', 'nothing can be written here')
    return this.read(topic)
  }
  add(topic: number, path: WordPath, value: Uint8Array): void { putIn(this.write(topic), path, value, true) }
  differ(path: WordPath, most: number, after: Uint8Array): Uint8Array {
    if (this.writes || this.find !== NO_NAMES) throw new Stopped('message', 'there is nothing here to compare')
    return this.read(0).differ(this.read(1), path, most, after)
  }
  signed(): boolean { throw new Stopped('message', 'only a fact asks about signatures') }
  ask(): Uint8Array | null { throw new Stopped('message', 'only a fact asks other programs') }
  verdict(): Uint8Array | null { throw new Stopped('message', 'only a fact asks for a verdict') }
}
const NO_NAMES = (): number => { throw new Stopped('message', 'this call is about one topic') }

/** One that a fact uses. `now` null: its state was not given, since the fact only adds to it. */
interface Used { readonly number: number; readonly how: BatchHow; readonly now: TopicNow | null }
interface Added { readonly used: Used; readonly path: WordPath; readonly value: Uint8Array }

/** The words of one fact. */
class Deciding implements WordHost {
  readonly #uses: ReadonlyMap<string, Used>
  readonly #list: readonly Used[]
  readonly #names: readonly string[]
  readonly added: Added[] = []
  readonly tables: ReadonlySet<string>
  readonly leaving = null
  constructor({ tables }: Tables, uses: ReadonlyMap<string, Used>, readonly behind: Behind, readonly host: BatchHost, readonly judge: { readonly price: number; readonly verdict: ((module: string, message: Uint8Array) => Uint8Array | null) | null }, readonly asked?: Set<string>) {
    this.tables = tables
    this.#uses = uses
    this.#list = [...uses.values()]
    this.#names = [...uses.keys()]
  }
  get verdictPrice(): number { return this.judge.price }
  topic(name: string): number {
    if (!this.#uses.has(name)) throw new Stopped('message', `it uses ${name} without saying so`)
    return this.#names.indexOf(name)
  }
  #used(topic: number, may: (how: BatchHow) => boolean): Used {
    const used = this.#list[topic]
    if (used === undefined || !may(used.how)) throw new Stopped('message', 'it does something with a topic without saying so')
    return used
  }
  read(topic: number): TopicNow { return this.#used(topic, how => how !== 'add').now! }
  write(topic: number): TopicNow { return this.#used(topic, how => how === 'write').now! }
  add(topic: number, path: WordPath, value: Uint8Array): void {
    const used = this.#used(topic, how => how !== 'read')
    if (used.how === 'write') putIn(used.now!, path, value, true)
    else this.added.push({ used, path, value })
  }
  differ(): Uint8Array { throw new Stopped('message', 'there is nothing here to compare') }
  signed(by: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
    const id = bytesToHex(by)
    this.asked?.add(id)
    if (!this.behind.signers.has(id)) {
      // Its own log knew whether that one signed: a guess here could convict somebody
      if (this.asked !== undefined) throw new NoVerdict()
      return false
    }
    const key = this.host.key?.(by) ?? null
    if (key === null || !equalBytes(principalIdSync(key), by)) throw new HostFaultError(`batch program: the key of ${id} is not here`)
    return verifyMLDSA65Sync(key, message, signature)
  }
  ask(bytes: Uint8Array, message: Uint8Array, instructions: number): Uint8Array | null {
    const hash = computeCasHash(bytes)
    let program: PinnedWasm
    try { program = compilePinnedWasm(hash, bytes, { memoryMaxBytes: ASKED_MEMORY_BYTES, exports: ['call'], words: BATCH_WORDS }) } catch (error) {
      if (error instanceof PinnedWasmRejectedError) return null
      throw error
    }
    return answerOf(program, message, instructions)
  }
  verdict(module: Uint8Array, message: Uint8Array): Uint8Array | null {
    // Null would give a step that did have a verdict another outcome than its log signed, and so convict who signed it
    if (this.judge.verdict === null) throw new NoVerdict()
    const name = bytesToHex(module)
    return this.behind.declared.includes(name) ? this.judge.verdict(name, message) : null
  }
}

// ---- evidence ----

const asBytes = (value: CborValue | undefined): Uint8Array => { if (!(value instanceof Uint8Array)) throw new Shown('none'); return value }
const asList = (value: CborValue | undefined, size?: number): readonly CborValue[] => {
  if (!Array.isArray(value) || size !== undefined && value.length !== size) throw new Shown('none')
  return value as readonly CborValue[]
}
function decoded(bytes: Uint8Array): CborValue { try { return decodeCanonicalCbor(bytes, MESSAGE_LIMITS) } catch { throw new Shown('none') } }

/** One topic as its evidence shows it. */
class WitnessSource implements TreeSource {
  readonly #parts: StateParts = stateParts()
  readonly words: TreeWords = this.#parts.words()
  /** Null in a public state. `empty`: where nothing was, the state with nothing in it that the signer began with. */
  readonly #keys: { readonly empty: PartsTree | null; readonly edits: readonly CborValue[] } | null
  readonly tree: PartsTree | null
  readonly #trees: PartsTree[] = []
  #edits = 0
  constructor(root: Uint8Array | undefined, evidence: CborValue, keys: CborValue | undefined) {
    const open = (root: Uint8Array, witness: CborValue | undefined): PartsTree => {
      try {
        const tree = this.words.open(root, asBytes(witness))
        this.#trees.push(tree)
        return tree
      } catch (error) { throw error instanceof WitnessError ? new Shown('none') : error }
    }
    const [witness, told] = asList(evidence, 2)
    this.tree = root === undefined ? null : open(root, witness)
    for (const value of asList(told)) { try { this.words.told(asBytes(value)) } catch (error) { throw error instanceof HostFaultError ? error : new Shown('none') } }
    if (keys === undefined) { this.#keys = null; return }
    const [empty, shows, edits] = asList(keys, 3)
    if (empty !== null && asBytes(empty).length !== 32) throw new Shown('none')
    this.#keys = { empty: empty === null ? null : open(asBytes(empty), shows), edits: asList(edits) }
    const nothing = this.#keys.empty === null ? null : this.words.place(this.#keys.empty, ROOT_PATH.bytes)
    if (nothing !== null && !('kind' in nothing && nothing.kind === 'map' && nothing.count === 0)) throw new Shown('keys')
  }
  empty(): PartsTree {
    if (this.#keys !== null) { if (this.#keys.empty === null) throw new Shown('keys'); return this.#keys.empty }
    const tree = this.#parts.of({})
    this.#trees.push(tree)
    return tree
  }
  bring(): never { throw new Shown('short') }
  edit(tree: PartsTree, edits: WordEdits): PartsTree | NotShown {
    if (this.#keys === null) return this.words.with(tree, edits, NOTHING)
    const keys = this.#keys.edits[this.#edits++]
    if (keys === undefined) throw new Shown('keys')
    let covered: boolean | NotShown
    try { covered = this.words.covered(tree, edits, asBytes(keys)) } catch (error) { throw error instanceof HostFaultError || error instanceof Shown ? error : new Shown('keys') }
    if (covered === false) throw new Shown('keys')
    return typeof covered === 'object' ? covered : this.words.with(tree, edits, asBytes(keys))
  }
  release(tree: PartsTree): void { this.#parts.release(tree) }
  close(): void { for (const tree of this.#trees) this.#parts.release(tree); this.#parts.close() }
}

/** The topics of a step as it shows them. `keys`: in a private state. */
function witnesses(roots: readonly (Uint8Array | undefined)[], step: Pick<BatchStep, 'evidence' | 'editKeys' | 'committed'>): WitnessSource[] {
  if (step.editKeys !== undefined && (step.committed === undefined || !equalBytes(sha256Sync(step.editKeys), step.committed))) throw new Shown('none')
  const all = asList(decoded(step.evidence), roots.length), keys = step.editKeys === undefined ? undefined : asList(decoded(step.editKeys), roots.length)
  const made: WitnessSource[] = []
  try {
    roots.forEach((root, i) => { made.push(new WitnessSource(root, all[i]!, keys?.[i])) })
  } catch (error) {
    for (const source of made) source.close()
    throw error
  }
  return made
}

/** Runs `run` on these topics and notes for a judge what it looks into and what it writes with. The end of it is noted also if the program failed. */
function traced<T>(nows: readonly TopicNow[], kind: BatchTraceKind | undefined, neighbours: boolean, run: () => T): { readonly result: T; readonly trace: BatchTrace } {
  if (kind === undefined) return { result: run(), trace: {} }
  const trees = nows.map(now => now.tree()), witnessOf = (now: TopicNow, tree: PartsTree): Uint8Array => {
    try { return now.source.words.recorded(tree, neighbours) } catch (error) {
      throw error instanceof Error && error.message.startsWith('STATE_TREE_NEIGHBOUR') ? new BatchFaultError('neighbours') : error
    }
  }
  const empties = nows.map((now, i): readonly [Uint8Array, Uint8Array] | null => {
    if (now.source.keysFor === undefined || trees[i] !== null) return null
    const empty = now.source.empty()
    now.source.words.record()
    now.source.words.place(empty, ROOT_PATH.bytes)
    return [empty.root, now.source.words.recorded(empty, true)]
  })
  nows.forEach(now => { now.told = []; now.editKeys = now.source.keysFor === undefined ? null : []; now.source.words.record() })
  let left = nows.length
  try {
    const result = run(), out: (Uint8Array | null)[] = []
    // The recording that began last ends first, and hands on what it has
    for (const [i, now] of [...nows.entries()].reverse()) {
      const tree = trees[i]!
      left--
      if (tree === null || kind === 'edits') { now.source.words.unrecorded(tree ?? now.source.empty()); out.unshift(null) } else out.unshift(witnessOf(now, tree))
    }
    const isPrivate = nows.some(now => now.source.keysFor !== undefined)
    const keys = isPrivate ? encodeCanonicalCbor(nows.map((now, i) => [empties[i]?.[0] ?? null, empties[i]?.[1] ?? null, now.editKeys!])) : null
    return { result, trace: {
      ...(keys === null ? {} : { editKeys: sha256Sync(keys) }),
      ...(kind === 'edits' ? {} : { witness: encodeCanonicalCbor(nows.map((now, i) => [out[i]!, now.told!])), ...(keys === null ? {} : { keys }) }),
    } }
  } finally {
    while (left > 0) { const now = nows[--left]!; now.source.words.unrecorded(trees[left] ?? now.source.empty()) }
    nows.forEach(now => { now.told = null; now.editKeys = null })
  }
}

// ---- the runner ----

/** What a run works with: its topics by number, and for each fact those it uses. */
interface Plan { readonly uses: readonly ReadonlyMap<string, Omit<Used, 'now'>>[] }

/** The topics of one call, open until it ends. */
class Open {
  readonly #program: Memories
  readonly #context: BatchContext
  readonly #host: BatchHost
  readonly #held: { readonly memory: TopicMemory; readonly before: BatchHost | null; readonly nodes: number }[] = []
  readonly #nows = new Map<TopicNow, { readonly memory: TopicMemory; last: { tree: PartsTree | null; state: BatchState | null } }>()
  /** The nodes that it made. */
  readonly made = new Map<string, BatchNode>()
  constructor(program: Memories, context: BatchContext, host: BatchHost) { this.#program = program; this.#context = context; this.#host = host }

  add(topic: BatchTopic): TopicNow {
    const memory = this.#program.take(topic, topic.keys === undefined ? undefined : this.#context.stateKey)
    this.#held.push({ memory, before: memory.host, nodes: memory.nodes })
    memory.uses++
    memory.host = this.#host
    return this.#now(memory, topic.state)
  }
  /** Another state of the topic that was added last, one that came with it or was made from it. */
  besides(state: BatchState | null): TopicNow {
    const { memory } = this.#held.at(-1)!
    if (state !== null && !memory.serves(state, memory.keys, memory.stateKey)) memory.begin(state)
    return this.#now(memory, state)
  }
  #now(memory: TopicMemory, state: BatchState | null): TopicNow {
    const tree = state === null ? null : memory.tree(state), now = new TopicNow(memory.name, memory, tree, memory.wanted)
    this.#nows.set(now, { memory, last: { tree, state } })
    return now
  }
  /** Brings what an earlier call broke off at, as far as it is here, and throws if some of it isn't. */
  follow(): void {
    const missing = this.#wanted()
    if (missing.length > 0) throw new MissingPartsError(once(missing))
  }
  #wanted(): MissingPartsError['parts'] {
    return [...this.#nows.values()].flatMap(({ memory, last }) => memory.follow(last.tree).map(part => ({ topic: memory.name, part })))
  }
  /** What calls broke off at, and with it what they said that they will ask for. */
  missing(lacks: readonly Lacks[]): MissingPartsError { return missingOf(lacks, this.#wanted()) }

  /** What stands in a topic by now, whose nodes go to `made`. */
  state(now: TopicNow): BatchState | null {
    const held = this.#nows.get(now)!, tree = now.tree(), { last } = held
    if (tree === last.tree) return last.state
    if (sameRoot(last.state, tree)) return last.state
    if (tree === null) { held.last = { tree, state: null }; return null }
    const { state, kept } = held.memory.write(tree, last.tree, this.made)
    if (kept) now.keep(tree)
    held.last = { tree, state }
    return state
  }

  /** `error`: what it ended with. */
  end(error?: unknown): void {
    for (const now of this.#nows.keys()) now.end()
    const spoilt = error !== undefined && !(error instanceof Stopped || error instanceof BatchFaultError || error instanceof MissingContentNodesError || error instanceof Lacks)
    for (const { memory, before, nodes } of this.#held.reverse()) {
      memory.uses--
      memory.host = before
      this.#program.give(memory, memory.nodes - nodes, spoilt)
    }
    // Nobody knows what the module that has the trees holds now
    if (error instanceof HostFaultError) this.#program.forget()
  }
}
const once = (parts: readonly { readonly topic: string; readonly part: BatchState['top'] }[]): MissingPartsError['parts'] =>
  [...new Map(parts.map(p => [`${p.part.hash} ${p.part.level} ${p.part.near} ${p.topic}`, p])).values()]
const missingOf = (lacks: readonly Lacks[], more: MissingPartsError['parts'] = []): MissingPartsError => new MissingPartsError(once([...lacks.flatMap(({ topic, parts }) => parts.map(part => ({ topic, part }))), ...more]))

/** What is in memory of the topics of one program, the one used last at the end. */
class Memories {
  readonly #all = new Map<string, TopicMemory>()
  #nodes = 0
  take(topic: BatchTopic, stateKey: number | undefined): TopicMemory {
    let memory = this.#all.get(topic.name)
    if (memory?.serves(topic.state, topic.keys, stateKey) === true) this.#all.delete(topic.name)
    else {
      if (memory !== undefined) this.#drop(memory)
      memory = new TopicMemory(topic.name, topic.keys, stateKey)
      if (topic.state !== null) memory.begin(topic.state)
    }
    this.#all.set(topic.name, memory)
    return memory
  }
  give(memory: TopicMemory, more: number, spoilt: boolean): void {
    const here = this.#all.get(memory.name) === memory
    if (here) { this.#nodes += more; if (spoilt) this.#drop(memory) } else if (memory.uses === 0) memory.close()
    if (here && !spoilt && memory.uses === 0) memory.tidy()
    if (this.#nodes <= MAX_NODES && this.#all.size <= MAX_TOPICS) return
    for (const old of this.#all.values()) {
      if (this.#nodes <= MAX_NODES / 2 && this.#all.size <= MAX_TOPICS / 2) break
      if (old.uses === 0) this.#drop(old)
    }
  }
  /** One that a call still has is closed at the end of that. */
  #drop(memory: TopicMemory): void {
    this.#all.delete(memory.name)
    this.#nodes -= memory.nodes
    if (memory.uses === 0) memory.close()
  }
  forget(): void { for (const memory of [...this.#all.values()]) this.#drop(memory); this.#nodes = 0 }
}

/** What came of one fact, before it counts. */
interface Decided { readonly said: SaidOutcome; readonly instructions: number; readonly added: readonly Added[] }

/** The trees lie in the memory of a module that all share, so nobody else frees them once a program is gone. */
const gone = new FinalizationRegistry<Memories>(memories => { memories.forget() })

class Program implements BatchProgram {
  readonly about: BatchAbout
  readonly #tables: Tables
  readonly #machines: BatchMachines
  readonly #memories = new Memories()
  readonly #verdicts = new Map<string, Verdict>()
  /** For the config and place that it was called with last. */
  #messages: { readonly config: Uint8Array; readonly place: BatchContext['place']; readonly of: FactMessages } | null = null

  constructor(readonly module: string, wasm: PinnedWasm, readonly limits: BatchLimits) {
    this.#machines = new BatchMachines(wasm)
    gone.register(this, this.#memories)
    const { answer } = this.#sure(() => this.#ask(ABOUT, READING, null))
    if (answer.kind !== 'about') throw new BatchProgramError(module, 'message', 'it does not say what it is')
    this.about = answer.about
    this.#tables = { tables: new Set(answer.about.amounts.map(name => tableOf(name).key)), leaving: null }
  }

  forget(): void {
    this.#machines.forget()
    this.#memories.forget()
    this.#verdicts.clear()
  }

  #ask(message: Uint8Array, most: number, words: WordHost | null): { readonly answer: BatchAnswer; readonly instructions: number } {
    return this.#machines.run(machine => machine.call(message, most, words))
  }
  /** Run `call`; if the program does not answer, that is its fault. */
  #sure<T>(call: () => T): T {
    try { return call() } catch (error) {
      throw error instanceof Stopped ? new BatchProgramError(this.module, error.reason, error.detail) : error
    }
  }
  /** Run `call` with topics, which are given back whatever comes of it. */
  #on<T>(context: BatchContext, host: BatchHost, call: (open: Open) => T): T {
    const open = new Open(this.#memories, context, host)
    let result: T
    try { result = call(open) } catch (error) {
      let out = error
      if (error instanceof Lacks) { try { out = open.missing([error]) } catch (fault) { out = fault } }
      open.end(out)
      throw out
    }
    open.end()
    return result
  }

  #messagesFor({ config, place }: Pick<BatchContext, 'config' | 'place'>): FactMessages {
    if (this.#messages?.config !== config || this.#messages.place !== place) this.#messages = { config, place, of: factMessages(this.module, { config, place }) }
    return this.#messages.of
  }

  // ---- from the bytes of a fact ----

  bound(context: Pick<BatchContext, 'config' | 'place'>, facts: readonly BatchBytes[], stopped?: (reason: string, detail: string) => void): readonly (BatchBound | null)[] {
    const messages = this.#messagesFor(context)
    return facts.map(fact => {
      try {
        batchCounters.bounds++
        const { answer } = this.#ask(messages.bound(fact), READING, null)
        if (answer.kind === 'fault' && answer.reason === 'config') throw new BatchFaultError('config')
        if (answer.kind !== 'bound') throw unexpected(answer)
        return answer.bound
      } catch (error) {
        if (!(error instanceof Stopped)) throw error
        stopped?.(error.reason, error.detail)
        return null
      }
    })
  }

  // ---- facts ----

  /** What `bound` lets a fact take, in instructions. */
  #budget({ fuel }: BatchBound): number { return Math.min(fuel * WASM_INSTRUCTIONS_PER_FUEL, this.limits.maxGuard) }

  /**
   * Asks the program about one fact. What it wrote stays apart, and is ready to count or to go. `now`: it is wanted in a tree of its own.
   * Throws `Stopped` for what is refused as `WORK_LIMIT`.
   */
  #decide(message: Uint8Array, most: number, words: Deciding, nows: Iterable<TopicNow | null>, now: boolean): Decided {
    try {
      const { answer, instructions } = this.#ask(message, most, words)
      if (answer.kind !== 'judged') throw unexpected(answer)
      for (const { used, path, value } of words.added) if (used.now !== null) putIn(used.now, path, value)
      for (const topic of nows) topic?.prepare(now)
      return { said: answer.outcome, instructions, added: words.added }
    } catch (error) {
      if (error instanceof Lacks) for (const topic of nows) topic?.lacked()
      throw error
    }
  }
  #limited(bound: BatchBound | null): BatchOutcome { return { code: WORK_LIMIT, stage: WORK_LIMIT_STAGE, fuel: bound?.fuel ?? 0, answer: NOTHING } }

  /** Which topics each fact uses. Every one has to be there, with its state unless the facts only add to it. */
  #plan(run: BatchRun): Plan {
    if (run.bounds.length !== run.facts.length) throw new BatchFaultError('message')
    const numbers = new Map(run.topics.map((t, i) => [t.name, i]))
    if (numbers.size !== run.topics.length) throw new BatchFaultError('message')
    return {
      uses: run.bounds.map(bound => new Map((bound?.uses ?? []).map(({ name, how }) => {
        const number = numbers.get(name)
        if (number === undefined || (run.topics[number]!.state === 'unseen' && (how !== 'add' || run.trace !== undefined))) throw new BatchFaultError('topics', name)
        return [name, { number, how }]
      }))),
    }
  }

  run(context: BatchContext, run: BatchRun, host: BatchHost): BatchResult {
    const { facts, bounds } = run
    if (facts.some((f, at) => f.atMs < (at === 0 ? run.sinceMs : facts[at - 1]!.atMs))) throw new BatchFaultError('time')
    const { uses } = this.#plan(run), messages = this.#messagesFor(context)
    return this.#on(context, host, open => {
      const nows = run.topics.map(topic => topic.state === 'unseen' ? null : open.add(topic))
      open.follow()
      const outcomes: BatchOutcome[] = [], adds: (readonly BatchAdd[])[] = [], each: NonNullable<BatchResult['each']>[number][] = [], traces: BatchTrace[] = []
      const finish = (): BatchResult => ({
        states: nows.map(now => now === null ? 'unseen' : open.state(now)), outcomes, adds, nodes: [...open.made.values()],
        ...(run.each === true ? { each } : {}), ...(run.trace === undefined ? {} : { traces }),
      })
      const usedBy = (at: number): Map<string, Used> => new Map([...uses[at]!].map(([name, use]) => [name, { ...use, now: nows[use.number]! }]))
      const decide = (at: number, used: ReadonlyMap<string, Used>, now: boolean): Decided => {
        const fact = facts[at]!, bound = bounds[at]!, by = behind(bound, fact)
        return this.#decide(messages.run(fact), this.#budget(bound), new Deciding(this.#tables, used, by, host, this.#judges(by, host)), [...used.values()].map(u => u.now), now)
      }
      const inTree = run.each === true || run.trace !== undefined
      const one = (at: number): void => {
        const used = usedBy(at), here = [...used.values()].flatMap(u => u.now ?? []), before = inTree ? here.map(now => now.tree()) : []
        const { result: decided, trace } = traced(here, run.trace, run.neighbours === true, () => {
          try {
            const decided = decide(at, used, inTree)
            for (const now of here) now.commit()
            return decided
          } catch (error) {
            for (const now of here) now.drop()
            if (error instanceof Stopped) return null
            throw error
          }
        })
        if (decided === null) batchCounters.workLimits++
        const changed = inTree ? [...used.values()].filter(({ how, now }) => now !== null && (how === 'write' || run.trace !== undefined && how === 'add') && now.tree() !== before[here.indexOf(now)]) : []
        const states = run.each === true ? changed.map(({ number, now }) => ({ topic: number, state: open.state(now!) })) : []
        outcomes.push(decided === null ? this.#limited(bounds[at]!) : { ...decided.said, fuel: wasmFuel(decided.instructions) })
        adds.push((decided?.added ?? []).map(({ used: { number }, path, value }) => ({ topic: number, add: concatBytes(path.bytes, value) })))
        each.push(states)
        traces.push(trace)
      }
      /** What the facts from here on lack, as far as each comes. */
      const ahead = (from: number): Lacks[] => {
        const all: Lacks[] = []
        for (let at = from; at < Math.min(facts.length, from + MAX_AHEAD); at++) {
          if (bounds[at] === null) continue
          batchCounters.ahead++
          const used = usedBy(at)
          try { decide(at, used, false) } catch (error) {
            if (error instanceof Lacks) all.push(error)
            else if (!(error instanceof Stopped || error instanceof MissingContentNodesError)) throw error
          } finally { for (const { now } of used.values()) now?.drop() }
        }
        return all
      }
      while (outcomes.length < facts.length) {
        const at = outcomes.length
        if (bounds[at] === null) {
          batchCounters.workLimits++
          outcomes.push(this.#limited(null)); adds.push([]); each.push([]); traces.push({})
          continue
        }
        try { one(at) } catch (error) {
          const missing = error instanceof Lacks ? open.missing([error, ...ahead(at + 1)]) : error
          if (!(missing instanceof MissingContentNodesError) || outcomes.length === 0) throw missing
          throw new BatchInterruptedError(missing, finish())
        }
      }
      return finish()
    })
  }

  /** What was added, put in by the runner. */
  merge(context: BatchContext, topic: BatchTopic, adds: readonly Uint8Array[], host: BatchHost): BatchMerged {
    return this.#on(context, host, open => {
      const now = open.add(topic), lacks: Lacks[] = []
      for (const add of adds) {
        const { path, value } = readAdd(add)
        try { putIn(now, path, value) } catch (error) { if (!(error instanceof Lacks)) throw error; lacks.push(error) }
      }
      if (lacks.length > 0) throw missingOf(lacks)
      now.prepare(true)
      now.commit()
      return { state: open.state(now), nodes: [...open.made.values()] }
    })
  }

  // ---- calls without a fact ----

  start(context: BatchContext, genesis: Uint8Array, host: BatchHost, keysOf?: (name: string) => readonly BatchKey[]): BatchStarted | BatchRefused {
    return this.#sure(() => this.#on(context, host, open => {
      const nows: TopicNow[] = [], numbers = new Map<string, number>()
      const { answer } = this.#ask(startMessage(this.module, context, genesis), ASKING + STARTING_FOR_BYTE * genesis.length, new Asking(this.#tables, nows, name => {
        let at = numbers.get(name)
        if (at === undefined) {
          numbers.set(name, at = nows.length)
          nows.push(open.add({ name, state: null, ...(keysOf === undefined ? {} : { keys: keysOf(name) }) }))
        }
        return at
      }, true))
      if (answer.kind === 'refused') return { refused: answer.code }
      if (answer.kind === 'fault') throw new BatchFaultError(answer.reason)
      if (answer.kind !== 'done') throw unexpected(answer)
      const topics = nows.flatMap(now => {
        now.prepare(true)
        now.commit()
        const state = open.state(now)
        return state === null ? [] : [{ name: now.name, state }]
      })
      return { topics, nodes: [...open.made.values()] }
    }))
  }

  query(context: BatchContext, topics: readonly BatchTopic[], name: string, ask: Uint8Array, host: BatchHost): Uint8Array {
    return this.#sure(() => this.#on(context, host, open => {
      const nows = topics.map(topic => open.add(topic))
      open.follow()
      const { answer } = this.#ask(queryMessage(this.module, context, name, ask), ASKING, new Asking(this.#tables, nows, name => {
        const at = topics.findIndex(topic => topic.name === name)
        if (at < 0) throw new BatchFaultError('topics', name)
        return at
      }))
      if (answer.kind === 'fault') throw new BatchFaultError(answer.reason)
      if (answer.kind !== 'answer') throw unexpected(answer)
      return answer.bytes
    }))
  }

  changes(context: BatchContext, from: BatchState | null, topic: BatchTopic, name: string, host: BatchHost, take: (part: BatchChanges) => void): void {
    this.#sure(() => this.#on(context, host, open => {
      const words = new Asking(this.#tables, [open.add(topic), open.besides(from)], NO_NAMES)
      open.follow()
      for (let at: Uint8Array | undefined; ;) {
        const { answer } = this.#ask(changesMessage(this.module, context, topic.name, name, at), ASKING, words)
        if (answer.kind === 'fault') throw new BatchFaultError(answer.reason)
        if (answer.kind !== 'rows') throw unexpected(answer)
        if (answer.part.rows.length + answer.part.emptied.length > 0) take(answer.part)
        if (answer.next === null) return
        if (at !== undefined && equalBytes(at, answer.next)) throw new Stopped('message', 'changes that come no nearer to their end')
        at = answer.next
      }
    }))
  }

  // ---- following another program ----

  follows(context: Pick<BatchContext, 'config' | 'place'>, before: BatchBefore, amounts: readonly string[]): 'same' | 'converts' | BatchRefused {
    // Under another config of its own its states stay as they are: a config has rules, and never says how anything is written
    const from: Pick<BatchAbout['adopts'][number], 'how' | 'moves'> | undefined = before.module === this.module ? { how: 'same', moves: [] } : this.#from(before)
    if (from === undefined) return { refused: 'module' }
    const { how, moves } = from
    if (amounts.some(name => !this.about.amounts.includes(name) && !moves.includes(name))) return { refused: 'amounts' }
    // A config that it does not take would stop the log at the first fact
    return this.#orFailed(() => { this.bound(context, [{ payload: NOTHING, seal: NOTHING }]); return how })
  }
  #from(before: BatchBefore): BatchAbout['adopts'][number] | undefined { return this.about.adopts.find(a => a.module === before.module) }
  adopt(context: BatchContext, before: BatchBefore, topic: BatchTopic, host: BatchHost, so?: BatchAdopted, trace?: BatchTraceKind): BatchAdopted | BatchRefused {
    if (so !== undefined && so.next === undefined) return so
    return this.#orFailed(() => this.#on(context, host, open => {
      const now = open.add({ ...topic, state: so === undefined ? topic.state : so.state }), nows = [now, open.besides(topic.state)]
      open.follow()
      const { result, trace: shown } = traced(nows, trace, false, () => this.#adopt(context, before, topic.name, so?.next, nows, ASKING))
      if ('refused' in result) return result
      return { state: open.state(now), nodes: [...open.made.values()], ...(result.next === null ? {} : { next: result.next }), ...(trace === undefined ? {} : { trace: shown }) }
    }))
  }
  /** One step of a conversion, which counts at once. */
  #adopt(context: Pick<BatchContext, 'config' | 'place'>, before: BatchBefore, topic: string, so: BatchPlaceToGoOn | undefined, nows: TopicNow[], most: number): { readonly next: BatchPlaceToGoOn | null } | BatchRefused {
    const moves = (this.#from(before)?.moves ?? []).filter(name => !this.about.amounts.includes(name)).map(tableOf)
    const { answer } = this.#ask(adoptMessage(this.module, context, before, topic, so), most, new Asking({ tables: this.#tables.tables, leaving: new Set(moves.map(table => table.key)) }, nows, NO_NAMES, true))
    if (answer.kind === 'refused') return { refused: answer.code }
    if (answer.kind !== 'adopted') throw unexpected(answer)
    if (answer.next !== null && answer.next.left >= (so?.left ?? MAX_ADOPT_STEPS + 1)) throw new Stopped('message', 'a conversion that comes no nearer to its end')
    // An amount that it forgot would lie where nobody looks any more: then it can't follow
    if (answer.next === null) for (const table of moves) nows[0]!.dropTable(table)
    nows[0]!.prepare(true)
    nows[0]!.commit()
    return { next: answer.next }
  }
  /** What the program itself did wrong is the same everywhere. A key that is not here, and all that is no error of the program, is not. */
  #orFailed<T>(call: () => T): T | BatchRefused {
    try { return this.#sure(call) } catch (error) {
      if (error instanceof BatchProgramError || (error instanceof BatchFaultError && error.reason === 'config')) return { refused: PROGRAM_FAILED }
      throw error
    }
  }

  // ---- judging one step ----

  /** What a verdict that `fact` asks for costs, and who gives it. */
  #judges(fact: Behind, host: BatchHost): Deciding['judge'] {
    return { price: this.limits.judgeFuel * WASM_INSTRUCTIONS_PER_FUEL, verdict: (module, message) => this.#verdict(fact, host, module, message) }
  }
  /** What another module says of a step that `fact` shows. The same question has the same answer, so it is asked once; but only who names all signers it is about hears it. */
  #verdict(fact: Behind, host: BatchHost, module: string, message: Uint8Array): Uint8Array | null {
    const key = `${module}${bytesToHex(sha256Sync(message))}`
    const heard = ({ bytes, asked }: Verdict): Uint8Array | null => [...asked].every(id => fact.signers.has(id)) ? bytes : null
    const known = this.#verdicts.get(key)
    if (known !== undefined) return heard(known)
    const judge = readJudge(module, message)
    const asked = new Set<string>()
    let bytes: Uint8Array | null = null
    if (judge !== null) {
      if (host.program === undefined) throw new HostFaultError('batch program: no other module can be asked here')
      const other = host.program(module)
      if (other !== null && !(other instanceof Program)) throw new HostFaultError('batch program: another module of another host')
      const verdict = other === null ? null : other.#judgeForOther(judge, judge.step, fact, host, Math.min(this.limits.judgeFuel * WASM_INSTRUCTIONS_PER_FUEL, this.limits.maxGuard), asked, judge.fact)
      bytes = verdict === null ? null : verdictMessage(verdict)
    }
    if (this.#verdicts.size >= MAX_VERDICTS) this.#verdicts.delete(this.#verdicts.keys().next().value!)
    // Of one that stopped for want of a name another fact may bring that
    if ([...asked].every(id => fact.signers.has(id))) this.#verdicts.set(key, { bytes, asked })
    return bytes
  }

  judge(context: Pick<BatchContext, 'config' | 'place'>, step: BatchStep | BatchAdoptStep, host: BatchHost): BatchVerdict {
    return this.#sure(() => this.#judge(context, step, host, null))!
  }
  verdict(message: Uint8Array, host: BatchHost): Uint8Array | null {
    const judge = readJudge(this.module, message), most = Math.min(this.limits.judgeFuel * WASM_INSTRUCTIONS_PER_FUEL, this.limits.maxGuard)
    const verdict = judge === null ? null : this.#judgeForOther(judge, judge.step, { declared: [], signers: { has: () => true } }, host, most, new Set(), judge.fact)
    return verdict === null ? null : verdictMessage(verdict)
  }
  /** `most`: what the step may take here at most. Beyond it, or if the module breaks the interface, there is no verdict. */
  #judgeForOther(context: Pick<BatchContext, 'config' | 'place'>, step: BatchStep | BatchAdoptStep, shown: Behind, host: BatchHost, most: number, asked: Set<string>, as: CborValue | undefined): BatchVerdict | null {
    try {
      return this.#judge(context, step, host, { most, asked, behind: { declared: [], signers: shown.signers }, as })
    } catch (error) {
      if (error instanceof NoVerdict || error instanceof Stopped || error instanceof BatchFaultError || error instanceof BatchProgramError) return null
      throw error
    }
  }
  /** Null: it would take more than the other module's fact pays for. */
  #judge(
    context: Pick<BatchContext, 'config' | 'place'>, step: BatchStep | BatchAdoptStep, host: BatchHost,
    other: { readonly most: number; readonly asked: Set<string>; readonly behind: Behind; readonly as: CborValue | undefined } | null,
  ): BatchVerdict | null {
    const { topics } = step, roots = topics.map(t => t.root), before = roots.map(root => root ?? null)
    let sources: readonly WitnessSource[] = []
    try {
      if ('before' in step) {
        if (topics.length !== 1) return { says: 'none' }
        const last = step.so === undefined ? roots[0] : step.so.root, most = Math.min(ASKING, other?.most ?? ASKING), failed: BatchVerdict = { says: 'outcome', code: PROGRAM_FAILED, stage: WORK_LIMIT_STAGE, fuel: 0, answer: NOTHING, roots: before }
        // `now` is what the step began with, and 1 the topic before all of them
        sources = witnesses([last, roots[0]], step)
        const nows = sources.map(source => new TopicNow(topics[0]!.name, source, source.tree))
        try {
          const made = this.#adopt(context, step.before, topics[0]!.name, step.so, nows, most)
          if ('refused' in made) return { ...failed, code: made.refused }
          return { says: 'outcome', code: 'accepted', stage: 'adopt', fuel: 0, answer: NOTHING, roots: [nows[0]!.tree()?.root ?? null], ...(made.next === null ? {} : { next: made.next }) }
        } catch (error) {
          if (!(error instanceof Stopped)) throw error
          return most < ASKING ? null : failed
        } finally { for (const now of nows) now.end() }
      }
      const { fact } = step, bound = this.bound(context, [fact])[0]!
      if (topics.length !== (bound?.uses.length ?? 0) || topics.some((t, i) => t.name !== bound.uses[i]!.name)) return { says: 'none' }
      const limited: BatchVerdict = { says: 'outcome', ...this.#limited(bound), roots: before }
      if (bound === null) return limited
      const budget = this.#budget(bound), most = Math.min(budget, other?.most ?? budget), who = other?.behind ?? behind(bound, fact)
      sources = witnesses(roots, step)
      const nows = sources.map((source, i) => new TopicNow(topics[i]!.name, source, source.tree))
      const used = new Map(bound.uses.map(({ name, how }, number): [string, Used] => [name, { number, how, now: nows[number]! }]))
      try {
        const words = new Deciding(this.#tables, used, who, host, other === null ? this.#judges(who, host) : { price: 0, verdict: null }, other?.asked)
        const { said, instructions } = this.#decide(this.#messagesFor(context).run(fact, other?.as), most, words, nows, true)
        for (const now of nows) now.commit()
        return { says: 'outcome', ...said, fuel: wasmFuel(instructions), roots: nows.map(now => now.tree()?.root ?? null) }
      } catch (error) {
        if (!(error instanceof Stopped)) throw error
        return error.reason === 'work' && most < budget ? null : limited
      } finally { for (const now of nows) now.end() }
    } catch (error) {
      if (error instanceof Shown) return { says: error.says }
      throw error
    } finally { for (const source of sources) source.close() }
  }
}

/** Something added as `run` wrote it: the path, and behind it the value. */
function readAdd(add: Uint8Array): { readonly path: WordPath; readonly value: Uint8Array } {
  const view = new DataView(add.buffer, add.byteOffset, add.length)
  let end = 4
  for (let steps = view.getUint32(0, true); steps > 0; steps--) end += 4 + view.getUint32(end, true)
  const path = readPath(add.slice(0, end))
  if (path === null) throw new HostFaultError('batch program: something added that says no place')
  return { path, value: add.slice(end) }
}

/**
 * Compile `bytes`, whose content hash is `module` (the caller has checked it), and ask what it is. Throws `BatchProgramError` (`module`)
 * for one that is outside the profile of `compilePinnedWasm`, imports something that is no word, could keep something between calls, or could only be compiled with
 * memory without bound.
 */
export async function loadBatchProgram(module: string, bytes: Uint8Array, limits: BatchLimits): Promise<BatchProgram> {
  let wasm: PinnedWasm
  try {
    assertWasmCompilable(bytes)
    wasm = await compilePinnedWasmAsync(module, bytes, { memoryMaxBytes: limits.memoryBytes, exports: ['call'], words: BATCH_WORDS })
  } catch (error) {
    if (error instanceof PinnedWasmRejectedError || error instanceof WasmModuleRejectedError) throw new BatchProgramError(module, 'module', error.message)
    throw error
  }
  return new Program(module, wasm, limits)
}
