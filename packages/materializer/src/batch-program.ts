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
 * - **Programs below it** (`#take`): the runner takes the fact down through `admit`, has all of them `run`, and comes up again through `settle`. What an `admit` wrote counts at once, but
 *   the whole of it is given back if a node is missing later on, since then the call did nothing.
 * - **Whatever else the program does wrong** with a fact comes to the same refusal (`WORK_LIMIT`), and the log goes on. No mistake of a program stops a log.
 *
 * ## What was added
 * `add` and `offer` say what is to be put in and where, and the runner puts it in (`putIn`). In a topic that a fact only adds to this never fails: that a path leads to an amount
 * stands in its bytes, and nothing else ever stands there. So it can be done at any time after the fact counted, in any order.
 */
import { bytesToHex, compareBytes, concatBytes, decodeCanonicalCbor, encodeCanonicalCbor, equalBytes, principalIdSync, sha256Sync, utf8, type CborValue } from '@chronolog/canonical'
import { LEAST_NOTICE_MS, WASM_INSTRUCTIONS_PER_FUEL, wasmFuel } from '@chronolog/kernel'
import { verifyMLDSA65Sync } from '@chronolog/protocol'
import { computeCasHash } from '@chronolog/records'
import { stateParts, WitnessError, type NotShown, type PartsTree, type StateParts, type TreeWords, type WordEdits } from '@chronolog/state-tree'
import { allows, apart, heldAt, nameAt, placeIn, rowBytes, standsSo, withAsks } from './batch-below.js'
import { batchCounters } from './batch-counters.js'
import { BatchMachine, BatchMachines } from './batch-machine.js'
import { ABOUT, adoptMessage, changesMessage, factBelow, factMessages, MESSAGE_LIMITS, partMessage, queryMessage, readJudge, startMessage, verdictMessage, type Admitted, type BatchAnswer, type BatchChange, type FactMessages, type FactParts, type SaidBelow, type SaidOutcome } from './batch-messages.js'
import { Lacks, readPath, ROOT_PATH, tableOf, TopicMemory, TopicNow, type TreeSource, type WordPath } from './batch-state.js'
import { Stopped } from './batch-stopped.js'
import {
  ASKED_MEMORY_BYTES, MAX_BATCH_LAYERS, MAX_BATCH_NAME_BYTES, BatchFaultError, BatchInterruptedError, BatchProgramError, MAX_ASKED_ANSWER_BYTES, MAX_ADOPT_STEPS, MissingPartsError, PROGRAM_FAILED, WORK_LIMIT, WORK_LIMIT_STAGE,
  type BatchAbout, type BatchAdd, type BatchAdopted, type BatchAdoptStep, type BatchAsk, type BatchBefore, type BatchBound, type BatchBytes, type BatchChanges, type BatchContext, type BatchFact, type BatchFunction, type BatchHeld, type BatchHost, type BatchHow, type BatchKey, type BatchLimits, type BatchMerged, type BatchNode, type BatchOutcome,
  type BatchPlaceToGoOn, type BatchProgram, type BatchRefused, type BatchResult, type BatchRun, type BatchStarted, type BatchState, type BatchStep, type BatchTestedLaw, type BatchTopic, type BatchTrace, type BatchTraceKind, type BatchVerdict, type GivenBelow,
} from './batch-types.js'
import { BATCH_WORDS, PRICE, type WordHost } from './batch-words.js'
import type { FuelMeter } from './fuel.js'
import { compilePinnedWasm } from './pinned-wasm-compile.js'
import { compilePinnedWasmAsync, PinnedWasmRejectedError, type PinnedWasm } from './pinned-wasm.js'
import { HostFaultError, MissingContentNodesError } from './sandbox-errors.js'
import { assertWasmCompilable } from './wasm-compile-budget.js'
import { WasmModuleRejectedError } from './wasm-instrumentation.js'
import { verifyHandedWasiProcessProofSync } from './wasi-process-proof.js'

export * from './batch-types.js'
export { placeIn } from './batch-below.js'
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
interface Behind { readonly declared: Pick<readonly string[], 'includes'>; readonly signers: Pick<ReadonlySet<string>, 'has'> }
const behind = (bound: BatchBound, fact: BatchFact): Behind => ({ declared: fact.content ?? [], signers: new Set([...bound.signers, ...fact.author === undefined ? [] : [fact.author]].map(bytesToHex)) })
/** What the judge of a step of another log needed of the fact that shows it: whose keys, and which modules. */
class Needed {
  readonly signers = new Set<string>()
  readonly modules = new Set<string>()
  within({ signers, declared }: Behind): boolean { return [...this.signers].every(id => signers.has(id)) && [...this.modules].every(module => declared.includes(module)) }
}
interface Verdict { readonly bytes: Uint8Array | null; readonly needed: Needed }
/**
 * For a step of another log. What its own log decided follows from the step, and never from the fact `by` that shows it. That one only has to bring what is needed for it, or there is no verdict.
 * `told`: the message says what the step's entry declared. `most`: what all of it may take here, in instructions. Beyond that there is no verdict.
 */
interface Elsewhere { readonly most: number; readonly by: Behind; readonly needed: Needed; readonly told: boolean; readonly as: CborValue | undefined }

/** Whether the entry declares this content, by its own list alone. A step of another log whose message doesn't have the list says nothing about it, and there is no verdict. */
function lists({ declared }: Behind, hash: string, elsewhere: Elsewhere | undefined): boolean {
  if (elsewhere?.told === false) throw new NoVerdict()
  return declared.includes(hash)
}
/**
 * Whether the entry declares this content, for whoever then needs the content itself. Whoever has the fact that shows a step of another log has only what that one declares, so without it there is no verdict:
 * nobody may look for it, and a no could convict somebody.
 */
function declares(behind: Behind, module: string, elsewhere: Elsewhere | undefined): boolean {
  if (!lists(behind, module, elsewhere)) return false
  elsewhere?.needed.modules.add(module)
  if (elsewhere?.by.declared.includes(module) === false) throw new NoVerdict()
  return true
}
/** Content that the entry declares. Null: it is none, on any device. */
function contentOf(host: BatchHost, hash: string): Uint8Array | null {
  if (host.blob === undefined) throw new HostFaultError('batch program: no content can be read here')
  return host.blob(hash)
}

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
  readonly shown = null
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
  lawShown(): boolean { throw new Stopped('message', 'only a fact asks about shown laws') }
  declared(): boolean { throw new Stopped('message', 'only a fact asks what its entry declares') }
  zkVerify(): Uint8Array | null { throw new Stopped('message', 'only a fact checks a proof') }
}
const NO_NAMES = (): number => { throw new Stopped('message', 'this call is about one topic') }

/** One that a fact uses. `now` null: its state was not given, since the fact only adds to it. */
interface Used {
  readonly number: number
  readonly how: BatchHow
  readonly now: TopicNow | null
  /** The topic has a program of its own: `write` gives only its row, which `settle` says how to change. */
  readonly row?: true
}
interface Added { readonly used: Used; readonly path: WordPath; readonly value: Uint8Array }

/** The words of one fact. */
class Deciding implements WordHost {
  readonly #uses: ReadonlyMap<string, Used>
  readonly #list: readonly Used[]
  readonly #names: readonly string[]
  readonly added: Added[] = []
  readonly tables: ReadonlySet<string>
  readonly leaving = null
  constructor({ tables }: Tables, uses: ReadonlyMap<string, Used>, readonly behind: Behind, readonly host: BatchHost, readonly judge: { readonly price: number; readonly verdict: ((module: string, message: Uint8Array) => Uint8Array | null) | null }, readonly elsewhere: Elsewhere | undefined, readonly shown: Set<string>, readonly isLawShown: (program: string, law: string) => boolean) {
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
  #own(topic: number, may: (how: BatchHow) => boolean): Used {
    const used = this.#used(topic, may)
    if (used.row === true) throw new Stopped('message', 'it writes in a topic that has a program of its own')
    return used
  }
  write(topic: number): TopicNow { return this.#own(topic, how => how === 'write').now! }
  add(topic: number, path: WordPath, value: Uint8Array): void {
    const used = this.#own(topic, how => how !== 'read')
    if (used.how === 'write') putIn(used.now!, path, value, true)
    else this.added.push({ used, path, value })
  }
  differ(): Uint8Array { throw new Stopped('message', 'there is nothing here to compare') }
  signed(by: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
    const id = bytesToHex(by)
    if (!this.behind.signers.has(id)) return false
    // Its own log knew whether that one signed: a guess here could convict somebody
    this.elsewhere?.needed.signers.add(id)
    if (this.elsewhere?.by.signers.has(id) === false) throw new NoVerdict()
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
  lawShown(program: Uint8Array, law: Uint8Array): boolean {
    return this.isLawShown(bytesToHex(program), bytesToHex(law))
  }
  declared(hash: Uint8Array): boolean { return lists(this.behind, bytesToHex(hash), this.elsewhere) }
  zkVerify(certHash: Uint8Array, place: Uint8Array, program: Uint8Array, flags: number, work: FuelMeter): Uint8Array | null {
    const certHex = bytesToHex(certHash)
    if (!declares(this.behind, certHex, this.elsewhere)) return null
    const bundle = contentOf(this.host, certHex)
    if (bundle === null) return null
    if (this.host.zkVerifier === undefined) throw new HostFaultError('batch program: no proof can be checked here')
    const verifier = this.host.zkVerifier()
    work.charge(wasmFuel(PRICE.proofByte * bundle.length))
    const anyProgram = program.every(b => b === 0)
    const verified = verifyHandedWasiProcessProofSync(verifier, bundle, {
      place,
      ...(anyProgram ? {} : { program }),
      allowNonZeroExit: (flags & 1) !== 0,
      fuel: work,
    })
    if (verified === null) return null
    return encodeCanonicalCbor(new Map<string, CborValue>([
      ['run', verified.run],
      ['place', verified.place],
      ['stdout', verified.stdout],
      ['stderr', verified.stderr],
      ['program', verified.program],
      ['exitCode', BigInt(verified.exitCode)],
      ['fuelUsed', verified.fuelUsed],
    ]))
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
  readonly #below: readonly string[]
  /** `below`: where topics have programs of their own. */
  constructor(program: Memories, context: BatchContext, host: BatchHost, below: readonly string[]) { this.#program = program; this.#context = context; this.#host = host; this.#below = below }

  add(topic: BatchTopic, held = false): TopicNow {
    const memory = this.#program.take(topic, topic.keys === undefined ? undefined : this.#context.stateKey)
    this.#held.push({ memory, before: memory.host, nodes: memory.nodes })
    memory.uses++
    memory.host = this.#host
    return this.#now(memory, topic.state, held)
  }
  /** Another state of the topic that was added last, one that came with it or was made from it. */
  besides(state: BatchState | null): TopicNow {
    const { memory } = this.#held.at(-1)!
    if (state !== null && !memory.serves(state, memory.keys, memory.stateKey)) memory.begin(state)
    return this.#now(memory, state)
  }
  #now(memory: TopicMemory, state: BatchState | null, held = false): TopicNow {
    const tree = state === null ? null : memory.tree(state), now = new TopicNow(memory.name, memory, tree, held || this.#context.at !== undefined || placeIn(this.#below, memory.name) !== null, memory.wanted)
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

/** What came of one fact. */
interface Decided {
  readonly outcome: BatchOutcome
  readonly added: readonly Added[]
  /** Why a program was stopped, if one was. */
  readonly stopped?: Stopped['reason']
  /** What the topmost program gave to each that it asked. */
  readonly given: ReadonlyMap<string, GivenBelow>
}
/** One program with its part in a fact. */
interface Part {
  readonly program: Program
  readonly context: Pick<BatchContext, 'config' | 'place'>
  readonly fact: BatchFact
  readonly behind: Behind
  /** By the program's own names. */
  readonly uses: ReadonlyMap<string, Used>
  readonly asks: readonly BatchAsk[]
  /** The instructions that it has left. */
  left: number
  /** What it has paid the evidence for: once for all of its calls, as the evidence has it once. */
  readonly shown: Set<string>
  /** Where it stands, for one below another, with the notice in force there and what the one above gave it. */
  readonly under?: { readonly at: string; readonly ask: BatchAsk; /** It begins with this fact. */ readonly begins: boolean; readonly notice: number; readonly given: GivenBelow; readonly laws?: readonly string[]; readonly tested?: readonly BatchTestedLaw[] }
  gave?: Admitted
  said?: SaidOutcome
  readonly parts: Part[]
}
/** How a fact is taken. */
interface Taking {
  readonly host: BatchHost
  /** By their whole names. */
  readonly used: ReadonlyMap<string, Used>
  /** What the topmost may take at most, in instructions. */
  readonly most: number
  readonly judges: (behind: Behind) => Deciding['judge']
  readonly behind: Behind
  /** Whether what was written goes into a tree of its own at once. */
  readonly now: boolean
  /** Whether it is only to be found out what is missing. */
  readonly ahead?: true
  readonly elsewhere?: Elsewhere | undefined
  /** Where only what a program below did is taken: what it was given, its notice, the laws it is tested for, and the topic with its row. */
  readonly under?: { readonly given: GivenBelow; readonly notice: number; readonly tested?: readonly BatchTestedLaw[] | undefined; readonly topic: TopicNow } | undefined
}
const ACCEPTED = 'accepted'
/** A no of the runner's own. */
const ofRunner = (code: string): SaidOutcome => ({ code, stage: WORK_LIMIT_STAGE, answer: NOTHING })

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
    if (!apart(answer.about.below)) throw new BatchProgramError(module, 'message', 'one place where it keeps programs lies in another')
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
    const open = new Open(this.#memories, context, host, this.about.below)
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
        return this.#boundOf(messages.bound(fact), undefined).bound
      } catch (error) {
        if (!(error instanceof Stopped)) throw error
        stopped?.(error.reason, error.detail)
        return null
      }
    })
  }

  /** What it says of a fact as a program at `at`, and what calling it takes: an instance for this and for each of its functions, and this call itself. */
  #needs(context: Pick<BatchContext, 'config' | 'place'>, fact: BatchBytes, at: string, most = Infinity): { readonly bound: BatchBound; readonly instructions: number } {
    const instances = PRICE.instance * (1 + this.about.functions.length)
    if (most < instances) throw new Stopped('work', 'it needs more than the ask gives it')
    const { bound, instructions } = this.#boundOf(this.#messagesFor(context).bound(fact), at, Math.min(READING, most - instances))
    return { bound, instructions: instructions + instances }
  }
  needs(context: Pick<BatchContext, 'config' | 'place'>, input: Uint8Array): Pick<BatchBound, 'fuel' | 'uses' | 'signers'> | null {
    try {
      const { bound: { fuel, uses, signers }, instructions } = this.#needs(context, { payload: input, seal: NOTHING }, '')
      return { fuel: fuel + wasmFuel(instructions), uses, signers }
    } catch (error) {
      if (!(error instanceof Stopped)) throw error
      return null
    }
  }
  #boundOf(message: Uint8Array, at: string | undefined, most = READING): { readonly bound: BatchBound; readonly instructions: number } {
    batchCounters.bounds++
    const { answer, instructions } = this.#ask(message, most, null)
    if (answer.kind === 'fault' && answer.reason === 'config') throw new BatchFaultError('config')
    if (answer.kind !== 'bound') throw unexpected(answer)
    const bound = withAsks(answer.bound, this.about.below, at)
    if (bound.asks !== undefined && bound.fuel * WASM_INSTRUCTIONS_PER_FUEL > this.limits.maxGuard) throw new Stopped('work', 'all that it asks may take more than a fact can')
    return { bound, instructions }
  }

  // ---- facts ----

  /** What `bound` lets the program itself take for a fact, in instructions. */
  #budget({ fuel, own }: BatchBound): number { return Math.min((own?.fuel ?? fuel) * WASM_INSTRUCTIONS_PER_FUEL, this.limits.maxGuard) }
  /** The same for one below another, whose ask gives `gives`: all that is left after `calling` it for its bound, and after what it lets its own asks take. Whoever tells it much gives it more. */
  #budgetBelow(bound: BatchBound, calling: number, gives: number): number {
    if (gives < wasmFuel(calling) + bound.fuel) throw new Stopped('work', 'it needs more than the ask gives it')
    return Math.min((gives - bound.fuel + (bound.own?.fuel ?? bound.fuel)) * WASM_INSTRUCTIONS_PER_FUEL - calling, this.limits.maxGuard)
  }

  /**
   * Takes one fact through the program and those that it asks below, and leaves the topics as they are after it: what counts is in them, and all else is gone. If something
   * is missing it throws, and then the topics are as they were. With `ahead` they are so in any case.
   */
  #take(context: Pick<BatchContext, 'config' | 'place'>, fact: BatchFact, bound: BatchBound, { host, used, most, judges, behind, now, ahead, elsewhere, under: alone }: Taking): Decided {
    const nows = [...new Set([...[...used.values()].flatMap(u => u.now ?? []), ...alone === undefined ? [] : [alone.topic]])], marks = new Map<TopicNow, PartsTree | null>()
    /** `kept` counts already, `open` if nobody says no. */
    const kept: Added[] = [], open: Added[] = []
    let spent = 0, stopped: Stopped | undefined, no: { readonly said: SaidOutcome; readonly at: string | undefined } | undefined
    const refuse = (outcome: SaidOutcome, at: string | undefined): void => { no ??= { said: outcome, at } }
    /** What a program does wrong is a no of its. Whether it did nothing wrong. */
    const sure = (at: string | undefined, work: () => void): boolean => {
      try { work(); return true } catch (error) {
        // A config that a program below doesn't take is the fault of whoever gave it
        const wrong = error instanceof BatchFaultError && error.reason === 'config' && at !== undefined ? new Stopped('message', error.message) : error
        if (!(wrong instanceof Stopped)) throw error
        stopped ??= wrong
        refuse(ofRunner(WORK_LIMIT), at)
        return false
      }
    }
    const usesOf = (program: Program, uses: BatchBound['uses'], at: string | undefined): ReadonlyMap<string, Used> => new Map(uses.map(({ name, how }): [string, Used] => {
      const { number, now } = used.get(nameAt(at, name))!
      return [name, { number, how, now, ...(placeIn(program.about.below, name) === null ? {} : { row: true }) }]
    }))
    /** `run` with what it may take: `most`, or elsewhere what is left of all that a verdict may take. */
    const working = <T extends { readonly instructions: number }>(most: number, run: (most: number) => T): T => {
      const left = elsewhere === undefined ? most : Math.min(most, elsewhere.most - spent)
      if (left < 0) throw new NoVerdict()
      try {
        const done = run(left)
        spent += done.instructions
        return done
      } catch (error) {
        if (error instanceof Stopped && error.reason === 'work') { spent += left; if (left < most) throw new NoVerdict() }
        throw error
      }
    }
    /** What was shown in another log when it took the step, nobody here knows: there is no verdict that depends on it. */
    const isLawShown = (program: string, law: string): boolean => { if (elsewhere !== undefined) throw new NoVerdict(); return fact.lawShown !== undefined ? fact.lawShown(program, law) : host.lawShown?.(program, law) === true }
    /** Calls one program, and takes what it wrote. */
    const call = (part: Part, kind: BatchFunction, more: FactParts = {}): BatchAnswer => {
      const { program, under } = part, words = new Deciding(program.#tables, part.uses, part.behind, host, judges(part.behind), elsewhere, part.shown, isLawShown), given = under?.given ?? alone?.given
      const { answer, instructions } = working(part.left, most => program.#ask(
        part === root && kind === 'run' && given === undefined ? this.#messagesFor(context).run(fact, elsewhere?.as) : partMessage(kind, program.module, part.context, part.fact, { ...(given === undefined ? {} : { given }), ...more }, part === root ? elsewhere?.as : factBelow(part.fact, elsewhere?.as)),
        most, words,
      ))
      part.left -= instructions
      for (const { used, path, value } of words.added) if (used.now !== null) putIn(used.now, path, value)
      for (const { now: topic } of part.uses.values()) topic?.prepare(now)
      open.push(...words.added)
      return answer
    }
    const judged = (answer: BatchAnswer, at: string | undefined): SaidOutcome => {
      if (answer.kind !== 'judged') throw unexpected(answer)
      if (answer.outcome.code !== ACCEPTED) refuse(answer.outcome, at)
      return answer.outcome
    }

    /** The program that `ask` is for, held to what the ask said. Null: it said no, or can't be asked. */
    const enter = (above: Part, ask: BatchAsk, layer: number): Part | null => {
      const at = nameAt(above.under?.at, ask.topic)
      let part: Part | null = null
      sure(at, () => {
        const topic = used.get(at)!.now!, held = heldAt(topic, fact.atMs)
        // Where it stands as this ask would begin it, and the ask allows for that, nothing begins
        const begins = ask.begins?.unlessBegun === true && held !== null && standsSo(held, ask.program, ask.begins) ? undefined : ask.begins
        if (begins !== undefined && !topic.empty) { refuse(ofRunner('program:begun'), at); return }
        if (begins === undefined && (held === null || held.ended || held.program !== ask.program)) { refuse(ofRunner('program:other'), at); return }
        if (layer >= MAX_BATCH_LAYERS) throw new Stopped('message', 'too many programs one below another')
        const program = this.#declared(ask.program, behind, host, elsewhere), { config, notice } = begins ?? held!
        if (program === null) { refuse(ofRunner('program:none'), at); return }
        const laws = begins !== undefined ? begins.laws : held!.laws
        const tested = begins !== undefined ? begins.tested : held!.tested
        if (laws !== undefined && laws.some(law => !isLawShown(ask.program, law))) { refuse(ofRunner('program:unshown'), at); return }
        const theirs: BatchFact = { id: fact.id, atMs: fact.atMs, payload: ask.input, seal: NOTHING, ...(fact.author === undefined ? {} : { author: fact.author }), ...(fact.shown === undefined ? {} : { shown: fact.shown }), ...(fact.lawShown === undefined ? {} : { lawShown: fact.lawShown }) }
        const below = { config, place: context.place }, { bound: says, instructions: calling } = working(ask.fuel * WASM_INSTRUCTIONS_PER_FUEL, most => program.#needs(below, theirs, at, most)), asks = says.asks ?? []
        if (!allows(ask, says)) throw new Stopped('message', 'it would touch more than the ask says')
        const left = program.#budgetBelow(says, calling, ask.fuel), { all, each } = above.gave ?? {}, mine = each?.get(ask.topic)
        part = {
          program, context: below, fact: theirs, asks, uses: usesOf(program, (says.own ?? says).uses, at), left, shown: new Set(), parts: [],
          behind: { declared: behind.declared, signers: new Set([...says.signers, ...fact.author === undefined ? [] : [fact.author]].map(bytesToHex)) },
          under: { at, ask, notice: Math.min(notice, above.under?.notice ?? Infinity), begins: begins !== undefined, given: { ...(all === undefined ? {} : { all }), ...(mine === undefined ? {} : { each: mine }), fuel: ask.fuel }, ...(laws === undefined ? {} : { laws }), ...(tested === undefined ? {} : { tested }) },
        }
        if (begins !== undefined) { topic.setRow(rowBytes({ program: ask.program, config, notice, ...(laws === undefined ? {} : { laws }), ...(tested === undefined ? {} : { tested }) })); topic.prepare(now) }
        above.parts.push(part)
      })
      return part
    }
    const admit = (part: Part): void => {
      if (!part.program.about.functions.includes('admit')) return
      const from = open.length, at = part.under?.at, topics = [...part.uses.values()].flatMap(({ how, now, row }) => now === null || how === 'read' || row === true ? [] : [now])
      const well = sure(at, () => {
        const answer = call(part, 'admit')
        if (answer.kind === 'judged') {
          if (answer.outcome.code === ACCEPTED) throw new Stopped('message', 'an admission that says neither no nor what it gives')
          refuse(answer.outcome, at)
          return
        }
        if (answer.kind !== 'admitted') throw unexpected(answer)
        for (const topic of answer.admitted.each.keys()) if (!part.asks.some(ask => ask.topic === topic)) throw new Stopped('message', 'it gives something to a topic that it does not ask')
        part.gave = answer.admitted
      })
      if (!well) { open.length = from; for (const topic of topics) topic.drop(); return }
      // Nothing stays in a topic that hasn't begun
      if (part.under?.begins === true) return
      kept.push(...open.splice(from))
      for (const topic of topics) {
        if (!marks.has(topic)) marks.set(topic, topic.mark())
        topic.commit()
      }
    }
    /** What the program at `part` says of a topic below it. */
    const change = (part: Part, change: BatchChange): void => {
      const { topic } = change, use = part.uses.get(topic), at = nameAt(part.under?.at, topic), code = (what: string): void => { refuse(ofRunner(what), at) }
      if (use?.how !== 'write' || use.row !== true) throw new Stopped('message', 'it changes which program a topic has without saying so')
      const held = heldAt(use.now!, fact.atMs)
      if (held === null || held.ended) { code('program:other'); return }
      const { program, config, notice, laws, tested, next } = held, row = { program, config, notice, ...(laws === undefined ? {} : { laws }), ...(tested === undefined ? {} : { tested }) }
      let to: Parameters<typeof rowBytes>[0]
      if ('stays' in change) to = row
      else if ('notice' in change) {
        if (change.notice < notice) { code('program:early'); return }
        to = { ...row, notice: change.notice, ...(next === undefined ? {} : { next }) }
      } else {
        if (change.next.fromMs < fact.atMs + Math.max(LEAST_NOTICE_MS, Math.min(notice, (part.under ?? alone)?.notice ?? Infinity))) { code('program:early'); return }
        const mergedLaws = laws === undefined && change.next.laws === undefined ? undefined : [...new Set([...(laws ?? []), ...(change.next.laws ?? [])])].sort()
        const targetProgram = change.next.program ?? program
        if (mergedLaws !== undefined && mergedLaws.some(law => !isLawShown(targetProgram, law))) { code('program:unshown'); return }
        if (change.next.program !== undefined) {
          const [was, then] = [program, change.next.program].map(module => this.#declared(module, behind, host, elsewhere))
          if (was == null || then == null) { code('program:none'); return }
          if (typeof then.#goesOn(was.module, was.about) !== 'string' || then.#goesOn(was.module, was.about) === 'converts') { code('program:follows'); return }
        }
        to = { ...row, next: { ...change.next, ...(mergedLaws === undefined ? {} : { laws: mergedLaws }) } }
      }
      use.now!.setRow(rowBytes(to))
      use.now!.prepare(now)
    }

    const root: Part = {
      program: this, context, fact, behind, asks: bound.asks ?? [], uses: this.about.below.length === 0 ? used : usesOf(this, (bound.own ?? bound).uses, undefined), left: most, shown: new Set(), parts: [],
    }
    try {
      const all: Part[] = []
      for (let layer = [root], number = alone === undefined ? 1 : 2; layer.length > 0; number++) {
        for (const part of layer) admit(part)
        all.push(...layer)
        if (no !== undefined) break
        layer = layer.flatMap(part => part.asks.flatMap(ask => enter(part, ask, number) ?? []))
      }
      /** Runs any runtime-tested `'answer'` laws (`tested`) on a finished child, skipping laws already proved (`isLawShown`), and enforces `over: true` (C11). */
      const finishPart = (part: Part): void => {
        if (no !== undefined || part.said === undefined) return
        const under = part.under ?? (part === root ? alone : undefined), at = part.under?.at
        for (const check of under?.tested ?? []) {
          if (check.law !== undefined && isLawShown(part.program.module, check.law)) continue
          const bytes = declares(behind, check.module, elsewhere) ? contentOf(host, check.module) : null
          if (bytes === null) { refuse(ofRunner('program:none'), at); return }
          let checker: PinnedWasm
          try { checker = compilePinnedWasm(check.module, bytes, { memoryMaxBytes: ASKED_MEMORY_BYTES, exports: ['call'], words: BATCH_WORDS }) } catch (error) {
            if (error instanceof PinnedWasmRejectedError) { refuse(ofRunner('program:law_failed'), at); return }
            throw error
          }
          const each = under!.given.each, message = encodeCanonicalCbor(new Map<string, CborValue>([
            ['input', part.fact.payload],
            ['answer', part.said.answer],
            ...(each === undefined ? [] : [['given', each] as const]),
          ]))
          const overhead = PRICE.instance + PRICE.moduleByte * bytes.length + PRICE.byte * message.length
          if (part.left < overhead) { refuse(ofRunner(WORK_LIMIT), at); return }
          part.left -= overhead
          spent += overhead
          let verdict: Uint8Array
          try {
            const ran = working(part.left, most => new BatchMachine(checker).say(message, most, MAX_ASKED_ANSWER_BYTES))
            part.left -= ran.instructions
            verdict = ran.said
          } catch (error) {
            if (!(error instanceof Stopped)) throw error
            // One that breaks takes all that it could have
            if (error.reason !== 'work') spent += part.left
            part.left = 0
            refuse(ofRunner(error.reason === 'work' ? WORK_LIMIT : 'program:law_failed'), at)
            return
          }
          if (verdict.length !== 1 || (verdict[0] !== 1 && verdict[0] !== 0xf5)) { refuse(ofRunner('program:law_failed'), at); return }
        }
        if (part.said.over === true) {
          if (under === undefined) throw new Stopped('message', 'only a program below can say that it is over')
          const topic = part.under === undefined ? alone!.topic : used.get(part.under.at)!.now!
          if (topic.place(ROOT_PATH).kind !== 'nothing') throw new Stopped('message', 'a topic that still holds rows cannot be over')
          topic.dropRow()
          topic.prepare(now)
        }
      }
      for (const part of all) {
        if (no !== undefined) break
        if (part.program.about.functions.includes('run')) sure(part.under?.at, () => {
          part.said = judged(call(part, 'run'), part.under?.at)
          if (part.said.changes !== undefined) throw new Stopped('message', 'only settle changes which program a topic has')
          if (!part.program.about.functions.includes('settle')) finishPart(part)
        })
      }
      for (const part of all.reverse()) {
        if (no !== undefined) break
        if (part.program.about.functions.includes('settle')) sure(part.under?.at, () => {
          const { said, gave } = part, below: SaidBelow[] = part.parts.map(({ under, said }) => ({ topic: under!.ask.topic, program: under!.ask.program, answer: said!.answer, ...(said!.up === undefined ? {} : { up: said!.up }) }))
          part.said = judged(call(part, 'settle', {
            ...(gave?.note === undefined ? {} : { note: gave.note }), ...(said === undefined ? {} : { ran: { answer: said.answer, ...(said.up === undefined ? {} : { up: said.up }) } }), below,
          }), part.under?.at)
          if (no === undefined) {
            for (const c of part.said.changes ?? []) change(part, c)
            finishPart(part)
          }
        })
      }
      // Where nobody else was asked there is no work of others to undo: what the program wrote counts, whatever it says
      const counts = no === undefined || root.asks.length === 0 && alone === undefined && stopped === undefined
      if (ahead === true) { for (const topic of nows) topic.drop(); for (const [topic, mark] of marks) topic.back(mark) } else {
        for (const topic of nows) if (counts) topic.commit(); else topic.drop()
        if (counts) kept.push(...open)
      }
    } catch (error) {
      if (error instanceof Lacks) for (const topic of nows) topic.lacked()
      for (const topic of nows) topic.drop()
      for (const [topic, mark] of marks) topic.back(mark)
      throw error
    }
    const { code, stage, answer, lasts } = no?.said ?? root.said!, at = no?.at
    return {
      outcome: { code, stage, answer, fuel: stopped === undefined ? wasmFuel(spent) : bound.fuel, ...(at === undefined ? lasts === undefined ? {} : { lasts } : { at }) },
      added: kept, ...(stopped === undefined ? {} : { stopped: stopped.reason }), given: new Map(root.parts.map(({ under }) => [under!.ask.topic, under!.given])),
    }
  }
  /** A program that an entry declares. Null: it doesn't, or that content is none, on any device. */
  #declared(module: string, behind: Behind, host: BatchHost, elsewhere: Elsewhere | undefined): Program | null {
    if (!declares(behind, module, elsewhere)) return null
    if (host.program === undefined) throw new HostFaultError('batch program: no other module can be asked here')
    const program = host.program(module)
    if (program !== null && !(program instanceof Program)) throw new HostFaultError('batch program: another module of another host')
    return program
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
    const { uses } = this.#plan(run)
    return this.#on(context, host, open => {
      const nows = run.topics.map(topic => topic.state === 'unseen' ? null : open.add(topic))
      open.follow()
      const outcomes: BatchOutcome[] = [], adds: (readonly BatchAdd[])[] = [], each: NonNullable<BatchResult['each']>[number][] = [], traces: BatchTrace[] = []
      const finish = (): BatchResult => ({
        states: nows.map(now => now === null ? 'unseen' : open.state(now)), outcomes, adds, nodes: [...open.made.values()],
        ...(run.each === true ? { each } : {}), ...(run.trace === undefined ? {} : { traces }),
      })
      const usedBy = (at: number): Map<string, Used> => new Map([...uses[at]!].map(([name, use]) => [name, { ...use, now: nows[use.number]! }]))
      const take = (at: number, used: ReadonlyMap<string, Used>, more: Pick<Taking, 'now' | 'ahead'>): Decided => {
        const fact = facts[at]!, bound = bounds[at]!
        return this.#take(context, fact, bound, { host, used, most: this.#budget(bound), judges: by => this.#judges(by, host), behind: behind(bound, fact), ...more })
      }
      const inTree = run.each === true || run.trace !== undefined
      const one = (at: number): void => {
        const used = usedBy(at), here = [...used.values()].flatMap(u => u.now ?? []), before = inTree ? here.map(now => now.tree()) : []
        const layer = run.traceAt === undefined ? null : bounds[at]!.asks?.find(ask => ask.topic === run.traceAt)
        const shown = layer === null ? here : layer === undefined ? [] : [layer.topic, ...layer.uses.filter(u => u.name !== '').map(u => nameAt(layer.topic, u.name))].sort((a, b) => compareBytes(utf8(a), utf8(b))).map(name => used.get(name)!.now!)
        const { result: { outcome, added, stopped, given }, trace } = traced(shown, run.trace, run.neighbours === true, () => take(at, used, { now: inTree }))
        if (stopped !== undefined) batchCounters.workLimits++
        const changed = inTree ? [...used.values()].filter(({ how, now }) => now !== null && (how === 'write' || run.trace !== undefined && how === 'add') && now.tree() !== before[here.indexOf(now)]) : []
        const states = run.each === true ? changed.map(({ number, now }) => ({ topic: number, state: open.state(now!) })) : []
        outcomes.push(outcome)
        adds.push(added.map(({ used: { number }, path, value }) => ({ topic: number, add: concatBytes(path.bytes, value) })))
        each.push(states)
        traces.push(layer === null ? trace : layer === undefined || given?.has(layer.topic) !== true ? {} : { ...trace, topics: shown.map(now => now.name.slice(layer.topic.length + 1)), given: given.get(layer.topic)! })
      }
      /** What the facts from here on lack, as far as each comes. */
      const ahead = (from: number): Lacks[] => {
        const all: Lacks[] = []
        for (let at = from; at < Math.min(facts.length, from + MAX_AHEAD); at++) {
          if (bounds[at] === null) continue
          batchCounters.ahead++
          try { take(at, usedBy(at), { now: false, ahead: true }) } catch (error) {
            if (error instanceof Lacks) all.push(error)
            else if (!(error instanceof MissingContentNodesError)) throw error
          }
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
      const refused = this.#startAt(context, genesis, host, keysOf, open, nows, numbers, 1)
      if (refused !== null) return refused
      const topics = nows.flatMap(now => {
        now.prepare(true)
        now.commit()
        const state = open.state(now)
        return state === null ? [] : [{ name: now.name, state }]
      })
      return { topics, nodes: [...open.made.values()] }
    }))
  }

  /** Runs `start` for this program at `context.at` (undefined for the topmost), and recursively for any programs it begins below itself. */
  #startAt(
    context: BatchContext, genesis: Uint8Array, host: BatchHost, keysOf: ((name: string) => readonly BatchKey[]) | undefined,
    open: Open, nows: TopicNow[], numbers: Map<string, number>, layer: number,
  ): BatchRefused | null {
    const { at } = context
    const { answer } = this.#ask(startMessage(this.module, context, genesis), ASKING + STARTING_FOR_BYTE * genesis.length, new Asking(this.#tables, nows, own => {
      if (own === '' && at === undefined) throw new Stopped('message', 'it begins a topic that is none of its own')
      if (own !== '' && placeIn(this.about.below, own) !== null) throw new Stopped('message', 'it begins a topic that is none of its own')
      const full = nameAt(at, own)
      if (utf8(full).length > MAX_BATCH_NAME_BYTES) throw new Stopped('message', 'a name of a topic that is none')
      let idx = numbers.get(full)
      if (idx === undefined) {
        numbers.set(full, idx = nows.length)
        nows.push(open.add({ name: full, state: null, ...(keysOf === undefined ? {} : { keys: keysOf(full) }) }, at !== undefined))
      }
      return idx
    }, true))
    if (answer.kind === 'refused') return { refused: answer.code }
    if (answer.kind === 'fault') throw new BatchFaultError(answer.reason)
    if (answer.kind !== 'done') throw unexpected(answer)
    for (const child of answer.begins ?? []) {
      if (placeIn(this.about.below, child.topic) !== 'is') throw new Stopped('message', `it begins ${child.topic}, where it does not say that it keeps programs`)
      if (layer >= MAX_BATCH_LAYERS) throw new Stopped('message', 'too many programs one below another')
      const full = nameAt(at, child.topic)
      if (utf8(full).length > MAX_BATCH_NAME_BYTES) throw new Stopped('message', 'a name of a topic that is none')
      if (numbers.has(full)) throw new Stopped('message', `it begins ${full} twice`)
      if (host.program === undefined) throw new HostFaultError('batch program: no other module can be asked here')
      const program = host.program(child.program)
      if (program === null) return { refused: 'program:none' }
      if (!(program instanceof Program)) throw new HostFaultError('batch program: another module of another host')
      const childNow = open.add({ name: full, state: null, ...(keysOf === undefined ? {} : { keys: keysOf(full) }) }, true)
      numbers.set(full, nows.length)
      nows.push(childNow)
      childNow.setRow(rowBytes(child))
      childNow.prepare(true)
      childNow.commit()
      const failed = program.#startAt({ ...context, config: child.config, at: full }, child.genesis, host, keysOf, open, nows, numbers, layer + 1)
      if (failed !== null) return failed
    }
    return null
  }

  query(context: BatchContext, topics: readonly BatchTopic[], name: string, ask: Uint8Array, host: BatchHost): Uint8Array {
    return this.#sure(() => this.#on(context, host, open => {
      const nows = topics.map(topic => open.add(topic))
      open.follow()
      const { answer } = this.#ask(queryMessage(this.module, context, name, ask), ASKING, new Asking(this.#tables, nows, own => {
        if (own === '' && context.at === undefined) throw new Stopped('message', 'a name of a topic that is none')
        const name = nameAt(context.at, own), at = topics.findIndex(topic => topic.name === name)
        if (at < 0) throw new BatchFaultError('topics', name)
        return at
      }))
      if (answer.kind === 'fault') throw new BatchFaultError(answer.reason)
      if (answer.kind !== 'answer') throw unexpected(answer)
      return answer.bytes
    }))
  }

  changes(context: BatchContext, from: BatchState | null, topic: BatchTopic, name: string, host: BatchHost, take: (part: BatchChanges) => void): void {
    // By the program's own name
    const own = context.at === undefined ? topic.name : topic.name.slice(context.at.length + 1)
    this.#sure(() => this.#on(context, host, open => {
      const words = new Asking(this.#tables, [open.add(topic), open.besides(from)], NO_NAMES)
      open.follow()
      for (let at: Uint8Array | undefined; ;) {
        const { answer } = this.#ask(changesMessage(this.module, context, own, name, at), ASKING, words)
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

  follows(context: Pick<BatchContext, 'config' | 'place'>, before: BatchBefore, was: Pick<BatchAbout, 'amounts' | 'below'>): 'same' | 'converts' | BatchRefused {
    const how = this.#goesOn(before.module, was)
    if (typeof how !== 'string') return how
    // A config that it does not take would stop the log at the first fact
    return this.#orFailed(() => { this.bound(context, [{ payload: NOTHING, seal: NOTHING }]); return how })
  }
  /** Whether it can take over the states of `module`, which says `was` of itself. */
  #goesOn(module: string, was: Pick<BatchAbout, 'amounts' | 'below'>): 'same' | 'converts' | BatchRefused {
    // Under another config of its own its states stay as they are: a config has rules, and never says how anything is written
    const from: Pick<BatchAbout['adopts'][number], 'how' | 'moves'> | undefined = module === this.module ? { how: 'same', moves: [] } : this.#from({ module })
    if (from === undefined) return { refused: 'module' }
    if (was.amounts.some(name => !this.about.amounts.includes(name) && !from.moves.includes(name))) return { refused: 'amounts' }
    // Else it could write in topics that have programs of their own
    return was.below.every(place => this.about.below.includes(place)) ? from.how : { refused: 'below' }
  }
  held(topic: BatchTopic, atMs: number, host: BatchHost): BatchHeld | null {
    const stateKey = topic.keys?.at(-1)?.number
    return this.#sure(() => this.#on({ config: NOTHING, place: { log: NOTHING, domain: '', creator: NOTHING }, ...(stateKey === undefined ? {} : { stateKey }) }, host, open => {
      const now = open.add(topic)
      open.follow()
      return heldAt(now, atMs)
    }))
  }
  #from(before: Pick<BatchBefore, 'module'>): BatchAbout['adopts'][number] | undefined { return this.about.adopts.find(a => a.module === before.module) }
  adopt(context: BatchContext, before: BatchBefore, topic: BatchTopic, host: BatchHost, so?: BatchAdopted, trace?: BatchTraceKind): BatchAdopted | BatchRefused {
    if (so !== undefined && so.next === undefined) return so
    // What stands there is not the program's own
    if (placeIn(this.about.below, topic.name) !== null) return { state: topic.state, nodes: [] }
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
    const heard = ({ bytes, needed }: Verdict): Uint8Array | null => needed.within(fact) ? bytes : null
    const known = this.#verdicts.get(key)
    if (known !== undefined) return heard(known)
    const judge = readJudge(module, message), needed = new Needed()
    let bytes: Uint8Array | null = null
    if (judge !== null) {
      if (host.program === undefined) throw new HostFaultError('batch program: no other module can be asked here')
      const other = host.program(module)
      if (other !== null && !(other instanceof Program)) throw new HostFaultError('batch program: another module of another host')
      const verdict = other === null ? null : other.#judgeForOther(judge, judge.step, fact, host, Math.min(this.limits.judgeFuel * WASM_INSTRUCTIONS_PER_FUEL, this.limits.maxGuard), needed, judge.fact)
      bytes = verdict === null ? null : verdictMessage(verdict)
    }
    if (this.#verdicts.size >= MAX_VERDICTS) this.#verdicts.delete(this.#verdicts.keys().next().value!)
    // Of one that stopped for want of a name another fact may bring that
    if (needed.within(fact)) this.#verdicts.set(key, { bytes, needed })
    return bytes
  }

  judge(context: Pick<BatchContext, 'config' | 'place'>, step: BatchStep | BatchAdoptStep, host: BatchHost): BatchVerdict {
    return this.#sure(() => this.#judge(context, step, host, null))!
  }
  verdict(message: Uint8Array, host: BatchHost): Uint8Array | null {
    const judge = readJudge(this.module, message), most = Math.min(this.limits.judgeFuel * WASM_INSTRUCTIONS_PER_FUEL, this.limits.maxGuard)
    const verdict = judge === null ? null : this.#judgeForOther(judge, judge.step, { declared: { includes: () => true }, signers: { has: () => true } }, host, most, new Needed(), judge.fact)
    return verdict === null ? null : verdictMessage(verdict)
  }
  /** `most`: what the step may take here at most. Beyond it, or if the module breaks the interface, there is no verdict. */
  #judgeForOther(context: Pick<BatchContext, 'config' | 'place'>, step: BatchStep | BatchAdoptStep, by: Behind, host: BatchHost, most: number, needed: Needed, as: CborValue | undefined): BatchVerdict | null {
    try {
      return this.#judge(context, step, host, { most, by, needed, told: 'fact' in step && step.fact.content !== undefined, as })
    } catch (error) {
      if (error instanceof NoVerdict || error instanceof Stopped || error instanceof BatchFaultError || error instanceof BatchProgramError) return null
      throw error
    }
  }
  /** What it says of a fact where it stands below another one. */
  #boundBelow(context: Pick<BatchContext, 'config' | 'place'>, fact: BatchFact, gives: number | undefined): { readonly bound: BatchBound; readonly most: number } | null {
    try {
      const { bound, instructions } = this.#needs(context, fact, '', gives === undefined ? Infinity : gives * WASM_INSTRUCTIONS_PER_FUEL)
      return { bound, most: gives === undefined ? this.#budget(bound) : this.#budgetBelow(bound, instructions, gives) }
    } catch (error) { if (error instanceof Stopped) return null; throw error }
  }
  /** Null: it would take more than the other module's fact pays for. */
  #judge(
    context: Pick<BatchContext, 'config' | 'place'>, step: BatchStep | BatchAdoptStep, host: BatchHost,
    other: Elsewhere | null,
  ): BatchVerdict | null {
    const { topics } = step, roots = topics.map(t => t.root), before = roots.map(root => root ?? null)
    let sources: readonly WitnessSource[] = []
    try {
      if ('before' in step) {
        if (topics.length !== 1) return { says: 'none' }
        if (placeIn(this.about.below, topics[0]!.name) !== null) return { says: 'outcome', code: ACCEPTED, stage: 'adopt', fuel: 0, answer: NOTHING, roots: before }
        const last = step.so === undefined ? roots[0] : step.so.root, most = Math.min(ASKING, other?.most ?? ASKING), failed: BatchVerdict = { says: 'outcome', code: PROGRAM_FAILED, stage: WORK_LIMIT_STAGE, fuel: 0, answer: NOTHING, roots: before }
        // `now` is what the step began with, and 1 the topic before all of them
        sources = witnesses([last, roots[0]], step)
        const nows = sources.map(source => new TopicNow(topics[0]!.name, source, source.tree, false))
        try {
          const made = this.#adopt(context, step.before, topics[0]!.name, step.so, nows, most)
          if ('refused' in made) return { ...failed, code: made.refused }
          return { says: 'outcome', code: 'accepted', stage: 'adopt', fuel: 0, answer: NOTHING, roots: [nows[0]!.tree()?.root ?? null], ...(made.next === null ? {} : { next: made.next }) }
        } catch (error) {
          if (!(error instanceof Stopped)) throw error
          return most < ASKING ? null : failed
        } finally { for (const now of nows) now.end() }
      }
      const { fact, given } = step, below = given === undefined ? null : this.#boundBelow(context, fact, given.fuel), bound = given === undefined ? this.bound(context, [fact])[0]! : below?.bound ?? null, numbers = new Map(topics.map((t, i) => [t.name, i]))
      if (given === undefined ? topics.length !== (bound?.uses.length ?? 0) || topics.some((t, i) => t.name !== bound!.uses[i]!.name) : numbers.size !== topics.length || !numbers.has('') || bound?.uses.some(u => !numbers.has(u.name)) === true) return { says: 'none' }
      const limited: BatchVerdict = { says: 'outcome', ...this.#limited(bound), roots: before }
      if (bound === null && given === undefined) return limited
      sources = witnesses(roots, step)
      const nows = sources.map((source, i) => new TopicNow(topics[i]!.name, source, source.tree, given !== undefined || placeIn(this.about.below, topics[i]!.name) !== null))
      try {
        const held = given === undefined ? null : heldThere(nows[numbers.get('')!]!, fact.atMs)
        // It has to have stood there, with this config
        if (given !== undefined && (held === null || held.ended || held.program !== this.module || !equalBytes(held.config, context.config))) return { says: 'none' }
        if (bound === null) return limited
        const who = behind(bound, fact), used = new Map(bound.uses.map(({ name, how }): [string, Used] => { const number = numbers.get(name)!; return [name, { number, how, now: nows[number]! }] }))
        const { outcome } = this.#take(context, fact, bound, {
          host, used, most: below?.most ?? this.#budget(bound), judges: by => other === null ? this.#judges(by, host) : { price: 0, verdict: null }, behind: who, now: true, elsewhere: other ?? undefined, under: given === undefined ? undefined : { given, notice: held!.notice, tested: held!.tested, topic: nows[numbers.get('')!]! },
        })
        return { says: 'outcome', ...outcome, roots: nows.map(now => now.tree()?.root ?? null) }
      } finally { for (const now of nows) now.end() }
    } catch (error) {
      if (error instanceof Shown) return { says: error.says }
      throw error
    } finally { for (const source of sources) source.close() }
  }
}

/** Evidence that somebody else made may have a row that is none. */
function heldThere(topic: TopicNow, atMs: number): BatchHeld | null {
  try { return heldAt(topic, atMs) } catch (error) { if (error instanceof Stopped) return null; throw error }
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
