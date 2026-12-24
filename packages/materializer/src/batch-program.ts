/**
 * The host of batch programs (batch-types.ts has what callers see, batch-messages.ts the messages, batch-machine.ts one instance).
 *
 * ## Work
 * Three allowances, all in instructions of the metered module. The host's own work (copying, reading and hashing nodes, signatures) has
 * prices in the same unit, and is paid before it is done.
 * - **Judging** one fact, the message `next`: its guard, which is the program's `guard` times what `bound` says of the fact, and at most
 *   `limits.maxGuard`. The meter is set anew for each fact.
 * - **Asking** programs that this one keeps in its state (`asks` with `instructions`): once more as much as for judging, for each fact. What it lets them take
 *   counts, whether they take it or not, so that nothing depends on which of them this device has asked before.
 * - **Reading** the facts, the messages `bound` and `run`: `READING` each, whatever is in the batch.
 * - **Loading and changing**, everything else: `LOADING` and `JUDGES`, whatever is in the batch.
 *
 * ## Alone
 * Whatever the module does wrong in company says nothing about a fact, since another device cut the batch differently: it runs out, traps, takes
 * more than its share of memory or gives an answer that is none. So the batch is made smaller until one fact is left, and that one is
 * decided alone: in a fresh instance, on the state before it, with twice as much. If it fails there too, it is refused (`WORK_LIMIT`), and the
 * log goes on. No mistake of a program stops a log.
 *
 * **What a fact comes to is what `#decide` says of it**, and that is the same on every device:
 * - nothing is asked for beyond the outcome, and a topic that is only added to is not looked at, whether this device has it or not;
 * - the same state has the same nodes: a program cuts it in one way, and calls any other cut a wrong node.
 *
 * Company is a shortcut. It comes to the same with every program that says truly what a fact can need, since no allowance in company grows with what
 * else is in the batch, so what passes there passes alone. With another program a warm instance can pass where a fresh one fails: it has
 * the nodes already. Then two devices may come to different roots. Whoever sees that runs the facts again with `BatchRun.alone`.
 *
 * What was added to a topic when the fact counted can no longer be refused. If a program fails to put it in, it waits (`BatchWaiting`).
 *
 * ## Instances
 * A warm instance saves loading and nothing else. If one fails outside of judging, the same is tried on a fresh one before the program is blamed.
 *
 * For each topic it only serves states that were made from one another here. A copy of a state from somebody else can have wrong links under
 * the right digests (`WrongNodeError`), and an instance that has seen one would take them into a state that is right. For the same reason
 * it keeps the nodes of each topic apart.
 */
import { bytesToHex, equalBytes, principalIdSync, sha256Sync } from '@chronolog/canonical'
import { verifyMLDSA65Sync } from '@chronolog/protocol'
import { computeCasHash } from '@chronolog/records'
import { BatchMachine, batchCounters, Stopped } from './batch-machine.js'
import {
  ABOUT, adoptMessage, boundMessage, changesMessage, judgeMessage, mergeMessage, moreMessage, NEXT, queryMessage, readJudge, runMessage, startMessage, verdictMessage,
  type BatchAnswer, type BatchDone, type BatchNeeds, type JudgeMessage, type NewRoot,
} from './batch-messages.js'
import { MadeNodes, partName, TopicNodes } from './batch-nodes.js'
import {
  ASKED_MEMORY_BYTES, BatchFaultError, BatchInterruptedError, BatchProgramError, MAX_ASKED_ANSWER_BYTES, MAX_ADOPT_STEPS, MissingPartsError, PROGRAM_FAILED, WORK_LIMIT, WORK_LIMIT_STAGE, WrongNodeError,
  type BatchAbout, type BatchAdd, type BatchAdopted, type BatchAdoptStep, type BatchBefore, type BatchBound, type BatchBytes, type BatchChanges, type BatchContext, type BatchFact, type BatchHost, type BatchKey, type BatchLimits, type BatchMade, type BatchMerged, type BatchOutcome,
  type BatchProgram, type BatchRefused, type BatchResult, type BatchRun, type BatchStarted, type BatchState, type BatchStep, type BatchTopic, type BatchTrace, type BatchTraceKind, type BatchVerdict, type BatchWaiting,
} from './batch-types.js'
import { compilePinnedWasm } from './pinned-wasm-compile.js'
import { compilePinnedWasmAsync, PinnedWasmRejectedError, type PinnedWasm } from './pinned-wasm.js'
import { HostFaultError, MissingContentNodesError } from './sandbox-errors.js'
import { decodeStateNode, type StateNode, type StatePart } from './state-node.js'
import { assertWasmCompilable } from './wasm-compile-budget.js'
import { WasmModuleRejectedError } from './wasm-instrumentation.js'

export * from './batch-types.js'
export { MissingContentNodesError } from './sandbox-errors.js'
export { batchCounters, resetBatchCounters } from './batch-machine.js'
export { MAX_BATCH_ANSWER_BYTES, MAX_BATCH_MESSAGE_BYTES } from './batch-messages.js'

/** For the message `run` with all its facts, and for `bound` with all its facts. Twice as much alone. */
const READING = 2 ** 29
/** Loading and changing, for a batch of any size. Twice as much alone. */
const LOADING = 2 ** 32
/** Verdicts that a batch may ask other modules for. Twice as many alone. */
const JUDGES = 4
/** The same for each byte of a node, and of a step to be judged, where no guard says how much a call may need. */
const LOADING_FOR_BYTE = 2_000
/** A call about whole states changes a row for every few bytes of its message, such as those a log starts with. */
const CHANGING_FOR_BYTE = 20_000

/** What the host's own work costs. */
const PRICE = { byte: 2, node: 50_000, signature: 1_000_000, instance: 250_000, moduleByte: 400 } as const

/** A batch as one message: nothing depends on these but memory and time. */
const MAX_BATCH_FACTS = 1024
const MAX_BATCH_BYTES = 2 * 1024 * 1024
/** An instance that knows more nodes than this starts afresh. */
const MAX_KNOWN_NODES = 50_000
const MAX_VERDICTS = 256
/** States whose origin is remembered. For one that is not, an instance starts afresh. */
const MAX_ORIGINS = 65_536

const NOTHING = new Uint8Array(0)

/** What a call may still do. */
class Work {
  constructor(public left: number, public judges = 0) {}
  pay(price: number): void {
    if (price > this.left) throw new Stopped('work', 'loading and changing took more than any fact can need')
    this.left -= price
  }
}

/** One call to an instance, from the message that begins it to the answer that ends it. */
interface Call {
  readonly machine: BatchMachine
  readonly host: BatchHost
  readonly work: Work
  /**
   * For calls whose size follows from the state and not from a fact: the nodes that were handed over, by topic and digest. Each adds to
   * `work` once, so whoever asks for the same one again and again comes to an end.
   */
  readonly open: Set<string> | null
  /** By the number of the topic: the digests of the tops it is about (in hex), with their parts, and what the instance knows. */
  readonly tops: readonly ReadonlyMap<string, StatePart>[]
  readonly topics: readonly TopicNodes[]
  /** Its facts, by their numbers. Without them nobody can ask for a verdict, another program or about a signature. */
  readonly facts?: readonly CallFact[]
  /** The programs that it gave so far, by content hash. Null: these bytes are no program that anybody may run, on any device. */
  readonly given?: Map<string, PinnedWasm | null>
  readonly made?: MadeNodes
  /** Gathers about whose signatures it asks. */
  readonly asked?: Set<string>
  /** A judge asks for no nodes; one that judges for another program gets no verdicts either. */
  readonly judge?: 'own' | 'other'
}
/** `declared`: the content its author declares. `signers`: its author and all whose signatures it holds, in hex. */
interface Behind { readonly declared: readonly string[]; readonly signers: ReadonlySet<string> }
/** `left`: how many instructions the programs that it asks may still take. */
interface CallFact extends Behind { left: number }
const signersOf = (bound: BatchBound, author?: Uint8Array): Set<string> => new Set([...bound.signers, ...author === undefined ? [] : [author]].map(bytesToHex))
/** `asked`: about whose signatures the other module asked, in hex. */
interface Verdict { readonly bytes: Uint8Array | null; readonly asked: ReadonlySet<string> }

type Phase = 'reading' | 'judging' | 'loading'
/** A batch that did not come to its end: in which phase, and how many of its facts had been judged. */
class SegmentStopped extends Error {
  /** `used`: whether its instance had been called before. */
  constructor(readonly stop: Stopped, readonly phase: Phase, readonly judged: number, readonly used: boolean) { super(stop.message) }
}
class SegmentMissing extends Error {
  constructor(readonly missing: MissingContentNodesError, readonly judged: number) { super(missing.message) }
}
type States = readonly (BatchState | null | 'unseen')[]
/** `alone`: in a fresh instance, with twice as much. */
type Company = 'company' | 'alone'
interface Segment {
  /** By the number of the topic in the run: the states that were given, as they are now. */
  readonly states: readonly (readonly [number, BatchState | null])[]
  readonly outcomes: readonly BatchOutcome[]
  readonly adds: BatchResult['adds']
  readonly each: NonNullable<BatchResult['each']>
  readonly traces: readonly BatchTrace[]
}
/** What a run works with: its topics by number, and for each fact those it uses. */
interface Plan {
  readonly run: BatchRun
  readonly uses: readonly ReadonlyMap<number, 'read' | 'write' | 'add'>[]
}

/** Send a message; the instructions it took are paid by the call, unless `judging`. */
function send(call: Call, message: Uint8Array, most: number, judging = false): BatchAnswer {
  call.work.pay(message.length * PRICE.byte)
  const { answer, instructions, bytes } = call.machine.call(message, judging ? most : Math.min(most, call.work.left))
  if (!judging || answer.kind === 'needs') call.work.pay(instructions)
  call.work.pay(bytes * PRICE.byte)
  if (answer.kind === 'fault') {
    if (answer.reason === 'memory') throw new Stopped('memory', 'it has no more room')
    throw new BatchFaultError(answer.reason, answer.what)
  }
  return answer
}

function unexpected(answer: BatchAnswer): Stopped {
  return new Stopped('message', `${answer.kind} is no answer here`)
}

const topOf = (...states: readonly (BatchState | null | 'unseen')[]): ReadonlyMap<string, StatePart> =>
  new Map(states.flatMap(s => s === null || s === 'unseen' ? [] : [[bytesToHex(s.root), s.top] as const]))
const originKey = (name: string, state: BatchState): string => partName(name, state.top)
const sizeOf = (fact: BatchBytes): number => fact.payload.length + fact.seal.length
const sameRoot = (a: BatchState | null, b: Uint8Array | null): boolean => a === null || b === null ? a === b : equalBytes(a.root, b)
const samePlace = (a: BatchContext['place'], b: BatchContext['place']): boolean =>
  equalBytes(a.log, b.log) && a.domain === b.domain && equalBytes(a.creator, b.creator)
/** An instance that has seen a topic with some keys would open places for which a call no longer brings one. */
const sameKeys = (a: readonly BatchKey[] | undefined, b: readonly BatchKey[] | undefined): boolean => a === b || (a !== undefined && b !== undefined &&
  a.length === b.length && a.every((k, i) => k.number === b[i]!.number && equalBytes(k.secret, b[i]!.secret) && equalBytes(k.inside, b[i]!.inside)))

/** What a program says to one question, in an instance of its own. Null for all that is no answer: it traps, or takes or says more than it may. */
function answerOf(program: PinnedWasm, message: Uint8Array, instructions: number): Uint8Array | null {
  try {
    return new BatchMachine(program).say(message, instructions, MAX_ASKED_ANSWER_BYTES).said.slice()
  } catch (error) {
    if (error instanceof Stopped) return null
    throw error
  }
}

class Program implements BatchProgram {
  readonly about: BatchAbout
  readonly #wasm: PinnedWasm
  /** `place` null: it has only been asked what needs no state. */
  #warm: { readonly machine: BatchMachine; place: BatchContext['place'] | null } | null = null
  /** For the states of topics: a number that is the same for all that come from one. The oldest first. */
  readonly #origins = new Map<string, number>()
  #lastOrigin = 0
  readonly #verdicts = new Map<string, Verdict>()

  constructor(readonly module: string, wasm: PinnedWasm, readonly limits: BatchLimits) {
    this.#wasm = wasm
    const answer = this.#sure(() => new BatchMachine(wasm).call(ABOUT, READING).answer)
    if (answer.kind !== 'about' || answer.about.guard === 0) throw new BatchProgramError(module, 'message', 'it does not say what it is')
    this.about = answer.about
  }

  forget(): void {
    this.#warm = null
    this.#verdicts.clear()
    this.#origins.clear()
  }

  // ---- instances ----

  /** Any instance, for a question that needs no state. */
  #anyMachine(): BatchMachine {
    const warm = this.#warm
    if (warm !== null && this.#hasRoom(warm.machine)) return warm.machine
    return (this.#warm = { machine: new BatchMachine(this.#wasm), place: null }).machine
  }
  /** One that serves these topics, and what it knows of each. */
  #machine(place: BatchContext['place'], topics: readonly BatchTopic[]): { readonly machine: BatchMachine; readonly topics: readonly TopicNodes[] } {
    const origins = topics.map(t => t.state === null ? 0 : this.#origins.get(originKey(t.name, t.state)) ?? this.#origin(t.name, t.state, ++this.#lastOrigin))
    const fits = (known: TopicNodes | undefined, i: number): boolean => known === undefined || (sameKeys(known.keys, topics[i]!.keys) &&
      // An empty topic has no nodes, and what comes into it is made here
      (origins[i] === 0 || known.origin === origins[i] || known.origin === 0))
    let warm = this.#warm
    if (warm === null || !this.#hasRoom(warm.machine) || (warm.place !== null && !samePlace(warm.place, place)) ||
      !topics.every((t, i) => fits(warm!.machine.known.topics.get(t.name), i))) {
      warm = this.#warm = { machine: new BatchMachine(this.#wasm), place }
    }
    warm.place ??= place
    return { machine: warm.machine, topics: this.#known(warm.machine, topics, origins) }
  }
  #hasRoom(machine: BatchMachine): boolean {
    return machine.memoryBytes <= this.limits.memoryBytes / 2 && machine.known.size <= MAX_KNOWN_NODES && machine.known.topics.size <= MAX_KNOWN_NODES
  }
  #known(machine: BatchMachine, topics: readonly { readonly name: string; readonly keys?: readonly BatchKey[] }[], origins: readonly number[] = []): TopicNodes[] {
    const all = machine.known
    return topics.map((t, i) => {
      let known = all.topics.get(t.name)
      if (known === undefined) all.topics.set(t.name, known = new TopicNodes(all, t.name, t.keys))
      known.origin ||= origins[i] ?? 0
      return known
    })
  }

  /** Remember where a state of this topic comes from. */
  #origin(name: string, state: BatchState, origin: number): number {
    const key = originKey(name, state)
    this.#origins.delete(key)
    if (this.#origins.size >= MAX_ORIGINS) this.#origins.delete(this.#origins.keys().next().value!)
    this.#origins.set(key, origin)
    return origin
  }
  /** A state that was made here comes from where the one before it did. */
  #madeOf(topic: TopicNodes, state: BatchState | null): void {
    if (state !== null) topic.origin = this.#origin(topic.name, state, topic.origin === 0 ? ++this.#lastOrigin : topic.origin)
  }

  /** Run `call`; if the program does not answer, that is its fault. */
  #sure<T>(call: () => T): T {
    try { return call() } catch (error) {
      throw error instanceof Stopped ? this.#blame(error) : error
    }
  }
  #blame(stop: Stopped): BatchProgramError {
    const fault = stop.reason === 'lost' ? 'message' : stop.reason === 'memory' ? 'trap' : stop.reason
    return new BatchProgramError(this.module, fault, stop.detail)
  }

  /** Run `call` on the warm instance, and once more on a fresh one if that fails. */
  #onWarm<T>(context: BatchContext, topics: readonly BatchTopic[], call: (machine: BatchMachine, known: readonly TopicNodes[]) => T): T {
    const attempt = (): T => {
      const { machine, topics: known } = this.#machine(context.place, topics)
      const used = machine.used
      try { return call(machine, known) } catch (error) {
        if (error instanceof MissingContentNodesError) throw error
        this.#warm = null
        if (used && error instanceof Stopped) return attempt()
        throw error
      }
    }
    return this.#sure(attempt)
  }

  // ---- what the module needs ----

  /** Bring what it asked for, all at once, and hand it over. */
  #more(call: Call, needs: BatchNeeds): BatchAnswer {
    const { work } = call
    work.pay(needs.nodes.length * PRICE.node + needs.signatures.length * PRICE.signature)
    if (call.judge !== undefined && needs.nodes.length > 0) throw new Stopped('message', 'a judge asks for nodes')
    const nodes = this.#nodes(call, needs)
    const signatures = needs.signatures.map(({ by, message, signature }) => {
      const id = bytesToHex(by)
      call.asked?.add(id)
      if (call.facts?.some(f => f.signers.has(id)) !== true) {
        // Its own log knew whether that one signed: a guess here could convict somebody
        if (call.judge === 'other') throw new Stopped('message', 'it asks about somebody whom the fact does not name')
        return false
      }
      const key = call.host.key?.(by) ?? null
      if (key === null || !equalBytes(principalIdSync(key), by)) throw new HostFaultError(`batch program: the key of ${id} is not here`)
      return verifyMLDSA65Sync(key, message, signature)
    })
    // Answering null would give a step that did have a verdict another outcome than its log signed, and so convict who signed it
    if (call.judge === 'other' && needs.asks.some(a => a.instructions === undefined)) throw new Stopped('work', 'a step judged for another program needs a verdict itself')
    for (const bytes of needs.modules) this.#take(call, bytes)
    const asks = needs.asks.map(({ fact: number, module, message, instructions }) => {
      const fact = call.facts?.[number]
      if (fact === undefined) throw new Stopped('message', 'no fact of this call asks another module')
      if (instructions === undefined) {
        // Also one that is known here, or that nobody has, counts: another device has to work it out
        if (--work.judges < 0) throw new Stopped('work', 'it asks for too many verdicts')
        return fact.declared.includes(module) ? this.#verdict(call, fact, module, message) : null
      }
      const program = call.given?.get(module)
      if (program === undefined) throw new Stopped('message', 'it asks a program without giving it')
      if ((fact.left -= instructions) < 0) throw new Stopped('work', 'the programs that it asks may take more than the fact')
      work.pay(PRICE.instance)
      return program === null ? null : answerOf(program, message, instructions)
    })
    const message = moreMessage({ nodes, signatures, asks })
    if (call.open !== null) {
      needs.nodes.forEach((need, i) => {
        const name = `${need.topic} ${need.digest}`
        if (call.open!.has(name)) return
        call.open!.add(name)
        work.left += nodes[i]!.bytes.length * LOADING_FOR_BYTE
      })
    }
    return send(call, message, work.left)
  }

  /** One more program that it may ask in this call. */
  #take({ work, given }: Call, bytes: Uint8Array): void {
    work.pay(bytes.length * PRICE.moduleByte)
    const hash = computeCasHash(bytes)
    try {
      given?.set(hash, compilePinnedWasm(hash, bytes, { memoryMaxBytes: ASKED_MEMORY_BYTES, exports: ['call'] }))
    } catch (error) {
      if (!(error instanceof PinnedWasmRejectedError)) throw error
      given?.set(hash, null)
    }
  }

  #nodes(call: Call, needs: BatchNeeds): StateNode[] {
    const found: StateNode[] = []
    const missing: { topic: string; part: StatePart }[] = []
    for (const need of needs.nodes) {
      const topic = call.topics[need.topic]
      const parent = need.link === null ? undefined : topic?.get(need.link.from)
      if (topic === undefined) throw new Stopped('message', 'it asks for a node of a topic that is none')
      if (need.link !== null && parent === undefined) throw new Stopped('lost', `it names a link of ${need.link.from}, which it was not handed`)
      const part = need.link === null ? call.tops[need.topic]!.get(need.digest) : parent!.links[need.link.at]
      if (part === undefined) throw new Stopped('message', `it asks for ${need.digest} where nothing is linked`)
      const wrong = (): WrongNodeError => new WrongNodeError([...call.tops[need.topic]!.values()].map(p => p.hash), need.digest, part, parent?.part.hash ?? null)
      if (need.wrong) throw wrong()
      const node = call.made?.get(partName(topic.name, part)) ?? call.host.node(part, topic.name)
      if (node === null) {
        // A node that an earlier run made and nobody kept: the state that is asked about has another one there
        if (need.link !== null && !topic.all.sure(topic.name, part, call.host)) throw new Stopped('lost', 'it goes on from a state that nobody kept')
        missing.push({ topic: topic.name, part })
        continue
      }
      const state = decodeStateNode(node)
      if (state === null) throw wrong()
      topic.set(need.digest, { part, links: state.links })
      found.push(state)
    }
    if (missing.length > 0) throw new MissingPartsError(missing)
    return found
  }

  /** What another module says of a step that `fact` shows. The same question has the same answer, so it is asked once; but only who names all signers it is about hears it. */
  #verdict(call: Call, fact: Behind, module: string, message: Uint8Array): Uint8Array | null {
    const ceiling = 2 * Math.min(this.limits.judgeFuel * this.about.guard, this.limits.maxGuard)
    const key = `${module}${bytesToHex(sha256Sync(message))}`
    const heard = ({ bytes, asked }: Verdict): Uint8Array | null => [...asked].every(id => fact.signers.has(id)) ? bytes : null
    const known = this.#verdicts.get(key)
    if (known !== undefined) return heard(known)
    const step = readJudge(module, message)
    const asked = new Set<string>()
    let bytes: Uint8Array | null = null
    if (step !== null) {
      if (call.host.program === undefined) throw new HostFaultError('batch program: no other module can be asked here')
      const other = call.host.program(module)
      if (other !== null && !(other instanceof Program)) throw new HostFaultError('batch program: another module of another host')
      bytes = other === null ? null : other.#judgeForOther(message, step, { declared: [], signers: fact.signers }, call.host, ceiling, asked)
    }
    if (this.#verdicts.size >= MAX_VERDICTS) this.#verdicts.delete(this.#verdicts.keys().next().value!)
    // Of one that stopped for want of a name another fact may bring that
    if ([...asked].every(id => fact.signers.has(id))) this.#verdicts.set(key, { bytes, asked })
    return bytes
  }

  // ---- one batch ----

  /**
   * The states that a `done` names, as `roots` gives them, with their new nodes in `made`. `before`: the state of each topic of the
   * message, which stays the one it was if the root is the same.
   */
  #done(call: Call, answer: BatchDone, before: States): (list: readonly NewRoot[]) => { topic: number; state: BatchState | null }[] {
    call.work.pay(answer.nodes.length * PRICE.node)
    const tops = call.made!.take(answer.nodes, call.topics, call.host)
    if (tops === 'unknown') throw new Stopped('lost', 'a new node links one that it was not handed')
    if (tops === 'link') throw new Stopped('message', 'a new node has a link that leads nowhere')
    return list => list.map(({ topic, root }) => {
      const was = before[topic]
      if (was === undefined || was === 'unseen') throw new Stopped('message', 'a root for a topic that was not given')
      if (root === null) return { topic, state: null }
      if (sameRoot(was, root)) return { topic, state: was }
      const top = tops.get(`${topic} ${bytesToHex(root)}`)
      if (top === undefined) throw new Stopped('message', 'a new root without its node')
      return { topic, state: { root, top } }
    })
  }

  /** The topics of facts `at` to `at + count` as one message lists them, by their numbers in the run. */
  #topicsOf(plan: Plan, at: number, count: number): number[] {
    const used = new Set<number>()
    for (let i = at; i < at + count; i++) for (const topic of plan.uses[i]!.keys()) used.add(topic)
    return [...used].sort((a, b) => a - b)
  }

  #segment(plan: Plan, context: BatchContext, states: States, at: number, count: number, sinceMs: number, host: BatchHost, made: MadeNodes, how: Company): Segment {
    const { run } = plan
    const alone = how === 'alone'
    const facts = run.facts.slice(at, at + count)
    const bounds = run.bounds.slice(at, at + count).map(b => b!.fuel)
    const numbers = this.#topicsOf(plan, at, count)
    const before = numbers.map(n => states[n]!)
    const topics = numbers.map((n, i): BatchRun['topics'][number] => {
      const topic = run.topics[n]!
      const state = before[i]!
      return state === 'unseen' ? { name: topic.name, state } : { ...topic as BatchTopic, state }
    })
    const { machine, topics: known } = this.#machine(context.place, topics.map(t => t.state === 'unseen' ? { name: t.name, state: null } : t))
    const times = alone ? 2 : 1
    const guards = bounds.map(b => times * Math.min(this.about.guard * b, this.limits.maxGuard))
    const work = new Work(times * LOADING, times * JUDGES)
    const call: Call = { machine, host, work, open: null, tops: before.map(s => topOf(s)), topics: known, facts: facts.map((f, i) => ({ declared: f.content ?? [], signers: signersOf(run.bounds[at + i]!, f.author), left: guards[i]! })), given: new Map(), made }
    const used = machine.used
    const outcomes: BatchOutcome[] = []
    let phase: Phase = 'reading'
    try {
      let answer = send(call, runMessage(this.module, context, topics, sinceMs, facts, run), times * READING)
      for (;;) {
        phase = 'loading'
        while (answer.kind === 'needs') answer = this.#more(call, answer)
        if (answer.kind !== 'ready') throw unexpected(answer)
        if (!alone && machine.memoryBytes > this.limits.memoryBytes) throw new Stopped('memory', 'more than its share')
        // Judge until a row leads to one that is not there; that attempt does not count, and is made again
        for (;;) {
          const next = outcomes.length
          if (next < count) {
            phase = 'judging'
            answer = send(call, NEXT, guards[next]!, true)
            if (answer.kind !== 'judged') break
            if (answer.outcome.fuel > bounds[next]!) throw new Stopped('message', 'a fact counted more than its bound')
            if (!alone && machine.memoryBytes > this.limits.memoryBytes) throw new Stopped('memory', 'more than its share')
            outcomes.push(answer.outcome)
            continue
          }
          phase = 'loading'
          answer = send(call, NEXT, work.left)
          if (answer.kind !== 'done') break
          return { ...this.#results(call, answer, plan, at, count, numbers, before), outcomes }
        }
        if (answer.kind !== 'needs') throw unexpected(answer)
      }
    } catch (error) {
      if (error instanceof Stopped) throw new SegmentStopped(error, phase, outcomes.length, used)
      // What it says of the call can be no more than another mistake: the call is made as `bound` wants it. Only that a key is missing may be true
      if (error instanceof BatchFaultError && !(error.reason === 'key' && topics.some(t => (t as BatchTopic).keys !== undefined))) {
        throw new SegmentStopped(new Stopped('message', error.message), phase, outcomes.length, used)
      }
      if (error instanceof MissingContentNodesError) throw new SegmentMissing(error, outcomes.length)
      throw error
    }
  }

  /** What the `done` of a run says, with the topics by their numbers in the run. It may only change what its facts said they would. */
  #results(call: Call, answer: BatchDone, plan: Plan, at: number, count: number, numbers: readonly number[], before: States): Omit<Segment, 'outcomes'> {
    const { run } = plan
    const wrong = (what: string): Stopped => new Stopped('message', what)
    if (answer.next !== null) throw unexpected(answer)
    if (answer.adds?.length !== count) throw wrong('not what each fact added')
    const statesOf = this.#done(call, answer, before)
    const given = before.flatMap((state, i) => state === 'unseen' ? [] : [i])
    if (answer.topics.length !== given.length || answer.topics.some((t, i) => t.topic !== given[i])) throw wrong('not the topics that were given')
    const how = (fact: number, topic: number): string | undefined => plan.uses[at + fact]!.get(numbers[topic] ?? -1)
    const touched = new Set<number>()
    for (let i = 0; i < count; i++) for (const [topic, use] of plan.uses[at + i]!) if (use !== 'read') touched.add(topic)
    const states = statesOf(answer.topics).map(({ topic, state }): [number, BatchState | null] => {
      if (state !== before[topic] && !touched.has(numbers[topic]!)) throw wrong('it changed a topic that no fact writes')
      if (state !== before[topic]) this.#madeOf(call.topics[topic]!, state)
      return [numbers[topic]!, state]
    })
    const adds = answer.adds.map((list, fact) => list.map(({ topic, add }): BatchAdd => {
      if (how(fact, topic) !== 'add') throw wrong('it added to a topic without saying so')
      return { topic: numbers[topic]!, add }
    }))
    if ((answer.each?.length ?? -1) !== (run.each === true ? count : -1)) throw wrong('not the states after each fact')
    const each = (answer.each ?? []).map((list, fact) => statesOf(list).map(({ topic, state }) => {
      if (how(fact, topic) !== 'write' && (run.trace === undefined || how(fact, topic) !== 'add')) throw wrong('it wrote a topic without saying so')
      if (state !== null) this.#origin(call.topics[topic]!.name, state, call.topics[topic]!.origin || ++this.#lastOrigin)
      return { topic: numbers[topic]!, state }
    }))
    const traces = answer.trace ?? []
    if (traces.length !== (run.trace === undefined ? 0 : count) || (run.trace === 'evidence' && traces.some(t => t.witness === undefined))) {
      throw wrong('not the trace that was asked for')
    }
    return { states, adds, each, traces }
  }

  /** Like the facts of a batch, their bytes are asked about in company, and those of a company that gets no answer one by one. */
  bound(context: Pick<BatchContext, 'config' | 'place'>, facts: readonly BatchBytes[], stopped?: (reason: string, detail: string) => void): readonly (BatchBound | null)[] {
    const out: (BatchBound | null)[] = []
    while (out.length < facts.length) {
      let count = 0
      for (let bytes = 0; count < MAX_BATCH_FACTS && out.length + count < facts.length; count++) {
        bytes += sizeOf(facts[out.length + count]!)
        if (count > 0 && bytes > MAX_BATCH_BYTES) break
      }
      const some = facts.slice(out.length, out.length + count)
      const together = this.#boundsOnWarm(context, some)
      const bounds = together ?? some.map(f => (count > 1 ? this.#boundsOnWarm(context, [f])?.[0] : undefined) ?? this.#boundAlone(context, f, stopped))
      // Alone it has twice this, and so room for what the module takes for itself
      out.push(...bounds.map(b => b !== null && b.room > this.limits.memoryBytes ? null : b))
    }
    return out
  }
  #bounds(machine: BatchMachine, context: Pick<BatchContext, 'config' | 'place'>, facts: readonly BatchBytes[], most: number): readonly BatchBound[] {
    const { answer } = machine.call(boundMessage(this.module, context, facts), most)
    if (answer.kind === 'fault' && answer.reason !== 'memory') throw new BatchFaultError(answer.reason, answer.what)
    if (answer.kind === 'fault') throw new Stopped('memory', 'it has no more room')
    if (answer.kind !== 'bounds' || answer.facts.length !== facts.length) throw unexpected(answer)
    return answer.facts
  }
  /** Null if it did not answer, or took more than its share of memory. */
  #boundsOnWarm(context: Pick<BatchContext, 'config' | 'place'>, facts: readonly BatchBytes[]): readonly BatchBound[] | null {
    try {
      const machine = this.#anyMachine()
      const bounds = this.#bounds(machine, context, facts, READING)
      if (machine.memoryBytes <= this.limits.memoryBytes) return bounds
    } catch (error) {
      this.#warm = null
      if (!(error instanceof Stopped)) throw error
    }
    this.#warm = null
    return null
  }
  /** Null: a fact that does not end, even in a fresh instance and with twice as much. */
  #boundAlone(context: Pick<BatchContext, 'config' | 'place'>, fact: BatchBytes, stopped?: (reason: string, detail: string) => void): BatchBound | null {
    try {
      return this.#bounds(new BatchMachine(this.#wasm), context, [fact], 2 * READING)[0]!
    } catch (error) {
      if (!(error instanceof Stopped)) throw error
      stopped?.(error.reason, error.detail)
      return null
    }
  }

  /** Which topics each fact uses. Every one has to be there, with its state unless the facts only add to it. */
  #plan(run: BatchRun): Plan {
    if (run.bounds.length !== run.facts.length) throw new BatchFaultError('message')
    const numbers = new Map(run.topics.map((t, i) => [t.name, i]))
    if (numbers.size !== run.topics.length) throw new BatchFaultError('message')
    return {
      run,
      uses: run.bounds.map(bound => new Map((bound?.uses ?? []).map(({ name, how }) => {
        const number = numbers.get(name)
        if (number === undefined || (run.topics[number]!.state === 'unseen' && (how !== 'add' || run.trace !== undefined))) throw new BatchFaultError('topics', name)
        return [number, how]
      }))),
    }
  }

  run(context: BatchContext, run: BatchRun, host: BatchHost): BatchResult {
    const { facts, bounds } = run
    const before = (at: number): number => at === 0 ? run.sinceMs : facts[at - 1]!.atMs
    // The program looks too. Here it comes before a fact may be refused for want of fuel
    if (facts.some((f, at) => f.atMs < before(at))) throw new BatchFaultError('time')
    const plan = this.#plan(run)
    const made = new MadeNodes()
    const outcomes: BatchOutcome[] = []
    const adds: (readonly BatchAdd[])[] = []
    const each: NonNullable<BatchResult['each']>[number][] = []
    const traces: BatchTrace[] = []
    const states = run.topics.map(t => t.state)
    const waiting: BatchWaiting[] = []
    const finish = (): BatchResult => {
      const tops = new Set<string>()
      const top = (topic: number, state: BatchState | null | 'unseen'): void => { if (state !== null && state !== 'unseen') tops.add(partName(run.topics[topic]!.name, state.top)) }
      states.forEach((state, topic) => { top(topic, state) })
      for (const list of each) for (const { topic, state } of list) top(topic, state)
      return {
        states, outcomes, adds, waiting, nodes: made.under(tops),
        ...(run.each === true ? { each } : {}), ...(run.trace === undefined ? {} : { traces }),
      }
    }
    const keep = (segment: Segment): void => {
      for (const [topic, state] of segment.states) states[topic] = state
      outcomes.push(...segment.outcomes)
      adds.push(...segment.adds)
      each.push(...segment.each)
      traces.push(...segment.traces)
    }
    const refuse = (): void => {
      batchCounters.workLimits++
      outcomes.push({ code: WORK_LIMIT, stage: WORK_LIMIT_STAGE, fuel: bounds[outcomes.length]?.fuel ?? 0, answer: NOTHING })
      adds.push([])
      each.push([])
      traces.push({})
    }

    // How many facts the next batch may have, at most and now, up to where they go one by one, and which fact is to be decided alone
    let most = MAX_BATCH_FACTS
    let size = most
    let singly = 0
    let suspect = -1
    while (outcomes.length < facts.length) {
      const at = outcomes.length
      if (run.alone === true) suspect = at
      if (bounds[at] === null) { refuse(); continue }
      const count = this.#cut(facts, bounds, at, at < singly ? 1 : at < suspect ? Math.min(size, suspect - at) : size)
      try {
        if (at === suspect) {
          const decided = this.#decide(plan, context, states, at, before(at), host, made)
          if (decided === null) refuse()
          else { keep(decided.segment); waiting.push(...decided.waiting) }
          size = Math.min(4, most)
        } else {
          keep(this.#segment(plan, context, states, at, count, before(at), host, made, 'company'))
          size = Math.min(size * 4, most)
        }
      } catch (error) {
        if (error instanceof SegmentMissing) {
          // What came before the fact that needs them is finished by itself, so that the caller can go on from there
          if (error.judged > 0) {
            try {
              keep(this.#segment(plan, context, states, at, error.judged, before(at), host, made, 'company'))
            } catch { this.#warm = null }
          }
          throw outcomes.length === 0 ? error.missing : new BatchInterruptedError(error.missing, finish())
        }
        this.#warm = null
        if (!(error instanceof SegmentStopped)) throw error
        if (error.phase === 'judging') suspect = at + error.judged
        else if (error.stop.reason === 'work') {
          // Dear to try again: each time it is all the work that a batch may take. So many together may also be too much without any being bad
          if (count === 1) suspect = at
          else { singly = at + count; most = Math.max(1, count >> 1); size = Math.min(size, most) }
        } else if (error.used) continue // The same again, on a fresh instance
        else if (count === 1) suspect = at
        else size = count >> 1
      }
    }
    return finish()
  }

  /**
   * What becomes of one fact, decided as every device decides it. Null: the program fails at it, and it is refused. It is not asked for the
   * states after it, since they are those it ends with, nor for a trace, and it is not shown a topic that the fact only adds to.
   */
  #decide(plan: Plan, context: BatchContext, states: States, at: number, sinceMs: number, host: BatchHost, made: MadeNodes): { segment: Segment; waiting: BatchWaiting[] } | null {
    const { run } = plan
    const uses = plan.uses[at]!
    const hidden = states.map((state, topic) => uses.get(topic) === 'add' ? 'unseen' : state)
    const { each, trace, neighbours, alone, ...plain } = run
    this.#warm = null
    batchCounters.alone++
    let segment: Segment
    try {
      segment = this.#segment({ run: plain, uses: plan.uses }, context, hidden, at, 1, sinceMs, host, made, 'alone')
    } catch (error) {
      this.#warm = null
      if (error instanceof SegmentStopped) return null
      throw error
    }
    if (trace !== undefined) {
      // It counts. If the program fails only at telling how, this device goes without
      try {
        return { segment: this.#segment(plan, context, states, at, 1, sinceMs, host, made, 'alone'), waiting: [] }
      } catch (error) {
        this.#warm = null
        throw error instanceof SegmentStopped ? this.#blame(error.stop) : error
      }
    }
    const written = segment.states.flatMap(([topic, state]) => state === states[topic] ? [] : [{ topic, state }])
    const waiting: BatchWaiting[] = []
    const after: Segment['states'][number][] = [...segment.states]
    for (const topic of uses.keys()) {
      const state = states[topic]!
      const own = segment.adds[0]!.filter(a => a.topic === topic)
      if (own.length === 0 || state === 'unseen') continue
      const into = this.#merged(context, { ...run.topics[topic] as BatchTopic, state }, own.map(a => a.add), host, made)
      after.push([topic, into.state])
      waiting.push(...into.waiting.map(i => ({ fact: at, topic, add: own[i]!.add })))
    }
    return { segment: { ...segment, states: after, each: each === true ? [written] : [] }, waiting }
  }

  /** How many facts from `at` on go into one message. */
  #cut(facts: readonly BatchFact[], bounds: readonly (BatchBound | null)[], at: number, most: number): number {
    let bytes = 0
    let count = 0
    while (count < most && at + count < facts.length && bounds[at + count] !== null) {
      bytes += sizeOf(facts[at + count]!)
      if (count > 0 && bytes > MAX_BATCH_BYTES) break
      count++
    }
    return count
  }

  // ---- calls about a whole state ----

  /** The work of a call whose size follows from what it is given: `message`, and later the nodes. */
  #open(machine: BatchMachine, host: BatchHost, message: Uint8Array, topics: readonly TopicNodes[], tops: Call['tops'], made?: MadeNodes): Call {
    return { machine, host, work: new Work(LOADING + CHANGING_FOR_BYTE * message.length), open: new Set(), topics, tops, ...(made === undefined ? {} : { made }) }
  }
  /** Send `message`, and what the module needs, until it answers something else. */
  #ask(call: Call, message: Uint8Array): BatchAnswer {
    let answer = send(call, message, call.work.left)
    while (answer.kind === 'needs') answer = this.#more(call, answer)
    return answer
  }
  #stateOf(call: Call, answer: BatchAnswer, before: readonly (BatchState | null)[], steps = false): (BatchState | null)[] {
    if (answer.kind !== 'done' || (answer.trace !== null && !steps) || answer.adds !== null || answer.each !== null || (answer.next !== null && !steps)) throw unexpected(answer)
    if (answer.topics.length !== before.length || answer.topics.some((t, i) => t.topic !== i)) throw new Stopped('message', 'not the topics that were given')
    const states = this.#done(call, answer, before)(answer.topics).map(t => t.state)
    states.forEach((state, i) => { if (state !== before[i]) this.#madeOf(call.topics[i]!, state) })
    return states
  }
  /** What a call made that has no facts: a state for each of its topics. */
  #made(call: Call, answer: BatchAnswer, before: readonly (BatchState | null)[], steps = false): BatchMade {
    const states = this.#stateOf(call, answer, before, steps)
    return { states, nodes: call.made!.under(states.flatMap((s, i) => s === null ? [] : [partName(call.topics[i]!.name, s.top)])) }
  }

  start(context: BatchContext, genesis: Uint8Array, host: BatchHost, keysOf?: (name: string) => readonly BatchKey[]): BatchStarted | BatchRefused {
    return this.#sure(() => {
      const machine = new BatchMachine(this.#wasm)
      const first = startMessage(this.module, context, genesis)
      const names = this.#ask(this.#open(machine, host, first, [], []), first)
      if (names.kind === 'refused') return { refused: names.code }
      if (names.kind !== 'topics' || new Set(names.names).size !== names.names.length) throw unexpected(names)
      const topics = names.names.map(name => ({ name, ...(keysOf === undefined ? {} : { keys: keysOf(name) }) }))
      const second = startMessage(this.module, context, genesis, topics)
      const call = this.#open(machine, host, second, this.#known(machine, topics), topics.map(() => new Map()), new MadeNodes())
      const made = this.#made(call, this.#ask(call, second), topics.map(() => null))
      return {
        topics: made.states.map((state, i) => {
          if (state === null) throw new Stopped('message', 'a topic with nothing in it')
          return { name: topics[i]!.name, state }
        }),
        nodes: made.nodes,
      }
    })
  }

  // ---- following another program ----

  follows(context: Pick<BatchContext, 'config' | 'place'>, before: BatchBefore): 'same' | 'converts' | BatchRefused {
    // Under another config of its own its states stay as they are: a config has rules, and never says how anything is written
    const how = before.module === this.module ? 'same' : this.about.adopts.find(a => a.module === before.module)?.how
    if (how === undefined) return { refused: 'module' }
    // A config that it does not take would stop the log at the first fact
    return this.#orFailed(() => { this.#bounds(new BatchMachine(this.#wasm), context, [], READING); return how })
  }
  adopt(context: BatchContext, before: BatchBefore, topic: BatchTopic, host: BatchHost, so?: BatchAdopted, trace?: BatchTraceKind): BatchAdopted | BatchRefused {
    if (so !== undefined && so.next === undefined) return so
    const message = adoptMessage(this.module, context, before, topic, so, trace)
    // What it goes on from is one more state of the topic, whose nodes the caller brings like those of the first
    const last = so === undefined ? topic.state : so.state
    return this.#orFailed(() => this.#onWarm(context, [topic], (machine, known) => {
      const call = this.#open(machine, host, message, known, [topOf(topic.state, last)], new MadeNodes())
      const answer = this.#ask(call, message)
      if (answer.kind === 'refused') return { refused: answer.code }
      const { states: [state], nodes } = this.#made(call, answer, [last], true)
      const { next, trace: traces } = answer as BatchDone
      if ((traces?.length ?? 0) !== (trace === undefined ? 0 : 1)) throw new Stopped('message', 'not the trace that was asked for')
      if (next !== null && next.left >= (so?.next?.left ?? MAX_ADOPT_STEPS + 1)) throw new Stopped('message', 'a conversion that comes no nearer to its end')
      return { state: state!, nodes, ...(next === null ? {} : { next }), ...(traces === null ? {} : { trace: traces[0]! }) }
    }))
  }
  /** What the program itself did wrong is the same everywhere. A key that is not here, and all that is no error of the program, is not. */
  #orFailed<T>(call: () => T): T | BatchRefused {
    try { return this.#sure(call) } catch (error) {
      if (error instanceof BatchProgramError || (error instanceof BatchFaultError && error.reason !== 'key')) return { refused: PROGRAM_FAILED }
      throw error
    }
  }

  merge(context: BatchContext, topic: BatchTopic, adds: readonly Uint8Array[], host: BatchHost): BatchMerged {
    const made = new MadeNodes()
    const { state, waiting } = this.#merged(context, topic, adds, host, made)
    return { state, waiting, nodes: made.under(state === null || state === topic.state ? [] : [partName(topic.name, state.top)]) }
  }
  /** As with facts: in company while that goes well, and what fails alone too is left out. It has counted already, so it waits. */
  #merged(context: BatchContext, topic: BatchTopic, adds: readonly Uint8Array[], host: BatchHost, made: MadeNodes): { state: BatchState | null; waiting: number[] } {
    let { state } = topic
    const waiting: number[] = []
    let size = MAX_BATCH_FACTS
    let alone = false
    for (let at = 0; at < adds.length;) {
      const some = adds.slice(at, at + (alone ? 1 : size))
      if (alone) this.#warm = null
      const { machine, topics } = this.#machine(context.place, [{ ...topic, state }])
      const used = machine.used
      try {
        const message = mergeMessage(this.module, context, { ...topic, state }, some)
        const call: Call = { machine, host, work: new Work((alone ? 2 : 1) * LOADING), open: null, topics, tops: [topOf(state)], made }
        const answer = this.#ask(call, message)
        if (!alone && machine.memoryBytes > this.limits.memoryBytes) throw new Stopped('memory', 'more than its share')
        state = this.#stateOf(call, answer, [state])[0]!
        at += some.length
        size = Math.min(size * 4, MAX_BATCH_FACTS)
        alone = false
      } catch (error) {
        this.#warm = null
        const failed = error instanceof Stopped || (error instanceof BatchFaultError && !(error.reason === 'key' && topic.keys !== undefined))
        if (!failed) throw error
        const work = error instanceof Stopped && error.reason === 'work'
        if (alone) { waiting.push(at++); alone = false; size = 4 }
        else if (used && !work) continue // The same again, on a fresh instance
        else if (some.length === 1) alone = true
        else size = work ? 1 : some.length >> 1
      }
    }
    return { state, waiting }
  }

  query(context: BatchContext, topics: readonly BatchTopic[], name: string, ask: Uint8Array, host: BatchHost): Uint8Array {
    const message = queryMessage(this.module, context, topics, name, ask)
    return this.#onWarm(context, topics, (machine, known) => {
      const answer = this.#ask(this.#open(machine, host, message, known, topics.map(t => topOf(t.state))), message)
      if (answer.kind !== 'answer') throw unexpected(answer)
      return answer.bytes
    })
  }

  changes(context: BatchContext, from: BatchState | null, topic: BatchTopic, name: string, host: BatchHost, take: (part: BatchChanges) => void): void {
    const message = changesMessage(this.module, context, from === null ? null : from.root, topic, name)
    this.#sure(() => {
      // An instance of its own: `take` may call this program for something else between two parts
      const machine = new BatchMachine(this.#wasm)
      const call = this.#open(machine, host, message, this.#known(machine, [topic]), [topOf(from, topic.state)])
      let answer = this.#ask(call, message)
      for (;;) {
        if (answer.kind !== 'rows') throw unexpected(answer)
        if (answer.part.rows.length + answer.part.emptied.length > 0) take(answer.part)
        if (answer.last) return
        answer = this.#ask(call, NEXT)
      }
    })
  }

  // ---- judging one step ----

  judge(context: Pick<BatchContext, 'config' | 'place'>, step: BatchStep | BatchAdoptStep, host: BatchHost): BatchVerdict {
    const { topics } = step, fact = 'fact' in step ? step.fact : null
    return this.#sure(() => this.#judge(judgeMessage(this.module, context, step), { ...context, topics, fact }, bound => ({ declared: fact?.content ?? [], signers: signersOf(bound, fact?.author) }), host, null))!
  }

  /**
   * A step that another program shows. This module's own guard draws the line, as it did where the step was made, and `ceiling` is the
   * most it may take. Beyond it, or if the module breaks the interface, there is no verdict: that convicts nobody.
   */
  #judgeForOther(message: Uint8Array, step: JudgeMessage, shown: Behind, host: BatchHost, ceiling: number, asked: Set<string>): Uint8Array | null {
    try {
      const verdict = this.#judge(message, step, () => shown, host, ceiling, asked)
      return verdict === null ? null : verdictMessage(verdict)
    } catch (error) {
      if (error instanceof Stopped || error instanceof BatchFaultError || error instanceof BatchProgramError) return null
      throw error
    }
  }

  /** A step of a conversion. There is no fact in it, so it has what any step of `adopt` has, and says its verdict at once. */
  #judgeAdopt(message: Uint8Array, roots: readonly (Uint8Array | null)[], host: BatchHost, ceiling: number | null): BatchVerdict | null {
    if (roots.length !== 1) return { says: 'none' }
    const most = LOADING + LOADING_FOR_BYTE * message.length
    const work = new Work(ceiling === null ? most : Math.min(most, ceiling))
    const call: Call = { machine: new BatchMachine(this.#wasm), host, open: null, tops: [], topics: [], judge: ceiling === null ? 'own' : 'other', work }
    try {
      const answer = this.#ask(call, message)
      if (answer.kind !== 'verdict' || (answer.verdict.says === 'outcome' && answer.verdict.roots.length !== 1)) throw unexpected(answer)
      return answer.verdict
    } catch (error) {
      if (!(error instanceof Stopped)) throw error
      return ceiling === null ? { says: 'outcome', code: PROGRAM_FAILED, stage: WORK_LIMIT_STAGE, fuel: 0, answer: NOTHING, roots } : null
    }
  }

  /** Alone and in a fresh instance, as a fact that has to be decided. `of`: what stands behind it, by what it is bound to. Null: it needs more than `ceiling`. */
  #judge(message: Uint8Array, step: JudgeMessage, of: (bound: BatchBound) => Behind, host: BatchHost, ceiling: number | null, asked?: Set<string>): BatchVerdict | null {
    const roots = step.topics.map(t => t.root ?? null)
    if (step.fact === null) return this.#judgeAdopt(message, roots, host, ceiling)
    const bound = this.bound(step, [step.fact])[0]!
    if (step.topics.length !== (bound?.uses.length ?? 0) || step.topics.some((t, i) => t.name !== bound.uses[i]!.name)) return { says: 'none' }
    const limited: BatchVerdict = { says: 'outcome', code: WORK_LIMIT, stage: WORK_LIMIT_STAGE, fuel: bound?.fuel ?? 0, answer: NOTHING, roots }
    if (bound === null) return limited
    const guard = 2 * Math.min(this.about.guard * bound.fuel, this.limits.maxGuard)
    const most = ceiling === null ? guard : Math.min(guard, ceiling)
    const call: Call = {
      machine: new BatchMachine(this.#wasm), host, open: new Set(), tops: [], topics: [], judge: ceiling === null ? 'own' : 'other', facts: [{ ...of(bound), left: most }], given: new Map(), ...(asked === undefined ? {} : { asked }),
      work: new Work(2 * LOADING, 2 * JUDGES),
    }
    for (let answer = this.#ask(call, message); ;) {
      // Evidence that is of no use can be seen before the fact is judged; an outcome can not
      if (answer.kind === 'verdict' && answer.verdict.says !== 'outcome') return answer.verdict
      if (answer.kind !== 'ready') throw unexpected(answer)
      try {
        answer = send(call, NEXT, most, true)
      } catch (error) {
        if (!(error instanceof Stopped)) throw error
        return most < guard ? null : limited
      }
      if (answer.kind === 'verdict') {
        if (answer.verdict.says === 'outcome') {
          if (answer.verdict.next !== undefined) throw unexpected(answer)
          if (answer.verdict.fuel > bound.fuel) throw new Stopped('message', 'a fact counted more than its bound')
          if (answer.verdict.roots.length !== roots.length) throw new Stopped('message', 'not a root for each topic')
        }
        return answer.verdict
      }
      while (answer.kind === 'needs') answer = this.#more(call, answer)
    }
  }
}

/**
 * Compile `bytes`, whose content hash is `module` (the caller has checked it), and ask what it is. Throws `BatchProgramError` (`module`)
 * for one that is outside the profile of `compilePinnedWasm`, imports something, or could only be compiled with memory without bound.
 */
export async function loadBatchProgram(module: string, bytes: Uint8Array, limits: BatchLimits): Promise<BatchProgram> {
  let wasm: PinnedWasm
  try {
    assertWasmCompilable(bytes)
    wasm = await compilePinnedWasmAsync(module, bytes, { memoryMaxBytes: 2 * limits.memoryBytes, exports: ['call'] })
  } catch (error) {
    if (error instanceof PinnedWasmRejectedError || error instanceof WasmModuleRejectedError) throw new BatchProgramError(module, 'module', error.message)
    throw error
  }
  return new Program(module, wasm, limits)
}
