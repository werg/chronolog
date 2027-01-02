/**
 * What binds a batch program (docs/BATCH_PROGRAMS.md) to a domain: the module that a `bind` names, with the state of its topics (topic-nodes.ts), as the fold runs
 * it (`BatchDomainProgram`) and as a session asks it.
 *
 * A read of the state that fails is never an outcome. The call ends and gives what was finished before; the parts are fetched and it goes on, or the fold stops
 * there and tries again (`FoldInterruptedError`). The program learns nothing of it.
 */
import { bytesToHex, concatBytes, hexToBytes, isTemplate, isTopicName, sha256Sync, takeOldest, templateOf } from '@chronolog/canonical'
import { FoldInterruptedError, type BatchCommand, type BatchCommandBound, type BatchCommandDone, type BatchDomainProgram, type TopicTree, type TreeState } from '@chronolog/kernel'
import type { StatePart } from '@chronolog/materializer'
import type * as BatchHostModule from '@chronolog/materializer/batch-program'
import type { BatchAbout, BatchAdopted, BatchBefore, BatchBound, BatchChanges, BatchContext, BatchFact, BatchHeld, BatchHost, BatchLimits, BatchPlace, BatchProgram, BatchRefused, BatchResult, BatchState, BatchTopic } from '@chronolog/materializer/batch-program'
import type { ProcessProofVerifier } from '@chronolog/materializer/process-proof-verifier'
import { CasContentInvalidError, CasMissingNodeError, readBlobDag, type CasNode, type ContentAddressedStore } from '@chronolog/records'
import type { BindRegister } from './authority-registers.js'
import { BatchInterfaceUnknownError, type BatchAccess, type BatchBindingConfig, type BatchQuery, type PlaceBelow } from './batch-config.js'
import { declaredContent } from './log-programs.js'
import type { TopicKeys } from './log-session-states.js'
import type { BatchBoundBelow } from './log-session-types.js'
import type { TopicNodes } from './topic-nodes.js'

/** The most a module, or what a program begins with, may take. */
const MAX_CONTENT_BYTES = 64 * 1024 * 1024

const PAGE = 65_536
/** What stands before the names that the program gives (`BatchBindingConfig.below`). */
const prefixOf = (config: unknown): string => { const below = (config as Partial<BatchBindingConfig> | null | undefined)?.below; return typeof below === 'string' ? `${below}/` : '' }
function configOf({ config }: BindRegister): { readonly program: Uint8Array; readonly limits: BatchLimits } | null {
  const { program, limits, below, names = [] } = (config ?? {}) as Partial<BatchBindingConfig>
  if (!Array.isArray(names) || !names.every(name => typeof name === 'string' && MODULE.test(name))) return null
  if (below !== undefined && (typeof below !== 'string' || !isTopicName(below) || isTemplate(below))) return null
  if (typeof program !== 'string' || !/^(?:[0-9a-f]{2})*$/u.test(program) || limits === null || typeof limits !== 'object') return null
  const { maxGuard, memoryBytes, judgeFuel } = limits, whole = (n: unknown, most: number): boolean => Number.isSafeInteger(n) && (n as number) > 0 && (n as number) <= most
  if (!whole(maxGuard, 2 ** 40) || !whole(memoryBytes, 2 ** 32 - PAGE) || memoryBytes % PAGE !== 0 || !whole(judgeFuel, 2 ** 40)) return null
  return { program: hexToBytes(program), limits: { maxGuard, memoryBytes, judgeFuel } }
}

/** The state of a topic by its name; undefined where there is none. */
export type StateOf = (topic: string) => TopicTree | undefined | Promise<TopicTree | undefined>

/** What a program begins with, by topic. */
export type FirstStates = readonly (readonly [string, TreeState])[]

type Host = typeof BatchHostModule
/** The host of batch programs. Who runs none never loads it. */
const batchHost = (): Promise<Host> => import('@chronolog/materializer/batch-program')

const NOTHING = new Uint8Array(0)
/** What is added to a topic is put in later, and in a private domain with the key of its place in the log. So its epoch goes with it (4 bytes, the lower one first). */
const EPOCH = 4
const withEpoch = (keys: TopicKeys | null, add: Uint8Array): Uint8Array => keys === null ? add : concatBytes(new Uint8Array(Uint32Array.of(keys.epoch).buffer), add)
const epochIn = (add: Uint8Array): number => new DataView(add.buffer, add.byteOffset).getUint32(0, true)
const MODULE = /^cas:sha256-([0-9a-f]{64})$/u
/** Answers of `bound` that are kept, by the bytes asked about. */
const BOUNDS_KEPT = 4_096
/** How often a call may find parts that are wrong before the device gives up for now. */
const WRONG_PARTS = 16

/** A large ledger is converted in many steps: whoever uses the page meanwhile gets a turn. */
const PAUSE_AFTER_MS = 12
let pausedAt = performance.now()
async function pause(): Promise<void> {
  if (performance.now() - pausedAt < PAUSE_AFTER_MS) return
  await new Promise(resolve => { setTimeout(resolve, 0) })
  pausedAt = performance.now()
}

const waitsFor = (hash: string, cause: unknown, detail?: string): FoldInterruptedError => new FoldInterruptedError({ reason: 'missing-content', missing: [hash], ...(detail === undefined ? {} : { detail }), cause })

const bare = (state: TreeState | null): BatchState | null => state as BatchState | null

/** Sentinel missing hash triggering lazy loading of `wasm-native-checker.wasm` when a batch program invokes `state.zk_verify`. */
const ZK_VERIFIER_SENTINEL = '__chronolog_zk_verifier__'

/** Compiled modules, by hash and limits. A binding that differs in its config alone runs the same one. */
export class BatchModules {
  readonly #cas: ContentAddressedStore
  readonly access: BatchAccess
  readonly #compiled = new Map<string, Promise<BatchProgram | null>>()
  readonly #ready = new Map<string, BatchProgram | null>()
  readonly #blobs = new Map<string, Uint8Array | null>()
  #zkVerifier: ProcessProofVerifier | null = null

  constructor(cas: ContentAddressedStore, access: BatchAccess) { this.#cas = cas; this.access = access }

  /** The file with this hash, for a program of `domain`, or null: this content is no file of a size that is allowed, on any device. What this one lacks says nothing about that, and whoever asked waits for it (`detail`: what that is, for people). */
  async blob(domain: string, hash: string, detail?: string): Promise<Uint8Array | null> {
    const cached = this.#blobs.get(hash)
    if (cached !== undefined) return cached
    const asked = new Set<string>()
    for (let lacks = hash;;) {
      try { await this.access.content(domain, lacks) } catch (cause) { throw cause instanceof FoldInterruptedError ? cause : waitsFor(lacks, cause, detail) }
      asked.add(lacks)
      try {
        const bytes = await readBlobDag(this.#cas, hash, 'any', { canonical: true, maxBytes: MAX_CONTENT_BYTES })
        if (bytes === null) throw new CasMissingNodeError(hash, 'any')
        this.#blobs.set(hash, bytes)
        return bytes
      } catch (error) {
        if (error instanceof CasContentInvalidError || error instanceof Error && error.message === 'CAS_BLOB_READ_LIMIT_EXCEEDED') {
          this.#blobs.set(hash, null)
          return null
        }
        if (!(error instanceof CasMissingNodeError)) throw error
        if (asked.has(error.hash)) throw waitsFor(error.hash, error, detail)
        lacks = error.hash
      }
    }
  }
  /** Undefined while this raw content blob has not been loaded into memory yet. */
  loadedBlob(hash: string): Uint8Array | null | undefined { return this.#blobs.get(hash) }
  /** Lazily loads the pinned synchronous `wasm-native/v1` verifier (`wasm-native-checker.wasm`). */
  async loadZkVerifier(): Promise<ProcessProofVerifier> {
    if (this.#zkVerifier !== null) return this.#zkVerifier
    const { processProofVerifier } = await import('@chronolog/materializer/process-proof-verifier')
    return (this.#zkVerifier = await processProofVerifier())
  }
  /** Returns the loaded verifier, or `null` if not yet loaded. */
  zkVerifier(): ProcessProofVerifier | null { return this.#zkVerifier }

  /** The program with this content, or null: it is none that can run, on any device. */
  load(domain: string, hash: string, limits: BatchLimits): Promise<BatchProgram | null> {
    const key = `${hash} ${limits.maxGuard} ${limits.memoryBytes} ${limits.judgeFuel}`
    let made = this.#compiled.get(key)
    if (made === undefined) {
      made = (async () => {
        const [{ loadBatchProgram, BatchProgramError }, bytes] = await Promise.all([batchHost(), this.blob(domain, hash)])
        const program = bytes === null ? null : await loadBatchProgram(hash, bytes, limits).catch((error: unknown) => { if (error instanceof BatchProgramError) return null; throw error })
        this.#ready.set(key, program)
        return program
      })()
      this.#compiled.set(key, made)
      // What this device lacked may be here next time
      made.catch(() => { this.#compiled.delete(key) })
    }
    return made
  }
  /** Undefined while it is not loaded. */
  loaded(hash: string, limits: BatchLimits): BatchProgram | null | undefined { return this.#ready.get(`${hash} ${limits.maxGuard} ${limits.memoryBytes} ${limits.judgeFuel}`) }

  forget(): void { for (const program of this.#ready.values()) program?.forget() }
}

/** What `ready` found: the program with its config, and the states it begins with. Null where it can't run: every device finds that alike. */
interface Ready {
  readonly host: Host
  readonly program: BatchProgram
  readonly context: BatchContext
}

interface CallSources {
  readonly topics: TopicNodes
  readonly modules: BatchModules
  readonly limits: BatchLimits
  readonly missing: (module: string) => Error
  readonly key: (by: Uint8Array) => Uint8Array | null
}
/** What a call was given so far: it stays at hand until the call is over. */
class Call implements BatchHost {
  readonly #of: CallSources
  readonly read = new Map<string, CasNode>()
  wrong = 0
  constructor(of: CallSources) { this.#of = of }
  node(part: StatePart): CasNode | null { return this.read.get(part.hash) ?? this.#of.topics.node(part.hash) ?? null }
  key(by: Uint8Array): Uint8Array | null { return this.#of.key(by) }
  program(module: string): BatchProgram | null {
    const program = this.#of.modules.loaded(module, this.#of.limits)
    if (program === undefined) throw this.#of.missing(module)
    return program
  }
  blob(hash: string): Uint8Array | null {
    const bytes = this.#of.modules.loadedBlob(hash)
    if (bytes === undefined) throw this.#of.missing(hash)
    return bytes
  }
  zkVerifier(): ProcessProofVerifier {
    const verifier = this.#of.modules.zkVerifier()
    if (verifier === null) throw this.#of.missing(ZK_VERIFIER_SENTINEL)
    return verifier
  }
}

/** One binding of a batch program in one domain. */
export class BatchBinding implements BatchDomainProgram {
  readonly hash: string
  readonly binding: BindRegister
  readonly #domain: string
  readonly #logId: string
  /** What it puts before the names that the program gives, and takes from those that the program is told: nowhere else is a name another one. */
  readonly #below: string
  readonly #access: BatchAccess
  readonly #modules: BatchModules
  #ready: Ready | null | undefined
  #readying: Promise<void> | null = null
  readonly #first = new Map<string, Promise<FirstStates | BatchRefused>>()
  /** What it made of topics of another program, as long as somebody has it: each fold of this device that comes to the change needs the same. */
  readonly #adopted = new Map<string, WeakRef<TreeState>>()
  /** What the program says, and the same with the topics' names. */
  readonly #bounds = new Map<string, { readonly own: BatchBound | null; readonly named: BatchBound | null }>()

  constructor(binding: BindRegister, of: { readonly logId: string; readonly modules: BatchModules }) {
    this.binding = binding
    this.hash = binding.programHash
    this.#domain = binding.domain
    this.#below = prefixOf(binding.config)
    this.#logId = of.logId
    this.#access = of.modules.access
    this.#modules = of.modules
  }

  /** Loads the module. All else needs that first. */
  async ready(): Promise<void> {
    if (this.#ready !== undefined) return
    await (this.#readying ??= (async () => {
      const config = configOf(this.binding), module = MODULE.exec(this.binding.module)?.[1]
      const [host, program, creator] = await Promise.all([batchHost(), config === null || module === undefined ? null : this.#modules.load(this.#domain, module, config.limits), this.#access.creator()])
      const place: BatchPlace = { log: hexToBytes(this.#logId), domain: this.#domain, creator }
      this.#ready = program === null ? null : { host, program, context: { config: config!.program, place } }
    })().finally(() => { this.#readying = null }))
  }

  get loaded(): boolean { return this.#ready !== undefined }
  /** Null: it can't run, on any device. */
  #now(): Ready | null {
    if (this.#ready === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: `BATCH_PROGRAM_NOT_READY:${this.hash}` })
    return this.#ready
  }

  /** The context of a call that writes. */
  #writing(ready: Ready, keys: TopicKeys | null): BatchContext { return keys === null ? ready.context : { ...ready.context, stateKey: keys.epoch } }
  #topic(name: string, state: TreeState | null, keys: TopicKeys | null): BatchTopic { return { name: this.#own(name), state: bare(state), ...(keys === null ? {} : { keys: keys.of(name) }) } }
  /** The name that the program has for a topic. */
  #own(topic: string): string { return topic.slice(this.#below.length) }
  /** The topic that the program calls `own`. */
  #named(own: string): string { return this.#below + own }
  /** The keys for whoever writes at this place of the log. */
  #keysAt(atMs: number): TopicKeys | null {
    const epoch = this.#access.epoch(this.#domain, atMs)
    return epoch === null ? null : this.#access.keys(this.#domain, epoch)
  }

  /**
   * The states that `binding` of this program begins with, by topic, at its place of the log. Refused: it can't run, doesn't take `initialState`, or is bound to
   * other topics than it names. Those are the binding's own, and not the program's: the same program may have been bound to others before.
   */
  async first({ topics, initialState, sinceMs }: Pick<BindRegister, 'topics' | 'initialState' | 'sinceMs'>): Promise<FirstStates | BatchRefused> {
    if (!topics.every(topic => topic.startsWith(this.#below))) return { refused: 'below' }
    const first = await this.#begin(initialState, sinceMs, `BIND_CONTENT_MISSING:${topics[0]!}`), strange = 'refused' in first ? undefined : first.find(([name]) => ![name, templateOf(name, this.#domain)].some(t => topics.includes(t ?? '')))
    return strange === undefined ? first : { refused: `topics:${strange[0]}` }
  }

  #begin(initialState: unknown, atMs: number, detail: string): Promise<FirstStates | BatchRefused> {
    const keys = this.#keysAt(atMs), name = `${keys?.epoch ?? ''} ${JSON.stringify(initialState)}`, known = this.#first.get(name)
    if (known !== undefined) return known
    const first = (async (): Promise<FirstStates | BatchRefused> => {
      await this.ready()
      const ready = this.#now(), genesis = MODULE.exec(typeof initialState === 'string' ? initialState : '')?.[1]
      if (ready === null) return { refused: 'module' }
      const bytes = genesis === undefined ? null : await this.#modules.blob(this.#domain, genesis, detail)
      if (bytes === null) return { refused: 'initialState' }
      const { host: { BatchProgramError, BatchFaultError }, program } = ready
      const started = await this.#call(ready, call => {
        try { return program.start(this.#writing(ready, keys), bytes, call, keys === null ? undefined : own => keys.of(this.#named(own))) } catch (error) {
          if (error instanceof BatchProgramError || error instanceof BatchFaultError && error.reason === 'config') return { refused: error.message }
          throw error
        }
      })
      if ('refused' in started) return started
      const state = this.#access.topics(this.#domain).made(started.nodes, keys?.epoch)
      return started.topics.map(({ name, state: made }) => [this.#named(name), state(made)] as const)
    })()
    this.#first.set(name, first)
    first.catch(() => { this.#first.delete(name) })
    return first
  }

  // ---- going on from another program (topic-tree-adopt.ts) ----

  #before(binding: BindRegister): BatchBefore | null {
    const of = MODULE.exec(binding.module)?.[1], was = configOf(binding)
    return of === undefined || was === null ? null : { module: of, config: was.program }
  }

  /** What the program says of itself, or null if it can't run. */
  async about(): Promise<BatchAbout | null> {
    await this.ready()
    return this.#now()?.program.about ?? null
  }
  /** Whether it can go on from what `held` bound: with its topics as they are, or once `adopt` has converted each. */
  async follows(held: BatchBinding): Promise<'same' | 'converts' | BatchRefused> {
    const { binding } = held, was = await held.about()
    await this.ready()
    const ready = this.#now(), before = this.#before(binding)
    if (ready === null || before === null || was === null) return { refused: 'module' }
    // Its topics would have other names from now on
    if (prefixOf(binding.config) !== this.#below) return { refused: 'below' }
    try { return ready.program.follows(ready.context, before, was) } catch (error) { throw this.#fault(error) }
  }

  /** The state of `topic` as this program keeps it, from this place of the log on. */
  async adopt(binding: BindRegister, topic: string, from: TreeState, atMs: number): Promise<{ readonly state: TreeState | null } | BatchRefused> {
    const ready = this.#now()!, before = this.#before(binding)!, keys = this.#keysAt(atMs), key = `${keys?.epoch ?? ''} ${binding.programHash} ${bytesToHex(from.root)} ${topic}`, known = this.#adopted.get(key)?.deref()
    if (known !== undefined) return { state: known }
    const topics = this.#access.topics(this.#domain)
    let so: BatchAdopted | undefined, state: TreeState | null
    do {
      const step: BatchAdopted | BatchRefused = await this.#call(ready, call => ready.program.adopt(this.#writing(ready, keys), before, this.#topic(topic, from, keys), call, so))
      if ('refused' in step) return step
      state = step.state === null ? null : topics.made(step.nodes, keys?.epoch)(step.state)
      // Its state keeps the nodes of this step for the next one
      so = { ...step, state: bare(state) }
      await pause()
    } while (so.next !== undefined)
    if (state !== null) {
      if (this.#adopted.size >= 256) {
        for (const [k, ref] of this.#adopted) if (ref.deref() === undefined) this.#adopted.delete(k)
      }
      this.#adopted.set(key, new WeakRef(state))
    }
    return { state }
  }

  /** Why it has no bound for `payload` if that is a fault of the program, for whoever writes one; null if the fact would only need too much. */
  faultOf(payload: Uint8Array): string | null {
    const ready = this.#now()
    let fault: string | null = null
    try {
      ready?.program.bound(ready.context, [{ payload, seal: NOTHING }], (reason, detail) => { if (reason !== 'work') fault = `${reason}: ${detail}` })
    } catch (error) {
      if (!(error instanceof ready!.host.BatchFaultError)) throw error
      // Its config is none it takes: nobody's payload has a bound
      if (error.reason !== 'config') fault = error.message
    }
    return fault
  }

  // ---- as the fold runs it ----

  get approves(): boolean { return this.#now()?.program.about.approves === true }

  bound(inputs: readonly Uint8Array[]): readonly (BatchCommandBound | null)[] { return this.#boundsOf(inputs).map(b => b.named) }

  #boundsOf(inputs: readonly Uint8Array[]): readonly { readonly own: BatchBound | null; readonly named: BatchBound | null }[] {
    const ready = this.#now()
    if (ready === null) return inputs.map(() => ({ own: null, named: null }))
    const names = inputs.map(input => bytesToHex(sha256Sync(input))), asked = names.map((name, i) => [name, i] as const).filter(([name]) => !this.#bounds.has(name))
    if (asked.length > 0) {
      const { host: { BatchFaultError }, program, context } = ready
      let answers: readonly (BatchBound | null)[]
      try { answers = program.bound(context, asked.map(([, i]) => ({ payload: inputs[i]!, seal: NOTHING }))) } catch (error) {
        // A config that the program does not take: every device finds that
        if (!(error instanceof BatchFaultError) || error.reason !== 'config') throw this.#fault(error)
        answers = asked.map(() => null)
      }
      asked.forEach(([name], i) => {
        const own = answers[i]!
        this.#bounds.set(name, { own, named: own === null || this.#below === '' ? own : { ...own, uses: own.uses.map(use => ({ ...use, name: this.#named(use.name) })) } })
      })
    }
    const out = names.map(name => this.#bounds.get(name)!)
    while (this.#bounds.size > BOUNDS_KEPT) takeOldest(this.#bounds)
    return out
  }

  async run(commands: readonly BatchCommand[], topics: ReadonlyMap<string, TreeState | null>, sinceMs: number, done: (result: BatchCommandDone) => void): Promise<void> {
    const ready = this.#now()
    if (ready === null) throw new FoldInterruptedError({ reason: 'host-fault', detail: `BATCH_PROGRAM_UNRUNNABLE:${this.hash}` })
    const { program, host: { BatchInterruptedError } } = ready, nodes = this.#access.topics(this.#domain)
    const bounds = this.#boundsOf(commands.map(c => c.input)), now = new Map<string, TreeState | null>(topics)
    const facts = await Promise.all(commands.map(async ({ entry, input, atMs, placeMs, shown, lawShown }): Promise<BatchFact> => ({
      id: hexToBytes(entry.id), author: hexToBytes(entry.by), atMs, payload: input, seal: NOTHING, content: await this.#declared(entry, placeMs),
      ...(shown !== undefined && shown.length > 0 ? { shown } : {}),
      ...(lawShown === undefined ? {} : { lawShown }),
    })))
    const call = this.#newCall(ready)
    for (let at = 0; at < facts.length;) {
      // One call writes with one key
      const keys = this.#keysAt(commands[at]!.placeMs)
      let end = keys === null ? facts.length : at + 1
      while (end < facts.length && this.#access.epoch(this.#domain, commands[end]!.placeMs) === keys!.epoch) end++
      const names = [...new Set(bounds.slice(at, end).flatMap(b => b.named?.uses.map(u => u.name) ?? []))]
      let result: BatchResult, stopped: unknown = null
      try {
        result = program.run(this.#writing(ready, keys), {
          topics: names.map(name => { const state = now.get(name); return state === undefined ? { name: this.#own(name), state: 'unseen' as const } : this.#topic(name, state, keys) }),
          sinceMs: at === 0 ? sinceMs : facts[at - 1]!.atMs, facts: facts.slice(at, end), bounds: bounds.slice(at, end).map(b => b.own), each: true,
        }, call)
      } catch (error) {
        stopped = error
        if (!(error instanceof BatchInterruptedError)) { await this.#mend(ready, call, error); continue }
        result = error.done
      }
      const state = nodes.made(result.nodes, keys?.epoch), made = (s: BatchState | null): TreeState | null => s === null ? null : state(s)
      // They live on in the states: this one holds those that no fact left behind it
      result.states.forEach((s, i) => { if (s !== 'unseen') now.set(names[i]!, made(s)) })
      result.outcomes.forEach(({ code, stage, at: by, fuel, answer }, i) => {
        done({
          code, stage, fuel, answer, ...(by === undefined ? {} : { at: this.#below + by }),
          states: result.each![i]!.map(({ topic, state: s }) => [names[topic]!, made(s)] as const),
          adds: result.adds[i]!.map(({ topic, add }) => [names[topic]!, withEpoch(keys, add)] as const),
        })
      })
      at += result.outcomes.length
      if (stopped !== null) await this.#mend(ready, call, stopped)
    }
  }

  /** The contents that `entry` lets the program know of. */
  async #declared(entry: BatchCommand['entry'], placeMs: number): Promise<readonly string[]> {
    const label = this.#access.label(this.#domain), ids = declaredContent(entry, label)
    if (label === 'public' || ids.length === 0) return ids
    return this.#access.declared(this.#domain, ids, placeMs)
  }

  async merge(topic: string, state: TreeState | null, adds: readonly Uint8Array[]): Promise<TreeState | null> {
    const ready = this.#now(), isPrivate = this.#access.keys(this.#domain) !== null
    if (ready === null) throw new FoldInterruptedError({ reason: 'host-fault', detail: `BATCH_PROGRAM_UNRUNNABLE:${this.hash}` })
    for (let at = 0; at < adds.length;) {
      const keys = !isPrivate ? null : this.#access.keys(this.#domain, epochIn(adds[at]!))
      let end = keys === null ? adds.length : at + 1
      while (end < adds.length && epochIn(adds[end]!) === keys!.epoch) end++
      const some = adds.slice(at, end).map(add => isPrivate ? add.subarray(EPOCH) : add), before = state
      const merged = await this.#call(ready, call => ready.program.merge(this.#writing(ready, keys), this.#topic(topic, before, keys), some, call))
      state = merged.state === null ? null : this.#access.topics(this.#domain).made(merged.nodes, keys?.epoch)(merged.state)
      at = end
    }
    return state
  }

  // ---- as a session asks it ----

  /** What it answers from the states that `stateOf` gives. Routes automatically to a sub-program when `topic` names one. */
  async ask(query: unknown, stateOf: StateOf, topic?: string, atMs = Number.MAX_SAFE_INTEGER): Promise<Uint8Array> {
    const { name, ask, topics = [], at } = (query ?? {}) as Partial<BatchQuery>
    if (typeof name !== 'string' || !(ask instanceof Uint8Array) || !Array.isArray(topics) || !topics.every((t): t is string => typeof t === 'string')) throw new Error('BATCH_QUERY_INVALID: a batch program is asked { name, ask, topics? }')
    const place = at ?? (topic === undefined ? undefined : await this.resolvePlace(topic, stateOf, atMs))
    const resolvedTopics = topics.map(t => {
      if (place !== undefined && t !== place.topic && !t.startsWith(`${place.topic}/`) && (this.#below === '' || !t.startsWith(this.#below))) {
        return t === '' ? place.topic : `${place.topic}/${t}`
      }
      if (!t.startsWith(this.#below)) throw new Error('BATCH_QUERY_INVALID: a batch program is asked { name, ask, topics? }')
      return t
    })
    const ready = await this.#offering(name, place, stateOf), { host: { BatchFaultError }, program, context } = ready, given = new Map<string, BatchTopic>(), keys = this.#access.keys(this.#domain)
    const give = async (t: string): Promise<void> => { given.set(t, this.#topic(t, (await stateOf(t))?.state ?? null, keys)) }
    for (const t of resolvedTopics) await give(t)
    return this.#call(ready, call => program.query(context, [...given.values()], name, ask, call), async error => {
      if (!(error instanceof BatchFaultError) || error.reason !== 'topics' || error.what === undefined || given.has(this.#named(error.what))) return false
      await give(this.#named(error.what))
      return true
    })
  }

  /** What differs in `topic` between two states of it, in parts to be applied in this order. */
  async changes(name: string, topic: string, from: TreeState | null, to: TreeState | null, at?: PlaceBelow, stateOf?: StateOf): Promise<readonly BatchChanges[]> {
    const ready = await this.#offering(name, at, stateOf), now = this.#topic(topic, to, this.#access.keys(this.#domain))
    return this.#call(ready, call => {
      const parts: BatchChanges[] = []
      ready.program.changes(ready.context, bare(from), now, name, call, part => { parts.push(part) })
      return parts
    })
  }

  /**
   * What `topic` is held by if it has a program of its own below this one. Null: nothing began there.
   * Walks every ancestor prefix below the bound root so `notice` is the minimum along the path and
   * `ended` is true whenever `topic` or any ancestor ended (docs/BATCH_PROGRAMS.md).
   */
  async held({ topic, atMs }: PlaceBelow, stateOf: StateOf): Promise<BatchHeld | null> {
    await this.ready()
    const ready = this.#now()
    if (ready === null || !topic.startsWith(this.#below)) return null
    const own = this.#own(topic)
    if (own === '') return null
    const parts = own.split('/'), keys = this.#access.keys(this.#domain)
    let minNotice = Number.POSITIVE_INFINITY, anyEnded = false, self: BatchHeld | null = null
    for (let i = 1; i <= parts.length; i++) {
      const prefix = this.#named(parts.slice(0, i).join('/'))
      const state = (await stateOf(prefix))?.state ?? null
      if (state === null) {
        if (i === parts.length) return null
        continue
      }
      const h = await this.#call(ready, call => ready.program.held(this.#topic(prefix, state, keys), atMs, call))
      if (h !== null) {
        if (h.notice < minNotice) minNotice = h.notice
        if (h.ended) anyEnded = true
      }
      if (i === parts.length) self = h
    }
    return self === null ? null : { ...self, notice: minNotice, ended: anyEnded }
  }

  /** Resolves the deepest sub-program topic owning `topic` at `atMs`, or `undefined` if owned by the bound program itself. */
  async resolvePlace(topic: string, stateOf: StateOf, atMs: number): Promise<PlaceBelow | undefined> {
    if (isTemplate(topic) || !topic.startsWith(this.#below)) return undefined
    const own = this.#own(topic)
    if (own === '') return undefined
    await this.ready()
    const ready = this.#now()
    if (ready === null) return undefined
    const parts = own.split('/'), keys = this.#access.keys(this.#domain)
    let found: string | undefined
    for (let i = 1; i <= parts.length; i++) {
      const prefix = this.#named(parts.slice(0, i).join('/'))
      const state = (await stateOf(prefix))?.state ?? null
      if (state === null) continue
      const h = await this.#call(ready, call => ready.program.held(this.#topic(prefix, state, keys), atMs, call))
      if (h !== null) found = prefix
    }
    return found === undefined ? undefined : { topic: found, atMs }
  }
  /** Whether what `topic` holds is this program's own, or with `at` that of the one which stands there: neither has one of its own below that. */
  async owns(topic: string, at?: PlaceBelow, stateOf?: StateOf): Promise<boolean> {
    const ready = await this.#at(at, stateOf), { host: { placeIn }, program: { about }, context } = ready ?? this.#now()!
    if (ready === null) return false
    const name = this.#own(topic), top = context.at
    if (top === undefined) return placeIn(about.below, name) === null
    return name === top || name.startsWith(`${top}/`) && placeIn(about.below, name.slice(top.length + 1)) === null
  }
  /** This program, or the one that stands at `at`. */
  async #at(at: PlaceBelow | undefined, stateOf: StateOf | undefined): Promise<Ready | null> {
    await this.ready()
    const ready = this.#now()
    if (ready === null || at === undefined) return ready
    const held = await this.held(at, stateOf!)
    if (held === null) throw new Error(`BATCH_NO_PROGRAM_BELOW:${at.topic}`)
    const program = await this.#modules.load(this.#domain, held.program, ready.program.limits)
    return program === null ? null : { host: ready.host, program, context: { config: held.config, place: ready.context.place, at: this.#own(at.topic) } }
  }
  /** What a program says that is to be asked below this one, for whoever writes the ask. */
  async boundBelow({ module, config, input }: { readonly module: string; readonly config: Uint8Array; readonly input: Uint8Array }): Promise<BatchBoundBelow | null> {
    await this.ready()
    const ready = this.#now(), hash = MODULE.exec(module)?.[1], program = ready === null || hash === undefined ? null : await this.#modules.load(this.#domain, hash, ready.program.limits)
    if (ready === null || program === null) return null
    return program.needs({ config, place: ready.context.place }, input)
  }

  /** Whether the program that stands at `at` knows the interface `name`. */
  async offers(name: string, at: PlaceBelow, stateOf: StateOf): Promise<boolean> { return (await this.#at(at, stateOf))?.program.about.interfaces.includes(name) === true }

  async #offering(name: string, at?: PlaceBelow, stateOf?: StateOf): Promise<Ready> {
    const ready = await this.#at(at, stateOf), offers = ready?.program.about.interfaces ?? []
    if (ready === null || !offers.includes(name)) throw new BatchInterfaceUnknownError(name, offers)
    return ready
  }

  // ---- reading what isn't in memory ----

  #newCall({ host: { MissingContentNodesError }, program: { limits } }: Ready): Call {
    return new Call({ topics: this.#access.topics(this.#domain), modules: this.#modules, limits, missing: module => new MissingContentNodesError(module), key: by => this.#access.key(by) })
  }

  /** `mended`: whether the caller got rid of what the call failed at. */
  async #call<T>(ready: Ready, run: (call: Call) => T, mended?: (error: unknown) => Promise<boolean>): Promise<T> {
    const call = this.#newCall(ready)
    for (;;) { try { return run(call) } catch (error) { if (await mended?.(error) !== true) await this.#mend(ready, call, error) } }
  }

  /** Bring what `error` says was missing, so that the call can go on. It throws when that is not to be had, or was not the matter. */
  async #mend({ host: { MissingContentNodesError, WrongNodeError }, program: { limits } }: Ready, call: Call, error: unknown): Promise<void> {
    const topics = this.#access.topics(this.#domain)
    if (error instanceof WrongNodeError && call.wrong++ < WRONG_PARTS) {
      for (const hash of [error.part.hash, ...error.parent === null ? [] : [error.parent]]) {
        call.read.delete(hash)
        this.#access.bad(this.#domain, topics.bad(hash))
      }
      return
    }
    if (!(error instanceof MissingContentNodesError)) throw this.#fault(error)
    const parts = (error as { readonly parts?: readonly unknown[] }).parts, hashes = [...new Set(error.nodes)]
    try {
      if (parts === undefined || parts.length === 0) {
        for (const module of hashes) {
          if (module === ZK_VERIFIER_SENTINEL) await this.#modules.loadZkVerifier()
          else {
            await this.#modules.blob(this.#domain, module)
            await this.#modules.load(this.#domain, module, limits)
          }
        }
        return
      }
      const nodes = await topics.read(hashes, places => this.#access.parts(this.#domain, places))
      hashes.forEach((hash, i) => { call.read.set(hash, nodes[i]!) })
    } catch (cause) {
      throw cause instanceof FoldInterruptedError ? cause : new FoldInterruptedError({ reason: 'missing-content', missing: hashes, detail: `BATCH_CONTENT_MISSING:${this.#domain}`, cause })
    }
  }

  /** A fault of this device, which stops the fold and is tried again. */
  #fault(cause: unknown): FoldInterruptedError {
    return cause instanceof FoldInterruptedError ? cause : new FoldInterruptedError({ reason: 'host-fault', detail: cause instanceof Error ? cause.message : String(cause), cause })
  }
}
