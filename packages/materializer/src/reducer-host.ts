/**
 * Where reducer invocations run (docs/KERNEL_WORKER.md). The session obtains a sandbox from
 * its reducer host and keeps the domain fold on the session thread.
 *
 * - `WorkerReducerHost` (`createWorkerReducerHost`, the page-log default): the sandbox code on a
 *   pool of dedicated worker threads reached by plain structured-clone messages, so a long reducer
 *   call never stalls the thread that runs sync, network, storage and signing, and never delays
 *   another call: a call goes to a worker with nothing in flight, and when every worker is busy a
 *   fresh one starts. Where workers cannot run (no `spawn`, not started yet, failed to start) the
 *   same host runs its calls on an in-process endpoint: the same messages, proxies and host reads.
 * - A caller may pass a bare `QuickJsSandbox` as `sandbox`.
 */
import { CasMissingNodeError } from '@chronolog/records'
import { assertKnownOptions, HostFaultError, optionKeys, perfCount } from '@chronolog/canonical'
import { TopicPage, topicSource, COMPUTE_PRIORITIES, computePoolCap, detectEnvironment, keptProgramBytes, ComputeSkippedError, type ByPower, type NarrowedLines, type ComputeBatchOptions, type ComputePriority, type ComputeRunner, type ComputeRunOptions, type TopicSource, type WhoMay } from '@chronolog/kernel'
import type { JsonValue, RuntimeManifest } from '@chronolog/protocol'
import type { CasPartition, ContentAddressedStore } from '@chronolog/records'
import type { DeriveRequest, DeriveView } from './derive-bridge.js'
import type { DerivationJob, DerivationJobEnv, DerivationJobResult, MissingContent } from './derivation-job.js'
import { programOf, programStart, type ProgramStart } from './program-start.js'
import type { ProcessWorkers } from './process-workers.js'
import type { QuickJsSandboxOptions, ReducerInvocationInput, ReducerInvocationResult } from './quickjs-sandbox.js'
import { MissingContentNodesError, MissingContentTreeError, MissingDependencyError, OperationalTimeoutError, UnsupportedReducerRuntimeError } from './sandbox-errors.js'
import { ReducerStuckError } from './sandbox-errors.js'

/** What runs reducer calls: `QuickJsSandbox` on the thread that holds it, or a host's sandbox. */
export interface ReducerEngine {
  readonly sqliteBuiltinId: string | null
  readonly disposed: boolean
  invoke(input: ReducerInvocationInput): Promise<ReducerInvocationResult>
  /**
   * Its kernel is closing: reject the calls in flight on a reducer worker and every later call, so
   * a close never waits for a long call (or keeps the process alive for one). In process, a call
   * cannot be interrupted.
   */
  abort?(): void
  dispose(): void
}

/**
 * A session's sandbox, from a `ReducerHost`: its reducer calls and its derivation runs take one
 * path, the host's, on worker threads or, where it has none, on its in-process endpoint.
 */
export interface ReducerSandbox extends ReducerEngine {
  /** Run a derivation that is not a reducer call (`derivation-job.ts`: a WASI program). */
  runJob(job: DerivationJob, env: DerivationJobEnv): Promise<DerivationJobResult>
  /** How many `background` jobs may run at a time: fewer than its workers, and none without them. */
  readonly backgroundRuns?: number
  /** Share a pre-compiled WASI continuation `WebAssembly.Module` across all pool workers. */
  useWasmContinuation?(moduleHash: string, module: WebAssembly.Module): void
  /** Share a verified flat checkpoint `MerklePageFile` memory image across all pool workers. */
  useMerkleMemory?(rootHash: string, bytes: Uint8Array, leafPages?: readonly (readonly [string, number])[]): void
}

export interface ReducerHost {
  /** A sandbox for one kernel. Engine options only; `sqliteDriver` decides whether SQLite is on. */
  sandbox(options: QuickJsSandboxOptions): ReducerSandbox
  /** The compiled SQLite-CAS module the session loaded (a worker host forwards it, never recompiles). */
  useSqliteWasm?(module: WebAssembly.Module | undefined): void
  /** Share a pre-compiled WASI continuation `WebAssembly.Module` across all live and future workers. */
  useWasmContinuation?(moduleHash: string, module: WebAssembly.Module): void
  /** Share a verified flat checkpoint `MerklePageFile` memory image across all live and future workers. */
  useMerkleMemory?(rootHash: string, bytes: Uint8Array, leafPages?: readonly (readonly [string, number])[]): void
  /** Stop worker threads (in-process: nothing). Pending invocations reject. */
  close(): Promise<void>
}

// ---- wire protocol ----

/** A started reducer worker, as the host sees it (a browser `Worker`, a Node `worker_threads` Worker). */
export interface ReducerWorkerEndpoint {
  postMessage(message: unknown, transfer?: readonly ArrayBuffer[]): void
  onMessage(listener: (message: unknown) => void): void
  /** The worker died (uncaught error, exit): every pending call rejects and the lane restarts on next use. */
  onError(listener: (error: Error) => void): void
  /** Calls are in flight (true) or none is (false): a Node worker is unref'd while idle. */
  setBusy?(busy: boolean): void
  terminate(): void | Promise<unknown>
}

/** A serialized error crossing the worker boundary (kinds the kernel tests with `instanceof`). */
export type WireError =
  | { readonly kind: 'missing'; readonly hash: string; readonly dep: 'cas' | 'module' | 'sqlite' | 'op'; readonly parent?: string; readonly source?: string; readonly tree?: string; readonly nodes?: readonly string[]; readonly within?: string }
  | { readonly kind: 'exec-missing'; readonly hash: string; readonly partition: CasPartition | 'any'; readonly treeRoot?: string }
  | { readonly kind: 'unsupported-runtime'; readonly reason: string; readonly required: RuntimeManifest; readonly supported: RuntimeManifest }
  | { readonly kind: 'stuck' }
  | { readonly kind: 'timeout'; readonly message: string }
  | { readonly kind: 'error'; readonly name: string; readonly message: string; readonly code?: string
      readonly phase?: string; readonly operationId?: string; readonly reason?: string; readonly outcome?: string }

function operationFields(value: object): Record<string, string> {
  const fields: Record<string, string> = {}
  for (const key of ['phase', 'operationId', 'reason', 'outcome']) {
    const field = (value as Record<string, unknown>)[key]
    if (typeof field === 'string') fields[key] = field
  }
  return fields
}

export function toWireError(error: unknown): WireError {
  if (error instanceof MissingContentTreeError) return { kind: 'missing', hash: error.hash, dep: 'cas', tree: error.treeRoot, within: error.within }
  if (error instanceof MissingContentNodesError) return { kind: 'missing', hash: error.hash, dep: 'cas', nodes: error.nodes, ...(error.within === undefined ? {} : { within: error.within }) }
  if (error instanceof MissingDependencyError) return { kind: 'missing', hash: error.hash, dep: error.kind, ...(error.parent === undefined ? {} : { parent: error.parent }), ...(error.source === undefined ? {} : { source: error.source }) }
  if (error instanceof CasMissingNodeError) return { kind: 'exec-missing', hash: error.hash, partition: error.partition, ...(error.treeRoot === undefined ? {} : { treeRoot: error.treeRoot }) }
  if (error instanceof UnsupportedReducerRuntimeError) return { kind: 'unsupported-runtime', reason: error.reason, required: error.required, supported: error.supported }
  if (error instanceof ReducerStuckError) return { kind: 'stuck' }
  if (error instanceof OperationalTimeoutError) return { kind: 'timeout', message: error.message }
  if (error instanceof Error) {
    const code = (error as { readonly code?: unknown }).code
    return { kind: 'error', name: error.name, message: error.message, ...operationFields(error), ...(typeof code === 'string' ? { code } : {}) }
  }
  return { kind: 'error', name: 'Error', message: String(error) }
}

export function fromWireError(wire: WireError): Error {
  switch (wire.kind) {
    case 'missing': return wire.tree !== undefined ? new MissingContentTreeError(wire.hash, wire.tree, wire.within)
      : wire.nodes !== undefined ? new MissingContentNodesError(wire.hash, wire.nodes, wire.within)
      : new MissingDependencyError(wire.hash, wire.dep, wire.parent, wire.source)
    case 'exec-missing': return new CasMissingNodeError(wire.hash, wire.partition, wire.treeRoot)
    case 'unsupported-runtime': return new UnsupportedReducerRuntimeError(wire.reason, wire.required, wire.supported)
    case 'stuck': return new ReducerStuckError()
    case 'timeout': return new OperationalTimeoutError(wire.message)
    case 'error': {
      // Callers ask for it by its class: it is never an outcome
      if (wire.code === 'HOST_FAULT') return Object.assign(new HostFaultError(wire.message.replace(/^HOST_FAULT: /u, '')), operationFields(wire))
      const error = new Error(wire.message)
      error.name = wire.name
      Object.assign(error, operationFields(wire))
      if (wire.code !== undefined) Object.assign(error, { code: wire.code })
      return error
    }
  }
}

/** Engine options a worker sandbox is opened with (a driver object never crosses; `sqlite` names it). */
export interface WireSandboxOptions {
  readonly sqlite: boolean
  /** The session loads heavy builtins on demand (`QuickJsSandboxOptions.builtins`): so does the worker. */
  readonly builtins?: boolean
  /**
   * The session's runtime has a `chronolog:sqlite` provider: the worker takes SQLite's compiled
   * module from it (a `builtin` host read, answered after the module is posted), never its own.
   */
  readonly sessionSqlite?: boolean
  readonly watchdogMs?: number
  readonly unmeteredWatchdogMs?: number
}

/** One topic as a call sees it. */
export interface WireTopic {
  readonly exists: boolean
  readonly value: JsonValue
  readonly binding?: TopicBinding
}
export type TopicBinding = NonNullable<ReducerInvocationInput['topicBindings']>[string]

/**
 * The topics a call is likely to read, against what this sandbox's mirror holds: those that changed,
 * and those the mirror lets go. What isn't in the mirror then, the call asks for (`topicState`,
 * `topicList`), so a call costs what it reads and not what its domain holds.
 */
export interface WireTopics {
  readonly set: readonly (readonly [string, WireTopic])[]
  readonly del: readonly string[]
  /** The mirror holds every topic there is: nothing has to be asked. */
  readonly all: boolean
}

/**
 * A reducer input without its CAS object and callbacks; shared config objects travel once per
 * sandbox. A callback the session answers (`derive`) is named in `hostReads`
 * instead, and the worker gives the sandbox a proxy that asks the session (`HOST_READS`).
 */
export interface WireInvocation {
  readonly rest: Omit<ReducerInvocationInput, 'cas' | 'domains' | 'onDomainRead' | 'onCasRead' | 'topics' | 'state' | 'imports' | 'builtins' | 'topicBindings' | 'derive' | 'whoMay' | 'lawShown'>
  readonly hostReads: readonly HostReadKind[]
  readonly state: { readonly topic: string } | { readonly value: JsonValue }
  readonly topics: WireTopics
  /** The author's words at the topic that runs (`whoMay`), or null: the call brought no rights. About anybody or anywhere else it asks (`can`), and always by which power (`via`). */
  readonly authorWords: readonly string[] | null
  readonly imports?: ReducerInvocationInput['imports']
  readonly builtins?: ReducerInvocationInput['builtins']
  /** Topics have programs that answer queries (`WireTopic.binding`). */
  readonly bound: boolean
  readonly observeReads: boolean
  /** A query that may ask for other domains. Their states stay with the session: one that does ask ends with `IN_PROCESS_ONLY`. */
  readonly domains?: true
}

/** The code a call ends with that a worker can't answer, and that runs again in process: a query that asked for another domain (`WireInvocation.domains`), or a call that asks about very many rights. */
export const IN_PROCESS_ONLY = 'REDUCER_IN_PROCESS_ONLY'

/**
 * Messages to a worker. `loopback` fields are set only for the in-process endpoint (never cloned):
 * its sandbox is opened with the session's own options, reads and writes the session's CAS, and asks the call's own `whoMay`.
 */
export type ToWorker =
  | { readonly t: 'open'; readonly sid: number; readonly options: WireSandboxOptions; readonly quickjs?: WebAssembly.Module; readonly loopback?: QuickJsSandboxOptions }
  | { readonly t: 'close'; readonly sid: number }
  | { readonly t: 'sqlite'; readonly module: WebAssembly.Module | null }
  | { readonly t: 'wasm-continuation'; readonly moduleHash: string; readonly module: WebAssembly.Module }
  /** About the programs a worker keeps between their steps: how long from now on, and at once at most `bytes` of them. */
  | { readonly t: 'keep'; readonly idleMs?: number; readonly bytes?: number }
  | { readonly t: 'merkle-memory'; readonly rootHash: string; readonly bytes: Uint8Array; readonly leafPages?: readonly (readonly [string, number])[] }
  | { readonly t: 'invoke'; readonly id: number; readonly sid: number; readonly cid: number; readonly input: WireInvocation; readonly loopback?: { readonly cas: ContentAddressedStore; readonly domains?: ReducerInvocationInput['domains']; readonly whoMay?: ReducerInvocationInput['whoMay'] } }
  /** A derivation run (`ReducerSandbox.runJob`); `hostReads` names the session callbacks it may ask. */
  | { readonly t: 'job'; readonly id: number; readonly sid: number; readonly cid: number; readonly job: DerivationJob; readonly hostReads: readonly HostReadKind[]; readonly packs?: boolean; readonly loopback?: { readonly cas: ContentAddressedStore } }
  /** A compute task (`@chronolog/kernel` compute-pool.ts): no sandbox, CAS or host reads; answered with `done`. */
  | { readonly t: 'compute'; readonly id: number; readonly kind: string; readonly input: unknown }
  | { readonly t: 'cas'; readonly rid: number; readonly values: readonly (Uint8Array | null)[] }
  | { readonly t: 'read'; readonly rid: number; readonly reply: HostReadReply }

export interface WirePut { readonly bytes: Uint8Array; readonly links: readonly string[]; readonly partition: CasPartition }
/** A durable CAS write of a job (a stored node body, possibly compressed), hashed by our own worker: `ContentAddressedStore.adopt`. */
export interface WireDurablePut { readonly hash: string; readonly bytes: Uint8Array; readonly partition: CasPartition }

export type FromWorker =
  | { readonly t: 'ready' }
  | { readonly t: 'get'; readonly rid: number; readonly id: number; readonly keys: readonly string[] }
  /** A host read of call `id` (`HOST_READS`), answered with `{ t: 'read', rid, reply }`; `topics` as in `done`. */
  | { readonly t: 'read'; readonly rid: number; readonly id: number; readonly read: HostRead; readonly topics: readonly string[] }
  /** A builtin a sandbox's calls used (`BuiltinRuntime.noteUse`), for the session's runtime (prefetch hints). */
  | { readonly t: 'use'; readonly sid: number; readonly builtin: 'chronolog:sqlite'; readonly logId: string | null }
  /** A compiled WASI continuation module produced on a worker: broadcast to sibling workers. */
  | { readonly t: 'wasm-continuation'; readonly moduleHash: string; readonly module: WebAssembly.Module }
  /** The programs this worker keeps between their steps, whenever they change (`KeptPrograms`). */
  | { readonly t: 'kept'; readonly checkpoints: readonly string[]; readonly bytes: number }
  | {
    readonly t: 'done'
    readonly id: number
    readonly value?: unknown
    readonly error?: WireError
    readonly puts: readonly WirePut[]
    /** A job's durable writes, which can be read in the session before its answer is returned, and are stored right after. */
    readonly durable?: readonly WireDurablePut[]
    readonly reads: readonly string[]
    /** The topics the call read (or found missing) in its mirror since it last said so: those it asked for, the session knows. */
    readonly topics?: readonly string[]
    readonly perf: Readonly<Record<string, number>>
  }

// ---- host reads: what a worker asks the session while a call runs ----

/**
 * Requests a reducer worker makes of the session during a call, by kind, each with its payload.
 * A session callback cannot cross a thread: the worker gets a proxy for it (`reducer-worker.ts`)
 * that asks the session, which answers from the call (`HOST_READS`, `HostReadContext`):
 * - `derive`: `chronolog:derive`. The session runs `input.derive.resolve(request, view)`, then
 *   answers `input.derive.answer(request, view, input.tx?.factId)`, with `view` the invocation's
 *   `{ topics, topicBindings, imports }`. The sandbox's pending-derivation retry runs it again.
 * - `topicState`: a topic the call's mirror doesn't hold. `topicList`: all of them, for a call that
 *   lists the topics (`chronolog_topics` in SQL).
 * - `can`: whether `who` holds `word` at `at` by the call's `whoMay`, or null for a word that the log doesn't know. `holders`:
 *   everybody who does, for a call that asks about many. `inCircle`: whether `who` is in `circle`. `via`: by which power `who` has `word` at `at`, or null.
 * - `only`: the narrowings of each line by which they have it, of the kinds in `reads`.
 * - `topicQuery`: a WASI derivation job's `chronolog_proc.log_query`, answered by the job's
 *   `queryTopic(topic, query)` (the asking reducer's view, through the topic's program).
 * - `programBuild`: a WASI derivation job's builds (`WasiProgramBuilds`): with `key` (and
 *   the build the run's packages pin for it, `pinned`), the session's `find(key, pinned)`; with `programRef` and its `format` too, `built(key, programRef, format)`. The build's bytes
 *   are among the job's durable writes, stored when it answers; a build whose bytes never arrived
 *   cannot be read, so it is not taken but built again.
 * - `missing`: content a WASI derivation job lacks and the session's store too (`fetchMissing`): the session asks
 *   the log for it, and the job reads it from the store.
 * - `builtin`: the worker loads `chronolog:sqlite` through the session's runtime
 *   (`builtins.load`), whose compiled module the session posts to the worker before it answers
 *   (one download and compile per device, `PoolWorker.ensureSqlite`).
 * The worker keeps each answer for the rest of the call. Only the final attempt's meter and result
 * are reported, so outcome, state and fuel are those of the in-process sandbox. To add a kind, add
 * its payload here, its handler to `HOST_READS` and its proxy to `HOST_READ_PROXIES` (worker side).
 */
export interface HostReadPayloads {
  readonly derive: { readonly request: DeriveRequest }
  readonly topicState: { readonly name: string }
  readonly topicList: Record<string, never>
  readonly can: { readonly who: string; readonly word: string; readonly at: string }
  readonly holders: { readonly word: string; readonly at: string }
  readonly inCircle: { readonly who: string; readonly circle: string }
  readonly via: { readonly who: string; readonly word: string; readonly at: string }
  readonly only: { readonly who: string; readonly word: string; readonly at: string; readonly reads: readonly string[] }
  readonly lawShown: { readonly program: string; readonly law: string }
  readonly topicQuery: { readonly topic: string; readonly query: JsonValue }
  readonly programBuild: { readonly key: string; readonly pinned?: string; readonly own?: true } | { readonly key: string; readonly programRef: string; readonly format?: string }
  readonly missing: MissingContent
  readonly builtin: { readonly builtin: 'chronolog:sqlite' }
}
export type HostReadKind = keyof HostReadPayloads
export type HostRead = { readonly [K in HostReadKind]: { readonly kind: K; readonly payload: HostReadPayloads[K] } }[HostReadKind]
/**
 * The session's answer: the value (`undefined` included), or what its callback threw, as a
 * `WireError` (name, message and code kept). The worker throws that error where the callback
 * would have thrown in process; if it ends the call, the host rethrows the session's own error.
 */
export type HostReadReply = { readonly value: unknown } | { readonly error: WireError }

/** The call a host read belongs to, on the session thread. */
export interface HostReadContext {
  /** A reducer call's invocation. */
  readonly input?: ReducerInvocationInput
  /** A derivation job's session callbacks. */
  readonly job?: DerivationJobEnv
  /** The session sandbox's builtin runtime (`QuickJsSandboxOptions.builtins`). */
  readonly builtins?: QuickJsSandboxOptions['builtins']
}

export interface HostReadHandler<K extends HostReadKind> {
  /** Whether the call offers this kind (the worker then gets a proxy; the callback is never posted). */
  offered(context: HostReadContext): boolean
  /** Answer one request from the call it belongs to, on the session thread. */
  serve(context: HostReadContext, payload: HostReadPayloads[K]): Promise<unknown>
}

const hostDeriveViews = new WeakMap<ReducerInvocationInput, DeriveView>()

/** The invocation's view of the log for `chronolog:derive`, as the in-process sandbox builds it (one per invocation). */
function hostDeriveView(input: ReducerInvocationInput): DeriveView {
  let view = hostDeriveViews.get(input)
  if (view === undefined) {
    view = { topics: input.topics, topicBindings: input.topicBindings, imports: input.imports }
    hostDeriveViews.set(input, view)
  }
  return view
}

/** An invocation's topics: the fold's or a snapshot's own source, or a plain record's. */
function sourceOf(topics: ReducerInvocationInput['topics']): TopicSource {
  const source = topicSource(topics)
  if (source !== undefined) return source
  const names = Object.keys(topics)
  return { size: names.length, has: name => Object.hasOwn(topics, name), names: () => names, raw: name => topics[name] }
}

/** One topic for a call that asked: read for it now, a page not in memory too. */
async function topicFor(source: TopicSource, bindings: ReducerInvocationInput['topicBindings'], name: string): Promise<WireTopic> {
  source.note?.(name)
  const held = source.raw(name)
  if (held instanceof TopicPage && !held.resident) await held.hydrate()
  return wireTopic(source.has(name), held instanceof TopicPage ? held.read() : held, bindings?.[name])
}

const wireTopic = (exists: boolean, value: unknown, binding: TopicBinding | undefined): WireTopic =>
  ({ exists, value: exists ? value as JsonValue : null, ...(binding === undefined ? {} : { binding }) })

function rightsOf({ input }: HostReadContext): WhoMay {
  if (input?.whoMay === undefined) throw new Error('REDUCER_RIGHTS_MISSING')
  return input.whoMay
}

export const HOST_READS: { readonly [K in HostReadKind]: HostReadHandler<K> } = Object.freeze({
  derive: {
    offered: (context: HostReadContext): boolean => context.input?.derive !== undefined,
    async serve({ input }: HostReadContext, { request }: HostReadPayloads['derive']): Promise<unknown> {
      const host = input?.derive
      if (input === undefined || host === undefined) throw new Error('BUILTIN_NOT_ENABLED:chronolog:derive')
      const view = hostDeriveView(input)
      // The asking call waits on the runs it starts: its priority, and never queued behind other work
      await host.resolve(request, view, input.tx?.factId, { priority: invocationPriority(input), nested: true })
      return host.answer(request, view, input.tx?.factId)
    },
  },
  topicState: {
    offered: (context: HostReadContext): boolean => context.input !== undefined,
    async serve({ input }: HostReadContext, { name }: HostReadPayloads['topicState']): Promise<WireTopic> {
      if (input === undefined) throw new Error('UNKNOWN_TOPIC:' + name)
      return topicFor(sourceOf(input.topics), input.topicBindings, name)
    },
  },
  topicList: {
    offered: (context: HostReadContext): boolean => context.input !== undefined,
    async serve({ input }: HostReadContext): Promise<readonly (readonly [string, WireTopic])[]> {
      if (input === undefined) return []
      const source = sourceOf(input.topics), out: (readonly [string, WireTopic])[] = []
      for (const name of source.names()) out.push([name, await topicFor(source, input.topicBindings, name)])
      return out
    },
  },
  can: {
    offered: (context: HostReadContext): boolean => context.input?.whoMay !== undefined,
    async serve(context: HostReadContext, { who, word, at }: HostReadPayloads['can']): Promise<boolean | null> { return rightsOf(context).can(who, word, at) },
  },
  holders: {
    offered: (context: HostReadContext): boolean => context.input?.whoMay !== undefined,
    async serve(context: HostReadContext, { word, at }: HostReadPayloads['holders']): Promise<readonly string[]> { return rightsOf(context).holders(word, at) },
  },
  inCircle: {
    offered: (context: HostReadContext): boolean => context.input?.whoMay !== undefined,
    async serve(context: HostReadContext, { who, circle }: HostReadPayloads['inCircle']): Promise<boolean> { return rightsOf(context).inCircle(who, circle) },
  },
  via: {
    offered: (context: HostReadContext): boolean => context.input?.whoMay !== undefined,
    async serve(context: HostReadContext, { who, word, at }: HostReadPayloads['via']): Promise<ByPower | null> { return rightsOf(context).via(who, word, at) },
  },
  only: {
    offered: (context: HostReadContext): boolean => context.input?.whoMay !== undefined,
    async serve(context: HostReadContext, { who, word, at, reads }: HostReadPayloads['only']): Promise<NarrowedLines> { return rightsOf(context).only(who, word, at, reads) },
  },
  lawShown: {
    offered: (context: HostReadContext): boolean => context.input?.lawShown !== undefined,
    async serve({ input }: HostReadContext, { program, law }: HostReadPayloads['lawShown']): Promise<unknown> {
      return input?.lawShown?.(program, law) ?? null
    },
  },
  topicQuery: {
    offered: (context: HostReadContext): boolean => context.job?.queryTopic !== undefined,
    async serve({ job }: HostReadContext, { topic, query }: HostReadPayloads['topicQuery']): Promise<unknown> {
      if (job?.queryTopic === undefined) throw new Error('WASI_LOG_QUERY_UNAVAILABLE')
      return job.queryTopic(topic, query)
    },
  },
  programBuild: {
    offered: (context: HostReadContext): boolean => context.job?.programBuilds !== undefined,
    async serve({ job }: HostReadContext, payload: HostReadPayloads['programBuild']): Promise<unknown> {
      const builds = job?.programBuilds
      if (builds === undefined) return undefined
      if (!('programRef' in payload)) return (payload.own === true ? await builds.own?.(payload.key) : await builds.find(payload.key, payload.pinned)) ?? null
      // Without a format it is one to keep, not to claim
      if (payload.format === undefined) await builds.keep?.(payload.key, payload.programRef)
      else await builds.built(payload.key, payload.programRef, payload.format)
      return null
    },
  },
  missing: {
    offered: (context: HostReadContext): boolean => context.job?.fetchMissing !== undefined,
    async serve({ job }: HostReadContext, missing: HostReadPayloads['missing']): Promise<unknown> {
      await job?.fetchMissing?.(missing)
      return null
    },
  },
  builtin: {
    offered: (context: HostReadContext): boolean =>
      context.builtins?.provider('chronolog:sqlite') !== undefined,
    async serve({ input, builtins }: HostReadContext, { builtin }: HostReadPayloads['builtin']): Promise<unknown> {
      if (builtins === undefined) throw new Error(`BUILTIN_PROVIDER_MISSING:${builtin}`)
      const driver = await builtins.load(builtin, { logId: input?.logId ?? null })
      return { builtinId: driver.builtinId }
    },
  },
})

/** The host-read kinds a call offers: its session callbacks that are set. */
export function hostReadKinds(context: HostReadContext): readonly HostReadKind[] {
  const kinds: HostReadKind[] = []
  for (const kind of Object.keys(HOST_READS) as HostReadKind[]) if (HOST_READS[kind].offered(context)) kinds.push(kind)
  return kinds
}

function sameWireError(a: WireError, b: WireError): boolean {
  return JSON.stringify(a) === JSON.stringify(b)
}

/** CAS keys as `ContentAddressedStore` names them with its default prefix. */
export function parseCasStoreKey(key: string): { readonly partition: CasPartition; readonly hash: string } | null {
  const match = /^cas\/(pub|priv)\/([0-9a-f]{64})$/u.exec(key)
  return match === null ? null : { partition: match[1] === 'pub' ? 'public' : 'private', hash: match[2]! }
}

// ---- the worker host (session side) ----

export interface WorkerReducerHostOptions {
  /**
   * Start pool worker `index` (0 first; another starts only when every running one is busy).
   * Without it every call runs on the in-process endpoint: hosts that cannot start threads use the
   * same host, messages, proxies and host reads, on the session thread.
   */
  readonly spawn?: (index: number) => ReducerWorkerEndpoint
  /**
   * A worker that has not announced itself after this long (default 20 s), or fails before it
   * did, while no worker ever did, means workers cannot run here: the host then runs every call on
   * the in-process endpoint for the rest of its life.
   */
  readonly startupTimeoutMs?: number
  /** The compiled SQLite-CAS module (otherwise the session's, via `useSqliteWasm`, or the worker's default). */
  readonly sqliteWasmModule?: WebAssembly.Module
  /**
   * A page's way. No worker before `start()`, and after it the first only when a derivation job
   * needs one (or `prestart()` asks): until then calls run in process. So a page that runs nothing
   * long loads no worker, whose module graph is the page Worker's over again, and none competes
   * with its boot (default: workers start with the first sandbox).
   */
  readonly deferStart?: boolean
  /** A pool worker stops after this long without a call while another worker is free too (default 30 s). */
  readonly idleMs?: number
  /**
   * Once every worker has been busy this long (default 100 ms), one more starts, so the next call
   * does not wait for a worker to load behind a long call. A call that finds every worker busy
   * starts one at once.
   */
  readonly spareAfterMs?: number
  /**
   * Aging: how long a queued `long` call waits before it ranks with `ingest` (default
   * `LONG_AGING_MS`, 2 s). A queued call's rank rises one priority level per half of this
   * (`verify` reaches `ingest` after half of it); it never outranks `ingest`, and among equal
   * ranks the older call goes first. Once a `long` call has aged to `ingest`, an arriving `own`
   * call that finds no free worker runs in process rather than queue ahead of it.
   */
  readonly agingMs?: number
  /**
   * At most this many workers that are not waiting on a host read (default `computePoolCap()`:
   * hardwareConcurrency − 1, at least 1, 1 on a phone). A worker whose call waits on a `derive` or
   * `topicQuery` read does not count, so the nested run it waits for always finds a worker.
   */
  readonly maxWorkers?: number
  /**
   * How many workers beyond `maxWorkers` nested runs may hold (default `NESTED_WORKERS`). Past
   * that, a call while some call waits on a nested run goes to the in-process endpoint, never a queue.
   */
  readonly nestedWorkers?: number
  /** Process workers forwarded to the in-process endpoint when no reducer worker threads are spawned. */
  readonly processWorkers?: ProcessWorkers
  /** Time limits of every sandbox the host gives (a server bounds a request with them). What a caller of `sandbox()` sets itself wins. */
  readonly engine?: Pick<QuickJsSandboxOptions, 'watchdogMs' | 'unmeteredWatchdogMs'>
}

/** Default workers beyond the cap that calls waiting on nested runs may hold (`WorkerReducerHostOptions.nestedWorkers`). */
export const NESTED_WORKERS = 8

/** How long a queued `long` call waits before it ranks with `ingest` (`WorkerReducerHostOptions.agingMs`). */
export const LONG_AGING_MS = 2_000

/** How long a program stays in memory after its last step while its page is seen, and while it is hidden (on a phone: not at all). */
export const KEPT_IDLE_MS = 15 * 60_000, KEPT_IDLE_HIDDEN_MS = 30_000

/** The checkpoint (its hash) a job's step goes on from, if it is a step of a process. */
function resumesAt(job: DerivationJob): string | undefined {
  const quantum = (job as { readonly inputs?: { readonly quantum?: { readonly checkpointRoot?: unknown } } }).inputs?.quantum
  return typeof quantum?.checkpointRoot === 'string' ? quantum.checkpointRoot.slice(-64) : undefined
}

/** Host reads that run more work on the pool while the asking call keeps its worker. */
const NESTING_READS: ReadonlySet<HostReadKind> = new Set<HostReadKind>(['derive', 'topicQuery'])

/** The worker was gone before it got the call, or the host gave up on workers (they could not start): the call goes to another one, or runs in process. */
class WorkersUnavailableError extends Error {
  constructor(cause: string) { super(`REDUCER_WORKERS_UNAVAILABLE: ${cause}`); this.name = 'WorkersUnavailableError' }
}

/** A worker couldn't answer a call (`IN_PROCESS_ONLY`): it runs again in process. */
class InProcessOnly extends Error {}

type Done = Extract<FromWorker, { t: 'done' }>

interface Pending {
  /** Told which topics the call read in its mirror. */
  readonly topicsRead?: (names: readonly string[]) => void
  /** The call's session callbacks (`HOST_READS`). */
  readonly context: HostReadContext
  /** The session CAS the call reads (`get`); none for a compute task. */
  readonly cas: ContentAddressedStore | null
  readonly sid: number
  /** What a session callback threw while serving one of the call's host reads (rethrown if the call ends with it). */
  hostFailure?: { readonly wire: WireError; readonly error: unknown }
  readonly resolve: (done: { readonly reply: Done; readonly hostFailure: Pending['hostFailure'] }) => void
  readonly reject: (error: Error) => void
  /** Rejected by `abortCalls` while the worker still runs it: its reply only drains the worker. */
  aborted?: boolean
}

interface SandboxMirror {
  readonly topics: Map<string, WireTopic>
  /** The topics its calls read lately, the latest last: sent along with every call. */
  readonly wanted: Set<string>
  imports: unknown
  builtins: unknown
}

/** A domain with at most this many topics is sent whole. */
const TOPICS_SENT_WHOLE = 64
/** The topics a sandbox's mirror keeps because calls read them. */
const TOPICS_WANTED = 1024

const emptyMirror = (): SandboxMirror => ({ topics: new Map(), wanted: new Set(), imports: undefined, builtins: undefined })

function want(mirror: SandboxMirror, names: Iterable<string>): void {
  for (const name of names) { mirror.wanted.delete(name); mirror.wanted.add(name) }
  for (const name of mirror.wanted) {
    if (mirror.wanted.size <= TOPICS_WANTED) break
    mirror.wanted.delete(name)
  }
}

/** The topics to send with a call, against `mirror` (by reference: kernel topic values are immutable), updating the mirror. */
function topicDelta(mirror: SandboxMirror, topics: ReducerInvocationInput['topics'], bindings: ReducerInvocationInput['topicBindings']): WireTopics {
  const source = sourceOf(topics), whole = source.size <= TOPICS_SENT_WHOLE
  const names = whole ? new Set([...source.names(), ...mirror.wanted]) : mirror.wanted
  const set: (readonly [string, WireTopic])[] = [], del: string[] = []
  let all = whole
  for (const name of names) {
    const held = source.raw(name)
    // Not in memory: the call asks if it reads it
    if (held instanceof TopicPage && !held.resident) { all = false; continue }
    const next = wireTopic(source.has(name), held instanceof TopicPage ? held.read() : held, bindings?.[name]), known = mirror.topics.get(name)
    if (known !== undefined && known.exists === next.exists && known.value === next.value && known.binding === next.binding) continue
    mirror.topics.set(name, next)
    set.push([name, next])
  }
  for (const name of mirror.topics.keys()) {
    const held = names.has(name) ? source.raw(name) : null
    if (names.has(name) && !(held instanceof TopicPage && !held.resident)) continue
    mirror.topics.delete(name)
    del.push(name)
  }
  return { set, del, all }
}

/** Answer one host read of a call in flight, from its invocation (`HOST_READS`). */
async function serveHostRead(pending: Pending | undefined, read: HostRead): Promise<HostReadReply> {
  if (pending === undefined) return { error: { kind: 'error', name: 'Error', message: 'REDUCER_CALL_GONE' } }
  try {
    const handler = HOST_READS[read.kind] as HostReadHandler<HostReadKind>
    return { value: await handler.serve(pending.context, read.payload) }
  } catch (error) {
    const wire = toWireError(error)
    pending.hostFailure = { wire, error }
    return { error: wire }
  }
}

/** What a call would find ready on a worker: the program standing at `checkpoint`, a job of its kind (`job`), its reducer `module`. */
interface CallNeeds {
  readonly checkpoint?: string | undefined
  readonly job?: string | undefined
  readonly module?: string | undefined
}

/** One endpoint of the pool: a worker thread, or the host's in-process endpoint (`loopback`). */
class PoolWorker {
  readonly #host: WorkerReducerHost
  readonly endpoint: ReducerWorkerEndpoint
  readonly loopback: boolean
  #ready = false
  #dead = false
  #startup: ReturnType<typeof setTimeout> | undefined
  #idle: ReturnType<typeof setTimeout> | undefined
  /**
   * Messages for a worker that has not said `ready` yet. A browser worker only listens once its
   * module (and the reducer code it imports on demand) has loaded, and a message a Worker receives
   * before it listens is lost, so nothing is posted before `ready`.
   */
  #queued: { readonly message: ToWorker; readonly id?: number; readonly transfer?: readonly ArrayBuffer[] }[] = []
  readonly #pending = new Map<number, Pending>()
  readonly opened = new Map<number, SandboxMirror>()
  #sentQuickjs = new WeakSet<WebAssembly.Module>()
  #sentSqlite: WebAssembly.Module | null | undefined = undefined
  #sentMerkleMemories = new Set<string>()
  /** The programs it keeps between their steps, by the checkpoint each stands at (its hash). */
  kept: ReadonlySet<string> = new Set()
  keptBytes = 0
  /** The reducer modules it has run, and when it last ran a job of each kind: what it has compiled and still holds (`WorkerReducerHost.#free`). */
  readonly modules = new Set<string>()
  readonly jobs = new Map<string, number>()
  /** Calls handed to this worker that have not finished (`WorkerReducerHost.acquire`). */
  inFlight = 0
  /** Host reads being served that run nested work on the pool (`NESTING_READS`): the worker waits, it does not compute. */
  suspended = 0
  /** When the call in flight was handed over (`performance.now()`). */
  busySince = 0
  /** The call in flight is a derivation job: long work from its start. */
  job = false
  /** The call in flight was handed over as `long` (`WorkerReducerHost.#nextWaiter` keeps one worker for long work). */
  longWork = false
  /** Calls `abortCalls` rejected that this worker still runs: it is busy until their replies arrive. */
  draining = 0

  /** Running something: a call handed to it, or an aborted one it has not finished. */
  get busy(): boolean { return this.inFlight > 0 || this.draining > 0 }

  constructor(host: WorkerReducerHost, endpoint: ReducerWorkerEndpoint, loopback: boolean) {
    this.#host = host
    this.endpoint = endpoint
    this.loopback = loopback
    endpoint.onMessage(message => { this.#receive(message as FromWorker) })
    endpoint.onError(error => { this.#fail(error) })
    if (!loopback) {
      this.#startup = setTimeout(() => { this.#fail(new Error('REDUCER_WORKER_START_TIMEOUT')) }, host.startupTimeoutMs)
      ;(this.#startup as { unref?(): void }).unref?.()
    }
  }

  /** Listening, and not failed or stopped. */
  get ready(): boolean { return this.#ready && !this.#dead }
  /** Spawned and still loading. */
  get starting(): boolean { return !this.#ready && !this.#dead }
  get dead(): boolean { return this.#dead }

  quickjsFor(module: WebAssembly.Module | undefined): { readonly quickjs?: WebAssembly.Module } {
    if (module === undefined || this.#sentQuickjs.has(module)) return {}
    this.#sentQuickjs.add(module)
    return { quickjs: module }
  }

  /** Post the session's SQLite module once (before a sandbox that needs it opens). */
  ensureSqlite(): void {
    const module = this.#host.sqliteWasm
    if (this.#sentSqlite === module) return
    this.#sentSqlite = module
    this.#send({ t: 'sqlite', module })
  }

  shareContinuation(moduleHash: string, module: WebAssembly.Module): void {
    if (!this.ready || this.loopback) return
    // A transport unable to clone modules can still run jobs from verified bytes.
    try { this.endpoint.postMessage({ t: 'wasm-continuation', moduleHash, module }) } catch { /* optional cache hint */ }
  }

  ensureMerkleMemory(rootHash: string | undefined): void {
    if (rootHash === undefined || !this.ready || this.loopback || this.#sentMerkleMemories.has(rootHash)) return
    const entry = this.#host.merkleMemories.get(rootHash)
    if (entry === undefined) return
    this.#sentMerkleMemories.add(rootHash)
    this.shareMerkleMemory(rootHash, entry.bytes, entry.leafPages)
  }

  shareMerkleMemory(rootHash: string, bytes: Uint8Array, leafPages?: readonly (readonly [string, number])[]): void {
    if (!this.ready || this.loopback) return
    try {
      this.endpoint.postMessage({ t: 'merkle-memory', rootHash, bytes, ...(leafPages !== undefined ? { leafPages } : {}) })
    } catch { /* optional cache hint */ }
  }

  /** What of its programs it may go on keeping (`{ t: 'keep' }`). */
  keep(what: { readonly idleMs?: number; readonly bytes?: number }): void {
    if (this.ready) this.endpoint.postMessage({ t: 'keep', ...what } satisfies ToWorker)
  }

  open(sid: number, options: QuickJsSandboxOptions): SandboxMirror {
    const known = this.opened.get(sid)
    if (known !== undefined) return known
    if (this.loopback) {
      this.#send({ t: 'open', sid, options: wireOptions(options), loopback: options })
    } else {
      if (options.sqliteDriver !== undefined) this.ensureSqlite()
      else {
        // The session's runtime already loaded SQLite: the worker gets that module with the open
        const loaded = options.builtins?.ready('chronolog:sqlite')?.wasmModule
        if (loaded !== undefined) { this.#host.useSqliteWasm(loaded); this.ensureSqlite() }
      }
      this.#send({ t: 'open', sid, options: wireOptions(options), ...this.quickjsFor(options.wasmModule) })
    }
    const mirror = emptyMirror()
    this.opened.set(sid, mirror)
    return mirror
  }

  /**
   * The sandbox closed (its kernel closed): its calls in flight reject now, so a busy worker never
   * keeps the process alive for a session that is gone. The worker finishes or drops them; their
   * late answers find no caller.
   */
  close(sid: number): void {
    this.abortCalls(sid, new Error('SANDBOX_DISPOSED'))
    if (!this.opened.delete(sid) || this.#dead) return
    this.#send({ t: 'close', sid })
  }

  /**
   * Reject one sandbox's calls in flight; a worker left with none no longer holds the process. A
   * worker thread still runs them: it stays busy (`draining`) until each reply arrives.
   */
  abortCalls(sid: number, reason: Error): void {
    let dropped = false
    for (const [id, pending] of this.#pending) {
      if (pending.sid !== sid || pending.aborted === true) continue
      dropped = true
      if (this.loopback) this.#pending.delete(id)
      else { pending.aborted = true; this.draining++ }
      pending.reject(reason)
    }
    if (dropped && this.#live() === 0) this.endpoint.setBusy?.(false)
  }

  /** Calls in flight with a caller waiting (aborted ones excluded). */
  #live(): number { return this.#pending.size - this.draining }

  /** The pending call `id` while its caller waits (an aborted call's reads are refused, as for a gone one). */
  #waiting(id: number): Pending | undefined {
    const pending = this.#pending.get(id)
    return pending?.aborted === true ? undefined : pending
  }

  /** Post now when the worker is listening, else queue until `ready` (see `#queued`). */
  #send(message: ToWorker, id?: number, transfer?: readonly ArrayBuffer[]): void {
    if (this.#ready) { this.endpoint.postMessage(message, transfer); return }
    this.#queued.push({ message, ...(id === undefined ? {} : { id }), ...(transfer === undefined ? {} : { transfer }) })
  }

  #flush(): void {
    const queued = this.#queued
    this.#queued = []
    for (const { message, id, transfer } of queued) {
      try { this.endpoint.postMessage(message, transfer) } catch (error) {
        if (id === undefined) continue
        const pending = this.#pending.get(id)
        this.#pending.delete(id)
        if (pending !== undefined) this.#unsent(pending.sid)
        if (pending?.aborted === true) { this.draining--; this.#host.workerDrained(this) }
        if (this.#live() === 0) this.endpoint.setBusy?.(false)
        pending?.reject(error instanceof Error ? error : new Error(String(error)))
      }
    }
  }

  /** A call of the sandbox `sid` could not be posted. Its mirror counts the topics that went with it as sent, so the sandbox starts anew. */
  #unsent(sid: number): void {
    if (this.loopback || !this.opened.delete(sid)) return
    try { this.#send({ t: 'close', sid }) } catch { /* the next `open` replaces it */ }
  }

  call(id: number, context: HostReadContext, cas: ContentAddressedStore | null, message: ToWorker, sid: number, options: { readonly transfer?: readonly ArrayBuffer[]; readonly topicsRead?: Pending['topicsRead'] } = {}): Promise<{ readonly reply: Done; readonly hostFailure: Pending['hostFailure'] }> {
    return new Promise((resolve, reject) => {
      if (this.#dead) { reject(new WorkersUnavailableError('stopped')); return }
      if (this.#live() === 0) this.endpoint.setBusy?.(true)
      this.#pending.set(id, { context, cas, sid, resolve, reject, ...(options.topicsRead === undefined ? {} : { topicsRead: options.topicsRead }) })
      try { this.#send(message, id, this.loopback ? undefined : options.transfer) } catch (error) {
        this.#pending.delete(id)
        this.#unsent(sid)
        if (this.#live() === 0) this.endpoint.setBusy?.(false)
        reject(error instanceof Error ? error : new Error(String(error)))
      }
    })
  }

  #receive(message: FromWorker): void {
    if (this.#dead) return
    if (message.t === 'ready') {
      this.#ready = true
      clearTimeout(this.#startup)
      // Seed once, before queued jobs. Subsequent insertions are pushed directly.
      for (const [hash, module] of this.#host.wasmContinuations) this.shareContinuation(hash, module)
      if (this.#host.keptIdleMs !== undefined) this.keep({ idleMs: this.#host.keptIdleMs })
      this.#flush()
      this.#host.workerReady(this)
      return
    }
    if (message.t === 'get') {
      const pending = this.#waiting(message.id)
      void (async () => {
        const cas = pending?.cas ?? null
        if (cas === null) return message.keys.map(() => null)
        const requests: { readonly hash: string; readonly partition: CasPartition }[] = []
        const indices: number[] = []
        for (let i = 0; i < message.keys.length; i++) {
          const parsed = parseCasStoreKey(message.keys[i]!)
          if (parsed !== null) { requests.push(parsed); indices.push(i) }
        }
        const values = new Array<Uint8Array | null>(message.keys.length).fill(null)
        if (requests.length === 0) return values
        try {
          const got = await cas.getStoredMany(requests)
          for (let i = 0; i < indices.length; i++) values[indices[i]!] = got[i] ?? null
          return values
        } catch {
          // Isolate per-key failures without dropping sibling reads.
          for (let i = 0; i < indices.length; i++) {
            const req = requests[i]!
            values[indices[i]!] = await cas.getRaw(req.hash, req.partition).catch(() => null)
          }
          return values
        }
      })().then(values => { if (!this.#dead) this.endpoint.postMessage({ t: 'cas', rid: message.rid, values } satisfies ToWorker) })
      return
    }
    if (message.t === 'read') {
      // A read that runs nested work leaves this worker waiting: it stops counting toward the cap
      const nesting = NESTING_READS.has(message.read.kind)
      if (nesting) { this.suspended++; this.#host.capacityChanged() }
      const pending = this.#waiting(message.id)
      pending?.topicsRead?.(message.read.kind === 'topicState' ? [...message.topics, message.read.payload.name] : message.topics)
      void serveHostRead(pending, message.read)
        .then(reply => {
          if (nesting) this.suspended--
          if (this.#dead) return
          // SQLite loaded through the session's runtime: its compiled module goes first (the
          // worker takes it before the answer), so no worker compiles its own
          if (message.read.kind === 'builtin' && message.read.payload.builtin === 'chronolog:sqlite' && 'value' in reply) {
            this.#host.useSqliteWasm(pending?.context.builtins?.ready('chronolog:sqlite')?.wasmModule)
            this.ensureSqlite()
          }
          this.endpoint.postMessage({ t: 'read', rid: message.rid, reply } satisfies ToWorker)
        })
      return
    }
    if (message.t === 'use') { this.#host.noteUse(message.sid, message.builtin, message.logId); return }
    if (message.t === 'wasm-continuation') {
      this.#host.useWasmContinuation(message.moduleHash, message.module, this.endpoint)
      return
    }
    if (message.t === 'kept') {
      this.kept = new Set(message.checkpoints)
      this.keptBytes = message.bytes
      this.#host.programsKept(this)
      return
    }
    const pending = this.#pending.get(message.id)
    if (pending === undefined) return
    this.#pending.delete(message.id)
    if (pending.aborted === true) {
      // An aborted call's late reply: its caller is gone
      this.draining--
      this.#host.workerDrained(this)
      return
    }
    if (this.#live() === 0) this.endpoint.setBusy?.(false)
    if (message.topics !== undefined) pending.topicsRead?.(message.topics)
    pending.resolve({ reply: message, hostFailure: pending.hostFailure })
  }

  #fail(error: Error): void {
    if (this.#dead) return
    const wasReady = this.#ready
    this.#stop(wasReady ? new Error(`REDUCER_WORKER_FAILED: ${error.message}`) : new WorkersUnavailableError(error.message))
    this.#host.workerFailed(this, wasReady, error.message)
  }

  armIdle(ms: number, onIdle: () => void): void {
    clearTimeout(this.#idle)
    this.#idle = setTimeout(onIdle, ms)
    ;(this.#idle as { unref?(): void }).unref?.()
  }

  disarmIdle(): void { clearTimeout(this.#idle) }

  #stop(reason: Error): void {
    this.#dead = true
    clearTimeout(this.#startup)
    clearTimeout(this.#idle)
    this.#queued = []
    this.opened.clear()
    this.#sentSqlite = undefined
    this.#sentQuickjs = new WeakSet()
    for (const pending of this.#pending.values()) pending.reject(reason)
    this.#pending.clear()
    this.draining = 0
    // Never kept alive by a call that was in flight, even if terminating takes a while.
    this.endpoint.setBusy?.(false)
    try { this.#terminated = Promise.resolve(this.endpoint.terminate()).then(() => undefined, () => undefined) } catch { /* already gone */ }
  }

  #terminated: Promise<void> = Promise.resolve()

  /** Stop the worker: its calls in flight reject with `reason`. Resolves once its thread ended. */
  terminate(reason: Error = new Error('REDUCER_HOST_CLOSED')): Promise<void> {
    if (!this.#dead) this.#stop(reason)
    return this.#terminated
  }
}

function wireOptions(options: QuickJsSandboxOptions): WireSandboxOptions {
  return {
    sqlite: options.sqliteDriver !== undefined,
    ...(options.builtins === undefined ? {} : { builtins: true }),
    ...(options.builtins?.provider('chronolog:sqlite') === undefined ? {} : { sessionSqlite: true }),
    ...(options.watchdogMs === undefined ? {} : { watchdogMs: options.watchdogMs }),
    ...(options.unmeteredWatchdogMs === undefined ? {} : { unmeteredWatchdogMs: options.unmeteredWatchdogMs }),
  }
}

/** A call's priority on a pooled host: its own, else `own` for a local call (a UI read) and `ingest` for any other. */
function invocationPriority(input: ReducerInvocationInput): ComputePriority {
  return input.priority ?? (input.local === true ? 'own' : 'ingest')
}

/**
 * Apply a worker's reply on the session thread: its CAS writes, observed reads and perf counters.
 * A reducer call's or job's counters merge unprefixed: they count the session's own work (its
 * folds and derivations), wherever it ran, so a counter reads the same in process and on a worker
 * (the parity tests compare them). A compute task's are kept apart (`pool.worker:`, `#taskOn`):
 * they count work the session also does itself (its signature checks), and would double it.
 */
function settle(cas: ContentAddressedStore, reply: Done, onCasRead?: (hash: string) => void): void {
  for (const put of reply.puts) cas.putSync(put.bytes, put.links, put.partition)
  if (onCasRead !== undefined) for (const hash of reply.reads) onCasRead(hash)
  for (const [name, n] of Object.entries(reply.perf)) perfCount(name, n)
}

/**
 * The in-process endpoint a worker host runs calls on when it has no worker (`reducer-worker.ts`,
 * `inProcessReducerEndpoint`). `reducer-host-local.ts` registers it as it loads, and the
 * materializer's index imports that module. Not imported here: passive entries that export this
 * module must not load QuickJS.
 */
let inProcessEndpoint: ((processWorkers?: ProcessWorkers) => ReducerWorkerEndpoint) | undefined
export function registerInProcessReducerEndpoint(create: (processWorkers?: ProcessWorkers) => ReducerWorkerEndpoint): void { inProcessEndpoint ??= create }

/** Compiles nobody waits on hold hundreds of megabytes each. */
const MAX_BACKGROUND_RUNS = 4

class WorkerSandbox implements ReducerSandbox {
  readonly #host: WorkerReducerHost
  readonly #sid: number
  readonly #options: QuickJsSandboxOptions
  #disposed = false
  #aborted = false

  constructor(host: WorkerReducerHost, sid: number, options: QuickJsSandboxOptions) {
    this.#host = host
    this.#sid = sid
    this.#options = options
  }

  get sqliteBuiltinId(): string | null { return this.#options.sqliteDriver?.builtinId ?? null }
  get disposed(): boolean { return this.#disposed }
  /** The options' heavy builtins, as a `QuickJsSandbox` reports them. */
  get builtins(): QuickJsSandboxOptions['builtins'] { return this.#options.builtins }
  get backgroundRuns(): number { return this.#host.parallel ? Math.min(MAX_BACKGROUND_RUNS, this.#host.cap >> 1) : 0 }

  async invoke(input: ReducerInvocationInput): Promise<ReducerInvocationResult> {
    let inProcess = false
    for (;;) {
      if (this.#disposed) throw new Error('SANDBOX_DISPOSED')
      if (this.#aborted) throw new Error('REDUCER_CALLS_ABORTED')
      const worker = await this.#host.acquire(invocationPriority(input), { inProcess, nested: input.nested === true, module: input.moduleSpecifier })
      try {
        if (this.#disposed) throw new Error('SANDBOX_DISPOSED')
        if (this.#aborted) throw new Error('REDUCER_CALLS_ABORTED')
        return await this.#invokeOn(worker, input)
      } catch (error) {
        if (error instanceof InProcessOnly) { inProcess = true; continue }
        // The worker ended, or none could start, while the call waited on one: it waits for another, or runs in process
        if (!(error instanceof WorkersUnavailableError) || worker.loopback) throw error
      } finally {
        this.#host.release(worker)
      }
    }
  }

  async #invokeOn(worker: PoolWorker, input: ReducerInvocationInput): Promise<ReducerInvocationResult> {
    const id = this.#host.nextId()
    const cid = this.#host.casId(input.cas)
    this.#host.countCall(worker)
    worker.modules.add(input.moduleSpecifier)
    // Encoding updates this sandbox's topic mirror on that worker, so it is posted in the same
    // synchronous step and mirror updates arrive in order. Execution views are structured-cloneable data.
    const mirror = worker.open(this.#sid, this.#options), source = topicSource(input.topics)
    const wire = encodeInvocation(input, mirror, this.#options.builtins)
    const message: ToWorker = worker.loopback
      ? { t: 'invoke', id, sid: this.#sid, cid, input: wire, loopback: { cas: input.cas, ...(input.domains === undefined ? {} : { domains: input.domains }), ...(input.whoMay === undefined ? {} : { whoMay: input.whoMay }) } }
      : { t: 'invoke', id, sid: this.#sid, cid, input: input.domains === undefined ? wire : { ...wire, domains: true } }
    const { reply, hostFailure } = await worker.call(id, { input, builtins: this.#options.builtins }, input.cas, message, this.#sid, {
      topicsRead: names => { want(mirror, names); for (const name of names) source?.note?.(name) },
    })
    if (reply.error?.kind === 'error' && reply.error.code === IN_PROCESS_ONLY) throw new InProcessOnly(reply.error.message)
    settle(input.cas, reply, input.onCasRead)
    this.#host.ran(this, input)
    return answer(reply, hostFailure) as ReducerInvocationResult
  }

  /** Start on `worker`, which this host took for it, a program this sandbox ran elsewhere. */
  async startOn(worker: PoolWorker, program: ProgramStart): Promise<void> {
    if (!this.#aborted) await this.#invokeOn(worker, programStart(program))
  }

  async runJob(job: DerivationJob, env: DerivationJobEnv): Promise<DerivationJobResult> {
    for (;;) {
      if (this.#disposed) throw new Error('SANDBOX_DISPOSED')
      if (this.#aborted) throw new Error('REDUCER_CALLS_ABORTED')
      // A derivation job is long work from its start: by default it waits behind everything else;
      // one a call waits on takes that call's priority and never queues (`DeriveScheduling`)
      if (env.background === true && !this.#host.parallel) throw new ComputeSkippedError(job.kind)
      const worker = await this.#host.acquire(env.priority ?? 'long', { nested: env.nested === true, checkpoint: resumesAt(job), job: job.kind })
      this.#host.markJob(worker, job.kind)
      let handedOff = false
      try {
        if (env.background === true && worker.loopback) throw new ComputeSkippedError(job.kind)
        if (this.#disposed) throw new Error('SANDBOX_DISPOSED')
        if (this.#aborted) throw new Error('REDUCER_CALLS_ABORTED')
        const result = await this.#runJobOn(worker, job, env)
        // Sent behind the answer and not waited for: keep the worker accounted until `after` finishes
        // so the pool never dispatches urgent calls onto a worker busy flushing emitted builds.
        if (result.after !== undefined) {
          const after = result.after
          handedOff = true
          void this.#runJobOn(worker, after, env).catch(() => undefined).finally(() => { this.#host.release(worker) })
        }
        return result
      } catch (error) {
        if (!(error instanceof WorkersUnavailableError) || worker.loopback) throw error
      } finally {
        if (!handedOff) this.#host.release(worker)
      }
    }
  }

  async #runJobOn(worker: PoolWorker, job: DerivationJob, env: DerivationJobEnv): Promise<DerivationJobResult> {
    const id = this.#host.nextId()
    const cid = this.#host.casId(env.cas)
    this.#host.countCall(worker)
    worker.open(this.#sid, this.#options)
    worker.ensureMerkleMemory(resumesAt(job))
    const context: HostReadContext = { job: env, builtins: this.#options.builtins }
    const hostReads = hostReadKinds(context)
    const message: ToWorker = worker.loopback
      ? { t: 'job', id, sid: this.#sid, cid, job, hostReads, loopback: { cas: env.cas } }
      : { t: 'job', id, sid: this.#sid, cid, job, hostReads, packs: env.cas.packsValues }
    const { reply, hostFailure } = await worker.call(id, context, env.cas, message, this.#sid)
    // What the run stored can be read here before its answer, and is stored while that is shown (`ContentAddressedStore.stored`).
    // The worker is ours and has just hashed it
    env.cas.adopt(reply.durable ?? [])
    settle(env.cas, reply)
    const result = answer(reply, hostFailure) as DerivationJobResult
    if (result.kept !== undefined && env.programBuilds?.keep !== undefined) {
      for (const { key, ref } of result.kept) await env.programBuilds.keep(key, ref)
    }
    return result
  }

  useWasmContinuation(moduleHash: string, module: WebAssembly.Module): void {
    this.#host.useWasmContinuation(moduleHash, module)
  }

  useMerkleMemory(rootHash: string, bytes: Uint8Array, leafPages?: readonly (readonly [string, number])[]): void {
    this.#host.useMerkleMemory(rootHash, bytes, leafPages)
  }

  abort(): void {
    this.#aborted = true
    this.#host.abortSandboxCalls(this.#sid, new Error('REDUCER_CALLS_ABORTED'))
  }

  dispose(): void {
    if (this.#disposed) return
    this.#disposed = true
    this.#host.closeSandbox(this.#sid)
  }
}

/** A call's value, or its error: the session callback's own error when that ended it (a derivation that could not run), as in process. */
function answer(reply: Done, hostFailure: Pending['hostFailure']): unknown {
  if (reply.error === undefined) return reply.value
  if (hostFailure !== undefined && hostFailure.error instanceof Error && sameWireError(hostFailure.wire, reply.error)) throw hostFailure.error
  throw fromWireError(reply.error)
}

function encodeInvocation(input: ReducerInvocationInput, mirror: SandboxMirror, runtime: QuickJsSandboxOptions['builtins']): WireInvocation {
  // Session callbacks never cross: the worker gets proxies for the host reads they answer
  const { cas: _cas, onCasRead: _onCasRead, derive: _derive, lawShown: _lawShown, priority: _priority, nested: _nested, domains: _domains, onDomainRead: _onDomainRead, topics, state, imports, builtins, topicBindings, whoMay, ...rest } = input
  const { topic, tx } = input, stateTopic = input.method === 'query' ? topic : undefined
  if (stateTopic !== undefined) want(mirror, [stateTopic])
  const sent = topicDelta(mirror, topics, topicBindings)
  const stateRef: WireInvocation['state'] = stateTopic !== undefined && state !== null && typeof state === 'object' && mirror.topics.get(stateTopic)?.value === state
    ? { topic: stateTopic } : { value: state }
  const out: { -readonly [K in keyof WireInvocation]: WireInvocation[K] } = {
    rest,
    hostReads: hostReadKinds({ input, builtins: runtime }),
    state: stateRef,
    topics: sent,
    authorWords: whoMay === undefined ? null : topic === undefined || tx === undefined ? [] : whoMay.words(tx.author, `topic:${topic}`),
    bound: topicBindings !== undefined,
    observeReads: input.onCasRead !== undefined,
  }
  if (mirror.imports !== imports) { mirror.imports = imports; out.imports = imports }
  if (mirror.builtins !== builtins) { mirror.builtins = builtins; out.builtins = builtins }
  return out
}

/** Counters of a worker host's pool (regression counters, never wall times). */
export interface ReducerPoolStats {
  /** Worker threads running now (the in-process endpoint excluded). */
  readonly workers: number
  /** Worker threads ever started. */
  readonly spawned: number
  /** Calls posted to a worker thread. */
  readonly workerCalls: number
  /** Calls run on the in-process endpoint (no worker yet, none possible, or degraded). */
  readonly inProcessCalls: number
  /** Calls that found every worker busy and waited for one to free up or start. */
  readonly waited: number
  /** Compute tasks run (on a worker or the in-process endpoint). */
  readonly computeTasks: number
  /**
   * Calls sent to the in-process endpoint because they must not queue: a call its parent waits on
   * (no free worker, none starting for it), or one past the nested-worker ceiling while a call waited on a nested run.
   */
  readonly nestedInProcess: number
  /** `own` and `ingest` calls sent to the in-process endpoint because every worker the cap allows ran long work, or (`own`) because a `long` call had aged to `ingest`. */
  readonly longInProcess: number
  /** Waiting calls sent to the in-process endpoint because no worker was left to serve them (the last one failed and none could start). */
  readonly strandedInProcess: number
  /** Calls handed a worker, by priority. */
  readonly byPriority: Readonly<Record<ComputePriority, number>>
}

interface Waiter {
  readonly priority: ComputePriority
  /** When it queued (`performance.now()`): its rank rises with its wait (`WorkerReducerHostOptions.agingMs`). */
  readonly since: number
  readonly resolve: (worker: PoolWorker) => void
  readonly reject: (error: Error) => void
}

/**
 * Reducer calls on a pool of worker threads (docs/KERNEL_WORKER.md). A call goes to a worker with
 * nothing in flight (the lowest started first, for warm caches); when every worker is busy, a
 * fresh one starts, so a long call (a derivation, a heavy reduce) never delays another, and a
 * call that waits on a host read never blocks a call it caused (the derivation it resolves runs on
 * another worker). Workers beyond one stop when idle. They hold caches only (sandboxes, modules,
 * CAS nodes faulted in from the session, topic mirrors), so a call computes exactly what it
 * computes in process, whichever worker ran it.
 */
const WORKER_REDUCER_HOST_OPTIONS = optionKeys<WorkerReducerHostOptions>()([
  'spawn', 'startupTimeoutMs', 'sqliteWasmModule', 'deferStart', 'idleMs', 'spareAfterMs', 'agingMs', 'maxWorkers', 'nestedWorkers', 'processWorkers', 'engine',
])

/** The programs a worker host remembers for its next worker: those of one page's view. */
const PROGRAMS_REMEMBERED = 8

export class WorkerReducerHost implements ReducerHost, ComputeRunner {
  readonly #options: WorkerReducerHostOptions
  /** Live worker threads, oldest first. */
  readonly #workers: PoolWorker[] = []
  #loopback: PoolWorker | null = null
  /** Calls waiting for a worker, by priority, first come first served within one. */
  readonly #waiters: Record<ComputePriority, Waiter[]> = { own: [], ingest: [], verify: [], long: [] }
  /** The last task of each compute chain (`ComputeRunOptions.chain`). */
  readonly #chains = new Map<string, Promise<unknown>>()
  /** Calls whose parent waits on them (`acquire`'s `nested`), each with a worker starting for it; served first. */
  readonly #nested: Waiter[] = []
  /** When queued `own` and `ingest` calls run in process if every counted worker then runs long work (`#armLongFallback`). */
  #longTimer: ReturnType<typeof setTimeout> | undefined
  readonly #cap: number
  readonly #ceiling: number
  readonly #casIds = new WeakMap<ContentAddressedStore, { readonly id: number; readonly store: object }>()
  readonly #sandboxes = new Set<number>()
  /** Each sandbox's builtin runtime (`QuickJsSandboxOptions.builtins`), by sandbox id. */
  readonly #runtimes = new Map<number, NonNullable<QuickJsSandboxOptions['builtins']>>()
  #spare: ReturnType<typeof setTimeout> | undefined
  #nextCas = 0
  #nextSid = 0
  #nextId = 0
  #sqliteWasm: WebAssembly.Module | null
  readonly #wasmContinuations = new Map<string, WebAssembly.Module>()
  readonly #merkleMemories = new Map<string, { readonly bytes: Uint8Array; readonly leafPages?: readonly (readonly [string, number])[] }>()
  #merkleMemoryBytes = 0
  /** The programs this host's calls ran last (`ran`). */
  readonly #ran = new Map<string, { readonly sandbox: WorkerSandbox; readonly program: ProgramStart }>()
  #closed = false
  #degraded = false
  #everReady = false
  /** Workers that failed to start since one last became ready: another start is not counted on (`#mayStart`). */
  #startFailures = 0
  #started: boolean
  #stats = { spawned: 0, workerCalls: 0, inProcessCalls: 0, waited: 0, computeTasks: 0, nestedInProcess: 0, longInProcess: 0, strandedInProcess: 0 }
  #byPriority: Record<ComputePriority, number> = { own: 0, ingest: 0, verify: 0, long: 0 }

  constructor(options: WorkerReducerHostOptions) {
    assertKnownOptions(options, WORKER_REDUCER_HOST_OPTIONS, 'WorkerReducerHost')
    this.#options = options
    this.#started = options.deferStart !== true
    this.#sqliteWasm = options.sqliteWasmModule ?? null
    this.#cap = options.spawn === undefined ? 0 : Math.max(1, Math.floor(options.maxWorkers ?? computePoolCap()))
    this.#ceiling = this.#cap + Math.max(0, Math.floor(options.nestedWorkers ?? NESTED_WORKERS))
    this.#document?.addEventListener('visibilitychange', this.#visibilityChanged)
  }

  /** The most workers not waiting on a nested run (0: no workers, every call in process). */
  get cap(): number { return this.#cap }
  /** The most workers at all: the cap plus those nested runs may hold. */
  get ceiling(): number { return this.#ceiling }
  /** True once a worker thread listens (`ComputeRunner`). */
  get parallel(): boolean { return this.workersReady }
  /** Workers listening with nothing to run now (`ComputeRunner`). */
  get idle(): number { return this.#degraded ? 0 : this.#workers.filter(w => w.ready && !w.busy).length }

  get sqliteWasm(): WebAssembly.Module | null { return this.#sqliteWasm }
  get wasmContinuations(): ReadonlyMap<string, WebAssembly.Module> { return this.#wasmContinuations }
  get merkleMemories(): ReadonlyMap<string, { readonly bytes: Uint8Array; readonly leafPages?: readonly (readonly [string, number])[] }> { return this.#merkleMemories }
  get startupTimeoutMs(): number { return this.#options.startupTimeoutMs ?? 20_000 }

  /** True once workers proved unable to start here: every call runs in process. */
  get degraded(): boolean { return this.#degraded }

  /** Whether workers may start (always, unless `deferStart` and `start()` was not called yet). */
  get started(): boolean { return this.#started }
  get closed(): boolean { return this.#closed }

  /** True once a worker thread listens (calls before that run in process). */
  get workersReady(): boolean { return !this.#degraded && this.#workers.some(w => w.ready) }

  poolStats(): ReducerPoolStats {
    return { workers: this.#workers.length, ...this.#stats, byPriority: { ...this.#byPriority } }
  }

  nextId(): number { return ++this.#nextId }

  /**
   * The id a worker keeps `cas`'s content under. A new one once `cas` deleted content or gave up a
   * batch: a worker takes what it holds to be in the session's store, and would not send it again.
   */
  casId(cas: ContentAddressedStore): number {
    let known = this.#casIds.get(cas)
    if (known === undefined || known.store !== cas.readCacheIdentity) {
      known = { id: ++this.#nextCas, store: cas.readCacheIdentity }
      this.#casIds.set(cas, known)
    }
    return known.id
  }

  countCall(worker: PoolWorker): void {
    if (worker.loopback) this.#stats.inProcessCalls++
    else this.#stats.workerCalls++
  }

  /** Allow workers (with `deferStart`, nothing starts before this). */
  start(): void {
    if (this.#degraded || this.#closed) return
    this.#started = true
  }

  /** `start()`, and the first worker now if a sandbox exists, whatever it will be asked. */
  prestart(): void {
    this.start()
    if (this.#started && this.#sandboxes.size > 0 && this.#workers.length === 0) this.#spawnWorker()
  }

  degrade(cause: string): void {
    if (this.#degraded) return
    this.#degraded = true
    clearTimeout(this.#spare)
    clearTimeout(this.#longTimer)
    // Calls in flight on a worker run again in process; calls waiting for one go there at once
    for (const worker of this.#workers.splice(0)) void worker.terminate(new WorkersUnavailableError(cause))
    for (const waiter of this.#takeWaiters()) waiter.resolve(this.#take(this.#loopbackWorker(), waiter.priority))
  }

  #takeWaiters(): Waiter[] {
    const all: Waiter[] = this.#nested.splice(0)
    for (const p of COMPUTE_PRIORITIES) all.push(...this.#waiters[p].splice(0))
    return all
  }

  #waiting(): number {
    let n = this.#nested.length
    for (const p of COMPUTE_PRIORITIES) n += this.#waiters[p].length
    return n
  }

  /**
   * A queued call's rank now (0 `own` … 3 `long`): its priority's, raised one level per half of
   * `agingMs` it has waited, never above `ingest`'s. Aging bounds the wait of backlog and long work
   * under a steady stream of urgent work.
   */
  #rank(waiter: Waiter, now: number): number {
    const rank = COMPUTE_PRIORITIES.indexOf(waiter.priority)
    if (rank <= 1) return rank
    const step = Math.max(1, (this.#options.agingMs ?? LONG_AGING_MS) / 2)
    return Math.max(1, rank - Math.floor((now - waiter.since) / step))
  }

  /** A `long` call has queued long enough to rank with `ingest`. */
  #longAged(): boolean {
    const oldest = this.#waiters.long[0]
    return oldest !== undefined && this.#rank(oldest, performance.now()) <= 1
  }

  /**
   * The waiting call `worker` serves: one its parent waits on; else, with a cap of 2 or more, the
   * oldest `long` call when no other worker runs long work (urgent work never takes the last worker
   * long work needs: it has the rest, and `own` the in-process endpoint); else the highest rank
   * (`#rank`, with aging), the oldest among equals.
   */
  #nextWaiter(worker?: PoolWorker): Waiter | undefined {
    const nested = this.#nested.shift()
    if (nested !== undefined) return nested
    if (this.#cap >= 2 && this.#waiters.long.length > 0 &&
        !this.#workers.some(w => w !== worker && !w.dead && w.busy && (w.job || w.longWork))) {
      return this.#waiters.long.shift()
    }
    const now = performance.now()
    let best: ComputePriority | undefined
    let bestRank = Infinity
    let bestSince = Infinity
    for (const p of COMPUTE_PRIORITIES) {
      const head = this.#waiters[p][0]
      if (head === undefined) continue
      const rank = this.#rank(head, now)
      if (rank < bestRank || (rank === bestRank && head.since < bestSince)) { best = p; bestRank = rank; bestSince = head.since }
    }
    return best === undefined ? undefined : this.#waiters[best].shift()
  }

  /** Workers that count toward the cap: alive and not waiting on a nested run. */
  #active(): number {
    let n = 0
    for (const w of this.#workers) if (!w.dead && w.suspended === 0) n++
    return n
  }

  /** One more worker may start and is expected to listen: none failed to start since one last did. */
  #mayStart(): boolean {
    return this.#canSpawn() && this.#startFailures === 0
  }

  /** One more worker may start: below the cap of active workers and below the ceiling of all. */
  #canSpawn(): boolean {
    return this.#workers.length < this.#ceiling && this.#active() < this.#cap
  }

  /**
   * A worker's call started or stopped waiting on a nested run, or a worker failed: start workers
   * for waiting calls the cap now allows; calls no worker is left to serve run in process.
   */
  capacityChanged(): void {
    if (this.#closed || this.#degraded || !this.#started) return
    while (this.#waiting() > this.#workers.filter(w => w.starting).length && this.#canSpawn()) {
      const before = this.#workers.length
      this.#spawnWorker()
      if (this.#workers.length === before) break
    }
    this.#rescueWaiters()
  }

  /**
   * Waiting calls no worker will serve run in process: a nested call whose worker failed to start
   * (it never waits for another), and every call once no worker is left (the last one failed and
   * none could start). A live busy worker still serves the queue when it frees up.
   */
  #rescueWaiters(): void {
    if (this.#closed || this.#degraded) return
    // What made calls wait may have changed (a starting worker failed, a call became a job): own
    // and ingest work never stays queued behind long work (`#longFallback`)
    this.#longFallback()
    const starting = this.#workers.filter(w => w.starting).length
    while (this.#nested.length > starting) {
      const waiter = this.#nested.pop()!
      this.#stats.nestedInProcess++
      waiter.resolve(this.#take(this.#loopbackWorker(), waiter.priority))
    }
    if (this.#waiting() === 0 || this.#workers.length > 0) return
    for (const waiter of this.#takeWaiters()) {
      this.#stats.strandedInProcess++
      waiter.resolve(this.#take(this.#loopbackWorker(), waiter.priority))
    }
  }

  #spawnWorker(): void {
    const spawn = this.#options.spawn
    if (spawn === undefined || this.#closed || this.#degraded) return
    let endpoint: ReducerWorkerEndpoint
    try {
      endpoint = spawn(this.#stats.spawned)
    } catch (error) {
      // This environment cannot start one (no nested workers): run in process, unless workers already ran here
      if (!this.#everReady) this.degrade(error instanceof Error ? error.message : String(error))
      else this.#startFailures++
      return
    }
    this.#stats.spawned++
    this.#workers.push(new PoolWorker(this, endpoint, false))
  }

  #loopbackWorker(): PoolWorker {
    if (this.#loopback !== null) return this.#loopback
    if (inProcessEndpoint === undefined) throw new Error('REDUCER_HOST_LOCAL_UNLOADED: load @chronolog/materializer before calling a reducer host')
    return this.#loopback = new PoolWorker(this, inProcessEndpoint(this.#options.processWorkers), true)
  }

  #take(worker: PoolWorker, priority?: ComputePriority): PoolWorker {
    worker.inFlight++
    worker.busySince = performance.now()
    if (priority === 'long') worker.longWork = true
    worker.disarmIdle()
    if (priority !== undefined) this.#byPriority[priority]++
    return worker
  }

  /** Every worker the cap counts is running long work (a job, or a call longer than `spareAfterMs`). */
  #allLong(): boolean {
    const spare = this.#options.spareAfterMs ?? 100
    const now = performance.now()
    let counted = 0
    for (const w of this.#workers) {
      if (w.dead || w.suspended > 0) continue
      counted++
      if (w.starting || !w.busy || !(w.job || now - w.busySince >= spare)) return false
    }
    return counted > 0
  }

  /**
   * A queued `own` or `ingest` call must not wait behind long work once it is long: at the moment
   * the last counted busy worker turns long (its call's start plus `spareAfterMs`), queued `own`
   * and `ingest` calls run in process if every counted worker then runs long work and no worker
   * may start (as `acquire` decides for a call arriving then).
   */
  #armLongFallback(): void {
    if (this.#longTimer !== undefined) return
    const spare = this.#options.spareAfterMs ?? 100
    let at = -Infinity
    for (const w of this.#workers) {
      if (w.dead || w.suspended > 0 || w.starting || !w.busy || w.job) continue
      at = Math.max(at, w.busySince + spare)
    }
    // None turns long later: a starting or free worker serves the queue, or every one is long already
    if (at === -Infinity) return
    this.#longTimer = setTimeout(() => {
      this.#longTimer = undefined
      this.#longFallback()
    }, Math.max(0, at - performance.now()))
    ;(this.#longTimer as { unref?(): void }).unref?.()
  }

  #longFallback(): void {
    if (this.#closed || this.#degraded || this.#waiters.own.length + this.#waiters.ingest.length === 0) return
    if (this.#mayStart() || !this.#allLong()) { this.#armLongFallback(); return }
    for (const priority of ['own', 'ingest'] as const) {
      for (const waiter of this.#waiters[priority].splice(0)) {
        this.#stats.longInProcess++
        waiter.resolve(this.#take(this.#loopbackWorker(), priority))
      }
    }
  }

  /**
   * A worker with nothing to run, chosen by what it already holds: elsewhere the same call starts
   * cold (for a job that runs a program, hundreds of milliseconds and tens of megabytes read again).
   * A job takes the one that keeps the program standing at `checkpoint`, else the one that last ran
   * a job of its kind. Another call leaves the workers that ran jobs free while another is, and
   * takes one that has run its module.
   */
  #free(want: CallNeeds = {}): PoolWorker | undefined {
    const score = (w: PoolWorker): number => want.job !== undefined
      ? want.checkpoint !== undefined && w.kept.has(want.checkpoint) ? Infinity : w.jobs.get(want.job) ?? 0
      : (w.jobs.size === 0 ? 2 : 0) + (want.module !== undefined && w.modules.has(want.module) ? 1 : 0)
    let best: PoolWorker | undefined
    for (const worker of this.#workers) if (worker.ready && !worker.busy && (best === undefined || score(worker) > score(best))) best = worker
    return best
  }

  /**
   * What `worker` keeps changed. Each worker bounds its own; together they hold no more than the device should
   * (`keptProgramBytes`): beyond that the ones that ran least recently let go first.
   */
  programsKept(worker: PoolWorker): void {
    let over = this.#workers.reduce((sum, w) => sum + w.keptBytes, 0) - keptProgramBytes()
    for (const other of [...this.#workers].sort((a, b) => a.busySince - b.busySince)) {
      if (over <= 0) return
      if (other === worker || other.keptBytes === 0) continue
      const bytes = Math.max(0, other.keptBytes - over)
      over -= other.keptBytes - bytes
      other.keep({ bytes })
    }
  }

  /** How long workers keep a program after its last step, once the page was hidden or shown again. */
  keptIdleMs: number | undefined
  readonly #document = typeof globalThis.document?.addEventListener === 'function' ? globalThis.document : null
  readonly #visibilityChanged = (): void => {
    // A phone's browser ends a page behind another app first if it holds much memory
    const hidden = this.#document?.visibilityState === 'hidden'
    this.keptIdleMs = !hidden ? KEPT_IDLE_MS : detectEnvironment().mobile === true ? 0 : KEPT_IDLE_HIDDEN_MS
    for (const worker of [...this.#workers, ...this.#loopback === null ? [] : [this.#loopback]]) worker.keep({ idleMs: this.keptIdleMs })
  }

  /**
   * The endpoint for one call: a free worker; the in-process endpoint while no worker listens (a
   * worker loading its module graph never delays a session's first materialization) or none can. Only
   * a derivation job (`job`) waits for the worker that is starting: it may run for seconds, and here
   * it would hold up everything else, the sending of the entry it belongs to first of all. Else
   * the first worker to free up, most urgent call first, while one more starts for each
   * call waiting as far as the cap allows. A `nested` call (its parent is suspended on it) never
   * queues behind other work: it takes a free worker, a worker started for it, or the in-process
   * endpoint. Two more cases run in process instead of queuing: a call past the nested-worker
   * ceiling while some call waits on a nested run (it may be that run), and an `own` or `ingest`
   * call when every worker the cap allows runs long work, arriving then or once it does
   * (`#armLongFallback`). An `opportunistic` task takes a free worker or is skipped. Where a call
   * runs never changes its result.
   */
  async acquire(priority: ComputePriority = 'ingest', options: CallNeeds & { readonly inProcess?: boolean; readonly nested?: boolean; readonly opportunistic?: string } = {}): Promise<PoolWorker> {
    if (this.#closed) throw new Error('REDUCER_HOST_CLOSED')
    // `inProcess`: the in-process endpoint (a call that must run on this thread)
    if (options.inProcess === true || this.#options.spawn === undefined || this.#degraded || !this.#started) return this.#take(this.#loopbackWorker(), priority)
    const free = this.#free(options)
    if (free !== undefined) {
      this.#take(free, priority)
      this.#armSpare()
      return free
    }
    // `opportunistic` (the task's kind): a free worker or nothing (`ComputeRunOptions.opportunistic`)
    if (options.opportunistic !== undefined) throw new ComputeSkippedError(options.opportunistic)
    if (!this.#workers.some(w => w.ready)) {
      // With `deferStart` only a job is worth the first worker: what a page's load asks runs here
      if (!this.#workers.some(w => w.starting) && (options.job !== undefined || this.#options.deferStart !== true)) this.#spawnWorker()
      if (options.job === undefined || this.#degraded || !this.#workers.some(w => w.starting)) return this.#take(this.#loopbackWorker(), priority)
    }
    if (options.nested === true) return this.#nestedCall(priority)
    const starting = this.#workers.filter(w => w.starting).length
    if (starting <= this.#waiting() && this.#canSpawn()) this.#spawnWorker()
    if (this.#degraded) return this.#take(this.#loopbackWorker(), priority)
    // Past the ceiling, with no starting worker left for this call, while some call waits on a nested run
    const spareStarting = this.#workers.filter(w => w.starting).length > this.#waiting()
    if (!spareStarting && !this.#canSpawn() && this.#workers.length >= this.#ceiling && this.#workers.some(w => w.suspended > 0)) {
      this.#stats.nestedInProcess++
      return this.#take(this.#loopbackWorker(), priority)
    }
    if ((priority === 'own' || priority === 'ingest') && !this.#mayStart() && this.#allLong()) {
      this.#stats.longInProcess++
      return this.#take(this.#loopbackWorker(), priority)
    }
    // A `long` call that has waited `agingMs` goes before newer urgent work; `own` runs in process instead of queuing ahead of it
    if (priority === 'own' && this.#longAged()) {
      this.#stats.longInProcess++
      return this.#take(this.#loopbackWorker(), priority)
    }
    this.#stats.waited++
    const queued = new Promise<PoolWorker>((resolve, reject) => { this.#waiters[priority].push({ priority, since: performance.now(), resolve, reject }) })
    if (priority === 'own' || priority === 'ingest') this.#armLongFallback()
    return queued
  }

  /** A call its parent waits on: a worker that starts for it (served before any queued call) if one may start, else the in-process endpoint. */
  #nestedCall(priority: ComputePriority): Promise<PoolWorker> | PoolWorker {
    const starting = (): number => this.#workers.filter(w => w.starting).length
    if (starting() <= this.#nested.length && this.#canSpawn()) this.#spawnWorker()
    if (!this.#degraded && starting() > this.#nested.length) {
      this.#stats.waited++
      return new Promise((resolve, reject) => { this.#nested.push({ priority, since: performance.now(), resolve, reject }) })
    }
    this.#stats.nestedInProcess++
    return this.#take(this.#loopbackWorker(), priority)
  }

  /** A call on `worker` finished. */
  release(worker: PoolWorker): void {
    worker.inFlight--
    if (!worker.busy) { worker.job = false; worker.longWork = false }
    if (worker.loopback || worker.dead || worker.busy) return
    this.#handOff(worker)
  }

  /** `worker` runs a derivation job: long work from its start, so queued own and ingest work may now run in process (`#longFallback`). */
  markJob(worker: PoolWorker, kind: string): void {
    worker.job = true
    worker.jobs.set(kind, performance.now())
    if (!worker.loopback) this.#longFallback()
  }

  /** The reply to an aborted call arrived: a worker with nothing else to run is free. */
  workerDrained(worker: PoolWorker): void {
    if (worker.busy) return
    worker.job = false
    worker.longWork = false
    if (worker.loopback || worker.dead || !worker.ready) return
    this.#handOff(worker)
  }

  /** `worker` is free and listening: give it to the next waiting call, or let it idle. */
  #handOff(worker: PoolWorker): void {
    const waiter = this.#nextWaiter(worker)
    if (waiter !== undefined) {
      waiter.resolve(this.#take(worker, waiter.priority))
      this.#armSpare()
      return
    }
    // A worker is free: the busy spell a pending spare timed ended
    clearTimeout(this.#spare)
    this.#spare = undefined
    worker.armIdle(this.#options.idleMs ?? 30_000, () => { this.#reap(worker) })
  }

  /** Stop an idle worker while another is free too (the first one always stays). */
  #reap(worker: PoolWorker): void {
    if (worker.busy || worker.dead || worker === this.#workers[0]) return
    // One that keeps a program stays until it has let go of it
    if (worker.keptBytes > 0 || this.#workers.filter(w => w.ready && !w.busy).length < 2) {
      worker.armIdle(this.#options.idleMs ?? 30_000, () => { this.#reap(worker) })
      return
    }
    this.#workers.splice(this.#workers.indexOf(worker), 1)
    void worker.terminate()
  }

  /** Once every worker has been busy for `spareAfterMs` (no worker freed meanwhile), start one more. */
  #armSpare(): void {
    if (this.#spare !== undefined || this.#free() !== undefined || this.#workers.some(w => w.starting)) return
    this.#spare = setTimeout(() => {
      this.#spare = undefined
      if (this.#closed || this.#degraded || this.#free() !== undefined || this.#workers.some(w => w.starting) || !this.#canSpawn()) return
      this.#spawnWorker()
    }, this.#options.spareAfterMs ?? 100)
    ;(this.#spare as { unref?(): void }).unref?.()
  }

  workerReady(worker: PoolWorker): void {
    if (worker.loopback) return
    this.#everReady = true
    this.#startFailures = 0
    if (!worker.busy) this.#handOff(worker)
    void this.#startPrograms(worker)
  }

  /** Remember the program a call ran, for workers still to come. */
  ran(sandbox: WorkerSandbox, input: ReducerInvocationInput): void {
    if (this.#options.spawn === undefined) return
    const key = JSON.stringify([input.moduleSpecifier, input.exportName, input.casPartition, input.maxMemoryBytes, input.interpreter ?? null])
    // Newest last; the same name under another import map is another version, which took its place
    this.#ran.delete(key)
    this.#ran.set(key, { sandbox, program: programOf(input) })
    for (const oldest of this.#ran.keys()) {
      if (this.#ran.size <= PROGRAMS_REMEMBERED) break
      this.#ran.delete(oldest)
    }
  }

  /**
   * A worker that just started has compiled nothing: a page whose programs ran on its own thread
   * while the worker loaded would wait for them again at its first click. Start those that ran
   * last, newest first, as long as nothing else wants the worker.
   */
  async #startPrograms(worker: PoolWorker): Promise<void> {
    for (const { sandbox, program } of [...this.#ran.values()].reverse()) {
      if (this.#closed || worker.dead || worker.busy || this.#waiting() > 0) return
      if (sandbox.disposed) continue
      this.#take(worker)
      try { await sandbox.startOn(worker, program) } catch { /* its next call says why */ } finally { this.release(worker) }
    }
  }

  workerFailed(worker: PoolWorker, wasReady: boolean, cause: string): void {
    if (worker.loopback) return
    const at = this.#workers.indexOf(worker)
    if (at >= 0) this.#workers.splice(at, 1)
    // A worker that never started while none ever did: this environment cannot run them (no
    // nested workers, a script the worker could not load). Every call from now on runs in process.
    if (!wasReady && !this.#everReady) { this.degrade(cause); return }
    if (!wasReady) this.#startFailures++
    // A worker that ran calls is replaced for the calls waiting, as the cap allows (one that failed
    // to start is not: a spawn that keeps failing would loop); calls no worker is left to serve run in process
    if (wasReady) this.capacityChanged()
    else this.#rescueWaiters()
  }

  sandbox(given: QuickJsSandboxOptions): ReducerSandbox {
    const options: QuickJsSandboxOptions = { ...this.#options.engine, ...given }
    const sid = ++this.#nextSid
    this.#sandboxes.add(sid)
    if (options.builtins !== undefined) this.#runtimes.set(sid, options.builtins)
    if (this.#options.deferStart !== true && this.#workers.length === 0) this.#spawnWorker()
    return new WorkerSandbox(this, sid, options)
  }

  /** A worker's sandbox used a builtin: the session's runtime records it (its prefetch hints read it). */
  noteUse(sid: number, builtin: 'chronolog:sqlite', logId: string | null): void {
    this.#runtimes.get(sid)?.noteUse(builtin, logId)
  }

  abortSandboxCalls(sid: number, reason: Error): void {
    for (const worker of this.#workers) worker.abortCalls(sid, reason)
    this.#loopback?.abortCalls(sid, reason)
  }

  closeSandbox(sid: number): void {
    this.#sandboxes.delete(sid)
    this.#runtimes.delete(sid)
    for (const worker of this.#workers) worker.close(sid)
    this.#loopback?.close(sid)
  }

  // ---- compute tasks (`@chronolog/kernel` compute-pool.ts) on the same workers ----

  /**
   * Run one compute task on the pool (default priority `verify`). It opens no sandbox and has no
   * CAS or host reads, so a worker that only ran tasks never loads QuickJS or SQLite. Tasks of one
   * `chain` run one after another in submission order.
   */
  async runTask<O = unknown>(kind: string, input: unknown, options: ComputeRunOptions = {}): Promise<O> {
    const run = (): Promise<O> => this.#runTaskNow<O>(kind, input, options)
    const chain = options.chain
    if (chain === undefined) return run()
    const before = this.#chains.get(chain) ?? Promise.resolve()
    const mine = before.then(run, run)
    const settled = mine.then(() => undefined, () => undefined)
    this.#chains.set(chain, settled)
    void settled.then(() => { if (this.#chains.get(chain) === settled) this.#chains.delete(chain) })
    return mine
  }

  async #runTaskNow<O>(kind: string, input: unknown, options: ComputeRunOptions): Promise<O> {
    const priority = options.priority ?? 'verify'
    for (;;) {
      const worker = await this.acquire(priority, { ...(options.opportunistic === true ? { opportunistic: kind } : {}) })
      try {
        return await this.#taskOn<O>(worker, kind, input, options)
      } catch (error) {
        if (!(error instanceof WorkersUnavailableError) || worker.loopback) throw error
      } finally {
        this.release(worker)
      }
    }
  }

  async #taskOn<O>(worker: PoolWorker, kind: string, input: unknown, options: ComputeRunOptions): Promise<O> {
    const id = this.nextId()
    this.countCall(worker)
    this.#stats.computeTasks++
    const message: ToWorker = { t: 'compute', id, kind, input }
    const { reply } = await worker.call(id, {}, null, message, 0, options.transfer === undefined ? {} : { transfer: options.transfer })
    // A worker's counters are its own thread's: kept apart from the session thread's
    for (const [name, n] of Object.entries(reply.perf)) perfCount(`pool.worker:${name}`, n)
    if (reply.error !== undefined) throw fromWireError(reply.error)
    return reply.value as O
  }

  /** A task over `items` in parts across workers (two per worker; one in process); results in input order. */
  async runBatch<I, O>(kind: string, items: readonly I[], options: ComputeBatchOptions = {}): Promise<O[]> {
    if (items.length === 0) return []
    const size = Math.max(1, options.partSize ?? (this.#cap === 0 ? items.length : Math.ceil(items.length / (this.#cap * 2))))
    const parts: Promise<readonly O[]>[] = []
    for (let i = 0; i < items.length; i += size) {
      const part = items.slice(i, i + size)
      const run: ComputeRunOptions = options.priority === undefined ? {} : { priority: options.priority }
      parts.push(this.runTask<readonly O[]>(kind, part, run).then(out => {
        assertBatchShape(kind, out, part.length)
        return out
      }))
    }
    return (await Promise.all(parts)).flat()
  }

  useSqliteWasm(module: WebAssembly.Module | undefined): void {
    if (module !== undefined && this.#options.sqliteWasmModule === undefined) this.#sqliteWasm = module
  }

  useWasmContinuation(moduleHash: string, module: WebAssembly.Module, source?: ReducerWorkerEndpoint): void {
    if (this.#closed || this.#wasmContinuations.has(moduleHash)) return
    this.#wasmContinuations.set(moduleHash, module)
    if (this.#wasmContinuations.size > 8) this.#wasmContinuations.delete(this.#wasmContinuations.keys().next().value!)
    for (const worker of this.#workers) {
      if (worker.endpoint !== source) worker.shareContinuation(moduleHash, module)
    }
  }

  useMerkleMemory(rootHash: string, bytes: Uint8Array, leafPages?: readonly (readonly [string, number])[]): void {
    if (this.#closed || this.#merkleMemories.has(rootHash) || bytes.byteLength === 0 || bytes.byteLength > 128 * 1024 * 1024) return
    this.#merkleMemories.set(rootHash, { bytes, ...(leafPages !== undefined ? { leafPages } : {}) })
    this.#merkleMemoryBytes += bytes.byteLength
    while (this.#merkleMemories.size > 2 || this.#merkleMemoryBytes > 128 * 1024 * 1024) {
      const oldest = this.#merkleMemories.entries().next().value
      if (oldest === undefined) break
      this.#merkleMemories.delete(oldest[0])
      this.#merkleMemoryBytes -= oldest[1].bytes.byteLength
    }
  }

  async close(): Promise<void> {
    if (this.#closed) return
    this.#closed = true
    this.#document?.removeEventListener('visibilitychange', this.#visibilityChanged)
    this.#wasmContinuations.clear()
    this.#merkleMemories.clear()
    this.#merkleMemoryBytes = 0
    clearTimeout(this.#spare)
    clearTimeout(this.#longTimer)
    const reason = new Error('REDUCER_HOST_CLOSED')
    for (const waiter of this.#takeWaiters()) waiter.reject(reason)
    this.#chains.clear()
    const endpoints = [...this.#workers.splice(0), ...(this.#loopback === null ? [] : [this.#loopback])]
    this.#loopback = null
    await Promise.all(endpoints.map(worker => worker.terminate(reason)))
  }
}

export function createWorkerReducerHost(options: WorkerReducerHostOptions = {}): WorkerReducerHost {
  return new WorkerReducerHost(options)
}

/** A batch task's answer must be one result per item (a task answering anything else is refused). */
function assertBatchShape(kind: string, out: unknown, expected: number): void {
  if (!Array.isArray(out) || out.length !== expected) throw new Error(`COMPUTE_BATCH_SHAPE: ${kind} returned ${Array.isArray(out) ? out.length : typeof out} for ${expected}`)
}
