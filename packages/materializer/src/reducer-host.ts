/**
 * Where reducer invocations run (docs/KERNEL_WORKER.md). A `TopicKernel` asks its `ReducerHost`
 * for one `ReducerSandbox`; the kernel itself (order, outcomes, commit) stays on the session thread.
 *
 * - In process (`inProcessReducerHost`, the default): a `QuickJsSandbox` per kernel, as before.
 * - Worker (`createWorkerReducerHost`): the same sandbox code on dedicated threads, one per lane
 *   (`consensus` and `local` queries), reached by plain structured-clone messages, so a long
 *   reducer call never stalls the thread that runs sync, network, storage and signing.
 */
import { CasMissingNodeError } from '@chronolog/records'
import { perfCount } from '@chronolog/canonical'
import type { ComputationResult, JsonValue, RuntimeManifest } from '@chronolog/protocol'
import type { CasPartition, ContentAddressedStore } from '@chronolog/records'
import {
  LiveExecutionPartition,
  type ExecutionStateView,
  type PortableExecutionPartition,
} from './execution-state.js'
import type { QuickJsSandboxOptions, ReducerInvocationInput, ReducerInvocationResult } from './quickjs-sandbox.js'
import { MissingContentTreeError, MissingDependencyError, OperationalTimeoutError, UnsupportedReducerRuntimeError } from './sandbox-errors.js'
import type { ReplayStepProof, ReplayStepVerdict } from './replay-steps.js'
import { ReducerStuckError } from './wasm-sandbox.js'

/** One kernel's reducer sandbox (`QuickJsSandbox` in process, or its proxy on a reducer worker). */
export interface ReducerSandbox {
  readonly sqliteBuiltinId: string | null
  readonly disposed: boolean
  invoke(input: ReducerInvocationInput): Promise<ReducerInvocationResult>
  /**
   * Its kernel is closing: reject the calls in flight on a reducer worker and every later call, so
   * a close never waits for a long call (or keeps the process alive for one). In process, a call
   * cannot be interrupted, so a sandbox without workers need not implement it.
   */
  abort?(): void
  dispose(): void
}

/** `verifyReplayStep` inputs (the `$builders` `prove` verdict), engine options without a host. */
export interface ReducerHostVerifyOptions {
  readonly cas: ContentAddressedStore
  readonly proof: ReplayStepProof
  readonly derivation: ComputationResult
  readonly fuelBudget: number
  readonly sandboxOptions: QuickJsSandboxOptions
}

export interface ReducerHost {
  /** A sandbox for one kernel. Engine options only; `sqliteDriver` decides whether SQLite is on. */
  sandbox(options: QuickJsSandboxOptions): ReducerSandbox
  /** The `$builders` replay-step verdict (a bounded replay, so it runs where reducers run). */
  verifyReplayStep(options: ReducerHostVerifyOptions): Promise<ReplayStepVerdict>
  /** The compiled SQLite-CAS module the session loaded (a worker host forwards it, never recompiles). */
  useSqliteWasm?(module: WebAssembly.Module | undefined): void
  /**
   * How long the oldest consensus call in flight has been running (ms), or null when none is: a
   * session answers reads from its committed state instead of waiting behind a long call. Only a
   * host whose calls leave the session thread free can report it.
   */
  callRunningFor?(): number | null
  /** Stop worker threads (in-process: nothing). Pending invocations reject. */
  close(): Promise<void>
}

// ---- wire protocol ----

export type ReducerLane = 'consensus' | 'local'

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
  | { readonly kind: 'missing'; readonly hash: string; readonly dep: 'cas' | 'module' | 'sqlite' | 'op'; readonly parent?: string; readonly source?: string; readonly tree?: string }
  | { readonly kind: 'exec-missing'; readonly hash: string; readonly partition: CasPartition | 'any' }
  | { readonly kind: 'unsupported-runtime'; readonly reason: string; readonly required: RuntimeManifest; readonly supported: RuntimeManifest }
  | { readonly kind: 'stuck' }
  | { readonly kind: 'timeout'; readonly message: string }
  | { readonly kind: 'error'; readonly name: string; readonly message: string; readonly code?: string }

export function toWireError(error: unknown): WireError {
  if (error instanceof MissingContentTreeError) return { kind: 'missing', hash: error.hash, dep: 'cas', tree: error.treeRoot }
  if (error instanceof MissingDependencyError) return { kind: 'missing', hash: error.hash, dep: error.kind, ...(error.parent === undefined ? {} : { parent: error.parent }), ...(error.source === undefined ? {} : { source: error.source }) }
  if (error instanceof CasMissingNodeError) return { kind: 'exec-missing', hash: error.hash, partition: error.partition }
  if (error instanceof UnsupportedReducerRuntimeError) return { kind: 'unsupported-runtime', reason: error.reason, required: error.required, supported: error.supported }
  if (error instanceof ReducerStuckError) return { kind: 'stuck' }
  if (error instanceof OperationalTimeoutError) return { kind: 'timeout', message: error.message }
  if (error instanceof Error) {
    const code = (error as { readonly code?: unknown }).code
    return { kind: 'error', name: error.name, message: error.message, ...(typeof code === 'string' ? { code } : {}) }
  }
  return { kind: 'error', name: 'Error', message: String(error) }
}

export function fromWireError(wire: WireError): Error {
  switch (wire.kind) {
    case 'missing': return wire.tree !== undefined ? new MissingContentTreeError(wire.hash, wire.tree) : new MissingDependencyError(wire.hash, wire.dep, wire.parent, wire.source)
    case 'exec-missing': return new CasMissingNodeError(wire.hash, wire.partition)
    case 'unsupported-runtime': return new UnsupportedReducerRuntimeError(wire.reason, wire.required, wire.supported)
    case 'stuck': return new ReducerStuckError()
    case 'timeout': return new OperationalTimeoutError(wire.message)
    case 'error': {
      const error = new Error(wire.message)
      error.name = wire.name
      if (wire.code !== undefined) Object.assign(error, { code: wire.code })
      return error
    }
  }
}

/** Engine options a worker sandbox is opened with (a driver object never crosses; `sqlite` names it). */
export interface WireSandboxOptions {
  readonly sqlite: boolean
  readonly watchdogMs?: number
  readonly unmeteredWatchdogMs?: number
  readonly vmImages?: boolean
  readonly nestedQueryMemo?: boolean
}

export type WireViewPartition =
  | { readonly id: string; readonly root: string }
  | { readonly id: string; readonly portable: PortableExecutionPartition }

export interface WireView { readonly partitions: readonly WireViewPartition[] }

/** Topic states against what this sandbox's mirror holds: changed values, removed names, key order when it changed. */
export interface WireTopics {
  readonly set: readonly (readonly [string, JsonValue])[]
  readonly del: readonly string[]
  readonly keys?: readonly string[]
}

/** A reducer input without its CAS object and callbacks; shared config objects travel once per sandbox. */
export interface WireInvocation {
  readonly rest: Omit<ReducerInvocationInput, 'cas' | 'onCasRead' | 'topics' | 'state' | 'executionState' | 'capabilityView' | 'imports' | 'builtins' | 'topicBindings'>
  readonly state: { readonly topic: string } | { readonly value: JsonValue }
  readonly topics: WireTopics
  readonly executionState: WireView | null
  readonly imports?: ReducerInvocationInput['imports']
  readonly builtins?: ReducerInvocationInput['builtins']
  readonly topicBindings?: ReducerInvocationInput['topicBindings'] | null
  readonly capabilityView?: Omit<NonNullable<ReducerInvocationInput['capabilityView']>, 'topics' | 'executionState'> & {
    readonly topics: WireTopics
    readonly executionState: WireView | null
  }
  readonly observeReads: boolean
}

export type ToWorker =
  | { readonly t: 'open'; readonly sid: number; readonly options: WireSandboxOptions; readonly quickjs?: WebAssembly.Module }
  | { readonly t: 'close'; readonly sid: number }
  | { readonly t: 'sqlite'; readonly module: WebAssembly.Module | null }
  | { readonly t: 'invoke'; readonly id: number; readonly sid: number; readonly cid: number; readonly input: WireInvocation }
  | { readonly t: 'verify'; readonly id: number; readonly cid: number; readonly proof: ReplayStepProof; readonly derivation: ComputationResult; readonly fuelBudget: number; readonly options: WireSandboxOptions; readonly quickjs?: WebAssembly.Module }
  | { readonly t: 'cas'; readonly rid: number; readonly values: readonly (Uint8Array | null)[] }

export interface WirePut { readonly bytes: Uint8Array; readonly links: readonly string[]; readonly partition: CasPartition }

export type FromWorker =
  | { readonly t: 'ready' }
  | { readonly t: 'get'; readonly rid: number; readonly id: number; readonly keys: readonly string[] }
  | {
    readonly t: 'done'
    readonly id: number
    readonly value?: unknown
    readonly error?: WireError
    readonly puts: readonly WirePut[]
    readonly reads: readonly string[]
    readonly perf: Readonly<Record<string, number>>
  }

/** CAS keys as `ContentAddressedStore` names them with its default prefix. */
export function parseCasStoreKey(key: string): { readonly partition: CasPartition; readonly hash: string } | null {
  const match = /^cas\/(pub|priv)\/([0-9a-f]{64})$/u.exec(key)
  return match === null ? null : { partition: match[1] === 'pub' ? 'public' : 'private', hash: match[2]! }
}

// ---- the worker host (session side) ----

export interface WorkerReducerHostOptions {
  /** Start the worker of one lane. Called lazily, and again after a worker died. */
  readonly spawn: (lane: ReducerLane) => ReducerWorkerEndpoint
  /**
   * A worker that has not announced itself after this long (default 20 s), or fails before it
   * did, means workers cannot run here: the host then runs every call in process (as
   * `inProcessReducerHost` does) for the rest of its life.
   */
  readonly startupTimeoutMs?: number
  /** The compiled SQLite-CAS module (otherwise the session's, via `useSqliteWasm`, or the worker's default). */
  readonly sqliteWasmModule?: WebAssembly.Module
  /**
   * Start no worker until `start()` (or `prestart()`) is called; calls run in process meanwhile.
   * A browser page Worker starts them once its session is open, so their module loads never compete
   * with its boot (default: workers start at the first call).
   */
  readonly deferStart?: boolean
}

/** The host gave up on workers (they could not start): the call runs in process instead. */
class WorkersUnavailableError extends Error {
  constructor(cause: string) { super(`REDUCER_WORKERS_UNAVAILABLE: ${cause}`); this.name = 'WorkersUnavailableError' }
}

interface Pending {
  readonly cas: ContentAddressedStore
  /** The sandbox (one per kernel) the call is for; none for a replay-step verdict. */
  readonly sid?: number
  readonly resolve: (message: Extract<FromWorker, { t: 'done' }>) => void
  readonly reject: (error: Error) => void
}

interface SandboxMirror {
  readonly topics: Map<string, JsonValue>
  keys: readonly string[]
  readonly capTopics: Map<string, JsonValue>
  capKeys: readonly string[]
  imports: unknown
  builtins: unknown
  topicBindings: unknown
}

const emptyMirror = (): SandboxMirror => ({ topics: new Map(), keys: [], capTopics: new Map(), capKeys: [], imports: undefined, builtins: undefined, topicBindings: undefined })

function sameKeys(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false
  return true
}

/** `topics` against `mirror` (by reference; kernel topic values are immutable), updating the mirror. */
function topicDelta(mirror: Map<string, JsonValue>, lastKeys: readonly string[], topics: Readonly<Record<string, JsonValue>>): { readonly wire: WireTopics; readonly keys: readonly string[] } {
  const keys = Object.keys(topics)
  const set: (readonly [string, JsonValue])[] = []
  for (const key of keys) {
    const value = topics[key]!
    if (!mirror.has(key) || mirror.get(key) !== value) { set.push([key, value]); mirror.set(key, value) }
  }
  const del: string[] = []
  if (mirror.size !== keys.length) {
    for (const key of mirror.keys()) if (!Object.hasOwn(topics, key)) del.push(key)
    for (const key of del) mirror.delete(key)
  }
  const same = sameKeys(keys, lastKeys)
  return { wire: same ? { set, del } : { set, del, keys }, keys: same ? lastKeys : keys }
}

function wireView(cas: ContentAddressedStore, view: ExecutionStateView | null): WireView | null {
  if (view === null) return null
  return {
    partitions: view.partitions.map(item => {
      if ('root' in item) return { id: item.id, root: item.root }
      if (!(item.live instanceof LiveExecutionPartition)) throw new Error('REDUCER_HOST_VIEW_UNSUPPORTED')
      return { id: item.id, portable: item.live.portable(cas, item.id) }
    }),
  }
}

class Lane {
  readonly #host: WorkerReducerHost
  readonly name: ReducerLane
  #endpoint: ReducerWorkerEndpoint | null = null
  #ready = false
  #startup: ReturnType<typeof setTimeout> | undefined
  /**
   * Messages for a worker that has not said `ready` yet. A browser worker only listens once its
   * module (and the reducer code it imports on demand) has loaded, and a message a Worker receives
   * before it listens is lost, so nothing is posted before `ready`.
   */
  #queued: { readonly message: ToWorker; readonly id?: number }[] = []
  readonly #pending = new Map<number, Pending>()
  readonly opened = new Map<number, SandboxMirror>()
  #sentQuickjs = new WeakSet<WebAssembly.Module>()
  #sentSqlite: WebAssembly.Module | null | undefined = undefined

  constructor(host: WorkerReducerHost, name: ReducerLane) {
    this.#host = host
    this.name = name
  }

  get endpoint(): ReducerWorkerEndpoint {
    if (this.#endpoint !== null) return this.#endpoint
    const endpoint = this.#host.spawnLane(this.name)
    this.#endpoint = endpoint
    this.#ready = false
    this.#queued = []
    endpoint.onMessage(message => { this.#receive(endpoint, message as FromWorker) })
    endpoint.onError(error => { this.#fail(endpoint, error) })
    this.#startup = setTimeout(() => { this.#fail(endpoint, new Error('REDUCER_WORKER_START_TIMEOUT')) }, this.#host.startupTimeoutMs)
    ;(this.#startup as { unref?(): void }).unref?.()
    return endpoint
  }

  /**
   * True once the worker listens. Until then calls run in process (`WorkerSandbox.invoke`): a
   * worker still loading its module graph (seconds on a slow or failing network, up to the startup
   * timeout) never delays a session's first materialization.
   */
  get ready(): boolean {
    if (!this.#host.started || this.#host.closed) return false
    void this.endpoint
    return this.#ready
  }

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
    this.#send(this.endpoint, { t: 'sqlite', module })
  }

  open(sid: number, options: QuickJsSandboxOptions): SandboxMirror {
    const known = this.opened.get(sid)
    if (known !== undefined) return known
    const sqlite = options.sqliteDriver !== undefined
    if (sqlite) this.ensureSqlite()
    this.#send(this.endpoint, { t: 'open', sid, options: wireOptions(options), ...this.quickjsFor(options.wasmModule) })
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
    if (!this.opened.delete(sid) || this.#endpoint === null) return
    this.#send(this.#endpoint, { t: 'close', sid })
  }

  /** Reject one sandbox's calls in flight; a worker left with none no longer holds the process. */
  abortCalls(sid: number, reason: Error): void {
    let dropped = false
    for (const [id, pending] of this.#pending) {
      if (pending.sid !== sid) continue
      this.#pending.delete(id)
      dropped = true
      pending.reject(reason)
    }
    if (dropped && this.#pending.size === 0) this.#endpoint?.setBusy?.(false)
  }

  /** Post now when the worker is listening, else queue until `ready` (see `#queued`). */
  #send(endpoint: ReducerWorkerEndpoint, message: ToWorker, id?: number): void {
    if (this.#ready) { endpoint.postMessage(message); return }
    this.#queued.push(id === undefined ? { message } : { message, id })
  }

  #flush(endpoint: ReducerWorkerEndpoint): void {
    const queued = this.#queued
    this.#queued = []
    for (const { message, id } of queued) {
      try { endpoint.postMessage(message) } catch (error) {
        if (id === undefined) continue
        const pending = this.#pending.get(id)
        this.#pending.delete(id)
        if (this.#pending.size === 0) endpoint.setBusy?.(false)
        pending?.reject(error instanceof Error ? error : new Error(String(error)))
      }
    }
  }

  call(id: number, cas: ContentAddressedStore, message: ToWorker, sid?: number): Promise<Extract<FromWorker, { t: 'done' }>> {
    const endpoint = this.endpoint
    return new Promise((resolve, reject) => {
      if (this.#pending.size === 0) endpoint.setBusy?.(true)
      this.#pending.set(id, sid === undefined ? { cas, resolve, reject } : { cas, sid, resolve, reject })
      try { this.#send(endpoint, message, id) } catch (error) {
        this.#pending.delete(id)
        if (this.#pending.size === 0) endpoint.setBusy?.(false)
        reject(error instanceof Error ? error : new Error(String(error)))
      }
    })
  }

  #receive(endpoint: ReducerWorkerEndpoint, message: FromWorker): void {
    if (message.t === 'ready') {
      this.#ready = true
      clearTimeout(this.#startup)
      this.#flush(endpoint)
      return
    }
    if (message.t === 'get') {
      const pending = this.#pending.get(message.id)
      void (async () => {
        const values: (Uint8Array | null)[] = []
        for (const key of message.keys) {
          const parsed = parseCasStoreKey(key)
          values.push(parsed === null || pending === undefined ? null : await pending.cas.getRaw(parsed.hash, parsed.partition).catch(() => null))
        }
        return values
      })().then(values => { if (this.#endpoint === endpoint) endpoint.postMessage({ t: 'cas', rid: message.rid, values } satisfies ToWorker) })
      return
    }
    const pending = this.#pending.get(message.id)
    if (pending === undefined) return
    this.#pending.delete(message.id)
    if (this.#pending.size === 0) endpoint.setBusy?.(false)
    pending.resolve(message)
  }

  #fail(endpoint: ReducerWorkerEndpoint, error: Error): void {
    if (this.#endpoint !== endpoint) return
    clearTimeout(this.#startup)
    this.#endpoint = null
    this.#queued = []
    this.opened.clear()
    this.#sentSqlite = undefined
    this.#sentQuickjs = new WeakSet()
    try { void endpoint.terminate() } catch { /* already gone */ }
    const failure = this.#ready ? new Error(`REDUCER_WORKER_FAILED: ${error.message}`) : new WorkersUnavailableError(error.message)
    for (const pending of this.#pending.values()) pending.reject(failure)
    this.#pending.clear()
    // A worker that never started: this environment cannot run them (no nested workers, a script
    // the worker could not load). Every call from now on runs in process.
    if (!this.#ready) this.#host.degrade(error.message)
  }

  async terminate(reason: Error = new Error('REDUCER_HOST_CLOSED')): Promise<void> {
    const endpoint = this.#endpoint
    clearTimeout(this.#startup)
    this.#endpoint = null
    this.#queued = []
    this.opened.clear()
    for (const pending of this.#pending.values()) pending.reject(reason)
    this.#pending.clear()
    // Never kept alive by a call that was in flight, even if terminating takes a while.
    endpoint?.setBusy?.(false)
    if (endpoint !== null) await endpoint.terminate()
  }
}

function wireOptions(options: QuickJsSandboxOptions): WireSandboxOptions {
  return {
    sqlite: options.sqliteDriver !== undefined,
    ...(options.watchdogMs === undefined ? {} : { watchdogMs: options.watchdogMs }),
    ...(options.unmeteredWatchdogMs === undefined ? {} : { unmeteredWatchdogMs: options.unmeteredWatchdogMs }),
    ...(options.vmImages === undefined ? {} : { vmImages: options.vmImages }),
    ...(options.nestedQueryMemo === undefined ? {} : { nestedQueryMemo: options.nestedQueryMemo }),
  }
}

/** Apply a worker's reply on the session thread: its CAS writes, observed reads and perf counters. */
function settle(cas: ContentAddressedStore, reply: Extract<FromWorker, { t: 'done' }>, onCasRead?: (hash: string) => void): void {
  for (const put of reply.puts) cas.putSync(put.bytes, put.links, put.partition)
  if (onCasRead !== undefined) for (const hash of reply.reads) onCasRead(hash)
  for (const [name, n] of Object.entries(reply.perf)) perfCount(name, n)
}

/**
 * The in-process host a worker host falls back to (before its workers listen, or when they cannot
 * start). `reducer-host-local.ts` registers it as it loads, and every kernel imports that module,
 * so it is set before any sandbox call. Not imported here: passive entries that export this module
 * must not load QuickJS, and a lazy import would cost every page boot one more chunk.
 */
let inProcess: ReducerHost | undefined
export function registerInProcessReducerHost(host: ReducerHost): void { inProcess ??= host }
function inProcessHost(): ReducerHost {
  if (inProcess === undefined) throw new Error('REDUCER_HOST_LOCAL_UNLOADED: load a kernel (or @chronolog/materializer) before calling a reducer host')
  return inProcess
}

class WorkerSandbox implements ReducerSandbox {
  readonly #host: WorkerReducerHost
  readonly #sid: number
  readonly #options: QuickJsSandboxOptions
  #disposed = false
  #aborted = false
  /** The in-process sandbox once the host degraded (`WorkerReducerHostOptions.startupTimeoutMs`). */
  #local: Promise<ReducerSandbox> | undefined
  /** In-process invocations running now (the in-process sandbox is released only when idle). */
  #localRunning = 0

  constructor(host: WorkerReducerHost, sid: number, options: QuickJsSandboxOptions) {
    this.#host = host
    this.#sid = sid
    this.#options = options
  }

  get sqliteBuiltinId(): string | null { return this.#options.sqliteDriver?.builtinId ?? null }
  get disposed(): boolean { return this.#disposed }

  async invoke(input: ReducerInvocationInput): Promise<ReducerInvocationResult> {
    if (this.#disposed) throw new Error('SANDBOX_DISPOSED')
    if (this.#aborted) throw new Error('REDUCER_CALLS_ABORTED')
    if (this.#host.degraded || !this.#host.lane(input.local === true ? 'local' : 'consensus').ready) return this.#invokeLocal(input)
    this.#releaseLocal()
    try {
      return await this.#invokeRemote(input)
    } catch (error) {
      if (!(error instanceof WorkersUnavailableError)) throw error
      return this.#invokeLocal(input)
    }
  }

  async #invokeLocal(input: ReducerInvocationInput): Promise<ReducerInvocationResult> {
    this.#localRunning++
    try {
      return await (await this.#localSandbox()).invoke(input)
    } finally {
      this.#localRunning--
    }
  }

  #localSandbox(): Promise<ReducerSandbox> {
    return this.#local ??= Promise.resolve().then(() => inProcessHost().sandbox(this.#options))
  }

  /** The workers took over (both lanes listen): drop the in-process sandbox that ran meanwhile. */
  #releaseLocal(): void {
    const local = this.#local
    if (local === undefined || this.#localRunning > 0 || this.#host.degraded || !this.#host.lane('consensus').ready || !this.#host.lane('local').ready) return
    this.#local = undefined
    void local.then(sandbox => { sandbox.dispose() }, () => undefined)
  }

  async #invokeRemote(input: ReducerInvocationInput): Promise<ReducerInvocationResult> {
    const lane = this.#host.lane(input.local === true ? 'local' : 'consensus')
    const id = this.#host.nextId()
    const cid = this.#host.casId(input.cas)
    // Encoding updates this sandbox's topic mirror, so it is posted in the same synchronous step
    // (mirror updates reach the worker in the order they were made). A live execution view whose
    // stage the CAS cache dropped is read back first, then encoding starts over.
    let wire: WireInvocation
    for (const seen = new Set<string>(); ;) {
      try {
        wire = encodeInvocation(input, lane.open(this.#sid, this.#options))
        break
      } catch (error) {
        if (!(error instanceof CasMissingNodeError) || seen.has(error.hash) || await input.cas.get(error.hash, error.partition) === null) throw error
        seen.add(error.hash)
      }
    }
    const reply = await this.#host.track(lane.name, id, lane.call(id, input.cas, { t: 'invoke', id, sid: this.#sid, cid, input: wire }, this.#sid))
    settle(input.cas, reply, input.onCasRead)
    if (reply.error !== undefined) throw fromWireError(reply.error)
    return reply.value as ReducerInvocationResult
  }

  abort(): void {
    this.#aborted = true
    this.#host.abortSandboxCalls(this.#sid, new Error('REDUCER_CALLS_ABORTED'))
  }

  dispose(): void {
    if (this.#disposed) return
    this.#disposed = true
    this.#host.closeSandbox(this.#sid)
    void this.#local?.then(local => { local.dispose() })
  }
}

function encodeInvocation(input: ReducerInvocationInput, mirror: SandboxMirror): WireInvocation {
  // Views first: one that throws (a missing execution node, retried) must leave the mirror intact.
  const { cas, onCasRead: _onCasRead, topics, state, executionState, capabilityView, imports, builtins, topicBindings, historyRows, ...rest } = input
  const wireRest: WireInvocation['rest'] = historyRows === undefined
    ? rest
    : { ...rest, historyRows: typeof historyRows === 'function' ? historyRows() : historyRows }
  const executionWire = wireView(cas, executionState)
  const capExecution = capabilityView === undefined ? undefined : wireView(cas, capabilityView.executionState)
  const delta = topicDelta(mirror.topics, mirror.keys, topics)
  mirror.keys = delta.keys
  let stateRef: WireInvocation['state'] = { value: state }
  if (state !== null && typeof state === 'object') {
    for (const key of delta.keys) if (topics[key] === state) { stateRef = { topic: key }; break }
  }
  let cap: WireInvocation['capabilityView']
  if (capabilityView !== undefined) {
    const capDelta = topicDelta(mirror.capTopics, mirror.capKeys, capabilityView.topics)
    mirror.capKeys = capDelta.keys
    const { topics: _t, executionState: _e, ...capRest } = capabilityView
    cap = { ...capRest, topics: capDelta.wire, executionState: capExecution ?? null }
  }
  const out: { -readonly [K in keyof WireInvocation]: WireInvocation[K] } = {
    rest: wireRest,
    state: stateRef,
    topics: delta.wire,
    executionState: executionWire,
    observeReads: input.onCasRead !== undefined,
  }
  if (mirror.imports !== imports) { mirror.imports = imports; out.imports = imports }
  if (mirror.builtins !== builtins) { mirror.builtins = builtins; out.builtins = builtins }
  if (mirror.topicBindings !== topicBindings) { mirror.topicBindings = topicBindings; out.topicBindings = topicBindings ?? null }
  if (cap !== undefined) out.capabilityView = cap
  return out
}

/**
 * Reducer calls on dedicated worker threads (docs/KERNEL_WORKER.md): a `consensus` lane for every
 * call that decides state and a `local` lane for UI queries, each its own worker, started on first
 * use. The workers hold caches only (sandboxes, modules, CAS nodes faulted in from the session,
 * topic mirrors), so a call computes exactly what it computes in process.
 */
export class WorkerReducerHost implements ReducerHost {
  readonly #options: WorkerReducerHostOptions
  readonly #lanes: Record<ReducerLane, Lane>
  readonly #casIds = new WeakMap<ContentAddressedStore, number>()
  /** Start times of consensus calls in flight (`callRunningFor`). */
  readonly #running = new Map<number, number>()
  readonly #sandboxes = new Set<number>()
  #nextCas = 0
  #nextSid = 0
  #nextId = 0
  #sqliteWasm: WebAssembly.Module | null
  #closed = false
  #degraded = false
  #started: boolean

  constructor(options: WorkerReducerHostOptions) {
    this.#options = options
    this.#started = options.deferStart !== true
    this.#sqliteWasm = options.sqliteWasmModule ?? null
    this.#lanes = { consensus: new Lane(this, 'consensus'), local: new Lane(this, 'local') }
  }

  get sqliteWasm(): WebAssembly.Module | null { return this.#sqliteWasm }
  get startupTimeoutMs(): number { return this.#options.startupTimeoutMs ?? 20_000 }

  /** True once workers proved unable to start here: every call runs in process. */
  get degraded(): boolean { return this.#degraded }

  degrade(cause: string): void {
    if (this.#degraded) return
    this.#degraded = true
    // Calls still in flight on the other lane rerun in process too.
    void Promise.all(Object.values(this.#lanes).map(lane => lane.terminate(new WorkersUnavailableError(cause)))).catch(() => undefined)
  }

  spawnLane(lane: ReducerLane): ReducerWorkerEndpoint {
    if (this.#closed) throw new Error('REDUCER_HOST_CLOSED')
    return this.#options.spawn(lane)
  }

  lane(name: ReducerLane): Lane { return this.#lanes[name] }
  nextId(): number { return ++this.#nextId }

  casId(cas: ContentAddressedStore): number {
    let id = this.#casIds.get(cas)
    if (id === undefined) { id = ++this.#nextCas; this.#casIds.set(cas, id) }
    return id
  }

  /** Start the consensus worker now (its module load overlaps the session's boot). */
  prestart(): void { this.start() }

  /** Start both lanes' workers now (with `deferStart`, nothing starts before this). */
  start(): void {
    if (this.#degraded || this.#closed) return
    this.#started = true
    void this.#lanes.consensus.endpoint
    void this.#lanes.local.endpoint
  }

  /** Whether workers may start (always, unless `deferStart` and `start()` was not called yet). */
  get started(): boolean { return this.#started }
  get closed(): boolean { return this.#closed }

  /** True once both lanes' workers listen (calls before that run in process). */
  get workersReady(): boolean { return !this.#degraded && this.#lanes.consensus.ready && this.#lanes.local.ready }

  callRunningFor(): number | null {
    if (this.#degraded) return null
    let oldest = Infinity
    for (const started of this.#running.values()) oldest = Math.min(oldest, started)
    return oldest === Infinity ? null : performance.now() - oldest
  }

  /** Track a consensus call (`callRunningFor`) for as long as `call` runs. */
  async track<T>(lane: ReducerLane, id: number, call: Promise<T>): Promise<T> {
    if (lane !== 'consensus') return call
    this.#running.set(id, performance.now())
    try { return await call } finally { this.#running.delete(id) }
  }

  sandbox(options: QuickJsSandboxOptions): ReducerSandbox {
    const sid = ++this.#nextSid
    this.#sandboxes.add(sid)
    return new WorkerSandbox(this, sid, options)
  }

  abortSandboxCalls(sid: number, reason: Error): void {
    for (const lane of Object.values(this.#lanes)) lane.abortCalls(sid, reason)
  }

  closeSandbox(sid: number): void {
    this.#sandboxes.delete(sid)
    for (const lane of Object.values(this.#lanes)) lane.close(sid)
  }

  useSqliteWasm(module: WebAssembly.Module | undefined): void {
    if (module !== undefined && this.#options.sqliteWasmModule === undefined) this.#sqliteWasm = module
  }

  async verifyReplayStep(options: ReducerHostVerifyOptions): Promise<ReplayStepVerdict> {
    const local = async (): Promise<ReplayStepVerdict> => inProcessHost().verifyReplayStep(options)
    if (this.#degraded || !this.#lanes.consensus.ready) return local()
    try {
      return await this.#verifyRemote(options)
    } catch (error) {
      if (!(error instanceof WorkersUnavailableError)) throw error
      return local()
    }
  }

  async #verifyRemote(options: ReducerHostVerifyOptions): Promise<ReplayStepVerdict> {
    const lane = this.#lanes.consensus
    const id = this.nextId()
    if (options.sandboxOptions.sqliteDriver !== undefined) lane.ensureSqlite()
    const reply = await this.track('consensus', id, lane.call(id, options.cas, {
      t: 'verify', id, cid: this.casId(options.cas), proof: options.proof, derivation: options.derivation, fuelBudget: options.fuelBudget,
      options: wireOptions(options.sandboxOptions), ...lane.quickjsFor(options.sandboxOptions.wasmModule),
    }))
    settle(options.cas, reply)
    if (reply.error !== undefined) throw fromWireError(reply.error)
    return reply.value as ReplayStepVerdict
  }

  async close(): Promise<void> {
    if (this.#closed) return
    this.#closed = true
    await Promise.all(Object.values(this.#lanes).map(lane => lane.terminate()))
  }
}

export function createWorkerReducerHost(options: WorkerReducerHostOptions): WorkerReducerHost {
  return new WorkerReducerHost(options)
}
