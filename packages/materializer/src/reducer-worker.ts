/**
 * The reducer worker's side of the `WorkerReducerHost` protocol (reducer-host.ts,
 * docs/KERNEL_WORKER.md). It holds caches only: one `QuickJsSandbox` per session kernel, a CAS per
 * session CAS that reads through to the session, and the topic states each sandbox was last sent.
 * Invocations and derivation jobs (`derivation-job.ts`) run one at a time in arrival order; CAS and
 * host-read replies are handled as they arrive. The same code serves the host's in-process endpoint (`inProcessReducerEndpoint`).
 */
import type { MachineWorkingSet } from './machine-bridge.js'
import { perfCount, perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { detectEnvironment, kernelComputeTasks, lazyRecord, runComputeTask, WorkerJetRegistry, type ComputeTask } from '@chronolog/kernel'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { preloadMLDSA65 } from '@chronolog/protocol/primitives'
import { ContentAddressedStore, DEFAULT_CAS_CACHE_BYTES, type BytesStore, type BytesStoreEntry, type CasPartition } from '@chronolog/records'
import { BuiltinRuntime, type BuiltinProvider, type MachineBuiltinDriver } from './builtin-runtime.js'
import type { DeriveHost } from './derive-bridge.js'
import type { DerivationJobEnv } from './derivation-job.js'
import type * as Continuations from './wasm-continuation-prototype.js'
import { MACHINE_BUILTIN_ID } from './machine-name.js'
import type { ProcessWorkers } from './process-workers.js'
import { HostReadPendingError, QuickJsSandbox, type QuickJsSandboxOptions, type ReducerInvocationInput, type SqliteBuiltinDriver } from './quickjs-sandbox.js'
import {
  DOMAINS_ELSEWHERE, fromWireError, parseCasStoreKey, toWireError,
  type FromWorker, type HostRead, type HostReadKind, type HostReadReply, type ReducerWorkerEndpoint, type ToWorker, type WireDurablePut, type WireInvocation, type WirePut, type WireSandboxOptions, type WireTopic, type WireTopics,
} from './reducer-host.js'

/** The worker's end of its channel (`self` in a browser Worker, `parentPort` in Node). */
export interface ReducerWorkerPort {
  postMessage(message: unknown, transfer?: readonly ArrayBuffer[]): void
  onMessage(listener: (message: unknown) => void): void
}

export interface ServeReducerWorkerOptions {
  /** Build the SQLite-CAS driver from the module the session posted (null: the worker's own default). */
  readonly loadSqliteDriver?: (module: WebAssembly.Module | null) => Promise<SqliteBuiltinDriver>
  /** Where the processes of a WASI run may compute while others do. */
  readonly processWorkers?: ProcessWorkers
  /** Byte bound of each worker CAS cache (default: the session's own, `DEFAULT_CAS_CACHE_BYTES`, and 24 MiB on a phone). */
  readonly cacheBytes?: number
  /**
   * Serve the host's in-process endpoint (`inProcessReducerEndpoint`): messages are not cloned,
   * sandboxes open with the session's own options (`open.loopback`) and use the session's CAS
   * (`invoke.loopback`), calls run concurrently as on a bare sandbox (a worker thread runs one at a
   * time), and perf counters are the session's own (never reset or reported).
   */
  readonly loopback?: boolean
}

/**
 * One call's host reads (`HOST_READS` in reducer-host.ts): what the session answered, kept for the
 * call's later attempts (each attempt asks the same questions until one it has no answer for).
 */
export class HostReads {
  readonly #ask: (read: HostRead) => Promise<HostReadReply>
  readonly #answers = new Map<string, HostReadReply>()

  constructor(ask: (read: HostRead) => Promise<HostReadReply>) { this.#ask = ask }

  static key(read: HostRead): string { return JSON.stringify([read.kind, read.payload]) }

  /** The session's answer to `read`, if it was asked already. */
  peek(read: HostRead): HostReadReply | undefined { return this.#answers.get(HostReads.key(read)) }

  /** Ask the session and keep its answer. */
  async load(read: HostRead): Promise<HostReadReply> {
    const reply = await this.#ask(read)
    this.#answers.set(HostReads.key(read), reply)
    return reply
  }

  /**
   * A synchronous read: the value the session answered, or, not asked yet, `HostReadPendingError`:
   * the attempt ends, the session is asked, and the call runs again, or ends with the session's error.
   */
  read(read: HostRead): unknown {
    const reply = this.peek(read)
    if (reply !== undefined && 'value' in reply) return reply.value
    throw new HostReadPendingError(read.kind, async () => {
      const answered = await this.load(read)
      if ('error' in answered) throw fromWireError(answered.error)
    })
  }

  /** A topic's state. One the session cannot load ends the call, as in process: the program never sees why. */
  topicState(name: string): unknown {
    const read: HostRead = { kind: 'topicState', payload: { name } }
    const reply = this.peek(read)
    if (reply !== undefined && 'value' in reply) return reply.value
    throw new HostReadPendingError(read.kind, async () => {
      const answered = await this.load(read)
      if ('error' in answered) throw fromWireError(answered.error)
    })
  }
}

/**
 * The sandbox-side proxy of each invocation host-read kind: the invocation field it stands in for.
 * (`topicQuery` is a job's, `JOB_READ_PROXIES`; `builtin` is asked by the worker's own runtime.)
 */
export const HOST_READ_PROXIES: { readonly [K in 'derive']: (reads: HostReads) => Partial<ReducerInvocationInput> } = Object.freeze({
  derive: (reads: HostReads): Partial<ReducerInvocationInput> => {
    const derive: DeriveHost = {
      // Known once the session resolved it; until then the sandbox ends the attempt and resolves
      answer: request => {
        const reply = reads.peek({ kind: 'derive', payload: { request } })
        return reply !== undefined && 'value' in reply ? reply.value as ReturnType<DeriveHost['answer']> : undefined
      },
      resolve: async request => {
        const reply = await reads.load({ kind: 'derive', payload: { request } })
        if ('error' in reply) throw fromWireError(reply.error)
      },
    }
    return { derive }
  },
})

/** The job-side proxy of each job host-read kind: the `DerivationJobEnv` field it stands in for. */
export const JOB_READ_PROXIES: { readonly [K in 'topicQuery' | 'programBuild' | 'missing']: (reads: HostReads) => Partial<DerivationJobEnv> } = Object.freeze({
  topicQuery: (reads: HostReads): Partial<DerivationJobEnv> => ({
    queryTopic: async (topic: string, query: JsonValue) => {
      const reply = await reads.load({ kind: 'topicQuery', payload: { topic, query } })
      if ('error' in reply) throw fromWireError(reply.error)
      return reply.value as { readonly value?: JsonValue; readonly error?: string }
    },
  }),
  programBuild: (reads: HostReads): Partial<DerivationJobEnv> => ({
    programBuilds: {
      find: async (key: string, pinned?: string) => {
        const reply = await reads.load({ kind: 'programBuild', payload: { key, ...(pinned === undefined ? {} : { pinned }) } })
        if ('error' in reply) throw fromWireError(reply.error)
        return typeof reply.value === 'string' ? reply.value : undefined
      },
      built: async (key: string, programRef: string, format: string) => {
        const reply = await reads.load({ kind: 'programBuild', payload: { key, programRef, format } })
        if ('error' in reply) throw fromWireError(reply.error)
      },
    },
  }),
  missing: (reads: HostReads): Partial<DerivationJobEnv> => ({
    fetchMissing: async missing => {
      const reply = await reads.load({ kind: 'missing', payload: missing })
      if ('error' in reply) throw fromWireError(reply.error)
    },
  }),
})

/** Keeps at most this many session CAS caches (a session uses one or two; scratch replays add more). */
const MAX_CAS = 4

/**
 * Reads go to the session; this store persists nothing. A reducer call's writes are staged
 * (`WorkerCas.recorder`); a job's durable writes are recorded here (`durable`) for the session to
 * store before the job answers.
 */
class SessionBackedStore implements BytesStore {
  /** As the session's store does, which keeps what a job writes as it comes from here. */
  packsValues = false
  readonly #fetch: (keys: readonly string[]) => Promise<readonly (Uint8Array | null)[]>
  /** What the running job wrote, which the session stores once it ends: until then it is read from here. */
  durable: WireDurablePut[] | null = null
  #wrote: { readonly by: WireDurablePut[]; readonly bytes: Map<string, Uint8Array> } | null = null
  constructor(fetch: (keys: readonly string[]) => Promise<readonly (Uint8Array | null)[]>) { this.#fetch = fetch }
  async get(key: string): Promise<Uint8Array | null> { return (await this.getMany([key]))[0] ?? null }
  async getMany(keys: readonly string[]): Promise<readonly (Uint8Array | null)[]> {
    const own = keys.map(key => this.#wrote !== null && this.#wrote.by === this.durable ? this.#wrote.bytes.get(key) ?? null : null)
    const asked = keys.filter((_, i) => own[i] === null)
    const got = asked.length === 0 ? [] : await this.#fetch(asked)
    let next = 0
    return own.map(bytes => bytes ?? got[next++] ?? null)
  }
  async put(key: string, bytes: Uint8Array): Promise<void> { this.#record(key, bytes) }
  async putMany(entries: readonly BytesStoreEntry[]): Promise<void> { for (const entry of entries) this.#record(entry.key, entry.value) }
  #record(key: string, bytes: Uint8Array): void {
    const node = this.durable === null ? null : parseCasStoreKey(key)
    if (node === null) return
    const kept = bytes.slice()
    const durable = this.durable!
    durable.push({ hash: node.hash, bytes: kept, partition: node.partition })
    if (this.#wrote?.by !== durable) this.#wrote = { by: durable, bytes: new Map() }
    this.#wrote.bytes.set(key, kept)
  }
}

/** The worker's CAS for one session CAS: records every `putSync` of the running call. */
class WorkerCas extends ContentAddressedStore {
  recorder: Map<string, WirePut> | null = null
  constructor(readonly backing: SessionBackedStore, maxCacheBytes: number) {
    super({ store: backing, maxCacheBytes })
  }

  override putSync(bytes: Uint8Array, links: readonly string[] = [], partition: CasPartition = 'private'): string {
    const hash = super.putSync(bytes, links, partition)
    const key = `${partition}:${hash}`
    if (this.recorder !== null && !this.recorder.has(key)) this.recorder.set(key, { bytes: bytes.slice(), links: [...links], partition })
    return hash
  }
}

interface Mirror {
  readonly topics: Map<string, WireTopic>
  imports: ReducerInvocationInput['imports']
  builtins: ReducerInvocationInput['builtins']
}

/** A call's topics and their programs: from the mirror as it is now, even while another call updates it, and asked for where it has none. */
function callTopics(mirror: Mirror, wire: WireTopics, host: HostReads, read: Set<string>): Required<Pick<ReducerInvocationInput, 'topics' | 'topicBindings'>> {
  for (const name of wire.del) mirror.topics.delete(name)
  for (const [name, topic] of wire.set) mirror.topics.set(name, topic)
  const held = new Map(mirror.topics)
  let listed: ReadonlyMap<string, WireTopic> | undefined
  const list = (): ReadonlyMap<string, WireTopic> => listed ??= wire.all ? held
    : new Map(host.read({ kind: 'topicList', payload: {} }) as readonly (readonly [string, WireTopic])[])
  const at = (name: string): WireTopic => {
    const topic = held.get(name)
    if (topic !== undefined) { read.add(name); return topic }
    // The session learns of every topic the call asked for, one that isn't there too
    if (wire.all) { read.add(name); return { exists: false, value: null } }
    return listed?.get(name) ?? (host.read({ kind: 'topicState', payload: { name } }) as WireTopic)
  }
  function* names(): Iterable<string> { for (const [name, topic] of list()) if (topic.exists) yield name }
  return {
    topics: lazyRecord({ has: name => at(name).exists, names, get: name => at(name).value }),
    topicBindings: lazyRecord({ has: name => at(name).binding !== undefined, names, get: name => at(name).binding! }),
  }
}

/** Whom a call may ask about one by one, before it gets what everybody holds at once. */
const ASKED_SINGLY = 16
/** What the principals of a call hold (`authorityGrants`): the author's came with it, and the session is asked for anybody else's. */
function callGrants(author: string | undefined, authorHolds: readonly string[], host: HostReads): NonNullable<ReducerInvocationInput['authorityGrants']> {
  const asked = new Set<string>()
  const all = (): Readonly<Record<string, readonly string[]>> => host.read({ kind: 'grants', payload: {} }) as Readonly<Record<string, readonly string[]>>
  const held = (who: string): readonly string[] => {
    if (who === author) return authorHolds
    if (!asked.has(who) && asked.size >= ASKED_SINGLY) { const table = all(); return Object.hasOwn(table, who) ? table[who]! : [] }
    asked.add(who)
    return host.read({ kind: 'grants', payload: { who } }) as readonly string[]
  }
  return lazyRecord({ has: who => held(who).length > 0, names: () => Object.keys(all()), get: held })
}

/** The compute tasks a reducer worker serves (`{ t: 'compute' }`): the kernel's. */
const COMPUTE_TASKS: ReadonlyMap<string, ComputeTask> = new Map(kernelComputeTasks.map(task => [task.kind, task]))

export function serveReducerWorker(port: ReducerWorkerPort, options: ServeReducerWorkerOptions = {}): void {
  const sandboxes = new Map<number, { readonly sandbox: QuickJsSandbox | Error; readonly mirror: Mirror }>()
  const dispose = (sid: number): void => { const old = sandboxes.get(sid)?.sandbox; if (old instanceof QuickJsSandbox) old.dispose() }
  const stores = new Map<number, WorkerCas>()
  const gets = new Map<number, (values: readonly (Uint8Array | null)[]) => void>()
  const asks = new Map<number, (reply: HostReadReply) => void>()
  const loopback = options.loopback === true
  /** This worker's jets: those the running call was sent (one call runs at a time here). */
  const jets = new WorkerJetRegistry()
  let nextRid = 0
  let current = 0
  let quickjs: WebAssembly.Module | undefined
  let sqliteModule: WebAssembly.Module | null = null
  let sqlite: Promise<SqliteBuiltinDriver> | null = null
  let tail: Promise<void> = Promise.resolve()

  const post = (message: FromWorker, transfer?: readonly ArrayBuffer[]): void => { port.postMessage(message, transfer) }

  const casFor = (cid: number): WorkerCas => {
    let cas = stores.get(cid)
    if (cas !== undefined) { stores.delete(cid); stores.set(cid, cas); return cas }
    const store = new SessionBackedStore(keys => new Promise(resolve => {
      const rid = ++nextRid
      gets.set(rid, resolve)
      post({ t: 'get', rid, id: current, keys })
    }))
    cas = new WorkerCas(store, options.cacheBytes ?? (detectEnvironment().mobile === true ? 24 * 1024 * 1024 : DEFAULT_CAS_CACHE_BYTES))
    cas.markPartial()
    stores.set(cid, cas)
    while (stores.size > MAX_CAS) stores.delete(stores.keys().next().value!)
    return cas
  }

  const driver = (): Promise<SqliteBuiltinDriver> => {
    if (options.loadSqliteDriver === undefined) return Promise.reject(new Error('REDUCER_WORKER_SQLITE_UNAVAILABLE'))
    const loader = options.loadSqliteDriver
    if (sqlite === null) perfCount('reducer-worker.sqlite.load')
    const loading = sqlite ??= loader(sqliteModule)
    void loading.catch(() => { if (sqlite === loading) sqlite = null })
    return loading
  }

  /**
   * SQLite through the session's runtime: it loads the driver once per device and posts its
   * compiled module before answering (`ensureSqlite`), so this worker instantiates that module and
   * never downloads or compiles its own. A module already posted skips the round trip.
   */
  const sessionDriver = async (): Promise<SqliteBuiltinDriver> => {
    if (sqliteModule === null && sqlite === null) {
      const reply = await ask(current)({ kind: 'builtin', payload: { builtin: 'chronolog:sqlite' } })
      if ('error' in reply) throw fromWireError(reply.error)
    }
    return driver()
  }

  /**
   * Heavy builtins a sandbox loads on demand, as the session's would: `chronolog:sqlite` here, and
   * `chronolog:machine` through the session's runtime (a `builtin` host read of the running call),
   * so the machine's state and load progress show there. Uses are reported to the session (`use`).
   */
  const sandboxBuiltins = (sid: number, wire: WireSandboxOptions): BuiltinRuntime => {
    const providers: BuiltinProvider[] = []
    if (options.loadSqliteDriver !== undefined) {
      providers.push({ builtin: 'chronolog:sqlite', id: DEFAULT_RUNTIME_MANIFEST.builtins['chronolog:sqlite']!, label: 'SQLite', load: () => wire.sessionSqlite === true ? sessionDriver() : driver() })
    }
    if (wire.machine === true) {
      providers.push({
        builtin: 'chronolog:machine', id: MACHINE_BUILTIN_ID, label: 'Linux machine',
        load: async () => {
          const reply = await ask(current)({ kind: 'builtin', payload: { builtin: 'chronolog:machine' } })
          if ('error' in reply) throw fromWireError(reply.error)
          return reply.value as MachineBuiltinDriver
        },
      })
    }
    const runtime = new BuiltinRuntime({ prefetch: false, providers })
    runtime.onUse((builtin, logId) => { post({ t: 'use', sid, builtin, logId }) })
    return runtime
  }

  const sandboxOptions = async (sid: number, wire: WireSandboxOptions): Promise<QuickJsSandboxOptions> => ({
    ...(quickjs === undefined ? {} : { wasmModule: quickjs }),
    ...(wire.sqlite ? { sqliteDriver: await driver() } : {}),
    ...(wire.builtins === true ? { builtins: sandboxBuiltins(sid, wire) } : {}),
    ...(wire.auditMode === undefined ? {} : { auditMode: wire.auditMode }),
    // The jets each call is sent (`prepare`), as the session's registry would resolve them
    jetRegistry: jets,
    ...(wire.watchdogMs === undefined ? {} : { watchdogMs: wire.watchdogMs }),
    ...(wire.unmeteredWatchdogMs === undefined ? {} : { unmeteredWatchdogMs: wire.unmeteredWatchdogMs }),
    ...(wire.vmImages === undefined ? {} : { vmImages: wire.vmImages }),
    ...(wire.nestedQueryMemo === undefined ? {} : { nestedQueryMemo: wire.nestedQueryMemo }),
  })

  /** The machine working sets each call reported (`observeWorkingSets`), until its answer carries them. */
  const workingSetsOf = new Map<number, readonly MachineWorkingSet[]>()
  const takeWorkingSets = (id: number): { workingSets?: readonly MachineWorkingSet[] } => {
    const sets = workingSetsOf.get(id)
    workingSetsOf.delete(id)
    return sets === undefined ? {} : { workingSets: sets }
  }

  /** The mirrored topics each call read since it last told the session. */
  const topicsReadOf = new Map<number, Set<string>>()
  const takeTopics = (id: number): readonly string[] => {
    const read = topicsReadOf.get(id), names = [...read ?? []]
    read?.clear()
    return names
  }
  const lastTopics = (id: number): { topics: readonly string[] } => { const topics = takeTopics(id); topicsReadOf.delete(id); return { topics } }

  /** Ask the session a host read of call `id`. */
  const ask = (id: number) => (read: HostRead): Promise<HostReadReply> => new Promise(resolve => {
    const rid = ++nextRid
    asks.set(rid, resolve)
    post({ t: 'read', rid, id, read, topics: takeTopics(id) })
  })

  const decode = (id: number, wire: WireInvocation, mirror: Mirror, cas: ContentAddressedStore, reads: Set<string>): ReducerInvocationInput => {
    if (wire.imports !== undefined) mirror.imports = wire.imports
    if (wire.builtins !== undefined) mirror.builtins = wire.builtins
    const hostReads = new HostReads(ask(id)), topicsRead = new Set<string>()
    topicsReadOf.set(id, topicsRead)
    const { topics, topicBindings } = callTopics(mirror, wire.topics, hostReads, topicsRead)
    const state = 'topic' in wire.state ? mirror.topics.get(wire.state.topic)!.value : wire.state.value
    // Proxies for the session callbacks the invocation offers; their answers last the whole call
    let hosted: Partial<ReducerInvocationInput> = {}
    if (wire.hostReads.length > 0) {
      for (const kind of wire.hostReads) {
        const proxy = (HOST_READ_PROXIES as Partial<Record<HostReadKind, (reads: HostReads) => Partial<ReducerInvocationInput>>>)[kind]
        if (proxy !== undefined) hosted = { ...hosted, ...proxy(hostReads) }
      }
    }
    return {
      ...wire.rest,
      ...hosted,
      imports: mirror.imports,
      builtins: mirror.builtins,
      ...(wire.bound ? { topicBindings } : {}),
      state,
      topics,
      authorityGrants: callGrants(wire.rest.tx?.author, wire.authorHolds, hostReads),
      cas,
      ...(wire.observeReads ? { onCasRead: (hash: string) => { reads.add(hash) } } : {}),
      // A function never crosses: the sets go back with the call's answer
      ...(wire.observeWorkingSets === true ? { onMachineWorkingSets: (sets: readonly MachineWorkingSet[]) => { workingSetsOf.set(id, sets) } } : {}),
    }
  }

  /** In process: run one call on the session's CAS; reply with value or error and reads (writes are already there). */
  const runLoopback = async (id: number, call: (reads: Set<string>) => Promise<unknown>): Promise<void> => {
    const reads = new Set<string>()
    let value: unknown, error: ReturnType<typeof toWireError> | undefined
    try { value = await call(reads) } catch (cause) { error = toWireError(cause) }
    post({ t: 'done', id, ...(error === undefined ? { value } : { error }), puts: [], reads: [...reads], ...lastTopics(id), ...takeWorkingSets(id), perf: {} })
  }

  /** Run one call with `cas` recording its writes (a job's durable ones too); reply with value or error, writes, reads, perf. */
  const run = async (id: number, cas: WorkerCas, call: (reads: Set<string>) => Promise<unknown>, job = false): Promise<void> => {
    current = id
    const recorded = new Map<string, WirePut>()
    const reads = new Set<string>()
    const durable: WireDurablePut[] = []
    cas.recorder = recorded
    if (job) cas.backing.durable = durable
    const batch = cas.beginBatch()
    let value: unknown, error: ReturnType<typeof toWireError> | undefined
    try {
      value = await call(reads)
    } catch (cause) {
      error = toWireError(cause)
    } finally {
      cas.recorder = null
      if (!job) cas.backing.durable = null
      // Keep what the call wrote cached for the next one (the store itself persists nothing). A job's goes with its
      // durable writes, compressed here and not on the session's thread
      await cas.flushBatch(batch).catch(() => cas.rollbackBatch(batch))
      cas.backing.durable = null
    }
    const perf = perfCounters()
    resetPerfCounters()
    for (const { partition, hash } of durable) recorded.delete(`${partition}:${hash}`)
    const puts = [...recorded.values()]
    const report = jets.take()
    post({ t: 'done', id, ...(error === undefined ? { value } : { error }), puts, ...(job ? { durable } : {}), reads: [...reads], ...lastTopics(id), ...takeWorkingSets(id), perf, ...(report === undefined ? {} : { jets: report }) },
      [...puts.map(put => put.bytes.buffer as ArrayBuffer), ...durable.map(put => put.bytes.buffer as ArrayBuffer)])
  }

  /** What runs a process loads with the first one. A worker tells its host of each program it compiled. */
  /** How long the host lets programs be kept after their last step, once it said so. */
  let keptIdleMs: number | undefined
  let continuationModule: Promise<typeof Continuations> | undefined
  const continuations = (): Promise<typeof Continuations> => {
    const loading = continuationModule ??= import('./wasm-continuation-prototype.js').then(module => {
      if (!loopback) {
        module.setWasmContinuationCompiledListener((moduleHash, compiled) => { post({ t: 'wasm-continuation', moduleHash, module: compiled }) })
        module.onWarmContinuations(kept => { post({ t: 'kept', ...kept }) })
      }
      if (keptIdleMs !== undefined) module.setWarmContinuationIdle(keptIdleMs)
      return module
    })
    // One that did not load is asked for again
    loading.catch(() => { if (continuationModule === loading) continuationModule = undefined })
    return loading
  }

  const handle = async (message: Exclude<ToWorker, { t: 'cas' }>): Promise<void> => {
    switch (message.t) {
      case 'sqlite':
        if (message.module !== sqliteModule) { sqliteModule = message.module; sqlite = null }
        return
      case 'wasm-continuation':
        (await continuations()).installCompiledWasmContinuation(message.moduleHash, message.module)
        return
      case 'keep':
        // One that has not run a program yet keeps none
        if (message.idleMs !== undefined) keptIdleMs = message.idleMs
        if (continuationModule === undefined) return
        if (message.idleMs !== undefined) (await continuations()).setWarmContinuationIdle(message.idleMs)
        if (message.bytes !== undefined) (await continuations()).freeWarmContinuations(message.bytes)
        return
      case 'merkle-memory':
        (await import('./wasi-proc-v3-quantum.js')).installStreamedMerkleMemory(message.rootHash, message.bytes, message.leafPages)
        return
      case 'open': {
        if (message.quickjs !== undefined) quickjs = message.quickjs
        const mirror: Mirror = { topics: new Map(), imports: {}, builtins: {} }
        let sandbox: QuickJsSandbox | Error
        try {
          // In process the session's own options open it, synchronously (so it is there for the next message)
          if (message.loopback === undefined) perfCount('reducer-worker.sandbox.open')
          sandbox = new QuickJsSandbox(message.loopback ?? await sandboxOptions(message.sid, message.options))
        } catch (error) {
          // Its invocations report the failure (a SQLite driver that did not load).
          sandbox = error instanceof Error ? error : new Error(String(error))
        }
        dispose(message.sid)
        sandboxes.set(message.sid, { sandbox, mirror })
        return
      }
      case 'close':
        dispose(message.sid)
        sandboxes.delete(message.sid)
        return
      case 'invoke': {
        const call = (cas: ContentAddressedStore, domains?: ReducerInvocationInput['domains']) => async (reads: Set<string>) => {
          const entry = sandboxes.get(message.sid)
          if (entry === undefined) throw new Error('SANDBOX_DISPOSED')
          if (entry.sandbox instanceof Error) throw entry.sandbox
          const decoded = decode(message.id, message.input, entry.mirror, cas, reads)
          if (message.input.domains !== true) return entry.sandbox.invoke(domains === undefined ? decoded : { ...decoded, domains })
          let asked = false
          const result = await entry.sandbox.invoke({ ...decoded, domains: {}, onDomainRead: () => { asked = true } })
          // Whatever the program made of not being told, it is no answer
          if (asked) throw Object.assign(new Error(`${DOMAINS_ELSEWHERE}: the query reads another domain`), { code: DOMAINS_ELSEWHERE })
          return result
        }
        if (message.loopback !== undefined) { await runLoopback(message.id, call(message.loopback.cas, message.loopback.domains)); return }
        const cas = casFor(message.cid)
        await jets.prepare(message.jets)
        await run(message.id, cas, call(cas))
        return
      }
      case 'compute': {
        // No sandbox, CAS or host read: the task is a pure function of its input
        // Its jets: the caller's own registry in process, those it sent on a worker
        let value: unknown, error: ReturnType<typeof toWireError> | undefined
        if (!loopback) await jets.prepare(message.jets)
        const env = loopback ? (message.loopback?.jets === undefined ? {} : { jets: message.loopback.jets }) : { jets }
        try { value = await runComputeTask(COMPUTE_TASKS, message.kind, message.input, env) } catch (cause) { error = toWireError(cause) }
        // In process its counters were counted where they belong; a worker reports its own
        let perf: Readonly<Record<string, number>> = {}
        const report = loopback ? undefined : jets.take()
        if (!loopback) { perf = perfCounters(); resetPerfCounters() }
        const task = COMPUTE_TASKS.get(message.kind)
        post({ t: 'done', id: message.id, ...(error === undefined ? { value } : { error }), puts: [], reads: [], perf, ...(report === undefined ? {} : { jets: report }) },
          loopback || error !== undefined ? [] : task?.transferOut?.(value) ?? [])
        return
      }
      case 'job': {
        // The job's session callbacks, as proxies asking the session (their answers last the job)
        let hosted: Partial<DerivationJobEnv> = {}
        if (message.hostReads.length > 0) {
          const hostReads = new HostReads(ask(message.id))
          for (const kind of message.hostReads) {
            const proxy = (JOB_READ_PROXIES as Partial<Record<HostReadKind, (reads: HostReads) => Partial<DerivationJobEnv>>>)[kind]
            if (proxy !== undefined) hosted = { ...hosted, ...proxy(hostReads) }
          }
        }
        const call = (cas: ContentAddressedStore, registry?: DerivationJobEnv['jetRegistry']) => async () => {
          const [{ runDerivationJob }] = await Promise.all([import('./derivation-job.js'), continuations()])
          return runDerivationJob(message.job, { ...hosted, cas, ...(registry === undefined ? {} : { jetRegistry: registry }), ...(options.processWorkers === undefined ? {} : { processWorkers: options.processWorkers }) })
        }
        if (message.loopback !== undefined) {
          // In process the session's jets apply, as in a bare sandbox; on a worker, those it sent
          const entry = sandboxes.get(message.sid)?.sandbox
          await runLoopback(message.id, call(message.loopback.cas, entry instanceof QuickJsSandbox ? entry.jetRegistry : undefined))
          return
        }
        const cas = casFor(message.cid)
        cas.backing.packsValues = message.packs === true
        await jets.prepare(message.jets)
        await run(message.id, cas, call(cas, jets), true)
        return
      }
    }
  }

  port.onMessage(raw => {
    const message = raw as ToWorker
    if (message.t === 'cas') {
      const resolve = gets.get(message.rid)
      gets.delete(message.rid)
      resolve?.(message.values)
      return
    }
    if (message.t === 'read') {
      const resolve = asks.get(message.rid)
      asks.delete(message.rid)
      resolve?.(message.reply)
      return
    }
    // Taken at once, not behind the running call: a call that asked for SQLite waits on this module
    if (message.t === 'sqlite') { void handle(message); return }
    // In process, calls run concurrently, as on a bare sandbox; messages are still taken in order
    if (loopback) { void handle(message).catch(() => undefined); return }
    tail = tail.then(() => handle(message)).catch(() => undefined)
  })
  // ML-DSA (signature-receipt tasks) compiles asynchronously, not on the first check
  if (!loopback) void preloadMLDSA65().catch(() => undefined)
  // Announce this worker: until then the host treats a failure as workers being unavailable here.
  post({ t: 'ready' })
}

/**
 * The in-process endpoint of a `WorkerReducerHost` (registered by `reducer-host-local.ts`): the
 * worker protocol served on the calling thread, so a host without threads runs the same code path
 * (messages, host reads, proxies, errors) with the session's own sandbox options and CAS.
 */
export function inProcessReducerEndpoint(): ReducerWorkerEndpoint {
  let toHost: ((message: unknown) => void) | undefined
  let toWorker: ((message: unknown) => void) | undefined
  let closed = false
  serveReducerWorker({
    postMessage: message => { queueMicrotask(() => { if (!closed) toHost?.(message) }) },
    onMessage: listener => { toWorker = listener },
  }, { loopback: true })
  return {
    postMessage: message => { queueMicrotask(() => { if (!closed) toWorker?.(message) }) },
    onMessage: listener => { toHost = listener },
    onError: () => undefined,
    terminate: () => { closed = true },
  }
}
