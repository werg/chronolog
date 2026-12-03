/**
 * The reducer worker's side of the `WorkerReducerHost` protocol (reducer-host.ts,
 * docs/KERNEL_WORKER.md). It holds caches only: one `QuickJsSandbox` per session kernel, a CAS per
 * session CAS that reads through to the session, and the topic states each sandbox was last sent.
 * Invocations run one at a time in arrival order; CAS replies are handled as they arrive.
 */
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, type BytesStore, type BytesStoreEntry, type CasPartition } from '@chronolog/records'
import { PortableExecutionReader, type ExecutionStateView } from './execution-state.js'
import { QuickJsSandbox, type QuickJsSandboxOptions, type ReducerInvocationInput, type SqliteBuiltinDriver } from './quickjs-sandbox.js'
import { toWireError, type FromWorker, type ToWorker, type WireInvocation, type WirePut, type WireSandboxOptions, type WireTopics, type WireView } from './reducer-host.js'

/** The worker's end of its channel (`self` in a browser Worker, `parentPort` in Node). */
export interface ReducerWorkerPort {
  postMessage(message: unknown, transfer?: readonly ArrayBuffer[]): void
  onMessage(listener: (message: unknown) => void): void
}

export interface ServeReducerWorkerOptions {
  /** Build the SQLite-CAS driver from the module the session posted (null: the worker's own default). */
  readonly loadSqliteDriver?: (module: WebAssembly.Module | null) => Promise<SqliteBuiltinDriver>
  /** Byte bound of each worker CAS cache (default 48 MiB). */
  readonly cacheBytes?: number
}

/** Keeps at most this many session CAS caches (a session uses one or two; scratch replays add more). */
const MAX_CAS = 4

/** Reads go to the session; writes are kept by the session (this store never persists anything). */
class SessionBackedStore implements BytesStore {
  readonly #fetch: (keys: readonly string[]) => Promise<readonly (Uint8Array | null)[]>
  constructor(fetch: (keys: readonly string[]) => Promise<readonly (Uint8Array | null)[]>) { this.#fetch = fetch }
  async get(key: string): Promise<Uint8Array | null> { return (await this.#fetch([key]))[0] ?? null }
  getMany(keys: readonly string[]): Promise<readonly (Uint8Array | null)[]> { return this.#fetch(keys) }
  async put(): Promise<void> { /* the session already holds it */ }
  async putMany(_entries: readonly BytesStoreEntry[]): Promise<void> { /* the session already holds it */ }
}

/** The worker's CAS for one session CAS: records every `putSync` of the running call. */
class WorkerCas extends ContentAddressedStore {
  recorder: Map<string, WirePut> | null = null

  override putSync(bytes: Uint8Array, links: readonly string[] = [], partition: CasPartition = 'private'): string {
    const hash = super.putSync(bytes, links, partition)
    const key = `${partition}:${hash}`
    if (this.recorder !== null && !this.recorder.has(key)) this.recorder.set(key, { bytes: bytes.slice(), links: [...links], partition })
    return hash
  }
}

interface Mirror {
  readonly topics: Map<string, JsonValue>
  keys: readonly string[]
  readonly capTopics: Map<string, JsonValue>
  capKeys: readonly string[]
  imports: ReducerInvocationInput['imports']
  builtins: ReducerInvocationInput['builtins']
  topicBindings: ReducerInvocationInput['topicBindings'] | undefined
}

function applyTopics(map: Map<string, JsonValue>, keys: readonly string[], wire: WireTopics): { readonly record: Record<string, JsonValue>; readonly keys: readonly string[] } {
  for (const name of wire.del) map.delete(name)
  for (const [name, value] of wire.set) map.set(name, value)
  const order = wire.keys ?? keys
  const record: Record<string, JsonValue> = {}
  for (const name of order) record[name] = map.get(name)!
  return { record, keys: order }
}

export function serveReducerWorker(port: ReducerWorkerPort, options: ServeReducerWorkerOptions = {}): void {
  const sandboxes = new Map<number, { readonly sandbox: QuickJsSandbox | Error; readonly mirror: Mirror }>()
  const dispose = (sid: number): void => { const old = sandboxes.get(sid)?.sandbox; if (old instanceof QuickJsSandbox) old.dispose() }
  const stores = new Map<number, WorkerCas>()
  const gets = new Map<number, (values: readonly (Uint8Array | null)[]) => void>()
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
    cas = new WorkerCas({ store, maxCacheBytes: options.cacheBytes ?? 48 * 1024 * 1024 })
    cas.markPartial()
    stores.set(cid, cas)
    while (stores.size > MAX_CAS) stores.delete(stores.keys().next().value!)
    return cas
  }

  const driver = (): Promise<SqliteBuiltinDriver> => {
    if (options.loadSqliteDriver === undefined) return Promise.reject(new Error('REDUCER_WORKER_SQLITE_UNAVAILABLE'))
    const loader = options.loadSqliteDriver
    const loading = sqlite ??= loader(sqliteModule)
    void loading.catch(() => { if (sqlite === loading) sqlite = null })
    return loading
  }

  const sandboxOptions = async (wire: WireSandboxOptions): Promise<QuickJsSandboxOptions> => ({
    ...(quickjs === undefined ? {} : { wasmModule: quickjs }),
    ...(wire.sqlite ? { sqliteDriver: await driver() } : {}),
    ...(wire.watchdogMs === undefined ? {} : { watchdogMs: wire.watchdogMs }),
    ...(wire.unmeteredWatchdogMs === undefined ? {} : { unmeteredWatchdogMs: wire.unmeteredWatchdogMs }),
    ...(wire.vmImages === undefined ? {} : { vmImages: wire.vmImages }),
    ...(wire.nestedQueryMemo === undefined ? {} : { nestedQueryMemo: wire.nestedQueryMemo }),
  })

  const view = (cas: ContentAddressedStore, wire: WireView | null): ExecutionStateView | null => wire === null ? null : {
    partitions: wire.partitions.map(item => 'root' in item ? item : { id: item.id, live: new PortableExecutionReader(cas, item.id, item.portable) }),
  }

  const decode = (wire: WireInvocation, mirror: Mirror, cas: WorkerCas, reads: Set<string>): ReducerInvocationInput => {
    if (wire.imports !== undefined) mirror.imports = wire.imports
    if (wire.builtins !== undefined) mirror.builtins = wire.builtins
    if (wire.topicBindings !== undefined) mirror.topicBindings = wire.topicBindings ?? undefined
    const topics = applyTopics(mirror.topics, mirror.keys, wire.topics)
    mirror.keys = topics.keys
    let capabilityView: ReducerInvocationInput['capabilityView']
    if (wire.capabilityView !== undefined) {
      const cap = applyTopics(mirror.capTopics, mirror.capKeys, wire.capabilityView.topics)
      mirror.capKeys = cap.keys
      capabilityView = { ...wire.capabilityView, topics: cap.record, executionState: view(cas, wire.capabilityView.executionState) }
    }
    const state = 'topic' in wire.state ? topics.record[wire.state.topic]! : wire.state.value
    return {
      ...wire.rest,
      imports: mirror.imports,
      builtins: mirror.builtins,
      ...(mirror.topicBindings === undefined ? {} : { topicBindings: mirror.topicBindings }),
      ...(capabilityView === undefined ? {} : { capabilityView }),
      state,
      topics: topics.record,
      executionState: view(cas, wire.executionState),
      cas,
      ...(wire.observeReads ? { onCasRead: (hash: string) => { reads.add(hash) } } : {}),
    }
  }

  /** Run one call with `cas` recording its writes; reply with value or error, writes, reads, perf. */
  const run = async (id: number, cas: WorkerCas, call: (reads: Set<string>) => Promise<unknown>): Promise<void> => {
    current = id
    const recorded = new Map<string, WirePut>()
    const reads = new Set<string>()
    cas.recorder = recorded
    const batch = cas.beginBatch()
    let value: unknown, error: ReturnType<typeof toWireError> | undefined
    try {
      value = await call(reads)
    } catch (cause) {
      error = toWireError(cause)
    } finally {
      cas.recorder = null
      // Keep what the call wrote cached for the next one (the store itself persists nothing).
      await cas.flushBatch(batch).catch(() => cas.rollbackBatch(batch))
    }
    const perf = perfCounters()
    resetPerfCounters()
    const puts = [...recorded.values()]
    post({ t: 'done', id, ...(error === undefined ? { value } : { error }), puts, reads: [...reads], perf }, puts.map(put => put.bytes.buffer as ArrayBuffer))
  }

  const handle = async (message: Exclude<ToWorker, { t: 'cas' }>): Promise<void> => {
    switch (message.t) {
      case 'sqlite':
        if (message.module !== sqliteModule) { sqliteModule = message.module; sqlite = null }
        return
      case 'open': {
        if (message.quickjs !== undefined) quickjs = message.quickjs
        const mirror: Mirror = { topics: new Map(), keys: [], capTopics: new Map(), capKeys: [], imports: {}, builtins: {}, topicBindings: undefined }
        let sandbox: QuickJsSandbox | Error
        try {
          sandbox = new QuickJsSandbox(await sandboxOptions(message.options))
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
        const cas = casFor(message.cid)
        await run(message.id, cas, async reads => {
          const entry = sandboxes.get(message.sid)
          if (entry === undefined) throw new Error('SANDBOX_DISPOSED')
          if (entry.sandbox instanceof Error) throw entry.sandbox
          return entry.sandbox.invoke(decode(message.input, entry.mirror, cas, reads))
        })
        return
      }
      case 'verify': {
        if (message.quickjs !== undefined) quickjs = message.quickjs
        const cas = casFor(message.cid)
        await run(message.id, cas, async () => {
          const { verifyReplayStep } = await import('./replay-steps.js')
          return verifyReplayStep({ cas, proof: message.proof, derivation: message.derivation, fuelBudget: message.fuelBudget, sandboxOptions: await sandboxOptions(message.options) })
        })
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
    tail = tail.then(() => handle(message)).catch(() => undefined)
  })
  // Announce this worker: until then the host treats a failure as workers being unavailable here.
  post({ t: 'ready' })
}
