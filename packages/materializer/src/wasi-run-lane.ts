/**
 * A run lane: one one-shot `wasi-proc-v3` run on a thread of its own, which the device ends when
 * the run is aborted (docs/WASI_PROCESSES.md#stopping-a-runaway-program). Wasm cannot be
 * interrupted on the thread it runs on, and a program compiled to stop at fuel slices may have no
 * build here, so a run the device prepares with an `AbortSignal` runs on a worker of its own: an
 * abort terminates it and the run rejects with the signal's reason. The worker computes what the
 * run computes in process (the same code, the same content): it reads content from the session's
 * store, asks the session the run's topic queries, and hands back what it wrote with its answer.
 * (Local jets, which only make a run faster, stay on the session's thread.) A terminated worker
 * leaves nothing behind: it never wrote to the session's store, and the next run starts on a new
 * one. A run that ends gives its worker back for the next.
 */
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, type BytesStore, type BytesStoreEntry, type CasPartition } from '@chronolog/records'
import { fromWireError, parseCasStoreKey, toWireError, type ReducerWorkerEndpoint, type WireError } from './reducer-host.js'
import type { ReducerWorkerPort } from './reducer-worker.js'
import { executeWasiProcV3, type ProcTopicQueryFn, type WasiProcV3Descriptor, type WasiProcV3Reads } from './wasi-proc-v3.js'
import type { WasiProcessVerifierSource } from './wasi-process-verifier.js'

/** One run: what `executeWasiProcV3` takes, less what stays on the session's thread. */
export interface WasiRunJob {
  readonly cas: ContentAddressedStore
  readonly descriptor: WasiProcV3Descriptor
  readonly inputs: JsonValue
  readonly context: JsonValue
  readonly partition: CasPartition
  readonly drvHash?: string
  readonly auditMode?: boolean
  /** The process-proof verifier for `chronolog_proc.zk_verify` (its bytes and modules are copied to the worker). */
  readonly zkVerifier?: WasiProcessVerifierSource
  readonly queryTopic?: ProcTopicQueryFn
}

/** What a run answers (`executeWasiProcV3`). */
export interface WasiRunResult { readonly output: JsonValue; readonly reads: WasiProcV3Reads }

export interface WasiRunLane {
  /** Run `job` where `signal` stops it: it rejects with the signal's reason, at once, on abort. */
  run(job: WasiRunJob, signal: AbortSignal): Promise<WasiRunResult>
  /** Pre-spawn the idle worker so the first run does not pay worker boot/module-load latency. */
  warm?(): void
  /** Terminate the idle worker (runs in progress go on; their workers end with them). */
  close(): void
}

type ToRunWorker =
  | { readonly t: 'run'; readonly job: Omit<WasiRunJob, 'cas' | 'queryTopic'>; readonly queries: boolean; readonly sweepEpoch: bigint }
  | { readonly t: 'cas'; readonly rid: number; readonly values: readonly (Uint8Array | null)[] }
  | { readonly t: 'answer'; readonly rid: number; readonly answer?: unknown; readonly error?: string }

type FromRunWorker =
  | { readonly t: 'ready' }
  | { readonly t: 'get'; readonly rid: number; readonly keys: readonly string[] }
  | { readonly t: 'query'; readonly rid: number; readonly topic: string; readonly query: JsonValue }
  | { readonly t: 'done'; readonly writes: readonly BytesStoreEntry[]; readonly value?: WasiRunResult; readonly error?: WireError }

const MAX_LANE_CAS_CACHE_BYTES = 32 * 1024 * 1024
const PUBLIC_CAS_KEY = /^cas\/pub\/[0-9a-f]{64}$/u

/**
 * Bounded LRU cache of verified immutable public CAS raw bodies held inside an idle run-lane
 * worker across runs. Invalidated automatically whenever the owner's `cas.sweepEpoch` advances
 * (GC / node deletion), and terminated outright if a run aborts — so warm runs (`ls`, `cat`, `rg`,
 * `jq`, `js`, `git`) skip repeated `postMessage` fetches of `chronolog-shell.wasm` and VFS nodes.
 */
class LaneCasCache {
  readonly #map = new Map<string, Uint8Array>()
  #bytes = 0
  #sweepEpoch = -1n

  syncEpoch(epoch: bigint): void {
    if (epoch !== this.#sweepEpoch) {
      this.#map.clear()
      this.#bytes = 0
      this.#sweepEpoch = epoch
    }
  }

  get(key: string): Uint8Array | undefined {
    const hit = this.#map.get(key)
    if (hit === undefined) return undefined
    this.#map.delete(key)
    this.#map.set(key, hit)
    return hit
  }

  set(key: string, value: Uint8Array): void {
    if (!PUBLIC_CAS_KEY.test(key)) return
    const size = value.byteLength + 128
    if (size > MAX_LANE_CAS_CACHE_BYTES) return
    const existing = this.#map.get(key)
    if (existing !== undefined) {
      this.#bytes -= existing.byteLength + 128
      this.#map.delete(key)
    }
    while (this.#bytes + size > MAX_LANE_CAS_CACHE_BYTES && this.#map.size > 0) {
      const oldest = this.#map.keys().next().value!
      this.#bytes -= this.#map.get(oldest)!.byteLength + 128
      this.#map.delete(oldest)
    }
    this.#map.set(key, value)
    this.#bytes += size
  }
}

/** The worker's store for one run: reads hit the immutable public CAS LRU first, else go to the session; writes are buffered for one batched flush. */
class LaneStore implements BytesStore {
  readonly writes: BytesStoreEntry[] = []
  readonly #fetch: (keys: readonly string[]) => Promise<readonly (Uint8Array | null)[]>
  readonly #cache: LaneCasCache
  constructor(fetch: (keys: readonly string[]) => Promise<readonly (Uint8Array | null)[]>, cache: LaneCasCache) {
    this.#fetch = fetch
    this.#cache = cache
  }
  async get(key: string): Promise<Uint8Array | null> {
    const cached = this.#cache.get(key)
    if (cached !== undefined) return cached
    const val = (await this.#fetch([key]))[0] ?? null
    if (val !== null) this.#cache.set(key, val)
    return val
  }
  async getMany(keys: readonly string[]): Promise<readonly (Uint8Array | null)[]> {
    const out: (Uint8Array | null)[] = Array.from({ length: keys.length }, () => null)
    const missingKeys: string[] = []
    const missingIdx: number[] = []
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i]!
      const cached = this.#cache.get(k)
      if (cached !== undefined) out[i] = cached
      else { missingKeys.push(k); missingIdx.push(i) }
    }
    if (missingKeys.length > 0) {
      const fetched = await this.#fetch(missingKeys)
      for (let j = 0; j < missingKeys.length; j++) {
        const val = fetched[j] ?? null
        if (val !== null) this.#cache.set(missingKeys[j]!, val)
        out[missingIdx[j]!] = val
      }
    }
    return out
  }
  async put(key: string, value: Uint8Array): Promise<void> { this.writes.push({ key, value: value.slice() }) }
  async putMany(entries: readonly BytesStoreEntry[]): Promise<void> { for (const e of entries) this.writes.push({ key: e.key, value: e.value.slice() }) }
}

/**
 * The worker's side: answer each `run`, one at a time. Each run gets a store of its own (it reads
 * what the session's store holds, nothing an earlier run left); compiled programs and immutable
 * public CAS bodies stay cached until the owner's `sweepEpoch` advances.
 */
export function serveWasiRunWorker(port: ReducerWorkerPort): void {
  const pending = new Map<number, (message: ToRunWorker) => void>()
  const casCache = new LaneCasCache()
  let nextRid = 0
  const ask = (message: FromRunWorker & { readonly rid: number }): Promise<ToRunWorker> =>
    new Promise(resolve => { pending.set(message.rid, resolve); port.postMessage(message) })
  const run = async (message: Extract<ToRunWorker, { t: 'run' }>): Promise<FromRunWorker> => {
    casCache.syncEpoch(message.sweepEpoch)
    const store = new LaneStore(async keys => {
      const reply = await ask({ t: 'get', rid: ++nextRid, keys })
      return reply.t === 'cas' ? reply.values : keys.map(() => null)
    }, casCache)
    // Not partial: a node is absent exactly when the session's store lacks it, as on its thread.
    const cas = new ContentAddressedStore({ store })
    const queryTopic: ProcTopicQueryFn | undefined = message.queries ? async (topic, query) => {
      const reply = await ask({ t: 'query', rid: ++nextRid, topic, query })
      if (reply.t !== 'answer' || reply.error !== undefined) throw new Error(reply.t === 'answer' ? reply.error : 'WASI_RUN_LANE_QUERY')
      return reply.answer as Awaited<ReturnType<ProcTopicQueryFn>>
    } : undefined
    const batch = cas.beginBatch()
    try {
      const value = await executeWasiProcV3({ ...message.job, cas, ...(queryTopic !== undefined ? { queryTopic } : {}) })
      await cas.flushBatch(batch)
      await cas.looseSettled
      for (const entry of store.writes) casCache.set(entry.key, entry.value)
      return { t: 'done', writes: store.writes, value }
    } catch (error) {
      cas.rollbackBatch(batch)
      return { t: 'done', writes: [], error: toWireError(error) }
    }
  }
  let tail = Promise.resolve()
  port.onMessage(raw => {
    const message = raw as ToRunWorker
    if (message.t !== 'run') {
      const resolve = pending.get(message.rid)
      pending.delete(message.rid)
      resolve?.(message)
      return
    }
    tail = tail.then(async () => { port.postMessage(await run(message)) })
  })
  port.postMessage({ t: 'ready' } satisfies FromRunWorker)
}

/** One worker of a lane, and the run it serves. */
interface LaneWorker {
  readonly endpoint: ReducerWorkerEndpoint
  readonly ready: Promise<void>
  /** Where the current run's messages go (none while idle). */
  serve: ((message: FromRunWorker) => void) | null
  /** Fails the current run when the worker dies. */
  fail: ((error: Error) => void) | null
  dead: boolean
}

/**
 * The session's side. A run takes the idle worker, or a new one from `spawn`, and gives it back
 * when it ends; an aborted run's worker is terminated, so the next run starts on a new one. At
 * most one idle worker is kept (warm: its compiled programs stay cached).
 */
export function createWasiRunLane(spawn: () => ReducerWorkerEndpoint): WasiRunLane {
  let idle: LaneWorker | null = null
  const start = (): LaneWorker => {
    const endpoint = spawn()
    let ready!: () => void
    const worker: LaneWorker = { endpoint, ready: new Promise(resolve => { ready = resolve }), serve: null, fail: null, dead: false }
    endpoint.onError?.(error => {
      worker.dead = true
      if (idle === worker) idle = null
      worker.fail?.(new Error(`WASI_RUN_LANE_FAILED: ${error.message}`))
    })
    endpoint.onMessage(raw => {
      const message = raw as FromRunWorker
      if (message.t === 'ready') ready()
      else worker.serve?.(message)
    })
    return worker
  }
  const end = (worker: LaneWorker): void => {
    worker.dead = true
    worker.endpoint.setBusy?.(false)
    try { void Promise.resolve(worker.endpoint.terminate()).catch(() => undefined) } catch { /* already gone */ }
  }
  const release = (worker: LaneWorker): void => {
    worker.serve = null
    worker.fail = null
    if (worker.dead) return
    worker.endpoint.setBusy?.(false)
    if (idle === null) idle = worker
    else end(worker)
  }
  return {
    run(job, signal) {
      signal.throwIfAborted()
      const { cas, queryTopic, ...rest } = job
      const worker = idle ?? start()
      idle = null
      worker.endpoint.setBusy?.(true)
      return new Promise((resolve, reject) => {
        let finished = false
        const settle = (outcome: () => void, keep: boolean): void => {
          if (finished) return
          finished = true
          signal.removeEventListener('abort', onAbort)
          if (keep) release(worker)
          else end(worker)
          outcome()
        }
        // The run stops where it is: its worker ends, and with it all the run computed.
        const onAbort = (): void => { settle(() => { reject(signal.reason) }, false) }
        signal.addEventListener('abort', onAbort, { once: true })
        worker.fail = error => { settle(() => { reject(error) }, false) }
        if (worker.dead) { worker.fail(new Error('WASI_RUN_LANE_FAILED: worker gone')); return }
        worker.serve = message => {
          if (finished) return
          if (message.t === 'get') {
            void (async () => {
              const values = await Promise.all(message.keys.map(key => {
                const parsed = parseCasStoreKey(key)
                return parsed === null ? Promise.resolve(null) : cas.getRaw(parsed.hash, parsed.partition).catch(() => null)
              }))
              if (!finished) worker.endpoint.postMessage({ t: 'cas', rid: message.rid, values } satisfies ToRunWorker)
            })()
          } else if (message.t === 'query') {
            void (async () => {
              let reply: ToRunWorker
              try {
                reply = { t: 'answer', rid: message.rid, answer: await queryTopic!(message.topic, message.query) }
              } catch (error) {
                reply = { t: 'answer', rid: message.rid, error: error instanceof Error ? error.message : String(error) }
              }
              if (!finished) worker.endpoint.postMessage(reply)
            })()
          } else if (message.t === 'done') {
            void (async () => {
              // What the run wrote reaches the session's store in one batched transaction before its answer.
              const items: { readonly hash: string; readonly bytes: Uint8Array; readonly partition: CasPartition }[] = []
              for (const { key, value } of message.writes) {
                const parsed = parseCasStoreKey(key)
                if (parsed !== null) items.push({ hash: parsed.hash, bytes: value, partition: parsed.partition })
              }
              if (items.length > 0) await cas.putManyVerified(items)
              settle(() => {
                if (message.value !== undefined) resolve(message.value)
                else reject(fromWireError(message.error ?? { kind: 'error', name: 'Error', message: 'WASI_RUN_LANE_FAILED' }))
              }, true)
            })().catch((error: unknown) => { settle(() => { reject(error) }, false) })
          }
        }
        void worker.ready.then(() => {
          if (!finished) worker.endpoint.postMessage({ t: 'run', job: rest, queries: queryTopic !== undefined, sweepEpoch: cas.sweepEpoch } satisfies ToRunWorker)
        })
      })
    },
    warm() {
      if (idle === null) idle = start()
    },
    close() {
      const worker = idle
      idle = null
      if (worker !== null) end(worker)
    },
  }
}
