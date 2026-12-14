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
  /** Terminate the idle worker (runs in progress go on; their workers end with them). */
  close(): void
}

type ToRunWorker =
  | { readonly t: 'run'; readonly job: Omit<WasiRunJob, 'cas' | 'queryTopic'>; readonly queries: boolean }
  | { readonly t: 'cas'; readonly rid: number; readonly values: readonly (Uint8Array | null)[] }
  | { readonly t: 'answer'; readonly rid: number; readonly answer?: unknown; readonly error?: string }

type FromRunWorker =
  | { readonly t: 'ready' }
  | { readonly t: 'get'; readonly rid: number; readonly keys: readonly string[] }
  | { readonly t: 'query'; readonly rid: number; readonly topic: string; readonly query: JsonValue }
  | { readonly t: 'done'; readonly writes: readonly BytesStoreEntry[]; readonly value?: WasiRunResult; readonly error?: WireError }

/** The worker's store for one run: reads go to the session, writes are kept for the answer. */
class LaneStore implements BytesStore {
  readonly writes: BytesStoreEntry[] = []
  readonly #fetch: (keys: readonly string[]) => Promise<readonly (Uint8Array | null)[]>
  constructor(fetch: (keys: readonly string[]) => Promise<readonly (Uint8Array | null)[]>) { this.#fetch = fetch }
  async get(key: string): Promise<Uint8Array | null> { return (await this.#fetch([key]))[0] ?? null }
  getMany(keys: readonly string[]): Promise<readonly (Uint8Array | null)[]> { return this.#fetch(keys) }
  async put(key: string, value: Uint8Array): Promise<void> { this.writes.push({ key, value: value.slice() }) }
  async putMany(entries: readonly BytesStoreEntry[]): Promise<void> { for (const e of entries) this.writes.push({ key: e.key, value: e.value.slice() }) }
}

/**
 * The worker's side: answer each `run`, one at a time. Each run gets a store of its own (it reads
 * what the session's store holds, nothing an earlier run left); compiled programs stay cached.
 */
export function serveWasiRunWorker(port: ReducerWorkerPort): void {
  const pending = new Map<number, (message: ToRunWorker) => void>()
  let nextRid = 0
  const ask = (message: FromRunWorker & { readonly rid: number }): Promise<ToRunWorker> =>
    new Promise(resolve => { pending.set(message.rid, resolve); port.postMessage(message) })
  const run = async (message: Extract<ToRunWorker, { t: 'run' }>): Promise<FromRunWorker> => {
    const store = new LaneStore(async keys => {
      const reply = await ask({ t: 'get', rid: ++nextRid, keys })
      return reply.t === 'cas' ? reply.values : keys.map(() => null)
    })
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
              const values: (Uint8Array | null)[] = []
              for (const key of message.keys) {
                const parsed = parseCasStoreKey(key)
                values.push(parsed === null ? null : await cas.getRaw(parsed.hash, parsed.partition).catch(() => null))
              }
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
              // What the run wrote reaches the session's store before its answer, which names it.
              for (const { key, value } of message.writes) {
                const parsed = parseCasStoreKey(key)
                if (parsed !== null) await cas.putRaw(parsed.hash, value, parsed.partition)
              }
              settle(() => {
                if (message.value !== undefined) resolve(message.value)
                else reject(fromWireError(message.error ?? { kind: 'error', name: 'Error', message: 'WASI_RUN_LANE_FAILED' }))
              }, true)
            })().catch((error: unknown) => { settle(() => { reject(error) }, false) })
          }
        }
        void worker.ready.then(() => {
          if (!finished) worker.endpoint.postMessage({ t: 'run', job: rest, queries: queryTopic !== undefined } satisfies ToRunWorker)
        })
      })
    },
    close() {
      const worker = idle
      idle = null
      if (worker !== null) end(worker)
    },
  }
}
