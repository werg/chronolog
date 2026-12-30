/** The worker's side of a run lane (wasi-run-lane.ts), loaded by a run-lane worker. */
import { ContentAddressedStore, type BytesStore, type BytesStoreEntry } from '@chronolog/records'
import { fromWireError, toWireError } from './reducer-host.js'
import type { ProcessWorkers } from './process-workers.js'
import type { ReducerWorkerPort } from './reducer-worker.js'
import type { ProcTopicQueryFn } from './wasi-proc-v3.js'
import type { FromRunWorker, ToRunWorker } from './wasi-run-lane.js'

/**
 * The worker's store: reads go to the session's store; writes are buffered for one batched flush
 * at the end of each run (`takeWrites`). The worker's content store over it keeps what runs read
 * in memory, checked, as the session's own store does.
 */
class LaneStore implements BytesStore {
  #writes: BytesStoreEntry[] = []
  readonly #fetch: (keys: readonly string[]) => Promise<readonly (Uint8Array | null)[]>
  constructor(fetch: (keys: readonly string[]) => Promise<readonly (Uint8Array | null)[]>) {
    this.#fetch = fetch
  }
  async get(key: string): Promise<Uint8Array | null> { return (await this.#fetch([key]))[0] ?? null }
  async getMany(keys: readonly string[]): Promise<readonly (Uint8Array | null)[]> { return this.#fetch(keys) }
  async put(key: string, value: Uint8Array): Promise<void> { this.#writes.push({ key, value }) }
  async putMany(entries: readonly BytesStoreEntry[]): Promise<void> { for (const e of entries) this.#writes.push({ key: e.key, value: e.value }) }
  /** What the run wrote since the last call. */
  takeWrites(): BytesStoreEntry[] {
    const writes = this.#writes
    this.#writes = []
    return writes
  }
}

/**
 * The worker's side: answer each `run`, one at a time. Runs share one content store, which reads
 * what the session's store holds, for as long as that is the same store (`storeId`: the session's
 * read cache identity, which a discarded batch renews) and it has deleted nothing (`sweepEpoch`);
 * otherwise, and after a run that failed, the next run starts on a new one. What a run wrote is
 * in the session's store before the next run starts (the session stores it, or ends this worker),
 * so a run reads exactly what it would read on the session's thread. `workers`: where processes of
 * a run may compute while others do (`process-workers.ts`).
 */
export function serveWasiRunWorker(port: ReducerWorkerPort, workers?: ProcessWorkers): void {
  // Loads while the first run is on its way; one that did not load is asked for again by the next
  import('./wasi-proc-v3.js').catch(() => undefined)
  const pending = new Map<number, (message: ToRunWorker) => void>()
  let shared: { readonly storeId: number; readonly sweepEpoch: bigint; readonly store: LaneStore; readonly cas: ContentAddressedStore } | null = null
  let nextRid = 0
  const ask = (message: FromRunWorker & { readonly rid: number }): Promise<ToRunWorker> =>
    new Promise(resolve => {
      pending.set(message.rid, resolve)
      try { port.postMessage(message) }
      catch (error) { pending.delete(message.rid); throw error }
    })
  const fetch = async (keys: readonly string[]): Promise<readonly (Uint8Array | null)[]> => {
    const reply = await ask({ t: 'get', rid: ++nextRid, keys })
    if (reply.t !== 'cas' || reply.values.length !== keys.length) throw new Error('WASI_RUN_LANE_INVALID_CAS_REPLY')
    return reply.values
  }
  const run = async (message: Extract<ToRunWorker, { t: 'run' }>): Promise<FromRunWorker> => {
    if (shared === null || shared.storeId !== message.storeId || shared.sweepEpoch !== message.sweepEpoch) {
      const store = new LaneStore(fetch)
      // Not partial: a node is absent exactly when the session's store lacks it, as on its thread.
      const cas = new ContentAddressedStore({ store })
      if (workers !== undefined) cas.setOffload(workers.casOffload())
      // Held for the store's life: what each run loads (the trees it reads whole included) stays,
      // checked, for the next, up to the store's cache bound (`maxCacheBytes`) after a run.
      cas.retainReads()
      shared = { storeId: message.storeId, sweepEpoch: message.sweepEpoch, store, cas }
    }
    const { store, cas } = shared
    const queryTopic: ProcTopicQueryFn | undefined = message.queries ? async (topic, query) => {
      const reply = await ask({ t: 'query', rid: ++nextRid, topic, query })
      if (reply.t !== 'answer') throw new Error('WASI_RUN_LANE_QUERY')
      if (reply.error !== undefined) throw fromWireError(reply.error)
      return reply.answer as Awaited<ReturnType<ProcTopicQueryFn>>
    } : undefined
    const batch = cas.beginBatch()
    try {
      const { executeWasiProcV3 } = await import('./wasi-proc-v3.js')
      const value = await executeWasiProcV3({
        ...message.job,
        cas,
        ...(queryTopic !== undefined ? { queryTopic } : {}),
        ...(workers !== undefined ? { workers } : {}),
      })
      await cas.flushBatch(batch)
      await cas.assertStored()
      return { t: 'done', writes: store.takeWrites(), value }
    } catch (error) {
      cas.rollbackBatch(batch)
      // What it held may include writes the session never receives
      shared = null
      return { t: 'done', writes: [], error: toWireError(error) }
    }
  }
  let tail = Promise.resolve()
  port.onMessage(raw => {
    const message = raw as ToRunWorker
    if (message.t === 'prove') {
      void import('./wasm-native-prover.js').then(({ proveWasmNative }) => proveWasmNative(message.asked)).then(
        value => { port.postMessage({ t: 'proved', value } satisfies FromRunWorker) },
        (error: unknown) => { port.postMessage({ t: 'proved', error: toWireError(error) } satisfies FromRunWorker) })
      return
    }
    if (message.t !== 'run') {
      const resolve = pending.get(message.rid)
      pending.delete(message.rid)
      resolve?.(message)
      return
    }
    tail = tail.then(async () => {
      const done = await run(message)
      const transfer: ArrayBuffer[] = []
      if (done.t === 'done' && done.writes.length > 0) {
        const seen = new Set<ArrayBuffer>()
        for (const { value } of done.writes) {
          if (value.buffer instanceof ArrayBuffer && value.byteOffset === 0 && value.byteLength === value.buffer.byteLength && !seen.has(value.buffer)) {
            seen.add(value.buffer)
            transfer.push(value.buffer)
          }
        }
      }
      port.postMessage(done, transfer)
    })
  })
  port.postMessage({ t: 'ready' } satisfies FromRunWorker)
}
