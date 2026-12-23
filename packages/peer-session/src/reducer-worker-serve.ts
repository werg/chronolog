/**
 * The reducer worker (docs/KERNEL_WORKER.md) with Chronolog's SQLite-CAS driver: served from a
 * Node `worker_threads` port (`reducer-worker.ts`) or a browser dedicated Worker scope (a nested
 * Worker that `serveTabWorkerOwner` recognises by its name). The same script serves a run lane
 * (`createWasiRunLane`) when started as one: named `chronolog-reducer:run`, or given
 * `workerData: { lane: 'run' }` in Node.
 */
import { serveReducerWorker, type ReducerWorkerPort } from '@chronolog/materializer/reducer-worker'
import { serveWasiRunWorker } from '@chronolog/materializer/wasi-run-lane'

/** The lane name a run-lane worker is started with. */
export const RUN_LANE = 'run'

export function serveReducerWorkerPort(port: ReducerWorkerPort, lane?: string): void {
  if (lane === RUN_LANE) { serveWasiRunWorker(port); return }
  serveReducerWorker(port, {
    async loadSqliteDriver(module) {
      const { createSqliteCasDriver } = await import(/*! @chronolog-lazy */ 'chronolog-db')
      return createSqliteCasDriver(module === null ? {} : { wasmModule: module })
    },
  })
}

/** A dedicated Worker's global scope, as the reducer worker uses it. */
export interface ReducerWorkerScope {
  postMessage(message: unknown, transfer: Transferable[]): void
  addEventListener(type: 'message', listener: (event: MessageEvent) => void): void
}

export function serveReducerWorkerScope(scope: ReducerWorkerScope): void {
  const name = (scope as { readonly name?: unknown }).name
  serveReducerWorkerPort({
    postMessage: (message, transfer) => { scope.postMessage(message, transfer === undefined ? [] : [...transfer]) },
    onMessage: listener => { scope.addEventListener('message', event => { listener(event.data) }) },
  }, typeof name === 'string' && name.startsWith('chronolog-reducer:') ? name.slice('chronolog-reducer:'.length) : undefined)
}
