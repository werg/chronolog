/**
 * The reducer worker (docs/KERNEL_WORKER.md) with Chronolog's SQLite-CAS driver: served from a
 * Node `worker_threads` port (`reducer-worker.ts`) or a browser dedicated Worker scope (a nested
 * Worker that `serveTabWorkerOwner` recognises by its name). The same script serves a run lane
 * (`createWasiRunLane`) when started as one: named `chronolog-reducer:run`, or given
 * `workerData: { lane: 'run' }` in Node. Lane `process` computes for the processes of a run, which
 * the worker that has the run starts for them (`createProcessWorkers`).
 */
import { createProcessWorkers, serveProcessWorker, type ProcessWorkers } from '@chronolog/materializer/process-workers'
import type { ReducerWorkerEndpoint } from '@chronolog/materializer/reducer-host'
import { serveReducerWorker, type ReducerWorkerPort } from '@chronolog/materializer/reducer-worker'
import { browserReducerEndpoint } from './reducer-endpoints.js'

/** The lane name a run-lane worker is started with. */
export const RUN_LANE = 'run'
/** And one that computes for the processes of a run. */
export const PROCESS_LANE = 'process'

/** `again`: starts another worker of this script for a lane, where a worker can. `most`: how many for the processes of its runs. */
export function serveReducerWorkerPort(port: ReducerWorkerPort, lane?: string, again?: (lane: string) => ReducerWorkerEndpoint, most?: number): void {
  if (lane === PROCESS_LANE) { serveProcessWorker(port); return }
  const processWorkers = again === undefined ? undefined : tabProcessWorkers(again, most)
  if (lane === RUN_LANE) {
    // Nothing is posted here before this lane says it is ready. Code that did not load ends the worker, which fails its run
    void import('../../materializer/src/wasi-run-serve.js').then(
      ({ serveWasiRunWorker }) => { serveWasiRunWorker(port, processWorkers) },
      (error: unknown) => { setTimeout(() => { throw error }, 0) })
    return
  }
  serveReducerWorker(port, {
    ...(processWorkers === undefined ? {} : { processWorkers }),
    async loadSqliteDriver(module, extra) {
      const { createSqliteCasDriver } = await import(/*! @chronolog-lazy */ 'chronolog-db')
      return createSqliteCasDriver({ ...(module === null ? {} : { wasmModule: module }), ...extra })
    },
  })
}

/** Tabs share the browser's memory. */
const BROWSER_MOST_PROCESS_WORKERS = 3

/** A tab's helpers for the runs of one thread. `spawn` starts another worker of the script for a lane. */
export const tabProcessWorkers = (spawn: (lane: string) => ReducerWorkerEndpoint, most = BROWSER_MOST_PROCESS_WORKERS): ProcessWorkers =>
  createProcessWorkers(() => spawn(PROCESS_LANE), { most })

/** A dedicated Worker's global scope, as the reducer worker uses it. */
export interface ReducerWorkerScope {
  postMessage(message: unknown, transfer: Transferable[]): void
  addEventListener(type: 'message', listener: (event: MessageEvent) => void): void
}

export function serveReducerWorkerScope(scope: ReducerWorkerScope): void {
  const { name, location } = scope as { readonly name?: unknown; readonly location?: { readonly href: string } }
  serveReducerWorkerPort({
    postMessage: (message, transfer) => { scope.postMessage(message, transfer === undefined ? [] : [...transfer]) },
    onMessage: listener => { scope.addEventListener('message', event => { listener(event.data) }) },
  }, typeof name === 'string' && name.startsWith('chronolog-reducer:') ? name.slice('chronolog-reducer:'.length) : undefined,
  // A page's worker may start others in every browser that has `WebAssembly.Suspending`
  typeof Worker === 'undefined' || location === undefined ? undefined : lane => browserReducerEndpoint(new Worker(location.href, { type: 'module', name: `chronolog-reducer:${lane}` })))
}
