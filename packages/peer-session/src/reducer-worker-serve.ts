/**
 * The reducer worker (docs/KERNEL_WORKER.md) with Chronolog's SQLite-CAS driver: served from a
 * Node `worker_threads` port (`reducer-worker.ts`) or a browser dedicated Worker scope (a nested
 * Worker that `serveTabWorkerOwner` recognises by its name).
 */
import { serveReducerWorker, type ReducerWorkerPort } from '@chronolog/materializer'

export function serveReducerWorkerPort(port: ReducerWorkerPort): void {
  serveReducerWorker(port, {
    async loadSqliteDriver(module) {
      const { createSqliteCasDriver } = await import('chronolog-db')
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
  serveReducerWorkerPort({
    postMessage: (message, transfer) => { scope.postMessage(message, transfer === undefined ? [] : [...transfer]) },
    onMessage: listener => { scope.addEventListener('message', event => { listener(event.data) }) },
  })
}
