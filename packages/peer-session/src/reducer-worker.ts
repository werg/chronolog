/**
 * Entry of a reducer worker thread (`@chronolog/peer-session/reducer-worker`): `worker_threads`
 * in Node (`createNodeReducerHostAt`), or a browser dedicated Worker started with this module.
 */
import { serveReducerWorkerPort, serveReducerWorkerScope, type ReducerWorkerScope } from './reducer-worker-serve.js'

if (typeof (globalThis as { readonly WorkerGlobalScope?: unknown }).WorkerGlobalScope !== 'undefined') {
  serveReducerWorkerScope(globalThis as unknown as ReducerWorkerScope)
} else {
  const threads = await import('node:worker_threads')
  const parentPort = threads.parentPort
  const workerData: unknown = threads.workerData
  if (parentPort === null) throw new Error('REDUCER_WORKER_NOT_A_WORKER')
  const port = parentPort
  const lane = (workerData as { readonly lane?: unknown } | null)?.lane
  serveReducerWorkerPort({
    postMessage: (message, transfer) => { port.postMessage(message, transfer === undefined ? [] : [...transfer]) },
    onMessage: listener => { port.on('message', listener) },
  }, typeof lane === 'string' ? lane : undefined)
}
