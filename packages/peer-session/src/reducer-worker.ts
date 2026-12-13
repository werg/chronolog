/**
 * Entry of a reducer worker thread (`@chronolog/peer-session/reducer-worker`): `worker_threads`
 * in Node (`createNodeReducerHostAt`), or a browser dedicated Worker started with this module.
 */
import { serveReducerWorkerPort, serveReducerWorkerScope, type ReducerWorkerScope } from './reducer-worker-serve.js'

if (typeof (globalThis as { readonly WorkerGlobalScope?: unknown }).WorkerGlobalScope !== 'undefined') {
  serveReducerWorkerScope(globalThis as unknown as ReducerWorkerScope)
} else {
  const { parentPort } = await import('node:worker_threads')
  if (parentPort === null) throw new Error('REDUCER_WORKER_NOT_A_WORKER')
  const port = parentPort
  serveReducerWorkerPort({
    postMessage: (message, transfer) => { port.postMessage(message, transfer === undefined ? [] : [...transfer]) },
    onMessage: listener => { port.on('message', listener) },
  })
}
