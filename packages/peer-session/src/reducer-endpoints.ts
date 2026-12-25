/** A worker as those who give it work see it, in Node and in a browser. */
import type { ReducerWorkerEndpoint } from '@chronolog/materializer/reducer-host'

/** The parts of a Node `worker_threads` Worker a reducer endpoint uses. */
export interface NodeReducerWorker {
  postMessage(message: unknown, transfer?: readonly ArrayBuffer[]): void
  on(event: 'message', listener: (message: unknown) => void): unknown
  on(event: 'error', listener: (error: Error) => void): unknown
  on(event: 'exit', listener: (code: number) => void): unknown
  ref(): void
  unref(): void
  terminate(): Promise<number>
}

export function nodeReducerEndpoint(worker: NodeReducerWorker): ReducerWorkerEndpoint {
  // Idle reducer workers never keep the process alive.
  worker.unref()
  return {
    postMessage: (message, transfer) => { worker.postMessage(message, transfer === undefined ? [] : transfer) },
    onMessage: listener => { worker.on('message', listener) },
    onError: listener => {
      worker.on('error', listener)
      worker.on('exit', code => { listener(new Error(`REDUCER_WORKER_EXIT: ${code}`)) })
    },
    setBusy: busy => { if (busy) worker.ref(); else worker.unref() },
    terminate: () => worker.terminate(),
  }
}

/** Wrap a browser `Worker` as a reducer endpoint. */
export function browserReducerEndpoint(worker: Worker): ReducerWorkerEndpoint {
  return {
    postMessage: (message, transfer) => { worker.postMessage(message, transfer === undefined ? [] : [...transfer]) },
    onMessage: listener => { worker.addEventListener('message', event => { listener(event.data) }) },
    onError: listener => {
      worker.addEventListener('error', event => { listener(new Error(event.message || 'REDUCER_WORKER_ERROR')) })
      worker.addEventListener('messageerror', () => { listener(new Error('REDUCER_WORKER_MESSAGE_ERROR')) })
    },
    terminate: () => { worker.terminate() },
  }
}
