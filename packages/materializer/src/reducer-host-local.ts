import type { QuickJsSandboxOptions } from './quickjs-sandbox.js'
import { createWorkerReducerHost, registerInProcessReducerEndpoint, type ReducerSandbox, type WorkerReducerHost } from './reducer-host.js'
import { inProcessReducerEndpoint } from './reducer-worker.js'

// A worker host without workers serves the same protocol on this thread
registerInProcessReducerEndpoint(inProcessReducerEndpoint)

let local: WorkerReducerHost | undefined

/** A session sandbox on this thread: from a host without workers. For what hands a session its modules itself (`LogSession`, `DerivationTable`). */
export function createInProcessSandbox(options: QuickJsSandboxOptions = {}): ReducerSandbox {
  return (local ??= createWorkerReducerHost()).sandbox(options)
}
