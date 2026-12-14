import { QuickJsSandbox, type QuickJsSandboxOptions } from './quickjs-sandbox.js'
import { registerInProcessReducerEndpoint, type ReducerHost, type ReducerSandbox } from './reducer-host.js'
import { inProcessReducerEndpoint } from './reducer-worker.js'

/** Reducer calls on a bare `QuickJsSandbox` on the calling thread (tests, explicit callers). */
export const inProcessReducerHost: ReducerHost = Object.freeze({
  sandbox: (options: QuickJsSandboxOptions): ReducerSandbox => new QuickJsSandbox(options),
  close: async (): Promise<void> => undefined,
})
// A worker host without workers serves the same protocol on this thread
registerInProcessReducerEndpoint(inProcessReducerEndpoint)
