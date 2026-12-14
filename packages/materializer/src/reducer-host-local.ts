import { QuickJsSandbox, type QuickJsSandboxOptions } from './quickjs-sandbox.js'
import { registerInProcessReducerHost, type ReducerHost, type ReducerSandbox } from './reducer-host.js'

/** Reducer calls on the calling thread: today's behaviour, and the only option without threads. */
export const inProcessReducerHost: ReducerHost = Object.freeze({
  sandbox: (options: QuickJsSandboxOptions): ReducerSandbox => new QuickJsSandbox(options),
  close: async (): Promise<void> => undefined,
})
registerInProcessReducerHost(inProcessReducerHost)
