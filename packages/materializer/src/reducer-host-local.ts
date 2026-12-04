import { QuickJsSandbox, type QuickJsSandboxOptions } from './quickjs-sandbox.js'
import { registerInProcessReducerHost, type ReducerHost, type ReducerHostVerifyOptions, type ReducerSandbox } from './reducer-host.js'
import type { ReplayStepVerdict } from './replay-steps.js'

/** Reducer calls on the calling thread: today's behaviour, and the only option without threads. */
export const inProcessReducerHost: ReducerHost = Object.freeze({
  sandbox: (options: QuickJsSandboxOptions): ReducerSandbox => new QuickJsSandbox(options),
  async verifyReplayStep(options: ReducerHostVerifyOptions): Promise<ReplayStepVerdict> {
    const { verifyReplayStep } = await import('./replay-steps.js')
    return verifyReplayStep(options)
  },
  close: async (): Promise<void> => undefined,
})
registerInProcessReducerHost(inProcessReducerHost)
