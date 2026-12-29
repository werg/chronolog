import { createInProcessSandbox } from './reducer-host-local.js'
import type { ReducerHost, ReducerSandbox } from './reducer-host.js'

/** A sandbox for a derivation table whose descriptors are WASI programs: it runs them, and no reducer call. */
export function jobsOnlySandbox(why: string): Pick<ReducerSandbox, 'invoke' | 'runJob'> {
  const sandbox = createInProcessSandbox()
  return { invoke: () => Promise.reject(new Error(why)), runJob: (job, env) => sandbox.runJob(job, env) }
}

/** A host that hands a session this very sandbox, for a test that wraps one to inject a fault or hold a call. */
export const hostOf = (sandbox: ReducerSandbox): ReducerHost => ({ sandbox: () => sandbox, close: () => Promise.resolve() })
