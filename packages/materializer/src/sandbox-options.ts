import type { QuickJsSandboxOptions } from './quickjs-sandbox.js'

const ENGINE_OPTIONS = [
  'onObservationRead', 'onKeyExposureRead', 'verificationMaxFuel', 'observationProofModules',
  'reducerHost', 'wasmModule', 'sqliteDriver', 'watchdogMs', 'unmeteredWatchdogMs',
  'vmImages', 'nestedQueryMemo',
] as const satisfies readonly (keyof QuickJsSandboxOptions)[]

/**
 * A structurally wider host configuration must never override verified genesis, scoped storage,
 * interpretation context, facts or branch state. Only explicit engine capabilities cross here.
 */
export function sandboxOptionsOf(options: QuickJsSandboxOptions | undefined): QuickJsSandboxOptions {
  const copy: QuickJsSandboxOptions = {}
  if (options !== undefined) for (const key of ENGINE_OPTIONS) {
    const value = options[key]
    if (value !== undefined) Object.defineProperty(copy, key, { value, enumerable: true })
  }
  return Object.freeze(copy)
}
