/**
 * Registry for the default reducer host (`OpenLogApplicationOptions`, docs/KERNEL_WORKER.md).
 * Kept dependency-free so registering or resolving a default host does not eagerly pull
 * `@chronolog/materializer/reducer-host` into startup bundles.
 */
import type { ReducerHost } from '@chronolog/materializer/reducer-host'

let registered: ReducerHost | null = null
let inProcess: ReducerHost | null = null

/** Make `host` the default for page logs opened from now on (`null`: back to in process). */
export function setDefaultReducerHost(host: ReducerHost | null): void {
  registered = host
}

/** The currently registered default reducer host, or `null` if none was registered. */
export function registeredDefaultReducerHost(): ReducerHost | null {
  return registered
}

/** Resolve the default reducer host asynchronously, creating the in-process worker host on first use. */
export async function resolveDefaultReducerHost(): Promise<ReducerHost> {
  if (registered !== null) return registered
  if (inProcess !== null) return inProcess
  const { createWorkerReducerHost } = await import('@chronolog/materializer/reducer-host')
  return inProcess ??= createWorkerReducerHost()
}
