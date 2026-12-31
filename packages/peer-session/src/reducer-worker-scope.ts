import type { WasiRunLane } from '../../materializer/src/wasi-run-lane.js'
import { browserReducerEndpoint } from './reducer-endpoints.js'

/** Name prefix of a reducer worker (`<prefix><pool index>`). */
export const REDUCER_WORKER_NAME_PREFIX = 'chronolog-reducer:'

/** True inside a reducer worker started by `createBrowserReducerHost`. */
export function isReducerWorkerScope(scope: unknown = globalThis): boolean {
  const name = (scope as { readonly name?: unknown } | null)?.name
  return typeof name === 'string' && name.startsWith(REDUCER_WORKER_NAME_PREFIX)
}

/**
 * A run lane on nested dedicated Workers (`modules.derive.runLane`): each abortable one-shot run
 * gets a fresh worker of this Worker's own script, named `chronolog-reducer:run`, terminated when
 * the run ends or is aborted. The lane's own code loads with its first use: most pages never run one.
 */
export function createBrowserWasiRunLane(options: { readonly url?: string | URL; readonly idleMs?: number } = {}): WasiRunLane {
  const url = options.url ?? (globalThis as { readonly location?: { readonly href: string } }).location?.href
  if (url === undefined) throw new Error('REDUCER_WORKER_URL_REQUIRED')
  let lane: Promise<WasiRunLane> | null = null
  const loaded = (): Promise<WasiRunLane> => {
    lane ??= import('../../materializer/src/wasi-run-lane.js').then(({ createWasiRunLane }) =>
      createWasiRunLane(
        () => browserReducerEndpoint(new Worker(url, { type: 'module', name: `${REDUCER_WORKER_NAME_PREFIX}run` })),
        options.idleMs === undefined ? undefined : { idleMs: options.idleMs },
      ))
    lane.catch(() => { lane = null })
    return lane
  }
  // What only ends an idle worker has nothing to do before the lane is there
  const idle = (end: (lane: WasiRunLane) => void): void => { lane?.then(end, () => {}) }
  return {
    run: async (job, signal) => { signal.throwIfAborted(); return (await loaded()).run(job, signal) },
    prove: async (asked, signal) => { signal.throwIfAborted(); return (await loaded()).prove(asked, signal) },
    warm: async () => { await (await loaded()).warm?.() },
    trimIdle: () => { idle(own => own.trimIdle?.()) },
    close: () => { idle(own => own.close()) },
  }
}
