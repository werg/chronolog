/**
 * The browser reducer host (docs/KERNEL_WORKER.md): reducer workers are nested dedicated Workers
 * started from the owner Worker's own module script under a reserved name. The owner script
 * notices the name (`isReducerWorkerScope`) and serves the reducer protocol instead of an owner
 * (`serveTabWorkerOwner` does this itself), so no extra asset or bundle entry is needed.
 */
import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
import { computePoolCap } from '@chronolog/kernel'
import { createWorkerReducerHost, type WorkerReducerHost } from '@chronolog/materializer/reducer-host'
import type { WasiRunLane } from '../../materializer/src/wasi-run-lane.js'
import { browserReducerEndpoint } from './reducer-endpoints.js'

/** Browser tabs share renderer RAM; cap default parallel reducer workers to avoid multi-GiB fanout on high-core hosts. */
const BROWSER_DEFAULT_MAX_WORKERS = 4
const BROWSER_DEFAULT_NESTED_WORKERS = 4

/** Name prefix of a reducer worker (`<prefix><pool index>`). */
export const REDUCER_WORKER_NAME_PREFIX = 'chronolog-reducer:'

/** True inside a reducer worker started by `createBrowserReducerHost`. */
export function isReducerWorkerScope(scope: unknown = globalThis): boolean {
  const name = (scope as { readonly name?: unknown } | null)?.name
  return typeof name === 'string' && name.startsWith(REDUCER_WORKER_NAME_PREFIX)
}

export interface BrowserReducerHostOptions {
  /** Module script of the reducer workers (default: this Worker's own script, `self.location.href`). */
  readonly url?: string | URL
  readonly sqliteWasmModule?: WebAssembly.Module
  /** Start the workers only at `host.start()` (see `WorkerReducerHostOptions.deferStart`). */
  readonly deferStart?: boolean
  /** See `WorkerReducerHostOptions.maxWorkers` (default hardwareConcurrency − 1, 1 on a phone). */
  readonly maxWorkers?: number
  /** See `WorkerReducerHostOptions.nestedWorkers`. */
  readonly nestedWorkers?: number
  /** See `WorkerReducerHostOptions.agingMs`. */
  readonly agingMs?: number
}

const BROWSER_REDUCER_HOST_OPTIONS = optionKeys<BrowserReducerHostOptions>()(['url', 'sqliteWasmModule', 'deferStart', 'maxWorkers', 'nestedWorkers', 'agingMs'])

export function createBrowserReducerHost(options: BrowserReducerHostOptions = {}): WorkerReducerHost {
  assertKnownOptions(options, BROWSER_REDUCER_HOST_OPTIONS, 'createBrowserReducerHost')
  const url = options.url ?? (globalThis as { readonly location?: { readonly href: string } }).location?.href
  if (url === undefined) throw new Error('REDUCER_WORKER_URL_REQUIRED')
  return createWorkerReducerHost({
    spawn: (index: number) => browserReducerEndpoint(new Worker(url, { type: 'module', name: `${REDUCER_WORKER_NAME_PREFIX}${index}` })),
    ...(options.sqliteWasmModule === undefined ? {} : { sqliteWasmModule: options.sqliteWasmModule }),
    ...(options.deferStart === undefined ? {} : { deferStart: options.deferStart }),
    maxWorkers: options.maxWorkers ?? Math.min(BROWSER_DEFAULT_MAX_WORKERS, computePoolCap()),
    nestedWorkers: options.nestedWorkers ?? BROWSER_DEFAULT_NESTED_WORKERS,
    ...(options.agingMs === undefined ? {} : { agingMs: options.agingMs }),
  })
}

/**
 * A run lane on nested dedicated Workers (`modules.derive.runLane`): each abortable one-shot run
 * gets a fresh worker of this Worker's own script, named `chronolog-reducer:run`, terminated when
 * the run ends or is aborted. The lane's own code loads with its first use: most pages never run one.
 */
export function createBrowserWasiRunLane(options: Pick<BrowserReducerHostOptions, 'url'> = {}): WasiRunLane {
  const url = options.url ?? (globalThis as { readonly location?: { readonly href: string } }).location?.href
  if (url === undefined) throw new Error('REDUCER_WORKER_URL_REQUIRED')
  let lane: Promise<WasiRunLane> | null = null
  const loaded = (): Promise<WasiRunLane> => {
    lane ??= import('../../materializer/src/wasi-run-lane.js').then(({ createWasiRunLane }) =>
      createWasiRunLane(() => browserReducerEndpoint(new Worker(url, { type: 'module', name: `${REDUCER_WORKER_NAME_PREFIX}run` }))))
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
