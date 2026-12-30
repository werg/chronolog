/**
 * The browser reducer host (docs/KERNEL_WORKER.md): reducer workers are nested dedicated Workers
 * started from the owner Worker's own module script under a reserved name. The owner script
 * notices the name (`isReducerWorkerScope`) and serves the reducer protocol instead of an owner
 * (`serveTabWorkerOwner` does this itself), so no extra asset or bundle entry is needed.
 */
import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
import { computePoolCap } from '@chronolog/kernel'
import { createWorkerReducerHost, type WorkerReducerHost, type WorkerReducerHostOptions } from '@chronolog/materializer/reducer-host'
import { browserReducerEndpoint } from './reducer-endpoints.js'
import { REDUCER_WORKER_NAME_PREFIX, isReducerWorkerScope, createBrowserWasiRunLane } from './reducer-worker-scope.js'
export { REDUCER_WORKER_NAME_PREFIX, isReducerWorkerScope, createBrowserWasiRunLane }

/** Browser tabs share renderer RAM; cap default parallel reducer workers to avoid multi-GiB fanout on high-core hosts. */
const BROWSER_DEFAULT_MAX_WORKERS = 4
const BROWSER_DEFAULT_NESTED_WORKERS = 4

export interface BrowserReducerHostOptions extends Pick<WorkerReducerHostOptions, 'engine' | 'maxWorkers' | 'nestedWorkers' | 'agingMs' | 'startupTimeoutMs' | 'idleMs' | 'spareAfterMs'> {
  /** Module script of the reducer workers (default: this Worker's own script, `self.location.href`). */
  readonly url?: string | URL
  readonly sqliteWasmModule?: WebAssembly.Module
  /** Start the workers only at `host.start()` (see `WorkerReducerHostOptions.deferStart`). */
  readonly deferStart?: boolean
}

const BROWSER_REDUCER_HOST_OPTIONS = optionKeys<BrowserReducerHostOptions>()([
  'url', 'sqliteWasmModule', 'deferStart', 'engine', 'maxWorkers', 'nestedWorkers', 'agingMs', 'startupTimeoutMs', 'idleMs', 'spareAfterMs',
])

export function createBrowserReducerHost(options: BrowserReducerHostOptions = {}): WorkerReducerHost {
  assertKnownOptions(options, BROWSER_REDUCER_HOST_OPTIONS, 'createBrowserReducerHost')
  const url = options.url ?? (globalThis as { readonly location?: { readonly href: string } }).location?.href
  if (url === undefined) throw new Error('REDUCER_WORKER_URL_REQUIRED')
  return createWorkerReducerHost({
    spawn: (index: number) => browserReducerEndpoint(new Worker(url, { type: 'module', name: `${REDUCER_WORKER_NAME_PREFIX}${index}` })),
    ...(options.sqliteWasmModule === undefined ? {} : { sqliteWasmModule: options.sqliteWasmModule }),
    ...(options.deferStart === undefined ? {} : { deferStart: options.deferStart }),
    ...(options.engine === undefined ? {} : { engine: options.engine }),
    maxWorkers: options.maxWorkers ?? Math.min(BROWSER_DEFAULT_MAX_WORKERS, computePoolCap()),
    nestedWorkers: options.nestedWorkers ?? BROWSER_DEFAULT_NESTED_WORKERS,
    ...(options.agingMs === undefined ? {} : { agingMs: options.agingMs }),
    ...(options.startupTimeoutMs === undefined ? {} : { startupTimeoutMs: options.startupTimeoutMs }),
    ...(options.idleMs === undefined ? {} : { idleMs: options.idleMs }),
    ...(options.spareAfterMs === undefined ? {} : { spareAfterMs: options.spareAfterMs }),
  })
}
