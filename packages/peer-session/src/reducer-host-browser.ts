/**
 * The browser reducer host (docs/KERNEL_WORKER.md): reducer workers are nested dedicated Workers
 * started from the owner Worker's own module script under a reserved name. The owner script
 * notices the name (`isReducerWorkerScope`) and serves the reducer protocol instead of an owner
 * (`serveTabWorkerOwner` does this itself), so no extra asset or bundle entry is needed.
 */
import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
import { createWorkerReducerHost, type ReducerWorkerEndpoint, type WorkerReducerHost } from '@chronolog/materializer/reducer-host'
import { createWasiRunLane, type WasiRunLane } from '../../materializer/src/wasi-run-lane.js'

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

/** Wrap a browser `Worker` as a reducer endpoint. */
export function browserReducerEndpoint(worker: Worker): ReducerWorkerEndpoint {
  return {
    postMessage: (message, transfer) => { worker.postMessage(message, transfer === undefined ? [] : [...transfer]) },
    onMessage: listener => { worker.addEventListener('message', event => { listener(event.data) }) },
    onError: listener => {
      worker.addEventListener('error', event => { listener(new Error(event.message || 'REDUCER_WORKER_ERROR')) })
      worker.addEventListener('messageerror', () => { listener(new Error('REDUCER_WORKER_MESSAGE_ERROR')) })
    },
    terminate: () => { worker.terminate() },
  }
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
    ...(options.maxWorkers === undefined ? {} : { maxWorkers: options.maxWorkers }),
    ...(options.nestedWorkers === undefined ? {} : { nestedWorkers: options.nestedWorkers }),
    ...(options.agingMs === undefined ? {} : { agingMs: options.agingMs }),
  })
}

/**
 * A run lane on nested dedicated Workers (`modules.derive.runLane`): each abortable one-shot run
 * gets a fresh worker of this Worker's own script, named `chronolog-reducer:run`, terminated when
 * the run ends or is aborted.
 */
export function createBrowserWasiRunLane(options: Pick<BrowserReducerHostOptions, 'url'> = {}): WasiRunLane {
  const url = options.url ?? (globalThis as { readonly location?: { readonly href: string } }).location?.href
  if (url === undefined) throw new Error('REDUCER_WORKER_URL_REQUIRED')
  return createWasiRunLane(() => browserReducerEndpoint(new Worker(url, { type: 'module', name: `${REDUCER_WORKER_NAME_PREFIX}run` })))
}
