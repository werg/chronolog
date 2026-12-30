/** The Node reducer host (docs/KERNEL_WORKER.md): reducer workers on `worker_threads`. */
import { Worker } from 'node:worker_threads'
import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
import { createWorkerReducerHost, type WorkerReducerHost, type WorkerReducerHostOptions } from '@chronolog/materializer/reducer-host'
import { createProcessWorkers, type ProcessWorkers, type ProcessWorkersOptions } from '@chronolog/materializer/process-workers'
import { createWasiRunLane, type WasiRunLane } from '@chronolog/materializer'
import { nodeReducerEndpoint } from './reducer-endpoints.js'

/** The pool's size, engine limits and timing (`WorkerReducerHostOptions`) pass through unchanged. */
export interface NodeReducerHostOptions extends Pick<WorkerReducerHostOptions, 'engine' | 'maxWorkers' | 'nestedWorkers' | 'agingMs' | 'startupTimeoutMs' | 'idleMs' | 'spareAfterMs'> {
  /** The reducer worker module (`@chronolog/peer-session/reducer-worker`), or with `eval`, script source starting it. Defaults to this package's reducer worker. */
  readonly workerUrl?: URL | string
  readonly eval?: boolean
  /** Extra Node flags of the worker threads (e.g. a TypeScript loader when running from source). */
  readonly execArgv?: readonly string[]
  readonly sqliteWasmModule?: WebAssembly.Module
  /**
   * Start the worker threads only at `host.start()` (see `WorkerReducerHostOptions.deferStart`): a
   * process that opens a session beside other boot work (an agent program a browser tab waits on)
   * runs reducer calls in process until then instead of compiling two workers at once.
   */
  readonly deferStart?: boolean
}

const NODE_REDUCER_HOST_OPTIONS = optionKeys<NodeReducerHostOptions>()([
  'workerUrl', 'eval', 'execArgv', 'sqliteWasmModule', 'deferStart', 'engine', 'maxWorkers', 'nestedWorkers', 'agingMs', 'startupTimeoutMs', 'idleMs', 'spareAfterMs',
])

function resolveNodeWorker(options: Pick<NodeReducerHostOptions, 'workerUrl' | 'execArgv'>): { readonly workerUrl: URL | string; readonly execArgv: readonly string[] | undefined } {
  let workerUrl = options.workerUrl
  if (workerUrl === undefined) {
    if (import.meta.url.endsWith('.ts')) {
      workerUrl = new URL('./reducer-worker.ts', import.meta.url)
    } else {
      try {
        workerUrl = new URL(import.meta.resolve('@chronolog/peer-session/reducer-worker'))
      } catch {
        workerUrl = new URL(import.meta.url.endsWith('.mjs') ? './reducer-worker.mjs' : './reducer-worker.js', import.meta.url)
      }
    }
  }
  const execArgv = options.execArgv ?? (options.workerUrl === undefined && import.meta.url.endsWith('.ts') ? process.execArgv : undefined)
  return { workerUrl, execArgv }
}

export function createNodeReducerHostAt(options: NodeReducerHostOptions = {}): WorkerReducerHost {
  assertKnownOptions(options, NODE_REDUCER_HOST_OPTIONS, 'createNodeReducerHostAt')
  const { workerUrl, execArgv } = resolveNodeWorker(options)
  return createWorkerReducerHost({
    spawn: (index: number) => nodeReducerEndpoint(new Worker(workerUrl, {
      name: `chronolog-reducer:${index}`,
      ...(options.eval === true ? { eval: true } : {}),
      ...(execArgv === undefined ? {} : { execArgv: [...execArgv] }),
    })),
    ...(options.sqliteWasmModule === undefined ? {} : { sqliteWasmModule: options.sqliteWasmModule }),
    ...(options.deferStart === undefined ? {} : { deferStart: options.deferStart }),
    ...(options.engine === undefined ? {} : { engine: options.engine }),
    ...(options.maxWorkers === undefined ? {} : { maxWorkers: options.maxWorkers }),
    ...(options.nestedWorkers === undefined ? {} : { nestedWorkers: options.nestedWorkers }),
    ...(options.agingMs === undefined ? {} : { agingMs: options.agingMs }),
    ...(options.startupTimeoutMs === undefined ? {} : { startupTimeoutMs: options.startupTimeoutMs }),
    ...(options.idleMs === undefined ? {} : { idleMs: options.idleMs }),
    ...(options.spareAfterMs === undefined ? {} : { spareAfterMs: options.spareAfterMs }),
  })
}

/** Convenience alias for `createNodeReducerHostAt` when using this package's built-in reducer worker. */
export const createNodeReducerHost = createNodeReducerHostAt

/**
 * A run lane on `worker_threads` (`modules.derive.runLane`): each abortable one-shot run gets a
 * fresh worker of the reducer worker module, terminated when the run ends or is aborted.
 */
export function createNodeWasiRunLane(options: Pick<NodeReducerHostOptions, 'workerUrl' | 'eval' | 'execArgv'> = {}): WasiRunLane {
  const { workerUrl, execArgv } = resolveNodeWorker(options)
  return createWasiRunLane(() => nodeReducerEndpoint(new Worker(workerUrl, {
    name: 'chronolog-reducer:run',
    workerData: { lane: 'run' },
    ...(options.eval === true ? { eval: true } : {}),
    ...(execArgv === undefined ? {} : { execArgv: [...execArgv] }),
  })))
}

/**
 * Process workers on Node `worker_threads` for parallel WASI processes and off-thread CAS hashing,
 * compression, and module emission (`FASTER_STARTS.md` Part C).
 */
export function createNodeProcessWorkers(
  options: Pick<NodeReducerHostOptions, 'workerUrl' | 'eval' | 'execArgv'> & ProcessWorkersOptions = {},
): ProcessWorkers {
  const { workerUrl, execArgv } = resolveNodeWorker(options)
  return createProcessWorkers(() => nodeReducerEndpoint(new Worker(workerUrl, {
    name: 'chronolog-reducer:process',
    workerData: { lane: 'process' },
    ...(options.eval === true ? { eval: true } : {}),
    ...(execArgv === undefined ? {} : { execArgv: [...execArgv] }),
  })), {
    ...(options.environment === undefined ? {} : { environment: options.environment }),
    ...(options.most === undefined ? {} : { most: options.most }),
    ...(options.idleMs === undefined ? {} : { idleMs: options.idleMs }),
  })
}
