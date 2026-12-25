/** The Node reducer host (docs/KERNEL_WORKER.md): reducer workers on `worker_threads`. */
import { Worker } from 'node:worker_threads'
import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
import { createWorkerReducerHost, type WorkerReducerHost, type WorkerReducerHostOptions } from '@chronolog/materializer/reducer-host'
import { createWasiRunLane, type WasiRunLane } from '@chronolog/materializer'
import { nodeReducerEndpoint } from './reducer-endpoints.js'

/** The pool's size and timing (`WorkerReducerHostOptions`) pass through unchanged. */
export interface NodeReducerHostOptions extends Pick<WorkerReducerHostOptions, 'maxWorkers' | 'nestedWorkers' | 'agingMs' | 'startupTimeoutMs' | 'idleMs' | 'spareAfterMs'> {
  /** The reducer worker module (`@chronolog/peer-session/reducer-worker`), or with `eval`, script source starting it. */
  readonly workerUrl: URL | string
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
  'workerUrl', 'eval', 'execArgv', 'sqliteWasmModule', 'deferStart', 'maxWorkers', 'nestedWorkers', 'agingMs', 'startupTimeoutMs', 'idleMs', 'spareAfterMs',
])

export function createNodeReducerHostAt(options: NodeReducerHostOptions): WorkerReducerHost {
  assertKnownOptions(options, NODE_REDUCER_HOST_OPTIONS, 'createNodeReducerHostAt')
  return createWorkerReducerHost({
    spawn: (index: number) => nodeReducerEndpoint(new Worker(options.workerUrl, {
      name: `chronolog-reducer:${index}`,
      ...(options.eval === true ? { eval: true } : {}),
      ...(options.execArgv === undefined ? {} : { execArgv: [...options.execArgv] }),
    })),
    ...(options.sqliteWasmModule === undefined ? {} : { sqliteWasmModule: options.sqliteWasmModule }),
    ...(options.deferStart === undefined ? {} : { deferStart: options.deferStart }),
    ...(options.maxWorkers === undefined ? {} : { maxWorkers: options.maxWorkers }),
    ...(options.nestedWorkers === undefined ? {} : { nestedWorkers: options.nestedWorkers }),
    ...(options.agingMs === undefined ? {} : { agingMs: options.agingMs }),
    ...(options.startupTimeoutMs === undefined ? {} : { startupTimeoutMs: options.startupTimeoutMs }),
    ...(options.idleMs === undefined ? {} : { idleMs: options.idleMs }),
    ...(options.spareAfterMs === undefined ? {} : { spareAfterMs: options.spareAfterMs }),
  })
}

/**
 * A run lane on `worker_threads` (`modules.derive.runLane`): each abortable one-shot run gets a
 * fresh worker of the reducer worker module, terminated when the run ends or is aborted.
 */
export function createNodeWasiRunLane(options: Pick<NodeReducerHostOptions, 'workerUrl' | 'eval' | 'execArgv'>): WasiRunLane {
  return createWasiRunLane(() => nodeReducerEndpoint(new Worker(options.workerUrl, {
    name: 'chronolog-reducer:run',
    workerData: { lane: 'run' },
    ...(options.eval === true ? { eval: true } : {}),
    ...(options.execArgv === undefined ? {} : { execArgv: [...options.execArgv] }),
  })))
}
