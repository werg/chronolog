/** The Node reducer host (docs/KERNEL_WORKER.md): reducer workers on `worker_threads`. */
import { Worker } from 'node:worker_threads'
import { createWorkerReducerHost, type ReducerLane, type ReducerWorkerEndpoint, type WorkerReducerHost } from '@chronolog/materializer/reducer-host'
import { createWasiRunLane, type WasiRunLane } from '@chronolog/materializer'

export interface NodeReducerHostOptions {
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

/** The parts of a Node `worker_threads` Worker a reducer endpoint uses. */
export interface NodeReducerWorker {
  postMessage(message: unknown, transfer?: readonly ArrayBuffer[]): void
  on(event: 'message', listener: (message: unknown) => void): unknown
  on(event: 'error', listener: (error: Error) => void): unknown
  on(event: 'exit', listener: (code: number) => void): unknown
  ref(): void
  unref(): void
  terminate(): Promise<number>
}

export function nodeReducerEndpoint(worker: NodeReducerWorker): ReducerWorkerEndpoint {
  // Idle reducer workers never keep the process alive.
  worker.unref()
  return {
    postMessage: (message, transfer) => { worker.postMessage(message, transfer === undefined ? [] : transfer) },
    onMessage: listener => { worker.on('message', listener) },
    onError: listener => {
      worker.on('error', listener)
      worker.on('exit', code => { listener(new Error(`REDUCER_WORKER_EXIT: ${code}`)) })
    },
    setBusy: busy => { if (busy) worker.ref(); else worker.unref() },
    terminate: () => worker.terminate(),
  }
}

export function createNodeReducerHostAt(options: NodeReducerHostOptions): WorkerReducerHost {
  return createWorkerReducerHost({
    spawn: (lane: ReducerLane) => nodeReducerEndpoint(new Worker(options.workerUrl, {
      name: `chronolog-reducer:${lane}`,
      ...(options.eval === true ? { eval: true } : {}),
      ...(options.execArgv === undefined ? {} : { execArgv: [...options.execArgv] }),
    })),
    ...(options.sqliteWasmModule === undefined ? {} : { sqliteWasmModule: options.sqliteWasmModule }),
    ...(options.deferStart === undefined ? {} : { deferStart: options.deferStart }),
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
