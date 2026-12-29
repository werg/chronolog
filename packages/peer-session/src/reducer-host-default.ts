/**
 * The reducer host page logs use when their opener names none (`OpenLogApplicationOptions`,
 * docs/KERNEL_WORKER.md). A browser tab owner registers its worker host (`serveTabWorkerOwner`);
 * anywhere else it is a worker host without workers: the same host and protocol, every call on
 * its in-process endpoint. Node processes that want threads pass `createNodeReducerHostAt(...)`.
 */
import type { ProcessWorkers } from '@chronolog/materializer/process-workers'
import { createWorkerReducerHost, type ReducerHost } from '@chronolog/materializer/reducer-host'

let registered: ReducerHost | null = null
let inProcess: ReducerHost | null = null

/** Make `host` the default for page logs opened from now on (`null`: back to in process). */
export function setDefaultReducerHost(host: ReducerHost | null): void {
  registered = host
}

let helpers: (() => Promise<ProcessWorkers | undefined>) | null = null

/** Make `load` what gives page logs opened from now on their helpers for runs on their own thread (`null`: none). */
export function setDefaultProcessWorkers(load: (() => Promise<ProcessWorkers | undefined>) | null): void {
  helpers = load
}

export function defaultProcessWorkers(): (() => Promise<ProcessWorkers | undefined>) | undefined {
  return helpers ?? undefined
}

/** The registered default host, else the in-process worker host (one per realm, never closed: it holds no threads). */
export function defaultReducerHost(): ReducerHost {
  return registered ?? (inProcess ??= createWorkerReducerHost())
}
