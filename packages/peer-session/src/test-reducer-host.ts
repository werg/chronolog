import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import type { WorkerReducerHost } from '@chronolog/materializer/reducer-host'
import { createNodeReducerHostAt, type NodeReducerHostOptions } from './reducer-host-node.js'

/** Tests only: reducer calls on `worker_threads` running `reducer-worker.ts` from source.
 * The worker registers the TypeScript loader before loading the entry. */
export function createSourceReducerHost(options: Omit<NodeReducerHostOptions, 'workerUrl'> = {}): WorkerReducerHost {
  const tsx = pathToFileURL(createRequire(import.meta.url).resolve('tsx/esm/api')).href
  const entry = new URL('./reducer-worker.ts', import.meta.url).href
  return createNodeReducerHostAt({
    ...options,
    eval: true,
    workerUrl: `import(${JSON.stringify(tsx)}).then(m => m.register()).then(() => import(${JSON.stringify(entry)}))`,
  })
}
