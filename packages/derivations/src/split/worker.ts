/**
 * Entry of a worker that runs the engine (`@chronolog/derivations/split/worker`): `worker_threads` in Node, or a module Worker of a browser. `workerEngine` talks to it.
 */
import { splitEngine, type EngineAnswer, type EngineCall } from './engine.js'
import { SplitFormatError } from './form.js'

const engine = splitEngine()
// Whoever asks first hears of a failure to start
engine.catch(() => undefined)

async function answer(call: EngineCall): Promise<EngineAnswer> {
  const { id } = call
  try {
    const runs = await engine
    switch (call.does) {
      case 'cost': return { id, gives: await runs.cost(call.circuit) }
      case 'start': return { id, gives: await runs.start(call.seat) }
      case 'step': return { id, gives: await runs.step(call.seat, call.inbox) }
      case 'drop':
        runs.drop(call.seat)
        return { id, gives: null }
    }
  } catch (error) {
    return { id, refuses: error instanceof Error ? error.message : String(error), circuit: error instanceof SplitFormatError }
  }
}

if (typeof (globalThis as { readonly WorkerGlobalScope?: unknown }).WorkerGlobalScope !== 'undefined') {
  const scope = globalThis as unknown as { postMessage(message: EngineAnswer): void; addEventListener(event: 'message', listener: (event: { readonly data: unknown }) => void): void }
  scope.addEventListener('message', event => { void answer(event.data as EngineCall).then(a => { scope.postMessage(a) }) })
} else {
  const { parentPort: port } = await import('node:worker_threads')
  if (port === null) throw new Error('SPLIT_WORKER_NOT_A_WORKER')
  port.on('message', (call: EngineCall) => { void answer(call).then(a => { port.postMessage(a) }) })
}
