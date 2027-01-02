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
      case 'cost': return { id, gives: await runs.cost(call.circuit, call.group) }
      case 'start': return { id, gives: await runs.start(call.seat) }
      case 'step': return { id, gives: await runs.step(call.seat, call.inbox) }
      case 'drop':
        runs.drop(call.seat)
        return { id, gives: null }
      case 'deal': return { id, gives: await runs.deal(call.what) }
      case 'held': return { id, gives: await runs.held(call.words, call.bits, call.text) }
      case 'mask': return { id, gives: await runs.mask(call.circuit, call.shares, call.pads) }
      case 'open': return { id, gives: await runs.open(call.circuit, call.group, call.shown) }
      case 'misfits': return { id, gives: await runs.misfits(call.circuit, call.group, call.shown) }
      case 'statement': return { id, gives: await runs.statement(call.what) }
      case 'line': return { id, gives: await runs.line(call.circuit, call.trial, call.shares) }
      case 'verdict': return { id, gives: await runs.verdict(call.trial, call.lines) }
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
