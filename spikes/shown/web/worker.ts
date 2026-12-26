import { load, measure, work, type MeasureResult, type TimingStats } from './shown.ts'

interface FirstRequest {
  readonly first: true
  readonly wait: number
  readonly practice: number
}

type JobTuple = readonly [kind: number, depth: number, isPrivate: boolean, runs: number]
type WorkerRequest = FirstRequest | readonly JobTuple[]

interface WorkerGlobal {
  addEventListener(type: 'message', listener: (event: MessageEvent<WorkerRequest>) => void): void
  postMessage(message: unknown): void
}

const workerScope = globalThis as unknown as WorkerGlobal

// What fails in here is said to the page: a rejected promise in a worker is no `error` event, and the page would wait for ever
/** How long the first proof takes after loading, `wait` ms and `practice` small proofs later. */
async function first({ wait, practice }: FirstRequest): Promise<{
  readonly loaded: number
  readonly practice: TimingStats | null
  readonly first: number
  readonly median: number
}> {
  const from = performance.now()
  const shown = await load(await WebAssembly.compileStreaming(fetch('/shown.wasm')))
  const loaded = performance.now() - from
  await new Promise<void>(r => { setTimeout(r, wait) })
  const tries = practice === 0 ? null : measure(shown, 0, 8, true, practice)
  const { prove } = measure(shown, 0, 20, true, 5)
  return { loaded: Math.round(loaded), practice: tries?.prove ?? null, first: prove.first, median: prove.median }
}

workerScope.addEventListener('message', ({ data }) => {
  void (async () => {
    try {
      if (!Array.isArray(data) && 'first' in data && data.first !== undefined) {
        workerScope.postMessage(await first(data))
        return
      }
      const workMs = work()
      const t = performance.now()
      const wasm = new Uint8Array(await (await fetch('/shown.wasm')).arrayBuffer())
      const shown = await load(wasm)
      const ready = Math.round(performance.now() - t)
      const results: MeasureResult[] = []
      for (const job of data as readonly JobTuple[]) {
        results.push(measure(shown, ...job))
        workerScope.postMessage({ sofar: results.at(-1) })
      }
      workerScope.postMessage({ ready, wasmBytes: wasm.length, workMs: [workMs, work()], results })
    } catch (e) {
      const stack = e instanceof Error ? e.stack : ''
      workerScope.postMessage({ failed: `${String(e)}\n${stack ?? ''}` })
    }
  })()
})
