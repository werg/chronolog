/* global WebAssembly, addEventListener, fetch, performance, postMessage, setTimeout */
import { load, measure, work } from './shown.mjs'
// What fails in here is said to the page: a rejected promise in a worker is no `error` event, and the page would wait for ever
/** How long the first proof takes after loading, `wait` ms and `practice` small proofs later. */
async function first({ wait, practice }) {
  const from = performance.now()
  const shown = await load(await WebAssembly.compileStreaming(fetch('/shown.wasm')))
  const loaded = performance.now() - from
  await new Promise((r) => setTimeout(r, wait))
  const tries = practice === 0 ? null : measure(shown, 0, 8, true, practice)
  const { prove } = measure(shown, 0, 20, true, 5)
  return { loaded: Math.round(loaded), practice: tries?.prove ?? null, first: prove.first, median: prove.median }
}
addEventListener('message', async ({ data }) => {
  try {
    if (data.first !== undefined) { postMessage(await first(data)); return }
    const workMs = work()
    const t = performance.now()
    const wasm = new Uint8Array(await (await fetch('/shown.wasm')).arrayBuffer())
    const shown = await load(wasm)
    const ready = Math.round(performance.now() - t)
    const results = []
    for (const job of data) { results.push(measure(shown, ...job)); postMessage({ sofar: results.at(-1) }) }
    postMessage({ ready, wasmBytes: wasm.length, workMs: [workMs, work()], results })
  } catch (e) { postMessage({ failed: `${e}\n${e.stack}` }) }
})
