import { IndexedDbBytesStore } from '@chronolog/records/indexeddb-browser'
import { replayWorkload } from './replay-workload.mjs'

export async function run(options) {
  async function wasm(path) { return WebAssembly.compileStreaming(fetch(path)) }
  const runtime = { wasmModule: await wasm('/quickjs.wasm'), sqliteWasmModule: await wasm('/sqlite-cas.wasm') }
  return replayWorkload({ ...options, runtime, begin: window.startMemory, end: window.stopMemory, async makeStore() {
    const name = crypto.randomUUID()
    const store = await IndexedDbBytesStore.open(name)
    return { store, async close() {
      await store.close()
      await new Promise((resolve, reject) => {
        const request = indexedDB.deleteDatabase('chronolog-data:' + name)
        request.onsuccess = resolve
        request.onerror = () => reject(request.error)
        request.onblocked = () => reject(Error('Observer database still open'))
      })
    } }
  } })
}
