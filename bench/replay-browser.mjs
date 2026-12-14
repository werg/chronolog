import { createBuiltinRuntime, sqliteProvider } from '@chronolog/peer-session'
import { QuickJsSandbox } from '@chronolog/peer-session/kernel'
import { IndexedDbBytesStore } from '@chronolog/records/indexeddb-browser'
import { replayWorkload } from './replay-workload.mjs'

export async function run(options) {
  async function wasm(path) { return WebAssembly.compileStreaming(fetch(path)) }
  const sqlite = await wasm('/sqlite-cas.wasm')
  const builtins = createBuiltinRuntime({ providers: [sqliteProvider({ module: sqlite })] })
  const runtime = { sandbox: new QuickJsSandbox({ wasmModule: await wasm('/quickjs.wasm'), builtins }), builtins }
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
