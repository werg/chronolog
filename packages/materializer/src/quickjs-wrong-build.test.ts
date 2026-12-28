/** A host brings the engine compiled (`wasmModule`). One that isn't this version's build fails what needs it, and nothing waits for it. */
import { readFile } from 'node:fs/promises'
import { utf8 } from '@chronolog/canonical'
import { HostFaultError } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { QuickJsSandbox, type ReducerInvocationInput } from './quickjs-sandbox.js'

/** `(module (import "a" "a" (memory 256)))`: asks for more memory than the glue of this version brings, as another build of QuickJS does. */
const another = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 2, 9, 1, 1, 97, 1, 97, 2, 0, 128, 2])
const own = () => readFile(new URL('../wasm/quickjs.wasm', import.meta.url))

async function adding(): Promise<ReducerInvocationInput> {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hash = await cas.put(utf8('export default { reduce: (state) => ({ ok: true, state: state + 1 }) }'), [], 'private')
  return {
    imports: { 'app/m': `cas:sha256-${hash}` }, builtins: {}, moduleSpecifier: 'app/m', exportName: 'default', logId: 'ab'.repeat(32), method: 'reduce', state: 1, payload: null,
    tx: { opId: '0'.repeat(64), author: '1'.repeat(3904), authorTimestampMs: 5, operationId: 'op' }, topics: {}, cas, casPartition: 'private', readOnly: false, maxMemoryBytes: 16 << 20, maxFuel: 200_000,
  }
}

describe('a QuickJS module that the host brings', () => {
  it('runs reducers when it is this version\'s build', async () => {
    const sandbox = new QuickJsSandbox({ wasmModule: await WebAssembly.compile(await own()) })
    expect(await sandbox.invoke(await adding())).toMatchObject({ ok: true })
  })

  it('is a host fault when it is another one, each time it is asked for', async () => {
    const sandbox = new QuickJsSandbox({ wasmModule: await WebAssembly.compile(another) }), input = await adding()
    for (let i = 0; i < 2; i++) await expect(sandbox.invoke(input)).rejects.toBeInstanceOf(HostFaultError)
  }, 10_000)
})
