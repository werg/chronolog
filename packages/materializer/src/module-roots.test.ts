import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { expect, it } from 'vitest'
import { moduleRoots } from './module-roots.js'
import { WASM_NATIVE_MAX_MODULE_BYTES } from './process-proof-verifier.js'
import { FuelMeter } from './wasm-sandbox.js'

it('says of a module that is too large to be rooted here that no list has it', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const module = casRef((await putBlobDag(cas, new Uint8Array(WASM_NATIVE_MAX_MODULE_BYTES + 1), 'public')).hash)
  await expect(moduleRoots(cas, [{ module }], 2, { fuel: new FuelMeter(1_000_000_000) })).rejects.toThrow(`WASI_PROCESS_MODULE_NOT_LISTED:${module}`)
})
