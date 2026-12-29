import { jobsOnlySandbox } from '../../materializer/src/sandbox.fixture.js'
import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { bytesToBase64 } from '@chronolog/canonical'
import { DerivationTable, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { wat } from '../../materializer/src/wasi-proc-v3-test-fixture.js'
import { buildWasiImportCallWasm, section, sleb } from '../../materializer/src/wasi-process-test-fixture.js'

/** What a log records for one run of `bytes`. */
async function run(bytes: Uint8Array, inputs: JsonValue = {}, cas = new ContentAddressedStore({ store: new MemoryBytesStore() })) {
  const fn = await putWasiProcV3Descriptor(cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program: casRef((await putBlobDag(cas, bytes, 'public')).hash), maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000 })
  const sandbox = jobsOnlySandbox('unexpected sandbox call')
  const table = new DerivationTable({ cas, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' } })
  return (await table.verifyRequest({ fn, inputs, context: null }))?.output
}

describe('WASI guest memory across reads and instantiation', () => {
  it('a read uses the original destinations when its first part overwrites the second descriptor', async () => {
    await fc.assert(fc.asyncProperty(fc.integer({ min: 0, max: 7 }), fc.integer({ min: 1, max: 64 }), async (ptr, length) => {
      const data = new Uint8Array(ptr + 16), view = new DataView(data.buffer)
      view.setUint32(ptr, ptr + 8, true)
      view.setUint32(ptr + 4, 8, true)
      view.setUint32(ptr + 8, 128, true)
      view.setUint32(ptr + 12, length, true)
      // The program ends with the number of bytes it read as its exit code
      const wasmBytes = wat(`(module
        (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
        (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
        (memory (export "memory") 1) (data (i32.const 0) "${[...data].map(b => `\\${b.toString(16).padStart(2, '0')}`).join('')}")
        (func (export "_start") (drop (call $read (i32.const 0) (i32.const ${ptr}) (i32.const 2) (i32.const 32)))
          (call $exit (i32.load (i32.const 32)))))`)
      // The first eight zero bytes clear the second descriptor in guest memory.
      // The second read must still consume its complete original length.
      const stdin = new Uint8Array(8 + length)
      expect(await run(wasmBytes, { stdinBase64: bytesToBase64(stdin) })).toMatchObject({ exitCode: 8 + length })
    }), { numRuns: 20 })
  })

  it('records an active segment extending past memory as a trap on both the original and cold replicas', async () => {
    const base = buildWasiImportCallWasm('fd_read', [0, 0, 0, 32])
    const atEnd = (bytes: number[]) => Uint8Array.from([...base, ...section(11, [1, 0, 0x41, ...sleb(65_536), 0x0b, bytes.length, ...bytes])])
    expect(await run(atEnd([]))).toMatchObject({ exitCode: 0 })
    const store = new MemoryBytesStore()
    for (const cas of [new ContentAddressedStore({ store }), new ContentAddressedStore({ store })]) {
      expect(await run(atEnd([1]), {}, cas)).toEqual({ rejected: 'wasi:trapped' })
    }
  })
})
