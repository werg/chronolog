import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { DerivationTable, putWasiProcessDescriptor, runWasiProcess, WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE } from '@chronolog/materializer'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { buildWasiImportCallWasm, section, sleb } from '../../materializer/src/wasi-process-test-fixture.js'

describe('WASI guest memory across reads and instantiation', () => {
  it.each(['fd_read', 'fd_pread'] as const)('%s uses the original destinations when the first read overlaps the second descriptor', async name => {
    const offset = name === 'fd_pread' ? 1 : 0
    await fc.assert(fc.asyncProperty(fc.integer({ min: 0, max: 7 }), fc.integer({ min: 1, max: 64 }), async (ptr, length) => {
      const data = new Uint8Array(ptr + 16), view = new DataView(data.buffer)
      view.setUint32(ptr, ptr + 8, true)
      view.setUint32(ptr + 4, 8, true)
      view.setUint32(ptr + 8, 128, true)
      view.setUint32(ptr + 12, length, true)
      const args = [0, ptr, 2, ...(offset ? [1n] : []), 32]
      const wasmBytes = buildWasiImportCallWasm(name, args, { data })
      // The first eight zero bytes clear the second descriptor in guest memory.
      // The second read must still consume its complete original length.
      const stdin = new Uint8Array(offset + 8 + length)
      const result = await runWasiProcess({ wasmBytes, stdin, intentId: 'read', authorTimestampMs: 1, maxHostBytes: 4096 })
      expect(result.usage.casBytes).toBe(8 + length)
    }), { numRuns: 20 })
  })

  it('records an active segment extending past memory as a trap on both the original and cold replicas', async () => {
    const base = buildWasiImportCallWasm('fd_read', [0, 0, 0, 32])
    const atEnd = (bytes: number[]) => Uint8Array.from([...base, ...section(11, [1, 0, 0x41, ...sleb(65_536), 0x0b, bytes.length, ...bytes])])
    await expect(runWasiProcess({ wasmBytes: atEnd([]), intentId: 'empty', authorTimestampMs: 1 })).resolves.toMatchObject({ exitCode: 0 })
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
    const program = await putBlobDag(cas, atEnd([1]), 'public')
    const fn = await putWasiProcessDescriptor(cas, { format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE,
      program: casRef(program.hash), maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000 })
    const params = { args: [], env: {}, intentId: 'segment', authorTimestampMs: 1, pageRoots: [] }
    const sandbox = { invoke: async (): Promise<never> => { throw new Error('unexpected sandbox call') } }
    for (const target of [cas, new ContentAddressedStore({ store })]) {
      const table = new DerivationTable({ cas: target, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' } })
      const answer = await table.verifyRequest({ fn, inputs: { inputs: {}, params }, context: null })
      expect(answer).toMatchObject({ basis: 'executed', output: { rejected: 'wasi:trap' } })
    }
  })
})
