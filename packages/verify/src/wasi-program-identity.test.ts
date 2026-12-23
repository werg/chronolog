import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { runWasiProcess } from '@chronolog/materializer'
import { JetRegistry } from '../../kernel/src/contracts.js'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'

/** A valid no-op process; the custom section distinguishes source identities without changing behavior. */
function processWithMetadata(metadata: Uint8Array): Uint8Array {
  return Uint8Array.from([
    0, 97, 115, 109, 1, 0, 0, 0,
    1, 4, 1, 0x60, 0, 0,
    3, 2, 1, 0,
    5, 4, 1, 1, 1, 1,
    7, 19, 2, 6, 109, 101, 109, 111, 114, 121, 2, 0, 6, 95, 115, 116, 97, 114, 116, 0, 0,
    10, 4, 1, 2, 0, 0x0b,
    0, metadata.length + 1, 0, ...metadata,
  ])
}

describe('WASI process byte identity', () => {
  it.each(['canonical', 'jet', 'audit'] as const)('refuses relabeled source bytes in %s mode for arbitrary source views', async mode => {
    await fc.assert(fc.asyncProperty(
      fc.uint8Array({ minLength: 1, maxLength: 64 }),
      fc.uint8Array({ maxLength: 16 }),
      fc.uint8Array({ maxLength: 16 }),
      async (metadata, prefix, suffix) => {
        const pinned = processWithMetadata(metadata)
        const hash = bytesToHex(sha256Sync(pinned))
        const otherMetadata = metadata.slice()
        otherMetadata[0] = otherMetadata[0]! ^ 1
        const other = processWithMetadata(otherMetadata)
        const backing = Uint8Array.from([...prefix, ...other, ...suffix])
        const wasmBytes = backing.subarray(prefix.length, prefix.length + other.length)
        expect(WebAssembly.validate(wasmBytes)).toBe(true)
        const registry = new JetRegistry()
        let invocations = 0
        registry.register({
          jetId: 'pinned-process', profileId: 'wasi-proc-v2', programHash: hash, version: '1',
          invoke: () => { invocations++; throw new Error('WRONG_PROGRAM_JET_INVOKED') },
        })
        await expect(runWasiProcess({
          wasmBytes, programHash: hash, intentId: 'identity-property', authorTimestampMs: 1,
          ...(mode === 'canonical' ? {} : { jetRegistry: registry }),
          auditMode: mode === 'audit',
        })).rejects.toThrow('WASI_PROGRAM_HASH_MISMATCH')
        expect(invocations).toBe(0)
      },
    ), { numRuns: 64 })
  })

  it('preserves every initial filename and byte value through a canonical no-op process', async () => {
    const wasmBytes = processWithMetadata(new Uint8Array())
    await fc.assert(fc.asyncProperty(
      fc.dictionary(fc.constantFrom('__proto__', 'constructor', 'toString', 'hasOwnProperty', 'input.txt'), fc.uint8Array({ maxLength: 64 })),
      async files => {
        const result = await runWasiProcess({ wasmBytes, files, intentId: 'filename-property', authorTimestampMs: 1 })
        expect(Object.getPrototypeOf(result.files)).toBe(Object.prototype)
        expect(new Map(Object.entries(result.files))).toEqual(new Map(Object.entries(files)))
        expect(JSON.parse(JSON.stringify(result.files))).toEqual(JSON.parse(JSON.stringify(files)))
      },
    ), { numRuns: 32 })
  })

  it('deterministically bounds host work without changing successful outputs/usage or allowing a jet bypass', async () => {
    const wasmBytes = buildInvocationWasiProcWasm()
    const programHash = bytesToHex(sha256Sync(wasmBytes))
    await fc.assert(fc.asyncProperty(
      fc.uint8Array({ maxLength: 64 }), fc.integer({ min: 1, max: 4096 }),
      async (stdin, maxHostBytes) => {
        const base = { wasmBytes, programHash, stdin, args: ['tool'], env: { K: 'V' }, intentId: 'host-budget-property', authorTimestampMs: 1 }
        let jetCalls = 0
        const registry = new JetRegistry()
        registry.register({ jetId: 'must-not-bypass', profileId: 'wasi-proc-v2', programHash, version: '1',
          invoke: () => { jetCalls++; throw new Error('HOST_LIMIT_JET_BYPASS') } })
        const execute = async () => {
          try { return { kind: 'result' as const, value: await runWasiProcess({ ...base, maxHostBytes, jetRegistry: registry }) } }
          catch (error) {
            expect(error).toBeInstanceOf(Error)
            expect((error as Error).message).toBe('WASI_HOST_LIMIT_EXCEEDED')
            return { kind: 'limit' as const }
          }
        }
        const first = await execute(), second = await execute()
        expect(second).toEqual(first)
        expect(jetCalls).toBe(0)
        if (first.kind === 'result') expect(first.value).toEqual(await runWasiProcess(base))
      },
    ), { numRuns: 32 })
  })
})
