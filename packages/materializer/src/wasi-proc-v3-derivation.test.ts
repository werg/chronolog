import { describe, expect, it } from 'vitest'
import { encodeCanonicalCbor, utf8, type CborMapKey, type CborValue } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, decodeDerivationNode, MemoryBytesStore, parseCasRef, putBlobDag, putDerivationNode, readBlobDag } from '@chronolog/records'
import { DerivationRefusedError, evaluateDerivation, verifyDerivationOutput } from './derivation.js'
import { DerivationTable } from './derivation-table.js'
import { putWasiProcV3Derivation } from './wasi-proc-v3-derivation.js'
import { wasiProcV3Stdin, wasiProcV3Stdout } from './wasi-proc-v3.js'
import { device, wat } from './wasi-proc-v3-test-fixture.js'
import { jobsOnlySandbox } from './sandbox.fixture.js'

/** Copies its input to its output, then does `end`. */
const echo = (end = '') => wat(`(module
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 2)
  (func (export "_start")
    (loop $more
      (i32.store (i32.const 0) (i32.const 1024))
      (i32.store (i32.const 4) (i32.const 65536))
      (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
      (if (i32.load (i32.const 8)) (then
        (i32.store (i32.const 4) (i32.load (i32.const 8)))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 12)))
        (br $more))))
    ${end}))`)

/** Writes the first eight bytes of a file of its drive. */
const readsDrive = wat(`(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 64) "mnt/a.txt")
  (func (export "_start")
    (drop (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 9) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 16)))
    (i32.store (i32.const 0) (i32.const 1024))
    (i32.store (i32.const 4) (i32.const 8))
    (drop (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8)))
    (i32.store (i32.const 4) (i32.load (i32.const 8)))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 12)))))`)

const outputOf = async (cas: ContentAddressedStore, ref: string) => JSON.parse(new TextDecoder().decode((await cas.get(parseCasRef(ref)))!.bytes)) as Record<string, JsonValue>

/** What a log records for the request: the reference in its execution claim. */
async function recorded(cas: ContentAddressedStore, fn: string, inputs: JsonValue, context: JsonValue): Promise<string> {
  const table = new DerivationTable({ cas, allowed: new Set([fn]), policy: { mode: 'execute' }, sandbox: jobsOnlySandbox('no reducer runs here') })
  await table.resolve({ fn, inputs, context })
  return table.known({ fn, inputs, context })!.outputRoot
}

describe('one complete command outside a log', () => {
  it('comes to what a log records for the same request, and to the same on a device that has only the node and what it links', async () => {
    const { cas, describeProgram, drive } = await device()
    const cases: readonly [string, JsonValue, JsonValue | undefined][] = [
      [await describeProgram(echo()), { args: ['echo'], env: { A: 'b' }, stdin: 'hello', timeMs: 5, intentId: 'one' }, undefined],
      [await describeProgram(readsDrive), { args: ['read'] }, await drive({ '/a.txt': utf8('on drive') })],
    ]
    for (const [fn, inputs, context] of cases) {
      const { ref, hash } = await putWasiProcV3Derivation(cas, { fn, inputs, ...(context === undefined ? {} : { context }) })
      const { outputRef } = await evaluateDerivation({ cas, drvRefOrHash: ref })
      expect(outputRef).toBe(await recorded(cas, fn, inputs, context ?? null))
      expect(await outputOf(cas, outputRef)).toMatchObject({ exitCode: 0, stdout: context === undefined ? 'hello' : 'on drive' })

      const cold = new ContentAddressedStore({ store: new MemoryBytesStore() })
      await cold.putManyVerified(await cas.collectSubgraph([hash], { allowedPartition: 'public' }))
      expect(await verifyDerivationOutput({ cas: cold, drvRefOrHash: ref, expectedOutputRef: outputRef })).toEqual({ valid: true, outputRef })
      const other = casRef(await cold.put(utf8('{"exitCode":0}'), []))
      expect(await verifyDerivationOutput({ cas: cold, drvRefOrHash: ref, expectedOutputRef: other })).toEqual({ valid: false, expectedOutputRef: other, actualOutputRef: outputRef })
    }
  })

  it('never gives a refused run as an output, and still says whether a claimed refusal is right', async () => {
    const { cas, describeProgram } = await device()
    const fn = await describeProgram(echo('unreachable'))
    const { ref, hash } = await putWasiProcV3Derivation(cas, { fn, inputs: { stdin: 'x' } })
    const refused = await evaluateDerivation({ cas, drvRefOrHash: ref }).then(() => null, (error: unknown) => error)
    expect(refused).toBeInstanceOf(DerivationRefusedError)
    const refusalRef = (refused as DerivationRefusedError).refusalRef!
    expect(refused).toMatchObject({ drvHash: hash, rejected: 'wasi:trapped' })
    expect(refusalRef).toBe(await recorded(cas, fn, { stdin: 'x' }, null))
    expect(await verifyDerivationOutput({ cas, drvRefOrHash: ref, expectedOutputRef: refusalRef })).toEqual({ valid: true, rejected: 'wasi:trapped' })
    const claimed = casRef(await cas.put(utf8('{"exitCode":0,"stdout":"x"}'), []))
    expect(await verifyDerivationOutput({ cas, drvRefOrHash: ref, expectedOutputRef: claimed })).toEqual({ valid: false, expectedOutputRef: claimed, actualOutputRef: refusalRef })
  })

  it('takes a node only as a log would run it: the descriptor\'s limits, no other inputs, and nothing that needs the log', async () => {
    const { cas, describeProgram } = await device()
    const fn = await describeProgram(echo())
    const { derivation } = await putWasiProcV3Derivation(cas, { fn, inputs: { stdin: 'x' } })
    const loose = casRef(await cas.put(utf8('{ "stdin": "x" }'), [], 'public'))
    for (const wrong of [
      { ...derivation, limits: { ...derivation.limits, maxFuel: derivation.limits.maxFuel + 1 } },
      { ...derivation, limits: { ...derivation.limits, maxMemoryBytes: 65_536 } },
      { ...derivation, params: { stdin: 'y' } },
      { ...derivation, inputs: [] },
      { ...derivation, inputs: [...derivation.inputs, { name: 'stdin', ref: loose }] },
      { ...derivation, inputs: [{ name: 'inputs', ref: loose }] },
    ]) await expect(evaluateDerivation({ cas, drvRefOrHash: (await putDerivationNode(cas, wrong)).ref })).rejects.toThrow('DERIVATION_WASI_RUN_INVALID')
    const asks = await putWasiProcV3Derivation(cas, { fn: await describeProgram(echo(), echo(), true), inputs: {} })
    await expect(evaluateDerivation({ cas, drvRefOrHash: asks.ref })).rejects.toThrow('DERIVATION_NEEDS_LOG')
  })
})

describe('standard input by reference', () => {
  it('gives the program the bytes the reference names, as many as a stream holds', async () => {
    const { cas, describeProgram } = await device()
    const fn = await describeProgram(echo())
    const run = async (bytes: Uint8Array) => {
      const stdinRef = casRef((await putBlobDag(cas, bytes, 'public')).hash)
      return { stdinRef, ...await putWasiProcV3Derivation(cas, { fn, inputs: { stdinRef } }) }
    }
    const small = await run(utf8('hello'))
    expect(await outputOf(cas, (await evaluateDerivation({ cas, drvRefOrHash: small.ref })).outputRef)).toMatchObject({ exitCode: 0, stdout: 'hello' })
    expect(await outputOf(cas, (await evaluateDerivation({ cas, drvRefOrHash: (await run(new Uint8Array(0))).ref })).outputRef)).toMatchObject({ exitCode: 0, stdout: '' })

    // No text, and in several parts: it comes back as the same content
    const large = await run(Uint8Array.from({ length: 3 << 20 }, (_, i) => i * 7 + (i >> 8)))
    expect(await outputOf(cas, (await evaluateDerivation({ cas, drvRefOrHash: large.ref })).outputRef)).toMatchObject({ exitCode: 0, stdout: '', stdoutRef: large.stdinRef })
    for (const { ref, stdinRef } of [small, large]) {
      const output = await outputOf(cas, (await evaluateDerivation({ cas, drvRefOrHash: ref })).outputRef)
      expect(await wasiProcV3Stdout(cas, output, 'public')).toEqual(await wasiProcV3Stdin(cas, { stdinRef }, 'public'))
    }

    await expect(evaluateDerivation({ cas, drvRefOrHash: (await run(new Uint8Array((4 << 20) + 1))).ref })).rejects.toThrow('DERIVATION_REFUSED:wasi:invalid_input')
    for (const stdinRef of ['hello', 7, null]) {
      const { ref } = await putWasiProcV3Derivation(cas, { fn, inputs: { stdinRef } })
      await expect(evaluateDerivation({ cas, drvRefOrHash: ref })).rejects.toThrow('DERIVATION_REFUSED:wasi:invalid_input')
    }
  })

  it('refuses content that contradicts itself', async () => {
    const { cas, describeProgram } = await device()
    const fn = await describeProgram(echo())
    // Two parts that say they are of 64 KiB, and the second isn't
    const parts = [await cas.put(new Uint8Array(65_536), [], 'public'), await cas.put(utf8('short'), [], 'public')]
    const root = new Map<string, unknown>([['format', 'chronolog-blob/v1'], ['bytes', 131_072n], ['children', parts.map(part => [part, 65_536n])]])
    const stdinRef = casRef(await cas.put(encodeCanonicalCbor(root as Map<CborMapKey, CborValue>), parts.toSorted(), 'public'))
    const { ref } = await putWasiProcV3Derivation(cas, { fn, inputs: { stdinRef } })
    await expect(evaluateDerivation({ cas, drvRefOrHash: ref })).rejects.toThrow('DERIVATION_REFUSED:wasi:invalid_input')
  })

  it('goes with the node, and is asked for by its hash where it is missing', async () => {
    const { cas, describeProgram } = await device()
    const fn = await describeProgram(echo())
    const bytes = new Uint8Array(1 << 20).fill(65), { hash: stdin } = await putBlobDag(cas, bytes, 'public')
    const { hash, ref } = await putWasiProcV3Derivation(cas, { fn, inputs: { stdinRef: casRef(stdin) } })
    expect(decodeDerivationNode((await cas.get(hash))!.bytes).inputs.map(input => input.name)).toEqual(['inputs'])
    const all = await cas.collectSubgraph([hash], { allowedPartition: 'public' })
    const cold = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await cold.putManyVerified(all.filter(node => node.hash !== stdin))
    await expect(evaluateDerivation({ cas: cold, drvRefOrHash: ref })).rejects.toMatchObject({ hash: stdin })
    await cold.putManyVerified(all)
    const { outputRef } = await evaluateDerivation({ cas: cold, drvRefOrHash: ref })
    expect(await readBlobDag(cold, parseCasRef((await outputOf(cold, outputRef)).stdoutRef as string), 'public')).toEqual(bytes)
  })
})
