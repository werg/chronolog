import { readFile } from 'node:fs/promises'
import { describe, expect, it, vi } from 'vitest'
import fc from 'fast-check'
import { FuelMeter } from '../../materializer/src/wasm-sandbox.js'
import { DEVICE_REGISTRY_METERED_VERIFIER_SHA256 } from '../../materializer/src/device-registry-proof-artifact.js'
import { createDeviceRegistryCasProofVerifier, putDeviceRegistryProjectionProof } from '../../materializer/src/device-registry-proof-cas.js'
import { runTlaCheck } from './tla.js'
import { bytesToHex } from '@chronolog/canonical'
import { decodeLogGenesis, encodeLogGenesis, generateEd25519KeyPair, genesisLogId, operationIdDigest, signOperationCore, verifySignedOperation, type OperationCore, type SignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createDeviceRegistryGenesis } from '../../materializer/src/std/device-registry.js'
import { createReplayCheckpoint } from '../../materializer/src/replay-derivation.js'
import { createDeviceRegistryProofVerifier, type DeviceRegistryProjection } from '../../materializer/src/device-registry-proof.js'

const files = new URL('../../../proofs/device-registry/fixtures/', import.meta.url)
const load = async (name: string) => new Uint8Array(await readFile(new URL(name, files)))
const wasm = () => readFile(new URL('../../materializer/assets/device-registry-verifier.wasm', import.meta.url))
async function fixture() {
  const [receipt, journal, verifier] = await Promise.all([load('receipt.bin'), load('journal.json'), wasm().then(createDeviceRegistryProofVerifier)])
  const expected = JSON.parse(new TextDecoder().decode(journal)) as DeviceRegistryProjection
  return { proof: { receipt, journal }, verifier, expected }
}

describe('real transparent device registry projection proofs', () => {
  it('models cryptographic validity separately from coverage and local acceptance', async () => {
    const spec = new URL('../../../specs/tla/PrivateProjectionCoverage.', import.meta.url)
    const source = await readFile(new URL(`${spec.href}tla`), 'utf8')
    const config = await readFile(new URL(`${spec.href}cfg`), 'utf8')
    const result = await runTlaCheck({ source, config, maxStates: 10000, maxDepth: 32 })
    expect(result.verdict, result.reason ?? undefined).toBe('proved')
    expect(result.distinctStates).toBeGreaterThan(10)
    // Mutation check: accepting valid evidence without learning its source-wide
    // coverage must be refuted, even when its predicate is false (a revocation).
    const forgotten = source.replace("known' = IF v /\\ q THEN known \\cup c ELSE known", 'UNCHANGED known')
    expect(forgotten).not.toBe(source)
    const counterexample = await runTlaCheck({ source: forgotten, config, maxStates: 10000, maxDepth: 32 })
    expect(counterexample.verdict).toBe('refuted')
    expect(counterexample.violationName).toBe('VerifiedCoverageLearned')
  })

  it('pins exactly the genesis/module profile executed by the ZK guest', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const template = await createDeviceRegistryGenesis({ cas, administrator: '00'.repeat(32), salt: new Uint8Array(16) })
    expect(encodeLogGenesis(template)).toEqual(await load('template-genesis.cbor'))
  })

  it('matches full signed QuickJS replay and verifies the actual proof without witness disclosure', async () => {
    const f = await fixture()
    const witness = JSON.parse(new TextDecoder().decode(await load('witness.json'))) as { genesis: number[]; operations: { core: number[]; signature: number[] }[] }
    const genesis = decodeLogGenesis(Uint8Array.from(witness.genesis))
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await createDeviceRegistryGenesis({ cas, administrator: (genesis.initialTopics.$admission as { administrator: string }).administrator, salt: genesis.salt })
    const signed = new Map<string, SignedOperation>()
    const inputs = await Promise.all(witness.operations.map(async op => {
      const item = { coreBytes: Uint8Array.from(op.core), signature: Uint8Array.from(op.signature) }
      const verified = await verifySignedOperation(item)
      signed.set(bytesToHex(verified.opId), item)
      return verified
    }))
    const replay = await createReplayCheckpoint({ genesis, cas, inputs, signedOperation: async id => signed.get(id) ?? null })
    const result = f.verifier.verify(f.proof, f.expected)
    expect(result.coverage).toEqual([...signed.keys()].sort())
    expect(result.valid).toBe((replay.cache.topics.devices as Record<string, unknown>)[`${result.target}:${result.publicKey}`] === result.wrapKey)
    expect(result.valid).toBe(true)
  }, 30000)

  it('keeps target/device removals permanent and wrapping keys immutable in the pinned source', async () => {
    const administrator = await generateEd25519KeyPair()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const genesis = await createDeviceRegistryGenesis({ cas, administrator: bytesToHex(administrator.publicKeyBytes), salt: new Uint8Array(16) })
    const target = '11'.repeat(32), publicKey = '22'.repeat(32), wrapKey = '33'.repeat(32)
    const actions = [
      { action: 'add', target, publicKey, wrapKey },
      { action: 'add', target, publicKey, wrapKey: '44'.repeat(32) },
      { action: 'remove', target, publicKey },
      { action: 'add', target, publicKey, wrapKey },
    ]
    const signed = new Map<string, SignedOperation>()
    const inputs = await Promise.all(actions.map(async (input, i) => {
      const core: OperationCore = { version: 1, logId: genesisLogId(genesis), author: administrator.publicKeyBytes,
        operationId: `action-${i}`, authorTimestampMs: BigInt(i), nonce: new Uint8Array(16).fill(i), visibility: 'public', updates: [{ topic: 'devices', input }] }
      const opId = operationIdDigest(core)
      signed.set(bytesToHex(opId), await signOperationCore(core, administrator.privateKey))
      return { core, opId }
    }))
    const before = await createReplayCheckpoint({ genesis, cas, inputs: inputs.slice(0, 2), signedOperation: async id => signed.get(id) ?? null })
    expect((before.cache.topics.devices as Record<string, unknown>)[`${target}:${publicKey}`]).toBe(wrapKey)
    const after = await createReplayCheckpoint({ genesis, cas, inputs, signedOperation: async id => signed.get(id) ?? null })
    expect((after.cache.topics.devices as Record<string, unknown>)[`${target}:${publicKey}`]).toBe('')
  })

  it('refuses arbitrary verifier bytes, source/query substitution and incomplete coverage', async () => {
    const f = await fixture()
    await expect(createDeviceRegistryProofVerifier(new Uint8Array([0]))).rejects.toThrow('DEVICE_PROOF_VERIFIER_MISMATCH')
    for (const key of ['source', 'target', 'publicKey', 'wrapKey'] as const) {
      expect(() => f.verifier.verify(f.proof, { ...f.expected, [key]: '00'.repeat(32) })).toThrow('DEVICE_PROOF_QUERY_MISMATCH')
    }
    expect(() => f.verifier.verify(f.proof, { ...f.expected, coverage: [...f.expected.coverage, '11'.repeat(32)] })).toThrow('DEVICE_PROOF_COVERAGE_INCOMPLETE')
  })

  it('reports forbidden local compilation as runtime unavailability, never an invalid source proof', async () => {
    const bytes = await wasm()
    const compile = vi.spyOn(WebAssembly, 'compile').mockImplementation(() => { throw new Error('Runtime compilation forbidden') })
    try {
      await expect(createDeviceRegistryProofVerifier(bytes)).rejects.toMatchObject({ code: 'UNSUPPORTED_REDUCER_RUNTIME' })
    } finally { compile.mockRestore() }
  })

  it('uses the same metered verifier through chunked CAS and static Worker module imports', async () => {
    const f = await fixture()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const refs = await putDeviceRegistryProjectionProof(cas, f.proof)
    const compiled = await WebAssembly.compile(await readFile(new URL('../../materializer/assets/device-registry-verifier-metered.wasm', import.meta.url)))
    const compile = vi.spyOn(WebAssembly, 'compile').mockImplementation(() => { throw new Error('Runtime compilation forbidden') })
    try {
      const verifier = await createDeviceRegistryCasProofVerifier({ cas, precompiledModules: { [DEVICE_REGISTRY_METERED_VERIFIER_SHA256]: compiled } })
      const fuel = new FuelMeter(2000000)
      expect(await verifier.verify(refs, f.expected, { fuel })).toEqual(f.expected)
      expect(fuel.used).toBeGreaterThan(100)
      const short = new FuelMeter(100)
      await expect(verifier.verify(refs, f.expected, { fuel: short })).rejects.toThrow('FUEL_EXHAUSTED')
      expect(short.exhausted).toBe(true)
      await expect(verifier.verify(refs, f.expected, { maxMemoryBytes: 16 * 1024 * 1024 })).rejects.toThrow('DEVICE_PROOF_MEMORY_LIMIT')
    } finally { compile.mockRestore() }
  }, 30000)

  it('cryptographically binds journal and proof bytes, including the claimed boolean', async () => {
    const f = await fixture()
    const journal = new TextEncoder().encode(new TextDecoder().decode(f.proof.journal).replace('"valid":true', '"valid":false'))
    expect(() => f.verifier.verify({ ...f.proof, journal }, f.expected)).toThrow('DEVICE_PROOF_INVALID')
    fc.assert(fc.property(fc.integer({ min: 0, max: f.proof.receipt.length - 1 }), fc.integer({ min: 1, max: 255 }), (position, mask) => {
      const receipt = f.proof.receipt.slice()
      receipt[position]! ^= mask
      // Receipt contains non-cryptographic metadata; mutating every arbitrary byte is not necessarily invalid.
      // Truncation is always invalid and probes parser bounds at many offsets.
      expect(() => f.verifier.verify({ ...f.proof, receipt: receipt.subarray(0, position) }, f.expected)).toThrow()
    }), { numRuns: 12 })
  }, 30000)
})
