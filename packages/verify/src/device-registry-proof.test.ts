import { readFile } from 'node:fs/promises'
import { describe, expect, it, vi } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { decodeLogGenesis, encodeLogGenesis, generateSigningKeyPair, genesisLogId, operationIdDigest, signOperationCore, verifySignedOperation, type OperationCore, type SignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createDeviceRegistryGenesis } from '../../materializer/src/std/device-registry.js'
import { createReplayCheckpoint } from '../../materializer/src/replay-derivation.js'
import { createDeviceRegistryCasProofVerifier, putDeviceRegistryProjectionProof } from '../../materializer/src/device-registry-proof-cas.js'
import { createDeviceRegistryProofVerifier, DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED } from '../../materializer/src/device-registry-proof.js'
import { DEVICE_REGISTRY_METERED_VERIFIER_SHA256 } from '../../materializer/src/device-registry-proof-artifact.js'
import { FuelMeter } from '../../materializer/src/wasm-sandbox.js'
import type { DeviceRegistryProjection } from '../../materializer/src/device-registry-proof.js'
import { runTlaCheck } from './tla.js'

const load = async (name: string) => new Uint8Array(await readFile(new URL(`../../../proofs/device-registry/fixtures/${name}`, import.meta.url)))

describe('qualified device registry proofs and independent replay', () => {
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

  it('keeps the qualified guest template byte-identical to the current registry source', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const template = await createDeviceRegistryGenesis({ cas, administrator: '00'.repeat(1952), salt: new Uint8Array(16) })
    expect(encodeLogGenesis(template)).toEqual(await load('template-genesis.cbor'))
  })

  it('checks the signed proof witness against independent full QuickJS replay', async () => {
    const expected = JSON.parse(new TextDecoder().decode(await load('expected.json'))) as { source: string; target: string; publicKey: string; wrapKey: string; coverage: string[]; valid: boolean }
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
    expect(expected.source).toBe(bytesToHex(genesisLogId(genesis)))
    expect(expected.coverage).toEqual([...signed.keys()].sort())
    expect(expected.valid).toBe((replay.cache.topics.devices as Record<string, unknown>)[`${expected.target}:${expected.publicKey}`] === expected.wrapKey)
    expect(expected.valid).toBe(true)
  }, 30000)

  it('keeps target/device removals permanent and wrapping keys immutable in the pinned source', async () => {
    const administrator = await generateSigningKeyPair()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const genesis = await createDeviceRegistryGenesis({ cas, administrator: bytesToHex(administrator.publicKeyBytes), salt: new Uint8Array(16) })
    const target = '11'.repeat(32), publicKey = '22'.repeat(1952), wrapKey = '33'.repeat(1216)
    const actions = [
      { action: 'add', target, publicKey, wrapKey },
      { action: 'add', target, publicKey, wrapKey: '44'.repeat(1216) },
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

  it('requires active public verification of both real receipts with bounded dynamic and static runtimes', async () => {
    expect(DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED).toBe(true)
    const raw = new Uint8Array(await readFile(new URL('../../materializer/assets/device-registry-verifier.wasm', import.meta.url)))
    const metered = new Uint8Array(await readFile(new URL('../../materializer/assets/device-registry-verifier-metered.wasm', import.meta.url)))
    const module = await WebAssembly.compile(metered)
    const dynamic = await createDeviceRegistryProofVerifier(raw)
    const compile = vi.spyOn(WebAssembly, 'compile').mockImplementation(() => { throw new Error('Static verification must not compile at runtime') })
    try {
      const statically = await createDeviceRegistryProofVerifier(undefined, { precompiledModules: { [DEVICE_REGISTRY_METERED_VERIFIER_SHA256]: module } })
      for (const prefix of ['', 'admission/']) {
        const proof = { receipt: await load(prefix + 'receipt.bin'), journal: await load(prefix + 'journal.json') }
        const expected = JSON.parse(new TextDecoder().decode(await load(prefix + 'expected.json'))) as DeviceRegistryProjection
        expect(expected.valid).toBe(true)
        const dynamicFuel = new FuelMeter(2_000_000), staticFuel = new FuelMeter(2_000_000)
        expect(dynamic.verify(proof, expected, { fuel: dynamicFuel, maxMemoryBytes: 16 * 1024 * 1024 })).toEqual(expected)
        expect(statically.verify(proof, expected, { fuel: staticFuel, maxMemoryBytes: 16 * 1024 * 1024 })).toEqual(expected)
        expect(dynamicFuel.used).toBeGreaterThan(100)
        expect(staticFuel.used).toBe(dynamicFuel.used)
        expect(dynamicFuel.exhausted).toBe(false)
        const unresolved = { ...proof, receipt: await load(prefix + 'unresolved-receipt.bin') }
        expect(() => dynamic.verify(unresolved, expected)).toThrow('DEVICE_PROOF_INVALID')
        expect(() => statically.verify(unresolved, expected)).toThrow('DEVICE_PROOF_INVALID')
        expect(() => dynamic.verify(proof, expected, { maxMemoryBytes: 8 * 1024 * 1024 })).toThrow('DEVICE_PROOF_MEMORY_LIMIT')
        const fuel = new FuelMeter(1)
        expect(() => dynamic.verify(proof, expected, { fuel })).toThrow('FUEL_EXHAUSTED')
        expect(fuel.exhausted).toBe(true)
      }
      await expect(createDeviceRegistryProofVerifier(Uint8Array.of(0))).rejects.toThrow('DEVICE_PROOF_VERIFIER_MISMATCH')
      const empty = new WebAssembly.Module(Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0))
      await expect(createDeviceRegistryProofVerifier(undefined, { precompiledModules: { ['00'.repeat(32)]: module } })).rejects.toThrow('DEVICE_PROOF_VERIFIER_MISMATCH')
      await expect(createDeviceRegistryProofVerifier(undefined, { precompiledModules: { [DEVICE_REGISTRY_METERED_VERIFIER_SHA256]: empty } })).rejects.toThrow('DEVICE_PROOF_ABI_INVALID')
      expect(compile).not.toHaveBeenCalled()
    } finally { compile.mockRestore() }
  }, 30000)

  it('rejects oversized proof publication and unpinned CAS verifier construction before storage work', async () => {
    const proof = { receipt: await load('receipt.bin'), journal: await load('journal.json') }
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const put = vi.spyOn(cas, 'put'), get = vi.spyOn(cas, 'get')
    for (const candidate of [
      { ...proof, receipt: new Uint8Array() },
      { ...proof, receipt: new Uint8Array(1024 * 1024 + 1) },
      { ...proof, journal: new Uint8Array(32769) },
    ]) await expect(putDeviceRegistryProjectionProof(cas, candidate)).rejects.toThrow('DEVICE_PROOF_BYTES_INVALID')
    await expect(createDeviceRegistryCasProofVerifier({ cas, wasm: Uint8Array.of(0) })).rejects.toThrow('DEVICE_PROOF_VERIFIER_MISMATCH')
    expect(put).not.toHaveBeenCalled()
    expect(get).not.toHaveBeenCalled()
  })
})
