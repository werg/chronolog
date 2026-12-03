import { readFile } from 'node:fs/promises'
import { describe, expect, it, vi } from 'vitest'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { DEVICE_REGISTRY_METERED_VERIFIER_SHA256, DEVICE_REGISTRY_VERIFIER_SHA256 } from '../../materializer/src/device-registry-proof-artifact.js'
import { createDeviceRegistryCasProofVerifier, putDeviceRegistryProjectionProof } from '../../materializer/src/device-registry-proof-cas.js'
import { createDeviceRegistryProofVerifier, DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED } from '../../materializer/src/device-registry-proof.js'
import { historicalDeviceProofFixture } from './historical-device-proof-fixture.js'
import { runTlaCheck } from './tla.js'

describe('retired classical device-registry proof profile', () => {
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

  it('rejects authentic historical receipts and both dynamic and statically imported verifier paths', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const fixture = await historicalDeviceProofFixture(cas)
    expect(bytesToHex(sha256Sync(fixture.wasm))).toBe(DEVICE_REGISTRY_VERIFIER_SHA256)
    expect(fixture.receipt.length).toBeGreaterThan(1_000_000)
    expect(fixture.statement.valid).toBe(true)
    expect(fixture.statement.publicKey).toHaveLength(64)
    expect(DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED).toBe(false)
    const metered = await readFile(new URL('../../materializer/assets/device-registry-verifier-metered.wasm', import.meta.url))
    expect(bytesToHex(sha256Sync(metered))).toBe(DEVICE_REGISTRY_METERED_VERIFIER_SHA256)
    const module = new WebAssembly.Module(metered)
    const compile = vi.spyOn(WebAssembly, 'compile')
    try {
      await expect(createDeviceRegistryProofVerifier(fixture.wasm)).rejects.toMatchObject({ code: 'DEVICE_PROOF_PROFILE_UNSUPPORTED' })
      await expect(createDeviceRegistryProofVerifier(undefined, { precompiledModules: { [DEVICE_REGISTRY_METERED_VERIFIER_SHA256]: module } })).rejects.toMatchObject({ code: 'DEVICE_PROOF_PROFILE_UNSUPPORTED' })
      await expect(createDeviceRegistryProofVerifier(new Uint8Array([0]))).rejects.toMatchObject({ code: 'DEVICE_PROOF_PROFILE_UNSUPPORTED' })
      expect(compile).not.toHaveBeenCalled()
    } finally { compile.mockRestore() }
  })

  it('rejects supported publication and CAS verifier construction before any storage work', async () => {
    const fixtureCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const fixture = await historicalDeviceProofFixture(fixtureCas)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const put = vi.spyOn(cas, 'put'), get = vi.spyOn(cas, 'get')
    await expect(putDeviceRegistryProjectionProof(cas, fixture)).rejects.toMatchObject({ code: 'DEVICE_PROOF_PROFILE_UNSUPPORTED' })
    await expect(createDeviceRegistryCasProofVerifier({ cas, wasm: fixture.wasm })).rejects.toMatchObject({ code: 'DEVICE_PROOF_PROFILE_UNSUPPORTED' })
    expect(put).not.toHaveBeenCalled()
    expect(get).not.toHaveBeenCalled()
  })
})
