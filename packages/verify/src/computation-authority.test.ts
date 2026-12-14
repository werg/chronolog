import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { generateSigningKeyPair, signClaim } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putDerivationNode } from '@chronolog/records'
import { ClaimVerifier, evaluateDerivation, QuickJsSandbox, type DerivationRunner } from '@chronolog/materializer'

describe('Layer 3 — provenance cannot authorize computation', () => {
  it('ignores a forged persisted memo and binds subsequent reuse to the exact runtime runner', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const fn = casRef(await cas.put(utf8('pinned test runtime'), [], 'public'))
    const drv = await putDerivationNode(cas, { format: 'chronolog-drv/v2', profile: 'wasi-cas-v1', fn, inputs: [], params: {}, limits: { maxMemoryBytes: 1024, maxFuel: 100 }, verifiable: true })
    const forged = await cas.put(utf8('forged memo output'), [], 'public')
    const entries = new Map([[drv.hash, forged]])
    const memo = { get: async (hash: string) => entries.get(hash) ?? null, set: async (hash: string, value: string) => { entries.set(hash, value) } }
    let executions = 0
    const casRunners: Record<string, DerivationRunner> = { [fn]: async () => { executions++; return casRef(await cas.put(utf8('independent output'), [], 'public')) } }
    const sandbox = new QuickJsSandbox()
    try {
      const args = { drvRefOrHash: drv.ref, cas, sandbox, memo, runners: { 'wasi-cas-v1': casRunners } }
      const first = await evaluateDerivation(args)
      expect(first.outputHash).not.toBe(forged)
      expect(first.fromCache).toBe(false)
      expect((await evaluateDerivation(args)).fromCache).toBe(true)
      expect(executions).toBe(1)
      // A caller can replace a runtime registration without replacing the registry object.
      // A result from the prior function must not be relabeled a computation by the new one.
      casRunners[fn] = async () => { executions++; return casRef(await cas.put(utf8('changed runtime output'), [], 'public')) }
      const changed = await evaluateDerivation(args)
      expect(changed.fromCache).toBe(false)
      expect(changed.outputRef).not.toBe(first.outputRef)
      expect(executions).toBe(2)
    } finally { sandbox.dispose() }
  })

  it('rejects signed claims when computation is unavailable, including unanimous provenance', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const fn = casRef(await cas.put(utf8('external builder'), [], 'public'))
    const drv = await putDerivationNode(cas, { format: 'chronolog-drv/v2', profile: 'external', fn, inputs: [], params: {}, limits: { maxMemoryBytes: 1024, maxFuel: 100 }, verifiable: false })
    const output = casRef(await cas.put(utf8('claimed output'), [], 'public'))
    const signers = await Promise.all([generateSigningKeyPair(), generateSigningKeyPair()])
    const claims = await Promise.all(signers.map(key => signClaim({ kind: 'build', drvRef: drv.ref, outputRef: output, runtime: 'external' }, bytesToHex(key.publicKeyBytes), key.privateKey)))
    const sandbox = new QuickJsSandbox()
    try {
      const verifier = new ClaimVerifier({ recompute: async ref => (await evaluateDerivation({ drvRefOrHash: ref, cas, sandbox })).outputRef })
      await expect(verifier.resolve(drv.ref, claims)).rejects.toThrow('DRV_NOT_VERIFIABLE')
    } finally { sandbox.dispose() }
  })
})
