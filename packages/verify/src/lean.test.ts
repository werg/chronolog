import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore, putProofCertV2Node, putTreeDag } from '@chronolog/records'
import { buildProofCertBundle, runNanodaKernelWasi, verifyLeanCertificate } from './lean.js'
import { ledgerPolicy, VERIFIED_LEDGER_TS } from './lean.fixture.js'

describe('Lean reducer certificate policy', () => {
  it('refuses substituted propositions, environments and axiom lists even for a checked theorem', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const leanExportBytes = await readFile(new URL('../../../specs/lean/ledger-v1.export', import.meta.url))
    const { ref: srcRef } = await putTreeDag(cas, { 'ledger.ts': VERIFIED_LEDGER_TS })
    const policy = await ledgerPolicy(cas, leanExportBytes)
    const { certRef, cert, extracted } = await buildProofCertBundle({
      cas, srcRef, entrySource: VERIFIED_LEDGER_TS, exportName: 'ledger', leanExportBytes,
      theorems: policy.requiredTheorems, axioms: policy.axioms,
    })
    const options = { cas, certRef, srcRef, exportName: 'ledger', entryPath: 'ledger.ts',
      expectedContractHash: extracted.contractHash, ...policy }
    const wrong = [{ ...policy.requiredTheorems[0]!, propositionHash: '0'.repeat(64) }]
    const swapped = await putProofCertV2Node(cas, { ...cert, theorems: wrong })
    expect((await verifyLeanCertificate({ ...options, certRef: swapped.ref })).result.reason).toBe('theorem_policy_mismatch')
    const forged = await verifyLeanCertificate({ ...options, certRef: swapped.ref, requiredTheorems: wrong })
    expect(forged.result.reason).toBe('theorem_type_mismatch:' + wrong[0]!.name)
    expect(forged.result.obligations[0]?.status).toBe('failed')
    const drift = await verifyLeanCertificate({ ...options, expectedEnvHash: '0'.repeat(64) })
    expect(drift.result.reason).toBe('environment_mismatch')
    const omitted = await putProofCertV2Node(cas, { ...cert, axioms: [] })
    expect((await verifyLeanCertificate({ ...options, certRef: omitted.ref })).result.reason).toBe('axiom_mismatch')
  }, 60_000)

  it('runs only over an environment that is pinned or said to be trusted', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const leanExportBytes = await readFile(new URL('../../../specs/lean/ledger-v2.export', import.meta.url))
    const input = { cas, leanExportBytes, requiredTheorems: ['Chronolog.Verified.ledger.noOverdraft'] }
    const reference = await ledgerPolicy(cas, await readFile(new URL('../../../specs/lean/ledger-v1.export', import.meta.url)))
    const { verdict } = await runNanodaKernelWasi({ ...input, environment: { hash: reference.expectedEnvHash } })
    expect(verdict).toMatchObject({ ok: false, reason: 'environment_mismatch' })
    for (const environment of [undefined, null, {}, { hash: undefined }, { hash: '' }, 'yes']) {
      await expect(runNanodaKernelWasi({ ...input, environment } as never)).rejects.toThrow(/LEAN_ENVIRONMENT_UNPINNED/u)
    }
  })

  it('treats a newline inside a requested theorem as data in one JSON policy', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const leanExportBytes = await readFile(new URL('../../../specs/lean/ledger-v1.export', import.meta.url))
    const name = 'Chronolog.Verified.ledger.noOverdraft\nChronolog.Verified.ledger.noOverdraft'
    const { verdict } = await runNanodaKernelWasi({ environment: 'trusted', cas, leanExportBytes, requiredTheorems: [name] })
    expect(verdict).toMatchObject({ ok: false, reason: 'missing_required_theorem:' + name })
  })
})
