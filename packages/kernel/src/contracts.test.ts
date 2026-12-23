import { describe, expect, it } from 'vitest'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import {
  computeFactId,
  computeIntentId,
  isEvidenceAssertionPart,
  signFact,
  type FactPart,
  type UnsignedFact,
} from './codec.js'
import { auditProvingForm, JetRegistry, parseJetManifest } from './contracts.js'
import { ZERO_USAGE } from './fuel.js'

const LOG_ID = 'a'.repeat(64)

describe('Phase 0 contracts: semantic intent identity & JetRegistry', () => {
  it('keeps computeIntentId invariant across hedged signatures and added/removed optional evidence parts', () => {
    const seed = new Uint8Array(32).fill(7)
    const keys = { seed, publicKey: mldsa65PublicKeyFromSeedSync(seed) }
    const basePart: FactPart = {
      kind: 'command',
      topic: 'proc/alice/1',
      command: 'run',
      input: { argv: ['echo', 'hi'] },
    }
    const unsignedBase: UnsignedFact = {
      v: 1,
      author: keys.publicKey,
      authorTime: 1_700_000_000_000,
      target: { kind: 'log', logId: LOG_ID },
      label: 'public',
      parts: [basePart],
      nonce: new Uint8Array([1, 2, 3, 4]),
    }

    const signed1 = signFact(unsignedBase, keys.seed)
    const signed2 = signFact(unsignedBase, keys.seed)
    const claimPart: FactPart = {
      kind: 'assertion',
      relation: 'claim',
      tuple: ['execution', 'b'.repeat(64), 'c'.repeat(64), 10, 'wasi-proc-v1', null, null],
    }
    const challengePart: FactPart = {
      kind: 'assertion',
      relation: 'challenge',
      tuple: ['b'.repeat(64), 'd'.repeat(64), 'c'.repeat(64), 'e'.repeat(64), 42],
    }
    const signedWithEvidence = signFact(
      { ...unsignedBase, parts: [basePart, claimPart, challengePart] },
      keys.seed,
    )

    expect(isEvidenceAssertionPart(basePart)).toBe(false)
    expect(isEvidenceAssertionPart(claimPart)).toBe(true)
    expect(isEvidenceAssertionPart(challengePart)).toBe(true)

    // Hedged ML-DSA-65 signatures & added evidence change factId, never intentId
    expect(computeFactId(signed1)).not.toBe(computeFactId(signedWithEvidence))
    expect(computeIntentId(unsignedBase)).toBe(computeIntentId(signed1))
    expect(computeIntentId(signed1)).toBe(computeIntentId(signed2))
    expect(computeIntentId(signed1)).toBe(computeIntentId(signedWithEvidence))

    // Changing any semantic field changes intentId
    const modifiedInput: UnsignedFact = {
      ...unsignedBase,
      parts: [{ ...basePart, input: { argv: ['echo', 'bye'] } }],
    }
    expect(computeIntentId(modifiedInput)).not.toBe(computeIntentId(unsignedBase))
  })

  it('resolves, audits, and quarantines jets cleanly by programHash and profileId', () => {
    const registry = new JetRegistry()
    const progHash = 'f'.repeat(64)
    registry.register({
      jetId: 'jet-generic',
      version: '1.0.0',
      programHash: progHash,
      invoke: () => ({ value: 'generic', usage: ZERO_USAGE, maxCallDepth: 0 }),
    })
    registry.register({
      jetId: 'jet-riscv',
      version: '1.0.0',
      programHash: progHash,
      profileId: 'riscv-linux-v1',
      invoke: () => ({ value: 'riscv', usage: ZERO_USAGE, maxCallDepth: 0 }),
    })

    expect(registry.resolve(progHash)?.jetId).toBe('jet-generic')
    expect(registry.resolve(progHash, { profileId: 'riscv-linux-v1' })?.jetId).toBe('jet-riscv')
    expect(registry.resolve(progHash, { profileId: 'wasi-proc-v3' })?.jetId).toBe('jet-generic')
    expect(registry.resolve(progHash, { profileId: 'riscv-linux-v1', disableJets: true })).toBeNull()

    // Quarantine falls back cleanly to null (canonical CAS execution)
    registry.quarantine('jet-riscv', 'differential_mismatch', 1234)
    expect(registry.isQuarantined('jet-riscv')).toBe(true)
    expect(registry.quarantineInfo('jet-riscv')?.reason).toBe('differential_mismatch')
    expect(registry.resolve(progHash, { profileId: 'riscv-linux-v1' })).toBeNull()

    registry.unquarantine('jet-riscv')
    expect(registry.resolve(progHash, { profileId: 'riscv-linux-v1' })?.jetId).toBe('jet-riscv')
  })

  it('audits a proving-form jet on the prover side and quarantines it on a wrong verdict', async () => {
    const jet = { jetId: 'mldsa65-batch-stark', programHash: '2'.repeat(64), profileId: 'wasm-pure' as const }
    const manifest = parseJetManifest({
      format: 'chronolog-jet-manifest/v1', jetId: jet.jetId, version: 'v1', targetProgram: jet.programHash, profile: 'wasm-pure',
      abi: 'stark-verifier-wasm-v1', artifact: `cas:sha256-${'c'.repeat(64)}`, usageParity: 'bounded-oracle',
      buildAttestation: { builder: 'build.mjs', sourceCommit: 'tree-sha256:0', reproducible: true },
    })
    expect(manifest.abi).toBe('stark-verifier-wasm-v1')
    const canonical = (x: number) => x % 2 === 0
    let calls = 0
    const counted = (x: number) => { calls++; return canonical(x) }

    const never = new JetRegistry({ auditSampleRate: 0 })
    expect(await auditProvingForm(never, jet, 'op-1', [1, 2], [true, true], counted)).toBe(true)
    expect(calls).toBe(0)

    const always = new JetRegistry({ auditSampleRate: 1 })
    expect(await auditProvingForm(always, jet, 'op-1', [2, 3, 4], [true, false, true], counted)).toBe(true)
    expect(calls).toBe(3)
    expect(always.diagnostics().audits).toBe(1)
    expect(always.isQuarantined(jet.jetId)).toBe(false)

    expect(await auditProvingForm(always, jet, 'op-2', [2, 3], [true, true], counted)).toBe(false)
    expect(always.isQuarantined(jet.jetId)).toBe(true)
    expect(always.divergences()).toHaveLength(1)
    expect(always.divergences()[0]!.reason).toContain('input 1')
    // Once quarantined the proving form is refused without re-auditing.
    calls = 0
    expect(await auditProvingForm(always, jet, 'op-3', [2], [true], counted)).toBe(false)
    expect(calls).toBe(0)
    await expect(auditProvingForm(always, { ...jet, jetId: 'other' }, 'op-4', [2], [], counted)).rejects.toThrow('JET_AUDIT_LENGTH_MISMATCH')
  })
})
