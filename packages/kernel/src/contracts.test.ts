import { describe, expect, it } from 'vitest'
import { VerifierJetRegistry } from './contracts.js'

describe('VerifierJetRegistry', () => {
  it('resolves a jet by programHash and skips it once quarantined', () => {
    const registry = new VerifierJetRegistry()
    const progHash = 'f'.repeat(64)
    registry.register({ jetId: 'jet', version: '1.0.0', programHash: progHash, invoke: () => 'answer' })

    expect(registry.resolve(progHash)?.jetId).toBe('jet')
    expect(registry.resolve('e'.repeat(64))).toBeNull()

    // Quarantine falls back cleanly to null (the program runs)
    registry.quarantine('jet', 'differential_mismatch', 1234)
    expect(registry.isQuarantined('jet')).toBe(true)
    expect(registry.diagnostics().quarantined).toEqual([{ jetId: 'jet', reason: 'differential_mismatch', quarantinedAtMs: 1234 }])
    expect(registry.resolve(progHash)).toBeNull()
  })
})
