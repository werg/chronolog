import { describe, expect, it } from 'vitest'
import { JetRegistry } from './contracts.js'
import { ZERO_USAGE } from './fuel.js'

describe('JetRegistry', () => {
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
})
