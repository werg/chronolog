import { describe, expect, it } from 'vitest'
import { createLogIdentity } from './log-session-identity.js'
import { signExportedViewCut, verifyExportedViewCut } from './log-entries.js'

describe('log signatures', () => {
  it('authenticate an exported view cut', () => {
    const signer = createLogIdentity(), other = createLogIdentity()
    const logId = 'a'.repeat(64), stateRoot = 'b'.repeat(64)
    const cut = signExportedViewCut(signer, { logId, domain: 'public', viewName: 'items', cutTimeMs: 100, viewRoot: stateRoot })
    expect(verifyExportedViewCut(cut)).toBe(true)
    expect(verifyExportedViewCut(cut, signer.publicKeyHex)).toBe(true)
    expect(verifyExportedViewCut(cut, other.publicKeyHex)).toBe(false)
    expect(verifyExportedViewCut({ ...cut, cutTimeMs: 101 })).toBe(false)
  })
})
