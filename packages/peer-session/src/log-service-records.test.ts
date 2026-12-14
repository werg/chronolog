import { describe, expect, it } from 'vitest'
import * as authority from '@chronolog/authority/codec'
import { createSigningIdentity, exportSigningIdentity, importSigningIdentity, signRecord, verifyRecord } from './log-service.js'

describe('the signed-record codec on the log-service entry', () => {
  // A page host (Tendriller's Worker) signs host attestations without loading @chronolog/authority,
  // whose tarball would bring a second ML-DSA module and verification memo
  it('is the portable authority codec: records signed through one verify through the other', async () => {
    expect(signRecord).toBe(authority.signRecord)
    const identity = await importSigningIdentity(await exportSigningIdentity(await createSigningIdentity()))
    const signed = await signRecord('tendriller/host-attestation/v1', { account: 'a1', key: 'k1' }, identity)
    await expect(authority.verifyRecord('tendriller/host-attestation/v1', signed, identity.publicKey)).resolves.toBeUndefined()
    await expect(verifyRecord('tendriller/host-attestation/v1', { ...signed, payload: { account: 'a2', key: 'k1' } })).rejects.toThrow()
    await expect(verifyRecord('another/domain/v1', signed)).rejects.toThrow()
  })
})
