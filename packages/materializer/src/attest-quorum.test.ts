import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync, signMLDSA65Sync } from '@chronolog/protocol'
import { describe, expect, it } from 'vitest'
import { attestationMessage, verifyAttestationQuorum } from './attest-quorum.js'

/** `chronolog/attest/quorum`: k distinct eligible signers over one statement, every attestation valid. */
const seeds = [1, 2, 3, 4].map(n => new Uint8Array(32).fill(n))
const keys = seeds.map(mldsa65PublicKeyFromSeedSync)
const statement = utf8('{"result":{"yes":2}}')
const attest = (i: number, s = statement) => ({ key: keys[i]!, signature: signMLDSA65Sync(seeds[i]!, attestationMessage(s)) })

describe('attestation quorum', () => {
  it('accepts k distinct eligible signers and names them', async () => {
    const result = await verifyAttestationQuorum({ statement, k: 2, eligible: keys.slice(0, 3), attestations: [attest(0), attest(2)] })
    expect(result).toEqual({ format: 'chronolog-attest-quorum/v1', statement: bytesToHex(sha256Sync(statement)), k: 2,
      signers: [keys[0]!, keys[2]!].map(k => bytesToHex(sha256Sync(k))).sort() })
  })

  it('refuses too few signers, a repeated or ineligible signer, and a signature over another statement', async () => {
    const eligible = keys.slice(0, 3)
    await expect(verifyAttestationQuorum({ statement, k: 2, eligible, attestations: [attest(0)] })).rejects.toThrow('ATTEST_QUORUM_REFUSED:quorum_not_met')
    await expect(verifyAttestationQuorum({ statement, k: 2, eligible, attestations: [attest(0), attest(0)] })).rejects.toThrow('ATTEST_QUORUM_REFUSED:duplicate_signer')
    await expect(verifyAttestationQuorum({ statement, k: 2, eligible, attestations: [attest(0), attest(3)] })).rejects.toThrow('ATTEST_QUORUM_REFUSED:ineligible_signer')
    await expect(verifyAttestationQuorum({ statement, k: 2, eligible, attestations: [attest(0), attest(1, utf8('{"result":{"no":2}}'))] })).rejects.toThrow('ATTEST_QUORUM_REFUSED:invalid_signature')
  })
})
