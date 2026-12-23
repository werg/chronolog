import { utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync, signMLDSA65Sync } from '@chronolog/protocol'
import { describe, expect, it } from 'vitest'
import { attestationMessage, verifyAttestationQuorum } from './attest-quorum.js'

/** `chronolog/attest/quorum`: k distinct eligible signers over one statement. */
const seeds = [1, 2].map(n => new Uint8Array(32).fill(n))
const keys = seeds.map(mldsa65PublicKeyFromSeedSync)
const statement = utf8('{"result":{"yes":2}}')
const attest = (i: number) => ({ key: keys[i]!, signature: signMLDSA65Sync(seeds[i]!, attestationMessage(statement)) })

describe('attestation quorum', () => {
  it('never counts one signer twice', async () => {
    await expect(verifyAttestationQuorum({ statement, k: 2, eligible: keys, attestations: [attest(0), attest(0)] })).rejects.toThrow('ATTEST_QUORUM_REFUSED:duplicate_signer')
  })

})
