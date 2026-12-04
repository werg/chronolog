import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import { generateSigningKeyPair, signDomain, domainSeparatedBytes, DOMAINS, hexToBytes, utf8, destroySigningPrivateKey } from '@chronolog/protocol'
import { mldsa65Representative, verifyMLDSA65Representative } from './signatures.js'

describe('ML-DSA representative verification', () => {
  it('matches independent NIST ACVP external-mu acceptance and rejection vectors', async () => {
    const fixture = JSON.parse(await readFile(new URL('../../../test/fixtures/mldsa/external-mu.json', import.meta.url), 'utf8')) as {
      tests: { tcId: number; pk: string; mu: string; signature: string; testPassed: boolean }[]
    }
    for (const test of fixture.tests) expect(verifyMLDSA65Representative(hexToBytes(test.pk), hexToBytes(test.mu), hexToBytes(test.signature)), `NIST tcId ${test.tcId}`).toBe(test.testPassed)
  })

  it('binds original signatures to the exact key, external context, domain and message', async () => {
    const signer = await generateSigningKeyPair(), other = await generateSigningKeyPair()
    try {
      const payload = utf8('private operation contents'), domain = DOMAINS.transaction
      const signature = await signDomain(domain, payload, signer.privateKey)
      const mu = mldsa65Representative(signer.publicKeyBytes, domainSeparatedBytes(domain, payload))
      expect(verifyMLDSA65Representative(signer.publicKeyBytes, mu, signature)).toBe(true)
      for (const message of [payload, domainSeparatedBytes(DOMAINS.materializedLog, payload), domainSeparatedBytes(domain, utf8('changed'))]) {
        expect(verifyMLDSA65Representative(signer.publicKeyBytes, mldsa65Representative(signer.publicKeyBytes, message), signature)).toBe(false)
      }
      expect(verifyMLDSA65Representative(other.publicKeyBytes, mu, signature)).toBe(false)
      expect(verifyMLDSA65Representative(signer.publicKeyBytes, mu.subarray(1), signature)).toBe(false)
      expect(verifyMLDSA65Representative(signer.publicKeyBytes, mu, signature.subarray(1))).toBe(false)
      mu[0]! ^= 1
      expect(verifyMLDSA65Representative(signer.publicKeyBytes, mu, signature)).toBe(false)
    } finally { destroySigningPrivateKey(signer.privateKey); destroySigningPrivateKey(other.privateKey) }
  })
})
