import { describe, expect, it } from 'vitest'
import { captureLogDeriveOptions } from './log-derive-options.js'

describe('captured derive options', () => {
  it('carry the process-proof verifier and trusted jet images as copies the caller cannot change', () => {
    const verifierWasm = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0])
    const trustedJetImages = new Set(['ab'.repeat(32)])
    const captured = captureLogDeriveOptions({ policy: { mode: 'execute' }, processProofs: { verifierWasm, trustedJetImages } })
    verifierWasm[0] = 255
    trustedJetImages.add('cd'.repeat(32))
    expect(captured?.processProofs?.verifierWasm).toEqual(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]))
    expect([...captured!.processProofs!.trustedJetImages!]).toEqual(['ab'.repeat(32)])
    expect(captureLogDeriveOptions({ policy: { mode: 'execute' } })).toEqual({ policy: { mode: 'execute' } })
  })

  it('take signers by their id, and no whole key, which no claim would ever match', () => {
    const id = 'ab'.repeat(32), policy = (signer: string) => ({ mode: 'm-of-n' as const, threshold: 1, trustedSigners: new Set([signer]) })
    expect(captureLogDeriveOptions({ policy: policy(id) })?.policy).toMatchObject({ trustedSigners: new Set([id]) })
    for (const signer of ['ab'.repeat(1952), 'AB'.repeat(32), '']) expect(() => captureLogDeriveOptions({ policy: policy(signer) })).toThrow('DERIVE_SIGNER_INVALID')
  })
})
