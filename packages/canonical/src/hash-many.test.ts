import { createHash } from 'node:crypto'
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js'
import { describe, expect, it } from 'vitest'
import { bytesToHex, concatBytes, utf8 } from './bytes.js'
import { domainSeparatedBytes, hashDomainMany, hashDomainSync } from './hash.js'
import { perfCounters, resetPerfCounters } from './perf.js'
import { sha256TwoSync } from './sync-hash.js'

describe('hashing many payloads in one batch', () => {
  it('gives hashDomainSync\'s bytes for every payload, by WebCrypto or not, as the portable hasher and OpenSSL compute them', async () => {
    // FIPS 180-2 vectors, through the two-part hasher a domain hash uses
    expect(bytesToHex(sha256TwoSync(new Uint8Array(), utf8('abc')))).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
    expect(bytesToHex(sha256TwoSync(utf8('abcdbcdecdefdefgefghfghighijhi'), utf8('jkijkljklmklmnlmnomnopnopq'))))
      .toBe('248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1')
    expect(bytesToHex(sha256TwoSync(new Uint8Array(), new Uint8Array()))).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
    // Every block boundary around the 25-byte `cas` prefix, and sizes past the native crossover
    const payloads = [0, 1, 30, 31, 38, 39, 40, 94, 95, 743, 768, 4096, 65_536, 200_000].map(length => Uint8Array.from({ length }, (_, i) => (i * 31 + length) % 256))
    // A view into a larger buffer hashes only its own bytes
    const backing = Uint8Array.from({ length: 5000 }, (_, i) => i % 199)
    payloads.push(backing.subarray(7, 4007))
    const expected = payloads.map(payload => hashDomainSync('cas', payload))
    for (const [index, payload] of payloads.entries()) {
      const separated = domainSeparatedBytes('cas', payload)
      expect(expected[index]).toEqual(nobleSha256(separated))
      expect(expected[index]).toEqual(new Uint8Array(createHash('sha256').update(separated).digest()))
    }
    for (const webCrypto of [true, false, undefined]) {
      resetPerfCounters()
      const got = await hashDomainMany('cas', payloads, webCrypto === undefined ? {} : { webCrypto })
      expect(got).toEqual(expected)
      for (const digest of got) expect(digest.constructor).toBe(Uint8Array)
      // WebCrypto when asked for; in Node, where SHA-256 is native, not otherwise
      expect(perfCounters().sha256Many ?? 0).toBe(webCrypto === true ? 1 : 0)
    }
    // More payloads than run at once, each in its place; and an empty batch
    const many = Array.from({ length: 700 }, (_, i) => concatBytes(utf8(`node ${i}`), new Uint8Array(i % 50)))
    expect(await hashDomainMany('topic', many, { webCrypto: true })).toEqual(many.map(payload => hashDomainSync('topic', payload)))
    expect(await hashDomainMany('cas', [], { webCrypto: true })).toEqual([])
  })

  it('hashes the bytes a payload had when the batch began, whatever the caller writes after', async () => {
    // Past the first digests in flight too
    const payloads = Array.from({ length: 600 }, (_, n) => Uint8Array.from({ length: 512 }, (_, i) => (i + n) % 256))
    const expected = payloads.map(payload => hashDomainSync('cas', payload))
    const pending = hashDomainMany('cas', payloads, { webCrypto: true })
    for (const payload of payloads) payload.fill(0)
    expect(await pending).toEqual(expected)
  })
})
