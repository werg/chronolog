import { describe, expect, it } from 'vitest'
import { generateMlKemKeyPair, hkdfSha256, hpkeReceiveExportBase, mlkemOpenBase } from '@chronolog/crypto'
import { decodeRequest, decodeResponse, encodeRequest, encodeResponse } from './bhttp.js'
import { concatBytes, utf8 } from './bytes.js'
import { LARGEST_CLASS, REQUEST_OVERHEAD, SMALLEST_CLASS, isSealedRequestSize, openRequest, pad, sealRequest } from './envelope.js'
import { fromHex } from './net.fixture.js'

const invalid = (code: string) => expect.objectContaining({ code }) as Error

describe('binary HTTP (RFC 9292)', () => {
  it('has the bytes of the RFC', () => {
    // GET https://a.b/c, one header x: y, no content: written out by hand from §3.1, §3.3, §3.5 and §3.6
    const bytes = encodeRequest({ method: 'GET', scheme: 'https', authority: 'a.b', path: '/c', headers: [['x', 'y']], body: new Uint8Array() })
    expect(bytes).toEqual(fromHex('00' + '03474554' + '056874747073' + '03612e62' + '022f63' + '04' + '0178' + '0179' + '00' + '00'))
    expect(encodeResponse({ status: 200, headers: [], body: utf8('ok') })).toEqual(fromHex('01' + '40c8' + '00' + '026f6b' + '00'))
  })

  it('reads what it wrote, at every length of a length, with padding', () => {
    for (const length of [0, 63, 64, 16_383, 16_384]) {
      const request = { method: 'POST', scheme: 'https', authority: 'a.b', path: '/?q=1', headers: [['accept', 'é']] as const, body: new Uint8Array(length).fill(7) }
      expect(decodeRequest(pad(encodeRequest(request)))).toEqual(request)
      const response = { status: 404, headers: [['etag', '"1"']] as const, body: new Uint8Array(length).fill(9) }
      expect(decodeResponse(pad(encodeResponse(response)))).toEqual(response)
    }
  })

  it('skips informational responses, and takes a message whose empty end is left out', () => {
    expect(decodeResponse(fromHex('01' + '4067' + '00' + '40cc'))).toEqual({ status: 204, headers: [], body: new Uint8Array() })
  })

  it('refuses what is cut off, goes on, or smuggles a line', () => {
    const bytes = encodeResponse({ status: 200, headers: [['a', 'b']], body: utf8('body') })
    expect(() => decodeResponse(bytes.subarray(0, 11))).toThrow(invalid('RELAY_MESSAGE_INVALID'))
    expect(() => decodeResponse(concatBytes(bytes, Uint8Array.of(0, 1)))).toThrow(invalid('RELAY_MESSAGE_INVALID'))
    expect(() => encodeResponse({ status: 200, headers: [['a', 'b\r\nc: d']], body: new Uint8Array() })).toThrow(invalid('RELAY_MESSAGE_INVALID'))
    expect(() => encodeResponse({ status: 200, headers: [['A b', 'c']], body: new Uint8Array() })).toThrow(invalid('RELAY_MESSAGE_INVALID'))
  })
})

describe('the envelope (RFC 9458 §4)', () => {
  const header = fromHex('07' + '0041' + '0001' + '0002'), info = concatBytes(utf8('message/bhttp request'), Uint8Array.of(0), header)

  it('is HPKE as the crypto package opens it, both ways', async () => {
    const { publicKey, secretKey } = generateMlKemKeyPair(), message = utf8('a message')
    const { sealed, openResponse } = await sealRequest(publicKey, 7, message)
    const encapsulated = sealed.slice(7, 7 + 1088)
    expect(sealed.slice(0, 7)).toEqual(header)
    expect(sealed.length).toBe(message.length + REQUEST_OVERHEAD)
    expect(await mlkemOpenBase(secretKey, encapsulated, sealed.slice(7 + 1088), info, new Uint8Array())).toEqual(message)

    // The answer, sealed here step by step as §4.4 says, with the exporter of the crypto package
    const secret = await hpkeReceiveExportBase(secretKey, publicKey, encapsulated, info, utf8('message/bhttp response'), 32)
    const nonce = new Uint8Array(32).fill(5), salt = concatBytes(encapsulated, nonce)
    const key = await crypto.subtle.importKey('raw', Uint8Array.from(hkdfSha256(secret, salt, utf8('key'), 32)), 'AES-GCM', false, ['encrypt'])
    const answer = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: Uint8Array.from(hkdfSha256(secret, salt, utf8('nonce'), 12)) }, key, Uint8Array.from(utf8('an answer')))
    expect(await openResponse(concatBytes(nonce, new Uint8Array(answer)))).toEqual(utf8('an answer'))

    const opened = await openRequest(secretKey, sealed)
    expect(opened.message).toEqual(message)
    const [one, two] = [await opened.sealResponse(message), await opened.sealResponse(message)]
    expect(one).not.toEqual(two)
    expect(await openResponse(one)).toEqual(message)
  })

  it('opens with no other key, no changed byte and no other answer', async () => {
    const pair = generateMlKemKeyPair(), other = generateMlKemKeyPair()
    const first = await sealRequest(pair.publicKey, 1, utf8('one')), second = await sealRequest(pair.publicKey, 1, utf8('two'))
    await expect(openRequest(other.secretKey, first.sealed)).rejects.toThrow(invalid('RELAY_ENVELOPE_INVALID'))
    for (const at of [0, 20, first.sealed.length - 1]) {
      const changed = first.sealed.slice()
      changed[at]! ^= 1
      await expect(openRequest(pair.secretKey, changed)).rejects.toThrow(invalid('RELAY_ENVELOPE_INVALID'))
    }
    const answer = await (await openRequest(pair.secretKey, first.sealed)).sealResponse(utf8('for one'))
    await expect(second.openResponse(answer)).rejects.toThrow(invalid('RELAY_ENVELOPE_INVALID'))
  })

  it('pads to powers of two', () => {
    expect([1, SMALLEST_CLASS, SMALLEST_CLASS + 1, 100_000].map(length => pad(new Uint8Array(length)).length)).toEqual([4096, 4096, 8192, 131_072])
    expect(() => pad(new Uint8Array(LARGEST_CLASS + 1))).toThrow(invalid('RELAY_TOO_LARGE'))
    expect([4096, 4097, 2048, LARGEST_CLASS, 2 * LARGEST_CLASS].map(size => isSealedRequestSize(size + REQUEST_OVERHEAD))).toEqual([true, false, false, true, false])
  })
})
