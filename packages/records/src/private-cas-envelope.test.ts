import { describe, expect, it } from 'vitest'
import { perfCounters } from '@chronolog/canonical'
import { decodePrivateCasEnvelope, encodePrivateCasEnvelope, MAX_PRIVATE_CAS_SCOPES } from './private-cas-envelope.js'

const body = Uint8Array.of(0x82, 0x43, 1, 2, 3, 0x80) // Canonical CasNode: [h'010203', []].
const options = { maxBodyBytes: 1024 }
const first = '01'.repeat(32), second = 'a2'.repeat(32)

describe('private CAS physical envelope', () => {
  it('keeps host-only nodes byte-identical and records canonical explicit scope grants', () => {
    const compact = encodePrivateCasEnvelope(body, [], options)
    expect(compact).toEqual(body)
    expect(compact).not.toBe(body)
    expect(decodePrivateCasEnvelope(compact, options)).toEqual({ body, scopes: [] })

    const scopes = [second, first, second]
    const encoded = encodePrivateCasEnvelope(body, scopes, options)
    expect(scopes).toEqual([second, first, second])
    expect([...encoded.subarray(0, 12)]).toEqual([67, 80, 78, 1, 0, 0, 0, 2, 0, 0, 0, body.length])
    expect(encoded.subarray(12, 44)).toEqual(new Uint8Array(32).fill(1))
    expect(encoded.subarray(44, 76)).toEqual(new Uint8Array(32).fill(0xa2))
    expect(encoded.subarray(76)).toEqual(body)
    expect(decodePrivateCasEnvelope(encoded, options)).toEqual({ body, scopes: [first, second] })
    expect(encoded).toEqual(encodePrivateCasEnvelope(body, [first, second], options))
  })

  it.each([false, true])('owns input and output buffers, including compact=%s', compact => {
    const source = Buffer.from(body), scopes = compact ? [] : [first]
    const encoded = encodePrivateCasEnvelope(source, scopes, options)
    source.fill(0); scopes.push(second)
    const carrier = Buffer.alloc(encoded.length + 9)
    carrier.set(encoded, 5)
    const slice = carrier.subarray(5, 5 + encoded.length)
    const decoded = decodePrivateCasEnvelope(slice, options)
    expect(decoded).toEqual({ body, scopes: compact ? [] : [first] })
    expect(Object.isFrozen(decoded)).toBe(true)
    expect(Object.isFrozen(decoded.scopes)).toBe(true)
    slice.fill(0)
    expect(decoded.body).toEqual(body)
    decoded.body.fill(0)
    expect(decodePrivateCasEnvelope(encoded, options).body).toEqual(body)
  })

  it('does not charge CBOR or SHA work for local physical metadata', () => {
    const before = perfCounters()
    const compact = encodePrivateCasEnvelope(body, [], options)
    const scoped = encodePrivateCasEnvelope(body, [first, second], options)
    decodePrivateCasEnvelope(compact, options)
    decodePrivateCasEnvelope(scoped, options)
    expect(perfCounters()).toEqual(before)
  })

  it('rejects malformed framing, noncanonical grants, and enveloped host-only nodes', () => {
    const valid = encodePrivateCasEnvelope(body, [first, second], options)
    const cases: Uint8Array[] = [new Uint8Array(), Uint8Array.of(0x83), valid.subarray(0, 11), valid.subarray(0, valid.length - 1), Uint8Array.from([...valid, 0])]
    for (const [offset, value] of [[0, 68], [3, 2], [76, 0x83]] as const) {
      const changed = valid.slice(); changed[offset] = value; cases.push(changed)
    }
    for (const count of [0, MAX_PRIVATE_CAS_SCOPES + 1, 0xffff_ffff]) {
      const changed = valid.slice(); new DataView(changed.buffer).setUint32(4, count); cases.push(changed)
    }
    for (const length of [0, body.length - 1, body.length + 1]) {
      const changed = valid.slice(); new DataView(changed.buffer).setUint32(8, length); cases.push(changed)
    }
    const duplicate = valid.slice(); duplicate.copyWithin(44, 12, 44); cases.push(duplicate)
    const unsorted = valid.slice(); unsorted.set(valid.subarray(44, 76), 12); unsorted.set(valid.subarray(12, 44), 44); cases.push(unsorted)
    const zeroScopes = new Uint8Array(12 + body.length)
    zeroScopes.set([67, 80, 78, 1]); new DataView(zeroScopes.buffer).setUint32(8, body.length); zeroScopes.set(body, 12)
    cases.push(zeroScopes)
    for (const bytes of cases) expect(() => decodePrivateCasEnvelope(bytes, options)).toThrow('CAS_PRIVATE_ENVELOPE_INVALID')
  })

  it('validates body bounds and scope IDs without silently normalizing their identity', () => {
    for (const scope of ['', 'A2'.repeat(32), 'ab'.repeat(31), 'ab'.repeat(33), 'g0'.repeat(32)]) {
      expect(() => encodePrivateCasEnvelope(body, [scope], options)).toThrow('CAS_PRIVATE_SCOPE_INVALID')
    }
    expect(() => encodePrivateCasEnvelope(body, [undefined] as unknown as string[], options)).toThrow('CAS_PRIVATE_SCOPE_INVALID')
    expect(() => encodePrivateCasEnvelope(body, new Array<string>(1), options)).toThrow('CAS_PRIVATE_SCOPE_INVALID')
    expect(() => encodePrivateCasEnvelope(new Uint8Array(), [], options)).toThrow('CAS_PRIVATE_BODY_INVALID')
    expect(() => encodePrivateCasEnvelope(Uint8Array.of(0x83), [], options)).toThrow('CAS_PRIVATE_BODY_INVALID')
    for (const limit of [0, -1, 1.5, NaN, Infinity, 0x1_0000_0000]) {
      expect(() => encodePrivateCasEnvelope(body, [], { maxBodyBytes: limit })).toThrow('CAS_PRIVATE_BODY_LIMIT_INVALID')
      expect(() => decodePrivateCasEnvelope(body, { maxBodyBytes: limit })).toThrow('CAS_PRIVATE_BODY_LIMIT_INVALID')
    }
    for (const scopes of [[], [first]]) {
      const encoded = encodePrivateCasEnvelope(body, scopes, { maxBodyBytes: body.length })
      expect(decodePrivateCasEnvelope(encoded, { maxBodyBytes: body.length }).body).toEqual(body)
      expect(() => encodePrivateCasEnvelope(body, scopes, { maxBodyBytes: body.length - 1 })).toThrow('CAS_PRIVATE_BODY_TOO_LARGE')
      expect(() => decodePrivateCasEnvelope(encoded, { maxBodyBytes: body.length - 1 })).toThrow('CAS_PRIVATE_BODY_TOO_LARGE')
    }
  })

  it('bounds unique grants while allowing an existing grant at the maximum', () => {
    const scopes = Array.from({ length: MAX_PRIVATE_CAS_SCOPES }, (_, index) => index.toString(16).padStart(64, '0'))
    const encoded = encodePrivateCasEnvelope(body, [...scopes, scopes[0]!], options)
    expect(encoded.byteLength).toBe(12 + MAX_PRIVATE_CAS_SCOPES * 32 + body.length)
    expect(decodePrivateCasEnvelope(encoded, options).scopes).toEqual(scopes)
    expect(() => encodePrivateCasEnvelope(body, [...scopes, 'ff'.repeat(32)], options)).toThrow('CAS_PRIVATE_SCOPE_LIMIT')
  })
})
