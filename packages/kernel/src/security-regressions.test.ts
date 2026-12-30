import { describe, expect, it } from 'vitest'
import { bytesToHex, encodeCanonicalCbor, sha256Sync, utf8, type CborValue } from '@chronolog/canonical'
import {
  assertNegentropyMessage,
  NegentropyReconciler,
} from './negentropy.js'

describe('kernel security & consensus regressions', () => {
  it('NegentropyReconciler preserves skip ranges across >256 items when diff is in the second split', () => {
    const allItems = Array.from({ length: 600 }, (_, i) => ({
      timestamp: 1000 + i,
      id: bytesToHex(sha256Sync(utf8(`fact-${i.toString().padStart(4, '0')}`))),
    }))
    const clientItems = allItems.filter((_, i) => i !== 252)
    const server = new NegentropyReconciler(allItems)
    const client = new NegentropyReconciler(clientItems)

    let msg: ReturnType<NegentropyReconciler['initiate']> | null = client.initiate()
    const clientNeeds = new Set<string>()
    const serverNeeds = new Set<string>()
    let rounds = 0
    while (msg !== null && rounds < 20) {
      rounds += 1
      const sRes = server.reconcile(msg)
      for (const id of sRes.haveIds) clientNeeds.add(id)
      for (const id of sRes.needIds) serverNeeds.add(id)
      if (sRes.nextMessage === null) break
      const cRes = client.reconcile(sRes.nextMessage)
      for (const id of cRes.needIds) clientNeeds.add(id)
      for (const id of cRes.haveIds) serverNeeds.add(id)
      msg = cRes.nextMessage
    }
    expect([...clientNeeds]).toEqual([allItems[252]!.id])
    expect([...serverNeeds]).toEqual([])
  })

  it('Negentropy rejects out-of-range idlist items and deduplicates remote idlist entries', () => {
    const idA = '1'.repeat(64), idB = '2'.repeat(64), idC = '3'.repeat(64)
    expect(() => assertNegentropyMessage({
      v: 1,
      ranges: [
        { upperBound: { timestamp: 100, id: '' }, mode: 'skip' },
        { upperBound: { timestamp: 200, id: '' }, mode: 'idlist', ids: [{ timestamp: 50, id: idA }] },
      ],
    })).toThrow('NEGENTROPY_INVALID_MESSAGE')
    expect(() => assertNegentropyMessage({
      v: 1,
      ranges: [
        { upperBound: { timestamp: 100, id: '' }, mode: 'idlist', ids: [{ timestamp: 100, id: idA }] },
      ],
    })).toThrow('NEGENTROPY_INVALID_MESSAGE')
    const local = new NegentropyReconciler([{ timestamp: 10, id: idA }])
    const res = local.reconcile({
      v: 1,
      ranges: [
        {
          upperBound: { timestamp: 100, id: '' },
          mode: 'idlist',
          ids: [{ timestamp: 20, id: idB }, { timestamp: 20, id: idB }, { timestamp: 30, id: idC }],
        },
      ],
    })
    expect(res.needIds).toEqual([idB, idC])
    expect(res.haveIds).toEqual([idA])
  })
})

describe('kernel CBOR value mapping round-trips application data exactly', () => {
  it('keeps prototype-named keys, and tells data under the key $f64 from a number', async () => {
    const { encodeKernelCbor, decodeKernelCbor } = await import('./cbor-helper.js')
    const value = { constructor: 1, prototype: 'p', __proto__x: true, x: 2, nested: { constructor: { a: 1 } } }
    const decoded = decodeKernelCbor(encodeKernelCbor(value)) as Record<string, unknown>
    expect(Object.getPrototypeOf(decoded)).toBe(null)
    expect(JSON.parse(JSON.stringify(decoded))).toEqual(value)
    expect(encodeKernelCbor(decoded)).toEqual(encodeKernelCbor(value))
    const proto = decodeKernelCbor(encodeKernelCbor(JSON.parse('{"__proto__":{"polluted":1}}'))) as Record<string, unknown>
    expect(({} as Record<string, unknown>).polluted).toBeUndefined()
    expect(Object.getPrototypeOf(proto)).toBe(null)
    for (const value of [1.5, { $f64: '1.5' }, { $f64: ['1.5'] }, { $f64: { $f64: 1.5 } }]) expect(decodeKernelCbor(encodeKernelCbor(value))).toEqual(value)
    const written = (value: CborValue) => encodeCanonicalCbor(new Map([['$f64', value]]))
    for (const value of ['1', '1.50', '01.5', '1e3', 'x', 'Infinity', 1n, [], ['1.5', '1.5']] as CborValue[]) expect(() => decodeKernelCbor(written(value))).toThrow(/^CBOR_/u)
    expect(decodeKernelCbor(encodeKernelCbor({ v: 1.5, w: { $f64: 1, y: 2 } }))).toEqual({ v: 1.5, w: { $f64: 1, y: 2 } })
  })
})
