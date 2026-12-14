import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import {
  NegentropyReconciler,
  computeFactId,
  signFact,
  signOuterNoticeHeader,
  verifySignedFact,
} from './index.js'

const hashHex = (n: number): string => n.toString(16).padStart(64, '0')

function makeDsa(label: string) {
  const seed = sha256Sync(utf8(`security-reg-dsa:${label}`))
  const pub = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, pub, hex: bytesToHex(pub) }
}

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

  it('verifySignedFact rejects mismatched outerNoticeHeader.signer on public facts', () => {
    const alice = makeDsa('notice-alice')
    const bob = makeDsa('notice-bob')
    const signed = signFact(
      {
        v: 1,
        author: alice.pub,
        authorTime: 1000,
        target: { kind: 'log', logId: hashHex(7) },
        label: 'public',
        parts: [{ kind: 'command', topic: 'chat', command: 'say', input: { text: 'hello' } }],
      },
      alice.seed,
    )
    const forgedHeader = signOuterNoticeHeader(
      {
        v: 1,
        factHash: computeFactId(signed),
        group: 'public',
        epoch: 1,
        viewHash: hashHex(8),
        tags: ['ping'],
        signer: bob.pub,
      },
      bob.seed,
    )
    expect(verifySignedFact({ ...signed, outerNoticeHeader: forgedHeader })).toBe(false)
  })
})

describe('kernel CBOR value mapping round-trips application data exactly', () => {
  it('keeps prototype-named keys and refuses the reserved $f64 shape', async () => {
    const { encodeKernelCbor, decodeKernelCbor } = await import('./cbor-helper.js')
    const value = { constructor: 1, prototype: 'p', __proto__x: true, x: 2, nested: { constructor: { a: 1 } } }
    const decoded = decodeKernelCbor(encodeKernelCbor(value)) as Record<string, unknown>
    expect(Object.getPrototypeOf(decoded)).toBe(null)
    expect(JSON.parse(JSON.stringify(decoded))).toEqual(value)
    expect(encodeKernelCbor(decoded)).toEqual(encodeKernelCbor(value))
    const proto = decodeKernelCbor(encodeKernelCbor(JSON.parse('{"__proto__":{"polluted":1}}'))) as Record<string, unknown>
    expect(({} as Record<string, unknown>).polluted).toBeUndefined()
    expect(Object.getPrototypeOf(proto)).toBe(null)
    expect(() => encodeKernelCbor({ $f64: '1.5' })).toThrow('CBOR_RESERVED_F64_KEY')
    expect(() => encodeKernelCbor(new Map([['$f64', '1.5']]))).toThrow('CBOR_RESERVED_F64_KEY')
    expect(decodeKernelCbor(encodeKernelCbor({ v: 1.5, w: { $f64: 1, y: 2 } }))).toEqual({ v: 1.5, w: { $f64: 1, y: 2 } })
  })
})

describe('append-only path seals', () => {
  it('let a sealed string only grow at its end and keep any other set value', async () => {
    const { checkPathSeals } = await import('./domain-fold.js')
    const seal = [{ topic: 't', path: ['v'], mode: 'append-only' as const }]
    const check = (before: unknown, after: unknown) => checkPathSeals('t', { v: before }, { v: after }, seal).ok
    expect(check('ab', 'abc')).toBe(true)
    expect(check('ab', 'xb')).toBe(false)
    expect(check('ab', 3)).toBe(false)
    expect(check(1, 1)).toBe(true)
    expect(check(1, 2)).toBe(false)
    expect(check(true, false)).toBe(false)
    expect(check(undefined, 5)).toBe(true)
    expect(check(null, 5)).toBe(true)
    expect(check([1], [1, 2])).toBe(true)
  })
})
