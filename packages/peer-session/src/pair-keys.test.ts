import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { bytesToHex } from '@chronolog/canonical'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session-identity.js'
import { PairKeys, type PairMessage } from './pair-keys.js'

const LOG = 'ab'.repeat(32), COPY = new Uint8Array(32).fill(7), OTHER = new Uint8Array(32).fill(8)
const [ada, ben, eve] = [1, 2, 3].map(n => createLogIdentity({ signingSeed: new Uint8Array(32).fill(n), wrapSeed: new Uint8Array(64).fill(n) })) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
const known = new Map([ada, ben, eve].map(p => [p.id, bytesToHex(p.wrapPublicKey)]))
const keys = (identity: LogPrincipalIdentity, store = new MemoryBytesStore(), wrapKeys: ReadonlyMap<string, string> = known) => new PairKeys({ logId: LOG, identity, store, wrapKeyOf: id => wrapKeys.get(id) })

/** Hand messages to and fro until nobody has anything to say; how many there were. `lost`: these never arrive. */
async function talk(a: PairKeys, b: PairKeys, lost: ReadonlySet<number> = new Set()): Promise<number> {
  let n = 0
  const pass = async (message: PairMessage | null, to: PairKeys, from: string, back: PairKeys, me: string): Promise<void> => {
    if (message === null || lost.has(++n)) return
    await pass(await to.take(from as never, message), back, me, to, from)
  }
  await pass(await a.hello(ben.id), b, ada.id, a, ben.id)
  return n
}
const agree = (a: PairKeys, b: PairKeys) => {
  expect(b.holds(ada.id, COPY, a.tag(ben.id, COPY)!)).toBe(true)
  expect(a.holds(ben.id, OTHER, b.tag(ada.id, OTHER)!)).toBe(true)
}

describe('the key that two voters share', () => {
  it('comes out of a box from each, with three messages, and tags what one shows the other', async () => {
    const a = keys(ada), b = keys(ben)
    expect(a.tag(ben.id, COPY)).toBeNull()
    expect(await talk(a, b)).toBe(3)
    agree(a, b)
    const tag = a.tag(ben.id, COPY)!
    expect(tag.length).toBe(16)
    expect(b.holds(ada.id, OTHER, tag)).toBe(false)
    expect(b.holds(ada.id, COPY, tag.map((x, i) => i === 15 ? x ^ 1 : x))).toBe(false)
    expect(b.holds(ada.id, COPY, tag.subarray(0, 8))).toBe(false)
    expect(b.holds(eve.id, COPY, tag)).toBe(false)
  })

  it('is there again after a restart, and comes about whichever messages were lost', async () => {
    const [sa, sb] = [new MemoryBytesStore(), new MemoryBytesStore()], a = keys(ada, sa), b = keys(ben, sb)
    for (const lost of [1, 2, 3]) {
      const [a, b] = [keys(ada), keys(ben)]
      await talk(a, b, new Set([lost]))
      await talk(a, b)
      agree(a, b)
      // Also where the other one begins
      const c = keys(ada), d = keys(ben)
      await talk(c, d, new Set([lost]))
      const from = await d.hello(ada.id), answer = await c.take(ben.id, from!), last = answer === null ? null : await d.take(ada.id, answer)
      if (last !== null) await c.take(ben.id, last)
      agree(c, d)
    }
    await talk(a, b)
    const again = [keys(ada, sa), keys(ben, sb)] as const
    await again[0].open([ben.id])
    await again[1].open([ada.id])
    agree(...again)
    expect(again[0].tag(ben.id, COPY)).toEqual(a.tag(ben.id, COPY))
  })

  it('is made anew with one who lost it, and the old one counts until then', async () => {
    const a = keys(ada), b = keys(ben)
    await talk(a, b)
    const old = a.tag(ben.id, COPY)!, anew = keys(ben)
    await a.take(ben.id, (await anew.hello(ada.id))!)
    expect(a.tag(ben.id, COPY)).toEqual(old)
    await talk(a, anew)
    agree(a, anew)
    expect(a.tag(ben.id, COPY)).not.toEqual(old)
  })

  it('is none that somebody else brings about in the name of one of them', async () => {
    const a = keys(ada), b = keys(ben), e = keys({ ...eve, id: ada.id })
    // Eve has made a box for Ben and says it is Ada's
    const bogus = (await e.hello(ben.id))!, answer = (await b.take(ada.id, bogus))!
    expect(b.has(ada.id)).toBe(false)
    // She can't tell from the answer what the key is: what is in Ben's box only Ada learns
    expect((await e.take(ben.id, answer))?.confirms).not.toBeNull()
    expect(await b.take(ada.id, (await e.hello(ben.id))!)).not.toBeNull()
    expect(b.has(ada.id)).toBe(false)
    await talk(a, b)
    agree(a, b)
    const tag = b.tag(ada.id, COPY)!
    await b.take(ada.id, (await keys({ ...eve, id: ada.id }).hello(ben.id))!)
    expect(b.tag(ada.id, COPY)).toEqual(tag)
    await talk(a, b)
    agree(a, b)
  })

  it('ends in no endless talk where one of them knows an old wrap key, and comes about once it knows the new one', async () => {
    const wrapKeys = new Map(known).set(ben.id, bytesToHex(eve.wrapPublicKey)), a = keys(ada, undefined, wrapKeys), b = keys(ben)
    expect(await talk(a, b)).toBeLessThan(30)
    expect([a.has(ben.id), b.has(ada.id)]).toEqual([false, false])
    wrapKeys.set(ben.id, known.get(ben.id)!)
    await talk(a, b)
    agree(a, b)
    expect(await keys(ada, undefined, new Map()).hello(ben.id)).toBeNull()
  })
})
