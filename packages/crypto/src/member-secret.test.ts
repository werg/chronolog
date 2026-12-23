import { readFileSync } from 'node:fs'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { memberChanging, memberCommitment, memberLasting, memberTag, vacantSeat } from './member-secret.js'

const vectors = JSON.parse(readFileSync(new URL('../../state-tree/vectors/seats-v1.json', import.meta.url), 'utf8')) as Record<'secrets' | 'vacant', Record<string, string>[]> & { readonly marks: { secret: string; purpose: string; seat: number; mark: string }[] }

describe('what stands in a seat for its person', () => {
  it('has the bytes of the vectors, as in Rust', () => {
    expect([vectors.secrets.length, vectors.vacant.length]).toEqual([3, 2])
    for (const v of vectors.secrets) {
      const [changing, lasting] = [memberChanging(hexToBytes(v['secret']!)), memberLasting(hexToBytes(v['stays']!))]
      expect([changing, lasting, memberCommitment(changing, lasting)].map(bytesToHex)).toEqual([v['changing'], v['lasting'], v['commitment']])
    }
    for (const v of vectors.vacant) expect(bytesToHex(vacantSeat(hexToBytes(v['before']!), hexToBytes(v['fact']!)))).toBe(v['who'])
    expect(vectors.marks.length).toBe(3)
    for (const v of vectors.marks) expect(bytesToHex(memberTag(hexToBytes(v.secret), hexToBytes(v.purpose), v.seat))).toBe(v.mark)
  })

  it('takes nothing but 32 bytes, and has another hash for each use', () => {
    const a = new Uint8Array(32).fill(1), b = new Uint8Array(32).fill(2)
    for (const short of [new Uint8Array(31), new Uint8Array(33), new Uint8Array()]) {
      for (const run of [() => memberChanging(short), () => memberLasting(short), () => memberCommitment(short, a), () => memberCommitment(a, short), () => vacantSeat(a, short), () => memberTag(short, a, 0), () => memberTag(a, short, 0), () => memberTag(a, b, -1), () => memberTag(a, b, 2 ** 32)]) expect(run).toThrow('MEMBER_SECRET')
    }
    const all = [memberChanging(a), memberLasting(a), memberCommitment(a, b), memberCommitment(b, a), vacantSeat(a, b), memberTag(a, b, 0), memberTag(a, b, 1)]
    expect(new Set(all.map(bytesToHex)).size).toBe(all.length)
  })
})
