/** Matching through `he.wasm` (docs/HOMOMORPHIC.md §10.4) against the independent reference (rust/he/ref), and its refusals. */
import { beforeAll, describe, expect, it } from 'vitest'
import { decode, encode } from './codec.js'
import { type He, loadHe } from './he.js'
import { expectBytes, hx, type Long, un, vectors } from './he.test-support.js'
import { HeError } from './module.js'
import { MatchShape } from './records.js'

interface Shape { readonly t: number; readonly d: number; readonly blocks: number; readonly most: number; readonly queryMost: number }
interface Matching {
  readonly shapes: readonly (Shape & { readonly bytes: string; readonly x: string; readonly room: string; readonly flood: string })[]
  readonly refused_shapes: readonly Shape[]
  readonly cases: readonly {
    readonly shape: number; readonly seed: string; readonly secret_key: string; readonly public_key: Long; readonly q: readonly number[]; readonly enc_seed: string
    readonly query: Long; readonly items: readonly number[]; readonly coins: string; readonly asked: readonly number[]
    readonly answers: readonly { readonly bytes: Long; readonly score: number; readonly noise: string }[]
  }[]
  readonly tally: readonly { readonly tally: { readonly period: number; readonly used: number } | null; readonly period: number; readonly cap: number; readonly count: number; readonly out: { readonly period: number; readonly used: number } | null }[]
}
const matching = (vectors as unknown as { readonly matching: Matching }).matching
const shapeOf = ({ t, d, blocks, most, queryMost }: Shape): MatchShape => ({ t, d, blocks, most, queryMost })

let he: He
beforeAll(async () => { he = await loadHe() })

describe('matching', () => {
  it('takes the shapes of the reference and refuses the others', () => {
    for (const s of matching.shapes) {
      expect(hx(encode(MatchShape, shapeOf(s)))).toBe(s.bytes)
      expect(he.matchBounds(shapeOf(s))).toEqual({ x: BigInt(s.x), room: BigInt(s.room), flood: BigInt(s.flood) })
    }
    for (const s of matching.refused_shapes) {
      expect(() => he.matchBounds(shapeOf(s))).toThrow()
    }
  })

  it('asks, answers and opens as the reference does, byte for byte', () => {
    for (const c of matching.cases) {
      const shape = shapeOf(matching.shapes[c.shape]!)
      const { secretKey, publicKey } = he.keygen({ set: 'B12', t: shape.t, seed: un(c.seed) })
      expect(hx(secretKey)).toBe(c.secret_key)
      expectBytes(publicKey, c.public_key)
      const query = he.matchQuery({ shape, publicKey, query: Int32Array.from(c.q), seed: un(c.enc_seed) })
      expectBytes(query, c.query)
      const answers = he.matchAnswer({ shape, query, items: Int32Array.from(c.items), asked: c.asked, coins: un(c.coins) })
      answers.forEach((a, i) => expectBytes(a, c.answers[i]!.bytes))
      const opened = he.matchOpen({ shape, secretKey, answers, asked: c.asked })
      expect(opened).toEqual(c.answers.map(a => ({ score: BigInt(a.score), noise: BigInt(a.noise) })))
      // Another order of items is refused, and so is an answer to another key
      if (c.asked.length > 1) expect(() => he.matchOpen({ shape, secretKey, answers, asked: [...c.asked].reverse() })).toThrow(HeError)
      const other = he.keygen({ set: 'B12', t: shape.t }).secretKey
      expect(() => he.matchOpen({ shape, secretKey: other, answers, asked: c.asked })).toThrow(HeError)
    }
  })

  it('counts answers for a person as the reference does', () => {
    for (const x of matching.tally) {
      const tally = x.tally && { period: BigInt(x.tally.period), used: x.tally.used }
      const take = (): unknown => he.matchTake({ tally, period: BigInt(x.period), cap: x.cap, count: x.count })
      if (x.out === null) expect(take).toThrow(expect.objectContaining({ reason: 'budget' }) as Error)
      else expect(take()).toEqual({ period: BigInt(x.out.period), used: x.out.used })
    }
  })

  it('refuses items out of the shape and queries of another t', () => {
    const shape: MatchShape = { t: 65536, d: 4, blocks: 2, most: 7, queryMost: 7 }
    const { publicKey } = he.keygen({ set: 'B12', t: 65536 })
    const query = he.matchQuery({ shape, publicKey, query: Int32Array.of(1, 2, 3, 4) })
    expect(() => he.matchAnswer({ shape, query, items: Int32Array.of(8), asked: [0] })).toThrow(expect.objectContaining({ reason: 'value' }) as Error)
    expect(() => he.matchAnswer({ shape, query, items: Int32Array.of(1), asked: [2] })).toThrow(HeError)
    expect(() => he.matchAnswer({ shape: { ...shape, t: 2 ** 24 }, query, items: Int32Array.of(1), asked: [0] })).toThrow(HeError)
    expect(() => he.matchQuery({ shape, publicKey, query: Int32Array.of(8, 0, 0, 0) })).toThrow(HeError)
    expect(decode(MatchShape, encode(MatchShape, shape))).toEqual(shape)
  })
})
