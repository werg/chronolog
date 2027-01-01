/**
 * Matching and scoring under a person's own key (docs/HOMOMORPHIC.md §10.4). The asker sends a query, the answerer gives one flooded number
 * for each item asked, and counts those answers against the asker's person mark before they go out. How the two talk is the app's.
 *
 * ```ts
 * // asker, with a key for this query alone
 * const { secretKey, publicKey } = he.keygen({ set: 'B12', t: shape.t })
 * const query = he.matchQuery({ shape, publicKey, query: Int32Array.from(mine) })
 * // answerer
 * const row = he.matchTake({ tally: await rows.get(personMark), period, cap, count: asked.length })
 * await rows.put(personMark, row)                                   // first: a crash after this loses answers, never gives more
 * const answers = he.matchAnswer({ shape, query, items: Int32Array.from(ours), asked })
 * // asker
 * const [{ score }] = he.matchOpen({ shape, secretKey, answers, asked })
 * ```
 */
import { decode, encode, HeFormatError } from './codec.js'
import type { HeModule } from './module.js'
import { MatchShape, MatchTally } from './records.js'

const randomBytes = (length: number): Uint8Array<ArrayBuffer> => globalThis.crypto.getRandomValues(new Uint8Array(length))
const big = (b: Uint8Array): bigint => b.reduce((n, byte) => n << 8n | BigInt(byte), 0n)

/** What follows from a shape: the noise `x` of an honest answer, the largest noise that decrypts, and the flood, uniform in [−flood, flood]. */
export interface MatchBounds { readonly x: bigint; readonly room: bigint; readonly flood: bigint }
export interface Opened { readonly score: bigint; readonly noise: bigint }

/** Refuses a shape that §10.4 refuses: scores that would not decode, items that do not fit, a flood that would hide too little. */
export function matchBounds(wasm: HeModule, shape: MatchShape): MatchBounds {
  const { x, room, flood } = wasm.fields<{ x: Uint8Array; room: Uint8Array; flood: Uint8Array }>('match_bounds', { shape: encode(MatchShape, shape) })
  return { x: big(x), room: big(room), flood: big(flood) }
}

/** Bytes of a `MatchQuery`: `query` (`d` entries, each at most `queryMost`) encrypted in reverse under the asker's own B12 key. */
export function matchQuery(wasm: HeModule, { shape, publicKey, query, seed = randomBytes(32) }: { readonly shape: MatchShape; readonly publicKey: Uint8Array; readonly query: Int32Array; readonly seed?: Uint8Array }): Uint8Array {
  return wasm.record('match_query', { shape: encode(MatchShape, shape), pk: publicKey, q: Array.from(query), seed })
}

/**
 * Bytes of a `MatchAnswer` for each item `asked` (strictly rising, below `blocks`). **Count them first** with `matchTake`, by the asker's person
 * mark, and write that row down before any answer goes out. `items`: up to `blocks·d` entries, each at most `most`.
 */
export function matchAnswer(wasm: HeModule, { shape, query, items, asked, coins = randomBytes(32) }: { readonly shape: MatchShape; readonly query: Uint8Array; readonly items: Int32Array; readonly asked: readonly number[]; readonly coins?: Uint8Array }): readonly Uint8Array[] {
  return wasm.list('match_answer', { shape: encode(MatchShape, shape), query, items: Array.from(items), asked: [...asked], coins })
}

/**
 * The score of each answer, in the order asked. The key is for this query alone: nothing worked out from a score may go back to the answerer
 * under it. A refusal (noise above the room, another key, another place) is no check of the answerer, who can make an answer up that opens to any
 * part of the key (§10.3).
 */
export function matchOpen(wasm: HeModule, { shape, secretKey, answers, asked }: { readonly shape: MatchShape; readonly secretKey: Uint8Array; readonly answers: readonly Uint8Array[]; readonly asked: readonly number[] }): readonly Opened[] {
  const opened = wasm.list('match_open', { shape: encode(MatchShape, shape), sk: secretKey, answers: [...answers], asked: [...asked] }) as unknown as readonly ReadonlyMap<string, unknown>[]
  return opened.map(o => {
    const score = o.get('score'), noise = o.get('noise')
    if (typeof score !== 'bigint' || !(noise instanceof Uint8Array)) throw new HeFormatError('an opening of another form')
    return { score, noise: big(noise) }
  })
}

/** The answerer's row for one person mark after `count` more answers in `period`. Throws `HeError` with reason `budget` past `cap`, or for a row of a later period. */
export function matchTake(wasm: HeModule, { tally, period, cap, count }: { readonly tally: MatchTally | null; readonly period: bigint; readonly cap: number; readonly count: number }): MatchTally {
  return decode(MatchTally, wasm.record('match_take', { tally: tally === null ? null : encode(MatchTally, tally), period, cap, count }))
}
