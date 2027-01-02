/**
 * The end of a run (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.5): each seat seals its shares of the outputs to the asker's key for this request, so no seat sees an output. The asker gets every
 * part twice, and takes the output only if all of them fit.
 */
import { concatBytes, equalBytes, utf8 } from '@chronolog/canonical'
import { MLKEM_ENCAPSULATED_KEY_BYTES, mlkemOpenBase, mlkemSealBase } from '@chronolog/crypto'
import { ProtocolError } from '@chronolog/protocol'
import { circuitShape, type CircuitShape } from './circuit.js'
import { tag, viewOf } from './form.js'
import { replyKeyOf, splitContext, type SplitRun } from './request.js'

const OUTPUT = tag('chronolog-split-output/v1')
const INFO = utf8('chronolog-split-output/v1')
const boundTo = (run: SplitRun, place: number): Uint8Array => concatBytes(splitContext(run), Uint8Array.of(place))

/** The shares of the seat at `place` (from 0), as the engine gave them, for the asker alone. New random numbers each time, so it is stored before it leaves. */
export async function sealSplitOutput(run: SplitRun, place: number, shares: Uint8Array): Promise<Uint8Array> {
  const { encapsulatedKey, ciphertext } = await mlkemSealBase(replyKeyOf(run.request), shares, INFO, boundTo(run, place))
  return concatBytes(OUTPUT, encapsulatedKey, ciphertext)
}

/** The outputs in the order of the circuit, or which seats didn't fit: one alone if it lied or sent nothing that opens, two if it was one of them, all three if more than one lied. */
export type SplitOpened = { readonly values: readonly bigint[] } | { readonly misfits: readonly number[] }

interface Shares { readonly words: readonly (readonly [bigint, bigint])[]; readonly bits: Uint8Array }
function readShares(raw: Uint8Array, { outputs }: CircuitShape): Shares | null {
  const count = outputs.filter(o => o.word).length, bits = outputs.reduce((sum, o) => sum + (o.word ? 0 : o.width), 0), view = viewOf(raw)
  if (raw.length !== 4 + 16 * count + bits || view.getUint32(0, true) !== count) return null
  return { words: Array.from({ length: count }, (_, i) => [view.getBigUint64(4 + 16 * i, true), view.getBigUint64(12 + 16 * i, true)] as const), bits: raw.subarray(4 + 16 * count) }
}

/** What the asker reads. `sealed` are the outputs of the three seats in their order, null for one that didn't come. With two of them alone a lie would go unseen. */
export async function openSplitOutput(run: SplitRun, sealed: readonly (Uint8Array | null)[], replySecret: Uint8Array): Promise<SplitOpened> {
  if (sealed.length !== 3) throw new TypeError('one output for each of three seats')
  const shape = circuitShape(run.circuit), bodyAt = OUTPUT.length + MLKEM_ENCAPSULATED_KEY_BYTES
  const open = async (bytes: Uint8Array | null, place: number): Promise<Shares | null> => {
    if (bytes === null || bytes.length < bodyAt || !equalBytes(bytes.subarray(0, OUTPUT.length), OUTPUT)) return null
    try { return readShares(await mlkemOpenBase(replySecret, bytes.subarray(OUTPUT.length, bodyAt), bytes.subarray(bodyAt), INFO, boundTo(run, place)), shape) } catch (error) {
      if (error instanceof ProtocolError && error.code === 'INVALID_SIGNATURE') return null
      throw error
    }
  }
  const [a, b, c] = [await open(sealed[0] ?? null, 0), await open(sealed[1] ?? null, 1), await open(sealed[2] ?? null, 2)]
  if (a === null || b === null || c === null) return { misfits: [a, b, c].flatMap((s, place) => s === null ? [place] : []) }

  const seats = [a, b, c] as const
  /** Part `p` is the first one of seat `p`, and the second one of the seat before it. */
  const before = (p: number): number => (p + 2) % 3
  const wrong = new Set<number>(), values: bigint[] = []
  let word = 0, bit = 0
  for (const { width, word: whole } of shape.outputs) {
    let value = 0n
    if (whole) {
      for (const [p, seat] of seats.entries()) {
        const own = BigInt.asUintN(width, seat.words[word]![0])
        if (own !== BigInt.asUintN(width, seats[before(p)]!.words[word]![1])) wrong.add(p)
        value = BigInt.asUintN(width, value + own)
      }
      word += 1
    } else for (let i = 0; i < width; i++, bit++) {
      let sum = 0
      for (const [p, seat] of seats.entries()) {
        const own = seat.bits[bit]! & 1
        if (own !== (seats[before(p)]!.bits[bit]! >> 1 & 1)) wrong.add(p)
        sum ^= own
      }
      value |= BigInt(sum) << BigInt(i)
    }
    values.push(value)
  }
  if (wrong.size === 0) return { values }
  const two = [...wrong].map(p => [p, before(p)])
  const common = [0, 1, 2].filter(seat => two.every(pair => pair.includes(seat)))
  return { misfits: common.length > 0 ? common : [0, 1, 2] }
}
