/**
 * The end of a run among three named seats (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.5; that of a drawn group is in drawn.ts): each seat seals its shares of the outputs to the asker's key for this request, so no seat sees an output. **Any two of the three are
 * enough**, and of two seats one is honest. So once two agreed in the log nobody can keep the output back.
 *
 * Part `p` of the outputs is with seat `p` and with the one before it. Two seats have all three parts between them, and only one of these twice: of the two others each comes from one seat alone, which
 * might lie. So each seat also gives the **name** of the part that it lacks: a hash of it, blinded with 32 bytes that its two holders have from their pair key. Both of them tell it that name, and it goes on
 * only if they say the same (`seat.ts`, the round after the engine's check). At most one seat lies, so:
 *
 * - The name that an honest seat gives is the right one, since one of the two who said it is honest. And without the blind it says nothing of the part, neither to that seat nor to an asker who works with it.
 * - Of any two outputs one is honest. It has two right parts and the right name of the third. So what fits it is right, as surely as nobody finds two texts with one SHA-256.
 * - Two honest ones always fit.
 */
import { concatBytes, equalBytes, utf8 } from '@chronolog/canonical'
import { MLKEM_ENCAPSULATED_KEY_BYTES, mlkemOpenBase, mlkemSealBase } from '@chronolog/crypto'
import { ProtocolError } from '@chronolog/protocol'
import { circuitShape, type CircuitShape } from './circuit.js'
import { hashOf, tag, viewOf } from './form.js'
import type { PairKeys } from './pairs.js'
import type { SplitStop } from './reasons.js'
import { replyKeyOf, splitContext, type SplitRun } from './request.js'

const OUTPUT = tag('chronolog-split-output/v2')
const INFO = utf8('chronolog-split-output/v2')
const boundTo = (run: SplitRun, place: number): Uint8Array => concatBytes(splitContext(run), Uint8Array.of(place))
const NAME_BYTES = 32

/** What a seat does between the engine's check and its end: **one round more, and an output that follows from it.** Two kinds of groups have two ways (`threeEnding`, and `drawnEnding` of drawn.ts). `seat.ts` stores what comes, as in any other round. */
export interface Ending {
  /** The longest message of that round has so many bytes. */
  readonly most: number
  /** What the seat tells each place, its own empty, from the shares that the engine gave. After a crash it is the same again. */
  tells(shares: Uint8Array): Promise<readonly Uint8Array[]>
  /** What the others told. Null: all is well. Otherwise why the seat stops, and because of whom. */
  hears(inbox: readonly Uint8Array[]): Promise<{ readonly why: Extract<SplitStop, 'check' | 'message'>; readonly who: readonly number[] } | null>
  /** The file for whoever asked. Only after `hears` gave null. */
  output(): Promise<Uint8Array>
}

/** Of all outputs, the part that is called after this seat, and that of the next one. */
type Two<T> = readonly [own: T, next: T]
/** What a seat has in the end. */
export interface SeatShares {
  /** As the engine gave them. */
  readonly shares: Uint8Array
  /** One for each part, which its other holder has too (`PairKeys.blind`). */
  readonly blinds: Two<Uint8Array>
}

/** One part of all outputs: the words in the order of the circuit, 8 bytes each, then a byte for each bit. Cut to their widths, so there is one writing of it. */
interface Part { readonly words: readonly bigint[]; readonly bits: Uint8Array }
/** None: these aren't shares of such outputs. */
function readShares(raw: Uint8Array, { outputs }: CircuitShape): Two<Part> | null {
  const widths = outputs.filter(o => o.word).map(o => o.width), bits = outputs.reduce((sum, o) => sum + (o.word ? 0 : o.width), 0), view = viewOf(raw)
  if (raw.length !== 4 + 16 * widths.length + bits || view.getUint32(0, true) !== widths.length) return null
  const part = (which: 0 | 1): Part => ({
    words: widths.map((width, i) => BigInt.asUintN(width, view.getBigUint64(4 + 16 * i + 8 * which, true))),
    bits: raw.slice(4 + 16 * widths.length).map(bit => bit >> which & 1),
  })
  return [part(0), part(1)]
}
function nameOf(run: SplitRun, place: number, { words, bits }: Part, blind: Uint8Array): Uint8Array {
  const text = new Uint8Array(8 * words.length), view = viewOf(text)
  for (const [i, word] of words.entries()) view.setBigUint64(8 * i, word, true)
  return hashOf('chronolog-split-part/v1', splitContext(run), Uint8Array.of(place), blind, text, bits)
}
const namesOf = (run: SplitRun, place: number, [own, next]: Two<Part>, [ownBlind, nextBlind]: Two<Uint8Array>): Two<Uint8Array> => [nameOf(run, place, own, ownBlind), nameOf(run, (place + 1) % 3, next, nextBlind)]

/** What the seat at `place` (from 0) tells each place: the name of the part that the other one lacks. Empty at its own. */
export function partNames(run: SplitRun, place: number, { shares, blinds }: SeatShares): readonly Uint8Array[] {
  const parts = readShares(shares, circuitShape(run.circuit))
  if (parts === null) throw new Error('SPLIT_ENGINE_GONE: shares of other outputs')
  const [own, next] = namesOf(run, place, parts, blinds), out: Uint8Array[] = [0, 1, 2].map(() => new Uint8Array(0))
  // The next seat lacks this one's part, and the one after it lacks the next one's
  out[(place + 1) % 3] = own
  out[(place + 2) % 3] = next
  return out
}

/** All of it for the asker alone, with the name that both others gave of the part that this seat lacks. New random numbers each time, so it is stored before it leaves. */
export async function sealSplitOutput(run: SplitRun, place: number, { shares, blinds }: SeatShares, lacked: Uint8Array): Promise<Uint8Array> {
  const { encapsulatedKey, ciphertext } = await mlkemSealBase(replyKeyOf(run.request), concatBytes(...blinds, lacked, shares), INFO, boundTo(run, place))
  return concatBytes(OUTPUT, encapsulatedKey, ciphertext)
}

/** Both others say what the part that this seat lacks is called, and it goes on only if they say the same. */
export function threeEnding(run: SplitRun, place: number, pairs: PairKeys): Ending {
  const next = (place + 1) % 3, last = (place + 2) % 3
  let held: SeatShares | null = null, lacked: Uint8Array | null = null
  return {
    most: NAME_BYTES,
    async tells(shares) {
      // The seat's own part is also with the one before it, and the other one with the one after it
      held = { shares, blinds: [pairs.blind(last, place)!, pairs.blind(next, next)!] }
      return partNames(run, place, held)
    },
    async hears(inbox) {
      const none = [0, 1, 2].filter(p => p !== place && inbox[p]!.length !== NAME_BYTES)
      if (none.length > 0) return { why: 'message', who: none }
      if (!equalBytes(inbox[next]!, inbox[last]!)) return { why: 'check', who: [] }
      lacked = inbox[next]!
      return null
    },
    async output() {
      if (held === null || lacked === null) throw new Error('SPLIT_ENGINE_GONE: no shares')
      return sealSplitOutput(run, place, held, lacked)
    },
  }
}

/**
 * - `values`: the outputs in the order of the circuit, from two seats that fit. `misfits` are then those who gave something else than they should: a liar or a broken one, if at most one is.
 * - Without `values` there is nothing to go by yet. Where fewer than two gave something that opens, `misfits` are the others. Where two or three did and no two of them fit, it is these: of two one lied, and
 *   the output of the third, once it is there, fits that of the honest one.
 */
export type SplitOpened = { readonly values: readonly bigint[]; readonly misfits: readonly number[] } | { readonly misfits: readonly number[] }

interface Opened { readonly parts: Two<Part>; readonly names: Two<Uint8Array>; readonly lacked: Uint8Array }

/** What the asker reads. `sealed` are the outputs of the three seats in their order, null for one that didn't come. Two are enough, and they are right if at most one seat lies. */
export async function openSplitOutput(run: SplitRun, sealed: readonly (Uint8Array | null)[], replySecret: Uint8Array): Promise<SplitOpened> {
  if (sealed.length !== 3) throw new TypeError('one output for each of three seats')
  const shape = circuitShape(run.circuit), bodyAt = OUTPUT.length + MLKEM_ENCAPSULATED_KEY_BYTES
  const open = async (bytes: Uint8Array | null, place: number): Promise<Opened | null> => {
    if (bytes === null || bytes.length < bodyAt || !equalBytes(bytes.subarray(0, OUTPUT.length), OUTPUT)) return null
    let text: Uint8Array
    try { text = await mlkemOpenBase(replySecret, bytes.subarray(OUTPUT.length, bodyAt), bytes.subarray(bodyAt), INFO, boundTo(run, place)) } catch (error) {
      if (error instanceof ProtocolError && error.code === 'INVALID_SIGNATURE') return null
      throw error
    }
    const field = (i: number): Uint8Array => text.subarray(i * NAME_BYTES, (i + 1) * NAME_BYTES), parts = readShares(text.subarray(3 * NAME_BYTES), shape)
    return parts === null ? null : { parts, names: namesOf(run, place, parts, [field(0), field(1)]), lacked: field(2) }
  }
  const seats = [await open(sealed[0] ?? null, 0), await open(sealed[1] ?? null, 1), await open(sealed[2] ?? null, 2)] as const
  const there = [0, 1, 2].filter(place => seats[place] !== null)
  for (const place of [0, 1, 2]) {
    const a = seats[place], b = seats[(place + 1) % 3]
    if (a == null || b == null || !fits(a, b)) continue
    const last = (place + 2) % 3, c = seats[last]
    // It gave something, and that doesn't open or isn't what the two others have
    const lied = sealed[last] != null && (c == null || !fits(b, c) || !fits(c, a))
    return { values: valuesOf(shape, [a.parts[0], b.parts[0], b.parts[1]]), misfits: lied ? [last] : [] }
  }
  return { misfits: there.length < 2 ? [0, 1, 2].filter(place => !there.includes(place)) : there }
}

/** `b` is the seat after `a`. The part that both have is the same, and the two that one of them has alone are called what the other was told. */
const fits = (a: Opened, b: Opened): boolean => equalBytes(a.names[1], b.names[0]) && equalBytes(a.lacked, b.names[1]) && equalBytes(b.lacked, a.names[0])

function valuesOf({ outputs }: CircuitShape, parts: readonly [Part, Part, Part]): bigint[] {
  let word = 0, bit = 0
  return outputs.map(({ width, word: whole }) => {
    if (whole) {
      const at = word++
      return BigInt.asUintN(width, parts.reduce((sum, part) => sum + part.words[at]!, 0n))
    }
    let value = 0n
    for (let i = 0; i < width; i++, bit++) value |= BigInt(parts.reduce((sum, part) => sum ^ part.bits[bit]!, 0)) << BigInt(i)
    return value
  })
}
