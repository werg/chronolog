/**
 * Dealing hidden inputs to three named seats: `chronolog-split-dealing/v1` (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.4). The form, and what each seat can read, are those of
 * `rust/private/shares/src/dealing.rs`, where its laws are proved; its vectors hold this to it.
 *
 *   const dealing = await sealDealing({ draft: splitDraftId(draft), owner, attempt: 0 }, widths, values, seatKeys)     // the owner
 *   const held = await openDealing(dealing, { draft, owner, attempt: 0 }, widths, seat, mySecretKey)                   // a seat
 *
 * `seat` is 1, 2 or 3. Seat `i` has the keys of parts `i` and `i + 1`, seat 3 those of 3 and 1.
 */
import { concatBytes, equalBytes, throwHostFault, utf8 } from '@chronolog/canonical'
import { aes256GcmOpenSync, aes256GcmSealSync, hmacSha256Sync, MLKEM_ENCAPSULATED_KEY_BYTES, mlkemOpenBase, mlkemSealBase } from '@chronolog/crypto'
import { ProtocolError } from '@chronolog/protocol'
import { isWord } from './circuit.js'
import { hashOf, idBytes, random, SplitFormatError, tag, u32be, viewOf, type Id } from './form.js'

const DEALING = tag('chronolog-split-dealing/v1')
const BOX_INFO = utf8('chronolog-split-box/v1')
const KEY_BYTES = 32
const TAG_BYTES = 16
const BOX_BYTES = MLKEM_ENCAPSULATED_KEY_BYTES + 2 * KEY_BYTES + TAG_BYTES
/** The body's key serves once. */
const NONCE = new Uint8Array(12)
const NAMES_AT = DEALING.length + 2 * KEY_BYTES + 3 * 4
const BOXES_AT = NAMES_AT + 3 * KEY_BYTES
const BODY_AT = BOXES_AT + 3 * BOX_BYTES

/** What a dealing is for. */
export interface DealingFor {
  /** `splitDraftId`. */
  readonly draft: Id
  readonly owner: Id
  readonly attempt: number
}
/** Words modulo 2^64, and bits, 64 in a lane with the first one lowest: numbers, or one part of them. */
export interface SplitPart {
  readonly words: BigUint64Array
  readonly lanes: BigUint64Array
}
/** What a seat has of an owner's inputs. */
export interface HeldParts { readonly own: SplitPart; readonly next: SplitPart }

/** How many words and how many bits inputs of these widths are. */
export function sizeOf(widths: readonly number[]): { readonly words: number; readonly bits: number } {
  let words = 0, bits = 0
  for (const width of widths) {
    if (!Number.isInteger(width) || width < 1 || width > 64) throw new RangeError('an input has 1 to 64 bits')
    if (isWord(width)) words += 1
    else bits += width
  }
  return { words, bits }
}
export const lanesOf = (bits: number): number => Math.ceil(bits / 64)

/** Numbers without a sign as words and bits. */
export function partOf(widths: readonly number[], values: readonly bigint[]): SplitPart {
  const { words: count, bits } = sizeOf(widths)
  if (values.length !== widths.length) throw new SplitFormatError('invalid_input', `${widths.length} inputs, and not ${values.length}`)
  const words = new BigUint64Array(count), lanes = new BigUint64Array(lanesOf(bits))
  let word = 0, bit = 0
  for (const [i, width] of widths.entries()) {
    const value = values[i]!
    if (value < 0n || value >> BigInt(width) !== 0n) throw new SplitFormatError('invalid_input', `input ${i} has more than its ${width} bits`)
    if (isWord(width)) words[word++] = value
    else {
      // What goes beyond the lane's 64 bits is cut off there, and stands in the next
      const lane = Math.floor(bit / 64), at = bit % 64
      lanes[lane]! |= BigInt.asUintN(64, value << BigInt(at))
      if (at + width > 64) lanes[lane + 1]! |= value >> BigInt(64 - at)
      bit += width
    }
  }
  return { words, lanes }
}

/** Block `j` is HMAC-SHA-256 of the name, 0 and `j` in 8 bytes: four words, the lowest byte first. */
export function streamOf(key: Uint8Array, { words, lanes }: SplitPart): SplitPart {
  const count = words.length + lanes.length, out = new BigUint64Array(count), text = concatBytes(tag('chronolog-split-stream/v1'), new Uint8Array(8)), counter = viewOf(text)
  for (let j = 0; 4 * j < count; j++) {
    counter.setBigUint64(text.length - 8, BigInt(j))
    const block = viewOf(hmacSha256Sync(key, text))
    for (let i = 0; i < 4 && 4 * j + i < count; i++) out[4 * j + i] = block.getBigUint64(8 * i, true)
  }
  return { words: out.slice(0, words.length), lanes: out.slice(words.length) }
}
/** Part 3: what the first two leave. An array of 64-bit words wraps by itself. */
const restOf = (hidden: SplitPart, one: SplitPart, two: SplitPart): SplitPart => ({
  words: hidden.words.map((x, i) => x - one.words[i]! - two.words[i]!),
  lanes: hidden.lanes.map((x, i) => x ^ one.lanes[i]! ^ two.lanes[i]!),
})

function bytesOf({ words, lanes }: SplitPart): Uint8Array {
  const out = new Uint8Array(8 * (words.length + lanes.length)), view = viewOf(out)
  words.forEach((w, i) => { view.setBigUint64(8 * i, w, true) })
  lanes.forEach((w, i) => { view.setBigUint64(8 * (words.length + i), w, true) })
  return out
}
function readPart(bytes: Uint8Array, words: number, lanes: number): SplitPart {
  const view = viewOf(bytes), at = (_: unknown, i: number): bigint => view.getBigUint64(8 * i, true)
  return { words: BigUint64Array.from({ length: words }, at), lanes: BigUint64Array.from({ length: lanes }, (_, i) => at(_, words + i)) }
}

const partName = (draft: Id, part: number, key: Uint8Array): Uint8Array => hashOf('chronolog-split-part/v1', idBytes(draft), Uint8Array.of(part), key)
const bodyKey = (key: Uint8Array): Uint8Array => hmacSha256Sync(key, tag('chronolog-split-body/v1'))
const bodyBound = ({ draft, owner, attempt }: DealingFor): Uint8Array => concatBytes(idBytes(draft), idBytes(owner), u32be(attempt))
const boxBound = (to: DealingFor, seat: number): Uint8Array => concatBytes(bodyBound(to), Uint8Array.of(seat))

const layout = (to: DealingFor, { words, lanes }: SplitPart, names: readonly Uint8Array[], boxes: readonly Uint8Array[], body: Uint8Array): Uint8Array =>
  concatBytes(DEALING, bodyBound(to), u32be(words.length), u32be(lanes.length), ...names, ...boxes, body)

/**
 * An owner's inputs for the three seats, in the order of the circuit's. `seatKeys` are their ML-KEM-768 keys. **Every attempt needs a dealing of its own:** each call draws new keys, and
 * with the same ones two seats of two attempts could read.
 */
export async function sealDealing(to: DealingFor, widths: readonly number[], values: readonly bigint[], seatKeys: readonly Uint8Array[]): Promise<Uint8Array> {
  if (seatKeys.length !== 3) throw new TypeError('one key for each of three seats')
  const hidden = partOf(widths, values), keys = [random(KEY_BYTES), random(KEY_BYTES), random(KEY_BYTES)] as const
  try {
    const boxes: Uint8Array[] = []
    for (const [i, seatKey] of seatKeys.entries()) {
      const { encapsulatedKey, ciphertext } = await mlkemSealBase(seatKey, concatBytes(keys[i]!, keys[(i + 1) % 3]!), BOX_INFO, boxBound(to, i + 1))
      boxes.push(encapsulatedKey, ciphertext)
    }
    const rest = bytesOf(restOf(hidden, streamOf(keys[0], hidden), streamOf(keys[1], hidden)))
    return layout(to, hidden, keys.map((key, i) => partName(to.draft, i + 1, key)), boxes, aes256GcmSealSync(bodyKey(keys[2]), NONCE, bodyBound(to), rest))
  } finally { for (const key of keys) key.fill(0) }
}

/**
 * What seat `seat` has of a dealing, or a `SplitFormatError` (`unreadable`): not this dealing's form, draft, owner or attempt, a box that doesn't open, or a key that isn't the one named. The
 * names are what keeps a dealer from giving two seats different parts.
 */
export async function openDealing(bytes: Uint8Array, to: DealingFor, widths: readonly number[], seat: number, secretKey: Uint8Array): Promise<HeldParts> {
  if (seat !== 1 && seat !== 2 && seat !== 3) throw new RangeError('no such seat')
  const bad = (what: string, options?: ErrorOptions) => new SplitFormatError('unreadable', `the dealing of ${to.owner}: ${what}`, options)
  const { words, bits } = sizeOf(widths), lanes = lanesOf(bits), head = concatBytes(DEALING, bodyBound(to), u32be(words), u32be(lanes))
  if (bytes.length !== BODY_AT + 8 * (words + lanes) + TAG_BYTES || !equalBytes(bytes.subarray(0, NAMES_AT), head)) throw bad('it is not for this run')
  const at = BOXES_AT + (seat - 1) * BOX_BYTES, wrapAt = at + MLKEM_ENCAPSULATED_KEY_BYTES
  let keys: Uint8Array
  try { keys = await mlkemOpenBase(secretKey, bytes.subarray(at, wrapAt), bytes.subarray(wrapAt, at + BOX_BYTES), BOX_INFO, boxBound(to, seat)) } catch (error) {
    // Only what the box itself brings about. A secret key of the wrong length is the caller's mistake
    if (error instanceof ProtocolError && error.code === 'INVALID_SIGNATURE') throw bad('the box does not open', { cause: error })
    throw error
  }
  const sizes: SplitPart = { words: new BigUint64Array(words), lanes: new BigUint64Array(lanes) }
  const part = (number: number, key: Uint8Array): SplitPart => {
    if (!equalBytes(partName(to.draft, number, key), bytes.subarray(NAMES_AT + (number - 1) * KEY_BYTES, NAMES_AT + number * KEY_BYTES))) throw bad('a key is not the one that it names')
    if (number !== 3) return streamOf(key, sizes)
    let rest: Uint8Array
    try { rest = aes256GcmOpenSync(bodyKey(key), NONCE, bodyBound(to), bytes.subarray(BODY_AT)) } catch (error) {
      throwHostFault(error)
      throw bad('the body does not open', { cause: error })
    }
    return readPart(rest, words, lanes)
  }
  try { return { own: part(seat, keys.subarray(0, KEY_BYTES)), next: part(seat % 3 + 1, keys.subarray(KEY_BYTES)) } } finally { keys.fill(0) }
}

/** The names of the three keys, as the entry `deal` of the program `groups` has them. A seat takes no dealing whose entry says other ones. */
export function dealingNames(bytes: Uint8Array): Uint8Array[] {
  if (bytes.length < BODY_AT || !equalBytes(bytes.subarray(0, DEALING.length), DEALING)) throw new SplitFormatError('unreadable', 'that is no dealing')
  return [0, 1, 2].map(i => bytes.slice(NAMES_AT + i * KEY_BYTES, NAMES_AT + (i + 1) * KEY_BYTES))
}

/** A seat's shares of all inputs as the engine takes them: the count of words, two parts for each, and a byte for each bit with its two parts. In the order of the owners. */
export function engineShares(held: readonly { readonly parts: HeldParts; readonly widths: readonly number[] }[]): Uint8Array {
  const sizes = held.map(({ widths }) => sizeOf(widths)), words = sizes.reduce((sum, s) => sum + s.words, 0), bits = sizes.reduce((sum, s) => sum + s.bits, 0)
  const out = new Uint8Array(4 + 16 * words + bits), view = viewOf(out)
  view.setUint32(0, words, true)
  let word = 4, bit = 4 + 16 * words
  for (const [o, { parts: { own, next } }] of held.entries()) {
    for (const [i, w] of own.words.entries()) {
      view.setBigUint64(word, w, true)
      view.setBigUint64(word + 8, next.words[i]!, true)
      word += 16
    }
    // Each owner's lanes begin anew
    for (let i = 0; i < sizes[o]!.bits; i++) {
      const lane = Math.floor(i / 64), of = (p: SplitPart): number => Number(p.lanes[lane]! >> BigInt(i % 64) & 1n)
      out[bit++] = of(own) | of(next) << 1
    }
  }
  return out
}
