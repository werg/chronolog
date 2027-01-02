/**
 * What goes into a drawn group and comes out of it (docs/PRIVATE_COMPUTE_PHASE2-4.md §6): `chronolog-group-dealing/v1` and `chronolog-group-output/v1`. The data is the asker's own, and they alone deal.
 *
 *   const file = await sealGroupDealing(run, values, engine)                          // the asker, once the group is drawn: for the entry `share`
 *   const values = await openGroupOutput(run, file, given, replySecret)               // and what they read of what a seat gave
 *
 * **Every seat gets shares, and any `c + 1` of them can read.** The shares of the first `c` are random, so these get a key that says them all. Each other one gets its own shares under its key.
 *
 * **Nobody can spoil or keep back an output that was agreed on.** Beside the inputs the asker deals a random number for each output, its pad. After the engine's check each seat adds its share of the pad to its
 * share of the output, and shows the sum to all who compute. So each of them sees all `2c + 1` shares. It goes on only if these fit together. At least `c + 1` come from honest seats, and these alone say what
 * they open to. So:
 *
 * - What an honest seat opens is the output under its pad, whatever `c` others showed it. And it is the same bytes at every honest seat.
 * - It says nothing of the output to anybody but the asker, who has the pads. That holds for the seats, and for whoever reads the log.
 * - In the program `groups` `c + 1` seats have to call it the same. One of them is honest. Then **one** seat is enough that gives it, and any of them can.
 *
 * The seats see masked outputs before the log has anything. Were the asker and a seat to work together, they would read the output then. They get nothing by it that the log wouldn't let them have: there is one
 * dealing for a request, which stands in the log before anybody computes, and no later run on other data.
 *
 * specs/tla/GroupReveals.tla has the rules of this end, each with a mutant.
 */
import { concatBytes, equalBytes, throwHostFault, utf8 } from '@chronolog/canonical'
import { aes256GcmOpenSync, aes256GcmSealSync, hmacSha256Sync, MLKEM_ENCAPSULATED_KEY_BYTES, mlkemOpenBase, mlkemSealBase } from '@chronolog/crypto'
import { ProtocolError } from '@chronolog/protocol'
import { circuitShape, type CircuitOutput } from './circuit.js'
import { lanesOf, partOf, sizeOf, streamOf, type SplitPart } from './dealing.js'
import type { EngineGroup, SplitEngine } from './engine.js'
import { hashOf, idBytes, random, SplitFormatError, tag, u32be, viewOf } from './form.js'
import type { Ending } from './output.js'
import { computing, replyKeyOf, splitContext, splitDraftId, type SplitRun } from './request.js'

const DEALING = tag('chronolog-group-dealing/v1')
const BOX_INFO = utf8('chronolog-group-box/v1')
const PADS_INFO = utf8('chronolog-group-pads/v1')
const OUTPUT = tag('chronolog-group-output/v1')
const KEY_BYTES = 32
const TAG_BYTES = 16
/** Each word's share, and that of 64 bits. */
const SHARE_BYTES = 40
const BOX_BYTES = MLKEM_ENCAPSULATED_KEY_BYTES + KEY_BYTES + TAG_BYTES
/** The key of a body serves once. */
const NONCE = new Uint8Array(12)

/** Of a drawn group those who compute, as the engine takes them. */
export function engineGroup(run: SplitRun): EngineGroup | undefined {
  const { runs } = run.request
  return runs.scheme === 'rep3-v1' ? undefined : { t: runs.group.drawn.c, seats: computing(run).map(place => place + 1) }
}
const widthsOf = (outputs: readonly CircuitOutput[], word: boolean): number[] => outputs.filter(o => o.word === word).map(o => o.width)

interface Plan {
  readonly n: number
  readonly c: number
  readonly inputs: readonly number[]
  readonly outputs: readonly CircuitOutput[]
  /** Of the inputs, and of the pads. */
  readonly given: { readonly words: number; readonly bits: number }
  readonly pads: { readonly words: number; readonly bits: number }
  /** What everything in the file is bound to, and how the file begins. */
  readonly bound: Uint8Array
  readonly head: Uint8Array
  /** Of each seat above `c`. */
  readonly bodyBytes: number
}
function planOf(run: SplitRun): Plan {
  const { request, circuit, drawn } = run, { runs } = request
  if (runs.scheme !== 'gr32-v1' || drawn === undefined) throw new TypeError('no drawn group')
  // That it is a group which can compute, the circuit that was asked for, and epoch 0
  splitContext(run)
  const { inputs, outputs } = circuitShape(circuit), { n, c } = runs.group.drawn, given = sizeOf(inputs)
  if (request.gives[0] !== inputs.length) throw new SplitFormatError('invalid_circuit', 'the owner gives another number of inputs')
  const pads = { words: widthsOf(outputs, true).length, bits: widthsOf(outputs, false).reduce((sum, width) => sum + width, 0) }
  const words = given.words + pads.words, bits = given.bits + pads.bits
  const bound = concatBytes(idBytes(splitDraftId(request)), idBytes(runs.owners[0]!), hashOf('chronolog-group/v1', ...drawn.names.map(idBytes)))
  return { n, c, inputs, outputs, given, pads, bound, head: concatBytes(DEALING, bound, Uint8Array.of(n, c), u32be(words), u32be(bits)), bodyBytes: SHARE_BYTES * (words + lanesOf(bits)) + TAG_BYTES }
}
const boundTo = (plan: Plan, seat: number): Uint8Array => concatBytes(plan.bound, Uint8Array.of(seat))
const bodyKey = (key: Uint8Array): Uint8Array => hmacSha256Sync(key, tag('chronolog-group-body/v1'))

/** A byte for each bit. */
const bitsOf = (lanes: BigUint64Array, count: number): Uint8Array => Uint8Array.from({ length: count }, (_, i) => Number(lanes[Math.floor(i / 64)]! >> BigInt(i % 64) & 1n))
const padsOf = (key: Uint8Array, { pads }: Plan): SplitPart => streamOf(key, { words: new BigUint64Array(pads.words), lanes: new BigUint64Array(lanesOf(pads.bits)) })

/** The asker's inputs in the order of the circuit's, for all seats of the group. New random numbers each time, and only the one that the log took counts. */
export async function sealGroupDealing(run: SplitRun, values: readonly bigint[], engine: SplitEngine): Promise<Uint8Array> {
  const plan = planOf(run), { n, c, inputs, given, pads, bound, head } = plan, hidden = partOf(inputs, values)
  const keys = Array.from({ length: n }, () => random(KEY_BYTES)), padKey = random(KEY_BYTES), pad = padsOf(padKey, plan)
  try {
    const words = new BigUint64Array(given.words + pads.words)
    words.set(hidden.words)
    words.set(pad.words, given.words)
    const parts = await engine.deal({ t: c, n, words, bits: concatBytes(bitsOf(hidden.lanes, given.bits), bitsOf(pad.lanes, pads.bits)), keys: keys.slice(0, c) })
    const { encapsulatedKey, ciphertext } = await mlkemSealBase(replyKeyOf(run.request), padKey, PADS_INFO, bound), boxes: Uint8Array[] = []
    for (const [i, key] of keys.entries()) {
      const seatKey = run.drawn!.keys[i] ?? null
      // Whoever has no key never opens anything
      if (seatKey === null) { boxes.push(random(BOX_BYTES)); continue }
      const box = await mlkemSealBase(seatKey, key, BOX_INFO, boundTo(plan, i + 1))
      boxes.push(box.encapsulatedKey, box.ciphertext)
    }
    return concatBytes(head, encapsulatedKey, ciphertext, ...boxes, ...parts.map((part, i) => aes256GcmSealSync(bodyKey(keys[c + i]!), NONCE, boundTo(plan, c + i + 1), part)))
  } finally { for (const key of [...keys, padKey]) key.fill(0) }
}

/** What is in a box of a dealing, or null where it isn't for this key. */
async function unbox(secretKey: Uint8Array, box: Uint8Array, info: Uint8Array, aad: Uint8Array): Promise<Uint8Array | null> {
  try { return await mlkemOpenBase(secretKey, box.subarray(0, MLKEM_ENCAPSULATED_KEY_BYTES), box.subarray(MLKEM_ENCAPSULATED_KEY_BYTES), info, aad) } catch (error) {
    if (error instanceof ProtocolError && error.code === 'INVALID_SIGNATURE') return null
    throw error
  }
}
function checkForm(bytes: Uint8Array, { n, c, head, bodyBytes }: Plan): void {
  if (bytes.length !== head.length + (n + 1) * BOX_BYTES + (n - c) * bodyBytes || !equalBytes(bytes.subarray(0, head.length), head)) throw new SplitFormatError('unreadable', 'the dealing is not for this run')
}

/** A seat's shares as the engine takes them: of the inputs, and of the pads. */
export interface GroupShares { readonly inputs: Uint8Array; readonly pads: Uint8Array }

/** What the seat at `place` among those who compute has of a dealing, or a `SplitFormatError` (`unreadable`). Whether all shares lie as they should shows when they are computed with: a wrong dealing only costs the asker their own run. */
export async function openGroupDealing(run: SplitRun, bytes: Uint8Array, place: number, secretKey: Uint8Array, engine: SplitEngine): Promise<GroupShares> {
  const plan = planOf(run), { n, c, head, bodyBytes, given, pads } = plan, seat = computing(run)[place]! + 1
  const bad = (what: string, options?: ErrorOptions) => new SplitFormatError('unreadable', `the dealing: ${what}`, options)
  checkForm(bytes, plan)
  const boxAt = head.length + seat * BOX_BYTES, key = await unbox(secretKey, bytes.subarray(boxAt, boxAt + BOX_BYTES), BOX_INFO, boundTo(plan, seat))
  if (key?.length !== KEY_BYTES) throw bad('the box does not open')
  let text = key
  if (seat > c) {
    const at = head.length + (n + 1) * BOX_BYTES + (seat - c - 1) * bodyBytes
    try { text = aes256GcmOpenSync(bodyKey(key), NONCE, boundTo(plan, seat), bytes.subarray(at, at + bodyBytes)) } catch (error) {
      throwHostFault(error)
      throw bad('the body does not open', { cause: error })
    }
  }
  const words = given.words + pads.words, all = await engine.held(words, given.bits + pads.bits, text)
  key.fill(0)
  if (all === null) throw bad('no shares')
  // The engine writes the count of words, the words, and the bits
  const bitsAt = 4 + SHARE_BYTES * words, padsAt = 4 + SHARE_BYTES * given.words
  const shares = (count: number, raw: Uint8Array, bits: Uint8Array): Uint8Array => {
    const out = concatBytes(new Uint8Array(4), raw, bits)
    viewOf(out).setUint32(0, count, true)
    return out
  }
  return { inputs: shares(given.words, all.subarray(4, padsAt), all.subarray(bitsAt, bitsAt + given.bits)), pads: shares(pads.words, all.subarray(padsAt, bitsAt), all.subarray(bitsAt + given.bits)) }
}

/** All shares of the masked outputs lie before each seat, and it goes on only if they fit together. */
export function drawnEnding(run: SplitRun, place: number, pads: Uint8Array, engine: SplitEngine): Ending {
  const group = engineGroup(run)!
  let mine: Uint8Array | null = null, opened: readonly bigint[] | null = null
  return {
    most: pads.length,
    async tells(shares) {
      const shown = await engine.mask(run.circuit, shares, pads)
      mine = shown
      return group.seats.map((_, p) => p === place ? new Uint8Array(0) : shown)
    },
    async hears(inbox) {
      if (mine === null) throw new Error('SPLIT_ENGINE_GONE: no shares')
      const own = mine, none = group.seats.flatMap((_, p) => p !== place && inbox[p]!.length !== own.length ? [p] : [])
      if (none.length > 0) return { why: 'message', who: none }
      opened = await engine.open(run.circuit, group, group.seats.map((_, p) => p === place ? own : inbox[p]!))
      return opened === null ? { why: 'check', who: [] } : null
    },
    async output() {
      if (opened === null) throw new Error('SPLIT_ENGINE_GONE: no outputs')
      const out = new Uint8Array(8 * opened.length), view = viewOf(out)
      opened.forEach((value, i) => { view.setBigUint64(8 * i, value, true) })
      return concatBytes(OUTPUT, splitContext(run), out)
    },
  }
}

/**
 * The outputs in the order of the circuit, for the asker. `dealing` is the file of the row `shared`, and `output` that of a row `given`, **whichever seat's: they all are what was agreed on.** Null where the output isn't one of this run, which
 * can't be unless more than `c` seats lied.
 */
export async function openGroupOutput(run: SplitRun, dealing: Uint8Array, output: Uint8Array, replySecret: Uint8Array): Promise<readonly bigint[] | null> {
  const plan = planOf(run), { outputs, head, bound } = plan, start = concatBytes(OUTPUT, splitContext(run))
  checkForm(dealing, plan)
  const padKey = await unbox(replySecret, dealing.subarray(head.length, head.length + BOX_BYTES), PADS_INFO, bound)
  if (padKey === null) throw new SplitFormatError('unreadable', 'the pads do not open')
  if (output.length !== start.length + 8 * outputs.length || !equalBytes(output.subarray(0, start.length), start)) return null
  const pad = padsOf(padKey, plan), bits = bitsOf(pad.lanes, plan.pads.bits), view = viewOf(output.subarray(start.length))
  let word = 0, bit = 0
  return outputs.map(({ width, word: whole }, i) => {
    const masked = view.getBigUint64(8 * i, true)
    if (whole) return BigInt.asUintN(width, masked - pad.words[word++]!)
    let turned = masked
    for (let b = 0; b < width; b++) turned ^= BigInt(bits[bit++]!) << BigInt(b)
    return turned
  })
}
