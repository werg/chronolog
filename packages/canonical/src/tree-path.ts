/** The steps of a path into a state, and where a map keeps the entry of one (docs/STATE_TREE.md §1). */
import { blake3Key, blake3Keyed, blake3Sync } from './blake3.js'
import { utf8 } from './bytes.js'

/** One step of a path: a member of a map (text, bytes or a whole number), or an item of a list (a whole number). */
export type Step = string | number | bigint | Uint8Array
/** A path is a list of steps. Nothing here splits a string, so a step may hold any character. */
export type Path = readonly Step[]

/** UTF-8 would write every lone surrogate as the same character, and two keys would share one place. */
export function keyText(text: string): Uint8Array {
  if (/\p{Surrogate}/u.test(text)) throw new Error('STATE_TREE_KEY: not well-formed text')
  return utf8(text)
}

/** Whether `v` can be a step: well-formed text, bytes or a whole number of 64 bits, signed. */
export const isStep = (v: unknown): v is Step =>
  typeof v === 'string' ? !/\p{Surrogate}/u.test(v) : v instanceof Uint8Array || (typeof v === 'bigint' ? BigInt.asIntN(64, v) === v : Number.isSafeInteger(v))

/** A step's kind (1 text, 2 bytes, 3 whole number), then UTF-8, the bytes, or eight bytes little-endian. So `1` and `'1'` are two keys. */
export function stepBytes(step: Step): Uint8Array {
  const bytes = typeof step === 'string' ? keyText(step) : step instanceof Uint8Array ? step : null
  if (bytes !== null) {
    const out = new Uint8Array(1 + bytes.length)
    out[0] = typeof step === 'string' ? 1 : 2
    out.set(bytes, 1)
    return out
  }
  if (!isStep(step)) throw new Error('STATE_TREE_KEY: a step of a path is text, bytes or a whole number')
  const out = new Uint8Array(9)
  out[0] = 3
  new DataView(out.buffer).setBigInt64(1, BigInt(step as number | bigint), true)
  return out
}

const KEY = /* @__PURE__ */ blake3Key(/* @__PURE__ */ blake3Sync(/* @__PURE__ */ utf8('chronolog/state-tree/v1/key')))
/** Where a map keeps the entry of `step`, in public and private states alike. */
export const placeOf = (step: Step): Uint8Array => blake3Keyed(KEY, stepBytes(step))
