/** The steps of a path into a state, and where a map keeps the entry of one (docs/STATE_TREE.md §1). */
import { blake3Key, blake3Keyed, blake3Sync } from './blake3.js'
import { utf8 } from './bytes.js'

/** A member of a map (text, bytes or a whole number), or an item of a list (a whole number). */
export type PlainStep = string | number | bigint | Uint8Array
/** The key of an amount (`AMOUNT`), or of a map of amounts (`AMOUNTS`). `amount` makes a path of them. */
export type AmountStep = readonly [kind: 4 | 5, key: PlainStep]
/** One step of a path. */
export type Step = PlainStep | AmountStep
/** A path is a list of steps. Nothing here splits a string, so a step may hold any character. */
export type Path = readonly Step[]

/** Under such a key stands a whole number that isn't below zero, and never anything else: who adds to it needn't look what is there. */
export const AMOUNT = 4
/** Under such a key stands a map with nothing in it but amounts and more such maps. So the names alone say of every place whether there are amounts below it. */
export const AMOUNTS = 5
/** Where an amount stands: in the table `table`, under `keys`, one at least. `['t0', ...amount('balances', 'gold')]` leads there from the root of a domain. */
export const amount = (table: string, ...keys: readonly [PlainStep, ...PlainStep[]]): Path => [table, ...keys].map((key, i): AmountStep => [i === keys.length ? AMOUNT : AMOUNTS, key])
/** A table of amounts, or with `keys` a table within it. */
export const amounts = (table: string, ...keys: readonly PlainStep[]): Path => [table, ...keys].map((key): AmountStep => [AMOUNTS, key])

/** UTF-8 would write every lone surrogate as the same character, and two keys would share one place. */
export function keyText(text: string): Uint8Array {
  if (/\p{Surrogate}/u.test(text)) throw new Error('STATE_TREE_KEY: not well-formed text')
  return utf8(text)
}

/** Whether `v` can be a step: well-formed text, bytes or a whole number of 64 bits, signed, or the key of an amount or of a map of them. */
export const isStep = (v: unknown): v is Step => isPlainStep(v) || Array.isArray(v) && v.length === 2 && (v[0] === AMOUNT || v[0] === AMOUNTS) && isPlainStep(v[1])
const kindOf = (step: Step): number => Array.isArray(step) ? step[0] as number : 0
/** Whether these are the steps of a path. An amount is its last step, and from the first map of amounts on there are no others on the way. */
export const areSteps = (v: readonly unknown[]): v is Path => v.every(isStep) && v.every((step, i) => {
  const kind = kindOf(step), before = i === 0 ? 0 : kindOf(v[i - 1] as Step)
  return before === AMOUNTS ? kind >= AMOUNT : before !== AMOUNT && kind !== AMOUNT
})
/** Whether `v` can be a key within a value. */
export const isPlainStep = (v: unknown): v is PlainStep =>
  typeof v === 'string' ? !/\p{Surrogate}/u.test(v) : v instanceof Uint8Array || (typeof v === 'bigint' ? BigInt.asIntN(64, v) === v : Number.isSafeInteger(v))

/** A step's kind (1 text, 2 bytes, 3 whole number), then UTF-8, the bytes, or eight bytes little-endian. So `1` and `'1'` are two keys. That of an amount has its own kind before that. */
export function stepBytes(step: Step): Uint8Array {
  if (typeof step === 'object' && !(step instanceof Uint8Array)) {
    if (!isStep(step)) throw new Error('STATE_TREE_KEY: an amount has a kind and a key')
    const inner = stepBytes(step[1]), out = new Uint8Array(1 + inner.length)
    out[0] = step[0]
    out.set(inner, 1)
    return out
  }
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
