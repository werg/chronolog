/**
 * Values as the tree reads them: canonical CBOR, and a number that is no safe whole one as a double (rust/core/tree/src/cbor.rs).
 * An object and a `Map` with the same members are the same value. `undefined` as an object's member is none; in a list or a `Map` it is null.
 */
import { encodeCanonicalCbor } from '@chronolog/canonical'

/** One step of a path: a member of a map (text, bytes or a whole number), or an item of a list (a whole number). */
export type Step = string | number | bigint | Uint8Array
/** A path is a list of steps. Nothing here splits a string, so a step may hold any character. */
export type Path = readonly Step[]
export type Plain = null | boolean | number | bigint | string | Uint8Array

/** The most steps to a value, as in the kernel's encoder. */
const MAX_DEPTH = 256

const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

/** Bytes that grow. Numbers other than in CBOR are little-endian. */
export class Bytes {
  #bytes = new Uint8Array(1024)
  #view = new DataView(this.#bytes.buffer)
  #size = 0

  get size(): number { return this.#size }
  done(): Uint8Array { return this.#bytes.subarray(0, this.#size) }

  #room(size: number): number {
    const at = this.#size
    this.#size += size
    if (this.#size > this.#bytes.length) {
      const more = new Uint8Array(Math.max(this.#size, this.#bytes.length * 2))
      more.set(this.#bytes.subarray(0, at))
      this.#bytes = more
      this.#view = new DataView(more.buffer)
    }
    return at
  }

  // The room comes first in each of these: making it may replace the buffer
  byte(n: number): this { const at = this.#room(1); this.#bytes[at] = n; return this }
  u16(n: number, little = true): this { const at = this.#room(2); this.#view.setUint16(at, n, little); return this }
  u32(n: number, little = true): this { const at = this.#room(4); this.#view.setUint32(at, n, little); return this }
  put(bytes: Uint8Array): this { const at = this.#room(bytes.length); this.#bytes.set(bytes, at); return this }

  /** What `write` writes, after its size (4). */
  sized(write: () => void): this {
    const at = this.#room(4)
    write()
    this.#view.setUint32(at, this.#size - at - 4, true)
    return this
  }

  #head(major: number, n: number): void {
    const m = major << 5
    if (n < 24) this.byte(m | n)
    else if (n < 2 ** 8) this.byte(m | 24).byte(n)
    else if (n < 2 ** 16) this.byte(m | 25).u16(n, false)
    else if (n < 2 ** 32) this.byte(m | 26).u32(n, false)
    else this.byte(m | 27).u32(Math.floor(n / 2 ** 32), false).u32(n % 2 ** 32, false)
  }

  text(text: string): void {
    const { length } = text
    // Short names are the common case, and mostly ASCII
    if (length < 24) {
      const at = this.#room(1 + length)
      let i = 0
      for (; i < length; i++) {
        const c = text.charCodeAt(i)
        if (c > 127) break
        this.#bytes[at + 1 + i] = c
      }
      if (i === length) { this.#bytes[at] = 0x60 | length; return }
      this.#size = at
    }
    const bytes = utf8(text)
    this.#head(3, bytes.length)
    this.put(bytes)
  }

  #double(n: number): void {
    const at = this.byte(0xfb).#room(8)
    this.#view.setFloat64(at, n)
  }

  value(value: unknown, depth = 0): void {
    switch (typeof value) {
      case 'string': return this.text(value)
      case 'number':
        if (Number.isSafeInteger(value)) return value < 0 ? this.#head(1, -1 - value) : this.#head(0, value)
        if (!Number.isFinite(value)) throw new Error('STATE_TREE_VALUE: a number is not finite')
        return this.#double(value)
      case 'boolean': this.byte(value ? 0xf5 : 0xf4); return
      case 'undefined': this.byte(0xf6); return
      case 'bigint': this.put(encodeCanonicalCbor(value)); return
      case 'object': break
      default: throw new Error(`STATE_TREE_VALUE: ${typeof value} is no value`)
    }
    if (value === null) return void this.byte(0xf6)
    if (depth > MAX_DEPTH) throw new Error('STATE_TREE_VALUE: nested too deep')
    if (value instanceof Uint8Array) { this.#head(2, value.length); this.put(value) }
    else if (Array.isArray(value)) {
      this.#head(4, value.length)
      for (let i = 0; i < value.length; i++) this.value(value[i], depth + 1)
    } else if (!hasMembers(value)) throw new Error('STATE_TREE_VALUE: an object that is neither a map nor a list nor a plain value')
    else if (value instanceof Map) this.#map(value as Map<Step, unknown>, depth)
    else this.#object(value as Readonly<Record<string, unknown>>, depth)
  }

  #object(value: Readonly<Record<string, unknown>>, depth: number): void {
    const keys = Object.keys(value).filter(k => value[k] !== undefined)
    // Shorter first, then by bytes. Beyond ASCII the length in bytes is another one, and so may be the order
    if (!keys.every(k => ASCII.test(k))) return this.#map(new Map(keys.map(k => [k, value[k]])), depth)
    keys.sort((a, b) => a.length - b.length || (a < b ? -1 : 1))
    this.#head(5, keys.length)
    for (const key of keys) {
      this.text(key)
      this.value(value[key], depth + 1)
    }
  }

  #map(value: ReadonlyMap<Step, unknown>, depth: number): void {
    const scratch = new Bytes()
    const members = [...value].map(([key, v]) => {
      stepBytes(key)
      const from = scratch.size
      scratch.value(key)
      return [scratch.done().slice(from), v] as const
    }).sort(([a], [b]) => a.length - b.length || compare(a, b))
    this.#head(5, members.length)
    for (const [key, v] of members) {
      this.put(key)
      this.value(v, depth + 1)
    }
  }

  path(path: Path): this {
    this.u32(path.length)
    for (const step of path) {
      const bytes = stepBytes(step)
      this.u32(bytes.length).put(bytes)
    }
    return this
  }
}

/** Whether an object is a map: a `Map`, or an object that is no instance of anything. A `Date`, a `Set` or a class of someone's own is no value. */
export function hasMembers(value: object): boolean {
  const kind: unknown = Object.getPrototypeOf(value)
  return kind === Object.prototype || kind === null || value instanceof Map
}

// eslint-disable-next-line no-control-regex
const ASCII = /^[\u0000-\u007f]*$/u

function compare(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i]! - b[i]!
  return 0
}

/** UTF-8 would write every lone surrogate as the same character, and two keys would share one place. */
function utf8(text: string): Uint8Array {
  if (/\p{Surrogate}/u.test(text)) throw new Error('STATE_TREE_KEY: not well-formed text')
  return encoder.encode(text)
}

/** A step's kind (1 text, 2 bytes, 3 whole number), then UTF-8, the bytes, or eight bytes little-endian. So `1` and `'1'` are two keys. */
function stepBytes(step: Step): Uint8Array {
  const bytes = typeof step === 'string' ? utf8(step) : step instanceof Uint8Array ? step : null
  if (bytes !== null) {
    const out = new Uint8Array(1 + bytes.length)
    out[0] = typeof step === 'string' ? 1 : 2
    out.set(bytes, 1)
    return out
  }
  if (typeof step === 'bigint' ? BigInt.asIntN(64, step) !== step : !Number.isSafeInteger(step)) throw new Error('STATE_TREE_KEY: a step of a path is text, bytes or a whole number')
  const out = new Uint8Array(9)
  out[0] = 3
  new DataView(out.buffer).setBigInt64(1, BigInt(step as number | bigint), true)
  return out
}

export function encodeValue(value: unknown): Uint8Array {
  const out = new Bytes()
  out.value(value)
  return out.done()
}

/** How many places a value takes, itself and all that is in it, and how many bytes. */
export function placesIn(value: unknown): { readonly places: number; readonly bytes: number } {
  const bytes = encodeValue(value).length
  const count = (v: unknown): number => {
    if (typeof v !== 'object' || v === null || v instanceof Uint8Array) return 1
    const inside: readonly unknown[] = Array.isArray(v) ? v : v instanceof Map ? [...(v as Map<Step, unknown>).values()] : Object.values(v)
    return inside.reduce<number>((n, one) => n + count(one), 1)
  }
  return { places: count(value), bytes }
}

/** A plain value from the bytes that the tree has checked. */
export function decodePlain(bytes: Uint8Array): Plain {
  const major = bytes[0]! >> 5
  const short = bytes[0]! & 31
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length)
  if (bytes[0] === 0xfb) return view.getFloat64(1)
  const size = short < 24 ? 0 : 1 << (short - 24)
  if (major === 2) return bytes.slice(1 + size)
  if (major === 3) return decoder.decode(bytes.subarray(1 + size))
  if (major === 7) return short === 22 ? null : short === 21
  // A whole number of more than 64 bits is a byte string behind a tag, with a size of one or three bytes
  const digits = major === 6 ? bytes.subarray(bytes[1]! < 0x58 ? 2 : bytes[1] === 0x58 ? 3 : 4) : bytes.subarray(1, 1 + size)
  const negative = major === 6 ? short === 3 : major === 1
  if (size < 8 && major !== 6) {
    let n = size === 0 ? short : 0
    for (const d of digits) n = n * 256 + d
    return negative ? -1 - n : n
  }
  const big = digits.reduce((n, d) => n << 8n | BigInt(d), 0n)
  const n = negative ? -1n - big : big
  return Number.isSafeInteger(Number(n)) ? Number(n) : n
}

/** A whole value from the bytes that the tree gives. A map with text keys only is an object, any other a `Map`. */
export function decodeValue(bytes: Uint8Array): unknown {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length)
  let at = 0
  /** The size or number of the head at `at`, which it passes; not for doubles and numbers of 64 bits. */
  const size = (): number => {
    const short = bytes[at++]! & 31
    if (short < 24) return short
    const from = at, long = 1 << (short - 24)
    at += long
    return long === 1 ? bytes[from]! : long === 2 ? view.getUint16(from) : long === 4 ? view.getUint32(from) : Number(view.getBigUint64(from))
  }
  /** Where the plain item at `from` ends. */
  const end = (from: number): number => {
    const major = bytes[from]! >> 5, short = bytes[from]! & 31
    if (major === 6) return end(from + 1)
    at = from
    const n = size()
    return major === 2 || major === 3 ? at + n : major === 7 && short < 24 ? from + 1 : at
  }
  const next = (): unknown => {
    const from = at, major = bytes[at]! >> 5
    if (major === 4) {
      const items: unknown[] = []
      for (let n = size(); n > 0; n--) items.push(next())
      return items
    }
    if (major === 5) {
      const n = size(), members: [Step, unknown][] = []
      let texts = true
      for (let i = 0; i < n; i++) {
        const key = next() as Step
        texts &&= typeof key === 'string'
        members.push([key, next()])
      }
      if (!texts) return new Map(members)
      // A program sees this order: the one of canonical JSON, as on a device that has folded the state itself
      const named = members as [string, unknown][]
      if (named.some(([key], i) => i > 0 && key < named[i - 1]![0])) named.sort(([a], [b]) => a < b ? -1 : 1)
      const object: Record<string, unknown> = {}
      for (const [key, value] of named) {
        // By assignment that would run a setter
        if (key === '__proto__') Object.defineProperty(object, key, { value, enumerable: true, writable: true, configurable: true })
        else object[key] = value
      }
      return object
    }
    const to = end(from)
    at = to
    return decodePlain(bytes.subarray(from, to))
  }
  return next()
}
