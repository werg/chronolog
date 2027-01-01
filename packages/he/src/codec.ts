/**
 * How the records of docs/HOMOMORPHIC.md §11.1 are written and read: canonical CBOR maps, strictly. A codec holds a value to the same rules
 * both ways, so nothing is written that a reader would refuse.
 */
import { assertCanonicalCbor, bytesToHex, type CborMapKey, type CborValue, compareBytes, type DecodeLimits, encodeCanonicalCbor } from '@chronolog/canonical'

/** Bytes that are not the one spelling of the record, or a value out of range. */
export class HeFormatError extends Error {
  readonly code = 'HE_FORMAT' as const
  constructor(why: string, options?: ErrorOptions) {
    super(`HE_FORMAT: ${why}`, options)
    this.name = 'HeFormatError'
  }
}
const no = (why: string): never => { throw new HeFormatError(why) }

export interface Codec<T> {
  put(value: T): CborValue
  take(value: CborValue): T
}
/** Of a field that a map may lack. */
export interface OptionalCodec<T> extends Codec<T> { readonly optional: true }
export type Of<C> = C extends Codec<infer T> ? T : never

const LIMITS: DecodeLimits = { maxBytes: 2 ** 31, maxDepth: 16, maxArrayItems: 2 ** 25, maxMapItems: 2 ** 16, maxTextBytes: 2 ** 20, maxBlobBytes: 2 ** 31 }

export const encode = <T>(codec: Codec<T>, value: T): Uint8Array => encodeCanonicalCbor(codec.put(value))
export function decodeValue(bytes: Uint8Array): CborValue {
  try { return assertCanonicalCbor(bytes, LIMITS) } catch (cause) { throw new HeFormatError('not canonical CBOR', { cause }) }
}
export const decode = <T>(codec: Codec<T>, bytes: Uint8Array): T => codec.take(decodeValue(bytes))

// Values

/** A codec for which the value is the same on both sides, but for what `to` and `from` do. */
const plain = <T>(good: (value: T) => boolean, to: (value: T) => CborValue, from: (value: CborValue) => T, what: string): Codec<T> => ({
  put: value => good(value) ? to(value) : no(`${what} out of range`),
  take(value) {
    const read = from(value)
    return good(read) ? read : no(`${what} out of range`)
  },
})
const whole = (value: CborValue): bigint => typeof value === 'bigint' ? value : no('not an integer')

export const int = (least: number, most: number): Codec<number> =>
  // Number() of a long integer is above every bound that is used here
  plain(n => Number.isInteger(n) && n >= least && n <= most, n => BigInt(n), v => Number(whole(v)), 'an integer')
export const uint = (most = 2 ** 32 - 1, least = 0): Codec<number> => int(least, most)
export const u64 = (least = 0n, most = (1n << 64n) - 1n): Codec<bigint> => plain(n => typeof n === 'bigint' && n >= least && n <= most, n => n, whole, 'an integer')
/** A byte string of `least` to `most` bytes, and of `least` alone where no `most` is given. */
export const bstr = (least: number, most = least): Codec<Uint8Array> =>
  plain(b => b.length >= least && b.length <= most, b => b, v => v instanceof Uint8Array ? v : no('not a byte string'), 'a byte string')
export const b32 = bstr(32)
export const anyBytes = bstr(0, Infinity)
const textOf = (value: CborValue): string => typeof value === 'string' ? value : no('not a text')
export const text: Codec<string> = plain(s => typeof s === 'string', s => s, textOf, 'a text')
export const oneOf = <const T extends string>(...of: readonly T[]): Codec<T> => plain(s => of.includes(s), s => s, v => textOf(v) as T, 'a name')
/** The name of content, `cas:sha256-<hex>`. */
export const contentName: Codec<string> = plain(s => /^cas:sha256-[0-9a-f]{64}$/u.test(s), s => s, textOf, 'the name of content')
export const nullable = <T>(codec: Codec<T>): Codec<T | null> => ({ put: v => v === null ? null : codec.put(v), take: v => v === null ? null : codec.take(v) })
export const checked = <T>(codec: Codec<T>, good: (value: T) => boolean, what: string): Codec<T> => plain(good, v => codec.put(v), v => codec.take(v), what)
/** The canonical bytes of a record, as a byte string. */
export const inBytes = <T>(codec: Codec<T>): Codec<T> => ({ put: v => encode(codec, v), take: v => decode(codec, anyBytes.take(v)) })

// Lists

const arrayOf = (value: CborValue): readonly CborValue[] => Array.isArray(value) ? value as readonly CborValue[] : no('not a list')
export const list = <T>(codec: Codec<T>, least = 0, most = Infinity): Codec<readonly T[]> => {
  const long = (n: number): boolean => n >= least && n <= most || no('a list of another length')
  return {
    put: of => (long(of.length), of.map(v => codec.put(v))),
    take: value => { const of = arrayOf(value); long(of.length); return of.map(v => codec.take(v)) },
  }
}
export const pair = <A, B>(a: Codec<A>, b: Codec<B>): Codec<readonly [A, B]> => ({
  put: ([x, y]) => [a.put(x), b.put(y)],
  take(value) {
    const of = arrayOf(value)
    return of.length === 2 ? [a.take(of[0]!), b.take(of[1]!)] : no('not a pair')
  },
})
type Ordered = number | bigint | string | Uint8Array
const before = (a: Ordered, b: Ordered): boolean => a instanceof Uint8Array && b instanceof Uint8Array ? compareBytes(a, b) < 0 : a < b
export const ascending = (of: readonly Ordered[]): boolean => of.every((x, i) => i === 0 || before(of[i - 1]!, x))
/** A list that strictly rises by what `by` gives. */
export const rising = <T>(codec: Codec<T>, by: (value: T) => Ordered, least = 1): Codec<readonly T[]> => checked(list(codec, least), of => ascending(of.map(by)), 'the order of a list')

// Maps

type Fields = Readonly<Record<string, Codec<unknown>>>
type Lacks<F extends Fields> = { [K in keyof F]: F[K] extends OptionalCodec<unknown> ? K : never }[keyof F]
export type Told<F extends Fields> = { readonly [K in Exclude<keyof F, Lacks<F>>]: Of<F[K]> } & { readonly [K in Lacks<F>]?: Of<F[K]> | undefined }
const isOptional = (codec: Codec<unknown>): boolean => 'optional' in codec

export const optional = <T>(codec: Codec<T>): OptionalCodec<T> => ({ optional: true, put: v => codec.put(v), take: v => codec.take(v) })

/** A map with just these fields; `v: 1` beside them if `versioned`. */
function fieldsOf<F extends Fields>(fields: F, versioned: boolean): Codec<Told<F>> {
  const names = Object.keys(fields)
  return {
    put(told) {
      const value = told as Readonly<Record<string, unknown>>
      const out = new Map<CborMapKey, CborValue>(versioned ? [['v', 1n]] : [])
      for (const name of names) if (!(isOptional(fields[name]!) && value[name] === undefined)) out.set(name, fields[name]!.put(value[name]))
      return out
    },
    take(value) {
      if (!(value instanceof Map)) return no('not a map')
      const at = value as ReadonlyMap<CborMapKey, CborValue>
      if (versioned && at.get('v') !== 1n) no('another version')
      let count = versioned ? 1 : 0
      const out: Record<string, unknown> = {}
      for (const name of names) {
        const field = at.get(name)
        if (field !== undefined) { out[name] = fields[name]!.take(field); count++ } else if (!isOptional(fields[name]!)) no(`no field ${name}`)
      }
      if (count !== at.size) no('a field that is not known')
      return out as Told<F>
    },
  }
}
const all = (): boolean => true
export const map = <F extends Fields>(fields: F, good: (value: Told<F>) => boolean = all): Codec<Told<F>> => checked(fieldsOf(fields, false), good, 'a value')
/** A record: a map with `v: 1`, which the value in TypeScript does not have. */
export const record = <F extends Fields>(fields: F, good: (value: Told<F>) => boolean = all): Codec<Told<F>> => checked(fieldsOf(fields, true), good, 'a value')

/** A map that is of the first kind if it has `field`, and of the second if not. */
export const either = <A extends object, B extends object>(field: string, a: Codec<A>, b: Codec<B>): Codec<A | B> => ({
  put: value => field in value ? a.put(value as A) : b.put(value as B),
  take: value => value instanceof Map && value.has(field) ? a.take(value) : b.take(value),
})
type Kinds = Readonly<Record<string, Codec<object>>>
/** Maps that are told apart by their field `kind`. Each of `kinds` has that field too. */
export const kinds = <K extends Kinds>(of: K): Codec<Of<K[keyof K]>> => {
  const find = (kind: unknown): Codec<object> => typeof kind === 'string' && Object.hasOwn(of, kind) ? of[kind]! : no('a kind that is not known')
  return {
    put: value => find((value as { readonly kind?: unknown }).kind).put(value),
    take: value => find(value instanceof Map ? (value as ReadonlyMap<CborMapKey, CborValue>).get('kind') : undefined).take(value) as Of<K[keyof K]>,
  }
}

/** For names in stores and messages. */
export const hex = bytesToHex
