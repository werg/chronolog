import { bytesToHex, compareBytes, encodeCanonicalCbor, equalBytes, hexToBytes, utf8 } from '@chronolog/canonical'
import type { CborMapKey, CborValue } from '@chronolog/canonical'

export type DatalogValueKind = 'null' | 'bool' | 'int' | 'float' | 'string' | 'bytes' | 'record'

export interface NullValue {
  readonly kind: 'null'
}

export interface BoolValue {
  readonly kind: 'bool'
  readonly value: boolean
}

export interface IntValue {
  readonly kind: 'int'
  readonly value: bigint
}

export interface FloatValue {
  readonly kind: 'float'
  readonly value: number
}

export interface StringValue {
  readonly kind: 'string'
  readonly value: string
}

export interface BytesValue {
  readonly kind: 'bytes'
  readonly value: Uint8Array
}

export interface RecordValue {
  readonly kind: 'record'
  readonly fields: ReadonlyMap<string, DatalogValue>
}

export type DatalogValue =
  | NullValue
  | BoolValue
  | IntValue
  | FloatValue
  | StringValue
  | BytesValue
  | RecordValue

export type DatalogTuple = readonly DatalogValue[]

const KIND_ORDER: Readonly<Record<DatalogValueKind, number>> = Object.freeze({
  null: 0,
  bool: 1,
  int: 2,
  float: 3,
  string: 4,
  bytes: 5,
  record: 6,
})

const TAG_NULL = 0n
const TAG_BOOL = 1n
const TAG_INT = 2n
const TAG_FLOAT = 3n
const TAG_STRING = 4n
const TAG_BYTES = 5n
const TAG_RECORD = 6n

const CANONICAL_NAN_BYTES = new Uint8Array([0x7f, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
const NULL_SINGLETON: NullValue = Object.freeze({ kind: 'null' })
const TRUE_SINGLETON: BoolValue = Object.freeze({ kind: 'bool', value: true })
const FALSE_SINGLETON: BoolValue = Object.freeze({ kind: 'bool', value: false })

export class DatalogValueError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message)
    this.name = 'DatalogValueError'
  }
}

export function vNull(): NullValue {
  return NULL_SINGLETON
}

export function vBool(value: boolean): BoolValue {
  return value ? TRUE_SINGLETON : FALSE_SINGLETON
}

export function vInt(value: bigint | number): IntValue {
  if (typeof value === 'bigint') return { kind: 'int', value }
  if (!Number.isSafeInteger(value)) {
    throw new DatalogValueError('INVALID_INT', `Integer value is not a safe integer: ${String(value)}`)
  }
  return { kind: 'int', value: BigInt(value) }
}

function normalizeFloat(value: number): number {
  if (Number.isNaN(value)) return Number.NaN
  if (Object.is(value, -0)) return 0
  return value
}

export function vFloat(value: number): FloatValue {
  return { kind: 'float', value: normalizeFloat(value) }
}

export function vString(value: string): StringValue {
  // Fast zero-allocation canonical UTF-8 check: unpaired surrogates can only appear in 0xD800..0xDFFF.
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i)
    if (code >= 0xd800 && code <= 0xdfff) {
      utf8(value)
      break
    }
  }
  return { kind: 'string', value }
}

export function vBytes(value: Uint8Array | string): BytesValue {
  const bytes = typeof value === 'string' ? hexToBytes(value) : value.slice()
  return { kind: 'bytes', value: bytes }
}

function compareUtf8Strings(left: string, right: string): -1 | 0 | 1 {
  if (left === right) return 0
  const leftLen = left.length
  const rightLen = right.length
  const minLen = Math.min(leftLen, rightLen)
  let ascii = true
  for (let i = 0; i < minLen; i += 1) {
    const lc = left.charCodeAt(i)
    const rc = right.charCodeAt(i)
    if ((lc | rc) >= 0x80) {
      ascii = false
      break
    }
    if (lc !== rc) return lc < rc ? -1 : 1
  }
  if (ascii) {
    // Check if the remaining suffix is also ASCII when prefix matches.
    let restAscii = true
    const longer = leftLen > rightLen ? left : right
    for (let i = minLen; i < longer.length; i += 1) {
      if (longer.charCodeAt(i) >= 0x80) {
        restAscii = false
        break
      }
    }
    if (restAscii) return leftLen < rightLen ? -1 : 1
  }
  const cmp = compareBytes(utf8(left), utf8(right))
  return cmp < 0 ? -1 : cmp > 0 ? 1 : 0
}

export function vRecord(
  input: Readonly<Record<string, DatalogValue>> | ReadonlyMap<string, DatalogValue>,
): RecordValue {
  const pairs: [string, DatalogValue][] =
    input instanceof Map
      ? Array.from((input as ReadonlyMap<string, DatalogValue>).entries())
      : Object.entries(input as Readonly<Record<string, DatalogValue>>)
  pairs.sort((a, b) => compareUtf8Strings(a[0], b[0]))
  const map = new Map<string, DatalogValue>()
  for (const [key, val] of pairs) {
    utf8(key)
    map.set(key, val)
  }
  return { kind: 'record', fields: map }
}

export function compareValues(left: DatalogValue, right: DatalogValue): -1 | 0 | 1 {
  const lk = KIND_ORDER[left.kind]
  const rk = KIND_ORDER[right.kind]
  if (lk !== rk) return lk < rk ? -1 : 1

  switch (left.kind) {
    case 'null':
      return 0
    case 'bool': {
      const rv = (right as BoolValue).value
      return left.value === rv ? 0 : left.value ? 1 : -1
    }
    case 'int': {
      const rv = (right as IntValue).value
      return left.value < rv ? -1 : left.value > rv ? 1 : 0
    }
    case 'float': {
      const lv = normalizeFloat(left.value)
      const rv = normalizeFloat((right as FloatValue).value)
      const lNan = Number.isNaN(lv)
      const rNan = Number.isNaN(rv)
      if (lNan && rNan) return 0
      if (lNan) return 1
      if (rNan) return -1
      return lv < rv ? -1 : lv > rv ? 1 : 0
    }
    case 'string':
      return compareUtf8Strings(left.value, (right as StringValue).value)
    case 'bytes': {
      const cmp = compareBytes(left.value, (right as BytesValue).value)
      return cmp < 0 ? -1 : cmp > 0 ? 1 : 0
    }
    case 'record': {
      const rightMap = (right as RecordValue).fields
      const leftEntries = Array.from(left.fields.entries()).sort((a, b) => compareUtf8Strings(a[0], b[0]))
      const rightEntries = Array.from(rightMap.entries()).sort((a, b) => compareUtf8Strings(a[0], b[0]))
      const len = Math.min(leftEntries.length, rightEntries.length)
      for (let i = 0; i < len; i += 1) {
        const le = leftEntries[i]!
        const re = rightEntries[i]!
        const kc = compareUtf8Strings(le[0], re[0])
        if (kc !== 0) return kc
        const vc = compareValues(le[1], re[1])
        if (vc !== 0) return vc
      }
      return leftEntries.length === rightEntries.length
        ? 0
        : leftEntries.length < rightEntries.length
          ? -1
          : 1
    }
  }
}

export function valuesEqual(left: DatalogValue, right: DatalogValue): boolean {
  if (left.kind !== right.kind) return false
  switch (left.kind) {
    case 'null':
      return true
    case 'bool':
      return left.value === (right as BoolValue).value
    case 'int':
      return left.value === (right as IntValue).value
    case 'float': {
      const lv = normalizeFloat(left.value)
      const rv = normalizeFloat((right as FloatValue).value)
      return Number.isNaN(lv) ? Number.isNaN(rv) : lv === rv
    }
    case 'string':
      return left.value === (right as StringValue).value
    case 'bytes':
      return equalBytes(left.value, (right as BytesValue).value)
    case 'record':
      return compareValues(left, right) === 0
  }
}

/**
 * Typed comparison for relational operators `<`, `<=`, `>`, `>=`.
 * Returns `null` when types do not match or are unordered (`null`, `bool`, `record`, or `NaN`).
 */
export function compareOrderedValues(left: DatalogValue, right: DatalogValue): -1 | 0 | 1 | null {
  if (left.kind !== right.kind) return null
  switch (left.kind) {
    case 'int': {
      const rv = (right as IntValue).value
      return left.value < rv ? -1 : left.value > rv ? 1 : 0
    }
    case 'float': {
      const lv = normalizeFloat(left.value)
      const rv = normalizeFloat((right as FloatValue).value)
      if (Number.isNaN(lv) || Number.isNaN(rv)) return null
      return lv < rv ? -1 : lv > rv ? 1 : 0
    }
    case 'string':
      return compareUtf8Strings(left.value, (right as StringValue).value)
    case 'bytes': {
      const cmp = compareBytes(left.value, (right as BytesValue).value)
      return cmp < 0 ? -1 : cmp > 0 ? 1 : 0
    }
    default:
      return null
  }
}

export function compareTuples(left: DatalogTuple, right: DatalogTuple): -1 | 0 | 1 {
  const len = Math.min(left.length, right.length)
  for (let i = 0; i < len; i += 1) {
    const cmp = compareValues(left[i]!, right[i]!)
    if (cmp !== 0) return cmp
  }
  return left.length === right.length ? 0 : left.length < right.length ? -1 : 1
}

function encodeCanonicalFloatBytes(value: number): Uint8Array {
  const normalized = normalizeFloat(value)
  if (Number.isNaN(normalized)) return CANONICAL_NAN_BYTES.slice()
  const out = new Uint8Array(8)
  new DataView(out.buffer).setFloat64(0, normalized, false)
  return out
}

function valueToCbor(value: DatalogValue): CborValue {
  switch (value.kind) {
    case 'null':
      return [TAG_NULL]
    case 'bool':
      return [TAG_BOOL, value.value]
    case 'int':
      return [TAG_INT, value.value]
    case 'float':
      return [TAG_FLOAT, encodeCanonicalFloatBytes(value.value)]
    case 'string':
      return [TAG_STRING, value.value]
    case 'bytes':
      return [TAG_BYTES, value.value]
    case 'record': {
      const map = new Map<CborMapKey, CborValue>()
      for (const [k, v] of value.fields.entries()) {
        map.set(k, valueToCbor(v))
      }
      return [TAG_RECORD, map]
    }
  }
}

/** The canonical bytes of a value: what the `hash` of a rule is made of. */
export const encodeValue = (value: DatalogValue): Uint8Array => encodeCanonicalCbor(valueToCbor(value))

/** The canonical bytes of a tuple. `rank` settles a tie by them. */
export const encodeTuple = (tuple: DatalogTuple): Uint8Array => encodeCanonicalCbor(tuple.map(valueToCbor))

function valueKey(value: DatalogValue): string {
  switch (value.kind) {
    case 'string': return `s${value.value.length}:${value.value}`
    case 'int': return `i${value.value},`
    case 'bool': return value.value ? 't' : 'u'
    case 'null': return 'n'
    case 'float': return `f${normalizeFloat(value.value)},`
    case 'bytes': return `b${bytesToHex(value.value)},`
    case 'record': return `{${[...value.fields].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([k, v]) => `${k.length}:${k}${valueKey(v)}`).join('')}}`
  }
}

/** A text that two tuples share exactly when they are equal. It stays on this device and says nothing about their order. */
export function tupleKey(tuple: DatalogTuple): string {
  let key = ''
  for (const value of tuple) key += valueKey(value)
  return key
}

/** What a `Map` finds a value by: the same for two values exactly when they are equal. A text is itself, so looking one up makes nothing new. */
export function mapKey(value: DatalogValue): string | number | bigint | boolean | null {
  switch (value.kind) {
    case 'string': return value.value.startsWith('\0') ? `\0${value.value}` : value.value
    case 'null': return null
    case 'int':
    case 'bool':
    case 'float': return value.value
    // No text gives a key with one zero in front
    case 'bytes':
    case 'record': return `\0${valueKey(value)}`
  }
}

/** Which stretch of `windowMs` a time is in, counted from 0: rounded down, also before 0. */
export function computeBucket(time: bigint, windowMs: bigint): bigint {
  const q = time / windowMs
  return time % windowMs < 0n ? q - 1n : q
}
