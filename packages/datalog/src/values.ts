import {
  DEFAULT_DECODE_LIMITS,
  bytesToHex,
  compareBytes,
  concatBytes,
  decodeCanonicalCbor,
  encodeCanonicalCbor,
  equalBytes,
  hexToBytes,
  sha256Sync,
  utf8,
  setOwn,
} from '@chronolog/canonical'
import type { CborMapKey, CborValue, DecodeLimits } from '@chronolog/canonical'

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

export function normalizeFloat(value: number): number {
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

export function compareUtf8Strings(left: string, right: string): -1 | 0 | 1 {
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

export function getRecordField(value: DatalogValue, fieldName: string): DatalogValue | undefined {
  if (value.kind !== 'record') return undefined
  return value.fields.get(fieldName)
}

export function isDatalogValue(value: unknown): value is DatalogValue {
  if (typeof value !== 'object' || value === null || !('kind' in value)) return false
  const k = (value as { readonly kind: unknown }).kind
  return (
    k === 'null' ||
    k === 'bool' ||
    k === 'int' ||
    k === 'float' ||
    k === 'string' ||
    k === 'bytes' ||
    k === 'record'
  )
}

export function fromJs(value: unknown): DatalogValue {
  if (isDatalogValue(value)) return value
  if (value === null || value === undefined) return vNull()
  if (typeof value === 'boolean') return vBool(value)
  if (typeof value === 'bigint') return vInt(value)
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && !Object.is(value, -0) ? vInt(value) : vFloat(value)
  }
  if (typeof value === 'string') return vString(value)
  if (value instanceof Uint8Array) return vBytes(value)
  if (value instanceof Map) {
    const out = new Map<string, DatalogValue>()
    for (const [k, v] of value.entries()) {
      if (typeof k !== 'string') {
        throw new DatalogValueError('INVALID_RECORD_KEY', 'Record keys must be strings')
      }
      out.set(k, fromJs(v))
    }
    return vRecord(out)
  }
  if (typeof value === 'object' && !Array.isArray(value)) {
    const out = new Map<string, DatalogValue>()
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v !== undefined) out.set(k, fromJs(v))
    }
    return vRecord(out)
  }
  throw new DatalogValueError('UNSUPPORTED_JS_VALUE', `Cannot convert JS value of type ${typeof value}`)
}

export function toJs(value: DatalogValue): unknown {
  switch (value.kind) {
    case 'null':
      return null
    case 'bool':
      return value.value
    case 'int':
      return value.value
    case 'float':
      return value.value
    case 'string':
      return value.value
    case 'bytes':
      return value.value.slice()
    case 'record': {
      const obj: Record<string, unknown> = {}
      for (const [k, v] of value.fields.entries()) {
        setOwn(obj, k, toJs(v))
      }
      return obj
    }
  }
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

export function tuplesEqual(left: DatalogTuple, right: DatalogTuple): boolean {
  if (left.length !== right.length) return false
  for (let i = 0; i < left.length; i += 1) {
    if (!valuesEqual(left[i]!, right[i]!)) return false
  }
  return true
}

function encodeCanonicalFloatBytes(value: number): Uint8Array {
  const normalized = normalizeFloat(value)
  if (Number.isNaN(normalized)) return CANONICAL_NAN_BYTES.slice()
  const out = new Uint8Array(8)
  new DataView(out.buffer).setFloat64(0, normalized, false)
  return out
}

function decodeCanonicalFloatBytes(bytes: Uint8Array): number {
  if (bytes.length !== 8) {
    throw new DatalogValueError('INVALID_FLOAT_BYTES', `Expected 8 float bytes, got ${bytes.length}`)
  }
  const value = new DataView(bytes.buffer, bytes.byteOffset, 8).getFloat64(0, false)
  if (Number.isNaN(value)) {
    if (!equalBytes(bytes, CANONICAL_NAN_BYTES)) {
      throw new DatalogValueError('NON_CANONICAL_NAN', 'Non-canonical NaN bit pattern')
    }
    return Number.NaN
  }
  if (Object.is(value, -0)) {
    throw new DatalogValueError('NON_CANONICAL_FLOAT', 'Negative zero must be normalized to +0.0')
  }
  return value
}

export function valueToCbor(value: DatalogValue): CborValue {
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

export function cborToValue(cbor: CborValue): DatalogValue {
  if (!Array.isArray(cbor) || cbor.length < 1 || typeof cbor[0] !== 'bigint') {
    throw new DatalogValueError('INVALID_CBOR_VALUE', 'Expected tagged DatalogValue CBOR array')
  }
  const tag = cbor[0]
  switch (tag) {
    case TAG_NULL:
      if (cbor.length !== 1) throw new DatalogValueError('INVALID_CBOR_VALUE', 'Null tag expects 0 payloads')
      return vNull()
    case TAG_BOOL:
      if (cbor.length !== 2 || typeof cbor[1] !== 'boolean') {
        throw new DatalogValueError('INVALID_CBOR_VALUE', 'Bool tag expects boolean payload')
      }
      return vBool(cbor[1])
    case TAG_INT:
      if (cbor.length !== 2 || typeof cbor[1] !== 'bigint') {
        throw new DatalogValueError('INVALID_CBOR_VALUE', 'Int tag expects bigint payload')
      }
      return vInt(cbor[1])
    case TAG_FLOAT:
      if (cbor.length !== 2 || !(cbor[1] instanceof Uint8Array)) {
        throw new DatalogValueError('INVALID_CBOR_VALUE', 'Float tag expects 8-byte IEEE-754 payload')
      }
      return vFloat(decodeCanonicalFloatBytes(cbor[1]))
    case TAG_STRING:
      if (cbor.length !== 2 || typeof cbor[1] !== 'string') {
        throw new DatalogValueError('INVALID_CBOR_VALUE', 'String tag expects string payload')
      }
      return vString(cbor[1])
    case TAG_BYTES:
      if (cbor.length !== 2 || !(cbor[1] instanceof Uint8Array)) {
        throw new DatalogValueError('INVALID_CBOR_VALUE', 'Bytes tag expects Uint8Array payload')
      }
      return vBytes(cbor[1])
    case TAG_RECORD: {
      if (cbor.length !== 2 || !(cbor[1] instanceof Map)) {
        throw new DatalogValueError('INVALID_CBOR_VALUE', 'Record tag expects CBOR map payload')
      }
      const fields = new Map<string, DatalogValue>()
      const cborMap = cbor[1] as ReadonlyMap<CborMapKey, CborValue>
      for (const [k, v] of cborMap.entries()) {
        if (typeof k !== 'string') {
          throw new DatalogValueError('INVALID_CBOR_VALUE', 'Record map keys must be strings')
        }
        fields.set(k, cborToValue(v))
      }
      return vRecord(fields)
    }
    default:
      throw new DatalogValueError('INVALID_CBOR_VALUE', `Unknown DatalogValue CBOR tag ${String(tag)}`)
  }
}

function writeCborUintSmall(out: Uint8Array, off: number, majorType: number, n: number): number {
  const prefix = majorType << 5
  if (n < 24) {
    out[off] = prefix | n
    return off + 1
  }
  if (n <= 0xff) {
    out[off] = prefix | 24
    out[off + 1] = n
    return off + 2
  }
  if (n <= 0xffff) {
    out[off] = prefix | 25
    out[off + 1] = (n >>> 8) & 0xff
    out[off + 2] = n & 0xff
    return off + 3
  }
  out[off] = prefix | 26
  out[off + 1] = (n >>> 24) & 0xff
  out[off + 2] = (n >>> 16) & 0xff
  out[off + 3] = (n >>> 8) & 0xff
  out[off + 4] = n & 0xff
  return off + 5
}

const FAST_TUPLE_SCRATCH = new Uint8Array(4096)

/**
 * Fast-path canonical CBOR encoder for common primitive DatalogValues (ASCII strings,
 * safe non-negative ints, bool, null) directly into `buf` at `off`. Returns new offset,
 * or -1 to fall back to `encodeCanonicalCbor`.
 */
function tryEncodeValueInto(value: DatalogValue, buf: Uint8Array, off: number): number {
  switch (value.kind) {
    case 'string': {
      const s = value.value
      const len = s.length
      if (off + 7 + len > buf.length) return -1
      // Fast ASCII scan + write
      const headStart = off
      buf[off++] = 0x82 // array(2)
      buf[off++] = 0x04 // TAG_STRING = 4
      off = writeCborUintSmall(buf, off, 3, len)
      for (let i = 0; i < len; i += 1) {
        const c = s.charCodeAt(i)
        if (c >= 0x80) return -1
        buf[off++] = c
      }
      void headStart
      return off
    }
    case 'int': {
      const v = value.value
      if (v < 0n || v > 0xffff_ffff_ffff_ffffn) return -1
      if (off + 11 > buf.length) return -1
      buf[off++] = 0x82 // array(2)
      buf[off++] = 0x02 // TAG_INT = 2
      if (v <= 0xffff_ffffn) return writeCborUintSmall(buf, off, 0, Number(v))
      // Times in milliseconds, and "no end" (2^53 - 1)
      buf[off++] = 0x1b
      new DataView(buf.buffer, off, 8).setBigUint64(0, v, false)
      return off + 8
    }
    case 'bool': {
      if (off + 3 > buf.length) return -1
      buf[off++] = 0x82
      buf[off++] = 0x01 // TAG_BOOL = 1
      buf[off++] = value.value ? 0xf5 : 0xf4
      return off
    }
    case 'null': {
      if (off + 2 > buf.length) return -1
      buf[off++] = 0x81
      buf[off++] = 0x00 // TAG_NULL = 0
      return off
    }
    default:
      return -1
  }
}

export function encodeValue(value: DatalogValue): Uint8Array {
  const end = tryEncodeValueInto(value, FAST_TUPLE_SCRATCH, 0)
  if (end >= 0) return FAST_TUPLE_SCRATCH.slice(0, end)
  return encodeCanonicalCbor(valueToCbor(value))
}

export function decodeValue(
  bytes: Uint8Array,
  limits: DecodeLimits = DEFAULT_DECODE_LIMITS,
): DatalogValue {
  return cborToValue(decodeCanonicalCbor(bytes, limits))
}

export function encodeTuple(tuple: DatalogTuple): Uint8Array {
  if (tuple.length <= 23) {
    let off = 0
    FAST_TUPLE_SCRATCH[off++] = 0x80 | tuple.length
    let ok = true
    for (let i = 0; i < tuple.length; i += 1) {
      off = tryEncodeValueInto(tuple[i]!, FAST_TUPLE_SCRATCH, off)
      if (off < 0) {
        ok = false
        break
      }
    }
    if (ok) return FAST_TUPLE_SCRATCH.slice(0, off)
  }
  return encodeCanonicalCbor(tuple.map(valueToCbor))
}

export function decodeTuple(
  bytes: Uint8Array,
  limits: DecodeLimits = DEFAULT_DECODE_LIMITS,
): DatalogTuple {
  const decoded = decodeCanonicalCbor(bytes, limits)
  if (!Array.isArray(decoded)) {
    throw new DatalogValueError('INVALID_CBOR_TUPLE', 'Expected CBOR array for tuple')
  }
  return decoded.map(cborToValue)
}

export function tupleKeyHex(tuple: DatalogTuple): string {
  if (tuple.length <= 23) {
    let off = 0
    FAST_TUPLE_SCRATCH[off++] = 0x80 | tuple.length
    let ok = true
    for (let i = 0; i < tuple.length; i += 1) {
      off = tryEncodeValueInto(tuple[i]!, FAST_TUPLE_SCRATCH, off)
      if (off < 0) {
        ok = false
        break
      }
    }
    if (ok) return bytesToHex(FAST_TUPLE_SCRATCH.subarray(0, off))
  }
  return bytesToHex(encodeTuple(tuple))
}

/**
 * Computes `H(domain_sep || encodeTuple(keyValues))` for hash-keyed prolly-tree
 * proof obligations.
 */
export function computeHashKey(domainSep: string, keyValues: DatalogTuple): Uint8Array {
  const sepBytes = utf8(domainSep)
  const prefix = new Uint8Array(4 + sepBytes.length + 1)
  new DataView(prefix.buffer).setUint32(0, sepBytes.length, false)
  prefix.set(sepBytes, 4)
  prefix[4 + sepBytes.length] = 0
  return sha256Sync(concatBytes(prefix, encodeTuple(keyValues)))
}

export function computeHashKeyHex(domainSep: string, keyValues: DatalogTuple): string {
  return bytesToHex(computeHashKey(domainSep, keyValues))
}

/** Mathematical floor division for tumbling window buckets: `floor(time / windowMs)`. */
export function computeBucket(time: bigint, windowMs: bigint): bigint {
  if (windowMs <= 0n) {
    throw new DatalogValueError('INVALID_WINDOW', `Window duration must be positive, got ${String(windowMs)}`)
  }
  const q = time / windowMs
  const r = time % windowMs
  return r < 0n ? q - 1n : q
}

export function formatValue(value: DatalogValue): string {
  switch (value.kind) {
    case 'null':
      return 'null'
    case 'bool':
      return value.value ? 'true' : 'false'
    case 'int':
      return value.value.toString()
    case 'float':
      return Number.isNaN(value.value) ? 'NaN' : String(value.value)
    case 'string':
      return JSON.stringify(value.value)
    case 'bytes':
      return `hex:${bytesToHex(value.value)}`
    case 'record': {
      const parts: string[] = []
      for (const [k, v] of value.fields.entries()) {
        parts.push(`${k}: ${formatValue(v)}`)
      }
      return `{ ${parts.join(', ')} }`
    }
  }
}
