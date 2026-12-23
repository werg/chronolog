import { CanonicalError } from './errors.js'

const textEncoder = new TextEncoder()
/** `ignoreBOM`: U+FEFF at the start is a character like any other, not dropped. */
const fatalTextDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })

/** The UTF-8 of `value`, which `decodeUtf8` reads back exactly; text with an unpaired surrogate has none (`INVALID_UTF8`). */
export function utf8(value: string): Uint8Array {
  // ASCII (keys, hex, base64url: nearly every canonical string) is its own UTF-8 and has no surrogates.
  if (value.length <= 256) {
    const out = new Uint8Array(value.length)
    let i = 0
    for (; i < value.length; i++) {
      const c = value.charCodeAt(i)
      if (c >= 0x80) break
      out[i] = c
    }
    if (i === value.length) return out
  }
  const encoded = textEncoder.encode(value)
  if (decodeUtf8(encoded) !== value) throw new CanonicalError('INVALID_UTF8', 'Text contains an unpaired UTF-16 surrogate')
  return encoded
}

export function decodeUtf8(value: Uint8Array): string {
  // The names in a message are short and ASCII, and a call of the decoder costs far more than reading them
  if (value.length <= 32) {
    let out = ''
    let i = 0
    for (; i < value.length; i++) {
      const c = value[i]!
      if (c >= 0x80) break
      out += String.fromCharCode(c)
    }
    if (i === value.length) return out
  }
  try {
    return fatalTextDecoder.decode(value)
  } catch (error) {
    // The decoder's own error for bad bytes. Any other (no stack left, no memory) is this device's and says nothing about them
    if (error instanceof TypeError) throw new CanonicalError('INVALID_UTF8', 'Bytes are not valid UTF-8')
    throw error
  }
}

export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  return joinBytes(parts)
}

/** `concatBytes` of a list of any length: an engine takes only so many arguments in a call, each another number. */
export function joinBytes(parts: readonly Uint8Array[]): Uint8Array {
  const size = parts.reduce((sum, part) => sum + part.length, 0)
  const result = new Uint8Array(size)
  let offset = 0
  for (const part of parts) {
    result.set(part, offset)
    offset += part.length
  }
  return result
}

export function compareBytes(left: Uint8Array, right: Uint8Array): number {
  const size = Math.min(left.length, right.length)
  for (let index = 0; index < size; index += 1) {
    const difference = left[index]! - right[index]!
    if (difference !== 0) return difference < 0 ? -1 : 1
  }
  return left.length === right.length ? 0 : left.length < right.length ? -1 : 1
}

/**
 * Whether two byte strings are equal, in time that depends on their length only: four bytes at a
 * time where both are aligned to four (a CAS node's canonical check and a resident program's
 * identity compare megabytes), one at a time otherwise and for the rest.
 */
export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false
  let difference = 0
  let index = 0
  if ((left.byteOffset & 3) === 0 && (right.byteOffset & 3) === 0) {
    const words = left.length >>> 2
    const a = new Uint32Array(left.buffer, left.byteOffset, words), b = new Uint32Array(right.buffer, right.byteOffset, words)
    for (let word = 0; word < words; word += 1) difference |= a[word]! ^ b[word]!
    index = words << 2
  }
  for (; index < left.length; index += 1) difference |= left[index]! ^ right[index]!
  return difference === 0
}

const hexPairs = Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, '0'))
const hexNibbles = new Uint8Array(128).fill(0xff)
for (let digit = 0; digit < 10; digit++) hexNibbles[48 + digit] = digit
for (let digit = 10; digit < 16; digit++) {
  hexNibbles[55 + digit] = digit
  hexNibbles[87 + digit] = digit
}
// Both hex digits of each byte as two ASCII codes (first digit in the low byte)
const hexCodes = new Uint16Array(256)
for (let byte = 0; byte < 256; byte++) hexCodes[byte] = hexPairs[byte]!.charCodeAt(0) | (hexPairs[byte]!.charCodeAt(1) << 8)
const MAX_HEX_SCRATCH = 1 << 16
let hexScratch = new Uint8Array(256)

/**
 * Lowercase hex of `value`, as one flat string: appending pair by pair would build a rope of
 * `value.length` nodes that every later hash or comparison walks (and that weighs ~16 bytes per
 * character), which for long keys (a 1952-byte device key) dominates every map holding them.
 */
export function bytesToHex(value: Uint8Array): string {
  const n = value.length * 2
  if (n === 0) return ''
  let out = hexScratch
  if (n > out.length) {
    out = new Uint8Array(n)
    if (n <= MAX_HEX_SCRATCH) hexScratch = out
  }
  for (let i = 0, j = 0; i < value.length; i++, j += 2) {
    const c = hexCodes[value[i]!]!
    out[j] = c & 0xff
    out[j + 1] = c >> 8
  }
  return fatalTextDecoder.decode(out.subarray(0, n))
}

export function hexToBytes(value: string): Uint8Array {
  const len = value.length
  if ((len & 1) !== 0) throw new CanonicalError('SCHEMA_INVALID', 'Hex text is malformed')
  const bytes = new Uint8Array(len >> 1)
  for (let i = 0, j = 0; i < len; i += 2, j++) {
    const c1 = value.charCodeAt(i)
    const c2 = value.charCodeAt(i + 1)
    if ((c1 | c2) >= 128) throw new CanonicalError('SCHEMA_INVALID', 'Hex text is malformed')
    const hi = hexNibbles[c1]!
    const lo = hexNibbles[c2]!
    if ((hi | lo) >= 16) throw new CanonicalError('SCHEMA_INVALID', 'Hex text is malformed')
    bytes[j] = (hi << 4) | lo
  }
  return bytes
}

export function copyBytes(value: Uint8Array): Uint8Array {
  const copy = new Uint8Array(value.byteLength)
  copy.set(value)
  return copy
}

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
const base64Values = new Uint8Array(128).fill(0xff)
for (let i = 0; i < 64; i++) base64Values[BASE64_ALPHABET.charCodeAt(i)] = i
for (const [alias, i] of [['-', 62], ['_', 63]] as const) base64Values[alias.charCodeAt(0)] = i

/** Standard padded base64 (RFC 4648 §4), identical on every platform (no `Buffer`/`btoa`). */
const encode64 = (Uint8Array.prototype as Uint8Array & { toBase64?: (this: Uint8Array) => string }).toBase64
const nativeBuffer = (globalThis as { Buffer?: {
  from(buffer: ArrayBufferLike, offset: number, length: number): { toString(encoding: 'base64'): string }
} }).Buffer

export function bytesToBase64(value: Uint8Array): string {
  if (encode64) return encode64.call(value)
  if (nativeBuffer) return nativeBuffer.from(value.buffer, value.byteOffset, value.byteLength).toString('base64')
  const parts: string[] = []
  let chunk = ''
  const len = value.length
  let i = 0
  for (; i + 2 < len; i += 3) {
    const n = (value[i]! << 16) | (value[i + 1]! << 8) | value[i + 2]!
    chunk += BASE64_ALPHABET[n >>> 18]! + BASE64_ALPHABET[(n >>> 12) & 63]! + BASE64_ALPHABET[(n >>> 6) & 63]! + BASE64_ALPHABET[n & 63]!
    if (chunk.length >= 8192) { parts.push(chunk); chunk = '' }
  }
  if (i < len) {
    const n = (value[i]! << 16) | (i + 1 < len ? value[i + 1]! << 8 : 0)
    chunk += BASE64_ALPHABET[n >>> 18]! + BASE64_ALPHABET[(n >>> 12) & 63]! + (i + 1 < len ? BASE64_ALPHABET[(n >>> 6) & 63]! : '=') + '='
  }
  parts.push(chunk)
  return parts.join('')
}

/**
 * Decode base64 or base64url text, padded or not. Whitespace and any other character are rejected
 * (`SCHEMA_INVALID`), so one byte string has one accepted spelling per alphabet and padding choice.
 */
export function base64ToBytes(value: string): Uint8Array {
  let end = value.length
  while (end > 0 && value.charCodeAt(end - 1) === 61) end--
  if (value.length - end > 2 || (value.length !== end && value.length % 4 !== 0) || end % 4 === 1) {
    throw new CanonicalError('SCHEMA_INVALID', 'Base64 text is malformed')
  }
  const out = new Uint8Array(Math.floor(end * 3 / 4))
  let acc = 0
  let bits = 0
  let j = 0
  for (let i = 0; i < end; i++) {
    const c = value.charCodeAt(i)
    const v = c < 128 ? base64Values[c]! : 0xff
    if (v === 0xff) throw new CanonicalError('SCHEMA_INVALID', 'Base64 text is malformed')
    acc = (acc << 6) | v
    bits += 6
    if (bits >= 8) {
      bits -= 8
      out[j++] = (acc >>> bits) & 0xff
    }
  }
  if ((acc & ((1 << bits) - 1)) !== 0) throw new CanonicalError('SCHEMA_INVALID', 'Base64 text is malformed')
  return out
}
