import { CanonicalError } from './errors.js'

const textEncoder = new TextEncoder()
const fatalTextDecoder = new TextDecoder('utf-8', { fatal: true })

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
  try {
    if (fatalTextDecoder.decode(encoded) !== value) throw new CanonicalError('INVALID_UTF8', 'Text contains an unpaired UTF-16 surrogate')
  } catch (error) {
    if (error instanceof CanonicalError) throw error
    throw new CanonicalError('INVALID_UTF8', 'Text cannot be represented as canonical UTF-8')
  }
  return encoded
}

export function decodeUtf8(value: Uint8Array): string {
  try {
    return fatalTextDecoder.decode(value)
  } catch {
    throw new CanonicalError('INVALID_UTF8', 'Bytes are not valid UTF-8')
  }
}

export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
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

export function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false
  let difference = 0
  for (let index = 0; index < left.length; index += 1) difference |= left[index]! ^ right[index]!
  return difference === 0
}

const hexPairs = Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, '0'))
const hexNibbles = new Uint8Array(128).fill(0xff)
for (let digit = 0; digit < 10; digit++) hexNibbles[48 + digit] = digit
for (let digit = 10; digit < 16; digit++) {
  hexNibbles[55 + digit] = digit
  hexNibbles[87 + digit] = digit
}
export function bytesToHex(value: Uint8Array): string {
  let result = ''
  for (let i = 0; i < value.length; i++) result += hexPairs[value[i]!]!
  return result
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
