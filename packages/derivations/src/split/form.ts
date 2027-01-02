/** What the files of this folder have in common: errors, hashes, and lists of byte strings. */
import { concatBytes, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'

/** 64 small hex digits. */
export type Id = string
export const isId = (value: unknown): value is Id => typeof value === 'string' && /^[0-9a-f]{64}$/u.test(value)
export function idBytes(id: Id): Uint8Array {
  if (!isId(id)) throw new TypeError('an id is 64 lowercase hex digits')
  return hexToBytes(id)
}

/**
 * Something that isn't in the form, or doesn't open. `unsupported`: in the form, and nothing here does it yet. `other_dealing`: this seat began the attempt with another dealing, and with
 * a second one it would give its shares away. A fault of this device is never one of these.
 */
export type SplitFormatCode = 'invalid_request' | 'invalid_circuit' | 'invalid_input' | 'unreadable' | 'other_dealing' | 'unsupported'
export class SplitFormatError extends Error {
  constructor(readonly code: SplitFormatCode, detail: string, options?: ErrorOptions) {
    super(`${code}: ${detail}`, options)
    this.name = 'SplitFormatError'
  }
}

export const tag = (name: string): Uint8Array => utf8(`${name}\0`)
export const hashOf = (name: string, ...parts: readonly Uint8Array[]): Uint8Array => sha256Sync(concatBytes(tag(name), ...parts))
export const random = (length: number): Uint8Array => globalThis.crypto.getRandomValues(new Uint8Array(length))

export function u32be(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0 || n > 0xffff_ffff) throw new RangeError('a whole number of 32 bits')
  const out = new Uint8Array(4)
  new DataView(out.buffer).setUint32(0, n)
  return out
}
export const viewOf = (bytes: Uint8Array): DataView => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)

/** Byte strings, each after its length as the engine writes it: 32 bits, the lowest byte first. */
export function packList(parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + 4 + p.length, 0)), view = viewOf(out)
  let at = 0
  for (const part of parts) {
    view.setUint32(at, part.length, true)
    out.set(part, at + 4)
    at += 4 + part.length
  }
  return out
}
/** Null where it isn't such a list. */
export function readList(bytes: Uint8Array): Uint8Array[] | null {
  const out: Uint8Array[] = [], view = viewOf(bytes)
  let at = 0
  while (at < bytes.length) {
    if (at + 4 > bytes.length) return null
    const length = view.getUint32(at, true), end = at + 4 + length
    if (end > bytes.length) return null
    out.push(bytes.slice(at + 4, end))
    at = end
  }
  return out
}
