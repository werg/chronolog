/**
 * How a host call of a one-shot run reaches the program's memory. The program names the places, so a
 * place outside its memory, or bytes that are no text where text is asked for, is its mistake and
 * never the device's: it throws a `GuestCallError` here, where that is known, and the
 * call answers it (`refusingCalls`). An error of any other class is not the program's and ends the
 * run unrecorded.
 */
import { CanonicalError, decodeUtf8, utf8 } from '@chronolog/canonical'
import { JSON_VALUE_LIMITS, type JsonValue } from '@chronolog/protocol'
import { CasContentInvalidError } from '@chronolog/records'
import { WasmModuleRejectedError } from './wasm-instrumentation.js'

const ERRNO_FAULT = 21
const ERRNO_ILSEQ = 25
const ERRNO_IO = 29
const ERRNO_NAMETOOLONG = 37
/** The longest text a call takes. An engine's own limit on strings is higher, and another one in each engine. */
const TEXT_MAX_BYTES = 2 ** 27

/** What a program asked of a host call cannot be done with what it passed. */
export class GuestCallError extends Error {
  /** `read`: how many of its bytes were looked at to find out. */
  constructor(readonly errno: number, readonly read = 0) {
    super(`WASI_GUEST_CALL_INVALID:${errno}`)
    this.name = 'GuestCallError'
  }
}

/** A program's memory as bytes. A write outside it is refused; a `subarray` ends where it ends, as ever. */
class GuestBytes extends Uint8Array<ArrayBuffer> {
  static get [Symbol.species](): Uint8ArrayConstructor { return Uint8Array }
  override set(source: ArrayLike<number>, offset = 0): void {
    if (offset + source.length > this.length) throw new GuestCallError(ERRNO_FAULT)
    super.set(source, offset)
  }
}

/** A program's memory as numbers. */
class GuestView extends DataView<ArrayBuffer> {
  #at(offset: number, size: number): number {
    if (offset + size > this.byteLength) throw new GuestCallError(ERRNO_FAULT)
    return offset
  }
  override getUint8(at: number): number { return super.getUint8(this.#at(at, 1)) }
  override getUint16(at: number, little?: boolean): number { return super.getUint16(this.#at(at, 2), little) }
  override getInt32(at: number, little?: boolean): number { return super.getInt32(this.#at(at, 4), little) }
  override getUint32(at: number, little?: boolean): number { return super.getUint32(this.#at(at, 4), little) }
  override getBigUint64(at: number, little?: boolean): bigint { return super.getBigUint64(this.#at(at, 8), little) }
  override setUint8(at: number, value: number): void { super.setUint8(this.#at(at, 1), value) }
  override setUint16(at: number, value: number, little?: boolean): void { super.setUint16(this.#at(at, 2), value, little) }
  override setInt32(at: number, value: number, little?: boolean): void { super.setInt32(this.#at(at, 4), value, little) }
  override setUint32(at: number, value: number, little?: boolean): void { super.setUint32(this.#at(at, 4), value, little) }
  override setBigUint64(at: number, value: bigint, little?: boolean): void { super.setBigUint64(this.#at(at, 8), value, little) }
}

/** The memory of a program. One that exports none runs until a call needs it. */
export class GuestMemory {
  /** The instance's `memory` export, whatever it is. */
  exported: unknown
  #buffer(): ArrayBuffer {
    if (!(this.exported instanceof WebAssembly.Memory)) throw new WasmModuleRejectedError('memory_export')
    return this.exported.buffer
  }
  bytes(): Uint8Array<ArrayBuffer> { return new GuestBytes(this.#buffer()) }
  view(): DataView<ArrayBuffer> { return new GuestView(this.#buffer()) }
  /** The bytes of a place that must lie within the memory. */
  range(ptr: number, length: number): Uint8Array<ArrayBuffer> {
    const from = ptr >>> 0, to = from + (length >>> 0), bytes = this.bytes()
    if (to > bytes.length) throw new GuestCallError(ERRNO_FAULT)
    return bytes.subarray(from, to)
  }
  text(ptr: number, length: number): string {
    const bytes = this.range(ptr, length)
    if (bytes.length > TEXT_MAX_BYTES) throw new GuestCallError(ERRNO_NAMETOOLONG)
    return guestText(() => decodeUtf8(bytes), bytes.length)
  }
}

/** What `read` makes of `length` bytes of text the program passed, or a `GuestCallError` when they are not what it needs. */
export function guestText<T>(read: () => T, length = 0): T {
  try { return read() } catch (error) {
    if (error instanceof CanonicalError) throw new GuestCallError(ERRNO_ILSEQ, length)
    throw error
  }
}

/** The JSON object in text the program passed. */
export function guestObject(text: string): Record<string, JsonValue> {
  const value = guestJson(text)
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new GuestCallError(ERRNO_ILSEQ, text.length)
  return value as Record<string, JsonValue>
}

/** Whether arrays and objects in the JSON `text` lie no deeper than the log takes them. */
function jsonWithinDepth(text: string): boolean {
  let depth = 0, quoted = false
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i)
    if (quoted) {
      if (c === 0x5c) i++
      else if (c === 0x22) quoted = false
    } else if (c === 0x22) quoted = true
    else if (c === 0x5b || c === 0x7b) { if (++depth > JSON_VALUE_LIMITS.maxDepth + 1) return false }
    else if (c === 0x5d || c === 0x7d) depth--
  }
  return true
}

/**
 * The value of JSON a program or a repository wrote. Text deeper than the log takes is a
 * `SyntaxError` before a parser sees it: how deep a parser can go is another number in each engine.
 */
export function parseJson(text: string): JsonValue {
  if (!jsonWithinDepth(text)) throw new SyntaxError('JSON_TOO_DEEP')
  return JSON.parse(text) as JsonValue
}

/** The value of JSON text the program passed. */
export function guestJson(text: string): JsonValue {
  try { return parseJson(text) } catch (error) {
    if (error instanceof SyntaxError) throw new GuestCallError(ERRNO_ILSEQ, text.length)
    throw error
  }
}

/** Text a program passed within JSON: a string that has UTF-8, or a number or boolean as it is written. */
export function guestString(value: JsonValue): string {
  if (typeof value === 'object') throw new GuestCallError(ERRNO_ILSEQ)
  if (typeof value === 'string') guestText(() => utf8(value))
  return String(value)
}

/** `calls`, each answering `refusal(error)` when what the program passed cannot be used. */
export function refusingCalls(calls: WebAssembly.ModuleImports, refusal: (error: GuestCallError) => number): WebAssembly.ModuleImports {
  return Object.fromEntries(Object.entries(calls).map(([name, call]) => [name, typeof call !== 'function' ? call
    : (...args: unknown[]): unknown => {
      try { return (call as (...args: unknown[]) => unknown)(...args) } catch (error) {
        if (error instanceof GuestCallError) return refusal(error)
        throw error
      }
    }]))
}

/** A host call's answer, or EIO where it read committed content that is held and contradicts itself. */
export function readable<T>(call: () => T): T | number {
  try { return call() } catch (error) {
    if (error instanceof CasContentInvalidError) return ERRNO_IO
    throw error
  }
}
/** Host calls that answer EIO as `readable` does. */
export function answering(calls: WebAssembly.ModuleImports): WebAssembly.ModuleImports {
  return Object.fromEntries(Object.entries(calls).map(([name, call]) => [name, typeof call !== 'function' ? call
    : (...args: unknown[]): unknown => readable(() => (call as (...args: unknown[]) => unknown)(...args))]))
}
