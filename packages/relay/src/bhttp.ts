import { concatBytes } from './bytes.js'
import { relayCheck } from './problem.js'

/** Binary HTTP (RFC 9292), known-length messages. Zeros behind a message are padding (§3.8) and mean nothing. */
export type HeaderLines = readonly (readonly [name: string, value: string])[]
export interface RequestMessage {
  readonly method: string
  readonly scheme: string
  readonly authority: string
  readonly path: string
  readonly headers: HeaderLines
  readonly body: Uint8Array
}
export interface ResponseMessage { readonly status: number; readonly headers: HeaderLines; readonly body: Uint8Array }

const KNOWN_LENGTH_REQUEST = 0, KNOWN_LENGTH_RESPONSE = 1
const NAME = /^[!#$%&'*+.^_`|~0-9a-z-]+$/u

/** HTTP's strings are bytes: what `fetch` calls a ByteString. */
function latin1(text: string): Uint8Array {
  const out = new Uint8Array(text.length)
  for (let at = 0; at < text.length; at++) {
    const unit = text.charCodeAt(at)
    relayCheck(unit < 256 && unit !== 0 && unit !== 10 && unit !== 13, 'RELAY_MESSAGE_INVALID', 'a method, address or header has a character that HTTP does not allow')
    out[at] = unit
  }
  return out
}

/** A QUIC integer (RFC 9000 §16). */
function integer(value: number): Uint8Array {
  if (value < 0x40) return Uint8Array.of(value)
  if (value < 0x4000) return Uint8Array.of(0x40 | value >> 8, value & 0xff)
  relayCheck(value < 0x40000000, 'RELAY_TOO_LARGE', 'the message is too long')
  return Uint8Array.of(0x80 | value >> 24, value >> 16 & 0xff, value >> 8 & 0xff, value & 0xff)
}

const counted = (bytes: Uint8Array): Uint8Array[] => [integer(bytes.length), bytes]
function lines(headers: HeaderLines): Uint8Array {
  return concatBytes(...headers.flatMap(([name, value]) => {
    relayCheck(NAME.test(name), 'RELAY_MESSAGE_INVALID', 'a header has no proper name')
    return [...counted(latin1(name)), ...counted(latin1(value))]
  }))
}
const NO_TRAILERS = integer(0)

export function encodeRequest({ method, scheme, authority, path, headers, body }: RequestMessage): Uint8Array {
  return concatBytes(integer(KNOWN_LENGTH_REQUEST), ...[method, scheme, authority, path].flatMap(text => counted(latin1(text))), ...counted(lines(headers)), ...counted(body), NO_TRAILERS)
}

export function encodeResponse({ status, headers, body }: ResponseMessage): Uint8Array {
  return concatBytes(integer(KNOWN_LENGTH_RESPONSE), integer(status), ...counted(lines(headers)), ...counted(body), NO_TRAILERS)
}

class Reader {
  #at = 0
  readonly bytes: Uint8Array
  constructor(bytes: Uint8Array) { this.bytes = bytes }
  get ended(): boolean { return this.#at === this.bytes.length }
  take(length: number): Uint8Array {
    relayCheck(length <= this.bytes.length - this.#at, 'RELAY_MESSAGE_INVALID', 'the message is cut off')
    return this.bytes.subarray(this.#at, this.#at += length)
  }
  integer(): number {
    const first = this.take(1)[0]!
    let value = first & 0x3f
    for (const byte of this.take((1 << (first >> 6)) - 1)) value = value * 256 + byte
    relayCheck(Number.isSafeInteger(value), 'RELAY_MESSAGE_INVALID', 'a length is out of range')
    return value
  }
  counted(): Uint8Array { return this.take(this.integer()) }
  text(): string {
    let out = ''
    for (const byte of this.counted()) out += String.fromCharCode(byte)
    return out
  }
  lines(): HeaderLines {
    const section = new Reader(this.counted()), headers: (readonly [string, string])[] = []
    while (!section.ended) {
      const name = section.text(), value = section.text()
      relayCheck(NAME.test(name), 'RELAY_MESSAGE_INVALID', 'a header has no proper name')
      headers.push([name, value])
    }
    return headers
  }
  /** An empty end may be left out (§3.8). Trailers are read and dropped. */
  rest(): Uint8Array {
    const body = this.ended ? new Uint8Array() : this.counted().slice()
    if (!this.ended) this.lines()
    relayCheck(this.take(this.bytes.length - this.#at).every(byte => byte === 0), 'RELAY_MESSAGE_INVALID', 'something stands behind the message')
    return body
  }
}

export function decodeRequest(bytes: Uint8Array): RequestMessage {
  const reader = new Reader(bytes)
  relayCheck(reader.integer() === KNOWN_LENGTH_REQUEST, 'RELAY_MESSAGE_INVALID', 'not a request of known length')
  const method = reader.text(), scheme = reader.text(), authority = reader.text(), path = reader.text()
  const headers = reader.ended ? [] : reader.lines()
  return { method, scheme, authority, path, headers, body: reader.rest() }
}

export function decodeResponse(bytes: Uint8Array): ResponseMessage {
  const reader = new Reader(bytes)
  relayCheck(reader.integer() === KNOWN_LENGTH_RESPONSE, 'RELAY_MESSAGE_INVALID', 'not a response of known length')
  let status = reader.integer()
  while (status >= 100 && status < 200) { reader.lines(); status = reader.integer() }
  relayCheck(status >= 200 && status < 600, 'RELAY_MESSAGE_INVALID', 'the response has no proper status')
  const headers = reader.ended ? [] : reader.lines()
  return { status, headers, body: reader.rest() }
}
