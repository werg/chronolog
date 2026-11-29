import { hexToBytes } from '@chronolog/canonical'

/** Local physical storage framing; these bytes are never hashed or sent as a CAS node. */
export interface PrivateCasEnvelope {
  readonly body: Uint8Array
  readonly scopes: readonly string[]
}

export interface PrivateCasEnvelopeOptions {
  /** The caller's canonical CAS-node limit, including its link-encoding allowance. */
  readonly maxBodyBytes: number
}

/** At most 2 MiB of explicit log grants per physical private node. */
export const MAX_PRIVATE_CAS_SCOPES = 65_536
const HEADER_BYTES = 12
const MAGIC = [67, 80, 78, 1] as const
const HEX = /^[0-9a-f]{64}$/u
const HEX_BYTES = Object.freeze(Array.from({ length: 256 }, (_, value) => value.toString(16).padStart(2, '0')))
const NO_SCOPES: readonly string[] = Object.freeze([])

function bodyLimit(options: PrivateCasEnvelopeOptions): number {
  const limit = options.maxBodyBytes
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 0xffff_ffff) throw new Error('CAS_PRIVATE_BODY_LIMIT_INVALID')
  return limit
}

function assertBody(body: Uint8Array, limit: number): void {
  if (!(body instanceof Uint8Array) || body.byteLength === 0 || body[0] !== 0x82) throw new Error('CAS_PRIVATE_BODY_INVALID')
  if (body.byteLength > limit) throw new Error('CAS_PRIVATE_BODY_TOO_LARGE')
}

/**
 * Capture the canonical node and normalize its explicit log grants. Host-only nodes use their
 * unchanged canonical body (whose outer two-element array starts 0x82); granted nodes use CPN1.
 * The CAS layer must verify the full body and atomically union grants before storing this value.
 */
export function encodePrivateCasEnvelope(
  body: Uint8Array,
  scopes: readonly string[],
  options: PrivateCasEnvelopeOptions,
): Uint8Array {
  assertBody(body, bodyLimit(options))
  if (!Array.isArray(scopes)) throw new Error('CAS_PRIVATE_SCOPE_INVALID')
  const unique = new Set<string>()
  for (const scope of scopes) {
    if (typeof scope !== 'string' || !HEX.test(scope)) throw new Error('CAS_PRIVATE_SCOPE_INVALID')
    unique.add(scope)
    if (unique.size > MAX_PRIVATE_CAS_SCOPES) throw new Error('CAS_PRIVATE_SCOPE_LIMIT')
  }
  if (unique.size === 0) return Uint8Array.from(body)
  const ordered = [...unique].sort()
  const bodyOffset = HEADER_BYTES + 32 * ordered.length
  const encoded = new Uint8Array(bodyOffset + body.byteLength), view = new DataView(encoded.buffer)
  encoded.set(MAGIC)
  view.setUint32(4, ordered.length)
  view.setUint32(8, body.byteLength)
  let offset = HEADER_BYTES
  for (const scope of ordered) {
    encoded.set(hexToBytes(scope), offset)
    offset += 32
  }
  encoded.set(body, bodyOffset)
  return encoded
}

/**
 * Validate local framing without CBOR decoding or hashing. An empty grant list authorizes no
 * scoped reader. The caller still verifies canonical CAS bytes/hash, including trusted indexing.
 * Returned bytes never alias the input, including when the input is a Node Buffer.
 */
export function decodePrivateCasEnvelope(
  encoded: Uint8Array,
  options: PrivateCasEnvelopeOptions,
): PrivateCasEnvelope {
  const limit = bodyLimit(options)
  if (!(encoded instanceof Uint8Array) || encoded.byteLength === 0) throw new Error('CAS_PRIVATE_ENVELOPE_INVALID')
  if (encoded[0] === 0x82) {
    assertBody(encoded, limit)
    return Object.freeze({ body: Uint8Array.from(encoded), scopes: NO_SCOPES })
  }
  if (encoded.byteLength < HEADER_BYTES || MAGIC.some((byte, index) => encoded[index] !== byte)) throw new Error('CAS_PRIVATE_ENVELOPE_INVALID')
  const view = new DataView(encoded.buffer, encoded.byteOffset, encoded.byteLength)
  const count = view.getUint32(4), bodyLength = view.getUint32(8)
  if (count === 0 || count > MAX_PRIVATE_CAS_SCOPES) throw new Error('CAS_PRIVATE_ENVELOPE_INVALID')
  if (bodyLength > limit) throw new Error('CAS_PRIVATE_BODY_TOO_LARGE')
  const bodyOffset = HEADER_BYTES + 32 * count
  if (bodyLength === 0 || encoded.byteLength !== bodyOffset + bodyLength || encoded[bodyOffset] !== 0x82) throw new Error('CAS_PRIVATE_ENVELOPE_INVALID')
  const scopes: string[] = []
  let offset = HEADER_BYTES
  for (let index = 0; index < count; index++) {
    let scope = ''
    for (let byte = 0; byte < 32; byte++) scope += HEX_BYTES[encoded[offset++]!]!
    if (index !== 0 && scope <= scopes[index - 1]!) throw new Error('CAS_PRIVATE_ENVELOPE_INVALID')
    scopes.push(scope)
  }
  return Object.freeze({ body: Uint8Array.from(encoded.subarray(bodyOffset)), scopes: Object.freeze(scopes) })
}
