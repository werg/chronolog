/** What can go wrong between a client and a gateway. A target's own refusal is no error here: it comes back as its response. */
export type RelayErrorCode =
  /** The setting names no usable path, or one that would show the address. */
  | 'RELAY_PATH_INVALID' | 'RELAY_PATH_EXPOSED' | 'RELAY_OPERATORS_NOT_DISTINCT' | 'RELAY_NETWORK_UNAVAILABLE'
  /** The gateway's key of the day. */
  | 'RELAY_KEYS_UNAVAILABLE' | 'RELAY_KEYS_INVALID' | 'RELAY_KEYS_DIFFER' | 'RELAY_KEY_UNKNOWN'
  /** The request. */
  | 'RELAY_HEADER_REFUSED' | 'RELAY_TARGET_REFUSED' | 'RELAY_TOO_LARGE' | 'RELAY_MESSAGE_INVALID' | 'RELAY_ENVELOPE_INVALID' | 'RELAY_CLOCK' | 'RELAY_REPLAYED'
  /** The way there and back. */
  | 'RELAY_GATEWAY_UNKNOWN' | 'RELAY_LIMITED' | 'RELAY_BUSY' | 'RELAY_UNREACHABLE' | 'RELAY_TIMEOUT' | 'RELAY_TARGET_FAILED' | 'RELAY_ANSWER_INVALID' | 'RELAY_PICKUP_TIMEOUT'

export interface RelayErrorDetails {
  readonly cause?: unknown
  /**
   * `no`: the target never got the request. `maybe`: it may have, so sending it again is safe only if doing it twice is
   * (an entry of a log has one id however often it is sent). A relay's word that it passed nothing on is a `maybe`.
   */
  readonly sent?: 'no' | 'maybe'
  /** `RELAY_KEYS_DIFFER`: two statements signed by one gateway for one day. Anybody can check them. */
  readonly evidence?: readonly Uint8Array[]
}

export class RelayError extends Error {
  override readonly name = 'RelayError'
  readonly code: RelayErrorCode
  readonly sent: 'no' | 'maybe'
  readonly evidence: readonly Uint8Array[]
  constructor(code: RelayErrorCode, message: string, details: RelayErrorDetails = {}) {
    super(`${code}: ${message}`, details.cause === undefined ? undefined : { cause: details.cause })
    this.code = code
    this.sent = details.sent ?? 'no'
    this.evidence = details.evidence ?? []
  }
}

export function relayCheck(condition: unknown, code: RelayErrorCode, message: string): asserts condition {
  if (!condition) throw new RelayError(code, message)
}

/** RFC 9458 §5.3 and §6.5.2 name these two; the others are ours. */
const REGISTERED: Partial<Record<RelayErrorCode, string>> = {
  RELAY_KEY_UNKNOWN: 'https://iana.org/assignments/http-problem-types#ohttp-key',
  RELAY_CLOCK: 'https://iana.org/assignments/http-problem-types#date',
}
const OWN = 'urn:chronolog:relay:'
/** What a relay or gateway may say by a problem. Anything else that arrives says nothing. */
const SAID: ReadonlySet<string> = new Set<RelayErrorCode>(['RELAY_KEYS_UNAVAILABLE', 'RELAY_KEY_UNKNOWN', 'RELAY_HEADER_REFUSED', 'RELAY_TARGET_REFUSED', 'RELAY_TOO_LARGE',
  'RELAY_MESSAGE_INVALID', 'RELAY_ENVELOPE_INVALID', 'RELAY_CLOCK', 'RELAY_REPLAYED', 'RELAY_GATEWAY_UNKNOWN', 'RELAY_LIMITED', 'RELAY_BUSY', 'RELAY_UNREACHABLE', 'RELAY_TIMEOUT',
  'RELAY_TARGET_FAILED', 'RELAY_ANSWER_INVALID'])

export const PROBLEM_TYPE = 'application/problem+json'

export function problemBody(code: RelayErrorCode): Uint8Array {
  return new TextEncoder().encode(JSON.stringify({ type: REGISTERED[code] ?? OWN + code }))
}

export function problemCode(contentType: string | null | undefined, body: Uint8Array): RelayErrorCode | null {
  if (contentType !== PROBLEM_TYPE || body.length > 4096) return null
  try {
    const { type } = JSON.parse(new TextDecoder().decode(body)) as { readonly type?: unknown }
    if (typeof type !== 'string') return null
    for (const [code, uri] of Object.entries(REGISTERED)) if (uri === type) return code as RelayErrorCode
    const code = type.startsWith(OWN) ? type.slice(OWN.length) : ''
    return SAID.has(code) ? code as RelayErrorCode : null
  } catch { return null }
}
