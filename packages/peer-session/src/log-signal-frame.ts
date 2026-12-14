/**
 * The one signal frame of a page log: every live signal, on every path (a link's `live` lane, a
 * neighbour forwarding it, the log service's relay), is this frame, signed by the sending
 * device's ML-DSA-65 key and bound to the log, the topic, the recipient, a per-session sequence
 * and an expiry. A receiver verifies it whatever path it came by, so a relay (the service
 * included) can drop or delay a signal, never forge, alter or redirect one; a replay inside the
 * expiry is a duplicate of a (sender, session, sequence) the receiver has already seen.
 *
 * Wire (canonical CBOR array):
 *   [1, 'chronolog/log-signal/v1', logId, author, session (16 B), seq, issuedAtMs,
 *    expiresAtMs, topic, to (32-byte SHA-256 of the recipient's key, or null), body, signature]
 * with `author` the sender's key id (its 32-byte principal id, `signalKeyId`) when the log's
 * authority lists the key, else the whole ML-DSA-65 key (1952 B: a guest of an open log). A
 * receiver resolves an id against the authority it folded, and checks that the key it found hashes
 * to the id; an id it cannot resolve is held until its authority changes, never trusted.
 * with `body` = [0, text] (clear, `encodeLogWire` of the payload) or
 * [1, group, epoch, nonce, ciphertext] (sealed under the log's signal key group). The signature
 * covers every field before it.
 *
 * A device sending straight to a linked member (no forwarder, no relay on the way) sends a *link
 * frame* instead: the same fields without the log, the author and the signature,
 *   [2, 'chronolog/log-signal-link/v1', session, seq, issuedAtMs, expiresAtMs, topic, to, body]
 * inside the link's sealed live lane (`log-link.ts`). The link's key authenticates it: its author
 * is the linked device, its session must be the linked session, and the link transcript binds the
 * log. A link frame is not transferable: a receiver never forwards or re-shares one.
 */
import { assertCanonicalCbor, bytesToHex, encodeCanonicalCbor, hexToBytes, perfCount, principalIdHexSync, sha256Sync, type CborValue } from '@chronolog/canonical'
import { MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/protocol'

export const LOG_SIGNAL_FRAME_DOMAIN = 'chronolog/log-signal/v1'
export const LOG_LINK_SIGNAL_FRAME_DOMAIN = 'chronolog/log-signal-link/v1'
/** Largest frame (the service relay takes 64 KiB of payload per signal). */
export const LOG_SIGNAL_MAX_FRAME_BYTES = 60 * 1024
/** Longest a frame may live. */
export const LOG_SIGNAL_MAX_TTL_MS = 120_000
/** How far ahead of the receiver's clock a frame may be issued. */
export const LOG_SIGNAL_MAX_SKEW_MS = 30_000
const TOPIC = /^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}$/u
const GROUP_MAX = 128

export type LogSignalBody =
  | { readonly kind: 'clear'; readonly text: string }
  | { readonly kind: 'sealed'; readonly group: string; readonly epoch: number; readonly nonce: Uint8Array; readonly ciphertext: Uint8Array }

export interface LogSignalFrame {
  readonly logId: string
  /** The sender's device key (hex). */
  readonly author: string
  /** The sending session's random id (hex): sequences restart with each session. */
  readonly session: string
  readonly seq: number
  readonly issuedAtMs: number
  readonly expiresAtMs: number
  readonly topic: string
  /** SHA-256 (hex) of the one recipient's key, or null for the topic's group. */
  readonly to: string | null
  readonly body: LogSignalBody
  /** The frame as signed and sent (forwarded unchanged), or as sent over one link. */
  readonly bytes: Uint8Array
  /** `author-digest:session:seq`, the replay key. */
  readonly id: string
  /** Signed by its author (transferable); false for a link frame, which only its link authenticates. */
  readonly signed: boolean
}

/** A frame's fields before it is signed or sent over a link. */
export type LogSignalFrameFields = Omit<LogSignalFrame, 'bytes' | 'id' | 'signed'>

export class LogSignalFrameError extends Error {
  constructor(readonly code: string) { super(code); this.name = 'LogSignalFrameError' }
}

/**
 * A frame names its author by a key id the receiver could not resolve (its authority does not list
 * the key yet, or never will): held until the authority changes, dropped at `expiresAtMs`.
 */
export class LogSignalAuthorUnknownError extends LogSignalFrameError {
  constructor(readonly keyId: string, readonly expiresAtMs: number) { super('SIGNAL_AUTHOR_UNKNOWN') }
}

/** A device key (hex) the log's authority lists under `keyId` (`signalKeyId`), or null. */
export type SignalKeyResolver = (keyId: string) => string | null

/** A device key's id in frames: its principal id (hex), the subject the log's authority lists it under. */
export function signalKeyId(publicKeyHex: string): string {
  return principalIdHexSync(hexToBytes(publicKeyHex))
}

const KEY_ID_BYTES = 32

/** SHA-256 (hex) of a device key: how a frame names its recipient. */
export function signalRecipientDigest(publicKeyHex: string): string {
  return bytesToHex(sha256Sync(hexToBytes(publicKeyHex)))
}

function bodyCbor(body: LogSignalBody): CborValue {
  return body.kind === 'clear' ? [0n, body.text] : [1n, body.group, BigInt(body.epoch), body.nonce, body.ciphertext]
}

function assertFields(fields: LogSignalFrameFields): void {
  if (!TOPIC.test(fields.topic)) throw new LogSignalFrameError('SIGNAL_TOPIC_INVALID')
  if (!Number.isSafeInteger(fields.seq) || fields.seq < 0 || !Number.isSafeInteger(fields.issuedAtMs) || fields.issuedAtMs < 0 ||
    !Number.isSafeInteger(fields.expiresAtMs) || fields.expiresAtMs <= fields.issuedAtMs || fields.expiresAtMs - fields.issuedAtMs > LOG_SIGNAL_MAX_TTL_MS) {
    throw new LogSignalFrameError('SIGNAL_FRAME_FIELDS_INVALID')
  }
}

/** Sign a frame with the device's ML-DSA-65 seed. */
/**
 * Sign a frame. `byKeyId`: name the author by its key id rather than its whole key, for a device the
 * log's authority lists (receivers resolve the id there); a guest of an open log sends its key.
 */
export function signLogSignalFrame(signingSeed: Uint8Array, fields: LogSignalFrameFields, options: { readonly byKeyId?: boolean } = {}): LogSignalFrame {
  assertFields(fields)
  const author = options.byKeyId === true ? hexToBytes(signalKeyId(fields.author)) : hexToBytes(fields.author)
  const unsigned: CborValue[] = [1n, LOG_SIGNAL_FRAME_DOMAIN, fields.logId, author, hexToBytes(fields.session), BigInt(fields.seq),
    BigInt(fields.issuedAtMs), BigInt(fields.expiresAtMs), fields.topic, fields.to === null ? null : hexToBytes(fields.to), bodyCbor(fields.body)]
  const signature = signMLDSA65Sync(signingSeed, encodeCanonicalCbor(unsigned))
  const bytes = encodeCanonicalCbor([...unsigned, signature])
  if (bytes.byteLength > LOG_SIGNAL_MAX_FRAME_BYTES) throw new LogSignalFrameError('SIGNAL_TOO_LARGE')
  perfCount(`signal.sign:${fields.topic}`)
  perfCount(`signal.bytes:${fields.topic}`, bytes.byteLength)
  return { ...fields, bytes, id: frameId(fields.author, fields.session, fields.seq), signed: true }
}

/** A frame for one link (unsigned: the link's key authenticates it). */
export function encodeLinkSignalFrame(fields: LogSignalFrameFields): LogSignalFrame {
  assertFields(fields)
  const bytes = encodeCanonicalCbor([2n, LOG_LINK_SIGNAL_FRAME_DOMAIN, hexToBytes(fields.session), BigInt(fields.seq), BigInt(fields.issuedAtMs), BigInt(fields.expiresAtMs),
    fields.topic, fields.to === null ? null : hexToBytes(fields.to), bodyCbor(fields.body)])
  if (bytes.byteLength > LOG_SIGNAL_MAX_FRAME_BYTES) throw new LogSignalFrameError('SIGNAL_TOO_LARGE')
  perfCount(`signal.link:${fields.topic}`)
  perfCount(`signal.linkBytes:${fields.topic}`, bytes.byteLength)
  return { ...fields, bytes, id: frameId(fields.author, fields.session, fields.seq), signed: false }
}

function frameId(author: string, session: string, seq: number): string {
  return `${signalRecipientDigest(author).slice(0, 32)}:${session}:${seq}`
}

const LIMITS = { maxBytes: LOG_SIGNAL_MAX_FRAME_BYTES, maxDepth: 3, maxArrayItems: 12, maxMapItems: 0, maxTextBytes: LOG_SIGNAL_MAX_FRAME_BYTES, maxBlobBytes: LOG_SIGNAL_MAX_FRAME_BYTES }

const safe = (value: CborValue | undefined): number => {
  if (typeof value !== 'bigint' || value < 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) throw new LogSignalFrameError('SIGNAL_FRAME_INVALID')
  return Number(value)
}

/** A decoded frame whose signature is not checked yet (`checkLogSignalFrame`). */
export interface DecodedLogSignalFrame {
  readonly frame: LogSignalFrame
  /** The signed bytes and the signature over them. */
  readonly signed: Uint8Array
  readonly signature: Uint8Array
  readonly authorKey: Uint8Array
  /** Whether the frame named its author by key id (resolved through the authority). */
  readonly byKeyId: boolean
}

/**
 * Decode a frame and check its log binding, without its signature: a receiver drops what it
 * would drop anyway (a replay, an expired frame, one for another device) before paying for the
 * signature (`checkLogSignalFrame`). Throws `LogSignalFrameError` for a malformed or foreign frame,
 * and `LogSignalAuthorUnknownError` for an author key id `resolve` does not resolve (or resolves to
 * a key of another id). Nothing in the result may be acted on before the signature holds.
 */
export function decodeLogSignalFrame(bytes: Uint8Array, logId: string, resolve: SignalKeyResolver | null = null): DecodedLogSignalFrame {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength > LOG_SIGNAL_MAX_FRAME_BYTES) throw new LogSignalFrameError('SIGNAL_FRAME_INVALID')
  let value: CborValue
  try { value = assertCanonicalCbor(bytes, LIMITS) } catch { throw new LogSignalFrameError('SIGNAL_FRAME_INVALID') }
  if (!Array.isArray(value) || value.length !== 12) throw new LogSignalFrameError('SIGNAL_FRAME_INVALID')
  const f = value as readonly CborValue[]
  if (f[0] !== 1n || f[1] !== LOG_SIGNAL_FRAME_DOMAIN) throw new LogSignalFrameError('SIGNAL_FRAME_INVALID')
  if (f[2] !== logId) throw new LogSignalFrameError('SIGNAL_FRAME_FOREIGN')
  const author = f[3], session = f[4], to = f[9], body = f[10], signature = f[11]
  if (!(author instanceof Uint8Array) || (author.length !== MLDSA65_PUBLIC_KEY_BYTES && author.length !== KEY_ID_BYTES) || !(session instanceof Uint8Array) || session.length !== 16 ||
    typeof f[8] !== 'string' || !TOPIC.test(f[8]) || !(to === null || (to instanceof Uint8Array && to.length === 32)) ||
    !(signature instanceof Uint8Array) || signature.length !== MLDSA65_SIGNATURE_BYTES) throw new LogSignalFrameError('SIGNAL_FRAME_INVALID')
  const seq = safe(f[5]), issuedAtMs = safe(f[6]), expiresAtMs = safe(f[7])
  if (expiresAtMs <= issuedAtMs || expiresAtMs - issuedAtMs > LOG_SIGNAL_MAX_TTL_MS) throw new LogSignalFrameError('SIGNAL_FRAME_INVALID')
  const decoded = decodeBody(body)
  const byKeyId = author.length === KEY_ID_BYTES
  let authorKey = author
  if (byKeyId) {
    const keyId = bytesToHex(author)
    const resolved = resolve?.(keyId) ?? null
    // The authority's key must be the one the id names: a resolver is a lookup, never trusted to hash
    if (resolved === null || !/^[0-9a-f]+$/u.test(resolved) || resolved.length !== MLDSA65_PUBLIC_KEY_BYTES * 2 || signalKeyId(resolved) !== keyId) {
      throw new LogSignalAuthorUnknownError(keyId, expiresAtMs)
    }
    authorKey = hexToBytes(resolved)
  }
  const authorHex = bytesToHex(authorKey), sessionHex = bytesToHex(session)
  const frame: LogSignalFrame = {
    logId, author: authorHex, session: sessionHex, seq, issuedAtMs, expiresAtMs, topic: f[8], to: to === null ? null : bytesToHex(to),
    body: decoded, bytes: bytes.slice(), id: frameId(authorHex, sessionHex, seq), signed: true,
  }
  return { frame, signed: encodeCanonicalCbor(f.slice(0, 11)), signature, authorKey, byKeyId }
}

function decodeBody(body: CborValue | undefined): LogSignalBody {
  if (!Array.isArray(body)) throw new LogSignalFrameError('SIGNAL_FRAME_INVALID')
  const b = body as readonly CborValue[]
  if (b.length === 2 && b[0] === 0n && typeof b[1] === 'string') return { kind: 'clear', text: b[1] }
  if (b.length === 5 && b[0] === 1n && typeof b[1] === 'string' && b[1].length > 0 && b[1].length <= GROUP_MAX && b[3] instanceof Uint8Array && b[4] instanceof Uint8Array) {
    return { kind: 'sealed', group: b[1], epoch: safe(b[2]), nonce: b[3], ciphertext: b[4] }
  }
  throw new LogSignalFrameError('SIGNAL_FRAME_INVALID')
}

/** Whether `bytes` is a link frame (`encodeLinkSignalFrame`) rather than a signed one: its first array item is 2. */
export function isLinkSignalFrame(bytes: Uint8Array): boolean {
  return bytes instanceof Uint8Array && bytes.length > 2 && bytes[0] === 0x89 && bytes[1] === 0x02
}

/**
 * Decode a link frame that came over the link to `author`'s `session` (the link authenticated the
 * bytes): its session must be that link's. Throws `LogSignalFrameError` for a malformed frame or
 * one naming another session.
 */
export function decodeLinkSignalFrame(bytes: Uint8Array, logId: string, author: string, session: string): LogSignalFrame {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength > LOG_SIGNAL_MAX_FRAME_BYTES) throw new LogSignalFrameError('SIGNAL_FRAME_INVALID')
  let value: CborValue
  try { value = assertCanonicalCbor(bytes, LIMITS) } catch { throw new LogSignalFrameError('SIGNAL_FRAME_INVALID') }
  if (!Array.isArray(value) || value.length !== 9) throw new LogSignalFrameError('SIGNAL_FRAME_INVALID')
  const f = value as readonly CborValue[]
  if (f[0] !== 2n || f[1] !== LOG_LINK_SIGNAL_FRAME_DOMAIN) throw new LogSignalFrameError('SIGNAL_FRAME_INVALID')
  const frameSession = f[2], to = f[7]
  if (!(frameSession instanceof Uint8Array) || frameSession.length !== 16 || typeof f[6] !== 'string' || !TOPIC.test(f[6]) ||
    !(to === null || (to instanceof Uint8Array && to.length === 32))) throw new LogSignalFrameError('SIGNAL_FRAME_INVALID')
  const sessionHex = bytesToHex(frameSession)
  if (sessionHex !== session) throw new LogSignalFrameError('SIGNAL_FRAME_SESSION')
  const seq = safe(f[3]), issuedAtMs = safe(f[4]), expiresAtMs = safe(f[5])
  if (expiresAtMs <= issuedAtMs || expiresAtMs - issuedAtMs > LOG_SIGNAL_MAX_TTL_MS) throw new LogSignalFrameError('SIGNAL_FRAME_INVALID')
  return {
    logId, author, session: sessionHex, seq, issuedAtMs, expiresAtMs, topic: f[6], to: to === null ? null : bytesToHex(to),
    body: decodeBody(f[8]), bytes: bytes.slice(), id: frameId(author, sessionHex, seq), signed: false,
  }
}

/** Check a decoded frame's signature: the frame, or `LogSignalFrameError('SIGNAL_SIGNATURE_INVALID')`. */
export function checkLogSignalFrame(decoded: DecodedLogSignalFrame): LogSignalFrame {
  perfCount(`signal.verify:${decoded.frame.topic}`)
  let ok: boolean
  try { ok = verifyMLDSA65Sync(decoded.authorKey, decoded.signed, decoded.signature) } catch { ok = false }
  if (!ok) throw new LogSignalFrameError('SIGNAL_SIGNATURE_INVALID')
  return decoded.frame
}

/**
 * Decode a frame and verify its signature and log binding. Throws `LogSignalFrameError` for a
 * malformed, foreign or forged frame. Freshness, replay and authorization are the receiver's
 * (`LogSignals`), against its own clock and the log's authority.
 */
export function verifyLogSignalFrame(bytes: Uint8Array, logId: string, resolve: SignalKeyResolver | null = null): LogSignalFrame {
  return checkLogSignalFrame(decodeLogSignalFrame(bytes, logId, resolve))
}
