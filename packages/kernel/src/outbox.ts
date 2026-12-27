/**
 * Cross-domain and cross-log asynchronous outbox (`out/<receiver>/<id>`, docs/PROOFS_BY_DESIGN.md §3.3,
 * docs/CROSS_DOMAIN.md §2.3).
 *
 * Reducers emit `outbox` messages; the fold assigns deterministic `<id> = effectId(factId, index, slot)`,
 * commits `{ head (64B K_record), entry, source, payload, ends }` under `out/<receiver>/<id>`, and
 * receiving domains deliver them at-most-once via verified `shown` + `taker` (`applyOutbox`), with
 * verified GC cleanup via `ackOutbox`.
 */
import { blake3Sync, nameInKey } from '@chronolog/canonical'
import { encodeKernelCbor } from './cbor-helper.js'

/** Reserved fold-validated command that delivers verified outbox messages to a topic. */
export const APPLY_OUTBOX = 'applyOutbox'

/** Reserved fold-validated command that prunes delivered outbox rows once the receiver's `once` mark is shown. */
export const ACK_OUTBOX = 'ackOutbox'

/** Maximum outbox messages one command part may emit. */
export const MAX_OUTBOX_PER_PART = 64

/** Maximum outbox rows delivered in one `applyOutbox` entry (matches `MAX_SHOWN_ROWS` headroom). */
export const MAX_OUTBOX_DELIVER_BATCH = 16

/** `ends` value in the 64-byte head when a message has no expiry (`u32::MAX`). */
export const OUTBOX_NO_END = 0xffff_ffff

/** Milliseconds per minute (outbox head stores end time in whole minutes). */
const MINUTE_MS = 60_000

export interface OutboxTarget {
  /** Omit for a sibling domain in the same log; 64-hex log id for an external log. */
  readonly logId?: string
  readonly domain: string
  readonly topic: string
}

export interface OutboxEmission {
  readonly to: OutboxTarget
  /** Unique slot within this command (1..128 chars), hashed via `effectId(factId, index, slot)`. */
  readonly slot: string
  readonly payload: unknown
  /** Optional 96-bit unsigned amount (default 0). */
  readonly amount?: number | bigint
  /** Optional u32 message kind (default 0). */
  readonly kind?: number
  /** Optional u32 asset or topic number (default 0). */
  readonly asset?: number
  /** Optional u32 sender seat/number (default 0). */
  readonly sender?: number
  /** Optional u32 receiver seat/number (default 0). */
  readonly receiver?: number
  /** Optional expiry timestamp in ms (`null` or omitted: no expiry). */
  readonly ends?: number | null
}

export interface OutboxRow {
  readonly id: string
  readonly receiver: string
  /** 64-byte fixed record committed as a state-tree `K_record` leaf (`docs/PROOFS_BY_DESIGN.md §3.3`). */
  readonly head: Uint8Array
  readonly entry: { readonly id: string; readonly command: number; readonly slot: string }
  readonly source: string
  readonly author: string
  readonly payload: unknown
  readonly ends: number | null
}

/** Canonical receiver map key under `out/<receiver>/<id>`. */
export function outboxReceiverKey(to: OutboxTarget): string {
  const scope = to.logId === undefined ? 'self' : to.logId
  return `${scope}:${nameInKey(to.domain)}/${to.topic}`
}

/** Parse a receiver map key back into `{ logId?, domain, topic }`, or null if malformed. */
export function parseOutboxReceiverKey(key: string): OutboxTarget | null {
  const colon = key.indexOf(':')
  if (colon <= 0) return null
  const scope = key.slice(0, colon), rest = key.slice(colon + 1)
  const slash = rest.indexOf('/')
  if (slash <= 0 || slash === rest.length - 1) return null
  const topic = rest.slice(slash + 1)
  let domain: string
  try { domain = decodeURIComponent(rest.slice(0, slash)) } catch { return null }
  if (scope === 'self') return { domain, topic }
  if (!/^[0-9a-f]{64}$/u.test(scope)) return null
  return { logId: scope, domain, topic }
}

/**
 * Encode the 64-byte fixed `head` record of an outbox row (`docs/PROOFS_BY_DESIGN.md §3.3`):
 * - `0..31`: BLAKE3 digest of canonical CBOR `payload` alone (without `entry`)
 * - `32..43`: 96-bit unsigned little-endian `amount`
 * - `44..47`: `ends` in whole minutes (u32 LE), or `0xffffffff` for none
 * - `48..51`: `kind` (u32 LE)
 * - `52..55`: `asset` (u32 LE)
 * - `56..59`: `sender` (u32 LE)
 * - `60..63`: `receiver` (u32 LE)
 */
export function encodeOutboxHead(emission: Pick<OutboxEmission, 'payload' | 'amount' | 'kind' | 'asset' | 'sender' | 'receiver' | 'ends'>): Uint8Array {
  const head = new Uint8Array(64)
  const view = new DataView(head.buffer, head.byteOffset, 64)
  head.set(blake3Sync(encodeKernelCbor(emission.payload ?? null)), 0)
  let amt = typeof emission.amount === 'bigint' ? emission.amount : BigInt(Math.trunc(emission.amount ?? 0))
  if (amt < 0n || amt >= (1n << 96n)) throw new Error('OUTBOX_AMOUNT_INVALID')
  for (let i = 0; i < 12; i++) {
    head[32 + i] = Number(amt & 0xffn)
    amt >>= 8n
  }
  const endsMin = emission.ends === undefined || emission.ends === null
    ? OUTBOX_NO_END
    : Math.min(OUTBOX_NO_END - 1, Math.max(0, Math.floor(emission.ends / MINUTE_MS)))
  view.setUint32(44, endsMin >>> 0, true)
  view.setUint32(48, (emission.kind ?? 0) >>> 0, true)
  view.setUint32(52, (emission.asset ?? 0) >>> 0, true)
  view.setUint32(56, (emission.sender ?? 0) >>> 0, true)
  view.setUint32(60, (emission.receiver ?? 0) >>> 0, true)
  return head
}

/** Decode the 64-byte outbox head record. */
export function decodeOutboxHead(head: Uint8Array): {
  readonly payloadDigest: Uint8Array
  readonly amount: bigint
  readonly endsMinute: number
  readonly kind: number
  readonly asset: number
  readonly sender: number
  readonly receiver: number
} {
  if (head.length !== 64) throw new Error('OUTBOX_HEAD_INVALID')
  const view = new DataView(head.buffer, head.byteOffset, 64)
  let amount = 0n
  for (let i = 11; i >= 0; i--) amount = (amount << 8n) | BigInt(head[32 + i]!)
  return {
    payloadDigest: head.slice(0, 32),
    amount,
    endsMinute: view.getUint32(44, true),
    kind: view.getUint32(48, true),
    asset: view.getUint32(52, true),
    sender: view.getUint32(56, true),
    receiver: view.getUint32(60, true),
  }
}

/** Check whether `takesOutboxFrom` allowlist permits a message from `(logScope, domain, topic)`. */
export function outboxSenderAllowed(allowlist: readonly string[] | undefined, logScope: string, domain: string, sourceTopic: string): boolean {
  if (allowlist === undefined || allowlist.length === 0) return false
  const exact = `${logScope}:${domain}/${sourceTopic}`
  const wildTopic = `${logScope}:${domain}/*`
  const shortExact = logScope === 'self' ? `${domain}/${sourceTopic}` : null
  const shortWild = logScope === 'self' ? `${domain}/*` : null
  for (const rule of allowlist) {
    if (rule === exact || rule === wildTopic || (shortExact !== null && (rule === shortExact || rule === shortWild))) return true
  }
  return false
}
