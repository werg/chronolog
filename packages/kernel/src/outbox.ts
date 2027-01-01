/**
 * Cross-domain and cross-log asynchronous outbox (`out/<receiver>/<id>`, docs/PROOFS_BY_DESIGN.md §3.3,
 * docs/CROSS_DOMAIN.md §2.3).
 *
 * Reducers emit `outbox` messages; the fold assigns deterministic `<id> = effectId(factId, index, slot)`,
 * commits `{ head (64B K_record), entry, source, payload, ends }` under `out/<receiver>/<id>`, and
 * receiving domains deliver them at-most-once via verified `shown` + `taker` (`applyOutbox`), with
 * verified GC cleanup via `ackOutbox`. What is here decides; the fold only asks (`domain-fold.ts`).
 */
import { blake3Sync, bytesToHex, equalBytes, hexToBytes, nameInKey } from '@chronolog/canonical'
import { encodeKernelCbor } from './cbor-helper.js'
import { effectId, onceMark } from './entry.js'
import { isSelfSource, type Given, type GivenRow } from './shown.js'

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

const HEX64 = /^[0-9a-f]{64}$/u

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
  if (!HEX64.test(scope)) return null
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
  if (typeof emission.amount === 'number' && !Number.isSafeInteger(emission.amount)) throw new Error('OUTBOX_AMOUNT_INVALID')
  let amt = BigInt(emission.amount ?? 0)
  if (amt < 0n || amt >= (1n << 96n)) throw new Error('OUTBOX_AMOUNT_INVALID')
  // A number that doesn't fit would be another seat's or another asset's
  const u32 = (n = 0): number => { if (!Number.isInteger(n) || n < 0 || n > 0xffff_ffff) throw new Error('OUTBOX_NUMBER_INVALID'); return n }
  for (let i = 0; i < 12; i++) {
    head[32 + i] = Number(amt & 0xffn)
    amt >>= 8n
  }
  const endsMin = emission.ends === undefined || emission.ends === null
    ? OUTBOX_NO_END
    : Math.min(OUTBOX_NO_END - 1, Math.max(0, Math.floor(emission.ends / MINUTE_MS)))
  view.setUint32(44, endsMin, true)
  view.setUint32(48, u32(emission.kind), true)
  view.setUint32(52, u32(emission.asset), true)
  view.setUint32(56, u32(emission.sender), true)
  view.setUint32(60, u32(emission.receiver), true)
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

/** Who emits rows, and how the fold keeps what a program returns (it throws where it can't be kept). */
export interface OutboxSender {
  readonly factId: string
  /** Which of its entry's commands emits them. */
  readonly command: number
  readonly topic: string
  readonly author: string
  readonly logId: string
  readonly kept: (value: unknown) => unknown
}

/** The rows of what a program returned as its `outbox`, or null where that is none: whatever a program returns, every device says the same of it. */
export function outboxRows(raw: unknown, { factId, command, topic, author, logId, kept }: OutboxSender): readonly OutboxRow[] | null {
  if (raw === undefined) return []
  if (!Array.isArray(raw) || raw.length > MAX_OUTBOX_PER_PART) return null
  const entry = hexToBytes(factId), slots = new Set<string>(), rows: OutboxRow[] = []
  for (const item of raw as readonly unknown[]) {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) return null
    // An amount may be larger than any number of a state; it goes into the head alone
    const { amount, ...rest } = item as Omit<Partial<OutboxEmission>, 'amount'> & { readonly amount?: unknown }
    const { to, slot, payload = null, ends = null, kind, asset, sender, receiver } = kept(rest) as Omit<Partial<OutboxEmission>, 'amount'>
    if (to === null || typeof to !== 'object' || typeof to.domain !== 'string' || to.domain.length === 0 || typeof to.topic !== 'string' || to.topic.length === 0) return null
    if (to.logId !== undefined && (typeof to.logId !== 'string' || !HEX64.test(to.logId))) return null
    if (typeof slot !== 'string' || slot.length === 0 || slot.length > 128 || slots.has(slot)) return null
    if (ends !== null && !(Number.isSafeInteger(ends) && ends >= 0)) return null
    slots.add(slot)
    let head: Uint8Array
    try {
      if (amount !== undefined && typeof amount !== 'number' && typeof amount !== 'bigint' && typeof amount !== 'string') return null
      head = encodeOutboxHead({
        payload, ends, ...(amount !== undefined ? { amount: typeof amount === 'string' ? BigInt(amount) : amount } : {}),
        ...(kind !== undefined ? { kind } : {}), ...(asset !== undefined ? { asset } : {}), ...(sender !== undefined ? { sender } : {}), ...(receiver !== undefined ? { receiver } : {}),
      })
    } catch { return null }
    rows.push({
      id: bytesToHex(effectId(entry, command, slot)),
      // Its own log, named in full, is this log all the same: a sibling shows itself as `self`
      receiver: outboxReceiverKey(to.logId === logId ? { domain: to.domain, topic: to.topic } : to),
      head, entry: { id: factId, command, slot }, source: topic, author, payload, ends,
    })
  }
  return rows
}

/** The domain that checked rows are of: `self` for this log, or the log's id. */
export interface OutboxOrigin { readonly scope: string; readonly domain: string }
export interface ShownFrom { readonly from: OutboxOrigin | null; readonly rows: readonly GivenRow[] }

/** Whose rows these are: a sibling's, those of a log that introduces itself, or of a source by the rule in its record. Null: nobody's. */
export function outboxOrigin(of: Given['of'], record: (source: string) => unknown): OutboxOrigin | null {
  if (of === null) return null
  if (isSelfSource(of)) return { scope: 'self', domain: of[1] }
  if (typeof of !== 'string') return { scope: bytesToHex(of[0]), domain: of[1] }
  const rule = (record(of) as { readonly rule?: { readonly of?: unknown } } | undefined)?.rule?.of
  if (!Array.isArray(rule) || rule.length !== 2 || typeof rule[1] !== 'string') return null
  const log: unknown = rule[0], domain: string = rule[1], scope = log instanceof Uint8Array ? bytesToHex(log) : log
  return typeof scope === 'string' ? { scope, domain } : null
}

/**
 * Why a topic can't take these items as messages (`applyOutbox`), or null: each has to be one that the entry shows and takes for this very topic, from a topic that
 * this one takes messages from. All that an item says is checked against the row, so the program may go by it: its payload by the head's digest, its `entry`
 * by the id, its `source` by the row's own.
 */
export function refusedDelivery({ items, shown, topic, domain, logId, takes }: {
  readonly items: unknown
  readonly shown: readonly ShownFrom[]
  readonly topic: string
  readonly domain: string
  readonly logId: string
  readonly takes: readonly string[] | undefined
}): { readonly code: string; readonly detail?: string } | null {
  const no = (code: string, detail?: string) => ({ code: `${code}:${topic}`, ...(detail === undefined ? {} : { detail }) })
  if (!Array.isArray(items) || items.length === 0 || items.length > MAX_OUTBOX_DELIVER_BATCH) return no('OUTBOX_UNVERIFIED')
  const verified = new Map<string, { readonly digest: Uint8Array; readonly source: string }>()
  for (const { from, rows } of shown) {
    for (const { path, taken } of rows) {
      if (taken?.length !== 2 || taken[0] !== 'topic' || taken[1] !== topic) continue
      const [table, receiver, id] = path
      if (path.length !== 3 || table !== 'out' || typeof receiver !== 'string' || typeof id !== 'string') continue
      if (from === null) return no('OUTBOX_NOT_TAKEN')
      const target = parseOutboxReceiverKey(receiver)
      if (target === null || target.domain !== domain || target.topic !== topic || target.logId !== (from.scope === 'self' ? undefined : logId)) return no('OUTBOX_TARGET_MISMATCH', receiver)
      const part = (name: string): GivenRow | undefined => rows.find(({ path: p }) => p.length === 4 && p[0] === 'out' && p[1] === receiver && p[2] === id && p[3] === name)
      const said = part('source')?.value, source = typeof said === 'string' ? said : ''
      if (!outboxSenderAllowed(takes, from.scope, from.domain, source)) return no('OUTBOX_NOT_TAKEN', `from ${from.scope}:${from.domain}/${source}`)
      const head = part('head')
      if (head?.found !== 'record' || !(head.value instanceof Uint8Array) || head.value.length !== 64) return no('OUTBOX_HEAD_MISSING', id)
      verified.set(id, { digest: head.value.subarray(0, 32), source })
    }
  }
  if (verified.size === 0) return no('OUTBOX_UNVERIFIED')
  if (verified.size !== items.length) return no('OUTBOX_UNVERIFIED', `${verified.size} verified vs ${items.length} items`)
  const seen = new Set<string>()
  for (const item of items as readonly unknown[]) {
    if (item === null || typeof item !== 'object') return no('OUTBOX_PAYLOAD_MISMATCH')
    const { id, payload = null, source, entry, ...more } = item as Readonly<Record<string, unknown>>
    if (typeof id !== 'string' || seen.has(id)) return no('OUTBOX_PAYLOAD_MISMATCH')
    seen.add(id)
    const row = verified.get(id)
    if (row === undefined || !equalBytes(blake3Sync(encodeKernelCbor(payload)), row.digest)) return no('OUTBOX_PAYLOAD_MISMATCH', id)
    if (Object.keys(more).length > 0 || (source !== undefined && source !== row.source) || (entry !== undefined && !namesEffect(entry, id))) return no('OUTBOX_ITEM_MISMATCH', id)
  }
  return null
}

/** Whether the message with this id is what `entry` says it is: that command of that entry sent it from that slot. */
function namesEffect(entry: unknown, id: string): boolean {
  if (entry === null || typeof entry !== 'object') return false
  const { id: fact, command, slot, ...more } = entry as Readonly<Record<string, unknown>>
  return typeof fact === 'string' && HEX64.test(fact) && typeof command === 'number' && typeof slot === 'string' && Object.keys(more).length === 0
    && bytesToHex(effectId(hexToBytes(fact), command, slot)) === id
}

/**
 * The rows that an `ackOutbox` takes out: those whose receiver is shown to have taken them, and those that nobody can take any more, their end being past. Without the
 * second a message that nobody took in time would stay for good.
 */
export function ackedRows({ items, shown, domain, log, atMs, rowAt, privateMarks }: {
  readonly items: unknown
  readonly shown: readonly ShownFrom[]
  /** The domain that the rows wait in, and its log. */
  readonly domain: string
  readonly log: Uint8Array
  readonly atMs: number
  readonly rowAt: (receiver: string, id: string) => OutboxRow | undefined
  /** In a domain that isn't public the mark hides whose it is: what it may be. */
  readonly privateMarks?: (receiver: string, id: string, row: OutboxRow, targetTopic: string, ownLog: Uint8Array) => readonly Uint8Array[]
}): { readonly rows: readonly { readonly receiver: string; readonly id: string }[] } | { readonly refused: string } {
  if (!Array.isArray(items) || items.length === 0 || items.length > MAX_OUTBOX_PER_PART) return { refused: 'OUTBOX_ACK_INVALID' }
  const rows: { readonly receiver: string; readonly id: string }[] = [], place = `${bytesToHex(log)}/${domain}`
  for (const item of items as readonly unknown[]) {
    const { receiver, id } = (item ?? {}) as { readonly receiver?: unknown; readonly id?: unknown }
    const target = typeof receiver === 'string' ? parseOutboxReceiverKey(receiver) : null
    if (typeof receiver !== 'string' || typeof id !== 'string' || target === null) return { refused: 'OUTBOX_ACK_INVALID' }
    const row = rowAt(receiver, id)
    if (row === undefined || row.ends === null || atMs <= row.ends) {
      const marks = privateMarks === undefined ? [onceMark(['topic', target.topic], { log, domain, map: ['out', receiver], key: id })] : row === undefined ? [] : privateMarks(receiver, id, row, target.topic, log)
      const names = new Set(marks.map(bytesToHex))
      const taken = shown.some(({ from, rows }) => from !== null && from.domain === target.domain && from.scope === (target.logId ?? 'self')
        && rows.some(({ found, path }) => found === 'value' && path.length === 4 && path[0] === 'once' && path[2] === place && names.has(path[3] instanceof Uint8Array ? bytesToHex(path[3]) : String(path[3]))))
      if (!taken) return { refused: 'OUTBOX_ACK_UNVERIFIED' }
    }
    rows.push({ receiver, id })
  }
  return { rows }
}
