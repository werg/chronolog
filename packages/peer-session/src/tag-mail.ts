/**
 * Votes by tag, and halves of the keys for them, over the service (docs/FINALITY.md, "Votes by tag"): for those whom no link leads to.
 *
 * What is in such a frame proves itself: a tag its vote, and two who made a key show each other that it is the same. So the frame has no signature. It only shows the
 * relay whose it is, by the next step of a hash chain that a signed frame anchored (log-signal-frame.ts). The relay gives each recipient
 * its own part and keeps nothing.
 */
import { assertCanonicalCbor, bytesToHex, encodeCanonicalCbor, hexToBytes, isPrincipalId, type CborValue, type PrincipalId } from '@chronolog/canonical'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import type { ConfirmStatus, ConfirmVote, HereMail, LastVote, PairHalf, TaggedVote } from './log-session-tags.js'
import { createSignalChain, LOG_SIGNAL_MAX_FRAME_BYTES, LOG_SIGNAL_MAX_TTL_MS, MAX_CHAIN_STEPS, signLogSignalFrame } from './log-signal-frame.js'
import { LOG_VOTES_TOPIC } from './log-signal-constants.js'

// What the service needs of tags stands here: it loads nothing that only voters use
/** A tag's length: whoever can't look into it has to try, and each try is a message that a device sees fail. */
export const TAG_BYTES = 16
/** What of an id says where it lies. */
export const PLACE_BYTES = 8
export const placeOf = (id: string): string => id.slice(0, 2 * PLACE_BYTES)
/** One recipient's part of a vote: its place, and the tag. */
export const ONE_TAG = PLACE_BYTES + TAG_BYTES
export type TagMail = TaggedVote | PairHalf | LastVote | HereMail | ConfirmVote
const CONFIRM_STATUS: readonly ConfirmStatus[] = ['accepted', 'final', 'refused']
const DOMAIN = 'chronolog/log-tag-mail/v1'
const LIMITS = { maxBytes: LOG_SIGNAL_MAX_FRAME_BYTES, maxDepth: 4, maxArrayItems: 1024, maxMapItems: 0, maxTextBytes: 1024, maxBlobBytes: LOG_SIGNAL_MAX_FRAME_BYTES }
/** What one piece takes besides its bytes, at most. */
const PIECE_BYTES = 256

const pieceOf = (mail: TagMail): CborValue => 'tags' in mail ? [0n, mail.domain, mail.entry, mail.tags]
  : 'said' in mail ? [3n, hexToBytes(mail.to), BigInt(mail.from), mail.said]
  : 'box' in mail ? [1n, hexToBytes(mail.from), hexToBytes(mail.to), mail.box, mail.confirms, mail.waits]
  : 'fact' in mail ? [4n, hexToBytes(mail.from), hexToBytes(mail.to), mail.domain, mail.fact, mail.reply === null ? null : [BigInt(CONFIRM_STATUS.indexOf(mail.reply.status)), mail.reply.tag]]
  : [2n, hexToBytes(mail.from), hexToBytes(mail.to), mail.domain, mail.last === null ? null : [mail.last.copy, mail.last.tag], mail.waits]
function mailOf(piece: CborValue): TagMail {
  const bytes = (x: CborValue | undefined): Uint8Array => { if (!(x instanceof Uint8Array)) throw new Error('TAG_MAIL_INVALID'); return x }
  const id = (x: CborValue | undefined): PrincipalId => { const hex = bytesToHex(bytes(x)); if (!isPrincipalId(hex)) throw new Error('TAG_MAIL_INVALID'); return hex }
  if (Array.isArray(piece)) {
    const [kind, a, b, c, d, e] = piece as readonly CborValue[]
    if (kind === 0n && piece.length === 4 && typeof a === 'string' && bytes(c).length % ONE_TAG === 0) return { domain: a, entry: bytes(b), tags: bytes(c) }
    if (kind === 3n && piece.length === 4 && typeof b === 'bigint' && b >= 0n && b <= BigInt(Number.MAX_SAFE_INTEGER)) return { to: id(a), from: Number(b), said: bytes(c) }
    if (kind === 1n && piece.length === 6 && typeof e === 'boolean') return { from: id(a), to: id(b), box: bytes(c), confirms: d === null ? null : bytes(d), waits: e }
    if (kind === 2n && piece.length === 6 && typeof c === 'string' && (d === null || (Array.isArray(d) && d.length === 2)) && typeof e === 'boolean') {
      return { from: id(a), to: id(b), domain: c, last: d === null ? null : { copy: bytes((d as readonly CborValue[])[0]), tag: bytes((d as readonly CborValue[])[1]) }, waits: e }
    }
    if (kind === 4n && piece.length === 6 && typeof c === 'string' && bytes(d).length === 32) {
      if (e === null) return { from: id(a), to: id(b), domain: c, fact: d as Uint8Array, reply: null }
      if (Array.isArray(e) && e.length === 2) {
        const [st, tag] = e as readonly CborValue[]
        const status = typeof st === 'bigint' ? CONFIRM_STATUS[Number(st)] : undefined
        if (status !== undefined && bytes(tag).length === TAG_BYTES) return { from: id(a), to: id(b), domain: c, fact: d as Uint8Array, reply: { status, tag: tag as Uint8Array } }
      }
    }
  }
  throw new Error('TAG_MAIL_INVALID')
}

/** Pieces by themselves, as the relay hands them out. */
export const packTagMail = (mail: readonly TagMail[]): Uint8Array => encodeCanonicalCbor(mail.map(pieceOf))
export function openTagMail(bytes: unknown): readonly TagMail[] {
  const mail = bytes instanceof Uint8Array ? assertCanonicalCbor(bytes, LIMITS) : null
  if (!Array.isArray(mail)) throw new Error('TAG_MAIL_INVALID')
  return (mail as readonly CborValue[]).map(mailOf)
}

export interface TagMailFrame { readonly author: PrincipalId; readonly session: string; readonly step: number; readonly value: Uint8Array; readonly mail: readonly TagMail[] }
export const encodeTagMail = (logId: string, { author, session, step, value, mail }: TagMailFrame): Uint8Array =>
  encodeCanonicalCbor([4n, DOMAIN, logId, hexToBytes(author), hexToBytes(session), BigInt(step), value, mail.map(pieceOf)])
/** Whether `bytes` are such a frame: an array of 8 whose first item is 4. */
export const isTagMail = (bytes: Uint8Array): boolean => bytes instanceof Uint8Array && bytes[0] === 0x88 && bytes[1] === 0x04
export function decodeTagMail(logId: string, bytes: Uint8Array): TagMailFrame {
  const f = assertCanonicalCbor(bytes, LIMITS)
  if (!Array.isArray(f) || f.length !== 8) throw new Error('TAG_MAIL_INVALID')
  const [version, domain, log, author, session, step, value, mail] = f as readonly CborValue[]
  if (version !== 4n || domain !== DOMAIN || log !== logId || !(author instanceof Uint8Array) || author.length !== 32 || !(session instanceof Uint8Array) || session.length !== 16 ||
    typeof step !== 'bigint' || step < 1n || step > BigInt(MAX_CHAIN_STEPS) || !(value instanceof Uint8Array) || value.length !== 32 || !Array.isArray(mail)) throw new Error('TAG_MAIL_INVALID')
  return { author: bytesToHex(author) as PrincipalId, session: bytesToHex(session), step: Number(step), value, mail: (mail as readonly CborValue[]).map(mailOf) }
}

/** By recipient: who has a tag gets the vote with that one, and all else goes to whom it is for. By the place of its id (`placeOf`). */
export function sortTagMail(mail: readonly TagMail[]): ReadonlyMap<string, readonly TagMail[]> {
  const out = new Map<string, TagMail[]>(), add = (place: string, one: TagMail) => { const theirs = out.get(place); if (theirs === undefined) out.set(place, [one]); else theirs.push(one) }
  for (const one of mail) {
    if (!('tags' in one)) { add(placeOf(one.to), one); continue }
    for (let at = 0; at < one.tags.length; at += ONE_TAG) {
      const tags = one.tags.subarray(at, at + ONE_TAG)
      add(bytesToHex(tags.subarray(0, PLACE_BYTES)), { ...one, tags })
    }
  }
  return out
}

export interface TagMailerHost {
  readonly logId: string
  readonly identity: LogPrincipalIdentity
  now(): number
  /** Give the relay a frame, for all or for one. */
  relay(frame: Uint8Array, to: PrincipalId | null): Promise<void>
}

/** Sends what this device has for others through the relay, one frame at a time: what comes meanwhile goes into the next. */
export class TagMailer {
  readonly #host: TagMailerHost
  readonly #session = globalThis.crypto.getRandomValues(new Uint8Array(16))
  #seq = 0
  #chain: { readonly values: readonly Uint8Array[]; readonly untilMs: number; step: number } | null = null
  #waiting: TagMail[] = []
  #sends: Promise<void> | null = null

  constructor(host: TagMailerHost) { this.#host = host }

  send(mail: readonly TagMail[]): void {
    this.#waiting.push(...mail)
    this.#sends ??= this.#run().finally(() => { this.#sends = null })
  }
  /** Until nothing is on its way. */
  async settled(): Promise<void> { while (this.#sends !== null) await this.#sends }

  async #run(): Promise<void> {
    while (this.#waiting.length > 0) {
      let bytes = PIECE_BYTES, n = 0
      for (; n < this.#waiting.length && n < LIMITS.maxArrayItems; n++) {
        const one = this.#waiting[n]!
        bytes += PIECE_BYTES + ('tags' in one ? one.entry.length + one.tags.length : 'box' in one ? one.box.length : 'said' in one ? one.said.length : 0)
        if (n > 0 && bytes > LOG_SIGNAL_MAX_FRAME_BYTES) break
      }
      const mail = this.#waiting.splice(0, n)
      // A relay that lost the chain gets a new one. Whatever else is wrong, whoever lacks a vote asks for it, and a half of a key is sent again
      try { await this.#give(mail) } catch { this.#chain = null; await this.#give(mail).catch(() => { this.#chain = null }) }
    }
  }

  async #give(mail: readonly TagMail[]): Promise<void> {
    const { logId, identity } = this.#host, now = this.#host.now()
    let chain = this.#chain
    if (chain === null || chain.step >= MAX_CHAIN_STEPS || chain.untilMs <= now) {
      const values = createSignalChain(MAX_CHAIN_STEPS), issuedAtMs = now, session = bytesToHex(this.#session)
      const anchor = signLogSignalFrame(identity.signingSeed, {
        logId, author: identity.id, session, seq: ++this.#seq, issuedAtMs, expiresAtMs: issuedAtMs + LOG_SIGNAL_MAX_TTL_MS, topic: LOG_VOTES_TOPIC, to: identity.id,
        body: { kind: 'clear', text: '' }, chain: { head: bytesToHex(values[0]!), steps: MAX_CHAIN_STEPS, stepMs: 0 },
      })
      await this.#host.relay(anchor.bytes, identity.id)
      // Its last seconds are not used: a frame on its way would come too late
      this.#chain = chain = { values, untilMs: issuedAtMs + LOG_SIGNAL_MAX_TTL_MS - 20_000, step: 0 }
    }
    const step = ++chain.step
    await this.#host.relay(encodeTagMail(logId, { author: identity.id, session: bytesToHex(this.#session), step, value: chain.values[step]!, mail }), null)
  }
}
