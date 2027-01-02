/**
 * Matching and scoring between two devices of a log (docs/HOMOMORPHIC.md §10.5), through the topic `match` and its program (rust/he/match-program).
 *
 * The answerer offers items of a shape. The asker seals a query to the offer's key, as content of an entry that the answerer reads when it likes; the
 * answerer counts its answers in the log, and once that count is final sends them, sealed to a key that the asker put in the query. Neither needs the
 * other to be online, and whoever runs the log's service, or reads the log, sees who asks whom, when, and how many items: never the query, the items
 * or the scores.
 *
 * ```ts
 * // the answerer's devices, with a secret of 32 bytes that they share
 * const bob = new MatchAnswerer({ he, log, secret, offerer: bobsDevice, shape, items })
 * await bob.offer({ cap: 8, all: 64, by: [otherDevice] })
 * await bob.serve()                                  // whenever it likes: one pass over the open asks
 * // the asker
 * const ann = new MatchAsker({ he, log, store })
 * const ask = await ann.ask(bobsDevice, { query, asked: [0, 3] })
 * await ann.result(ask)                              // { kind: 'scores', scores: [..] } once it is answered
 * ```
 *
 * What each does next with an ask is decided by `match-step.ts`, which match-step.tla.ts checks with two devices and restarts.
 */
import { type CborValue, concatBytes, encodeCanonicalCbor, equalBytes, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { aes256GcmOpenSync, aes256GcmSealSync, generateMlKemKeyPair, hkdfSha256, MLKEM_ENCAPSULATED_KEY_BYTES, mlkemOpenBase, mlkemSealBase } from '@chronolog/crypto'
import { computeBlobDagHash } from '@chronolog/records'
import { anyBytes, b32, decode, decodeValue, encode, hex, list, map, type Of, rising, uint } from './codec.js'
import type { He } from './he.js'
import type { SecretStore } from './keyholder.js'
import { answererDoes, type AnswererMove, askerDoes } from './match-step.js'
import { HeError } from './module.js'
import { H } from './names.js'
import { MatchShape } from './records.js'

/** The topic that the program `match` is bound to. */
export const MATCH_TOPIC = 'match'

/** What the two sides need of a log: the seam between a session and these, for an app or a command line. */
export interface MatchLog {
  /** The id of this device, as the log has it in `author`. */
  readonly me: Uint8Array
  /** Sends an entry of the topic `match` that declares `content`. **Content is with the log's service once it is sent**, whether the program takes the entry or not. */
  post(entry: Uint8Array, content: readonly Uint8Array[]): Promise<void>
  /** What a query of the topic answers at the final cut, or `null` while nothing of it is final. */
  final(name: string, ask: Uint8Array): Promise<Uint8Array | null>
  /** Content by its file (the root of its blob DAG), or `null` while it isn't here. */
  content(file: Uint8Array): Promise<Uint8Array | null>
}

/** The config to bind the program with: how long a period of counting is, and how long an ask can be counted. */
export function matchConfig({ periodMs, lifeMs }: { readonly periodMs: number; readonly lifeMs: number }): Uint8Array {
  return encodeCanonicalCbor([BigInt(periodMs), BigInt(lifeMs)])
}

/** An offer as the log has it. */
export interface MatchOffer {
  readonly nonce: Uint8Array
  readonly shape: MatchShape
  /** Answers to one asking device, and to all of them, in one period. */
  readonly cap: number
  readonly all: number
  /** The ML-KEM-768 key that queries are sealed to. */
  readonly ek: Uint8Array
  /** The devices that answer for it beside the one that offered it. */
  readonly by: readonly Uint8Array[]
}

/** What an ask came to, for its asker. */
export type MatchResult =
  | { readonly kind: 'waiting' }
  | { readonly kind: 'scores'; readonly scores: readonly bigint[] }
  /** `budget`, `late`, `offer`, `unreadable` and `shape` are the log's; `broken`: the answers don't open, which only the answerer can have made so. */
  | { readonly kind: 'refused'; readonly reason: string }
  /** The scores were handed out before, and this device keeps them no longer. */
  | { readonly kind: 'given' }
  /** The log has no such ask: it was cleared, or it never was. */
  | { readonly kind: 'none' }

// ---- the wire ----

/** Nothing of it is final yet: whoever asked does nothing now. */
class Pending extends Error {}
const Envelope = map({ query: anyBytes, asked: rising(uint(4095), n => n), reply: b32 })
const Kept = map({ seed: b32, reply: b32, asked: rising(uint(4095), n => n), shape: anyBytes })
const Answers = list(anyBytes, 1, 4096)
const ASK_INFO = utf8('chronolog/match/v1/ask')
const fileOf = (content: Uint8Array): Uint8Array => hexToBytes(computeBlobDagHash(content))
const askAad = (asker: Uint8Array, answerer: Uint8Array, nonce: Uint8Array): Uint8Array => H('match-ask', asker, answerer, nonce)
const replyKey = (reply: Uint8Array, ask: Uint8Array): Uint8Array => hkdfSha256(reply, ask, utf8('chronolog/match/v1/answer'), 32)
const secretName = (ask: Uint8Array): string => `match/${hex(ask)}`

async function read(log: MatchLog, table: string, ...keys: readonly Uint8Array[]): Promise<CborValue | null> {
  const bytes = await log.final('match/read/1', encodeCanonicalCbor([table, ...keys]))
  if (bytes === null) throw new Pending()
  return bytes.length === 0 ? null : decodeValue(bytes)
}
const items = (value: CborValue | null): readonly CborValue[] => Array.isArray(value) ? value as readonly CborValue[] : []
const bytesAt = (value: CborValue | null, at: number): Uint8Array => items(value)[at] as Uint8Array

async function offerOf(log: MatchLog, answerer: Uint8Array): Promise<MatchOffer | null> {
  const row = items(await read(log, 'offer', answerer))
  if (row.length === 0) return null
  const [nonce, shape, cap, all, ek, by] = row as [Uint8Array, Uint8Array, bigint, bigint, Uint8Array, readonly Uint8Array[]]
  return { nonce, shape: decode(MatchShape, shape), cap: Number(cap), all: Number(all), ek, by }
}

/** What the log has of an ask: its row, and its answer or refusal. */
async function askOf(log: MatchLog, ask: Uint8Array): Promise<{ readonly asker: Uint8Array; readonly nonce: Uint8Array; readonly answer: Uint8Array | null; readonly refused: string | null } | null> {
  const row = await read(log, 'ask', ask)
  if (row === null) return null
  const answer = await read(log, 'answer', ask), refused = await read(log, 'refused', ask)
  return { asker: bytesAt(row, 0), nonce: bytesAt(row, 2), answer: answer as Uint8Array | null, refused: refused as string | null }
}

// ---- the answerer ----

export interface MatchAnswererOptions {
  readonly he: He
  readonly log: MatchLog
  /** 32 bytes that the devices which answer for the offer have, and nobody else. The offer's key and the coins of the answers follow from it. */
  readonly secret: Uint8Array
  /** The device that makes the offer. The others answer for it once it names them in `by`. */
  readonly offerer: Uint8Array
  readonly shape: MatchShape
  /** Up to `blocks·d` entries, each at most `most`. Other items are another answerer: make a new one and offer again. */
  readonly items: Int32Array
}

/** What a pass did with an open ask. `wait` also where its query isn't here yet. */
export interface Served { readonly ask: Uint8Array; readonly did: AnswererMove }

type Opened = { readonly n: number; readonly file: Uint8Array } | { readonly reason: 'unreadable' | 'shape' }

export class MatchAnswerer {
  readonly #o: MatchAnswererOptions
  readonly #seed: Uint8Array
  /** The nonce of the offer of these items. */
  readonly nonce: Uint8Array
  /** In memory alone: what a restart forgets does no harm (match-step.tla.ts). */
  readonly #opened = new Map<string, Opened>()
  readonly #sent = new Set<string>()

  constructor(options: MatchAnswererOptions) {
    if (options.secret.length !== 32) throw new RangeError('MATCH_SECRET: 32 bytes')
    this.#o = options
    this.#seed = hkdfSha256(options.secret, new Uint8Array(0), utf8('chronolog/match/v1/ek'), 64)
    // Other items, another nonce, so that no coins are used with two of them
    const shape = encode(MatchShape, options.shape)
    this.nonce = hkdfSha256(options.secret, sha256Sync(encodeCanonicalCbor([shape, [...options.items].map(BigInt)])), utf8('chronolog/match/v1/offer'), 32)
    // What the answers would refuse
    options.he.matchBounds(options.shape)
  }

  /** The key that queries are sealed to. */
  get ek(): Uint8Array { return generateMlKemKeyPair(this.#seed).publicKey }

  /** Offers the items, on the offering device. It stands in the place of an offer before, whose open asks are refused then. */
  async offer({ cap, all, by = [] }: { readonly cap: number; readonly all: number; readonly by?: readonly Uint8Array[] }): Promise<void> {
    if (!equalBytes(this.#o.log.me, this.#o.offerer)) throw new Error('MATCH_NOT_OFFERER: only the device that offers')
    const entry = encodeCanonicalCbor(['offer', this.nonce, encode(MatchShape, this.#o.shape), BigInt(cap), BigInt(all), this.ek, [...by]])
    await this.#o.log.post(entry, [])
  }
  async withdraw(): Promise<void> {
    await this.#o.log.post(encodeCanonicalCbor(['withdraw']), [])
  }

  /** One pass over the offer's open asks, as the log has them final. Call it as often as it likes, on any of the devices. */
  async serve(): Promise<readonly Served[]> {
    const { log } = this.#o, done: Served[] = []
    try {
      const open = await log.final('match/open/1', encodeCanonicalCbor(this.#o.offerer))
      if (open === null) return done
      const offer = await offerOf(log, this.#o.offerer)
      for (const ask of decodeValue(open) as readonly Uint8Array[]) done.push({ ask, did: await this.#step(ask, offer) })
    } catch (error) { if (!(error instanceof Pending)) throw error }
    return done
  }

  async #step(ask: Uint8Array, offer: MatchOffer | null): Promise<AnswererMove> {
    const { log } = this.#o, key = hex(ask), at = await askOf(log, ask)
    if (at === null) return 'leave'
    const opened = this.#opened.get(key), gone = offer === null || !equalBytes(offer.nonce, at.nonce), counted = await read(log, 'count', ask)
    const does = answererDoes({
      closed: at.answer !== null || at.refused !== null,
      offer: gone ? 'gone' : equalBytes(offer.nonce, this.nonce) ? 'mine' : 'current',
      opened: opened === undefined ? 'no' : 'reason' in opened ? 'bad' : 'good',
      counted: counted !== null ? 'final' : this.#sent.has(key) ? 'sent' : 'no',
    })
    if (does === 'open') {
      const content = await log.content(ask)
      if (content === null) return 'wait'
      this.#opened.set(key, await this.#open(ask, at.asker, content))
    } else if (does === 'refuse') {
      const reason = gone || opened === undefined || !('reason' in opened) ? 'offer' : opened.reason
      await log.post(encodeCanonicalCbor(['refuse', ask, reason]), [])
    } else if (does === 'count') {
      this.#sent.add(key)
      await log.post(encodeCanonicalCbor(['count', ask, BigInt((opened as { n: number }).n)]), [])
    } else if (does === 'answer') {
      const { file } = opened as { file: Uint8Array }
      await log.post(encodeCanonicalCbor(['answer', ask, fileOf(file)]), [file])
    }
    return does
  }

  /** The query, and the answers to it sealed, in memory until the count is final. What doesn't open or fit is a reason to refuse. */
  async #open(ask: Uint8Array, asker: Uint8Array, content: Uint8Array): Promise<Opened> {
    const { he, shape } = this.#o
    let envelope: Of<typeof Envelope>
    try {
      const enc = content.subarray(0, MLKEM_ENCAPSULATED_KEY_BYTES), sealed = content.subarray(MLKEM_ENCAPSULATED_KEY_BYTES)
      envelope = decode(Envelope, await mlkemOpenBase(this.#seed, enc, sealed, ASK_INFO, askAad(asker, this.#o.offerer, this.nonce)))
    } catch { return { reason: 'unreadable' } }
    const coins = hkdfSha256(this.#o.secret, concatBytes(ask, this.nonce), utf8('chronolog/match/v1/coins'), 32)
    let answers: readonly Uint8Array[]
    try { answers = he.matchAnswer({ shape, query: envelope.query, items: this.#o.items, asked: envelope.asked, coins }) } catch (error) {
      if (error instanceof HeError) return { reason: 'shape' }
      throw error
    }
    // The same answers give the same bytes, whichever device seals them and how often
    const plain = encode(Answers, answers), key = replyKey(envelope.reply, ask), nonce = sha256Sync(plain).subarray(0, 12)
    return { n: answers.length, file: concatBytes(nonce, aes256GcmSealSync(key, nonce, ask, plain)) }
  }
}

// ---- the asker ----

export interface MatchAskerOptions {
  readonly he: He
  readonly log: MatchLog
  /** Where the key of each ask is kept until its answers are opened. */
  readonly store: SecretStore
}

export class MatchAsker {
  readonly #o: MatchAskerOptions
  /** What was handed out, in memory until `clear`. */
  readonly #given = new Map<string, MatchResult>()
  constructor(options: MatchAskerOptions) { this.#o = options }

  /** The answerer's offer as the log has it final, or `null`. */
  async offerOf(answerer: Uint8Array): Promise<MatchOffer | null> {
    try { return await offerOf(this.#o.log, answerer) } catch (error) {
      if (error instanceof Pending) return null
      throw error
    }
  }

  /**
   * Asks for a score of `query` with each item `asked` (strictly rising, below `blocks`). A key is drawn for this ask alone; only its seed is kept,
   * in the store, and deleted before any score is handed out. Gives the ask's id.
   */
  async ask(answerer: Uint8Array, { query, asked }: { readonly query: Int32Array; readonly asked: readonly number[] }): Promise<Uint8Array> {
    const { he, log, store } = this.#o, offer = await this.offerOf(answerer)
    if (offer === null) throw new Error('MATCH_NO_OFFER')
    const seed = globalThis.crypto.getRandomValues(new Uint8Array(32)), reply = globalThis.crypto.getRandomValues(new Uint8Array(32))
    const { publicKey } = he.keygen({ set: 'B12', t: offer.shape.t, seed })
    const envelope = encode(Envelope, { query: he.matchQuery({ shape: offer.shape, publicKey, query }), asked, reply })
    const { encapsulatedKey, ciphertext } = await mlkemSealBase(offer.ek, envelope, ASK_INFO, askAad(log.me, answerer, offer.nonce))
    const content = concatBytes(encapsulatedKey, ciphertext), ask = fileOf(content)
    // First the key: an ask that is answered and can't be opened is lost, and one that was never sent costs nothing
    store.set(secretName(ask), encode(Kept, { seed, reply, asked, shape: encode(MatchShape, offer.shape) }))
    await log.post(encodeCanonicalCbor(['ask', answerer, offer.nonce, ask]), [content])
    return ask
  }

  /** What the ask came to. The scores are handed out once the key that opened them is gone. */
  async result(ask: Uint8Array): Promise<MatchResult> {
    try { return await this.#result(ask) } catch (error) {
      if (error instanceof Pending) return { kind: 'waiting' }
      throw error
    }
  }
  async #result(ask: Uint8Array): Promise<MatchResult> {
    const { log, store } = this.#o, name = secretName(ask), at = await askOf(log, ask)
    if (at === null) return this.#given.get(hex(ask)) ?? { kind: 'none' }
    let worked: MatchResult | undefined = this.#given.get(hex(ask))
    // At most: open, forget, give
    for (let step = 0; step < 3; step++) {
      const kept = store.get(name)
      const does = askerDoes({ final: at.answer !== null ? 'answer' : at.refused !== null ? 'refused' : 'nothing', key: kept !== undefined, scored: worked !== undefined })
      if (does === 'wait') return { kind: 'waiting' }
      if (does === 'open') worked = await this.#open(ask, at.answer!, decode(Kept, kept!))
      else if (does === 'forget') store.delete(name)
      else {
        const given = worked ?? (at.refused !== null ? { kind: 'refused', reason: at.refused } as const : { kind: 'given' } as const)
        this.#given.set(hex(ask), given)
        return given
      }
    }
    throw new Error('MATCH_ASKER_STEPS')
  }

  async #open(ask: Uint8Array, file: Uint8Array, kept: { readonly seed: Uint8Array; readonly reply: Uint8Array; readonly asked: readonly number[]; readonly shape: Uint8Array }): Promise<MatchResult> {
    const { he, log } = this.#o, content = await log.content(file)
    if (content === null) throw new Pending()
    try {
      const plain = aes256GcmOpenSync(replyKey(kept.reply, ask), content.subarray(0, 12), ask, content.subarray(12))
      const shape = decode(MatchShape, kept.shape), { secretKey } = he.keygen({ set: 'B12', t: shape.t, seed: kept.seed })
      const opened = he.matchOpen({ shape, secretKey, answers: decode(Answers, plain), asked: kept.asked })
      return { kind: 'scores', scores: opened.map(o => o.score) }
    } catch { return { kind: 'refused', reason: 'broken' } }
  }

  /** Takes a closed ask out of the log, and out of this device. */
  async clear(ask: Uint8Array): Promise<void> {
    this.#o.store.delete(secretName(ask))
    this.#given.delete(hex(ask))
    await this.#o.log.post(encodeCanonicalCbor(['clear', ask]), [])
  }
}
