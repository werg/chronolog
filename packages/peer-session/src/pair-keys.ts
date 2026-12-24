/**
 * The keys that a device shares with each other voter, for a tag of 16 bytes in place of a signature (docs/FINALITY.md, "Votes by tag").
 *
 * Each of the two makes one box for the other's wrap key, which the log's authority names, and the key comes out of both. Only the holder of
 * a wrap key learns what is in a box for it. So whoever tags something with the key is one of the two, though nothing here is signed, and a box that
 * somebody else sent in their name gives a key that neither uses: the other's tag over both boxes (`confirms`) shows that both have the same one.
 */
import { bytesToHex, concatBytes, equalBytes, hexToBytes, utf8, type PrincipalId } from '@chronolog/canonical'
import { hkdfSha256, hmacSha256Sync, hpkeReceiveExportBase, hpkeSendExportBase } from '@chronolog/crypto'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import type { BytesStore } from '@chronolog/records'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import { TAG_BYTES } from './tag-mail.js'

const BOX_BYTES = 1088
const INFO = 'chronolog/pair/v1'

/** What one of the two sends the other: its box, once it has the other's a tag that shows it, and whether it still waits for such a tag. */
export interface PairMessage { readonly box: Uint8Array; readonly confirms: Uint8Array | null; readonly waits: boolean }
/** So often a device answers the same box of somebody with whom it comes to no common key, as where one of them doesn't know the other's present wrap key yet. */
const MOST_ANSWERS = 8

interface Box { readonly box: Uint8Array; readonly secret: Uint8Array }
/** A key, and the other's box that is in it. */
interface Shared { readonly theirs: Box; readonly key: Uint8Array }
interface Pair {
  readonly wrapKeyHex: string
  /** This device's box for the other. */
  readonly mine: Box
  /** The key that the other has too, as its tag showed. */
  sure: Shared | null
  /** One that it hasn't shown yet: its box is new, since it started anew, or somebody else's. */
  next: Shared | null
  answers: number
}

export interface PairKeysHost {
  readonly logId: string
  readonly identity: Pick<LogPrincipalIdentity, 'id' | 'wrapPublicKey' | 'wrapSecretKey'>
  /** Without one the keys last as long as the session. */
  readonly store: BytesStore | null
  /** The wrap key that the log names for a principal, in hex. */
  wrapKeyOf(id: PrincipalId): string | undefined
}

export class PairKeys {
  readonly #host: PairKeysHost
  readonly #pairs = new Map<PrincipalId, Promise<Pair | null>>()
  readonly #ready = new Map<PrincipalId, Uint8Array>()

  constructor(host: PairKeysHost) { this.#host = host }

  /** What to send `other`, or null while the log names no wrap key of its. */
  async hello(other: PrincipalId): Promise<PairMessage | null> {
    const pair = await this.#pair(other)
    if (pair === null) return null
    const shared = pair.next ?? pair.sure
    return { box: pair.mine.box, confirms: shared === null ? null : shows(this.#host.identity.id, shared), waits: pair.next !== null || pair.sure === null }
  }

  /** What `other` sent, or somebody in its name. The answer is what to send back, or null where the other needs nothing. */
  async take(other: PrincipalId, { box, confirms, waits }: PairMessage): Promise<PairMessage | null> {
    if (box.length !== BOX_BYTES || (confirms !== null && confirms.length !== TAG_BYTES)) return null
    const pair = await this.#pair(other)
    if (pair === null) return null
    const showsIt = (shared: Shared) => confirms !== null && equalBytes(confirms, shows(other, shared))
    if (pair.sure !== null && equalBytes(pair.sure.theirs.box, box)) { if (showsIt(pair.sure)) pair.next = null } else {
      if (pair.next === null || !equalBytes(pair.next.theirs.box, box)) {
        const { identity } = this.#host
        const theirs = { box, secret: await hpkeReceiveExportBase(identity.wrapSecretKey, identity.wrapPublicKey, box, this.#info(other, identity.id), utf8('pair'), 32) }
        pair.next = { theirs, key: this.#keyOf(other, pair, theirs) }
        pair.answers = 0
      }
      if (showsIt(pair.next)) {
        this.#ready.set(other, pair.next.key)
        pair.sure = pair.next
        pair.next = null
        pair.answers = 0
        await this.#keep(other, pair, pair.sure)
      }
    }
    if (!waits || (pair.next !== null && pair.answers++ >= MOST_ANSWERS)) return null
    return this.hello(other)
  }

  /** Whether the two can tag what they send each other. */
  has(other: PrincipalId): boolean { return this.#ready.has(other) }
  /** The tag on `what` for `other` under a named use, or null while the two have no key. */
  tagFor(other: PrincipalId, use: 'confirm', what: Uint8Array): Uint8Array | null {
    const key = this.#ready.get(other)
    return key === undefined ? null : tagOf(key, use, what)
  }
  /** Whether `other` tagged `what` under `use` for this device. */
  holdsFor(other: PrincipalId, use: 'confirm', what: Uint8Array, tag: Uint8Array): boolean {
    const own = this.tagFor(other, use, what)
    return own !== null && tag.length === TAG_BYTES && equalBytes(own, tag)
  }
  /** The tag on an entry's copy for `other`, or null while the two have no key. */
  tag(other: PrincipalId, copy: Uint8Array): Uint8Array | null {
    const key = this.#ready.get(other)
    return key === undefined ? null : tagOf(key, 'vote', copy)
  }
  /** Whether `other` tagged this copy for this device. The copy names its author, so one of this device's own is none of the other's. */
  holds(other: PrincipalId, copy: Uint8Array, tag: Uint8Array): boolean {
    const own = this.tag(other, copy)
    return own !== null && tag.length === TAG_BYTES && equalBytes(own, tag)
  }

  /** Read the keys made before with these. */
  async open(others: Iterable<PrincipalId>): Promise<void> { await Promise.all([...others].map(other => this.#pair(other))) }

  #info(from: PrincipalId, to: PrincipalId): Uint8Array { return encodeKernelCbor([INFO, hexToBytes(this.#host.logId), hexToBytes(from), hexToBytes(to)]) }

  /** Both boxes and both wrap keys are in it, so two who don't mean the same ones have different keys. */
  #keyOf(other: PrincipalId, { mine, wrapKeyHex }: Pick<Pair, 'mine' | 'wrapKeyHex'>, theirs: Box): Uint8Array {
    const { id, wrapPublicKey } = this.#host.identity
    const both = [{ id, ...mine, wrap: wrapPublicKey }, { id: other, ...theirs, wrap: hexToBytes(wrapKeyHex) }].sort((a, b) => (a.id < b.id ? -1 : 1))
    return hkdfSha256(concatBytes(...both.map(b => b.secret)), new Uint8Array(0), encodeKernelCbor([INFO, hexToBytes(this.#host.logId), ...both.flatMap(b => [hexToBytes(b.id), b.wrap, b.box])]), 32)
  }

  #pair(other: PrincipalId): Promise<Pair | null> {
    const wrapKeyHex = other === this.#host.identity.id ? undefined : this.#host.wrapKeyOf(other)
    if (wrapKeyHex === undefined) return Promise.resolve(null)
    const held = this.#pairs.get(other)
    if (held !== undefined) return held.then(pair => (pair?.wrapKeyHex === wrapKeyHex ? pair : this.#begin(other, wrapKeyHex)))
    return this.#begin(other, wrapKeyHex)
  }
  #begin(other: PrincipalId, wrapKeyHex: string): Promise<Pair | null> {
    this.#ready.delete(other)
    const pair = this.#make(other, wrapKeyHex)
    this.#pairs.set(other, pair)
    pair.catch(() => { if (this.#pairs.get(other) === pair) this.#pairs.delete(other) })
    return pair
  }
  async #make(other: PrincipalId, wrapKeyHex: string): Promise<Pair> {
    const stored = await this.#host.store?.get(this.#name(other))
    if (stored != null) {
      const [wrap, box, secret, theirBox, theirSecret] = decodeKernelCbor(stored) as Uint8Array[]
      if (bytesToHex(wrap!) === wrapKeyHex) {
        const mine = { box: box!, secret: secret! }, theirs = { box: theirBox!, secret: theirSecret! }, key = this.#keyOf(other, { mine, wrapKeyHex }, theirs)
        const pair: Pair = { wrapKeyHex, mine, sure: { theirs, key }, next: null, answers: 0 }
        this.#ready.set(other, key)
        return pair
      }
    }
    const { encapsulatedKey, exportedSecret } = await hpkeSendExportBase(hexToBytes(wrapKeyHex), this.#info(this.#host.identity.id, other), utf8('pair'), 32)
    return { mine: { box: encapsulatedKey, secret: exportedSecret }, wrapKeyHex, sure: null, next: null, answers: 0 }
  }
  #name(other: PrincipalId): string { return `pair/${this.#host.logId}/${this.#host.identity.id}/${other}` }
  /** Stored once it is sure. Before that a device that starts anew makes another box, and the other takes it. */
  async #keep(other: PrincipalId, { wrapKeyHex, mine }: Pair, { theirs }: Shared): Promise<void> {
    await this.#host.store?.put(this.#name(other), encodeKernelCbor([hexToBytes(wrapKeyHex), mine.box, mine.secret, theirs.box, theirs.secret]))
  }
}

const tagOf = (key: Uint8Array, use: 'vote' | 'pair' | 'confirm', what: Uint8Array): Uint8Array => hmacSha256Sync(key, concatBytes(utf8(`chronolog/tag/${use}/v1`), what)).subarray(0, TAG_BYTES)
/** Shows that `by` has the key. */
const shows = (by: PrincipalId, { key }: Shared): Uint8Array => tagOf(key, 'pair', hexToBytes(by))
