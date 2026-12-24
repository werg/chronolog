/**
 * Votes by tag, in a session (docs/FINALITY.md, "Votes by tag"): the keys this device shares with the other voters, whom its votes go to with a tag
 * for each, and what it passes on for others.
 */
import { bytesToHex, concatBytes, hexToBytes, type PrincipalId } from '@chronolog/canonical'
import { decodeAnyEntry, entryCopy, entryId, entryRoot, type LogEntry } from '@chronolog/kernel'
import { idBefore } from './entry-log.js'
import { PairKeys, type PairKeysHost, type PairMessage } from './pair-keys.js'
import { ONE_TAG, PLACE_BYTES, placeOf, type TagMail } from './tag-mail.js'
import { passOn } from './vote-spread.js'

/** A vote with the tags for some of those it is for: of each its place on the ring, 8 bytes, and the tag. */
export interface TaggedVote { readonly domain: string; readonly entry: Uint8Array; readonly tags: Uint8Array }
/** Half of what makes a key for two (`PairKeys`), on its way from one to the other. */
export interface PairHalf extends PairMessage { readonly from: PrincipalId; readonly to: PrincipalId }
/** A link as votes by tag use it. `peer`: the device it goes to. */
export interface TagLink {
  readonly peer: PrincipalId
  sendTagged(vote: TaggedVote): void
  sendPair(half: PairHalf): void
}
/** The service's relay as votes by tag use it, for those whom no link leads to. */
export interface TagRelay {
  /** The devices that are there now. Whoever asks shows from then on that it is there as well. */
  online(): ReadonlySet<PrincipalId>
  send(mail: readonly TagMail[]): void
}

/** A vote that names places and nothing else is far shorter. */
export const MAX_TAGGED_BYTES = 16_384
/** So long a device waits for the other half of a key before it sends its own, once more or at all. */
const ASK_AGAIN_MS = 5_000
/** What one link may bring in a minute for each voter there is, for this device or for others: more is dropped. */
const VOTES_EACH = 120, HALVES_EACH = 12

export interface SessionTagsHost extends Omit<PairKeysHost, 'wrapKeyOf'> {
  now(): number
  wrapKeyOf(id: PrincipalId): string | undefined
  /** With whom this device decides `domain`, now or soon; none where it has no vote. */
  companions(domain: string): readonly PrincipalId[]
  /** Everybody who votes on something in this log, now or soon: nothing is passed on for others. */
  voters(): ReadonlySet<PrincipalId>
  /** The domains there may be something to decide in. */
  domains(): Iterable<string>
  /** Take votes in whose tags show that their authors made them. */
  take(domain: string, votes: readonly Uint8Array[]): Promise<unknown>
  /** A vote held here, as far as it can be read. */
  vote(domain: string, copy: string): LogEntry | undefined
  /** Its bytes, where it is here at all. */
  bytes(domain: string, copy: string): Uint8Array | undefined
  /** The links there are now. */
  links(): Iterable<TagLink>
  relay(): TagRelay | null
}

interface Budget { fromMs: number; votes: number; halves: number }

export class SessionTags {
  readonly #host: SessionTagsHost
  readonly #keys: PairKeys
  readonly #budgets = new WeakMap<object, Budget>()
  /** When this device last sent somebody its half, or first left it to them to begin. */
  readonly #asked = new Map<PrincipalId, number>()
  /** Tags this device has passed on, by vote: in a mesh the same one may come by two links. Somebody's false tag keeps no right one back. */
  readonly #passed = new Map<string, Set<string>>()

  constructor(host: SessionTagsHost) {
    this.#host = host
    this.#keys = new PairKeys(host)
  }

  /** Have keys with these, as soon as they can be reached. The one with the lower id begins. If it doesn't, it may believe that the two still have one. */
  async prepare(others: Iterable<PrincipalId>): Promise<void> {
    const { identity } = this.#host, now = this.#host.now(), all = [...others].filter(id => id !== identity.id)
    // The others can begin only once they see that this device is there
    if (all.length > 0) this.#host.relay()?.online()
    await this.#keys.open(all)
    for (const other of all) {
      if (this.#keys.has(other)) continue
      const asked = this.#asked.get(other)
      if (asked === undefined && identity.id > other) this.#asked.set(other, now)
      if (asked === undefined ? identity.id > other : asked + ASK_AGAIN_MS > now) continue
      const half = await this.#keys.hello(other)
      if (half !== null && this.#sendHalf({ ...half, from: identity.id, to: other })) this.#asked.set(other, now)
    }
  }

  /** Those of `domain`'s other voters whom a vote reaches by tag now. */
  reaches(domain: string): readonly PrincipalId[] {
    const keyed = this.#host.companions(domain).filter(id => this.#keys.has(id))
    const linked = [...passOn(this.#host.identity.id, this.#peers(), keyed).values()].flat() as PrincipalId[]
    if (linked.length === keyed.length) return linked
    const over = new Set(linked), there = this.#host.relay()?.online()
    return there === undefined ? linked : [...linked, ...keyed.filter(id => !over.has(id) && there.has(id))]
  }

  /** Give a vote of this device to those it decides with. */
  send(domain: string, copy: Uint8Array, entry: Uint8Array): void {
    const tags = new Map(this.reaches(domain).map(id => [placeOf(id), this.#keys.tag(id, copy)!]))
    this.#pass(domain, copy, entry, tags)
  }

  /** What the relay brought, all of it for this device. */
  async receiveMail(from: TagRelay, mail: readonly TagMail[]): Promise<void> {
    for (const one of mail) if ('tags' in one) this.receive(from, one); else await this.receiveHalf(from, one)
  }

  /** A vote a link brought: for this device, for others, or both. */
  receive(from: TagLink | TagRelay, { domain, entry, tags }: TaggedVote): void {
    if (!this.#within(from, 'votes', VOTES_EACH) || entry.length > MAX_TAGGED_BYTES || tags.length % ONE_TAG !== 0) return
    let read: ReturnType<typeof decodeAnyEntry>
    try { read = decodeAnyEntry(entry) } catch { return }
    const by = bytesToHex(read.head.by) as PrincipalId, voters = this.#host.voters(), own = placeOf(this.#host.identity.id), places = new Set([...voters].map(placeOf))
    if (!voters.has(by) || by === this.#host.identity.id || 'sealing' in read || read.seal !== null) return
    const copy = entryCopy(entryId(read.head, entryRoot(read.seed, read.parts)), null), rest = new Map<string, Uint8Array>()
    for (let at = 0; at < tags.length; at += ONE_TAG) {
      const place = bytesToHex(tags.subarray(at, at + PLACE_BYTES)), tag = tags.subarray(at + PLACE_BYTES, at + ONE_TAG)
      if (place !== own) { if (places.has(place)) rest.set(place, tag) } else if (this.#host.companions(domain).includes(by) && this.#keys.holds(by, copy, tag)) this.#take(domain, entry)
    }
    this.#pass(domain, copy, entry, rest)
  }

  /** Half of a key, for this device or for somebody further on. */
  async receiveHalf(from: TagLink | TagRelay, half: PairHalf): Promise<void> {
    const voters = this.#host.voters(), { id } = this.#host.identity
    if (!this.#within(from, 'halves', HALVES_EACH) || !voters.has(half.from) || !voters.has(half.to) || half.from === id) return
    if (half.to !== id) { this.#sendHalf(half); return }
    const answer = await this.#keys.take(half.from, half)
    if (answer !== null) this.#sendHalf({ ...answer, from: id, to: half.from })
  }

  /** Votes whose tags were right, by domain, to be taken in together: many come at once. */
  readonly #came = new Map<string, Uint8Array[]>()
  #takes = false
  #take(domain: string, entry: Uint8Array): void {
    this.#came.set(domain, [...this.#came.get(domain) ?? [], entry])
    if (this.#takes) return
    this.#takes = true
    void (async () => {
      // What comes meanwhile is put in at the end, and so walked as well
      for (const [on, votes] of this.#came) {
        this.#came.delete(on)
        await this.#host.take(on, votes)
      }
    })().catch(() => { this.#came.clear() }).finally(() => { this.#takes = false })
  }

  /** Those with whom this device settles something by tag, itself among them. */
  settling(): readonly PrincipalId[] {
    const others = [...this.#host.domains()].flatMap(domain => this.#host.companions(domain))
    return others.length === 0 ? [] : [this.#host.identity.id, ...others]
  }

  /** Of these votes, those that `peer` needs from this device: whoever settles the domain with it got the ones without a signature by tag, and asks for one it misses. */
  lacks(domain: string, copies: readonly string[], peer: PrincipalId | undefined): readonly string[] {
    if (peer === undefined || !this.#host.companions(domain).includes(peer)) return copies
    return copies.filter(copy => { const bytes = this.#host.bytes(domain, copy); return bytes === undefined || decodeAnyEntry(bytes).seal !== null })
  }

  /** The votes right before these that this device lacks, where some come by tag. */
  missed(domain: string, copies: readonly string[]): string[] {
    if (this.#host.companions(domain).length === 0) return []
    return copies.flatMap(copy => {
      const vote = this.#host.vote(domain, copy), after = vote === undefined ? null : idBefore(vote), before = after === null ? null : bytesToHex(after)
      return before === null || this.#host.bytes(domain, before) !== undefined ? [] : [before]
    })
  }

  #peers(): PrincipalId[] { return [...new Set([...this.#host.links()].map(link => link.peer))] }
  /** One link to a device, though several of its sessions may be linked: they share what they are told through their store. */
  #linkTo(peer: string): TagLink | undefined { return [...this.#host.links()].find(link => link.peer === peer) }

  #sendHalf(half: PairHalf): boolean {
    const [next] = passOn(this.#host.identity.id, this.#peers(), [half.to]).keys(), link = next === undefined ? undefined : this.#linkTo(next)
    if (link !== undefined) { link.sendPair(half); return true }
    const relay = this.#host.relay()
    if (relay?.online().has(half.to) !== true) return false
    relay.send([half])
    return true
  }

  #pass(domain: string, copy: Uint8Array, entry: Uint8Array, tags: ReadonlyMap<string, Uint8Array>): void {
    const name = (place: string) => place + bytesToHex(tags.get(place)!)
    const id = bytesToHex(copy), passed = this.#passed.get(id) ?? new Set<string>(), to = [...tags.keys()].filter(place => !passed.has(name(place)))
    if (to.length === 0) return
    this.#passed.delete(id)
    this.#passed.set(id, passed)
    if (this.#passed.size > 4_096) this.#passed.delete(this.#passed.keys().next().value!)
    const mailTo = (places: readonly string[]): TaggedVote => {
      for (const place of places) passed.add(name(place))
      return { domain, entry, tags: concatBytes(...places.flatMap(place => [hexToBytes(place), tags.get(place)!])) }
    }
    for (const [peer, places] of passOn(this.#host.identity.id, this.#peers(), to)) this.#linkTo(peer)?.sendTagged(mailTo(places))
    // Nobody linked is closer to these: the relay takes the vote the rest of the way
    const rest = to.filter(place => !passed.has(name(place))), relay = rest.length === 0 ? null : this.#host.relay()
    if (relay === null) return
    const there = new Set([...relay.online()].map(placeOf)), places = rest.filter(place => there.has(place))
    if (places.length > 0) relay.send([mailTo(places)])
  }

  #within(link: object, what: 'votes' | 'halves', each: number): boolean {
    const now = this.#host.now()
    let budget = this.#budgets.get(link)
    if (budget === undefined) this.#budgets.set(link, budget = { fromMs: now, votes: 0, halves: 0 })
    if (now - budget.fromMs >= 60_000 || now < budget.fromMs) { budget.fromMs = now; budget.votes = 0; budget.halves = 0 }
    return budget[what]++ < each * this.#host.voters().size
  }
}
