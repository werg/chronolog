/**
 * Votes by tag, in a session (docs/FINALITY.md, "Votes by tag"): the keys this device shares with the other voters, whom its votes go to with a tag
 * for each, and what it passes on for others.
 */
import { bytesToHex, concatBytes, hexToBytes, sha256Sync, utf8, type PrincipalId } from '@chronolog/canonical'
import { decodeAnyEntry, encodeKernelCbor, entryCopy, entryId, entryRoot, type LogEntry } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { idBefore } from './entry-log.js'
import { voteWeight, type SignerSegment } from './log-anchors.js'
import { PairKeys, type PairKeysHost, type PairMessage } from './pair-keys.js'
import { ONE_TAG, PLACE_BYTES, placeOf, type TagMail } from './tag-mail.js'
import { passOn } from './vote-spread.js'

/** A vote with the tags for some of those it is for: of each its place on the ring, 8 bytes, and the tag. */
export interface TaggedVote { readonly domain: string; readonly entry: Uint8Array; readonly tags: Uint8Array }
/** Half of what makes a key for two (`PairKeys`), on its way from one to the other. */
export interface PairHalf extends PairMessage { readonly from: PrincipalId; readonly to: PrincipalId }
/** The last vote of `from` that only tags show, for one who was away, with the tag for them; null where there is none. `waits`: `from` wants to hear the same from the other. */
export interface LastVote { readonly domain: string; readonly from: PrincipalId; readonly to: PrincipalId; readonly last: { readonly copy: Uint8Array; readonly tag: Uint8Array } | null; readonly waits: boolean }
/** Who said at the call for the period from `from` on that they are there: devices with their numbers (`SessionPresence`). */
export interface SaidHere { readonly from: number; readonly said: Uint8Array }
/** The same for one voter, over the relay. */
export interface HereMail extends SaidHere { readonly to: PrincipalId }
/** What a voter tells a non-voting device (such as a phone) about one entry, by a tag instead of a signature. */
export type ConfirmStatus = 'accepted' | 'final' | 'refused'
/**
 * Cheap confirmation for a non-voter: `reply === null` asks `to` about `fact` in `domain`;
 * `reply !== null` answers with `from`'s tag over its PairKey with `to`. Once more than `liars`
 * weight of the deciding group agrees, at least one honest voter vouches for the outcome.
 */
export interface ConfirmVote {
  readonly domain: string
  readonly from: PrincipalId
  readonly to: PrincipalId
  readonly fact: Uint8Array
  readonly reply: { readonly status: ConfirmStatus; readonly tag: Uint8Array } | null
}
/** The group that decides a fact, and how much weight among them may lie. */
export interface ConfirmGroup { readonly voters: SignerSegment<string>; readonly liars: number }
/** Some who decide together, and what the votes among them have to weigh for that. */
export interface TagGroup { readonly voters: SignerSegment<string>; readonly enough: number }
/** The groups of a domain that this device votes in: those it may still say something in, and all it knows, those of the next period too. */
export interface TagGroups { readonly open: readonly TagGroup[]; readonly all: readonly TagGroup[] }
/** A link as votes by tag use it. `peer`: the device it goes to. */
export interface TagLink {
  readonly peer: PrincipalId
  sendTagged(vote: TaggedVote): void
  sendPair(half: PairHalf): void
  sendLast(last: LastVote): void
  sendHere(here: SaidHere): void
  sendConfirm?(confirm: ConfirmVote): void
  /** Ask the device there for votes by their copies. */
  want(domain: string, copies: readonly string[]): void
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
/** With fewer voters a signature on each vote costs little, and everybody can check it. */
const TAGS_FROM = 16
/** So long this device signs every vote after somebody asked who doesn't vote with it: that one can't check a tag. */
const ASKED_MS = 2_000
/** So often at most a device looks which keys it still lacks. */
const PREPARE_MS = 1_000
/** So many missing votes a device remembers to have asked for. */
const MAX_WANTED = 4_096
/** Bounded state for non-voter tag confirmations. */
const MAX_CONFIRMING = 512, MAX_CONFIRMED = 4_096
const STATUS_RANK: Record<ConfirmStatus, number> = { accepted: 1, final: 2, refused: 2 }

interface ConfirmTracker {
  readonly domain: string
  readonly factHex: string
  readonly fact: Uint8Array
  readonly group: ConfirmGroup
  readonly chosen: readonly PrincipalId[]
  readonly sent: Set<PrincipalId>
  /** By voter: its confirmed status, or `'conflict'` if it sent contradictory statuses. */
  readonly got: Map<PrincipalId, ConfirmStatus | 'conflict'>
  confirmed: ConfirmStatus | null
}
interface ConfirmWaiter {
  readonly domain: string
  readonly factHex: string
  readonly fact: Uint8Array
  readonly to: PrincipalId
  sent: ConfirmStatus | null
}

const confirmInput = (logId: string, from: PrincipalId, to: PrincipalId, domain: string, fact: Uint8Array, status: ConfirmStatus): Uint8Array =>
  encodeKernelCbor([hexToBytes(logId), hexToBytes(from), hexToBytes(to), domain, fact, status])

/** Pick distinct voters of `group` (excluding `ownId`) whose total weight exceeds `group.liars`, preferring reachable ones and spreading load across phones. */
function pickConfirmVoters(ownId: PrincipalId, domain: string, group: ConfirmGroup, reachable: ReadonlySet<PrincipalId>): PrincipalId[] {
  const { voters, liars } = group, list: { readonly id: PrincipalId; readonly weight: number; readonly online: boolean }[] = []
  for (let i = 0; i < voters.signers.length; i++) {
    const id = voters.signers[i]! as PrincipalId, weight = voteWeight(voters, i)
    if (id !== ownId && weight > 0) list.push({ id, weight, online: reachable.has(id) })
  }
  if (list.length === 0) return []
  const h = sha256Sync(utf8(`${ownId}/${domain}`)), start = ((h[0]! << 8) | h[1]!) % list.length
  const rotated = [...list.slice(start), ...list.slice(0, start)]
  const ordered = [...rotated.filter(x => x.online), ...rotated.filter(x => !x.online)]
  const picked: PrincipalId[] = []
  let weight = 0
  for (const x of ordered) {
    picked.push(x.id)
    weight += x.weight
    if (weight > liars) break
  }
  return weight > liars ? picked : []
}

export interface SessionTagsHost extends Omit<PairKeysHost, 'wrapKeyOf'> {
  now(): number
  wrapKeyOf(id: PrincipalId): string | undefined
  /** With whom this device decides `domain`; null where every vote there is signed. */
  groups(domain: string): TagGroups | null
  /** From how many voters on a group's votes go by tag. */
  readonly tagsFrom?: number | undefined
  /** The relay brought who is there. */
  here(from: object, said: SaidHere): void
  /** Everybody who votes on something in this log, now or soon: nothing is passed on for others. */
  voters(): ReadonlySet<PrincipalId>
  /** Whether `id` is a member device of this log that may exchange pair keys and ask voters for tag confirmation. */
  member?(id: PrincipalId): boolean
  /** The group deciding `factId` in `domain` (for non-voters asking `L + 1` members to confirm by tag). */
  groupFor?(domain: string, factId: string): ConfirmGroup | null
  /** This voter's own vote-based standing of `factId` in `domain` (never from tag confirmations). */
  statusOf?(domain: string, factId: string): ConfirmStatus | null
  /** Called on a non-voter once more than `liars` weight of the deciding group confirmed `factId` by tag. */
  onConfirm?(domain: string, factId: string, status: ConfirmStatus): void
  /** The domains there may be something to decide in. */
  domains(): Iterable<string>
  /** The copy of this device's last vote on `domain`, if only tags show it. */
  last(domain: string): string | null
  /** Have a signature stand for all that this device said on `domain`. */
  show(domain: string): Promise<void>
  /** The vote `copy` is by `by`, as a tag showed. Whether it is here; one that came before without anything to show whose it is counts from now on. */
  named(domain: string, copy: string, by: PrincipalId): Promise<boolean>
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
  /** Active non-voter tag-confirmation requests by `${domain}/${factHex}`. */
  readonly #confirming = new Map<string, ConfirmTracker>()
  /** Tag-confirmed fact statuses by `${domain}/${factHex}` (local to this non-voter, never transferable). */
  readonly #confirmed = new Map<string, ConfirmStatus>()
  /** Voter-side pending non-voter confirmation asks by `${domain}/${factHex}/${to}`, until the last word on them is said, however long that takes, or `MAX_CONFIRMING` newer ones came. */
  readonly #confirmWaiters = new Map<string, ConfirmWaiter>()

  constructor(host: SessionTagsHost) {
    this.#host = host
    this.#keys = new PairKeys(host)
  }

  /** Have keys with these, as soon as they can be reached. The one with the lower id begins unless `initiate` is set (such as a non-voter asking a voter). */
  async prepare(others: Iterable<PrincipalId>, initiate = false): Promise<void> {
    const { identity } = this.#host, now = this.#host.now(), all = [...others].filter(id => id !== identity.id)
    // The others can begin only once they see that this device is there
    if (all.length > 0) this.#host.relay()?.online()
    await this.#keys.open(all)
    for (const other of all) {
      if (this.#keys.has(other)) continue
      const asked = this.#asked.get(other)
      if (!initiate && asked === undefined && identity.id > other) this.#asked.set(other, now)
      if (asked === undefined ? !initiate && identity.id > other : asked + ASK_AGAIN_MS > now) continue
      const half = await this.#keys.hello(other)
      if (half !== null && this.#sendHalf({ ...half, from: identity.id, to: other })) this.#asked.set(other, now)
    }
  }

  /** Those of `domain`'s other voters whom a vote reaches by tag now. */
  reaches(domain: string): readonly PrincipalId[] {
    const keyed = this.companions(domain).filter(id => this.#keys.has(id))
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
    for (const one of mail) if ('said' in one) this.#host.here(from, one); else if ('tags' in one) this.receive(from, one); else if ('box' in one) await this.receiveHalf(from, one); else if ('fact' in one) await this.receiveConfirm(from, one); else await this.receiveLast(from, one)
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
      if (place !== own) { if (places.has(place)) rest.set(place, tag) } else if (this.companions(domain).includes(by) && this.#keys.holds(by, copy, tag)) this.#take(domain, entry, bytesToHex(copy), from)
    }
    this.#pass(domain, copy, entry, rest)
  }

  /** Half of a key, for this device or for somebody further on. */
  async receiveHalf(from: TagLink | TagRelay, half: PairHalf): Promise<void> {
    const voters = this.#host.voters(), { id } = this.#host.identity
    if (!this.#within(from, 'halves', HALVES_EACH) || !this.#isMember(half.from) || !this.#isMember(half.to) || (!voters.has(half.from) && !voters.has(half.to)) || half.from === id) return
    if (half.to !== id) { this.#sendHalf(half); return }
    const had = this.#keys.has(half.from)
    const answer = await this.#keys.take(half.from, half)
    if (answer !== null) this.#sendHalf({ ...answer, from: id, to: half.from })
    if (!had && this.#keys.has(half.from)) this.#flushConfirmFor(half.from)
  }

  /**
   * Ask `L + 1` members of the group deciding `factId` in `domain` to confirm its standing by tag
   * (without triggering signed votes across the group). Returns whether tag confirmation was started.
   */
  askConfirm(domain: string, factId: string): boolean {
    const key = `${domain}/${factId}`
    if (this.#confirmed.get(key) === 'final' || this.#confirmed.get(key) === 'refused') return true
    const group = this.#host.groupFor?.(domain, factId) ?? null, { tagsFrom = TAGS_FROM, identity } = this.#host
    if (group === null || group.voters.signers.length < tagsFrom || group.voters.signers.includes(identity.id)) return false
    const existing = this.#confirming.get(key)
    if (existing !== undefined) {
      // A voter that started again meanwhile has forgotten the question
      for (const to of existing.sent) { const said = existing.got.get(to); if (said === undefined || said === 'accepted') existing.sent.delete(to) }
      this.#sendConfirmAsks(existing)
      return true
    }
    const reachable = new Set<PrincipalId>([...this.#peers(), ...this.#host.relay()?.online() ?? []])
    const chosen = pickConfirmVoters(identity.id, domain, group, reachable)
    if (chosen.length === 0) return false
    const tracker: ConfirmTracker = { domain, factHex: factId, fact: hexToBytes(factId), group, chosen, sent: new Set(), got: new Map(), confirmed: this.#confirmed.get(key) ?? null }
    this.#confirming.set(key, tracker)
    for (const old of this.#confirming.keys()) { if (this.#confirming.size <= MAX_CONFIRMING) break; this.#confirming.delete(old) }
    void this.prepare(chosen, true).then(() => { if (this.#confirming.get(key) === tracker) this.#sendConfirmAsks(tracker) }).catch(() => undefined)
    return true
  }

  /** The standing of `factId` in `domain` confirmed by `> liars` voter tags, if any (local to this non-voter). */
  confirmed(domain: string, factId: string): ConfirmStatus | undefined { return this.#confirmed.get(`${domain}/${factId}`) }

  /** Notify waiting non-voters once decisions in `domain` have moved. */
  notifyConfirm(domain: string): void {
    for (const [key, waiter] of this.#confirmWaiters) {
      if (waiter.domain !== domain) continue
      const status = this.#host.statusOf?.(domain, waiter.factHex) ?? null
      if (status === null || (waiter.sent !== null && STATUS_RANK[status] <= STATUS_RANK[waiter.sent])) continue
      if (this.#replyConfirm(waiter.domain, waiter.fact, waiter.to, status)) {
        waiter.sent = status
        if (status === 'final' || status === 'refused') this.#confirmWaiters.delete(key)
      }
    }
  }

  /** Receive a non-voter confirmation ask or a voter's tagged confirmation reply, or pass it on. */
  async receiveConfirm(from: TagLink | TagRelay, msg: ConfirmVote): Promise<void> {
    const voters = this.#host.voters(), { id } = this.#host.identity
    if (!this.#within(from, 'votes', VOTES_EACH) || msg.fact.length !== 32 || !this.#isMember(msg.from) || !this.#isMember(msg.to) || (!voters.has(msg.from) && !voters.has(msg.to)) || msg.from === id) return
    if (msg.to !== id) { this.#sendConfirm(msg); return }
    const factHex = bytesToHex(msg.fact)
    if (msg.reply === null) {
      if (!voters.has(id)) return
      const status = this.#host.statusOf?.(msg.domain, factHex) ?? null
      let sent: ConfirmStatus | null = null
      if (status !== null && this.#replyConfirm(msg.domain, msg.fact, msg.from, status)) sent = status
      if (sent === 'final' || sent === 'refused') return
      const key = `${msg.domain}/${factHex}/${msg.from}`
      this.#confirmWaiters.delete(key)
      this.#confirmWaiters.set(key, { domain: msg.domain, factHex, fact: msg.fact, to: msg.from, sent })
      for (const old of this.#confirmWaiters.keys()) { if (this.#confirmWaiters.size <= MAX_CONFIRMING) break; this.#confirmWaiters.delete(old) }
      // A voter that has just started has the key in its store
      if (!this.#keys.has(msg.from)) void this.prepare([msg.from]).then(() => { if (this.#keys.has(msg.from)) this.#flushConfirmFor(msg.from) }).catch(() => undefined)
      return
    }
    const key = `${msg.domain}/${factHex}`, tracker = this.#confirming.get(key)
    if (tracker === undefined) return
    const idx = tracker.group.voters.signers.indexOf(msg.from)
    if (idx < 0 || voteWeight(tracker.group.voters, idx) <= 0) return
    if (!this.#keys.holdsFor(msg.from, 'confirm', confirmInput(this.#host.logId, msg.from, id, msg.domain, msg.fact, msg.reply.status), msg.reply.tag)) return
    const prev = tracker.got.get(msg.from), next = msg.reply.status
    if (prev === 'conflict') return
    if (prev !== undefined && ((prev === 'refused') !== (next === 'refused'))) {
      tracker.got.set(msg.from, 'conflict')
    } else if (prev === undefined || STATUS_RANK[next] > STATUS_RANK[prev]) {
      tracker.got.set(msg.from, next)
    }
    let wFinal = 0, wAccepted = 0, wRefused = 0
    for (const [voter, status] of tracker.got) {
      if (status === 'conflict') continue
      const w = voteWeight(tracker.group.voters, tracker.group.voters.signers.indexOf(voter))
      if (status === 'final') { wFinal += w; wAccepted += w } else if (status === 'accepted') wAccepted += w; else wRefused += w
    }
    const reached: ConfirmStatus | null = wFinal > tracker.group.liars ? 'final' : wRefused > tracker.group.liars ? 'refused' : wAccepted > tracker.group.liars ? 'accepted' : null
    if (reached === null || (tracker.confirmed !== null && STATUS_RANK[reached] <= STATUS_RANK[tracker.confirmed])) return
    tracker.confirmed = reached
    this.#confirmed.delete(key)
    this.#confirmed.set(key, reached)
    for (const old of this.#confirmed.keys()) { if (this.#confirmed.size <= MAX_CONFIRMED) break; this.#confirmed.delete(old) }
    if (reached === 'final' || reached === 'refused') this.#confirming.delete(key)
    this.#host.onConfirm?.(msg.domain, factHex, reached)
  }

  /** What somebody's last vote is that only tags show, for this device or for somebody further on. */
  async receiveLast(from: TagLink | TagRelay, said: LastVote): Promise<void> {
    const voters = this.#host.voters(), { id } = this.#host.identity, { domain, last } = said
    if (!this.#within(from, 'halves', HALVES_EACH) || !voters.has(said.from) || !voters.has(said.to) || said.from === id) return
    if (said.to !== id) { this.#sendLast(said); return }
    if (!this.companions(domain).includes(said.from)) return
    if (said.waits) this.#tellLast(domain, said.from, false)
    if (last === null || !this.#keys.holds(said.from, last.copy, last.tag)) return
    const copy = bytesToHex(last.copy)
    if (!await this.#host.named(domain, copy, said.from)) this.#want(from, domain, [copy])
  }
  #tellLast(domain: string, to: PrincipalId, waits: boolean): boolean {
    const copy = this.#host.last(domain), bytes = copy === null ? null : hexToBytes(copy), tag = bytes === null ? null : this.#keys.tag(to, bytes)
    return (tag === null && !waits) || this.#sendLast({ domain, from: this.#host.identity.id, to, last: bytes === null || tag === null ? null : { copy: bytes, tag }, waits })
  }

  /** Ask for votes that others named: whoever sent this has them, or else somebody who votes as well. */
  #want(from: TagLink | TagRelay, domain: string, copies: readonly string[]): void {
    const links = [...this.#host.links()], companions = this.companions(domain), link = links.find(one => one === from) ?? links.find(({ peer }) => companions.includes(peer)), fresh = copies.filter(copy => !this.#wanted.has(copy))
    if (link === undefined || fresh.length === 0) return
    for (const copy of fresh) this.#wanted.add(copy)
    for (const old of this.#wanted) { if (this.#wanted.size <= MAX_WANTED) break; this.#wanted.delete(old) }
    link.want(domain, fresh)
  }
  readonly #wanted = new Set<string>()

  /** Votes whose tags were right, by domain, to be taken in together: many come at once. */
  readonly #came = new Map<string, { readonly entry: Uint8Array; readonly copy: string; readonly from: TagLink | TagRelay }[]>()
  #takes = false
  #take(domain: string, entry: Uint8Array, copy: string, from: TagLink | TagRelay): void {
    this.#came.set(domain, [...this.#came.get(domain) ?? [], { entry, copy, from }])
    if (this.#takes) return
    this.#takes = true
    void (async () => {
      // What comes meanwhile is put in at the end, and so walked as well
      for (const [on, votes] of this.#came) {
        this.#came.delete(on)
        await this.#host.take(on, votes.map(one => one.entry))
        for (const { copy, from: by } of votes) this.#want(by, on, this.missed(on, [copy]))
      }
    })().catch(() => { this.#came.clear() }).finally(() => { this.#takes = false })
  }

  /** With whom this device decides `domain`, now or in the next period, where their votes go by tag. */
  companions(domain: string): readonly PrincipalId[] {
    const groups = this.#host.groups(domain)?.all.filter(({ voters }) => voters.signers.length >= (this.#host.tagsFrom ?? TAGS_FROM)) ?? []
    return [...new Set(groups.flatMap(({ voters }) => voters.signers))].filter(id => id !== this.#host.identity.id) as PrincipalId[]
  }

  /** Whether enough of the others get a vote of this device by tag to decide what it is about, in every group where it may still say something. */
  byTag(domain: string): boolean {
    const open = this.#host.groups(domain)?.open ?? [], { tagsFrom = TAGS_FROM, identity } = this.#host
    if (open.length === 0 || this.#host.now() < (this.#signsUntil.get(domain) ?? Number.NEGATIVE_INFINITY) || open.some(({ voters }) => voters.signers.length < tagsFrom)) return false
    const reached = new Set<string>([identity.id, ...this.reaches(domain)])
    return open.every(({ voters, enough }) => voters.signers.reduce((sum, id, i) => sum + (reached.has(id) ? voteWeight(voters, i) : 0), 0) >= enough)
  }
  /** By domain, until when every vote is signed. */
  readonly #signsUntil = new Map<string, number>()
  /** `by` waits for something in `domain`, or somebody this device doesn't know: whoever doesn't decide it with this device needs signatures, on the authority as well. */
  async asked(domain: string, by: PrincipalId | null): Promise<void> {
    if (this.#host.groups(domain) === null || (by !== null && (by === this.#host.identity.id || this.companions(domain).includes(by)))) return
    for (const on of new Set([domain, AUTHORITY_DOMAIN])) {
      this.#signsUntil.set(on, this.#host.now() + ASKED_MS)
      await this.#host.show(on)
    }
  }

  /** Have keys with those whom this device's votes go to. Of whom it may have missed something, because it just began or no link led anywhere, it wants to hear what they said last. */
  look(): void {
    const nowMs = this.#host.now(), linked = !this.#host.links()[Symbol.iterator]().next().done
    if (linked && !this.#linked) this.#met.clear()
    this.#linked = linked
    if (Math.abs(nowMs - this.#preparedMs) < PREPARE_MS) return
    this.#preparedMs = nowMs
    const all = new Map([...this.#host.domains()].map(domain => [domain, this.companions(domain)] as const)), others = new Set([...all.values()].flat())
    if (others.size === 0) return
    void this.prepare(others).then(() => {
      for (const [domain, companions] of all) for (const other of companions) {
        const name = `${domain}/${other}`
        if (!this.#met.has(name) && this.#keys.has(other) && this.#tellLast(domain, other, true)) this.#met.add(name)
      }
    }).catch(() => undefined)
  }
  #preparedMs = Number.NEGATIVE_INFINITY
  #linked = false
  /** Whom this device asked for their last vote since it may have missed something, by domain. */
  readonly #met = new Set<string>()

  /** Those with whom this device settles something by tag, itself among them. */
  settling(): readonly PrincipalId[] {
    const others = [...this.#host.domains()].flatMap(domain => this.companions(domain))
    return others.length === 0 ? [] : [this.#host.identity.id, ...others]
  }

  /** Of these votes, those that `peer` needs from this device: whoever settles the domain with it got the ones without a signature by tag, and asks for one it misses. */
  lacks(domain: string, copies: readonly string[], peer: PrincipalId | undefined): readonly string[] {
    if (peer === undefined || !this.companions(domain).includes(peer)) return copies
    return copies.filter(copy => { const bytes = this.#host.bytes(domain, copy); return bytes === undefined || decodeAnyEntry(bytes).seal !== null })
  }

  /** The votes right before these that this device lacks, where some come by tag. */
  missed(domain: string, copies: readonly string[]): string[] {
    if (this.companions(domain).length === 0) return []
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

  #isMember(id: PrincipalId): boolean { return this.#host.voters().has(id) || this.#host.member?.(id) === true }

  #sendConfirmAsks(tracker: ConfirmTracker): void {
    for (const to of tracker.chosen) {
      if (tracker.sent.has(to) || !this.#keys.has(to)) continue
      if (this.#sendConfirm({ domain: tracker.domain, from: this.#host.identity.id, to, fact: tracker.fact, reply: null })) tracker.sent.add(to)
    }
  }

  #replyConfirm(domain: string, fact: Uint8Array, to: PrincipalId, status: ConfirmStatus): boolean {
    const tag = this.#keys.tagFor(to, 'confirm', confirmInput(this.#host.logId, this.#host.identity.id, to, domain, fact, status))
    return tag !== null && this.#sendConfirm({ domain, from: this.#host.identity.id, to, fact, reply: { status, tag } })
  }

  #flushConfirmFor(peer: PrincipalId): void {
    for (const tracker of this.#confirming.values()) if (tracker.chosen.includes(peer)) this.#sendConfirmAsks(tracker)
    for (const [key, waiter] of this.#confirmWaiters) {
      if (waiter.to !== peer) continue
      const status = this.#host.statusOf?.(waiter.domain, waiter.factHex) ?? null
      if (status !== null && (waiter.sent === null || STATUS_RANK[status] > STATUS_RANK[waiter.sent]) && this.#replyConfirm(waiter.domain, waiter.fact, waiter.to, status)) {
        waiter.sent = status
        if (status === 'final' || status === 'refused') this.#confirmWaiters.delete(key)
      }
    }
  }

  #sendConfirm(confirm: ConfirmVote): boolean {
    const [next] = passOn(this.#host.identity.id, this.#peers(), [confirm.to]).keys(), link = next === undefined ? undefined : this.#linkTo(next)
    if (link?.sendConfirm !== undefined) { link.sendConfirm(confirm); return true }
    const relay = this.#host.relay()
    if (relay?.online().has(confirm.to) !== true) return false
    relay.send([confirm])
    return true
  }

  #sendLast(last: LastVote): boolean {
    const [next] = passOn(this.#host.identity.id, this.#peers(), [last.to]).keys(), link = next === undefined ? undefined : this.#linkTo(next)
    if (link !== undefined) { link.sendLast(last); return true }
    const relay = this.#host.relay()
    if (relay?.online().has(last.to) !== true) return false
    relay.send([last])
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
