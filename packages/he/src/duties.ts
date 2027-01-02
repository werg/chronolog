/**
 * When a seat posts what (docs/HOMOMORPHIC.md §5.4, §5.5, §6, §8, §10.3, §12). `Duties` is told of every entry of the `he` domain that is closed and
 * that the program took, and says what its seat has to post now. What is decided it asks the program; of the entries it keeps only where their content
 * lies and what its own seat said. It reads no clock, network or state by itself: the caller brings all in a `Situation`.
 */
import { equalBytes } from '@chronolog/canonical'
import { type Codec, decode, encode, HeFormatError, hex } from './codec.js'
import { contentOf, type EvalInput, type Evaluated, type Keyholder, payloadDigest, type Post } from './keyholder.js'
import { DAY_MS, jobInputs, jobRef, keyId, labelId, rootKey, rowDigest, windowLabelId } from './names.js'
import { type ConfirmKind, type Entry, type HeConfirm, type HeDeal, type HeEpoch, type HeHand, type HeHeader, HeSeen, type HeSubsetMsg, Job, KeyRequest, LabelRequest, type Scope, type SubsetKind } from './records.js'
import { type CeremonyState, type HeState, postDigest, type SettledKind } from './state.js'

/** An entry of the `he` domain that the program took. */
export interface Taken {
  readonly entry: Entry
  /** The id of who signed it. */
  readonly author: Uint8Array
  /** Its time, as the program is told it. */
  readonly atMs: number
}
/** A final row in which a program asks for something. */
export interface Ask {
  readonly kind: 'key' | 'label' | 'job'
  readonly domain: string
  /** `domainId` of `domain`. */
  readonly domainId: Uint8Array
  readonly topic: string
  readonly path: Uint8Array
  readonly row: Uint8Array
  /** The program that stands at the topic. */
  readonly program: Uint8Array
}
/** `windowMs`: that of the domain's record in force at the author time of what was sealed (§7.1). */
export interface WindowName { readonly domain: Uint8Array; readonly windowMs: number; readonly day: bigint; readonly window: number }
/** What the device knows now. **Of the `he` domain all of it is at one closed cut:** `he` is the state after the last entry that `take` was given. */
export interface Situation {
  /** This device's clock. */
  readonly nowMs: number
  /** Entries of the `he` domain that are not closed yet, as far as this device has them, its own among them. One that the program refused is none. */
  readonly coming: readonly Pick<Taken, 'entry' | 'author'>[]
  /** The program's state. */
  readonly he: HeState
  /** Content by its name, checked against it. Null: it is not here yet. */
  content(name: string): Promise<Uint8Array | null>
  /** The final rows that ask, **of domains alone whose readers are those of this `he` domain** (§12.1). */
  readonly asks: readonly Ask[]
  /** All rows of a job's topic, in the final state that has the job's row. Null: not here yet. */
  rows(job: Pick<Ask, 'domain' | 'topic' | 'path' | 'row'>): Promise<readonly (readonly [path: Uint8Array, row: Uint8Array])[] | null>
  /** What a proof shows that `he-seal` wrote: 128 bytes, or null for one that does not hold. */
  proved(proof: Uint8Array): Promise<Uint8Array | null>
  /** The author time through which a domain is closed (§7.3), by its `domainId`. Null: unknown here. */
  closedThrough(domain: Uint8Array): bigint | null
  /** A final row of any domain that is served, by the domain's `domainId`. */
  row(domain: Uint8Array, topic: string, path: Uint8Array): Promise<Uint8Array | null>
  /** The served domains that have windows, as the config says it now (§12.1). */
  readonly windows: readonly { readonly domain: Uint8Array; readonly windowMs: number }[]
  /** Windows in which a sealed entry was seen. The entry may say any window, also one that no day has. */
  readonly sealed: readonly WindowName[]
  /** The epochs beside this one. */
  readonly previous: HeEpoch | null
  readonly next: HeEpoch | null
}
export interface Due { readonly entry: Entry; readonly content?: Uint8Array }

/** An honest seat answers a lack this long after the one before it. */
const HAND_MS = 60_000
/** How many seeds one `HeReveal` shows at most, unless one label has more. */
const SEEDS_A_POST = 2048

const onRank = (kind: SubsetKind | 'share' | 'reveal', ref: Uint8Array, rank: number): string => `${kind}/${hex(ref)}/${rank}`
const onSeen = (seen: HeSeen): string => `seen/${hex(encode(HeSeen, { ...seen, seat: 0 }))}`
const onConfirm = (kind: ConfirmKind, ref: Uint8Array): string => `confirm/${kind}/${hex(ref)}`
const onRoot = (domain: Uint8Array, windowMs: number, day: bigint): string => `root/${hex(domain)}/${windowMs}/${day}`
const onBox = (dealer: number, deal: number, to: number): string => `box/${dealer}/${deal}/${to}`
const onHand = (to: number, rank: number): string => `hand/${to}/${rank}`
/** The subjects of a post. A seat says one thing on each, once. */
function subjects({ name, record }: Entry): readonly string[] {
  switch (name) {
    case 'HeComplain': return [onBox(record.dealer, record.deal, record.seat)]
    case 'HeHand': return record.ranks.map(rank => onHand(record.to, rank))
    case 'HeSeen': return [onSeen(record)]
    case 'HeSubsetMsg': return record.items.map(([rank]) => onRank(record.kind, record.ref, rank))
    case 'HeShare': return record.items.map(([rank]) => onRank('share', record.job, rank))
    case 'HeReveal': return record.labels.flatMap(([lid, seeds]) => seeds.map(([rank]) => onRank('reveal', lid, rank)))
    case 'HeConfirm': return [onConfirm(record.kind, record.ref)]
    case 'HeHeader': case 'HeRefuse': return [`job/${hex(record.job)}`]
    case 'HeResult': return [`result/${hex(record.job)}`]
    case 'HeDayRoot': return [onRoot(record.domain, record.windowMs, record.day)]
    default: return []
  }
}
const reads = <T>(codec: Codec<T>, bytes: Uint8Array): T | null => {
  try { return decode(codec, bytes) } catch (error) {
    if (error instanceof HeFormatError) return null
    throw error
  }
}

interface Part { readonly digest: string; readonly content: string; readonly at: number; readonly of: number }
interface AskedJob { readonly ref: Uint8Array; readonly job: Job; readonly seen: HeSeen }
/** Where the program keeps what is settled of a kind of payload, and of a confirmation which of a name's it is. */
const PARTS: Readonly<Record<SubsetKind | 'share' | 'reveal', SettledKind>> = { 'lk-part': 'part', 'bgv-part': 'part', rkg1: 'rkg1', rkg2: 'rkg2', reseal: 'reseal', share: 'share', reveal: 'reveal' }
const CONFIRMS: Readonly<Record<ConfirmKind, number>> = { lk: 0, bgv: 0, rkg1: 1, rlk: 2 }

export class Duties {
  private readonly epoch: HeEpoch
  /** Every deal, for its boxes: by dealer and number. */
  private readonly deals = new Map<string, HeDeal>()
  private readonly hands: HeHand[] = []
  /** Where payloads lie, by subject, and the content of confirmations, by what they say. */
  private readonly parts = new Map<string, Part[]>()
  private readonly sums = new Map<string, string>()
  /** What was asked for, as a seat saw it. Whether it was taken in the program says. */
  private readonly keys = new Map<string, KeyRequest>()
  private readonly labels = new Map<string, LabelRequest>()
  private readonly jobs = new Map<string, AskedJob>()
  private readonly wants: WindowName[] = []
  /** What this seat said already. */
  private readonly posted = new Set<string>()
  /** The turns that it passed over. */
  private readonly passes = new Set<string>()
  /** Since when this device has seen that somebody is waited for. */
  private waits = new Map<string, number>()
  /** What this seat's own runs of jobs gave. */
  private readonly runs = new Map<string, Evaluated | null>()
  private opened = false
  private busy = false
  private s!: Situation
  private c!: CeremonyState
  private commits!: readonly (Uint8Array | null)[]
  private mine!: ReadonlySet<string>

  constructor(private readonly holder: Keyholder) { this.epoch = holder.epoch }

  /** The next entry that is closed and was taken by the program. Those of other epochs are passed over, so a caller can give all. */
  take({ entry, author, atMs }: Taken): void {
    if (this.busy) throw new Error('HE_BUSY: the seat is still working out what is due')
    const { name, record } = entry
    if (name === 'HeWant') {
      if (this.inDays(record.day) && !this.wants.some(want => sameWindow(want, record))) this.wants.push(record)
      return
    }
    if (!this.isOurs(entry, author)) return
    if (name === 'HeSeen' && !this.ask(record, atMs)) return
    if (this.seatOf(entry) === this.holder.seat) for (const subject of subjects(entry)) this.posted.add(subject)
    if (name === 'HeDeal') this.deals.set(`${record.seat}/${record.deal}`, record)
    else if (name === 'HeHand') this.hands.push(record)
    else if (name === 'HePass') { if (record.seat === this.holder.seat && 'ranks' in record.on) for (const rank of record.on.ranks) this.passes.add(`turn/${rank}/${record.dealer}`) }
    else if (name === 'HeConfirm') this.sums.set(hex(postDigest(entry)), record.content)
    else if (name === 'HeSubsetMsg' || name === 'HeShare') record.items.forEach(([rank, digest], at) => {
      const subject = 'job' in record ? onRank('share', record.job, rank) : onRank(record.kind, record.ref, rank), lies = this.parts.get(subject) ?? []
      this.parts.set(subject, lies)
      lies.push({ digest: hex(digest), content: record.content, at, of: record.items.length })
    })
  }
  private seatOf({ name, record }: Entry): number | null { return name === 'HeWant' || name === 'HeUnseal' ? null : name === 'HeOpen' ? record.dealer : record.seat }
  /** Whether the seat of this epoch that an entry names has signed it. */
  private isOurs(entry: Entry, author: Uint8Array): boolean {
    const seat = this.seatOf(entry), of = seat === null ? undefined : this.epoch.seats[seat]
    return of !== undefined && equalBytes(of.id, author) && !('epoch' in entry.record && entry.record.epoch !== this.epoch.number)
  }
  private inDays(day: bigint): boolean { return day >= this.epoch.startDay && day < this.epoch.startDay + BigInt(this.epoch.days) }
  private dayOf(ms: number): bigint { return BigInt(Math.floor(ms / DAY_MS)) }
  /** Notes what a seat saw asked for. False if that was not for this epoch: a label of an earlier one is, once this one is in force (§12.2). */
  private ask(seen: HeSeen, atMs: number): boolean {
    const { eid } = this.epoch
    if (seen.kind === 'job') {
      const job = reads(Job, seen.row), ref = jobRef(seen.topic, seen.path, seen.row)
      if (job === null || !this.keys.has(hex(job.kid))) return false
      this.jobs.set(hex(ref), { ref, job, seen })
      return true
    }
    if (seen.kind === 'key') {
      const request = reads(KeyRequest, seen.row)
      if (request === null || !equalBytes(request.eid, eid)) return false
      this.keys.set(hex(keyId(request)), request)
      return true
    }
    const request = reads(LabelRequest, seen.row)
    if (request === null || !(equalBytes(request.eid, eid) || this.inDays(this.dayOf(atMs)))) return false
    const here = { ...request, eid }
    this.labels.set(hex(labelId(here)), here)
    return true
  }

  /** What the seat has to post now. **The device writes its store down before it posts any of it,** and posts each in an entry of its own that declares its content. One call after the other. If it throws, such as for a state that moved, it can be asked again. */
  async due(situation: Situation): Promise<readonly Due[]> {
    if (this.busy) throw new Error('HE_BUSY: one call after the other')
    this.busy = true
    try { return await this.allDue(situation) } finally { this.busy = false }
  }
  private async allDue(situation: Situation): Promise<readonly Due[]> {
    const { holder, epoch } = this, { seat } = holder
    if (situation.nowMs < Number(epoch.beginsMs) || situation.nowMs >= this.servesUntil) return []
    this.s = situation
    this.c = await situation.he.ceremony(epoch.number) ?? {
      phase: 'dealing', convicted: [], checked: [], next: epoch.seats.map(() => 0), complaints: [], lacks: [],
      slots: holder.committee.subsets.map((_, rank) => ({ dealer: holder.committee.dealer(rank)! })),
    }
    this.commits = this.c.slots.map(slot => slot !== null && 'commit' in slot ? slot.commit : null)
    const coming = situation.coming.filter(({ entry, author }) => this.isOurs(entry, author)).map(({ entry }) => entry)
    const own = coming.filter(entry => this.seatOf(entry) === seat)
    this.mine = new Set(own.flatMap(subjects))
    // Nothing that a convicted seat posts counts
    if (this.c.phase === 'failed' || this.c.convicted.includes(seat)) return []
    if (this.c.phase === 'dealing') return this.dealing(own, coming)
    if (!this.opened) {
      // Also of a seat that was away: its boxes lie in the log
      holder.check(this.commits, this.standing())
      holder.ready()
      this.opened = true
    }
    const out = [...this.lacking(own)]
    for (const duty of [this.seeing(), this.keying(), this.labelling(), this.rooting(), this.wanting(), this.working()]) for await (const due of duty) out.push(due)
    return out
  }
  /** A day after the tail has ended (§5.8). */
  private get servesUntil(): number { return (Number(this.epoch.startDay) + this.epoch.days + this.epoch.tailDays + 1) * DAY_MS }
  /** Whether the seat may erase its epoch now: it has ended, and every job that was taken is answered. */
  async erasable({ nowMs, he }: Pick<Situation, 'nowMs' | 'he'>): Promise<boolean> {
    if (nowMs < this.servesUntil) return false
    for (const { ref } of this.jobs.values()) if ((await he.settled(ref, 'header'))?.[0] != null && await he.row('refused', ref) === null && await he.row('result', ref) === null) return false
    return true
  }
  /** The deals of which something stands. */
  private standing(): readonly HeDeal[] {
    const names = new Set(this.c.slots.flatMap(slot => slot !== null && 'deal' in slot ? [`${slot.dealer}/${slot.deal}`] : []))
    return [...names].flatMap(name => this.deals.get(name) ?? [])
  }

  // The ceremony

  private dealing(own: readonly Entry[], coming: readonly Entry[]): readonly Due[] {
    const { holder, s, c, epoch, commits } = this, { seat } = holder, out: Due[] = [], waits = new Map<string, number>()
    /** Whether this seat has waited long enough, by its own clock. */
    const late = (on: string): boolean => {
      const since = this.waits.get(on) ?? s.nowMs
      waits.set(on, since)
      return s.nowMs >= since + epoch.turnMs
    }
    const turns = c.slots.map(slot => slot === null || 'commit' in slot ? null : slot.dealer)
    const turn = turns.flatMap((dealer, rank) => dealer === seat ? [rank] : [])
    if (turn.length > 0 && !own.some(({ name }) => name === 'HeDeal')) out.push({ entry: { name: 'HeDeal', record: holder.deal(turn, c.next[seat]!) } })

    const { check, complaints } = holder.check(commits, this.standing())
    for (const record of complaints) if (this.unsaid(onBox(record.dealer, record.deal, seat))) out.push({ entry: { name: 'HeComplain', record } })
    if (check !== null && !c.checked.includes(seat) && !own.some(e => e.name === 'HeCheck' && equalBytes(e.record.seen, check.seen))) out.push({ entry: { name: 'HeCheck', record: check } })

    for (const { dealer, deal, to, passed } of c.complaints) {
      const answer = coming.some(({ name, record: e }) => name === 'HeOpen' && e.dealer === dealer && e.deal === deal && e.to === to)
      if (dealer === seat) { if (!answer) out.push({ entry: { name: 'HeOpen', record: holder.open({ epoch: epoch.number, seat: to, dealer, deal }) } }) } else if (
        late(onBox(dealer, deal, to)) && !answer && !passed.includes(seat) &&
        !own.some(({ name, record: e }) => name === 'HePass' && e.dealer === dealer && 'to' in e.on && e.on.deal === deal && e.on.to === to)
      ) out.push({ entry: { name: 'HePass', record: holder.pass(dealer, { deal, to }) } })
    }
    const passing = new Map<number, number[]>()
    turns.forEach((dealer, rank) => {
      const on = `turn/${rank}/${dealer}`
      if (dealer === null || dealer === seat || !late(on) || this.passes.has(on)) return
      if (own.some(({ name, record: e }) => name === 'HePass' && e.dealer === dealer && 'ranks' in e.on && e.on.ranks.includes(rank))) return
      // An answer that is on its way counts
      if (coming.some(({ name, record: e }) => name === 'HeDeal' && e.seat === dealer && e.commits.some(([r]) => r === rank))) return
      passing.set(dealer, [...passing.get(dealer) ?? [], rank])
    })
    for (const [dealer, ranks] of passing) out.push({ entry: { name: 'HePass', record: holder.pass(dealer, { ranks }) } })
    this.waits = waits
    return out
  }
  /** After ready: seeds that are missing, here or elsewhere. */
  private lacking(own: readonly Entry[]): readonly Due[] {
    const { holder, s, c, commits } = this, { seat, committee } = holder, out: Due[] = [], waits = new Map<string, number>()
    if (holder.lack(commits) !== null) for (const hand of this.hands) holder.handed(hand, commits)
    const lack = holder.lack(commits), check = holder.checked(commits), lacks = c.lacks.some(([of]) => of === seat)
    if (lack !== null && !lacks && !own.some(({ name }) => name === 'HeLack')) out.push({ entry: { name: 'HeLack', record: lack } })
    if (check !== null && lacks && !own.some(({ name }) => name === 'HeCheck')) out.push({ entry: { name: 'HeCheck', record: check } })
    for (const [to, lacked] of c.lacks) {
      if (to === seat) continue
      const on = `lack/${to}/${lacked.join()}`, since = this.waits.get(on) ?? s.nowMs
      waits.set(on, since)
      const members = Array.from({ length: committee.n }, (_, i) => i).filter(i => i !== to && lacked.some(rank => committee.has(rank, i)))
      const ranks = lacked.filter(rank => this.unsaid(onHand(to, rank)))
      if (!members.includes(seat) || ranks.length === 0 || s.nowMs < since + members.indexOf(seat) * HAND_MS) continue
      const hand = holder.hand({ epoch: this.epoch.number, seat: to, ranks }, commits)
      if (hand !== null) out.push({ entry: { name: 'HeHand', record: hand } })
    }
    this.waits = waits
    return out
  }

  // What is settled, and what the seat has still to say

  private unsaid(subject: string): boolean { return !this.mine.has(subject) && !this.posted.has(subject) }
  /** The seat's subsets that it has the seed of and that are not settled, and that it said nothing of yet. None of a name that was not taken in. */
  private async openRanks(kind: SubsetKind | 'share' | 'reveal', ref: Uint8Array): Promise<readonly number[]> {
    const settled = await this.s.he.settled(ref, PARTS[kind])
    return settled === null ? [] : this.holder.ranks.filter(rank => settled[rank] === null && this.unsaid(onRank(kind, ref, rank)) && this.holder.holds(rank, this.commits[rank]!))
  }
  /** The settled payloads of all subsets, by rank. Null while one is not settled, or not here. */
  private async payloads(kind: SubsetKind | 'share', ref: Uint8Array): Promise<readonly Uint8Array[] | null> {
    const out: Uint8Array[] = [], settled = await this.s.he.settled(ref, PARTS[kind]) ?? [null]
    if (settled.includes(null)) return null
    for (const [rank, of] of settled.entries()) {
      const subject = onRank(kind, ref, rank), digest = hex(of!)
      let found: Uint8Array | null = null
      // Any of the posts with this digest will do, and content is only good if it has it
      for (const part of this.parts.get(subject) ?? []) {
        if (found !== null || part.digest !== digest) continue
        const content = await this.s.content(part.content), length = (content?.length ?? 0) / part.of
        if (content === null || !Number.isInteger(length)) continue
        const payload = content.subarray(part.at * length, (part.at + 1) * length)
        if (hex(payloadDigest(kind, rank, payload)) === digest) found = payload
      }
      if (found === null) return null
      out.push(found)
    }
    return out
  }
  private async confirmed(kind: ConfirmKind, ref: Uint8Array): Promise<Uint8Array | null> { return (await this.s.he.settled(ref, 'confirm'))?.[CONFIRMS[kind]] ?? null }
  private async *partsThenSum(parts: SubsetKind, sum: ConfirmKind, ref: Uint8Array, make: (ranks: readonly number[]) => Post<HeSubsetMsg>, add: (settled: readonly Uint8Array[]) => Post<HeConfirm>): AsyncGenerator<Due> {
    const ranks = await this.openRanks(parts, ref)
    if (ranks.length > 0) {
      const { message, content } = make(ranks)
      yield { entry: { name: 'HeSubsetMsg', record: message }, content }
    }
    if (await this.confirmed(sum, ref) !== null || !this.unsaid(onConfirm(sum, ref))) return
    const settled = await this.payloads(parts, ref)
    if (settled === null) return
    const { message, content } = add(settled)
    yield { entry: { name: 'HeConfirm', record: message }, content }
  }

  // What is asked

  private async *seeing(): AsyncGenerator<Due> {
    const { s } = this
    for (const { kind, domain, domainId, topic, path, row, program } of s.asks) {
      const fits = (scope: Scope): boolean => equalBytes(scope.domain, domainId) && scope.topic === topic && equalBytes(scope.program, program)
      const seen = this.holder.seen({ kind, domain, topic, path, row })
      if (!await this.worthSeeing(seen, fits) || !this.unsaid(onSeen(seen))) continue
      yield { entry: { name: 'HeSeen', record: seen } }
    }
  }
  /** Whether the program still waits for this, and would take it in. */
  private async worthSeeing({ kind, topic, path, row }: HeSeen, fits: (scope: Scope) => boolean): Promise<boolean> {
    const { he, nowMs, previous } = this.s, { eid } = this.epoch
    const isNew = async (name: Uint8Array): Promise<boolean> => await he.row('refused', name) === null && await he.settled(name, 'confirm') === null
    if (kind === 'job') {
      const job = reads(Job, row), key = job === null ? undefined : this.keys.get(hex(job.kid))
      // Before its key is there the job would be refused for good
      return key !== undefined && fits(key.scope) && await he.row('key', job!.kid) !== null && await isNew(jobRef(topic, path, row))
    }
    const request = kind === 'key' ? reads(KeyRequest, row) : reads(LabelRequest, row)
    if (request === null || !fits(request.scope)) return false
    if (equalBytes(request.eid, eid)) return isNew('set' in request ? keyId(request) : labelId(request))
    // Handed over, and perhaps not for the first time: the row still names the epoch that it was asked in (§6.7)
    if ('set' in request || previous === null || !this.inDays(this.dayOf(nowMs))) return false
    const old = await he.row('label', labelId({ ...request, eid: previous.eid }))
    return old !== null && old.open === undefined && isNew(labelId({ ...request, eid }))
  }

  private async *keying(): AsyncGenerator<Due> {
    const { s, holder } = this
    for (const request of this.keys.values()) {
      const kid = keyId(request)
      // Its row is there once all of it counts
      if (await s.he.row('refused', kid) !== null || await s.he.row('key', kid) !== null) continue
      yield* this.partsThenSum('bgv-part', 'bgv', kid, ranks => holder.keyParts(request, ranks), settled => holder.confirm('bgv', request, settled))
      if (request.set !== 'B13') continue
      yield* this.partsThenSum('rkg1', 'rkg1', kid, ranks => holder.relinParts(request, null, ranks), settled => holder.confirm('rkg1', request, settled))
      const said = await this.confirmed('rkg1', kid), name = said === null ? undefined : this.sums.get(hex(said)), sum = name === undefined ? null : await s.content(name)
      if (sum !== null) yield* this.partsThenSum('rkg2', 'rlk', kid, ranks => holder.relinParts(request, sum, ranks), settled => holder.confirm('rlk', request, settled, sum))
    }
  }

  private async *labelling(): AsyncGenerator<Due> {
    const { s, holder, epoch } = this, reveal: { readonly lid: Uint8Array; readonly ranks: readonly number[] }[] = []
    for (const request of this.labels.values()) {
      const lid = labelId(request), row = await s.he.row('label', lid)
      if (await s.he.row('refused', lid) !== null || row?.open !== undefined) continue
      if (row === null) yield* this.partsThenSum('lk-part', 'lk', lid, ranks => holder.labelParts(request, ranks), settled => holder.confirm('lk', request, settled))
      else if (await this.holds(request)) reveal.push({ lid, ranks: await this.openRanks('reveal', lid) })
      else if (s.next !== null && this.dayOf(s.nowMs) >= epoch.startDay + BigInt(epoch.days)) yield* this.resealing(lid, request, s.next)
    }
    for (const want of this.wants) {
      const lid = this.windowLabel(want), row = await s.he.row('label', lid), closed = s.closedThrough(want.domain)
      if (row?.kind === 'window' && row.open === undefined && closed !== null && closed >= row.endsMs) reveal.push({ lid, ranks: await this.openRanks('reveal', lid) })
    }
    let post: typeof reveal = [], seeds = 0
    for (const label of reveal.filter(({ ranks }) => ranks.length > 0)) {
      if (post.length > 0 && seeds + label.ranks.length > SEEDS_A_POST) {
        yield { entry: { name: 'HeReveal', record: holder.reveal(post) } }
        post = []
        seeds = 0
      }
      post.push(label)
      seeds += label.ranks.length
    }
    if (post.length > 0) yield { entry: { name: 'HeReveal', record: holder.reveal(post) } }
  }
  /** Whether a label's condition has come about, as this seat sees it (§6.2). */
  private async holds({ scope, cond }: LabelRequest): Promise<boolean> {
    if (cond.kind === 'final') {
      const closed = this.s.closedThrough(cond.domain)
      return closed !== null && closed >= cond.at
    }
    const row = await this.s.row(scope.domain, cond.topic, cond.path)
    return row !== null && equalBytes(rowDigest(row), cond.digest)
  }
  private async *resealing(lid: Uint8Array, request: LabelRequest, next: HeEpoch): AsyncGenerator<Due> {
    const to = labelId({ ...request, eid: next.eid }), row = await this.s.he.row('label', to)
    const b = row?.kind === 'named' ? await this.s.content(row.cas) : null, ranks = await this.openRanks('reseal', lid)
    if (b === null || ranks.length === 0) return
    const { message, content } = this.holder.reseal(lid, { lid: to, b }, ranks)
    yield { entry: { name: 'HeSubsetMsg', record: message }, content }
  }

  // Windows

  private windowLabel({ domain, windowMs, day, window }: WindowName): Uint8Array { return windowLabelId(this.epoch.eid, domain, windowMs, day, window) }
  /** The roots of today and tomorrow. */
  private async *rooting(): AsyncGenerator<Due> {
    const { s, holder } = this, today = this.dayOf(s.nowMs), first = today < this.epoch.startDay ? this.epoch.startDay : today
    if (holder.lack(this.commits) !== null) return
    for (const { domain, windowMs } of s.windows) for (const day of [first, first + 1n]) {
      if (!this.inDays(day) || !this.unsaid(onRoot(domain, windowMs, day)) || await s.he.row('root', rootKey(domain, day, windowMs, holder.seat)) !== null) continue
      yield { entry: { name: 'HeDayRoot', record: holder.dayRoot(domain, windowMs, day).root } }
    }
  }
  private async *wanting(): AsyncGenerator<Due> {
    const { s, epoch } = this
    if (this.dayOf(s.nowMs) >= epoch.startDay + BigInt(epoch.days + epoch.tailDays)) return
    for (const name of s.sealed) {
      const { domain, windowMs, day, window } = name
      if (
        !this.inDays(day)
        || !Number.isInteger(windowMs)
        || windowMs < 1
        || DAY_MS % windowMs !== 0
        || !Number.isInteger(window)
        || window < 0
        || window >= DAY_MS / windowMs
        || await s.he.row('label', this.windowLabel(name)) !== null
      ) continue
      // Without `f + 1` roots nobody can have sealed to it, and the program takes no want
      let roots = 0
      for (const seat of epoch.seats.keys()) if (await s.he.row('root', rootKey(domain, day, windowMs, seat)) !== null) roots++
      if (roots <= epoch.f) continue
      if (!s.coming.some(({ entry: e }) => e.name === 'HeWant' && sameWindow(e.record, name))) yield { entry: { name: 'HeWant', record: { domain, windowMs, day, window } } }
    }
  }

  // Jobs

  private async *working(): AsyncGenerator<Due> {
    const { s, holder } = this
    for (const [name, asked] of this.jobs) {
      const { ref, job } = asked, request = this.keys.get(hex(job.kid))!
      if (await s.he.settled(ref, 'header') === null || await s.he.row('refused', ref) !== null || await s.he.row('result', ref) !== null) {
        this.runs.delete(name)
        continue
      }
      const run = this.runs.get(name) ?? await this.run(asked, request)
      // Something is not here yet
      if (run === undefined) continue
      this.runs.set(name, run)
      const { message, content } = holder.header(ref, run), said = (await s.he.settled(ref, 'header'))?.[0] ?? null
      const entry: Extract<Entry, { name: 'HeHeader' | 'HeRefuse' }> = content === null ? { name: 'HeRefuse', record: message } : { name: 'HeHeader', record: message as HeHeader }
      if (said === null && this.unsaid(`job/${name}`)) yield content === null ? { entry } : { entry, content }
      // Taken, and with the header that this seat has too: shares of another would be of ciphertexts that it did not check
      if (run === null || said === null || !equalBytes(said, postDigest(entry))) continue
      const ranks = await this.openRanks('share', ref)
      if (ranks.length > 0) {
        const { message, content } = holder.shares(request, run, ranks)
        yield { entry: { name: 'HeShare', record: message }, content }
      }
      if (!this.unsaid(`result/${name}`)) continue
      const settled = await this.payloads('share', ref)
      if (settled !== null) yield { entry: { name: 'HeResult', record: holder.result(request, run.header, settled) } }
    }
  }
  /** `he-eval` by this seat itself. Undefined while it lacks anything: content that is not here is no fault of the job (§10.3). */
  private async run({ ref, job, seen }: AskedJob, request: KeyRequest): Promise<Evaluated | null | undefined> {
    const { s } = this, key = await s.he.row('key', job.kid), publicKey = key === null ? null : await s.content(key.cas)
    const rlk = request.set !== 'B13' ? undefined : key?.rlk === undefined ? null : await s.content(key.rlk)
    const rows = await s.rows(seen)
    if (publicKey === null || rlk === null || rows === null) return undefined
    const plain = new Map<string, Uint8Array>()
    for (const op of job.circuit) {
      if (op[0] !== 'pmul' || typeof op[3] !== 'string') continue
      const bytes = await s.content(op[3])
      if (bytes === null) return undefined
      plain.set(op[3], bytes)
    }
    const inputs: EvalInput[] = []
    for (const row of jobInputs(job.inputs, rows)) {
      const names = contentOf(row)
      if (names === null) { inputs.push({ row, content: new Uint8Array(), proved: null }); continue }
      const content = await s.content(names.cas), proof = await s.content(names.proof)
      if (content === null || proof === null) return undefined
      inputs.push({ row, content, proved: await s.proved(proof) })
    }
    return this.holder.evaluate(ref, job, { request, publicKey, rlk }, inputs, name => plain.get(name)!)
  }
}

const sameWindow = (a: WindowName, b: WindowName): boolean => a.day === b.day && a.window === b.window && a.windowMs === b.windowMs && equalBytes(a.domain, b.domain)
