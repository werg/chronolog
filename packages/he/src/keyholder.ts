/**
 * What a keyholder posts, one function for each record (docs/HOMOMORPHIC.md §5.4, §6, §8, §10.3). When each is due says `duties.ts`.
 *
 * **Only an epoch's own seeds are kept,** in the device's key store. Those of its keys and labels follow from them, so erasing the epoch erases all.
 * Every function is one of the seeds and its arguments and gives the same bytes again, but for `deal` and `hand`, which draw seeds and coins.
 */
import { concatBytes, equalBytes } from '@chronolog/canonical'
import { computeBlobDagHash } from '@chronolog/records'
import { b32, decode, encode, HeFormatError, hex, type Of, pair, record, rising, uint } from './codec.js'
import { type Committee, committeeOf } from './committee.js'
import { HeError, type HeModule } from './module.js'
import { H, keyId, labelId, le, seedCommit, seenDigest, windowLabelId } from './names.js'
import {
  type ConfirmKind, Contribution, type HeCheck, type HeComplain, type HeConfirm, type HeDayRoot, type HeDeal, type HeEpoch, type HeHand, type HeHeader, type HeLack, type HeOpen,
  type HePass, type HeRefuse, type HeResult, type HeReveal, type HeSeen, type HeShare, type HeSubsetMsg, Job, JobHeader, type KeyRequest, type LabelRequest, Plaintext, residueBytes,
  SETS, setAt, type SubsetKind,
} from './records.js'

/** The device's own store for secrets, never a page's. **Whoever posts what a function gave has to have written the store down before.** */
export interface SecretStore {
  get(name: string): Uint8Array | undefined
  set(name: string, value: Uint8Array): void
  delete(name: string): void
  names(): Iterable<string>
}
export interface KeyholderSeat {
  /** The seat's id in the roster. */
  readonly id: Uint8Array
  /** The seed of 64 bytes of its ML-KEM-768 key. */
  readonly dk: Uint8Array
  readonly store: SecretStore
}
/** A post with its content, which the entry declares. */
export interface Post<T> { readonly message: T; readonly content: Uint8Array }

/** What an evaluation is given of a key (§10.2). */
export interface EvalKey { readonly request: KeyRequest; readonly publicKey: Uint8Array; readonly rlk?: Uint8Array | undefined }
/** One input of a job: the row as it stands, or null; the ciphertext's content; and what its proof shows that `he-seal` wrote, or null if it does not hold. */
export interface EvalInput { readonly row: Uint8Array | null; readonly content: Uint8Array; readonly proved: Uint8Array | null }
export interface Evaluated { readonly header: Uint8Array; readonly outputs: readonly Uint8Array[] }

/** What a dealer keeps of a deal until the epoch is ready. */
const Dealt = record({ seeds: rising(pair(uint(714), b32), ([rank]) => rank), coins: rising(pair(uint(12), b32), ([to]) => to) })
type Dealt = Of<typeof Dealt>
type Ranked = readonly (readonly [rank: number, value: Uint8Array])[]

/** The digest's tag for each kind of subset message (§11.2). */
const TAGS: Readonly<Record<SubsetKind | 'share', string>> = { 'lk-part': 'lk-part', 'bgv-part': 'bgv-part', rkg1: 'rkg1', rkg2: 'rkg2', reseal: 'reseal-msg', share: 'share' }
export const payloadDigest = (kind: SubsetKind | 'share', rank: number, payload: Uint8Array): Uint8Array => H(TAGS[kind], le(rank, 2), payload)
/** The name that a log gives content. */
export const nameOf = (content: Uint8Array): string => `cas:sha256-${computeBlobDagHash(content)}`

/** `{set, t, s, kappa}` of a key (§8.1). */
export const shapeOf = (request: Pick<KeyRequest, 'set' | 'dmax'>, subsets: number): { readonly set: string; readonly t: number; readonly s: number; readonly kappa: number } =>
  ({ set: request.set, t: 65536, s: subsets, kappa: 72 - Math.clz32(request.dmax - 1) })

export class Keyholder {
  readonly committee: Committee
  /** The place in this epoch's roster. */
  readonly seat: number
  /** The subsets that the seat is in. */
  readonly ranks: readonly number[]
  private readonly at: string
  constructor(private readonly wasm: HeModule, readonly epoch: HeEpoch, private readonly own: KeyholderSeat, private readonly random = (): Uint8Array => globalThis.crypto.getRandomValues(new Uint8Array(32))) {
    this.committee = committeeOf(epoch)
    this.seat = epoch.seats.findIndex(({ id }) => equalBytes(id, own.id))
    if (this.seat < 0) throw new RangeError('HE_SEAT: the device has no seat in this epoch')
    this.ranks = this.committee.ranksOf(this.seat)
    this.at = `he/${hex(epoch.eid)}/`
  }

  // The ceremony (§5.4)

  private seed(rank: number): Uint8Array {
    const seed = this.own.store.get(`${this.at}seed/${rank}`)
    if (seed === undefined) throw new RangeError(`HE_SEED: no seed of subset ${rank}`)
    return seed
  }
  /** Whether the seat has the seed that this commitment is of. */
  holds(rank: number, commit: Uint8Array): boolean {
    const seed = this.own.store.get(`${this.at}seed/${rank}`)
    return seed !== undefined && equalBytes(seedCommit(this.epoch.eid, rank, seed), commit)
  }
  private box(to: number, ranks: readonly number[], coins: Uint8Array): Uint8Array {
    return this.sealBox(to, coins, ranks.map(rank => this.seed(rank)))
  }
  private sealBox(to: number, coins: Uint8Array, seeds: readonly Uint8Array[]): Uint8Array {
    return this.wasm.bytes('box_seal', { eid: this.epoch.eid, from: this.seat, to, ek: this.epoch.seats[to]!.ek, coins, seeds })
  }
  /** The seeds in a box that was sent to this seat, or null if it does not open. */
  private openBox(from: number, box: Uint8Array, count: number): readonly Uint8Array[] | null {
    return refused(() => this.wasm.list('box_open', { eid: this.epoch.eid, from, to: this.seat, dk: this.own.dk, box, count }))
  }

  /** Deals these subsets, whose turn the seat has. The same deal asked for again is the same: a second one with other seeds would contradict the first. */
  deal(ranks: readonly number[], deal: number): HeDeal {
    if (ranks.length === 0 || !ranks.every(rank => this.ranks.includes(rank))) throw new RangeError('HE_RANK: a subset that the seat is not in')
    const name = `${this.at}deal/${deal}`, kept = this.own.store.get(name)
    let dealt: Dealt | null = kept === undefined ? null : decode(Dealt, kept)
    if (dealt === null || dealt.seeds.map(([rank]) => rank).join() !== ranks.join()) {
      const to = this.epoch.seats.map((_, seat) => seat).filter(seat => seat !== this.seat && ranks.some(rank => this.committee.has(rank, seat)))
      dealt = { seeds: ranks.map(rank => [rank, this.random()]), coins: to.map(seat => [seat, this.random()]) }
      this.own.store.set(name, encode(Dealt, dealt))
    }
    for (const [rank, seed] of dealt.seeds) this.own.store.set(`${this.at}seed/${rank}`, seed)
    return {
      epoch: this.epoch.number, seat: this.seat, deal,
      commits: dealt.seeds.map(([rank, seed]) => [rank, seedCommit(this.epoch.eid, rank, seed)]),
      boxes: dealt.coins.map(([to, coins]) => [to, this.dealtBox(dealt, to, coins)]),
    }
  }
  private dealtBox(dealt: Dealt, to: number, coins: Uint8Array): Uint8Array {
    return this.sealBox(to, coins, dealt.seeds.flatMap(([rank, seed]) => this.committee.has(rank, to) ? [seed] : []))
  }
  /**
   * Opens the boxes of the deals that stand, and keeps the seeds that are as committed. `commits`: by rank, what the subset stands dealt with now, or
   * null. Gives the boxes to complain of, and the check once every seed is there.
   */
  check(commits: readonly (Uint8Array | null)[], deals: readonly HeDeal[]): { readonly check: HeCheck | null; readonly complaints: readonly HeComplain[] } {
    const complaints = deals.filter(deal => deal.seat !== this.seat && !this.take(deal.seat, deal.commits, deal.boxes.find(([to]) => to === this.seat)?.[1], commits))
      .map(({ seat: dealer, deal }) => ({ epoch: this.epoch.number, seat: this.seat, dealer, deal }))
    return { check: this.checked(commits), complaints }
  }
  /** The check, if the seat holds every seed of its. */
  checked(commits: readonly (Uint8Array | null)[]): HeCheck | null {
    const mine = this.ranks.map(rank => commits[rank] ?? null)
    return mine.every((commit, i) => commit !== null && this.holds(this.ranks[i]!, commit))
      ? { epoch: this.epoch.number, seat: this.seat, seen: seenDigest(this.epoch.eid, mine as readonly Uint8Array[]) } : null
  }
  /** Takes what stands out of a box. False if a seed that stands is not in it. */
  private take(from: number, sent: Ranked, box: Uint8Array | undefined, commits: readonly (Uint8Array | null)[]): boolean {
    const shared = sent.filter(([rank]) => this.committee.has(rank, this.seat))
    const stands = ([rank, commit]: Ranked[number]): boolean => commits[rank] != null && equalBytes(commits[rank], commit)
    if (!shared.some(item => stands(item) && !this.holds(...item))) return true
    const seeds = box === undefined ? null : this.openBox(from, box, shared.length)
    if (seeds === null) return false
    shared.forEach(([rank, commit], i) => {
      if (stands([rank, commit]) && equalBytes(seedCommit(this.epoch.eid, rank, seeds[i]!), commit)) this.own.store.set(`${this.at}seed/${rank}`, seeds[i]!)
    })
    return shared.every(item => !stands(item) || this.holds(...item))
  }
  /** Answers a complaint of a box that this seat dealt. **Makes its seeds public.** */
  open({ deal, seat: to }: HeComplain): HeOpen {
    const kept = this.own.store.get(`${this.at}deal/${deal}`), dealt = kept === undefined ? undefined : decode(Dealt, kept)
    const coins = dealt?.coins.find(([seat]) => seat === to)?.[1]
    if (dealt === undefined || coins === undefined) throw new RangeError('HE_BOX: no such box, or the epoch is ready')
    return { epoch: this.epoch.number, dealer: this.seat, deal, to, coins, box: this.dealtBox(dealt, to, coins) }
  }
  pass(dealer: number, on: HePass['on']): HePass { return { epoch: this.epoch.number, seat: this.seat, dealer, on } }
  /** The epoch is ready: the coins of its boxes go, and with them what could open one. */
  ready(): void { this.drop(`${this.at}deal/`) }
  lack(commits: readonly (Uint8Array | null)[]): HeLack | null {
    const ranks = this.ranks.filter(rank => commits[rank] != null && !this.holds(rank, commits[rank]))
    return ranks.length === 0 ? null : { epoch: this.epoch.number, seat: this.seat, ranks }
  }
  /** Seeds for a seat that lacks them, of subsets that both are in alone. */
  hand({ seat: to, ranks: lacked }: HeLack, commits: readonly (Uint8Array | null)[]): HeHand | null {
    const ranks = lacked.filter(rank => this.committee.has(rank, to) && this.ranks.includes(rank) && commits[rank] != null && this.holds(rank, commits[rank]))
    return to === this.seat || ranks.length === 0 ? null : { epoch: this.epoch.number, seat: this.seat, to, ranks, box: this.box(to, ranks, this.random()) }
  }
  /** Takes the seeds of a hand that are as committed. */
  handed({ seat, to, ranks, box }: HeHand, commits: readonly (Uint8Array | null)[]): void {
    if (to === this.seat && ranks.every(rank => commits[rank] != null && this.ranks.includes(rank))) this.take(seat, ranks.map(rank => [rank, commits[rank]!]), box, commits)
  }

  // Keys and labels

  seen(row: Omit<HeSeen, 'seat'>): HeSeen { return { seat: this.seat, ...row } }
  private derived(rank: number, of: { readonly kid: Uint8Array } | { readonly lid: Uint8Array }): Uint8Array {
    return this.wasm.bytes('derive', { kind: 'kid' in of ? 'key' : 'label', seed: this.seed(rank), ...of })
  }
  /** One payload for each of `ranks`, posted together. */
  private message(kind: SubsetKind, ref: Uint8Array, ranks: readonly number[], payload: (rank: number) => Uint8Array): Post<HeSubsetMsg> {
    const payloads = ranks.map(payload), content = concatBytes(...payloads)
    return { message: { kind, ref, seat: this.seat, items: ranks.map((rank, i) => [rank, payloadDigest(kind, rank, payloads[i]!)]), content: nameOf(content) }, content }
  }
  private ofEpoch(eid: Uint8Array): void { if (!equalBytes(eid, this.epoch.eid)) throw new RangeError('HE_EPOCH: asked of another epoch') }
  /** `ranks`: of the seat's subsets those that are not settled. */
  keyParts(request: KeyRequest, ranks: readonly number[] = this.ranks): Post<HeSubsetMsg> {
    this.ofEpoch(request.eid)
    const kid = keyId(request), shape = shapeOf(request, this.committee.subsets.length)
    return this.message('bgv-part', kid, ranks, rank => this.wasm.bytes('bgv_part', { shape, kid, seed: this.derived(rank, { kid }) }))
  }
  labelParts(request: LabelRequest, ranks: readonly number[] = this.ranks): Post<HeSubsetMsg> {
    this.ofEpoch(request.eid)
    const lid = labelId(request)
    return this.message('lk-part', lid, ranks, rank => this.wasm.bytes('lk_part', { lid, seed: this.derived(rank, { lid }) }))
  }
  /** Round 1 of a relinearisation key (§8.5), and round 2 once there is a `sum`. **Only for the sum that is confirmed:** two would give two samples with the same errors. */
  relinParts(request: KeyRequest, sum: Uint8Array | null, ranks: readonly number[] = this.ranks): Post<HeSubsetMsg> {
    this.ofEpoch(request.eid)
    const kid = keyId(request)
    return sum === null
      ? this.message('rkg1', kid, ranks, rank => this.wasm.bytes('rkg_round1', { kid, seed: this.derived(rank, { kid }) }))
      : this.message('rkg2', kid, ranks, rank => this.wasm.bytes('rkg_round2', { kid, seed: this.derived(rank, { kid }), sum1: sum }))
  }
  /** Adds up the payloads that are settled, by rank. `rlk` needs the sum of round 1 too. */
  confirm(kind: ConfirmKind, of: KeyRequest | LabelRequest, settled: readonly Uint8Array[], sum1?: Uint8Array): Post<HeConfirm> {
    const post = (ref: Uint8Array, digest: Uint8Array, content: Uint8Array): Post<HeConfirm> => ({ message: { kind, ref, seat: this.seat, digest, content: nameOf(content) }, content })
    if (!('set' in of)) {
      const lid = labelId(of), { b, pkid } = this.wasm.fields<{ b: Uint8Array; pkid: Uint8Array }>('lk_public', { lid, parts: settled })
      return post(lid, pkid, b)
    }
    const kid = keyId(of)
    if (kind === 'bgv') {
      const key = this.wasm.record('bgv_public', { shape: shapeOf(of, this.committee.subsets.length), kid, parts: settled })
      return post(kid, H('pk', key), key)
    }
    if (kind === 'rkg1') {
      const sum = this.wasm.bytes('rkg_sum1', { kid, parts: settled })
      return post(kid, H('rkg-sum', sum), sum)
    }
    const rlk = this.wasm.record('rkg_finish', { kid, sum1: sum1 ?? null, parts: settled })
    return post(kid, H('rlk', rlk), rlk)
  }

  // Windows (§6.3)

  /** The seat's root for a day, and what it serves to whoever seals: of subset `rank` the part for window `w`, and the way to it below the root. */
  dayRoot(domain: Uint8Array, windowMs: number, day: bigint): { readonly root: HeDayRoot; readonly part: (rank: number, w: number) => Uint8Array; readonly proof: (rank: number, w: number) => readonly Uint8Array[] } {
    const leaves = this.wasm.bytes('day_leaves', { eid: this.epoch.eid, domain, windowMs, day, seeds: this.ranks.map(rank => [rank, this.seed(rank)]) })
    const windows = leaves.length / 32 / this.ranks.length
    // All levels, from the leaves up
    const levels = [Array.from({ length: 2 ** Math.ceil(Math.log2(leaves.length / 32)) }, (_, i) => i * 32 < leaves.length ? leaves.subarray(i * 32, (i + 1) * 32) : new Uint8Array(32))]
    for (let below = levels[0]!; below.length > 1; levels.push(below)) below = Array.from({ length: below.length / 2 }, (_, i) => H('merkle', below[2 * i]!, below[2 * i + 1]!))
    return {
      root: { epoch: this.epoch.number, seat: this.seat, domain, windowMs, day, root: levels.at(-1)![0]!.slice() },
      part: (rank, w) => {
        const lid = windowLabelId(this.epoch.eid, domain, windowMs, day, w)
        return this.wasm.bytes('lk_part', { lid, seed: this.derived(rank, { lid }) })
      },
      proof: (rank, w) => {
        const place = this.ranks.indexOf(rank)
        if (place < 0 || !(w >= 0 && w < windows)) throw new RangeError('HE_WINDOW: no such leaf')
        return levels.slice(0, -1).map((level, height) => level[(place * windows + w) >> height ^ 1]!.slice())
      },
    }
  }
  /** **Makes the labels' seeds public.** For conditions that the seat saw hold. `ranks`: those to reveal of each label. */
  reveal(labels: readonly { readonly lid: Uint8Array; readonly ranks?: readonly number[] }[]): HeReveal {
    const shown = labels.map(({ lid, ranks = this.ranks }) => [lid, ranks.map(rank => [rank, this.derived(rank, { lid })] as const)] as const)
    return { seat: this.seat, labels: shown.sort(([a], [b]) => hex(a) < hex(b) ? -1 : 1) }
  }
  /** The seeds of a label for that of the next epoch (§6.7), whose key `b` is settled. */
  reseal(lid: Uint8Array, next: { readonly lid: Uint8Array; readonly b: Uint8Array }, ranks: readonly number[] = this.ranks): Post<HeSubsetMsg> {
    return this.message('reseal', lid, ranks, rank => this.wasm.bytes('reseal', { seed: this.seed(rank), lid, next: next.lid, b: next.b }))
  }

  // Jobs (§10.3)

  /** Runs a job. Null: it refuses. `plaintext`: the content that the circuit names, which has to be there, as all content of the inputs has. */
  evaluate(ref: Uint8Array, job: Job, key: EvalKey, inputs: readonly EvalInput[], plaintext: (name: string) => Uint8Array): Evaluated | null {
    return refused(() => {
      const circuit = job.circuit.map((op): Job['circuit'][number] => {
        if (op[0] !== 'pmul' || typeof op[3] !== 'string') return op
        const bytes = plaintext(op[3])
        // Content that is no plaintext is the job's fault. The crate would say so of the whole job's bytes
        decode(Plaintext, bytes)
        return ['pmul', op[1], op[2], bytes]
      })
      const { header, outputs } = this.wasm.fields<{ header: Uint8Array; outputs: readonly Uint8Array[] }>('eval', {
        ref, job: encode(Job, { ...job, circuit }), shape: shapeOf(key.request, this.committee.subsets.length), pk: key.publicKey, rlk: key.rlk,
        inputs: inputs.map(({ row, content, proved }) => ({ row, content, proved })),
      })
      return { header, outputs }
    })
  }
  header(ref: Uint8Array, run: Evaluated | null): { readonly message: HeHeader | HeRefuse; readonly content: Uint8Array | null } {
    if (run === null) return { message: { job: ref, seat: this.seat }, content: null }
    const { inputs, included, bits, outputs } = decode(JobHeader, run.header)
    return {
      message: { job: ref, seat: this.seat, header: H('header', run.header), content: nameOf(run.header), inputs, included, bits, coefficients: outputs.reduce((sum, { J }) => sum + J.length, 0) },
      content: run.header,
    }
  }
  /** **Only for a job that is taken, and the seat's own run of it.** Shares beyond the key's budget would show its secret. */
  shares(request: KeyRequest, run: Evaluated, ranks: readonly number[] = this.ranks): Post<HeShare> {
    this.ofEpoch(request.eid)
    const { job, outputs } = decode(JobHeader, run.header), kid = keyId(request), shape = shapeOf(request, this.committee.subsets.length)
    const payloads = ranks.map(rank => {
      const seed = this.derived(rank, { kid })
      return concatBytes(...outputs.map(({ J }, i) => this.wasm.bytes('share', { shape, ct: run.outputs[i]!, seed, J })))
    })
    const content = concatBytes(...payloads)
    return { message: { job, seat: this.seat, header: H('header', run.header), items: ranks.map((rank, i) => [rank, payloadDigest('share', rank, payloads[i]!)]), content: nameOf(content) }, content }
  }
  /** `settled`: by rank, each subset's shares of all outputs, as `HeShare` has them. */
  result(request: KeyRequest, header: Uint8Array, settled: readonly Uint8Array[]): HeResult {
    const { job, outputs } = decode(JobHeader, header), shape = shapeOf(request, this.committee.subsets.length)
    let at = 0
    const values = outputs.map(({ level, J }, output) => {
      const length = residueBytes(J.length, level, SETS[setAt(level)].bits), shares = settled.map(all => all.subarray(at, at + length))
      at += length
      return this.wasm.list<bigint>('result', { shape, header, output, shares }).map(Number)
    })
    return { job, seat: this.seat, header: H('header', header), values }
  }

  // Erasure (§5.8)

  /** All that the seat has of this epoch. A day after its tail has ended, and once every job that was taken is answered. */
  erase(): void { this.drop(this.at) }
  private drop(prefix: string): void { for (const name of [...this.own.store.names()]) if (name.startsWith(prefix)) this.own.store.delete(name) }
}

/** What `run` gives, or null if the input is refused. A fault of the device goes on up. */
function refused<T>(run: () => T): T | null {
  try { return run() } catch (error) {
    if (error instanceof HeError || error instanceof HeFormatError) return null
    throw error
  }
}
/** The names of the content that an input needs, or null where its row is no contribution: then it needs none and is left out. */
export function contentOf(row: Uint8Array | null): { readonly cas: string; readonly proof: string } | null {
  const { cas, proof } = row === null ? {} as Partial<Contribution> : refused(() => decode(Contribution, row)) ?? {}
  return cas === undefined || proof === undefined ? null : { cas, proof }
}
