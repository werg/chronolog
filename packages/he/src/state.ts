/**
 * What the program of the `he` domain answers about its state (`rust/he/program`, `message.rs`): a row of §12.3, how far a ceremony is, and what is
 * settled. So a seat keeps nothing of its own but its seeds, and never works out again what the program has decided.
 */
import { b32, type Codec, decode, encode, HeFormatError, list, map, nullable, oneOf, type Of, pair, uint } from './codec.js'
import { type CborValue, encodeCanonicalCbor, utf8 } from '@chronolog/canonical'
import { beacon, type BeaconOptions, type EpochBeacon } from './beacon.js'
import { H } from './names.js'
import { ENTRIES, type Entry, type EntryName, type HeEpoch, ROWS, type Rows } from './records.js'

/** A subset in its ceremony: what it stands dealt with, or whose turn it is, or null if nobody is left. */
export type Slot = { readonly dealer: number; readonly deal: number; readonly commit: Uint8Array } | { readonly dealer: number } | null
const seat = uint(12), ranks = list(uint(714))
const slot: Codec<Slot> = {
  put: v => v === null ? [] : 'deal' in v ? [BigInt(v.dealer), BigInt(v.deal), v.commit] : [BigInt(v.dealer)],
  take(value) {
    const of = Array.isArray(value) ? value as readonly CborValue[] : null
    if (of === null || of.length === 2 || of.length > 3) throw new HeFormatError('a subset of a ceremony')
    if (of.length === 0) return null
    const dealer = seat.take(of[0]!)
    return of.length === 1 ? { dealer } : { dealer, deal: uint().take(of[1]!), commit: b32.take(of[2]!) }
  },
}
/** An open complaint of the box `(dealer, deal, to)`, and who passed it over. */
export interface OpenComplaint { readonly dealer: number; readonly deal: number; readonly to: number; readonly passed: readonly number[] }
const complaint: Codec<OpenComplaint> = {
  put: ({ dealer, deal, to, passed }) => [BigInt(dealer), BigInt(deal), BigInt(to), passed.map(BigInt)],
  take(value) {
    if (!Array.isArray(value) || value.length !== 4) throw new HeFormatError('a complaint')
    const [dealer, deal, to, passed] = value as readonly CborValue[]
    return { dealer: seat.take(dealer!), deal: uint().take(deal!), to: seat.take(to!), passed: list(seat).take(passed!) }
  },
}
export const CeremonyState = map({
  phase: oneOf('dealing', 'ready', 'failed'),
  /** Seats. */
  convicted: list(seat),
  /** Seats whose check stands. */
  checked: list(seat),
  /** The number of each seat's next deal. */
  next: list(uint()),
  /** By rank. */
  slots: list(slot),
  complaints: list(complaint),
  lacks: list(pair(seat, ranks)),
})
export type CeremonyState = Of<typeof CeremonyState>
export type SettledKind = 'part' | 'rkg1' | 'rkg2' | 'reseal' | 'reveal' | 'share' | 'confirm' | 'header' | 'result'
const Settled = nullable(list(nullable(b32)))

/** Asks the program of a state: an interface of its, and the bytes asked. Nothing is an empty answer. */
export type Query = (name: string, ask: Uint8Array) => Promise<Uint8Array>

export class HeState {
  constructor(private readonly query: Query) {}
  async row<K extends keyof Rows>(table: K, key: Uint8Array): Promise<Rows[K] | null> {
    const answer = await this.query('he/read/1', encodeCanonicalCbor([table, key]))
    return answer.length === 0 ? null : decode(ROWS[table] as unknown as Codec<Rows[K]>, answer)
  }
  /** Null: nobody has posted anything of the epoch. */
  async ceremony(number: bigint): Promise<CeremonyState | null> { return decode(nullable(CeremonyState), await this.query('he/ceremony/1', encodeCanonicalCbor(number))) }
  /** What is settled of a key, label or job: by rank, or for a key's confirmations of its public key, the sum of round 1 and the relinearisation key. Null: it was not taken in. */
  async settled(name: Uint8Array, kind: SettledKind): Promise<readonly (Uint8Array | null)[] | null> { return decode(Settled, await this.query('he/settled/1', encodeCanonicalCbor([name, kind]))) }
  /** Read and verify an epoch's ungrindable beacon at this finalized cut (`docs/HOMOMORPHIC.md §6`). */
  beacon(domain: Uint8Array, epoch: HeEpoch, options: Omit<BeaconOptions, 'state'>): Promise<EpochBeacon> {
    return beacon(domain, epoch, { ...options, state: this })
  }
}

/** What is needed of a session of the log (`LogSession` of @chronolog/peer-session). */
export interface FinalQueries {
  queryFinal(topic: string, input: { readonly name: string; readonly ask: Uint8Array }): Promise<
    | { readonly kind: 'final'; readonly value: unknown; readonly cut: { readonly throughMs: number; readonly sequence?: { readonly height: number; readonly head: string } } }
    | { readonly kind: 'pending'; readonly reason: string }
  >
}
/** More of the domain got final while a seat was asking, or it can't be read now. Nothing came of the call: begin again with a new `finalState`. */
export class StateMovedError extends Error {
  override readonly name = 'StateMovedError'
  constructor(readonly reason: string) { super(`HE_STATE_MOVED: ${reason}`) }
}
/**
 * The program's state at the final cut of a session, with the program at `topic`. Null: nothing is final here yet. A session goes on meanwhile, so an answer from another cut is refused
 * (`StateMovedError`). Between this and `due`, `take` is given every entry that is final by then.
 */
export async function finalState(session: FinalQueries, topic: string): Promise<{ readonly he: HeState; readonly throughMs: number } | null> {
  const first = await session.queryFinal(topic, { name: 'he/ceremony/1', ask: encodeCanonicalCbor(0n) })
  if (first.kind === 'pending') return null
  const { throughMs, sequence } = first.cut
  const he = new HeState(async (name, ask) => {
    const answer = await session.queryFinal(topic, { name, ask })
    if (answer.kind === 'pending') throw new StateMovedError(answer.reason)
    if (answer.cut.throughMs !== throughMs || answer.cut.sequence?.head !== sequence?.head) throw new StateMovedError('cut')
    if (!(answer.value instanceof Uint8Array)) throw new HeFormatError('an answer of a batch program')
    return answer.value
  })
  return { he, throughMs }
}

/** What counts of a post that all seats make: all of it but the seat. */
export function postDigest({ name, record }: Extract<Entry, { record: { readonly seat: number } }>): Uint8Array {
  return H('post', utf8(name), Uint8Array.of(0), encode(ENTRIES[name as EntryName] as Codec<unknown>, { ...record, seat: 0 }))
}
