/**
 * What the seats of a drawn group say in the log after a run that failed, until it knows who goes (docs/PRIVATE_COMPUTE_PHASE2-4.md §6.5). Then the next try has the same dealing, and who stood by steps in.
 *
 *   seat.stopAt(stoppedAt(log.halts))                     // as soon as the log has that somebody stopped
 *   const move = await nextOfTry(me, log, late)           // what this seat says next: computing, standing by or out
 *   if (move !== null) { …put(move.file); …post(move.entry) }
 *
 * 1. **All who compute halt,** and say after how many rounds they stopped, or that they stopped since others did. What counts is the lowest number: up to there everybody can say what there was.
 * 2. **They tell** what they saw and did up to there, each once. The engine makes it (`rust/private/engine-life`), and covers what it shows with numbers that the asker dealt for this try alone. Of the round after the engine's check, in which the seats show
 *    each other their masked outputs, a seat says what it was shown.
 * 3. If nobody lied in it, a share of the inputs may be off. Then those who stand by tell a line about theirs.
 * 4. **All say who goes.** What `c + 1` of the group say alike counts, and so what an honest one worked out. All have the same files, so they come to the same.
 *
 * | word | when | |
 * |---|---|---|
 * | `cheat` | this one contradicts more than `c` others or itself, or says what is no statement, or stopped without a reason | it stands for no group for a month |
 * | `pair` | one of two lied, and nobody can tell which | both are out of this request, and nobody is barred |
 * | `gone` | it doesn't say what it has to in time, more than `c` waited for it and heard nothing, or its shares don't fit, which can be the asker's fault. Or these are three of which one held the run up (`accused`) | out of this request |
 *
 * So each failure costs a liar its seat, and with it at most one honest seat goes, or two if it only held the run up. Whoever keeps silent in the log is `gone` and goes alone. Nothing is said where nobody can say it, as with a dealing that has no cover: such a run ends with its time.
 *
 * The files aren't sealed. What is in them each member of the log could ask for anyway, and a liar that seals could give two seats two things.
 */
import { concatBytes, equalBytes } from '@chronolog/canonical'
import { engineGroup, openGroupDealing, shownBytes } from './drawn.js'
import type { EngineGroup, SplitEngine } from './engine.js'
import { idBytes, packList, readList } from './form.js'
import type { SplitClosed, SplitJournal, SplitStore } from './journal.js'
import { computing, contentHash, holders, splitContext, splitRequestId, type SplitRun } from './request.js'
import { journalOf } from './seat.js'

/** What the log has of this try, **in its final state**, for each seat of the group. */
export interface GroupTry {
  /** The row `halts`. Null where a seat said nothing, and `[null]` where it stopped since others did. */
  readonly halts: readonly (readonly [rounds: number | null] | null)[]
  /** The files in the rows `told`. */
  readonly told: readonly (Uint8Array | null)[]
}
/** A seat of the group, whatever it did in this try. */
export interface TrySeat {
  readonly run: SplitRun
  /** Its place in the group, from 0. */
  readonly seat: number
  readonly secretKey: Uint8Array
  readonly engine: SplitEngine
  /** That with which it computed, if it did. */
  readonly store: SplitStore
  readonly dealing: Uint8Array
}
type Word = 'pair' | 'cheat' | 'gone'
/** Entries of the program `groups`. */
export type TryEntry =
  | readonly ['halt', Uint8Array, bigint, bigint | null]
  | readonly ['tell', Uint8Array, bigint, Uint8Array]
  | readonly ['word', Uint8Array, bigint, bigint, readonly [Word, ...bigint[]]]
/** `file` is the content that the entry declares. */
export interface TryMove { readonly entry: TryEntry; readonly file: Uint8Array | null }

/** After how many rounds the first seat stopped, by its own word. Null while nobody did. */
export function stoppedAt(halts: GroupTry['halts']): number | null {
  const all = halts.flatMap(halt => halt === null || halt[0] === null ? [] : [halt[0]])
  return all.length === 0 ? null : Math.min(...all)
}

/** What a seat says of its own end. Undefined where it says nothing. */
function haltOf(end: SplitClosed, c: number): number | null | undefined {
  if ('output' in end) return null
  switch (end.why) {
    case 'told': return null
    case 'check': case 'message': return end.round
    // With so many it was this seat that had no network. In vain means in the round that it was in
    case 'gone': return end.who.length > c ? undefined : end.round + 1
    case 'broken': return undefined
  }
}

/**
 * What this seat says next. Null: nothing now. While nothing changes in the log it is the same again, and has to be said once.
 *
 * `late`: others had more than enough time for what they have to say next. That is longer than an honest seat may wait in a run (`waitMs`), and than an entry takes to be final. It is this device's own judgement, and counts
 * only if `c + 1` have the same.
 *
 * Fails with a `SplitFormatError` (`unreadable`) where the dealing has nothing for this seat.
 */
export async function nextOfTry(me: TrySeat, log: GroupTry, late: boolean): Promise<TryMove | null> {
  const { run, seat, engine } = me, group = engineGroup(run), { drawn } = run
  if (group === undefined || drawn === undefined) throw new TypeError('no drawn group')
  const id = idBytes(splitRequestId(run.request)), attempt = BigInt(run.attempt), compute = computing(run), place = compute.indexOf(seat), c = group.t
  const first = stoppedAt(log.halts)
  const word = (said: Word, seats: readonly number[]): TryMove => ({ entry: ['word', id, 0n, attempt, [said, ...[...seats].sort((a, b) => a - b).map(BigInt)]], file: null })
  const tell = (file: Uint8Array): TryMove => ({ entry: ['tell', id, attempt, contentHash(file)], file })
  // Those who stand by have a name of their own on the disk, beyond those who compute
  const journal = journalOf({ run, place: place < 0 ? drawn.names.length + seat : place, secretKey: me.secretKey, store: me.store })

  if (place >= 0 && (log.halts[seat] ?? null) === null) {
    const end = await journal.end(), rounds = end === null ? undefined : haltOf(end, c)
    return rounds === undefined || rounds === null && first === null ? null : { entry: ['halt', id, attempt, rounds === null ? null : BigInt(rounds)], file: null }
  }
  if (first === null) return null
  const silent = compute.filter(s => (log.halts[s] ?? null) === null)
  if (silent.length > 0) return late ? word('gone', silent) : null

  // One round more than the engine has: that of the masked outputs
  const last = Number((await engine.cost(run.circuit, group)).rounds) + 1, stopper = compute.findIndex(s => log.halts[s]![0] === first)
  if (first < 1 || first > last) return word('cheat', [compute[stopper]!])

  if (place >= 0 && (log.told[seat] ?? null) === null) {
    const file = await journal.told() ?? await journal.keepTold(first === last ? await shownTo(journal, place, last) : await statement(me, { journal, group, place, rounds: first }))
    await journal.clear()
    return tell(file)
  }
  const untold = compute.filter(s => (log.told[s] ?? null) === null)
  if (untold.length > 0) return late ? word('gone', untold) : null
  const files = compute.map(s => log.told[s]!)

  if (first === last) {
    const ends = await judgeEnding(run, { engine, group, stopper }, files)
    return ends === null ? null : word(ends.said, ends.places.map(p => compute[p]!))
  }
  const vain = files.flatMap((file, by) => { const a = readVain(file, by, compute.length); return a === null ? [] : [a] })
  // The engine knows nothing of whom somebody named
  const said = files.map((file, by) => vain.some(a => a.by === by) ? file.subarray(0, 2) : file)
  const trial = { group, stopper, said }, spares = holders(drawn).filter(s => !compute.includes(s))
  const verdict = await engine.verdict(trial, [])
  if (verdict.is === 'lied') {
    const [one, other] = verdict.seats.map(s => compute.indexOf(s - 1)), first = vain[0]
    // So nothing worse was found than that somebody waited in vain
    if (first !== undefined && first.by === one && first.of === other) {
      const go = accused(vain, c)
      return word(go.said, go.places.map(p => compute[p]!))
    }
    return word(one === other ? 'cheat' : 'pair', [...new Set(verdict.seats)].map(s => s - 1))
  }
  if (verdict.is === 'nobody') return null
  if (spares.includes(seat) && (log.told[seat] ?? null) === null) {
    const line = await journal.told() ?? await engine.line(run.circuit, trial, (await openGroupDealing(run, me.dealing, seat, me.secretKey, engine)).inputs)
    return line === null ? null : tell(await journal.keepTold(line))
  }
  const missing = spares.filter(s => (log.told[s] ?? null) === null)
  if (missing.length > 0 && !late) return null
  const all = await engine.verdict(trial, spares.flatMap(s => { const line = log.told[s] ?? null; return line === null ? [] : [{ seat: s + 1, line }] }))
  if (all.is === 'off') return word('gone', [all.seat - 1])
  return missing.length > 0 ? word('gone', missing) : null
}

/** What this seat has of the first `rounds`, as the engine says it. */
async function statement({ run, seat, secretKey, engine, dealing }: TrySeat, { journal, group, place, rounds }: { readonly journal: SplitJournal; readonly group: EngineGroup; readonly place: number; readonly rounds: number }): Promise<Uint8Array> {
  const seed = await journal.seed(), end = await journal.end()
  if (seed === null || end === null) throw new Error('SPLIT_JOURNAL_DAMAGED: start')
  const inboxes: (readonly Uint8Array[])[] = []
  while (inboxes.length < rounds) {
    const inbox = await journal.round(inboxes.length)
    if (inbox === null) break
    inboxes.push(inbox)
  }
  const { inputs } = await openGroupDealing(run, dealing, seat, secretKey, engine)
  const said = await engine.statement({ seat: { group, place, context: splitContext(run), seed, circuit: run.circuit, shares: inputs }, rounds, inboxes, lacks: 'why' in end && end.why === 'gone' ? end.who : [] })
  // It says no more than that somebody sent nothing. Then this seat adds for whom that one waited, by its own word
  return inboxes.length < rounds && said[0] === 1 && 'named' in end && end.named !== null ? concatBytes(said, Uint8Array.of(end.named)) : said
}

// ---- Who was waited for ----

/** `by` waited for `of` in vain, and `named` is for whom that one said it waits itself. Null: it said nothing. All by place. */
interface Vain { readonly by: number; readonly of: number; readonly named: number | null }
/** The statement `Against` of naming.rs, with a byte more where somebody was named. Null for anything else. */
function readVain(file: Uint8Array, by: number, count: number): Vain | null {
  const of = file[1], named = file[2] ?? null
  if (file[0] !== 1 || of === undefined || file.length > 3 || of >= count || of === by) return null
  return named !== null && (named >= count || named === of) ? null : { by, of, named }
}
/**
 * **There is a liar among those who go, whoever lies here and however exactly it times what it sends** (specs/tla/SeatWait.tla), as long as honest seats hear each other within `waitMs`.
 *
 * Say `by` is honest. An honest `of` answers whoever asks it, so one that said nothing lies or has no network. If it named somebody, `by` has that one's message of the round before, or it would not be in this round. So that one sent it to `by` and
 * not to `of`, or `of` lies. If `by` lies it goes itself. Only where more than `c` say the same one of them is honest for sure, and then `by` stays.
 */
function accused(all: readonly Vain[], c: number): { readonly said: Word; readonly places: readonly number[] } {
  for (const { of, named } of all) {
    if (all.filter(a => a.of === of && a.named === named).length > c) return named === null ? { said: 'gone', places: [of] } : { said: 'pair', places: [of, named] }
  }
  const { by, of, named } = all[0]!, places = [...new Set(named === null ? [by, of] : [by, of, named])]
  return { said: places.length === 2 ? 'pair' : 'gone', places }
}

// ---- The round of the masked outputs ----

/** What this seat was shown there, by place, with what it showed itself. Or for whom it waited in vain, as one byte, and another one if that one named somebody, and what it showed. `last`: how many rounds there are with this one. */
async function shownTo(journal: SplitJournal, place: number, last: number): Promise<Uint8Array> {
  const end = await journal.end(), inbox = await journal.round(last - 1), other = place === 0 ? 1 : 0
  const own = end === null ? undefined : end.round === last ? end.last[other] : 'now' in end ? end.now[other] : undefined
  if (own !== undefined && inbox !== null) return packList(inbox.map((shown, p) => p === place ? own : shown))
  if (own !== undefined && end !== null && 'why' in end && end.why === 'gone') return packList([Uint8Array.of(end.who[0]!, ...end.named === null ? [] : [end.named]), own])
  throw new Error('SPLIT_JOURNAL_DAMAGED: end')
}
/** What one seat says of it. */
type Shown = { readonly own: Uint8Array } & ({ readonly shown: readonly Uint8Array[] } | { readonly vain: Vain })
function readShown(file: Uint8Array, place: number, count: number, bytes: number): Shown | null {
  const parts = readList(file), two = parts?.length === 2, own = parts?.[two ? 1 : place]
  if (parts === null || own?.length !== bytes) return null
  if (!two) return parts.length === count ? { own, shown: parts } : null
  const vain = readVain(Uint8Array.of(1, ...parts[0]!), place, count)
  return vain === null ? null : { own, vain }
}

/**
 * Who goes after a run whose last round failed, by places. Null if nobody can say. All shares in it are masked with numbers that only the asker has, so each seat says in the open what it was shown.
 */
async function judgeEnding(run: SplitRun, { engine, group, stopper }: { readonly engine: SplitEngine; readonly group: EngineGroup; readonly stopper: number }, files: readonly Uint8Array[]): Promise<{ readonly said: Word; readonly places: readonly number[] } | null> {
  const bytes = shownBytes(run), count = group.seats.length, read = files.map((file, p) => readShown(file, p, count, bytes)), unread = read.indexOf(null)
  if (unread >= 0) return { said: 'cheat', places: [unread] }
  const seats = read.map(seat => seat!)
  const vain = seats.flatMap(s => 'vain' in s ? [s.vain] : [])
  let pair: readonly number[] | null = null
  for (const [q, { own }] of seats.entries()) {
    const other = seats.flatMap((s, p) => p !== q && 'shown' in s && !equalBytes(s.shown[q]!, own) ? [p] : []), silent = vain.filter(a => a.of === q && a.named === null)
    // An honest one among them was shown something else than this one says
    if (other.length > group.t) return { said: 'cheat', places: [q] }
    // Or heard nothing, and that can be the network's fault
    if (other.length + silent.length > group.t) return { said: 'gone', places: [q] }
    pair ??= other.map(p => [p, q])[0] ?? null
  }
  if (pair !== null) return { said: 'pair', places: pair }
  if (vain.length > 0) return accused(vain, group.t)
  // Here all were shown the same. So honest ones all came to the same end
  const shown = seats.map(s => s.own), off = await engine.misfits(run.circuit, group, shown)
  if (off === null) return null
  // The asker may have dealt one of them a wrong pad
  if (off.length > 0) return { said: 'gone', places: off }
  // They fit, and open to what no seat would have stopped at. Or to no numbers, and then the asker dealt pads that are none
  return await engine.open(run.circuit, group, shown) === null ? null : { said: 'cheat', places: [stopper] }
}
