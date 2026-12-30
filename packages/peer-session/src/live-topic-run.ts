/**
 * The core of a live run of a topic (live-topic.ts): ticks, inputs, prediction and correction, without any network, log or clock.
 * It stands beside its program, in one thread, so going back takes no message (live-topic-worker.ts).
 *
 * Every seat gives one input for each tick. Among those who play one keeps the record: it closes a tick once it has every seat's
 * input, or once its own run is `window` ticks past it, and a seat that said nothing by then said `neutral`. What is closed stays,
 * for everybody alike: whoever predicted something else goes back and runs those ticks again. So a frame that comes too late is
 * refused by the keeper's record and not by anybody's clock, and all end in the state of the record run in order.
 *
 * It keeps what each tick ran with. An input that comes to what was predicted costs nothing, and otherwise it goes back no further
 * than to the last save before the first tick that differs. Ticks run again give nothing out.
 */
import { canonicalViewJson as canonicalJson } from './view-store.js'
import type { LiveCommand, LiveOut, LiveProgram, LiveRows, LiveRuns, LiveSum } from './live-topic-program.js'

export interface LiveRunOptions {
  /** This device, by the id of its key. */
  readonly self: string
  /** The input of a seat that says nothing, and of an empty one. */
  readonly neutral: unknown
  /** An input counts so many ticks after it was given, so it reaches the others before they need it (default 2). */
  readonly delay?: number
  /** So many ticks behind the keeper's an input still counts (default 14). */
  readonly window?: number
  /** Ticks in a segment (default 600): the log gets whole ones. Everybody has to name the same. */
  readonly segment?: number
  /** A save every so many ticks (default 5), of which a segment has to be a multiple. */
  readonly every?: number
  /** The most that saves may hold (default 96 MiB): past it every second one of the older half goes. */
  readonly saveBytes?: number
  /** What is assumed of a seat not heard yet: its last input (default), or `neutral`, as for clicks. */
  readonly predict?: 'repeat' | 'neutral'
  /** After so long without a word of the keeper the next seat takes over (default 1500). */
  readonly keeperMs?: number
  readonly maxInputBytes?: number
}

/** What goes to the others over links, unsigned: inputs, never a state. */
export interface LiveFrame {
  readonly v: 1
  /** Whose record the sender goes by: the turn, the keeper's seat, and the tick that turn began with. */
  readonly k: readonly [turn: number, seat: number, from: number]
  /** The sender's tick, and up to which it has the record: that is what need not be said again. */
  readonly n: number
  readonly c: number
  /** Its own inputs from a tick on, all that aren't in the record it knows. */
  readonly i?: readonly [from: number, runs: LiveRuns<unknown>]
  /** From the keeper: the record from a tick on. */
  readonly r?: readonly [from: number, runs: LiveRows]
}
/** All that somebody without a seat ever sends: that they watch, and need the record. */
export interface LiveWatch { readonly v: 1; readonly w: 1 }

export interface LiveMay { readonly write: boolean; readonly read: boolean }

export interface LiveStep {
  /** Any clock that only goes on. It decides who keeps the record and nothing else. */
  readonly now: number
  readonly ticks: number
  readonly input: unknown
  readonly heard?: readonly (readonly [author: string, frame: unknown, may: LiveMay])[]
  /** Who may not write any more. */
  readonly silenced?: readonly string[]
  /** Nobody else is there. */
  readonly alone?: boolean
  /** Whether to make frames. */
  readonly tell?: boolean
  /** The most ticks that fit in one command of the log. */
  readonly most?: number
  /** Give what to keep on this device, if it is anything new (`LiveKept`). */
  readonly keep?: boolean
}

/**
 * What a device that plays keeps beside the log: the record that isn't there yet. Its page may end at any moment, and the run that it
 * opens next goes on from this. It is good only on a state of the log that it names; on another one it says nothing but whose record it was.
 */
export interface LiveKept {
  readonly v: 1
  /** The log's state that the rows begin at, and the one it comes to with a command that is on its way. */
  readonly on: readonly (readonly [tick: number, digest: string])[]
  readonly k: LiveFrame['k']
  readonly from: number
  readonly rows: LiveRows
}

export interface LiveFrames {
  readonly all: LiveFrame | LiveWatch
  readonly to: readonly (readonly [author: string, frame: LiveFrame])[]
}

export interface LiveCounts {
  /** Ticks run, those run again among them. */
  ran: number
  again: number
  corrections: number
  saves: number
  digests: number
  /** The log said something else than this run had, and it went on from the log. */
  rebased: number
  dropped: { unauthorized: number; invalid: number; late: number; forged: number }
}

export interface LiveView {
  readonly tick: number
  /** Every tick before it is closed. */
  readonly closed: number
  /** Up to where the log has it. */
  readonly sealed: number
  readonly seats: readonly (string | null)[]
  /** Whether this device keeps the record. */
  readonly keeps: boolean
  readonly counts: LiveCounts
}

export interface LiveReport extends LiveView {
  /** What to show, and what happened in ticks that ran for the first time. Absent if nothing changed. */
  readonly out?: { readonly picture?: unknown; readonly events: readonly unknown[] }
  readonly frames?: LiveFrames
  /** There is a segment with inputs for the log. */
  readonly sealable: boolean
  /** Whoever watches lacks rows, and has to say again that they watch. */
  readonly lacks: boolean
  readonly kept?: LiveKept
}

/** A run where it is, or by messages. */
export interface LiveRunner {
  step(step: LiveStep): Promise<LiveReport>
  /** The topic changed in the log. */
  logged(state: unknown): Promise<LiveView>
  sealing(all: boolean, most?: number): Promise<LiveSealing | null>
  close(): void
}
/**
 * `kept` has to be stored before the command goes anywhere: it is good on the state after it too. `until`: the tick up to which this asked for the record, which one
 * command may stop short of.
 */
export type LiveSealing = Required<Pick<LiveCommand, 'from' | 'runs' | 'digest'>> & { readonly kept: LiveKept; readonly until: number }

interface Fact { readonly key: string; readonly value: unknown }
type Row = readonly Fact[]

/** Nobody runs further ahead of the record than this: it waits. */
const MAX_AHEAD = 256
/** Inputs, and different rows, in one frame at most. */
const MAX_INPUTS = 1024
const MAX_ROWS = 256
/** No frame takes the record further than this at once. */
const MAX_JUMP = 2 ** 20
const KEPT_ROWS = 256
const MAX_SAVES = 512
/** Whoever wasn't heard for so long isn't waited for, or sent old rows. */
export const LIVE_PEER_MS = 2500

const natural = (n: unknown): n is number => Number.isSafeInteger(n) && (n as number) >= 0
const sameRow = (a: Row, b: Row): boolean => a === b || (a.length === b.length && a.every((f, i) => f.key === b[i]!.key))

/** Rows by tick, equal ones once: hours in which nobody does anything are one. */
class Rows {
  #runs: { from: number; to: number; row: Row }[] = []
  constructor(public from = 0) {}
  get to(): number { return this.#runs.at(-1)?.to ?? this.from }
  push(row: Row, count = 1): void {
    const last = this.#runs.at(-1)
    if (last !== undefined && sameRow(last.row, row)) last.to += count
    else this.#runs.push({ from: this.to, to: this.to + count, row })
  }
  at(tick: number): Row | undefined {
    for (let i = this.#runs.length - 1; i >= 0; i--) {
      const run = this.#runs[i]!
      if (tick >= run.to) return undefined
      if (tick >= run.from) return run.row
    }
    return undefined
  }
  cut(to: number): void {
    while (this.#runs.length > 0 && this.#runs.at(-1)!.from >= to) this.#runs.pop()
    const last = this.#runs.at(-1)
    if (last !== undefined && last.to > to) last.to = to
    if (to < this.from) this.from = to
  }
  forget(before: number): void {
    if (before <= this.from) return
    let gone = 0
    while (gone < this.#runs.length && this.#runs[gone]!.to <= before) gone++
    if (gone > 0) this.#runs.splice(0, gone)
    if (this.#runs.length > 0) this.#runs[0]!.from = Math.max(this.#runs[0]!.from, before)
    this.from = before
  }
  /** At most `most` different ones. */
  between(from: number, to: number, most = Infinity): [number, Row][] {
    const out: [number, Row][] = []
    for (const run of this.#runs) {
      const a = Math.max(run.from, from), b = Math.min(run.to, to)
      if (a < b) { if (out.length >= most) break; out.push([b - a, run.row]) }
    }
    return out
  }
  map(change: (row: Row) => Row): void { for (const run of this.#runs) run.row = change(run.row) }
  /** The tick after the last whose row is one of `those`. */
  after(those: (row: Row) => boolean): number {
    for (let i = this.#runs.length - 1; i >= 0; i--) if (those(this.#runs[i]!.row)) return this.#runs[i]!.to
    return this.from
  }
}

const valuesOf = (runs: readonly [number, Row][]): LiveRows => runs.map(([n, row]) => [n, row.map(f => f.value)] as const)

export class LiveRun implements LiveRunner {
  readonly #o: Required<Omit<LiveRunOptions, 'neutral' | 'self'>>
  readonly #program: LiveProgram
  readonly #self: string
  readonly #neutral: Fact
  #seats: readonly (string | null)[] = []
  #tick = 0
  #sealed = 0
  /** The digest of the log's state at `#sealed`, and where a command on its way takes it. */
  #sealedDigest = ''
  #sealing: readonly [tick: number, digest: string] | null = null
  /** What was given to be kept last. */
  #keptAs = ''
  /** The closed rows, from `KEPT_ROWS` before `#sealed` on: whoever hears of the log later still gets them. It ends where nothing is closed yet. */
  #record = new Rows()
  /** Inputs heard for ticks not closed yet, by seat. */
  #facts: Map<number, Fact>[] = []
  #ownFirst = -1
  #ownLast = -1
  /** What each tick ran with, from the oldest that may still change. */
  #used = new Rows()
  /** Saves by tick: the log's, those at the ends of segments, the newest that nothing can change, and later ones. */
  readonly #saves = new Map<number, unknown>()
  /** The earliest tick whose row may differ from what it ran with. */
  #dirty = Infinity
  /** Ticks before it have given out what happened in them. */
  #given = 0
  /** What was shown last is not the state any more. */
  #stale = true
  /** What came out of ticks that ran for the log before they were due: the next step gives it. */
  #owed: LiveReport['out']
  #keeper = { turn: 0, seat: -1, from: 0 }
  /** It played before its page was loaded again. The others may have gone on meanwhile, so it keeps the record only once nobody else does. */
  #returning = false
  #keeperAt: number | null = null
  readonly #barred = new Set<string>()
  readonly #peers = new Map<string, { closed: number; at: number }>()
  readonly #asked = new Set<string>()
  /** One thing at a time. */
  #turn: Promise<unknown> = Promise.resolve()
  readonly #counts: LiveCounts = { ran: 0, again: 0, corrections: 0, saves: 0, digests: 0, rebased: 0, dropped: { unauthorized: 0, invalid: 0, late: 0, forged: 0 } }

  private constructor(program: LiveProgram, options: LiveRunOptions) {
    const { self, neutral, delay = 2, window = 14, segment = 600, every = 5, saveBytes = 96 * 2 ** 20, predict = 'repeat', keeperMs = 1500, maxInputBytes = 512 } = options
    if (!natural(delay) || !natural(window) || window < 1 || window > MAX_AHEAD / 2 || delay > window || !natural(every) || every < 1 || !natural(segment) || segment < 1 || segment % every !== 0) throw new Error('LIVE_OPTIONS_INVALID')
    this.#o = { delay, window, segment, every, saveBytes, predict, keeperMs, maxInputBytes }
    this.#self = self
    this.#program = program
    this.#neutral = this.#fact(neutral)
  }

  /** A run that goes on from `state`, the topic's in the log, and from what this device has `kept` of the run before. */
  static async open(program: LiveProgram, options: LiveRunOptions, state: unknown, kept?: LiveKept): Promise<LiveRun> {
    const run = new LiveRun(program, options), sum = await program.logged(state)
    await program.load(state)
    run.#seat(sum.seats)
    run.#startAt(sum.tick)
    run.#sealedDigest = sum.digest
    run.#given = sum.tick
    if (kept?.v === 1 && run.#own >= 0) {
      try { await run.#goOn(kept) } catch {
        // It is no use here: the game starts where the log has it
        await program.load(state)
        run.#record = new Rows(sum.tick)
        run.#used = new Rows(sum.tick)
        run.#startAt(sum.tick)
        run.#given = sum.tick
        run.#stale = true
      }
    }
    return run
  }

  async #goOn({ on, k: [turn, seat, from], from: first, rows }: LiveKept): Promise<void> {
    if (natural(turn) && natural(from) && (this.#seats[seat] ?? null) !== null) this.#keeper = { turn, seat, from }
    this.#returning = true
    if (!on.some(([tick, digest]) => tick === this.#sealed && digest === this.#sealedDigest) || !natural(first) || first > this.#sealed) return
    let t = first
    for (const [count, values] of counted(rows, MAX_JUMP)) {
      if (values.length !== this.#seats.length) throw new Error('LIVE_ROW_INVALID')
      const at = Math.max(t, this.#closed)
      t += count
      if (t > at) this.#record.push(values.map(value => this.#fact(value)), t - at)
    }
    await this.#advance(this.#closed, false)
  }

  /** What to keep now; undefined: nothing new. */
  #kept(always: boolean): LiveKept | undefined {
    const to = Math.max(this.#active, this.#sealed), { turn, seat, from } = this.#keeper
    const on = [[this.#sealed, this.#sealedDigest] as const, ...(this.#sealing === null ? [] : [this.#sealing])], as = JSON.stringify([to, on, turn, seat])
    if (!always && as === this.#keptAs) return undefined
    this.#keptAs = as
    return { v: 1, on, k: [turn, Math.max(seat, 0), from], from: this.#sealed, rows: valuesOf(this.#record.between(this.#sealed, to)) }
  }

  get #closed(): number { return this.#record.to }
  /** This device's seat, or -1: it watches. */
  get #own(): number { return this.#seats.indexOf(this.#self) }
  get #keeps(): boolean { return this.#own >= 0 && this.#keeper.seat === this.#own && !this.#returning }

  view(): LiveView {
    return { tick: this.#tick, closed: this.#closed, sealed: this.#sealed, seats: this.#seats, keeps: this.#keeps, counts: { ...this.#counts, dropped: { ...this.#counts.dropped } } }
  }

  close(): void { for (const saved of this.#saves.values()) this.#program.drop?.(saved); this.#saves.clear() }

  #fact(value: unknown): Fact { return { key: canonicalJson(value, this.#o.maxInputBytes), value } }

  /** Nothing before the program's state is known. */
  #startAt(tick: number): void {
    for (const saved of this.#saves.values()) this.#program.drop?.(saved)
    this.#saves.clear()
    this.#sealed = this.#tick = tick
    this.#used = new Rows(tick)
    if (tick < this.#record.from || tick > this.#closed) this.#record = new Rows(tick)
    this.#keep(tick)
  }

  #keep(tick: number): void {
    const before = this.#saves.get(tick)
    this.#saves.set(tick, this.#program.save())
    if (before !== undefined) this.#program.drop?.(before)
    this.#counts.saves += 1
  }
  #dropSaves(gone: (tick: number) => boolean): void {
    for (const [tick, saved] of this.#saves) if (gone(tick)) { this.#saves.delete(tick); this.#program.drop?.(saved) }
  }
  #saveBefore(tick: number): number {
    let best = this.#sealed
    for (const t of this.#saves.keys()) if (t <= tick && t > best) best = t
    return best
  }

  #seat(seats: readonly (string | null)[]): void {
    this.#facts = seats.map((id, s) => id !== null && id === this.#seats[s] ? this.#facts[s]! : new Map<number, Fact>())
    if (seats.indexOf(this.#self) !== this.#own) this.#ownFirst = this.#ownLast = -1
    this.#seats = [...seats]
    if ((this.#seats[this.#keeper.seat] ?? null) === null) this.#keeper = { ...this.#keeper, seat: this.#seats.findIndex(id => id !== null) }
    if (this.#record.at(this.#closed - 1)?.length !== seats.length) this.#record.map(row => seats.map((_, s) => row[s] ?? this.#neutral))
  }

  #touch(tick: number): void { if (tick < this.#dirty) this.#dirty = tick }

  #rowAt(tick: number): Row {
    if (tick < this.#closed) return this.#record.at(tick)!
    return this.#facts.map((facts, s) => {
      const known = facts.get(tick)
      if (known !== undefined) return known
      // An empty seat does nothing, whatever whoever had it did last
      if (this.#o.predict === 'neutral' || this.#seats[s] === null) return this.#neutral
      for (let t = tick - 1; t >= tick - this.#o.window && t >= this.#record.from; t--) {
        const before = t < this.#closed ? this.#record.at(t)?.[s] : facts.get(t)
        if (before !== undefined) return before
      }
      return this.#neutral
    })
  }

  #inTurn<T>(work: () => Promise<T>): Promise<T> {
    const done = this.#turn.then(work)
    this.#turn = done.catch(() => undefined)
    return done
  }

  async #sum(saved: unknown): Promise<LiveSum> {
    this.#counts.digests += 1
    return this.#program.beside === true ? this.#program.sum(saved) : this.#inTurn(async () => this.#program.sum(saved))
  }

  /** Bring every tick to the row it has now, then on to `to`. */
  async #advance(to: number, give: boolean): Promise<LiveReport['out']> {
    const was = this.#tick, target = Math.max(was, to)
    if (this.#dirty < was) {
      let first = Math.max(this.#dirty, this.#sealed)
      while (first < was) {
        const used = this.#used.at(first)
        if (used === undefined || !sameRow(used, this.#rowAt(first))) break
        first++
      }
      if (first < was) {
        const back = this.#saveBefore(first)
        await this.#program.restore(this.#saves.get(back))
        this.#dropSaves(t => t > back)
        this.#used.cut(back)
        this.#tick = back
        this.#counts.corrections += 1
        this.#counts.again += was - back
        this.#stale = true
      }
    }
    this.#dirty = Infinity
    const { every, segment } = this.#o, events: unknown[] = []
    let picture: unknown
    while (this.#tick < target) {
      const from = this.#tick, closed = this.#closed, mark = (Math.floor(from / segment) + 1) * segment
      // What is closed runs in one go: nothing goes back into it
      const end = Math.min(target, mark, from < closed ? closed : (Math.floor(from / every) + 1) * every)
      const rows = new Rows(from)
      if (from < closed) for (const [n, row] of this.#record.between(from, end)) rows.push(row, n)
      else for (let t = from; t < end; t++) rows.push(this.#rowAt(t))
      const runs = rows.between(from, end)
      const ask = give && end > this.#given ? { from: Math.max(from, this.#given), picture: end === target } : give && end === target ? { from: end, picture: true } : null
      const out: LiveOut | undefined = await this.#program.run(from, valuesOf(runs), ask)
      for (const [n, row] of runs) this.#used.push(row, n)
      this.#tick = end
      this.#stale = true
      this.#counts.ran += end - from
      if (ask !== null) {
        if (out?.events !== undefined) events.push(...out.events)
        if (ask.picture) { picture = out?.picture; this.#stale = false }
      }
      if (end % every === 0 || (end === closed && end - from >= every)) this.#keep(end)
    }
    this.#given = Math.max(this.#given, target)
    this.#prune()
    if (!give) return undefined
    if (this.#stale) {
      picture = (await this.#program.run(this.#tick, [], { from: this.#tick, picture: true }))?.picture
      this.#stale = false
      return { picture, events }
    }
    return target > was || picture !== undefined ? { picture, events } : undefined
  }

  #prune(): void {
    const { segment, saveBytes } = this.#o, settled = this.#saveBefore(Math.min(this.#closed, this.#tick))
    this.#dropSaves(t => t < settled && t !== this.#sealed && (t < this.#sealed || t % segment !== 0))
    this.#used.forget(settled)
    for (const facts of this.#facts) for (const t of facts.keys()) if (t < this.#closed) facts.delete(t)
    // Too much: a correction there runs a little more again
    for (let pass = 0; pass < 8 && (this.#program.held > saveBytes || this.#saves.size > MAX_SAVES); pass++) {
      const ticks = [...this.#saves.keys()].sort((a, b) => a - b), size = this.#saves.size, gone = new Set<number>()
      for (let i = 1; i < ticks.length / 2; i += 2) if (ticks[i] !== settled && ticks[i] !== this.#sealed && (pass >= 2 || ticks[i]! % segment !== 0)) gone.add(ticks[i]!)
      this.#dropSaves(t => gone.has(t))
      if (this.#saves.size === size && pass >= 2) break
    }
  }

  /**
   * Take what was heard, correct what it changes, and go on by `ticks` with this device's `input`. It waits while nobody has closed a
   * tick for too long.
   */
  step({ now, ticks, input, heard = [], silenced = [], alone = false, tell = false, keep = false, most }: LiveStep): Promise<LiveReport> {
    return this.#inTurn(async () => {
      this.#keeperAt ??= now
      for (const author of silenced) this.#silence(author)
      for (const [author, frame, may] of heard) this.#receive(author, frame, now, may)
      const own = this.#own
      // (Alone it goes on with its own turn: whoever took over meanwhile has a later one)
      if (this.#returning && alone && this.#keeper.seat === own) this.#returning = false
      if (own >= 0 && !this.#keeps && (alone || now - this.#keeperAt > this.#o.keeperMs * (1 + this.#rank()))) this.#takeOver()
      const to = Math.min(this.#tick + ticks, this.#closed + MAX_AHEAD)
      if (own >= 0 && to > this.#tick) {
        const facts = this.#facts[own]!, last = to - 1 + this.#o.delay, said = this.#fact(input)
        // (Of a long jump only what can still be told)
        for (let t = Math.max(this.#ownLast + 1, this.#closed, this.#tick, last - MAX_INPUTS + 1); t <= last; t++) {
          facts.set(t, said)
          this.#touch(t)
          if (this.#ownLast < 0) this.#ownFirst = t
          this.#ownLast = t
        }
      }
      if (this.#keeps) this.#close(to - this.#o.window)
      const out = joined(this.#owed, await this.#advance(to, true)), lacks = this.#lacks && this.#own < 0
      this.#owed = undefined
      this.#lacks = false
      const kept = keep && this.#own >= 0 ? this.#kept(false) : undefined
      return { ...this.view(), ...(kept === undefined ? {} : { kept }), ...(out === undefined ? {} : { out }), ...(tell ? { frames: this.#frames(now) } : {}), sealable: this.#sealTo(false, most) !== null, lacks }
    })
  }

  /** How many seats come before this one when the keeper falls silent. */
  #rank(): number {
    let rank = 0
    for (let s = 0; s < this.#own; s++) if (this.#seats[s] !== null && s !== this.#keeper.seat) rank += 1
    return rank
  }
  #takeOver(): void { this.#returning = false; this.#keeper = { turn: this.#keeper.turn + 1, seat: this.#own, from: this.#closed } }

  /** The keeper: close what everybody spoke for, and whatever is before `limit`. */
  #close(limit: number): void {
    for (let t = this.#closed; t < limit || this.#facts.every((facts, s) => this.#seats[s] === null || facts.has(t)); t++) {
      this.#record.push(this.#facts.map(facts => facts.get(t) ?? this.#neutral))
      this.#touch(t)
    }
  }

  #receive(author: string, frame: unknown, now: number, may: LiveMay): void {
    const { dropped } = this.#counts, f = frame as Partial<LiveFrame & LiveWatch> | null | undefined
    if (typeof f !== 'object' || f === null || f.v !== 1) { dropped.invalid += 1; return }
    if (f.w !== undefined) {
      // To be shown what is played is all that reading gives
      if (may.read || may.write) this.#asked.add(author)
      else dropped.unauthorized += 1
      return
    }
    const seat = this.#seats.indexOf(author)
    if (!may.write || seat < 0) { dropped.unauthorized += 1; return }
    if (!natural(f.n) || !natural(f.c) || !Array.isArray(f.k) || f.k.length !== 3 || !f.k.every(natural)) { dropped.invalid += 1; return }
    this.#peers.set(author, { closed: f.c, at: now })
    try {
      if (f.r !== undefined) this.#takeRecord(author, seat, f as LiveFrame, now)
      if (f.i !== undefined) this.#takeInputs(seat, f.i)
    } catch { dropped.invalid += 1 }
  }

  #takeInputs(seat: number, [from, runs]: NonNullable<LiveFrame['i']>): void {
    if (!natural(from) || seat === this.#own) return
    const facts = this.#facts[seat]!
    let t = from, late = false
    for (const [count, value] of counted(runs, MAX_INPUTS)) {
      const fact = this.#fact(value)
      for (let i = 0; i < count; i++, t++) {
        // Said again until the sender knows it is closed; late if the record has something else
        if (t < this.#closed) late ||= t >= this.#record.from && this.#record.at(t)![seat]?.key !== fact.key
        else if (t < this.#closed + MAX_INPUTS && !facts.has(t)) { facts.set(t, fact); this.#touch(t) }
      }
    }
    if (late) this.#counts.dropped.late += 1
  }

  #takeRecord(author: string, seat: number, f: LiveFrame, now: number): void {
    const [turn, keeper, begun] = f.k, [from, runs] = f.r!, mine = this.#keeper
    if (keeper !== seat || !natural(from) || this.#barred.has(author) || turn < mine.turn || (turn === mine.turn && keeper > mine.seat)) return
    if (turn > mine.turn || keeper < mine.seat) {
      this.#keeper = { turn, seat: keeper, from: begun }
      // What the log has nobody opens again
      const open = Math.max(begun, this.#sealed)
      if (open < this.#closed) {
        // Not closed any more, but still said
        for (let t = Math.max(open, this.#closed - MAX_INPUTS); t < this.#closed; t++) {
          const row = this.#record.at(t)!
          for (const [s, facts] of this.#facts.entries()) if (row[s]!.key !== this.#neutral.key) facts.set(t, row[s]!)
        }
        this.#record.cut(open)
        this.#touch(open)
      }
    }
    this.#keeperAt = now
    this.#returning = false
    // The rows in between come once it hears how far this one is
    if (from > this.#closed) { this.#lacks = true; return }
    let t = from
    const own = this.#own
    for (const [count, values] of counted(runs, MAX_JUMP)) {
      if (!Array.isArray(values) || values.length !== this.#seats.length) throw new Error('LIVE_ROW_INVALID')
      const row = values.map(value => this.#fact(value)), at = Math.max(t, this.#closed)
      t += count
      if (t <= at) continue
      // (Before its first word here, another run of this device may have spoken)
      if (own >= 0 && row[own]!.key !== this.#neutral.key && this.#ownLast >= 0) {
        for (let k = Math.max(at, this.#ownFirst); k < t; k++) {
          if (this.#facts[own]!.get(k)?.key === row[own]!.key) continue
          // It says this device said what it never did: its record counts for nothing here
          this.#counts.dropped.forged += 1
          this.#barred.add(author)
          this.#takeOver()
          return
        }
      }
      this.#record.push(row, t - at)
      this.#touch(at)
    }
  }
  /** It watches and lacks rows in between: so it has to say again that it watches. */
  #lacks = false

  /** Whoever may not write any more says nothing more either: what of it isn't closed is taken back. */
  #silence(author: string): void {
    const facts = this.#facts[this.#seats.indexOf(author)]
    if (facts === undefined || author === this.#self) return
    for (const t of facts.keys()) this.#touch(t)
    facts.clear()
  }

  /** What to send now: one frame for everybody, and some for each who lacks more of the record than that has. */
  #frames(now: number): LiveFrames {
    if (this.#own < 0) return { all: { v: 1, w: 1 }, to: [] }
    const base = { v: 1 as const, k: [this.#keeper.turn, Math.max(this.#keeper.seat, 0), this.#keeper.from] as const, n: this.#tick, c: this.#closed }
    const inputs = this.#ownInputs(), to: [string, LiveFrame][] = []
    if (!this.#keeps) { this.#asked.clear(); return { all: { ...base, ...inputs }, to } }
    let least = this.#closed
    const behind = new Map<string, number>()
    for (const [author, peer] of this.#peers) {
      if (now - peer.at > LIVE_PEER_MS) this.#peers.delete(author)
      else if (peer.closed < this.#closed - 64) behind.set(author, Math.max(this.#record.from, peer.closed))
      else least = Math.min(least, peer.closed)
    }
    for (const author of this.#asked) behind.set(author, this.#record.from)
    this.#asked.clear()
    for (const [author, from] of behind) for (let at = from; at < this.#closed;) {
      const rows = this.#record.between(at, this.#closed, MAX_ROWS)
      to.push([author, { ...base, r: [at, valuesOf(rows)] }])
      for (const [n] of rows) at += n
    }
    // The last rows go out again even if nobody lacks them: whoever watches doesn't say what they have
    least = Math.max(this.#record.from, Math.min(least, this.#closed - this.#o.window))
    return { all: { ...base, ...inputs, r: [least, valuesOf(this.#record.between(least, this.#closed, MAX_ROWS))] }, to }
  }

  #ownInputs(): Pick<LiveFrame, 'i'> {
    const from = Math.max(this.#closed, this.#ownFirst, this.#ownLast - 127), runs: [number, Fact][] = []
    if (this.#ownLast < from) return {}
    for (let t = from; t <= this.#ownLast; t++) {
      const fact = this.#facts[this.#own]!.get(t) ?? this.#neutral, last = runs.at(-1)
      if (last?.[1].key === fact.key) last[0] += 1
      else runs.push([1, fact])
    }
    return { i: [from, runs.map(([n, fact]) => [n, fact.value] as const)] }
  }

  /** The tick after the last closed one somebody did something in. */
  get #active(): number { return this.#record.after(row => row.some(f => f.key !== this.#neutral.key)) }

  /** Up to where the next command for the log goes: the end of the last whole segment somebody did something in. Null: nobody did. */
  #sealTo(all: boolean, most = Infinity): number | null {
    const { segment } = this.#o, done = Math.min(this.#closed, this.#tick), active = this.#active
    if (!all && active <= this.#sealed) return null
    const end = all ? done : Math.min(Math.floor(done / segment) * segment, Math.ceil(active / segment) * segment)
    const to = end - this.#sealed <= most ? end : this.#sealed + (all && most < segment ? most : Math.max(1, Math.floor(most / segment)) * segment)
    return to <= this.#sealed ? null : Math.min(to, end)
  }

  /**
   * The ordinary command that puts the record in the log: everything up to the end of the last segment with inputs, however long
   * nobody did anything before it, as far as `most` ticks allow. With `all`, up to the newest tick, or to the last one there is an
   * input for: who closes the window right after a click has its tick still to come. The digest is made of a save, beside the ticks
   * and not in one.
   */
  async sealing(all: boolean, most?: number): Promise<LiveSealing | null> {
    const part = await this.#inTurn(async () => {
      let end = 0
      if (all) {
        end = Math.max(this.#tick, this.#active)
        if (this.#keeps) {
          for (const [t, fact] of this.#facts[this.#own]!) if (t >= end && fact.key !== this.#neutral.key) end = t + 1
          this.#close(end)
        }
        this.#owed = joined(this.#owed, await this.#advance(end, end > this.#tick))
      }
      const to = this.#sealTo(all, most)
      if (to === null) return null
      if (!this.#saves.has(to)) {
        // No save there: run to it from the one before, and come back
        const here = this.#program.save(), back = this.#saveBefore(to)
        await this.#program.restore(this.#saves.get(back))
        await this.#program.run(back, valuesOf(this.#record.between(back, to)), null)
        this.#keep(to)
        await this.#program.restore(here)
        this.#program.drop?.(here)
        this.#counts.ran += to - back
        this.#counts.again += to - back
      }
      return { from: this.#sealed, to, until: all ? end : to, runs: valuesOf(this.#record.between(this.#sealed, to)), saved: this.#saves.get(to) }
    })
    if (part === null) return null
    const { digest } = await this.#sum(part.saved)
    this.#sealing = [part.to, digest]
    return { from: part.from, runs: part.runs, digest, until: part.until, kept: this.#kept(true)! }
  }

  /**
   * The topic changed in the log. Where that is what this run had at that tick, the record before it is done with. Otherwise (another
   * command came in between, or the log took another record) this run goes on from the log's state with the inputs since.
   */
  async logged(state: unknown): Promise<LiveView> {
    // Beside the ticks: none waits for it
    const sum = await this.#program.logged(state), own = this.#saves.get(sum.tick)
    const agrees = own !== undefined && (await this.#sum(own)).digest === sum.digest
    await this.#inTurn(async () => {
      if (agrees && this.#saves.get(sum.tick) === own && sum.tick <= Math.min(this.#closed, this.#tick, this.#dirty)) {
        if (sum.tick >= this.#sealed) { this.#sealed = sum.tick; this.#sealedDigest = sum.digest }
      } else {
        const was = this.#tick
        this.#counts.rebased += 1
        this.#seat(sum.seats)
        await this.#program.load(state)
        this.#startAt(sum.tick)
        this.#sealedDigest = sum.digest
        for (const facts of this.#facts) for (const t of facts.keys()) if (t < this.#closed) facts.delete(t)
        this.#dirty = Infinity
        this.#stale = true
        await this.#advance(Math.min(was, this.#closed + MAX_AHEAD), false)
      }
      if (this.#sealing !== null && this.#sealing[0] <= this.#sealed) this.#sealing = null
      this.#record.forget(Math.min(this.#sealed - KEPT_ROWS, this.#closed))
      this.#prune()
    })
    return this.view()
  }
}

/** One output of two after another. */
function joined(first: LiveReport['out'], then: LiveReport['out']): LiveReport['out'] {
  return first === undefined || then === undefined ? first ?? then : { picture: then.picture ?? first.picture, events: [...first.events, ...then.events] }
}

function counted<T>(runs: LiveRuns<T>, most: number): LiveRuns<T> {
  let total = 0
  const said: unknown = runs
  if (!Array.isArray(said)) throw new Error('LIVE_RUNS_INVALID')
  for (const [count] of runs) if (!natural(count) || count < 1 || (total += count) > most) throw new Error('LIVE_RUNS_INVALID')
  return runs
}

/**
 * When the next tick is due. It goes by its own clock, jumps to whoever is furthest, and holds while it is more than `window` ticks
 * past the slowest. It never decides what a tick holds.
 */
export class LiveClock {
  readonly #o: { readonly hz: number; readonly delay: number; readonly window: number }
  #zero: number
  readonly #peers = new Map<string, { readonly tick: number; readonly last: number; readonly at: number }>()
  constructor(options: { readonly hz: number; readonly delay: number; readonly window: number }, tick: number, now: number) {
    this.#o = options
    this.#zero = now - tick * 1000 / options.hz
  }

  /** A frame of somebody with a seat. */
  hear(author: string, frame: unknown, now: number): void {
    const f = frame as Partial<LiveFrame> | null | undefined
    if (!natural(f?.n) || f.n > (this.#peers.get(author)?.tick ?? 0) + MAX_JUMP) return
    let last = natural(f.c) ? f.c - 1 : -1
    if (Array.isArray(f.i) && natural(f.i[0]) && Array.isArray(f.i[1])) {
      let end = f.i[0]
      for (const run of f.i[1] as unknown[]) if (Array.isArray(run) && natural(run[0])) end += run[0]
      last = Math.max(last, end - 1)
    }
    this.#peers.set(author, { tick: f.n, last: Math.max(last, this.#peers.get(author)?.last ?? -1), at: now })
  }

  forget(author: string): void { this.#peers.delete(author) }

  /** How many ticks are due at `tick`. */
  due(tick: number, now: number, plays: boolean): number {
    const { hz, delay, window } = this.#o, ms = 1000 / hz
    let target = Math.floor((now - this.#zero) / ms), ahead = -1, slowest = Infinity
    const to = (t: number): void => { this.#zero += (target - t) * ms; target = t }
    for (const [author, peer] of this.#peers) {
      if (now - peer.at > LIVE_PEER_MS) { this.#peers.delete(author); continue }
      ahead = Math.max(ahead, peer.tick + Math.floor((now - peer.at) / ms))
      // (Whoever is further back than anybody lets others get is only catching up)
      if (peer.last - delay > tick - 4 * window) slowest = Math.min(slowest, peer.last - delay)
    }
    if (target < tick) to(tick)
    if (!plays) { to(Math.max(tick, ahead)); return target - tick }
    // Time in which nobody was there (a tab that slept) isn't played after
    if (ahead < 0) { if (target - tick > hz) to(tick + 1) }
    else {
      if (ahead > target + 2 || target - tick > hz) to(Math.max(tick, ahead))
      if (target - slowest > window && target > tick) to(tick)
    }
    return target - tick
  }
}
