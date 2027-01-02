/**
 * One seat of a group, for one attempt of a request (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.5). `step.ts` says what comes next, and this does it.
 *
 *   const seat = takeSplitSeat({ run, place, secretKey, seatKeys, dealings, carrier, engine, store, deliver })
 *   const end = await seat.done        // the sealed output and what to say of the run, or why there is none
 *   seat.close()                       // once the others don't need it any more: until then it says again what they lack
 *
 * After a crash the same call goes on where the disk ends. That its dealings are those that count, and that no proof speaks against an owner, the caller has seen on the log.
 */
import { concatBytes, equalBytes, hexToBytes, sha256Sync } from '@chronolog/canonical'
import { circuitShape } from './circuit.js'
import type { SplitCarrier } from './carrier.js'
import { engineShares, openDealing, type HeldParts } from './dealing.js'
import type { EngineSaid, SplitEngine } from './engine.js'
import { hashOf, idBytes, packList, random, SplitFormatError } from './form.js'
import { bodyOf, makeFrame, openFrame, PIECE_BYTES, readHead, sealFrame, type FrameHead, type FrameKind } from './frame.js'
import { SplitJournal, type SplitClosed, type SplitStop, type SplitStore } from './journal.js'
import { sealSplitOutput } from './output.js'
import { makePairBoxes, PairKeys } from './pairs.js'
import { splitContext, splitDoneLeaf, splitDraftId, splitRequestId, type SplitRun } from './request.js'
import { messageDoes, seatDoes, type SeatSeen } from './step.js'

export interface SplitSeatOptions {
  readonly run: SplitRun
  /** This seat's place in `group.named`, from 0. */
  readonly place: number
  /** The secret ML-KEM-768 key of this device, and the public ones of all seats in the order of the group. */
  readonly secretKey: Uint8Array
  readonly seatKeys: readonly Uint8Array[]
  /** The dealing of each of `runs.owners` for this attempt, in their order. */
  readonly dealings: readonly Uint8Array[]
  readonly carrier: SplitCarrier
  readonly engine: SplitEngine
  readonly store: SplitStore
  /** Brings the sealed output to the asker. Called again after a crash, with the same bytes. Without it the output is in the result. */
  readonly deliver?: (output: Uint8Array) => void
  /** After so long without an answer it is asked for again. */
  readonly againMs?: number
  /** After so long the seat gives up. It has to be longer than a step of the slowest seat. */
  readonly waitMs?: number
}
export type SplitEnd =
  /** `leaf` is what the seat's beat says of the run (`splitDoneLeaf`), or null where not all others said which output they have. */
  | { readonly ended: 'done'; readonly output: Uint8Array; readonly leaf: Uint8Array | null }
  /** `who` are places. Those of `gone` are those that this seat waited for, and they may have waited for somebody else. The other seats hear that it stopped and not why. */
  | { readonly ended: 'stopped'; readonly why: SplitStop; readonly who: readonly number[] }
export interface SplitSeat {
  /** Fails where the seat can't go on here, as when a disk or a worker fails. Nothing is lost then. */
  readonly done: Promise<SplitEnd>
  close(): void
}

/** What came of one message. */
interface Gathered { readonly pieces: number; readonly got: Map<number, Uint8Array> }

const EMPTY = new Uint8Array(0)
/** Frames that wait to be read. What is beyond is lost, and asked for again. */
const MOST_FRAMES = 4_096

export function takeSplitSeat(options: SplitSeatOptions): SplitSeat {
  const seat = new Seat(options)
  return { done: seat.done, close: () => { seat.close() } }
}

/** Deletes what a seat kept of an attempt. Only when the time of its request is over: an attempt that is begun again afterwards has another seed. */
export const forgetSplitSeat = ({ run, place, secretKey, store }: Pick<SplitSeatOptions, 'run' | 'place' | 'secretKey' | 'store'>): Promise<void> =>
  new SplitJournal(store, splitContext(run), place, secretKey).forget()

class Seat {
  readonly done: Promise<SplitEnd>
  #settle!: (end: SplitEnd) => void
  #fail!: (error: unknown) => void
  readonly #o: SplitSeatOptions
  readonly #context: Uint8Array
  readonly #request: Uint8Array
  readonly #journal: SplitJournal
  readonly #others: readonly number[]
  readonly #againMs: number
  readonly #waitMs: number
  readonly #hangUp: () => void

  #queue: { readonly head: FrameHead; readonly frame: Uint8Array }[] = []
  #wake: () => void = () => undefined
  #closing = false
  #over = false

  #pairs!: PairKeys
  #paired = false
  #engine: number | null = null
  #most = 1

  // What `seatDoes` is asked about
  #round = 0
  #stored = 0
  #sent = false
  #says: 'going' | 'right' | 'wrong' = 'going'
  #closed = false
  #given = false

  /** While what comes next is on disk already. */
  #replays = true
  #inbox: readonly Uint8Array[] = []
  #here = new Map<number, Gathered>()
  #soon = new Map<number, Gathered>()
  /** What this seat says in this round, and said in the one before. Nobody needs older ones. */
  #now: readonly Uint8Array[] = []
  #before: readonly Uint8Array[] = []
  /** The engine's, from the check until they are sealed. */
  #shares: Uint8Array = EMPTY
  #output: Uint8Array = EMPTY
  #stop: { readonly why: SplitStop; readonly who: readonly number[] } = { why: 'broken', who: [] }

  /** When this round began, and when each other seat last sent something new, was asked, and was answered. */
  #since = 0
  readonly #heard = new Map<number, number>()
  readonly #asked = new Map<number, number>()
  readonly #answered = new Map<number, { readonly round: number; readonly at: number }>()

  constructor(options: SplitSeatOptions) {
    const { run, place, seatKeys, secretKey, store, carrier, againMs = 1_000, waitMs = 120_000 } = options
    const places = run.request.runs.group.named.map((_, i) => i)
    if (!places.includes(place) || seatKeys.length !== places.length) throw new TypeError('no such place, or not one key for each seat')
    this.#o = options
    this.#context = splitContext(run)
    this.#request = idBytes(splitRequestId(run.request))
    this.#journal = new SplitJournal(store, this.#context, place, secretKey)
    this.#others = places.filter(p => p !== place)
    this.#againMs = againMs
    this.#waitMs = waitMs
    this.done = new Promise((resolve, reject) => {
      this.#settle = resolve
      this.#fail = reject
    })
    this.#hangUp = carrier.receive(frame => { this.#take(frame) })
    void this.#run().catch((error: unknown) => { this.#fail(error) }).finally(() => { this.#leave() })
  }

  close(): void {
    this.#closing = true
    this.#wake()
  }
  #leave(): void {
    this.#hangUp()
    this.#closing = true
    this.#queue = []
    this.#dropEngine()
  }
  #dropEngine(): void {
    if (this.#engine !== null) this.#o.engine.drop(this.#engine)
    this.#engine = null
  }

  async #run(): Promise<void> {
    await this.#begin()
    for (;;) {
      await this.#read()
      if (this.#closing) break
      if (this.#over) await this.#sleep(null)
      else await this.#next()
    }
    if (!this.#over) throw new Error('SPLIT_SEAT_CLOSED')
  }

  async #begin(): Promise<void> {
    const { run, place, secretKey, seatKeys, dealings, engine } = this.#o, { runs, gives } = run.request
    const ended = await this.#journal.end()
    if (ended !== null) {
      this.#pairs = new PairKeys(this.#context, place, seatKeys, secretKey, seatKeys.map(() => ({ box: EMPTY, secret: EMPTY })))
      const leaf = await this.#journal.keptLeaf()
      this.#adopt(ended)
      if ('output' in ended && leaf !== null) {
        this.#given = true
        this.#finish({ ended: 'done', output: ended.output, leaf })
      }
      return
    }
    if (!equalBytes(sha256Sync(run.circuit), hexToBytes(run.request.circuit.slice('cas:sha256-'.length)))) throw new SplitFormatError('invalid_circuit', 'not the one that the request names')
    const { inputs, outputs } = circuitShape(run.circuit)
    if (gives.reduce((sum, n) => sum + n, 0) !== inputs.length) throw new SplitFormatError('invalid_circuit', 'the owners give another number of inputs')
    if (runs.opens.length !== outputs.length) throw new SplitFormatError('invalid_circuit', 'it has another number of outputs than the request opens')
    if (dealings.length !== gives.length) throw new TypeError('one dealing from each owner')
    const cost = await engine.cost(run.circuit)
    // No message is longer than all that the three send each other
    this.#most = Math.ceil(3 * Number(cost.bytes) / PIECE_BYTES) + 1

    // All of them open before anything is written down: with one that doesn't, the attempt never began
    const held: { parts: HeldParts; widths: readonly number[] }[] = [], draft = splitDraftId(run.request)
    let from = 0
    for (const [i, owner] of runs.owners.entries()) {
      const widths = inputs.slice(from, from += gives[i]!)
      held.push({ widths, parts: await openDealing(dealings[i]!, { draft, owner, attempt: run.attempt }, widths, place + 1, secretKey) })
    }
    const dealt = hashOf('chronolog-split-dealt/v1', packList(dealings))
    const start = await this.#journal.start({ seed: random(32), dealt, boxes: await makePairBoxes(this.#context, place, seatKeys) })
    if (start === null) throw new Error('SPLIT_JOURNAL_ENDED: start')
    if (!equalBytes(start.dealt, dealt)) throw new SplitFormatError('other_dealing', 'the attempt began with another one')
    this.#pairs = new PairKeys(this.#context, place, seatKeys, secretKey, start.boxes)
    const keys = await this.#journal.pairs()
    if (keys !== null) {
      this.#pairs.restore(keys)
      this.#paired = true
    }
    this.#engine = await engine.start({ place, context: this.#context, seed: start.seed, circuit: run.circuit, shares: engineShares(held) })
    const said = await engine.step(this.#engine, seatKeys.map(() => EMPTY))
    if (said.says === 'going') this.#now = said.messages
    else this.#heed(said)
    await this.#enter()
  }

  #seen(): SeatSeen {
    return { round: this.#round, stored: this.#stored, heard: this.#others.filter(p => this.#has(p)).length, others: this.#others.length, sent: this.#sent, says: this.#says, closed: this.#closed, given: this.#given }
  }

  async #next(): Promise<void> {
    if (this.#says !== 'wrong' && !this.#paired) {
      if (!this.#others.every(p => this.#pairs.has(p))) return this.#wait(this.#others.filter(p => !this.#pairs.has(p)))
      this.#pairs.restore(await this.#journal.keepPairs(this.#pairs.keys))
      this.#paired = true
      this.#since = performance.now()
      return
    }
    switch (seatDoes(this.#seen())) {
      case 'send':
        this.#sent = true
        this.#tell()
        return
      case 'wait': return this.#wait(this.#others.filter(p => !this.#has(p)))
      case 'store':
        this.#inbox = await this.#journal.keepRound(this.#round, this.#o.seatKeys.map((_, p) => p === this.#o.place ? EMPTY : this.#message(p)))
        this.#stored = this.#round + 1
        return
      case 'step': {
        if (this.#engine === null) throw new Error('SPLIT_ENGINE_GONE: no seat')
        const said = await this.#o.engine.step(this.#engine, this.#inbox)
        this.#before = this.#now
        this.#now = said.says === 'going' ? said.messages : []
        this.#round += 1
        this.#here = this.#soon
        this.#soon = new Map()
        this.#sent = false
        if (said.says !== 'going') this.#heed(said)
        return this.#enter()
      }
      case 'stop':
        this.#adopt(await this.#journal.close({ keys: this.#pairs.keys, round: this.#round, ...this.#stop }))
        return
      case 'close':
        this.#adopt(await this.#journal.close({ keys: this.#pairs.keys, round: this.#round, output: await sealSplitOutput(this.#o.run, this.#o.place, this.#shares), last: this.#before }))
        return
      case 'give':
        this.#given = true
        this.#o.deliver?.(this.#output)
        this.#tell()
        return
      case 'end': {
        const hashes = this.#o.seatKeys.map((_, p) => p === this.#o.place ? sha256Sync(this.#output) : this.#message(p))
        const leaf = hashes.every(h => h.length === 32) ? await this.#journal.leaf(splitDoneLeaf(this.#o.run, hashes)) : null
        this.#finish({ ended: 'done', output: this.#output, leaf })
      }
    }
  }

  /** The engine is through, and its seat there gone. */
  #heed(said: Exclude<EngineSaid, { readonly says: 'going' }>): void {
    this.#engine = null
    this.#says = said.says
    if (said.says === 'right') this.#shares = said.shares
    else this.#stop = { why: said.why, who: said.who }
  }
  /** A round begins. */
  async #enter(): Promise<void> {
    this.#since = performance.now()
    if (!this.#replays || this.#says !== 'going') return
    const kept = await this.#journal.round(this.#round)
    this.#replays = kept !== null
    if (kept === null) return
    this.#inbox = kept
    this.#stored = this.#round + 1
  }
  /** What is on disk as the end counts, also where another process wrote it. */
  #adopt(end: SplitClosed): void {
    this.#dropEngine()
    this.#pairs.restore(end.keys)
    this.#paired = true
    this.#round = end.round
    this.#shares = EMPTY
    this.#since = performance.now()
    if ('output' in end) {
      this.#says = 'right'
      this.#closed = true
      this.#output = end.output
      this.#before = end.last
      this.#now = this.#o.seatKeys.map(() => sha256Sync(end.output))
    } else {
      this.#says = 'wrong'
      this.#finish({ ended: 'stopped', why: end.why, who: end.who })
      for (const p of this.#others) this.#seal(p, 'stop', 0, EMPTY)
    }
  }
  #finish(end: SplitEnd): void {
    this.#over = true
    this.#settle(end)
  }
  /** Something other than the engine ends it. An output that was sealed is a good one all the same. */
  #halt(why: SplitStop, who: readonly number[]): void {
    if (this.#over) return
    if (this.#closed) this.#finish({ ended: 'done', output: this.#output, leaf: null })
    else if (this.#says !== 'wrong') {
      this.#says = 'wrong'
      this.#stop = { why, who }
    }
  }

  #has(from: number): boolean {
    const m = this.#here.get(from)
    return m !== undefined && m.got.size === m.pieces
  }
  #message(from: number): Uint8Array {
    const m = this.#here.get(from)
    return m === undefined ? EMPTY : concatBytes(...Array.from({ length: m.pieces }, (_, i) => m.got.get(i) ?? EMPTY))
  }

  /** Until something comes from one of `missing`, or until it is time to ask them again, or to give up. */
  async #wait(missing: readonly number[]): Promise<void> {
    const now = performance.now(), last = (p: number): number => this.#heard.get(p) ?? -Infinity
    const gone = missing.filter(p => now - Math.max(this.#since, last(p)) >= this.#waitMs)
    if (gone.length > 0) { this.#halt('gone', gone); return }
    for (const p of missing) {
      if (now - Math.max(this.#asked.get(p) ?? -Infinity, last(p)) < this.#againMs) continue
      this.#asked.set(p, now)
      if (this.#pairs.has(p)) this.#seal(p, 'ask', this.#round, EMPTY)
      else this.#greet(p)
    }
    await this.#sleep(Math.min(this.#againMs, this.#waitMs))
  }
  #sleep(ms: number | null): Promise<void> {
    if (this.#queue.length > 0 || this.#closing) return Promise.resolve()
    return new Promise(resolve => {
      const timer = ms === null ? undefined : setTimeout(resolve, ms)
      this.#wake = () => {
        clearTimeout(timer)
        resolve()
      }
    })
  }

  // What comes

  #take(frame: Uint8Array): void {
    const head = readHead(frame), { run, place } = this.#o
    if (head === null || head.to !== place || !this.#others.includes(head.from) || head.attempt !== run.attempt || !equalBytes(head.request, this.#request) || this.#queue.length >= MOST_FRAMES) return
    this.#queue.push({ head, frame })
    this.#wake()
  }
  async #read(): Promise<void> {
    while (this.#queue.length > 0) {
      const frames = this.#queue
      this.#queue = []
      for (const { head, frame } of frames) await this.#open(head, frame)
    }
  }
  async #open(head: FrameHead, frame: Uint8Array): Promise<void> {
    const { from, kind, attempt, round, piece, pieces } = head
    if (messageDoes({ attempt, round: kind === 'message' ? round : this.#round }, { attempt: this.#o.run.attempt, round: this.#round }) === 'drop') return
    if (kind === 'hello' || kind === 'known') {
      // One that is through has no boxes left. Nobody lacks its key either, since without it nobody got that far
      if (this.#over || this.#closed) return
      const had = this.#pairs.has(from)
      await this.#pairs.take(from, bodyOf(frame))
      if (!had && this.#pairs.has(from)) this.#heard.set(from, performance.now())
      if (kind === 'hello') this.#greet(from)
      return
    }
    const key = this.#pairs.way(from, 'in'), text = key === undefined ? null : openFrame(key, this.#context, head, frame)
    if (text === null) return
    if (kind === 'stop') this.#halt('told', [from])
    else if (kind === 'ask') this.#answer(from, round)
    else {
      const at = round === this.#round ? this.#here : this.#soon, m = at.get(from) ?? { pieces, got: new Map<number, Uint8Array>() }
      // The first one counts. Another one for the same place comes from a liar
      if (pieces !== m.pieces || pieces > this.#most || piece >= pieces || text.length > PIECE_BYTES || m.got.has(piece)) return
      m.got.set(piece, text)
      at.set(from, m)
      this.#heard.set(from, performance.now())
    }
  }

  // What goes out

  #head(to: number, kind: FrameKind, round: number, piece = 0, pieces = 1): FrameHead {
    return { kind, request: this.#request, attempt: this.#o.run.attempt, from: this.#o.place, to, round, piece, pieces }
  }
  #greet(to: number): void {
    this.#o.carrier.send(to, makeFrame(this.#head(to, this.#pairs.has(to) ? 'known' : 'hello', 0), this.#pairs.hello(to)))
  }
  #seal(to: number, kind: 'message' | 'ask' | 'stop', round: number, text: Uint8Array): void {
    const key = this.#pairs.way(to, 'out')
    if (key === undefined) return
    const pieces = Math.max(1, Math.ceil(text.length / PIECE_BYTES))
    for (let i = 0; i < pieces; i++) this.#o.carrier.send(to, sealFrame(key, this.#context, this.#head(to, kind, round, i, pieces), text.subarray(i * PIECE_BYTES, (i + 1) * PIECE_BYTES)))
  }
  /** This round's messages to everybody. */
  #tell(): void {
    for (const p of this.#others) {
      this.#asked.set(p, performance.now())
      this.#seal(p, 'message', this.#round, this.#now[p] ?? EMPTY)
    }
  }
  /** Once more what somebody lacks. One who crashed can be a round behind. */
  #answer(to: number, round: number): void {
    const now = performance.now(), last = this.#answered.get(to)
    if (last?.round === round && now - last.at < this.#againMs / 2) return
    const message = round === this.#round && (this.#sent || this.#given) ? this.#now[to] : round === this.#round - 1 ? this.#before[to] : undefined
    if (this.#says !== 'wrong' && message === undefined) return
    this.#answered.set(to, { round, at: now })
    if (this.#says === 'wrong') this.#seal(to, 'stop', 0, EMPTY)
    else this.#seal(to, 'message', round, message ?? EMPTY)
  }
}
