/**
 * One seat of a group, for one attempt of a request (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.5): one of three named ones, or one of those who compute in a drawn group. `step.ts` says what comes next, and this does it.
 *
 *   const seat = takeSplitSeat({ run, place, secretKey, seatKeys, dealings, carrier, engine, store })
 *   const end = await seat.done        // what `seatEntry` tells the program `groups`, or why there is no output
 *   seat.close()                       // once the others don't need it any more: until then it says again what they lack
 *   const given = await giveSplitOutput({ run, place, secretKey, store }, agreed)        // the sealed output, once enough seats said the same hashes in the log
 *
 * In a drawn group a run that fails is followed by another try without who lied, and the seat goes on with `nextOfTry` (naming.ts) until the log has it.
 *
 * The output goes to the asker by `giveSplitOutput` alone. After a crash the same calls go on where the disk ends. That its dealings are those that count, and that no proof speaks against an owner, the caller has seen on the log.
 */
import { concatBytes, equalBytes } from '@chronolog/canonical'
import { circuitShape } from './circuit.js'
import type { SplitCarrier } from './carrier.js'
import { engineShares, openDealing, type HeldParts } from './dealing.js'
import { drawnEnding, engineGroup, openGroupDealing } from './drawn.js'
import type { EngineSaid, SplitEngine } from './engine.js'
import { hashOf, idBytes, packList, random, SplitFormatError } from './form.js'
import { bodyOf, makeFrame, openFrame, PIECE_BYTES, readHead, sealFrame, type FrameHead, type FrameKind } from './frame.js'
import { SplitJournal, type SplitClosed, type SplitStore } from './journal.js'
import { threeEnding, type Ending } from './output.js'
import { makePairBoxes, PairKeys } from './pairs.js'
import type { SplitReason, SplitStop } from './reasons.js'
import { computing, contentHash, splitContext, splitDoneLeaf, splitDraftId, splitRequestId, type SplitRun } from './request.js'
import { giveDoes, messageDoes, seatDoes, type SeatSeen } from './step.js'

export interface SplitSeatOptions {
  readonly run: SplitRun
  /** This seat's place among those who compute (`computing`), from 0. Of three named seats it is that in `group.named`. The carrier goes by it too. */
  readonly place: number
  /** The secret ML-KEM-768 key of this device, and the public ones of all who compute, in their order. */
  readonly secretKey: Uint8Array
  readonly seatKeys: readonly Uint8Array[]
  /** The dealing of each of `runs.owners` for this attempt, in their order. */
  readonly dealings: readonly Uint8Array[]
  readonly carrier: SplitCarrier
  readonly engine: SplitEngine
  readonly store: SplitStore
  /** After so long without an answer it is asked for again. */
  readonly againMs?: number
  /** After so long the seat gives up. It has to be longer than a step of the slowest seat. In a drawn group it counts from the beginning of the round, and has to be the same for all seats. */
  readonly waitMs?: number
}
export type SplitEnd =
  /**
   * All checks passed. `outputs` are what the outputs of all who compute are called as content, as this seat heard them: what it says in its entry, and **not what was agreed on**. A liar can tell each other seat a different one. In a
   * drawn group all honest seats have the same output, so there this one's own stands for each.
   */
  | { readonly ended: 'right'; readonly outputs: readonly Uint8Array[] }
  /** Also where this seat's own checks passed and it didn't hear of the others' outputs. If two others agreed on its output all the same, `giveSplitOutput` gives it. `who` are places. Those of `gone` are those that this seat waited for, and they may have waited for somebody else. Three named seats hear of each other that one stopped and not why. In a drawn group none of them goes by that, and the log says it. */
  | { readonly ended: 'stopped'; readonly why: SplitStop; readonly who: readonly number[] }
/** What a seat of a drawn group says of a try that is right: the hash of what each of the `n` seats gives out, null for those who didn't compute. */
export type DrawnEntry = readonly ['word', Uint8Array, bigint, bigint, readonly ['done', ...(Uint8Array | null)[]]]
/**
 * The entry of the program `groups` that says how a seat's attempt ended. **Null where a drawn group stopped:** what its seats say then takes several entries, which
 * `nextOfTry` gives (naming.ts). With several places in `gone` it names the first: the log believes it only if the third seat says the same. The caller may first
 * wait a while with `told`, since the one that stopped knows better why.
 */
export function seatEntry(run: SplitRun, end: SplitEnd): readonly ['done', Uint8Array, bigint, readonly Uint8Array[]] | readonly ['fail', Uint8Array, bigint, SplitReason] | readonly ['gone', Uint8Array, bigint, bigint] | DrawnEntry | null {
  const id = idBytes(splitRequestId(run.request)), attempt = BigInt(run.attempt), { runs } = run.request
  if (runs.scheme === 'gr32-v1') {
    if (end.ended !== 'right') return null
    const compute = computing(run), outputs = Array.from({ length: runs.group.drawn.n }, (_, seat) => end.outputs[compute.indexOf(seat)] ?? null)
    return ['word', id, 0n, attempt, ['done', ...outputs]]
  }
  if (end.ended === 'right') return ['done', id, attempt, [...end.outputs]]
  if (end.why !== 'gone') return ['fail', id, attempt, end.why]
  return ['gone', id, attempt, BigInt(end.who[0]!)]
}
export interface SplitSeat {
  /** Fails where the seat can't go on here, as when a disk or a worker fails. Nothing is lost then. */
  readonly done: Promise<SplitEnd>
  /** In a drawn group, once the log has that somebody stopped after so many rounds (`stoppedAt` of naming.ts): this seat goes on only until it has as many, and can say what was in them. */
  stopAt(rounds: number): void
  close(): void
}

/** What came of one message. */
interface Gathered { readonly pieces: number; readonly got: Map<number, Uint8Array> }

const EMPTY = new Uint8Array(0)
/** Frames that wait to be read. What is beyond is lost, and asked for again. */
const MOST_FRAMES = 4_096

export function takeSplitSeat(options: SplitSeatOptions): SplitSeat {
  const seat = new Seat(options)
  return { done: seat.done, stopAt: rounds => { seat.stopAt(rounds) }, close: () => { seat.close() } }
}

/** What finds a seat's attempt on its disk. */
export type KeptSeat = Pick<SplitSeatOptions, 'run' | 'place' | 'secretKey' | 'store'>
export const journalOf = ({ run, place, secretKey, store }: KeptSeat): SplitJournal => new SplitJournal(store, splitContext(run), place, secretKey, run.request.runs.scheme === 'gr32-v1')

/**
 * The output of a seat, for its entry `give`, and what stands for the run (`splitDoneLeaf`). `agreed` are the hashes that enough seats said alike, **from the log's final state**, one for each seat of the group, null while there are
 * none: in the program `groups` the last field of the row `run`, and for a drawn group the row `outputs`. Never what `SplitSeat.done` gave, which is one seat's word. The result is null as long as nothing was agreed on, and where this seat has no
 * output or another than was agreed on. Read from the disk, so it also works after a crash, and gives the same bytes each time.
 */
export async function giveSplitOutput(seat: KeptSeat, agreed: readonly (Uint8Array | null)[] | null): Promise<{ readonly output: Uint8Array; readonly leaf: Uint8Array } | null> {
  const journal = journalOf(seat), end = await journal.end()
  // Nobody will ask any more what this seat saw
  if (end !== null && agreed !== null) await journal.clear()
  if (end === null || !('output' in end)) return null
  const on = agreed === null ? 'nothing' : equalBytes(agreed[computing(seat.run)[seat.place]!] ?? EMPTY, contentHash(end.output)) ? 'this' : 'another'
  return giveDoes(on) === 'give' ? { output: end.output, leaf: splitDoneLeaf(seat.run, agreed!) } : null
}

/** Deletes what a seat kept of an attempt. Only when the time of its request is over: an attempt that is begun again afterwards has another seed. */
export const forgetSplitSeat = (seat: KeptSeat): Promise<void> => journalOf(seat).forget()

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

  /** While what comes next is on disk already. */
  #replays = true
  #inbox: readonly Uint8Array[] = []
  #here = new Map<number, Gathered>()
  #soon = new Map<number, Gathered>()
  /** What this seat says in this round, and said in the one before. Nobody needs older ones. */
  #now: readonly Uint8Array[] = []
  #before: readonly Uint8Array[] = []
  /** The engine's, from its check until the output is stored. In the round after the check the seats make sure of it (`Ending`). */
  #shares: Uint8Array | null = null
  #ending: Ending | null = null
  /** In a drawn group nobody has to hear what the others' outputs are called: they are this one. */
  readonly #alike: boolean
  /** In a drawn group: after how many rounds the first seat stopped, as the log has it. */
  #limit = Infinity
  /** For whom somebody that this one waits for waits itself, as that one said last. It goes to the log if this seat gives up (naming.ts). */
  readonly #behind = new Map<number, number>()
  /** The hash of the output. */
  #own: Uint8Array = EMPTY
  #stop: { readonly why: SplitStop; readonly who: readonly number[] } = { why: 'broken', who: [] }

  /** When this round began, and when each other seat last sent something new, was asked, and was answered. */
  #since = 0
  readonly #heard = new Map<number, number>()
  readonly #asked = new Map<number, number>()
  readonly #answered = new Map<number, { readonly round: number; readonly at: number }>()

  constructor(options: SplitSeatOptions) {
    const { run, place, seatKeys, secretKey, store, carrier, againMs = 1_000, waitMs = 120_000 } = options
    const places = computing(run).map((_, i) => i)
    if (!places.includes(place) || seatKeys.length !== places.length) throw new TypeError('no such place, or not one key for each seat')
    this.#o = options
    this.#alike = run.request.runs.scheme === 'gr32-v1'
    this.#context = splitContext(run)
    this.#request = idBytes(splitRequestId(run.request))
    this.#journal = journalOf({ run, place, secretKey, store })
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

  stopAt(rounds: number): void {
    if (!this.#alike) throw new TypeError('no drawn group')
    this.#limit = Math.min(this.#limit, rounds)
    this.#wake()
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
      const heard = await this.#journal.heard()
      this.#adopt(ended)
      if ('output' in ended && heard !== null) {
        this.#sent = true
        this.#finish({ ended: 'right', outputs: heard })
      }
      return
    }
    const { inputs, outputs } = circuitShape(run.circuit)
    if (gives.reduce((sum, n) => sum + n, 0) !== inputs.length) throw new SplitFormatError('invalid_circuit', 'the owners give another number of inputs')
    if (runs.opens.length !== outputs.length) throw new SplitFormatError('invalid_circuit', 'it has another number of outputs than the request opens')
    if (dealings.length !== gives.length) throw new TypeError('one dealing from each owner')
    const group = engineGroup(run), cost = await engine.cost(run.circuit, group)

    // All of them open before anything is written down: with one that doesn't, the attempt never began
    const given = group === undefined ? null : await openGroupDealing(run, dealings[0]!, computing(run)[place]!, secretKey, engine)
    const shares = given?.inputs ?? await this.#heldOfThree(inputs)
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
    this.#ending = given === null ? threeEnding(run, place, this.#pairs) : drawnEnding(run, place, given.pads, engine)
    // No message is longer than all that the seats send each other
    this.#most = Math.ceil((seatKeys.length * Number(cost.bytes) + this.#ending.most) / PIECE_BYTES) + 1
    this.#engine = await engine.start({ group, place, context: this.#context, seed: start.seed, circuit: run.circuit, shares })
    const said = await engine.step(this.#engine, seatKeys.map(() => EMPTY))
    if (said.says === 'going') this.#now = said.messages
    else this.#heed(said)
    await this.#enter()
  }

  /** What a named seat has of all owners' inputs. */
  async #heldOfThree(inputs: readonly number[]): Promise<Uint8Array> {
    const { run, place, secretKey, dealings } = this.#o, { runs, gives } = run.request, draft = splitDraftId(run.request)
    const held: { parts: HeldParts; widths: readonly number[] }[] = []
    let from = 0
    for (const [i, owner] of runs.owners.entries()) {
      const widths = inputs.slice(from, from += gives[i]!)
      held.push({ widths, parts: await openDealing(dealings[i]!, { draft, owner, attempt: run.attempt }, widths, place + 1, secretKey) })
    }
    return engineShares(held)
  }

  #seen(): SeatSeen {
    const heard = this.#closed && this.#alike ? this.#others : this.#others.filter(p => this.#has(p))
    return { round: this.#round, stored: this.#stored, heard: heard.length, others: this.#others.length, sent: this.#sent, says: this.#says, closed: this.#closed }
  }

  async #next(): Promise<void> {
    // What came in the last round of all it looks at all the same
    if (this.#says === 'going' && this.#stored >= this.#limit && (this.#shares === null || this.#limit <= this.#round)) this.#halt('told', [])
    if (this.#says !== 'wrong' && !this.#paired) {
      if (!this.#others.every(p => this.#pairs.has(p))) return this.#wait(this.#others.filter(p => !this.#pairs.has(p)))
      this.#pairs.restore(await this.#journal.keepPairs(this.#pairs.keys))
      this.#paired = true
      this.#since = performance.now()
      return
    }
    if (this.#says === 'going' && this.#shares !== null && this.#now.length === 0) this.#now = await this.#end().tells(this.#shares)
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
        const said = await this.#goOn()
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
        this.#adopt(await this.#journal.close({ keys: this.#pairs.keys, round: this.#round, ...this.#stop, last: this.#alike ? this.#before : [], now: this.#alike && this.#said ? this.#now : [], named: this.#alike && this.#stop.why === 'gone' ? this.#behind.get(this.#stop.who[0]!) ?? null : null }))
        return
      case 'close':
        this.#adopt(await this.#journal.close({ keys: this.#pairs.keys, round: this.#round, output: await this.#end().output(), last: this.#before }))
        return
      case 'end': {
        const none = this.#alike ? [] : this.#others.filter(p => this.#message(p).length !== 32)
        if (none.length > 0) { this.#halt('message', none); return }
        this.#finish({ ended: 'right', outputs: await this.#journal.keepHeard(this.#o.seatKeys.map((_, p) => p === this.#o.place || this.#alike ? this.#own : this.#message(p))) })
      }
    }
  }

  /** The engine goes on with what the others said, and after its check the seat looks at what they said of the outputs. */
  async #goOn(): Promise<EngineSaid> {
    if (this.#shares !== null) {
      const wrong = await this.#end().hears(this.#inbox)
      return wrong === null ? { says: 'right', shares: this.#shares } : { says: 'wrong', ...wrong }
    }
    if (this.#engine === null) throw new Error('SPLIT_ENGINE_GONE: no seat')
    return this.#o.engine.step(this.#engine, this.#inbox)
  }
  /** The engine is through, and its seat there gone. If its check passed there is one more round, and the seat is right after that one. */
  #heed(said: Exclude<EngineSaid, { readonly says: 'going' }>): void {
    this.#engine = null
    if (said.says === 'wrong') {
      this.#says = 'wrong'
      this.#stop = { why: said.why, who: said.who }
    } else if (this.#shares === null) this.#shares = said.shares
    else this.#says = 'right'
  }
  #end(): Ending {
    if (this.#ending === null) throw new Error('SPLIT_ENGINE_GONE: no seat')
    return this.#ending
  }
  /** Whether others may have this round's messages: they went out, maybe before a crash. In a drawn group whoever asks gets the first ones also while this seat still waits for a key with somebody else: that one could otherwise make it look silent to all. */
  get #said(): boolean { return this.#sent || this.#alike && (!this.#paired || this.#stored > this.#round) }
  /** A round begins. */
  async #enter(): Promise<void> {
    this.#behind.clear()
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
    this.#before = end.last
    this.#shares = null
    this.#since = performance.now()
    if ('output' in end) {
      this.#says = 'right'
      this.#closed = true
      this.#own = contentHash(end.output)
      this.#now = this.#o.seatKeys.map(() => this.#own)
    } else {
      this.#says = 'wrong'
      this.#now = end.now
      this.#sent = end.now.length > 0
      this.#finish({ ended: 'stopped', why: end.why, who: end.who })
      if (!this.#alike) for (const p of this.#others) this.#seal(p, 'stop', 0, EMPTY)
    }
  }
  #finish(end: SplitEnd): void {
    this.#over = true
    this.#settle(end)
  }
  /** Something other than the engine ends it. An output that was sealed is a good one all the same, and the others hear its hash: they may still agree on it. */
  #halt(why: SplitStop, who: readonly number[]): void {
    // What a drawn seat closed is right and the same at all honest ones, whoever else stopped
    if (this.#over || this.#closed && this.#alike) return
    if (this.#closed) {
      if (!this.#sent) {
        this.#sent = true
        this.#tell()
      }
      this.#finish({ ended: 'stopped', why, who })
    } else if (this.#says !== 'wrong') {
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
    const late = (p: number): boolean => this.#alike ? now - this.#since >= this.#waitMs : now - Math.max(this.#since, last(p)) >= this.#waitMs
    const gone = missing.filter(late)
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
    if (kind === 'stop') {
      // Of a drawn group the log says it. By the word of one seat another would have a round less than it needs to say what it saw
      if (!this.#alike) this.#halt('told', [from])
    } else if (kind === 'behind') {
      // The newest counts: an honest one lacks the others' messages only for as long as they are on their way
      if (round === this.#round && piece <= this.#others.length && piece !== from) this.#behind.set(from, piece)
    } else if (kind === 'ask') this.#answer(from, round)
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
    const message = round === this.#round && this.#said ? this.#now[to] : round === this.#round - 1 ? this.#before[to] : undefined
    const stopped = this.#says === 'wrong' && !this.#alike, waits = this.#alike && this.#says === 'going' && round > this.#round
    if (!stopped && !waits && message === undefined) return
    this.#answered.set(to, { round, at: now })
    if (stopped) this.#seal(to, 'stop', 0, EMPTY)
    // One that stopped says once more what it said, so that all have as many rounds. Nobody gets anything new of it
    else if (message !== undefined) this.#seal(to, 'message', round, message)
    else this.#waits(to, round)
  }
  /** Why `to` doesn't get its message yet. */
  #waits(to: number, round: number): void {
    const key = this.#pairs.way(to, 'out')
    if (key === undefined) return
    const other = this.#others.find(p => this.#paired ? !this.#has(p) : !this.#pairs.has(p))
    if (other !== undefined) this.#o.carrier.send(to, sealFrame(key, this.#context, this.#head(to, 'behind', round, other, other + 1), EMPTY))
  }
}
