/**
 * One question, agreed on by Malachite: its members with their weights answer it once, in one engine
 * with one record of its steps in the journal. Who the members are, what an answer means, whether one
 * may be given and how a message is signed and carried is up to whoever asks (`AgreementHooks`):
 * `SequenceCommittee` for the next batch of a domain, `VoteAgreements` for what votes left open.
 *
 * The engine commits every step to the journal before its message is signed, so a restart says only
 * what it said before. What shows that a message is its member's is opaque to the engine and handed
 * back to be checked.
 *
 * Everything here runs in the caller's queue, one step after another: `enter` puts a timer's step there.
 */
import type { ProtocolEffectKind, ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { ProtocolStepController } from '@chronolog/materializer/protocol-step-controller'
import type { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'

/** What a member makes of an answer. `wait`: not decidable yet (something is missing); it is asked again on `retry`. */
export type AnswerVerdict = 'valid' | 'invalid' | 'wait'
export type AgreementKind = 'proposal' | 'prevote' | 'precommit'
export const AGREEMENT_KINDS: readonly AgreementKind[] = ['proposal', 'prevote', 'precommit']

/** What a member says. `answer` (32 bytes as hex) is null for none in this round; `backed` is the earlier round whose prevotes back a proposal. */
export interface AgreementMessage {
  readonly kind: AgreementKind
  readonly round: number
  readonly member: number
  readonly answer: string | null
  readonly backed: number | null
}
/** Each member has one word here. If it gives another one it lies, and each counts for the answer it names. */
export const agreementPlace = (m: Pick<AgreementMessage, 'kind' | 'round' | 'member'>): string => `${m.round}/${m.kind}/${m.member}`

export interface CommitteeClock {
  now(): number
  /** Call `run` once in `ms`; the answer cancels it. */
  after(ms: number, run: () => void): () => void
}
export const systemClock: CommitteeClock = {
  now: () => Date.now(),
  after: (ms, run) => {
    const timer = setTimeout(run, ms)
    ;(timer as { unref?: () => void }).unref?.()
    return () => clearTimeout(timer)
  },
}

export interface AgreementTiming {
  /** How long a round waits for its proposal, and for the rest of its votes once most are in. */
  readonly proposeMs: number
  readonly voteMs: number
  /** What each further round adds to both. */
  readonly roundMs: number
}
const MAX_WAIT_MS = 60_000, MAX_ROUND_MS = 24 * 60 * 60_000
/**
 * Rounds that grow evenly: they pass over proposers who are away. If more than those are needed,
 * something is missing for longer. From then on a round lasts twice as long as the one before, up to a
 * day (`slowRoundMs`), since the engine's record has room for a limited number of them: at least 64,
 * and this way they last for weeks. What makes a waiting proposal valid ends the wait at once.
 *
 * A member that knows a valid answer itself (`able`) gives a proposer who says nothing no more time
 * than before. Where a proposal is there and too few find it valid yet, it waits for the rest of the
 * prevotes. So as soon as what was missing arrives, that round decides, or the next one does. Without
 * the first rule everybody could sit out a day for a proposer who is away, and without the second a
 * liar could use up all rounds in an hour by saying no in each. No more than `QUICK_ROUNDS` go by in
 * a row that lasted less than half their time: members don't begin a round at the same moment.
 */
const EVEN_ROUNDS = 16, QUICK_ROUNDS = 2
export function slowRoundMs(timing: AgreementTiming, round: number): number {
  return round <= EVEN_ROUNDS ? 0 : Math.min(MAX_ROUND_MS, (timing.proposeMs + EVEN_ROUNDS * timing.roundMs) * 2 ** (round - EVEN_ROUNDS))
}
/** Rounds ahead of its own the engine takes messages for (`FUTURE_ROUND_WINDOW`). */
export const ROUND_WINDOW = 16

/** `M` is a message as its caller carries it. */
export interface AgreementHooks<M extends AgreementMessage> {
  /** This member's own answer for a round in which it proposes, kept for `judge`; null: none yet. It is asked again on `retry` until the round times out. */
  propose(round: number): Promise<string | null>
  judge(answer: string): Promise<AnswerVerdict>
  /** What `m` proposes has to outlast a restart, before the engine takes it. */
  keep(m: M): Promise<void>
  /** What the journal holds of `m` beside the message itself: a small JSON object that `read` and `holds` go by. */
  proof(m: M): Readonly<Record<string, unknown>>
  read(m: AgreementMessage, proof: Readonly<Record<string, unknown>>): M
  /** Whether `m` is its member's. */
  holds(m: M): boolean
  /** The engine committed to `m`: sign it and tell the others. The answer is what it hears of it, or null if that comes by `receive`. */
  say(m: AgreementMessage): M | null
  /** A wait of `round` begins here. How long `member` gets for its proposal, or with null how long the rest of a step's votes get, before what a round adds (`proposeMs` and `voteMs` without this). */
  waitFor?(round: number, member: number | null): number
  /** Whether this member knows an answer it finds valid (`EVEN_ROUNDS`); tell `Agreement.hurry` when it comes to. */
  able?(): boolean
  /** The wait is over, and `member` had said nothing. */
  silent?(round: number, member: number): void
  /** `precommits` decide for `answer`, each member's once. */
  decided(round: number, answer: string, precommits: readonly M[]): Promise<void>
}

export interface AgreementOptions<M extends AgreementMessage> {
  readonly engine: ProtocolEngineFactory
  readonly journal: ProtocolStepJournal
  /** The question's name in the journal: one for good, as a second engine over it would vote again. */
  readonly key: string
  readonly weights: readonly number[]
  readonly self: number
  /** The member that proposes in round 0; the next ones follow. */
  readonly first: number
  readonly clock: CommitteeClock
  readonly timing: AgreementTiming
  readonly enter: (step: () => Promise<void>) => void
  readonly hooks: AgreementHooks<M>
}

// --- The engine's records (protocols/src/bft_wire.rs) ---

interface EngineBody {
  readonly kind: 'proposal' | 'vote'
  readonly height: number
  readonly round: number
  readonly sender: number
  readonly polRound?: number | null
  readonly value?: { readonly id: string }
  readonly voteType?: 'prevote' | 'precommit'
  readonly id?: string | null
}
interface EngineTimeout { readonly round: number; readonly kind: string }
interface EngineEffect { readonly sequence: number; readonly kind: string; readonly round?: number; readonly body?: EngineBody; readonly timeout?: EngineTimeout }
interface EngineEvent { readonly kind: string; readonly round?: number; readonly body?: EngineBody; readonly authentication?: Readonly<Record<string, unknown>> }
interface EngineState {
  readonly round: number | null
  readonly decision: { readonly round: number; readonly value: { readonly id: string } } | null
  readonly timers: readonly (EngineTimeout & { readonly height: number })[]
}
interface EngineResult { readonly kind: string; readonly state?: EngineState; readonly effects?: readonly EngineEffect[]; readonly reason?: string }
interface EngineCore extends Record<string, unknown> { readonly events: readonly EngineEvent[]; readonly effects: readonly EngineEffect[] }

/** Every engine decides one height, its own first. */
const ENGINE_HEIGHT = 1
const EMPTY_CORE = { revision: 0, baseRevision: 0, effectOffset: 0, anchor: null, events: [], effects: [] }

export class Agreement<M extends AgreementMessage> {
  readonly #options: AgreementOptions<M>
  readonly #hooks: AgreementHooks<M>
  readonly #quorum: number
  #core: EngineCore
  #controller!: ProtocolStepController
  #state: EngineState = { round: null, decision: null, timers: [] }
  readonly #timers = new Map<string, () => void>()
  /** The first message of every place that the engine took or no longer needed. */
  readonly #messages = new Map<string, M>()
  /** What the votes in `#messages` and `#others` weigh, by round, kind and answer. */
  readonly #weights = new Map<string, number>()
  /**
   * Prevotes of members who had said something else in that step, by round, kind and answer. Only for
   * proposals that rest on them (`#restsOn`), so a liar fills nothing. The engine gets them once they
   * complete what the proposal rests on.
   */
  readonly #others = new Map<string, Map<number, M>>()
  /** Messages the engine cannot take yet: an answer that waits, a round too far ahead. */
  readonly #later = new Map<string, M>()
  /** What to give the engine, in order. */
  readonly #inputs: { readonly method: string; readonly params: unknown; readonly message?: M; readonly other?: true }[] = []
  /** This member's turn to propose, and it has no answer that is valid yet. */
  #owed = false
  #askAgain = false
  /** The round it is in, since when, and how many before it didn't last (`QUICK_ROUNDS`). */
  #current = { round: -1, ms: 0, quick: 0 }
  #full: string | null = null
  #done = false
  #closed = false

  private constructor(options: AgreementOptions<M>, core: EngineCore) {
    this.#options = options
    this.#hooks = options.hooks
    this.#core = core
    this.#quorum = agreementQuorum(options.weights)
  }

  /** Begin, or go on from the journal. `run` lets it take its first steps. */
  static async open<M extends AgreementMessage>(options: AgreementOptions<M>): Promise<Agreement<M>> {
    const core = await options.journal.initializeCore(options.key, EMPTY_CORE) as EngineCore
    const agreement = new Agreement(options, core)
    agreement.#controller = new ProtocolStepController(await options.engine.open(), (kind, value) => agreement.#effect(kind, value))
    const weights = options.weights.map((_, i) => options.weights[agreement.#memberOf(i + 1)]!)
    const ready = await agreement.#controller.command<EngineResult>('recover', {
      node: agreement.#senderOf(options.self), members: weights.map((_, i) => i + 1), durable: core,
      ...(weights.every(w => w === 1) ? {} : { weights }),
    })
    if (ready.kind !== 'ready') throw new Error(`COMMITTEE_RECOVERY_FAILED: ${ready.reason ?? ready.kind}`)
    agreement.#state = ready.state!
    for (const e of core.events) if (e.kind === 'receive') agreement.#keep(options.hooks.read(agreement.#messageOf(e.body!), e.authentication!))
    return agreement
  }

  static async isOpen(journal: ProtocolStepJournal, key: string): Promise<boolean> { return await journal.get(`${key}/core`) !== null }

  get round(): number | null { return this.#state.round }
  /** Why the engine takes nothing more here (its record is full), or null: then only the others' answer helps. */
  get full(): string | null { return this.#full }
  /** Whether something is waited for: an answer that can't be judged yet, one to propose, or a round to come. */
  get waiting(): boolean { return this.#later.size > 0 || this.#mayPropose() }
  /** The proposals that wait for the prevotes they rest on, or null. Other words of the same members may be what is missing. */
  get unbacked(): string | null {
    const waiting = [...this.#later].filter(([, p]) => p.kind === 'proposal' && p.backed !== null && (this.#weights.get(backing(p)) ?? 0) < this.#quorum).map(([place]) => place)
    return waiting.length === 0 ? null : waiting.sort().join()
  }
  /** Whether a waiting proposal rests on the prevote `m`. */
  restsOn(m: AgreementMessage): boolean {
    if (m.kind !== 'prevote' || m.answer === null) return false
    for (const p of this.#later.values()) if (p.kind === 'proposal' && p.backed === m.round && p.answer === m.answer) return true
    return false
  }
  /** What the others need not send: not the places where a waiting proposal rests on another word than the one held. */
  held(): M[] {
    const waiting = [...this.#later.values()].filter(p => p.kind === 'proposal' && p.backed !== null)
    return this.messages().filter(m => m.kind !== 'prevote' || !waiting.some(p => p.backed === m.round && p.answer !== m.answer && this.#others.get(backing(p))?.has(m.member) !== true))
  }
  /** The prevotes a proposal for `answer` rests on. */
  prevotes(round: number, answer: string): M[] {
    const key = tally({ kind: 'prevote', round, answer })
    return [...[...this.#messages.values()].filter(m => tally(m) === key), ...this.#others.get(key)?.values() ?? []]
  }
  /** The first word at every place it holds. */
  messages(): M[] { return [...this.#messages.values(), ...this.#later.values()] }
  /** What it holds at a member's place. */
  at(place: string): M | undefined { return this.#messages.get(place) ?? this.#later.get(place) }
  /** Whether this member committed to `m` here, said or not. */
  committed(m: AgreementMessage): boolean {
    return this.#core.effects.some(e => e.body !== undefined && (e.kind === 'proposal' || e.kind === 'vote') && sameWord(this.#messageOf(e.body), m))
  }

  /** Start the first round, or take up what a restart interrupted: this member's own messages not yet heard back, its proposal, its timers and the decision. */
  async begin(): Promise<void> {
    const { round, decision, timers } = this.#state
    if (round === null) { this.#inputs.push({ method: 'start', params: {} }); return }
    this.#enter(round)
    for (const e of this.#core.effects) if (e.kind === 'proposal' || e.kind === 'vote') this.#say(e.body!)
    const asked = this.#core.effects.some(e => e.kind === 'getValue' && e.round === round)
    if (asked && !this.#core.events.some(e => e.kind === 'propose' && e.round === round)) await this.#propose(round)
    for (const t of timers) this.#schedule(t)
    if (decision !== null) await this.#decide(decision.round, decision.value.id)
  }

  /** Give the engine a message that is its member's. */
  offer(m: M): void {
    const first = this.#messages.get(agreementPlace(m))
    if (first !== undefined) { if (!sameWord(first, m) && this.restsOn(m)) this.#keepOther(m); return }
    this.#receive(m)
  }

  #receive(m: M, other?: true): void {
    const body: EngineBody = m.kind === 'proposal'
      ? { kind: 'proposal', height: ENGINE_HEIGHT, round: m.round, sender: this.#senderOf(m.member), polRound: m.backed, value: { id: m.answer! } }
      : { kind: 'vote', height: ENGINE_HEIGHT, round: m.round, sender: this.#senderOf(m.member), voteType: m.kind, id: m.answer }
    this.#inputs.push({ method: 'receive', message: m, ...(other === undefined ? {} : { other }), params: { authenticatedSender: body.sender, body, authentication: this.#hooks.proof(m) } })
  }

  /** What had to wait may go now. */
  retry(): void {
    this.#askAgain = true
    const waiting = [...this.#later.values()]
    this.#later.clear()
    for (const m of waiting) this.offer(m)
  }

  async run(): Promise<void> {
    if (this.#askAgain && this.#mayPropose()) await this.#propose(this.#state.round!)
    this.#askAgain = false
    while (this.#inputs.length > 0 && !this.#closed && !this.#done && this.#full === null) {
      const input = this.#inputs.shift()!, before = this.#state.round
      if (input.message !== undefined && input.other === undefined) {
        if (this.#messages.has(agreementPlace(input.message))) continue
        // Enough said the same: further ones can't change what the engine does, and would only fill its record
        if (input.message.kind !== 'proposal' && (this.#weights.get(tally(input.message)) ?? 0) >= this.#quorum) { this.#keep(input.message); continue }
        await this.#hooks.keep(input.message)
      }
      const result = await this.#controller.command<EngineResult>(input.method, input.params)
      if (this.#closed) return
      if (result.kind === 'unsupported') { this.#full = result.reason ?? 'unsupported'; return }
      if (result.kind === 'missing' || result.kind === 'deferred') {
        if (input.message !== undefined && input.other === undefined) this.#later.set(agreementPlace(input.message), input.message)
        continue
      }
      if (result.kind !== 'applied') continue
      if (input.message !== undefined && input.other === undefined) this.#keep(input.message)
      this.#state = result.state!
      this.#enter(this.#state.round!)
      for (const e of result.effects ?? []) {
        if (e.kind === 'proposal' || e.kind === 'vote') this.#say(e.body!)
        else if (e.kind === 'scheduleTimeout') this.#schedule(e.timeout!)
        else if (e.kind === 'getValue') await this.#propose(e.round!)
        else if (e.kind === 'decide') await this.#decide(e.round!, e.body!.value!.id)
      }
      if (this.#state.round !== before) this.retry()
    }
  }

  /** `able` is true from now on: a long wait for a proposal ends. */
  hurry(): void {
    const round = this.#state.round, cancel = this.#timers.get(`${round}/propose`)
    if (round === null || cancel === undefined || round <= EVEN_ROUNDS) return
    cancel()
    this.#timers.delete(`${round}/propose`)
    this.#schedule({ round, kind: 'propose' })
  }

  close(): void {
    this.#closed = true
    for (const cancel of this.#timers.values()) cancel()
    this.#timers.clear()
    this.#controller.close()
  }

  /** The engine numbers members from 1 and lets number `1 + round` propose: the numbers begin with `first`. */
  #memberOf(sender: number): number { return (sender - 1 + this.#options.first) % this.#options.weights.length }
  #senderOf(member: number): number {
    const n = this.#options.weights.length
    return (member - this.#options.first % n + n) % n + 1
  }

  #messageOf(body: EngineBody): AgreementMessage {
    const proposal = body.kind === 'proposal'
    return { kind: proposal ? 'proposal' : body.voteType!, round: body.round, member: this.#memberOf(body.sender), answer: proposal ? body.value!.id : body.id ?? null, backed: body.polRound ?? null }
  }

  #keep(m: M): void {
    const place = agreementPlace(m), first = this.#messages.get(place)
    // From the journal: the engine took another word of the same member as well
    if (first !== undefined) { if (!sameWord(first, m)) this.#keepOther(m); return }
    this.#messages.set(place, m)
    this.#later.delete(place)
    this.#weigh(m)
  }

  #keepOther(m: M): void {
    const others = this.#others.get(tally(m)) ?? new Map<number, M>()
    if (others.has(m.member)) return
    this.#others.set(tally(m), others.set(m.member, m))
    this.#weigh(m)
  }

  /** Once the prevotes are in that a waiting proposal rests on, the engine gets those it lacks, and the proposal again. */
  #weigh(m: M): void {
    const key = tally(m), before = this.#weights.get(key) ?? 0, weight = before + this.#options.weights[m.member]!
    this.#weights.set(key, weight)
    if (before >= this.#quorum || weight < this.#quorum || !this.restsOn(m)) return
    for (const other of this.#others.get(key)?.values() ?? []) this.#receive(other, true)
    for (const [place, p] of [...this.#later]) if (p.kind === 'proposal' && p.backed === m.round && p.answer === m.answer) { this.#later.delete(place); this.#receive(p) }
  }

  /** Say what the engine committed to, and hear it too. */
  #say(body: EngineBody): void {
    const word = this.#messageOf(body)
    if (this.#messages.has(agreementPlace(word))) return
    const heard = this.#hooks.say(word)
    if (heard !== null) this.offer(heard)
  }

  /** The engine takes a proposal while the round still waits for one. */
  #mayPropose(): boolean { return this.#owed && this.#state.timers.some(t => t.round === this.#state.round && t.kind === 'propose') }

  async #propose(round: number): Promise<void> {
    this.#owed = true
    const answer = await this.#hooks.propose(round)
    if (answer === null || this.#closed || await this.#hooks.judge(answer) !== 'valid') return
    this.#owed = false
    this.#inputs.push({ method: 'propose', params: { round, value: { id: answer } } })
  }

  #enter(round: number): void {
    const { round: before, ms, quick } = this.#current, now = this.#options.clock.now()
    if (round <= before) return
    this.#current = { round, ms: now, quick: 2 * (now - ms) >= slowRoundMs(this.#options.timing, before) ? 0 : quick + 1 }
  }

  /** Whether those who haven't given their prevote yet can still make enough for the proposal. A liar that keeps back its own as the proposer holds up nobody. */
  #undecided(round: number, proposer: number): boolean {
    const prevote = (member: number) => this.at(agreementPlace({ kind: 'prevote', round, member }))
    const answer = this.at(agreementPlace({ kind: 'proposal', round, member: proposer }))?.answer ?? null
    if (answer === null || prevote(proposer)?.answer !== answer) return false
    let weight = 0
    for (const [member, w] of this.#options.weights.entries()) {
      const heard = prevote(member)
      if (heard === undefined || heard.answer === answer) weight += w
    }
    return weight >= this.#quorum
  }

  /** How long the wait `t` lasts, which gives `ms` in the first round. */
  #waitMs(t: EngineTimeout, ms: number, proposer: number): number {
    const propose = t.kind === 'propose', { round, ms: since, quick } = this.#current
    const even = propose ? ms + Math.min(t.round, EVEN_ROUNDS) * this.#options.timing.roundMs : Math.min(MAX_WAIT_MS, ms + t.round * this.#options.timing.roundMs)
    if (t.round !== round) return even
    const lasts = quick >= QUICK_ROUNDS || (propose ? this.#hooks.able?.() !== true : t.kind === 'prevote' && this.#undecided(round, proposer))
    return lasts ? Math.max(even, since + slowRoundMs(this.#options.timing, round) - this.#options.clock.now()) : even
  }

  #schedule(t: EngineTimeout): void {
    const key = `${t.round}/${t.kind}`, propose = t.kind === 'propose', timing = this.#options.timing
    if (this.#timers.has(key)) return
    const member = this.#memberOf(1 + t.round), ms = this.#hooks.waitFor?.(t.round, propose ? member : null) ?? (propose ? timing.proposeMs : timing.voteMs)
    this.#timers.set(key, this.#options.clock.after(this.#waitMs(t, ms, member), () => {
      this.#timers.delete(key)
      if (propose && this.at(agreementPlace({ kind: 'proposal', round: t.round, member })) === undefined) this.#hooks.silent?.(t.round, member)
      this.#options.enter(async () => {
        if (this.#closed || this.#done) return
        this.#inputs.push({ method: 'timeout', params: { height: ENGINE_HEIGHT, round: t.round, kind: t.kind } })
        await this.run()
      })
    }))
  }

  async #decide(round: number, answer: string): Promise<void> {
    const precommits: M[] = []
    let weight = 0
    for (let member = 0; member < this.#options.weights.length && weight < this.#quorum; member++) {
      const m = this.#messages.get(agreementPlace({ kind: 'precommit', round, member }))
      if (m === undefined || m.answer !== answer) continue
      precommits.push(m)
      weight += this.#options.weights[member]!
    }
    if (weight < this.#quorum) throw new Error('COMMITTEE_DECISION_UNPROVEN')
    this.#done = true
    for (const cancel of this.#timers.values()) cancel()
    this.#timers.clear()
    this.#inputs.length = 0
    await this.#hooks.decided(round, answer, precommits)
  }

  /** What the engine needs done before it goes on. */
  async #effect(kind: ProtocolEffectKind, input: unknown): Promise<unknown> {
    if (kind === 'persist') {
      this.#core = await this.#options.journal.persistCore(this.#options.key, this.#core, input) as EngineCore
      return { revision: this.#core['revision'], ok: true }
    }
    if (kind === 'authenticate') {
      const { body, authentication } = input as { readonly body: EngineBody; readonly authentication: Readonly<Record<string, unknown>> }
      return this.#hooks.holds(this.#hooks.read(this.#messageOf(body), authentication)) ? { sender: body.sender } : { kind: 'invalid', reason: 'signature' }
    }
    if (kind === 'validate') {
      const verdict = await this.#hooks.judge((input as { readonly value: { readonly id: string } }).value.id)
      return verdict === 'wait' ? { kind: 'missing', requirements: ['answer'] } : { kind: verdict }
    }
    // Questions never carry over from one engine to the next, so none hands over a checkpoint
    return { kind: 'unsupported', reason: 'checkpoint' }
  }
}

const tally = (m: Pick<AgreementMessage, 'round' | 'kind' | 'answer'>): string => `${m.round}/${m.kind}/${m.answer}`
const backing = (p: AgreementMessage): string => tally({ kind: 'prevote', round: p.backed!, answer: p.answer })

/** The weight that decides: more than two thirds. */
export const agreementQuorum = (weights: readonly number[]): number => Number(BigInt(weights.reduce((sum, w) => sum + w, 0)) * 2n / 3n) + 1
export const sameWord = (a: AgreementMessage, b: AgreementMessage): boolean => agreementPlace(a) === agreementPlace(b) && a.answer === b.answer && a.backed === b.backed
