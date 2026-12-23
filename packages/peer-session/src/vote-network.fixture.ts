import { principalIdSync, bytesToHex, hexToBytes, NO_STEP, type StepName } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { byStep, decodeEntry, encodeEntry, entryId, entryRoot, HISTORY_START, overClosing, readVote, sealEntries, sealHolds, voteParts, type AgreementStep, type EntryHead, type EntryPart, type TopicPlace, type VoteQuestion } from '@chronolog/kernel'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { MemoryBytesStore } from '@chronolog/records'
import { Clock } from './committee-network.fixture.js'
import type { SignerSegment } from './log-anchors.js'
import { judgeForPlace, proposeForPlace, type PlaceAsked, type PlaceMissing, type PlaceVote } from './place-agreements.js'
import { firstToPropose, questionKey, type lostJournal, VoteAgreements, type AgreedAnswer, type AgreeingVote, type SegmentShown, type VoteAgreementsHost } from './vote-agreements.js'

export const DOMAIN = 'pay', START = 1_766_400_000_000
const LOG_ID = new Uint8Array(32).fill(0xaa)
export const filled = (n: number) => new Uint8Array(32).fill(n)
export const place = (topic: string, from = START, under = NO_STEP): VoteQuestion & { topic: string } => ({ under, topic, after: HISTORY_START, from })
/** Where everything under `under` goes on. */
export const goesOn = (under: StepName): VoteQuestion => ({ under, topic: null, after: hexToBytes(under.hash), from: 0 })

export interface Voter {
  readonly index: number
  readonly seed: Uint8Array
  readonly key: Uint8Array
  readonly id: Uint8Array
  store: MemoryBytesStore
  /** Every vote it holds, by id, with its bytes. */
  readonly log: Map<string, AgreeingVote & { readonly bytes: Uint8Array }>
  readonly agreed: Map<string, AgreedAnswer>
  readonly lies: { readonly by: number; readonly votes: readonly [Uint8Array, Uint8Array] }[]
  driver: VoteAgreements | null
  journal: ProtocolStepJournal | null
  /** Its last own vote. */
  last: Uint8Array | null
  said: number
  /** A crash in the next vote: before it is stored, or stored and not sent. */
  crash: 'before' | 'after' | null
  /** Entries it doesn't hold, and those of which it can't say whether they may come next, by their first byte. */
  readonly lacks: Set<number>
  readonly cannotJudge: Set<number>
  readonly asked: { readonly of: number; readonly missing: PlaceMissing }[]
  /** The number of its own entry after its journal was lost, and the topics whose places come after that. */
  number: string | null
  readonly afterLoss: Set<string>
  /** How often it asked for the engine. */
  engines: number
}

/** Voters over a network that loses whatever `cut` says. Votes are real entries, signed and checked. */
export class VoteNetwork {
  readonly clock = new Clock()
  readonly voters: Voter[]
  readonly frames: { readonly from: number; readonly to: number; readonly bytes: Uint8Array }[] = []
  /** Every vote anybody ever signed. */
  readonly signed: { readonly by: number; readonly bytes: Uint8Array; readonly places: readonly TopicPlace[]; readonly agreements: readonly AgreementStep[] }[] = []
  cut: (from: number, to: number) => boolean = () => false
  handsOn = true
  /** Those who don't say what they have of others. */
  readonly silent = new Set<number>()
  /** Calls to a voter's application that fail, by name and voter: how many still. */
  readonly failing = new Map<string, number>()
  /** Segments that follow the first one asked about. */
  readonly #shown: { readonly voters: SignerSegment<string>; readonly shown: SegmentShown }[] = []
  /** Entries whose authors may not write there. */
  readonly strangers = new Set<number>()
  /** Voters who don't run, and say "none" in every try they hear of, and at once. */
  readonly naysayers = new Set<number>()
  readonly #denied = new Set<string>()
  /** Dates of entries, by their first byte, and those that change who may write, by two keys. */
  readonly dated = new Map<number, number>()
  readonly changes = new Set<number>()
  /** How far a voter's clock is ahead. */
  readonly ahead = new Map<number, number>()
  /** The one closing everybody finds right, for the domain's own history. */
  closing: { readonly answer: Uint8Array; readonly throughMs: number } | null = null
  readonly #votes = new WeakMap<Uint8Array, ReturnType<VoteNetwork['read']>>()
  /** How long each message to or from a voter takes, in ms. */
  readonly slow = new Map<number, number>()
  readonly #asked = new Map<string, { readonly question: VoteQuestion; readonly voters: SignerSegment<string>; readonly turn: number }>()
  constructor(readonly engine: () => Promise<ProtocolEngineFactory>, count: number) {
    this.voters = Array.from({ length: count }, (_, index) => {
      const seed = new Uint8Array(32).fill(index + 1)
      new DataView(seed.buffer).setUint32(0, index)
      const key = mldsa65PublicKeyFromSeedSync(seed)
      return { index, seed, key, id: principalIdSync(key), store: new MemoryBytesStore(), log: new Map(), agreed: new Map(), lies: [], driver: null, journal: null, last: null, said: 0, crash: null, lacks: new Set(), cannotJudge: new Set(), asked: [], number: null, afterLoss: new Set(), engines: 0 }
    })
  }
  /** These voters from `START` on, of whom fewer than a third may lie. */
  of(...indexes: number[]): SignerSegment<string> { return this.since(START, ...indexes) }
  since(from: number, ...indexes: number[]): SignerSegment<string> { return { from, signers: indexes.map(i => bytesToHex(this.voters[i]!.id)).sort(), liars: Math.floor((indexes.length - 1) / 3) } }
  /** The one of `voters` that proposes first. */
  first(question: VoteQuestion, voters: SignerSegment<string>, turn = 0): number {
    const id = voters.signers[firstToPropose(DOMAIN, question, voters, turn)]
    return this.voters.find(v => bytesToHex(v.id) === id)!.index
  }
  /** A question in which `index` proposes first. */
  placeWhere(index: number, voters: SignerSegment<string>, topic = 'account/ada'): VoteQuestion & { topic: string } {
    for (let n = 0; ; n++) { const question = place(`${topic}/${n}`); if (this.first(question, voters) === index) return question }
  }

  /** A vote signed by `voter`, wherever it goes. */
  sign(voter: Voter, vote: Parameters<typeof voteParts>[0]): Uint8Array {
    const head: EntryHead = { log: LOG_ID, domain: `votes/${DOMAIN}`, by: voter.id, at: this.clock.time }
    const parts: EntryPart[] = [['request', `v-${voter.said++}`], ['after', voter.last], ...voteParts(vote)]
    const seed = new Uint8Array(32).fill(voter.said & 255), id = entryId(head, entryRoot(seed, parts))
    voter.last = id
    const bytes = encodeEntry({ head, seed, parts, seal: sealEntries([id], voter.seed)[0]! })
    this.signed.push({ by: voter.index, bytes, places: vote.places ?? [], agreements: vote.agreements ?? [] })
    return bytes
  }
  /** Everybody gets the same bytes, and reads them alike. */
  read(bytes: Uint8Array): (AgreeingVote & { readonly bytes: Uint8Array }) | null {
    let vote = this.#votes.get(bytes)
    if (vote === undefined) this.#votes.set(bytes, vote = this.#checked(bytes))
    return vote
  }
  #checked(bytes: Uint8Array): (AgreeingVote & { readonly bytes: Uint8Array }) | null {
    const entry = decodeEntry(bytes), id = entryId(entry.head, entryRoot(entry.seed, entry.parts)), voter = this.voters.find(v => bytesToHex(v.id) === bytesToHex(entry.head.by))
    const vote = readVote(entry.head, entry.parts)
    if (voter === undefined || vote === null || !sealHolds(entry.seal, { id, copy: id }, voter.key)) return null
    return { id, by: voter.id, agreements: vote.agreements, places: vote.places, bytes }
  }
  /** `to` gets a vote and stores it, unless it has it. */
  give(to: Voter, bytes: Uint8Array): void {
    const vote = this.read(bytes)
    if (vote === null || to.log.has(bytesToHex(vote.id))) return
    to.log.set(bytesToHex(vote.id), vote)
    if (vote.by === to.id) to.last = vote.id
    to.driver?.receive(vote)
    if (vote.places.length > 0) to.driver?.poke()
    if (this.naysayers.has(to.index)) for (const { under, topic, after, from, try: round } of vote.agreements) {
      const question = { under, topic, after, from }, key = `${to.index}/${round}/${questionKey(DOMAIN, question)}`
      if (this.#denied.has(key)) continue
      this.#denied.add(key)
      this.say(to, { agreements: (['prevote', 'precommit'] as const).map(step => ({ ...question, try: round, step, answer: null })) })
    }
  }
  send(from: Voter, bytes: Uint8Array, to: readonly Voter[] = this.voters): void {
    for (const other of to) if (other !== from) {
      const frame = { from: from.index, to: other.index, bytes }, ms = Math.max(this.slow.get(from.index) ?? 0, this.slow.get(other.index) ?? 0)
      if (ms === 0) this.frames.push(frame)
      else this.clock.after(ms, () => { this.frames.push(frame) })
    }
  }
  /** Sign a vote and give it to everybody, or to `to` alone. A liar's go this way. */
  say(voter: Voter, vote: Parameters<typeof voteParts>[0], to: readonly Voter[] = this.voters): Uint8Array {
    const bytes = this.sign(voter, vote)
    this.give(voter, bytes)
    this.send(voter, bytes, to)
    return bytes
  }

  #first(voter: Voter, question: VoteQuestion): PlaceVote[] {
    return [...voter.log.values()].flatMap(v => v.places.filter(p => questionKey(DOMAIN, p) === questionKey(DOMAIN, question)).map(p => ({ id: bytesToHex(v.id), by: bytesToHex(v.by), entry: bytesToHex(p.entry) })))
  }
  /** Entries are dated by their first byte, or by `dated`. */
  #asking(voter: Voter, question: VoteQuestion): PlaceAsked {
    const topic = question.topic!, first = (id: string) => Number.parseInt(id.slice(0, 2), 16)
    return {
      policy: { quorum: 'majority', equivocators: null }, segment: this.#asked.get(questionKey(DOMAIN, question))!.voters, topic, last: null,
      entryOf: id => voter.lacks.has(first(id)) ? undefined : { id, atMs: this.dated.get(first(id)) ?? first(id), writes: [topic], ...this.changes.has(first(id)) ? { changes: { [topic]: 2 as const } } : {} },
      mayComeNext: e => voter.cannotJudge.has(first(e.id)) ? null : this.strangers.has(first(e.id)) ? false : { waitMs: 0 },
      clock: { nowMs: this.clock.time + (this.ahead.get(voter.index) ?? 0), aheadMs: 5_000 },
    }
  }
  host(voter: Voter): VoteAgreementsHost {
    const fails = (call: string) => {
      const left = this.failing.get(`${call}/${voter.index}`) ?? 0
      if (left > 0) { this.failing.set(`${call}/${voter.index}`, left - 1); throw new Error('OFFLINE') }
    }
    return {
      votes: () => voter.log.values(),
      propose: q => {
        fails('propose')
        return q.topic === null ? this.closing && { ...this.closing, votes: byStep(q) ? [] : [voter.log.values().next().value!.id] } : proposeForPlace(this.#asking(voter, q), this.#first(voter, q))
      },
      judge: (q, proposal, by) => {
        fails('judge')
        if (q.topic === null) return this.closing !== null && proposal.throughMs === this.closing.throughMs && bytesToHex(proposal.answer) === bytesToHex(this.closing.answer) ? 'valid' : 'invalid'
        const judged = judgeForPlace(this.#asking(voter, q), proposal, id => voter.log.has(id) ? this.#first(voter, q).find(v => v.id === id) ?? null : undefined)
        if (judged.verdict === 'wait') voter.asked.push({ of: this.voters.findIndex(v => bytesToHex(v.id) === bytesToHex(by)), missing: judged.missing })
        return judged.verdict
      },
      vote: said => {
        if (voter.crash === 'before') return new Promise(() => undefined)
        const bytes = this.sign(voter, said), vote = this.read(bytes)!
        voter.log.set(bytesToHex(vote.id), vote)
        if (voter.crash === 'after') return new Promise(() => undefined)
        this.send(voter, bytes)
        return Promise.resolve([vote])
      },
      after: (number, q) => { voter.number = number; return q.topic !== null && voter.afterLoss.has(q.topic) },
      handOn: votes => { fails('handOn'); if (this.handsOn) for (const id of votes) this.send(voter, voter.log.get(bytesToHex(id))!.bytes) },
      askOwn: heard => {
        // Whoever runs or has said something answers, and is asked again until it does
        const wait = new Set(this.voters.filter(v => v !== voter))
        const ask = (ms: number) => {
          for (const other of [...wait]) {
            if (this.silent.has(other.index) || this.cut(voter.index, other.index) || this.cut(other.index, voter.index) || (other.journal === null && other.said === 0)) continue
            wait.delete(other)
            for (const vote of [...other.log.values()]) if (bytesToHex(vote.by) === bytesToHex(voter.id)) this.give(voter, vote.bytes)
            heard(other.id)
          }
          if (wait.size > 0) this.clock.after(ms, () => { ask(Math.min(2 * ms, 60 * 60_000)) })
        }
        ask(1_000)
      },
      agreed: (q, answer) => { fails('agreed'); voter.agreed.set(questionKey(DOMAIN, q), answer) },
      lied: (_, by, votes) => { fails('lied'); voter.lies.push({ by: this.voters.findIndex(v => bytesToHex(v.id) === bytesToHex(by)), votes }) },
    }
  }

  /** With `create` it has no journal yet. It takes part from the first question on. */
  async start(index: number, options: { readonly create?: true | ReturnType<typeof lostJournal> } = { create: true }): Promise<void> {
    const voter = this.voters[index]!, identity = { store: voter.store, logId: bytesToHex(LOG_ID), signer: bytesToHex(voter.key) }
    voter.crash = null
    // What a crash kept from going out goes out now, as it was
    for (const vote of voter.log.values()) if (vote.by === voter.id) this.send(voter, vote.bytes)
    voter.journal = await ProtocolStepJournal.open({ ...identity, owner: 'test', expectedFence: await ProtocolStepJournal.fenceOf(identity) ?? 0, ...options })
    voter.driver = null
    for (const { question, voters, turn } of this.#asked.values()) this.drive(voter, voters).open(question, voters, turn)
  }
  /** The driver of a voter that runs; `voters` is the segment it starts from. */
  drive(voter: Voter, voters: SignerSegment<string>): VoteAgreements {
    if (voter.driver !== null) return voter.driver
    voter.driver = new VoteAgreements({
      domain: DOMAIN, self: voter.id, voters, under: NO_STEP, journal: voter.journal!, clock: this.clock, host: this.host(voter),
      engine: () => { voter.engines++; return this.engine() },
    })
    for (const s of this.#shown) voter.driver.follow(s.voters, s.shown)
    return voter.driver
  }
  /** The closing by which `voters` end, up to where the next ones begin. Enough of them agree on it. */
  close(voters: SignerSegment<string>, until: number, question: VoteQuestion = { under: NO_STEP, topic: null, after: HISTORY_START, from: voters.from }): SegmentShown {
    const closing = { throughMs: until - 1, count: 0, root: HISTORY_START }
    const agreements: AgreementStep[] = [{ ...question, try: 0, step: 'precommit', answer: overClosing(closing.throughMs, closing.count, closing.root) }]
    const votes = this.voters.filter(v => voters.signers.includes(bytesToHex(v.id))).map(v => this.read(this.sign(v, { agreements }))!)
    return { voters, question, closing, votes }
  }
  /** Everybody learns that `voters` go on from where `before` end. */
  follow(before: SignerSegment<string>, voters: SignerSegment<string>): void {
    const next = { voters, shown: this.close(before, voters.from) }
    this.#shown.push(next)
    for (const v of this.voters) v.driver?.follow(next.voters, next.shown)
  }
  ask(question: VoteQuestion, voters: SignerSegment<string>, turn = 0): void {
    this.#asked.set(questionKey(DOMAIN, question), { question, voters, turn })
    for (const v of this.voters) if (v.journal !== null) this.drive(v, voters).open(question, voters, turn)
  }
  answer(index: number, question: VoteQuestion): string | null {
    const agreed = this.voters[index]!.agreed.get(questionKey(DOMAIN, question))
    return agreed === undefined ? null : bytesToHex(agreed.answer)
  }
  async quiet(): Promise<void> {
    for (;;) {
      for (const v of this.voters) if (v.crash === null) await v.driver?.settled()
      const frames = this.frames.splice(0)
      if (frames.length === 0) return
      for (const f of frames) if (!this.cut(f.from, f.to)) this.give(this.voters[f.to]!, f.bytes)
    }
  }
  /** The logs of all that can reach each other come to hold the same votes. */
  exchange(): void {
    for (const a of this.voters) for (const b of this.voters) if (a !== b && !this.cut(a.index, b.index)) for (const vote of [...a.log.values()]) this.give(b, vote.bytes)
  }
  async run(ms: number, done: () => boolean = () => false): Promise<void> {
    const until = this.clock.time + ms
    for (;;) {
      await this.quiet()
      if (done() || !this.clock.next(until)) break
    }
  }
  /** Two answers by one voter in one step, over everything it ever signed. */
  saidTwice(index: number): string[] {
    const seen = new Map<string, string>(), twice: string[] = []
    for (const { by, agreements } of this.signed) if (by === index) for (const a of agreements) {
      const at = `${questionKey(DOMAIN, a)}/${a.try}/${a.step}`, answer = a.answer === null ? '' : bytesToHex(a.answer)
      if ((seen.get(at) ?? answer) !== answer) twice.push(at)
      seen.set(at, answer)
    }
    return twice
  }
  stop(): void { for (const v of this.voters) v.driver?.close() }
}
