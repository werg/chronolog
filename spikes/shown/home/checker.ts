// What a page's host and a Space's follower both do: follow Home, check who shows a role, end what no longer holds (PROOFS_BY_DESIGN §4.4, §5, §6.3).
import { createPublicKey, verify } from 'node:crypto'
import { pathLimits, Tree, type Path, type WitnessLimits } from '@chronolog/state-tree'
import type { ShownRuntime } from '../web/shown.ts'
import { kidOf, pointHolds, type AgainAnswer, type AudienceProof, type HomeEvent, type HomeEvidence, type SeatPoint } from './home.ts'
import { NO_END, opened, showsRight } from './seat.ts'
import { maskOf, minute, NOT_ASKED, numbersOf, seatStatement, type AudienceRow } from './tree.ts'
import { scopeOf, useOf } from './use.ts'

export interface CheckedAudienceRow extends AudienceRow {
  readonly about: string
  readonly lost: number
}

export interface CheckerPass {
  readonly account: string | null
  readonly channel: string
  readonly seat: number | null
  readonly device: string | null
  evidence?: HomeEvidence
  until: number
  place: number
  about?: string
  owed?: number | undefined
}

export interface NamedClaim {
  readonly device: string
  readonly evidence: HomeEvidence | null
  readonly signature: string
  readonly account: string | null
  readonly channel: string
  readonly until: number
}

export interface HiddenProof {
  readonly place: number
  readonly mark: string
  readonly at: number
  readonly proof: Uint8Array
}

export interface ProofTerms {
  readonly cohorts: bigint
  readonly at: number
  readonly before: number
  readonly scope: Uint8Array
  readonly stays: boolean
}

export interface CheckerOptions {
  readonly url: string
  readonly log: string
  readonly signer: string
  readonly audience: string
  readonly asker: string
  readonly shown: ShownRuntime
  readonly maxAgeMs?: number
  readonly passMs?: number
  readonly unnamedPassMs?: number
  readonly doubtMs?: number
  readonly early?: boolean
  readonly ended?: (pass: CheckerPass, why: string) => void
  readonly passed?: (pass: CheckerPass) => void
}

const bytes = (h: string): Uint8Array => new Uint8Array(Buffer.from(h, 'hex'))
const ROW_PATHS: readonly Path[] = [
  ['audience', 'x', 'lost'],
  ['audience', 'x', 'target'],
  ...Array.from({ length: 8 }, (_, i): Path => ['audience', 'x', 'caps', i]),
  ...Array.from({ length: 64 }, (_, i): Path[] => [['audience', 'x', 'cohorts', `${i}`], ['audience', 'x', 'bits', `${i}`]]).flat(),
]
const ROW_LIMITS: WitnessLimits = ROW_PATHS.reduce(
  (acc, path) => {
    const one = pathLimits(path)
    return { maxBytes: acc.maxBytes + one.maxBytes, maxNodes: acc.maxNodes + one.maxNodes }
  },
  { maxBytes: 0, maxNodes: 0 },
)

/** The minute until which a right has to hold for a pass that ends at `until` (ms). */
export const lastMinute = (until: number): number => Math.ceil(until / 60_000)

/**
 * When an unnamed pass ends that is asked for now: on set times of UTC, `length` apart, the same for everybody. An end of one's own choosing would tell who it is.
 * The next one, or the one after if that is nearer than a twelfth of `length`.
 */
export const unnamedEnd = (length: number, now = Date.now()): number => Math.ceil((now + length / 12) / length) * length
/** So long may an unnamed proof be on its way when one set time follows another. */
const ON_ITS_WAY = 600_000
/** A vote's proof names a minute this far ahead at most: it has to be made and sent before then. */
export const AHEAD = 10
function refuse(code: string): never { throw Object.assign(new Error(code), { code }) }

export class Checker {
  readonly url: string
  readonly log: string
  readonly signer: string
  readonly audience: string
  readonly asker: string
  readonly shown: ShownRuntime
  readonly maxAgeMs: number
  readonly passMs: number
  readonly unnamedPassMs: number
  readonly doubtMs: number
  readonly early: boolean
  readonly ended: (pass: CheckerPass, why: string) => void
  readonly passed: (pass: CheckerPass) => void
  readonly points = new Map<number, SeatPoint>()
  readonly passes = new Map<string, CheckerPass>()
  readonly marks = new Map<string, string>()
  readonly done = new Set<string>()
  row: CheckedAudienceRow | null = null
  contradiction: readonly [SeatPoint, SeatPoint] | null = null
  seen = 0
  asked = 0
  checkMs = 0
  abort: AbortController | undefined
  failed: unknown

  /**
   * `unnamedPassMs`: how far apart the set times are at which unnamed passes end. Nothing else ends one because of a person: a removal neither.
   * `early`: whether a right counts before it is closed.
   * `maxAgeMs`: how old the newest point may be. `doubtMs`: how long a pass lives on when Home was asked again and does not answer.
   */
  constructor({
    url, log, signer, audience, asker, shown,
    maxAgeMs = 3_600_000, passMs = 3_600_000, unnamedPassMs = 86_400_000, doubtMs = 5000, early = false,
    ended = () => {}, passed = () => {},
  }: CheckerOptions) {
    this.url = url
    this.log = log
    this.signer = signer
    this.audience = audience
    this.asker = asker
    this.shown = shown
    this.maxAgeMs = maxAgeMs
    this.passMs = passMs
    this.unnamedPassMs = unnamedPassMs
    this.doubtMs = doubtMs
    this.early = early
    this.ended = ended
    this.passed = passed
  }

  async follow(): Promise<void> {
    this.abort = new AbortController()
    const response = await fetch(`${this.url}/follow`, { signal: this.abort.signal })
    const body = response.body
    if (!body) throw new Error('FOLLOW_NO_BODY')
    const first = Promise.withResolvers<void>()
    void (async () => {
      let rest = ''
      const reader = body.pipeThrough(new TextDecoderStream()).getReader()
      for (;;) {
        const { done, value: chunk } = await reader.read()
        if (done) break
        const lines = (rest + chunk).split('\n')
        rest = lines.pop() ?? ''
        for (const line of lines) {
          await this.take(JSON.parse(line) as HomeEvent)
          first.resolve()
        }
      }
    })().catch((e: unknown) => {
      if (!(e instanceof Error && e.name === 'AbortError')) {
        this.failed = e
        first.reject(e)
      }
    })
    await first.promise
  }

  stop(): void { this.abort?.abort() }

  /** One message from Home. It says how things stand, so one that comes late or twice changes nothing. */
  async take({ point, audiences }: HomeEvent): Promise<void> {
    if (point.log !== this.log || !pointHolds(point, this.signer)) refuse('POINT_NOT_SIGNED')
    const place = point.authority.place
    const known = this.points.get(place)
    if (known && (known.authority.root !== point.authority.root || known.seats.root !== point.seats.root)) {
      // what was only early may change until it is closed; two closed ones may not
      if (!known.early && !point.early) this.contradiction ??= [known, point]
      else for (const [id, p] of [...this.passes]) if (p.place === place) this.#end(id, 'the early point did not stand')
    }
    // from before the audience was declared: nothing in it for this checker
    const audienceProof = audiences[this.audience]
    if (audienceProof === undefined && this.row !== null && place < this.row.lost) return
    const row = this.#audience(bytes(point.authority.root), audienceProof)
    if (this.contradiction) {
      // nothing more is taken from this signer, except that somebody lost the right
      if (this.row !== null && row.lost > this.row.lost) {
        this.row = { ...this.row, lost: row.lost }
        await this.#somebodyLost()
      }
      return
    }
    const newest = Math.max(0, ...this.points.keys())
    if (place < newest) {
      if (this.row !== null && place >= this.row.lost && !(known && !known.early)) this.points.set(place, point)
      return
    }
    this.points.set(place, known && !known.early ? known : point)
    this.row = row
    this.seen = Date.now()
    // the same name for another right: whoever showed the old one has not shown this one
    for (const [id, p] of [...this.passes]) if (p.about !== row.about) this.#end(id, 'the question is another one')
    await this.#somebodyLost()
  }

  #audience(root: Uint8Array, proofArg: AudienceProof | undefined): CheckedAudienceRow {
    const { keys, proof } = proofArg ?? refuse('AUDIENCE_UNKNOWN')
    const tree = Tree.open(root, bytes(proof), ROW_LIMITS)
    const value = (...path: (string | number)[]): unknown => {
      const v = tree.get(['audience', this.audience, ...path])
      return v.found === 'value' ? v.value : refuse('AUDIENCE_CLOSED')
    }
    try {
      // the tree does not say which keys a map has, but how many: with each of the named ones there, none twice, none can have been left out
      const all = (part: 'cohorts' | 'bits'): Record<string, number> => {
        const entry = tree.get(['audience', this.audience, part])
        const named = [...new Set(keys[part])]
        if (entry.found !== 'map' || named.length !== entry.count) refuse('AUDIENCE_CLOSED')
        return Object.fromEntries(named.map(key => [key, value(part, key) as number]))
      }
      const caps = tree.get(['audience', this.audience, 'caps'])
      if (caps.found !== 'list') refuse('AUDIENCE_CLOSED')
      const about = JSON.stringify([value('target'), ...Array.from({ length: caps.count }, (_, i) => value('caps', i))])
      return { about, lost: value('lost') as number, cohorts: all('cohorts'), bits: all('bits') }
    } finally {
      tree.release()
    }
  }

  #end(id: string, why: string): void {
    const pass = this.passes.get(id)
    if (pass) {
      this.passes.delete(id)
      this.ended(pass, why)
    }
  }

  async #somebodyLost(): Promise<void> {
    if (!this.row) return
    const { lost } = this.row
    // a root from before proves nothing any more; gone before anything is waited for
    for (const place of this.points.keys()) if (place < lost) this.points.delete(place)
    for (const p of this.passes.values()) {
      // nobody can say whose an unnamed one is: it lasts to its set time
      if (p.seat !== null && lost >= p.place) p.owed ??= Date.now()
    }
    await this.#askAgain()
  }

  /** The passes that wait to be shown again. */
  owed(): [string, CheckerPass][] { return [...this.passes].filter(([, p]) => p.owed !== undefined) }

  /**
   * Two slots for a pass that waits, from anybody: Home's host, the person's own device, or another visitor from Home. They speak for themselves.
   * They keep a pass and never make one.
   */
  again(id: string, evidence: HomeEvidence | null): boolean {
    const p = this.passes.get(id)
    if (p?.owed === undefined || p.device === null || this.contradiction || !this.row || !evidence) return false
    const { until } = this.#shows(evidence, p.device)
    if (evidence.seat !== p.seat || evidence.point.authority.place < this.row.lost) return false
    Object.assign(p, { evidence, place: evidence.point.authority.place, until: Math.min(p.until, until), owed: undefined })
    return true
  }

  /** Named passes from before the last loss: Home gets the slots it once let out, and shows them anew or says they are gone. */
  async #askAgain(): Promise<void> {
    const owed = this.owed()
    if (owed.length === 0) return
    this.asked++
    let answers: readonly AgainAnswer[]
    try {
      const response = await fetch(`${this.url}/again`, {
        method: 'POST',
        body: JSON.stringify(owed.map(([, p]) => ({ device: p.device, audience: this.audience, evidence: p.evidence }))),
      })
      if (!response.ok) return
      answers = (await response.json()) as readonly AgainAnswer[]
    } catch { return } // `tick` asks again, and ends them after `doubtMs`
    owed.forEach(([id], i) => {
      const a = answers[i]
      if (a?.gone || a?.refused) { this.#end(id, 'lost the right'); return }
      // slots that do not hold end nothing: the answer may be from before; time ends it
      if (a?.evidence) try { this.again(id, a.evidence) } catch { /* waits on */ }
    })
  }

  async tick(now = Date.now()): Promise<void> {
    for (const [id, p] of [...this.passes]) {
      if (p.until <= now) this.#end(id, 'its time is over')
      else if (p.owed !== undefined && now - p.owed >= this.doubtMs) this.#end(id, 'no answer from Home')
    }
    if (now - this.seen > this.maxAgeMs) for (const id of [...this.passes.keys()]) this.#end(id, 'no newer point')
    await this.#askAgain()
  }

  #fresh(): void {
    if (this.contradiction) refuse('HOME_CONTRADICTS_ITSELF')
    if (Date.now() - this.seen > this.maxAgeMs) refuse('POINT_TOO_OLD')
  }

  #point(place: number): SeatPoint {
    const point = this.points.get(place) ?? refuse('POINT_NOT_KNOWN')
    if (point.early && !this.early) refuse('NOT_CLOSED_YET')
    return point
  }

  /** Whether two opened slots give this device the right, and until when (ms). */
  #shows(evidence: HomeEvidence, device: string): { readonly until: number } {
    const { point } = evidence
    if (point.log !== this.log || !pointHolds(point, this.signer) || !this.row) refuse('POINT_NOT_SIGNED')
    const now = minute(Date.now())
    const right = showsRight(
      { root: bytes(point.seats.root), depth: point.seats.depth },
      opened(evidence),
      kidOf(device),
      numbersOf(this.row, now),
      now,
    ) ?? refuse('NO_RIGHT')
    return { until: right.until === NO_END ? Infinity : right.until * 60_000 }
  }

  #use({ action, account, channel, until }: { action: string | null; account: string | null; channel: string | null; until: number | null }): Uint8Array {
    return useOf({ asker: this.asker, question: this.audience, action, account, channel, until })
  }

  #keep(pass: CheckerPass): { readonly until: number } {
    if (this.row) pass.about = this.row.about
    this.passes.set(`${pass.account}/${pass.channel}`, pass)
    this.passed(pass)
    return { until: pass.until }
  }

  /** By name: the device's own signature over what this is for, and two slots of its seat. */
  named({ device, evidence, signature, account, channel, until }: NamedClaim): { readonly until: number } {
    this.#fresh()
    if (!evidence) refuse('NO_RIGHT')
    const point = this.#point(evidence.point.authority.place)
    if (point.seats.root !== evidence.point.seats.root) refuse('POINT_NOT_KNOWN')
    if (until > Date.now() + this.passMs) refuse('TOO_LONG')
    if (!verify(null, this.#use({ action: null, account, channel, until }), createPublicKey({ key: Buffer.from(device, 'hex'), format: 'der', type: 'spki' }), Buffer.from(signature, 'hex'))) {
      refuse('NOT_THIS_DEVICE')
    }
    const right = this.#shows(evidence, device)
    return this.#keep({ account, channel, seat: evidence.seat, device, evidence, until: Math.min(until, right.until), place: point.authority.place })
  }

  /** `at`: the right has to hold until then. A minute fixed beforehand, or a proof made in one minute would be refused in the next. */
  #hidden({ place, mark, proof }: HiddenProof, use: Uint8Array, { scope, before, at, stays = false }: { scope: Uint8Array; before: number; at: number; stays?: boolean }): void {
    const { seats, authority } = this.#point(place)
    if (!this.row || authority.place < this.row.lost) refuse('POINT_TOO_OLD')
    const statement = seatStatement({ depth: seats.depth, root: bytes(seats.root), mark: bytes(mark), scope, cohorts: maskOf(this.row, at), at, before, use, stays })
    const t = performance.now()
    if (!this.shown.check(statement, proof)) refuse('PROOF_REFUSED')
    this.checkMs = performance.now() - t
  }

  scope(): Uint8Array { return scopeOf({ log: this.log, asker: this.asker, question: this.audience }) }

  /** What a prover has to know: the checker's own words, never the prover's. */
  terms(at: number, { scope = this.scope(), before = NOT_ASKED, stays = false }: { scope?: Uint8Array; before?: number; stays?: boolean } = {}): ProofTerms {
    if (!this.row) refuse('AUDIENCE_UNKNOWN')
    return { cohorts: maskOf(this.row, at), at, before, scope, stays }
  }

  unnamed(shown: HiddenProof, { account, channel, until }: { account: string | null; channel: string; until: number }): { readonly until: number } {
    this.#fresh()
    const now = Date.now()
    if (until <= now || (until !== unnamedEnd(this.unnamedPassMs, now) && until !== unnamedEnd(this.unnamedPassMs, now - ON_ITS_WAY))) {
      refuse('NOT_A_SET_TIME')
    }
    // the right lasts as long as the pass. Whoever's right ends sooner gets none: a shorter one would show when that is
    this.#hidden(shown, this.#use({ action: null, account, channel, until }), { scope: this.scope(), before: NOT_ASKED, at: lastMinute(until) })
    return this.#keep({ account, channel, seat: null, device: null, until, place: shown.place })
  }

  /** One vote each. `question`: { id, sinceMs }: only secrets from before it began, and points from then on. */
  vote(shown: HiddenProof, { id, sinceMs, choice }: { id: string; sinceMs: number; choice: string }): void {
    this.#fresh()
    if (shown.place < sinceMs) refuse('POINT_TOO_OLD')
    const now = minute(Date.now())
    if (!(shown.at >= now && shown.at <= now + AHEAD)) refuse('NOT_NOW')
    const question = `${this.audience}/${id}`
    const use = useOf({ asker: this.asker, question, action: choice, account: null, channel: null, until: null })
    this.#hidden(shown, use, { scope: scopeOf({ log: this.log, asker: this.asker, question }), before: minute(sinceMs), at: shown.at })
    const key = `${question}/${shown.mark}`
    if (this.marks.has(key)) refuse('VOTED_ALREADY')
    this.marks.set(key, choice)
  }

  /** What a named thing is asked under. Name and end are in it, so another end is another thing. */
  onceQuestion({ name, ends }: { name: string; ends: number }): string { return `${this.audience}/once/${ends}/${name}` }

  /**
   * A named thing that a person wants to do once, such as paying a bill, without saying who they are. The mark comes from the secret that stays, so it is
   * the same after a device was removed. It guards people against their own mistake and nobody else may rely on it: who names another secret that stays
   * gets another mark. So these marks are no votes, and have a map of their own that only a good proof writes to.
   */
  once(shown: HiddenProof, { name, ends }: { name: string; ends: number }): void {
    this.#fresh()
    const now = minute(Date.now())
    if (ends <= Date.now()) refuse('ENDED')
    if (!(shown.at >= now && shown.at <= now + AHEAD)) refuse('NOT_NOW')
    const question = this.onceQuestion({ name, ends })
    const use = useOf({ asker: this.asker, question, action: null, account: null, channel: null, until: ends })
    this.#hidden(shown, use, { scope: scopeOf({ log: this.log, asker: this.asker, question }), before: NOT_ASKED, at: shown.at, stays: true })
    if (this.done.has(shown.mark)) refuse('DONE_ALREADY')
    this.done.add(shown.mark)
  }
}
