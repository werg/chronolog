import type { JsonValue } from '@chronolog/protocol'

export interface TopicAnswer { readonly value?: JsonValue; readonly error?: string }
export interface TopicQuery { readonly topic: string; readonly query: JsonValue }

/** The fuel a run may go on with after a question without an answer, beside as much as it had used until then. */
const AHEAD_FUEL = 200_000_000
/** Questions a run may never ask that were asked for it: this many, and as many as it did ask. */
const AHEAD_UNASKED = 32
/** How long one round goes on getting answers the run may not need (a slow connection, a costly query). */
const AHEAD_MS = 1000
/** Rounds in a row that brought the run nothing, and how often a run that had them tries again. */
const AHEAD_MISSES = 3, AHEAD_RETRY = 16

/**
 * The questions a run will ask the log next. A one-shot run cannot wait where it is, so it starts
 * again with each answer; asked one by one, many questions repeat the run as many times. So a run
 * that meets a question without an answer goes on for a while with a likely one, only to collect
 * what it asks after it: a script that asks for one row after the other, a `grep -r` over many
 * files. That attempt ends there, whatever became of it, and nothing it did is kept: no write, no
 * fuel, no failure, no program loaded for it. The next one starts with all the answers and asks for
 * what it needs, so this is the host's own economy: outputs, reads and fuel are those of a run that
 * had every answer from the start.
 *
 * What is asked ahead goes the way of the run's own questions, with their rights, and only the run
 * itself ever shows an answer to its program. The number grows with what the run turned out to need.
 */
export class QueriesAhead {
  readonly answers = new Map<string, TopicAnswer>()
  readonly #lastOf = new Map<string, TopicAnswer>()
  readonly #unasked = new Set<string>()
  /** Questions the run did ask. */
  #asked = 0
  /** Of those collected ahead, how many it asked since the last round. */
  #used = 0
  #misses = 0
  #rounds = 0

  /** Begin an attempt. `may`: whether it may go on past a question without an answer. */
  attempt(may: boolean): AheadAttempt {
    const most = AHEAD_UNASKED + this.#asked - this.#unasked.size
    return new AheadAttempt(this, may && (this.#misses < AHEAD_MISSES || ++this.#rounds % AHEAD_RETRY === 0) ? Math.max(0, most) : 0)
  }

  /** The answer held for `key`, now that a run asks for it. */
  held(key: string): TopicAnswer | undefined {
    const answer = this.answers.get(key)
    if (answer !== undefined && this.#unasked.delete(key)) { this.#asked++; this.#used++ }
    return answer
  }

  likely(topic: string): TopicAnswer {
    // A directory of a private tree must not seem to hold itself
    return topic === '$content' ? { error: 'content:not_found' } : this.#lastOf.get(topic) ?? { value: null }
  }

  /** Get the answers to what an attempt collected; the first question is one the run did ask. */
  async fetch({ collected, most }: AheadAttempt, ask: (topic: string, query: JsonValue) => Promise<TopicAnswer>): Promise<void> {
    if (this.#used > 0) this.#misses = 0
    else if (most > 0) this.#misses++
    this.#used = 0
    let first = true
    let started = 0
    for (const [key, { topic, query }] of collected) {
      if (!first && performance.now() - started > AHEAD_MS) return
      let answer: TopicAnswer
      try { answer = await ask(topic, query) } catch (error) {
        if (first) throw error
        // Perhaps the run never asks this: then its failure is nobody's
        continue
      }
      this.answers.set(key, answer)
      if (topic !== '$content') this.#lastOf.set(topic, answer)
      if (first) { this.#asked++; started = performance.now() } else this.#unasked.add(key)
      first = false
    }
  }
}

/** One attempt's part of `QueriesAhead`. */
export class AheadAttempt {
  /** What the attempt asked that has no answer yet, by key. Not empty: the attempt has no result. */
  readonly collected = new Map<string, TopicQuery>()
  /**
   * Whether the program has ended, and what is left is to store what it wrote: only then are files
   * sealed ahead, since their bytes no longer depend on an answer.
   */
  ended = false
  /** `most`: how many questions it may collect beyond the first. */
  constructor(private readonly ahead: QueriesAhead, readonly most: number) {}

  /** Whether the attempt went on past a question: it only collects others now. */
  get past(): boolean { return this.collected.size > 0 }

  held(key: string): TopicAnswer | undefined { return this.past ? this.ahead.answers.get(key) : this.ahead.held(key) }

  /** A question nobody has the answer to: an answer to go on with, or undefined when the attempt should end here. */
  goOn(key: string, topic: string, query: JsonValue): TopicAnswer | undefined {
    if (!this.collected.has(key)) {
      if (this.past && (this.collected.size > this.most || (seals(topic, query) && !(this.ended && sealsFile(query))))) return undefined
      this.collected.set(key, { topic, query })
    }
    return this.most > 0 ? this.ahead.likely(topic) : undefined
  }

  /** How much fuel an attempt that used `used` may go on with. */
  static fuel(used: number): number { return used + AHEAD_FUEL }
}

const field = (query: JsonValue, name: string): JsonValue | undefined =>
  query !== null && typeof query === 'object' ? (query as Readonly<Record<string, JsonValue>>)[name] : undefined
const seals = (topic: string, query: JsonValue): boolean => topic === '$content' && field(query, 'action') === 'seal'
/** A file's bytes are what the run wrote; a tree names the refs of the seals before it. */
const sealsFile = (query: JsonValue): boolean => field(query, 'mediaType') === 'application/octet-stream'
