/**
 * Per-topic affinity and interest groups for page logs.
 *
 * A session running in `'focused'` mode declares the topics its active views or CLI attachments
 * care about (`interests.join(topic)`), plus any always-hot directory/index topics (`always`).
 *
 * - **Peering:** active topics join the peer mesh's group discovery so devices working on the
 *   same topic connect directly ahead of generic background ring neighbours.
 * - **Fast exchange:** facts and early hints touching a peer's active topics go over direct links
 *   immediately (with inline result nodes when available).
 * - **Sparing background updates:** facts touching only topics a peer is not currently focused on
 *   are coalesced and exchanged on a sparing background cadence (`backgroundFlushMs`), and incoming
 *   peer facts for non-focused topics defer folding (`backgroundFoldMs`) until either the timer
 *   fires or a local reader queries or joins that topic (zero stale reads).
 * - **Default (`'all'`):** every topic is fast-exchanged and folded eagerly.
 */
import { isTemplate, templateOf } from '@chronolog/canonical'
import { importedFactOf, type SignedFact } from '@chronolog/kernel'

export type TopicAffinityMode = 'all' | 'focused'

export interface TopicAffinityOptions {
  /** `'all'` (default) fast-exchanges every topic; `'focused'` fast-exchanges only active + `always` topics. */
  readonly mode?: TopicAffinityMode
  /** Topics always treated as active while in `'focused'` mode (e.g. an index, directory, or window manager topic). */
  readonly always?: readonly string[]
  /** Coalesced background flush interval for non-interested peer pushes (default 5_000 ms). */
  readonly backgroundFlushMs?: number
  /** Coalesced background fold interval for non-interested incoming peer facts (default 5_000 ms). */
  readonly backgroundFoldMs?: number
}

/** Public surface exposed on `LogSession.interests` and `LogApplicationSession.interests`. */
export interface LogTopicInterestsApi {
  readonly mode: TopicAffinityMode
  /** Sorted union of currently joined topics and `always` topics. */
  active(): readonly string[]
  /** Topics configured as always active in `'focused'` mode. */
  always(): readonly string[]
  /** Whether `topic`, or a topic that `account/*` stands for, is fast-exchanged right now (always true in `'all'` mode). */
  isInterested(topic: string): boolean
  /** Mark `topic` as actively focused (ref-counted); returns the matching leave callback. */
  join(topic: string): () => void
  /** Decrement one focus lease on `topic`. */
  leave(topic: string): void
  /** Switch between `'all'` and `'focused'` mode at runtime. */
  setMode(mode: TopicAffinityMode): void
  /** Replace the set of always-active topics in `'focused'` mode. */
  setAlways(topics: readonly string[]): void
  /** Subscribe to changes in mode or active interest set. */
  onChange(listener: () => void): () => void
}

export const DEFAULT_BACKGROUND_FLUSH_MS = 5_000
export const DEFAULT_BACKGROUND_FOLD_MS = 5_000
export const MAX_INTEREST_TOPICS = 128
export const MAX_INTEREST_TOPIC_CHARS = 128

function validTopicName(topic: string): boolean {
  return typeof topic === 'string' && topic.length > 0 && topic.length <= MAX_INTEREST_TOPIC_CHARS
}

function assertTopicName(topic: string): void {
  if (!validTopicName(topic)) throw new TypeError(`TOPIC_AFFINITY_TOPIC_INVALID:${String(topic)}`)
}

/** Command topics directly written by `fact` (empty for assertion/claim-only facts). */
export function factCommandTopics(fact: Pick<SignedFact, 'parts'>): string[] {
  const imported = importedFactOf(fact)
  const parts = imported !== null ? imported.parts : fact.parts
  const out = new Set<string>()
  for (const part of parts) {
    if (part.kind === 'command' && typeof part.topic === 'string' && part.topic.length > 0) {
      out.add(part.topic)
    }
  }
  return [...out]
}

/** Whether a fact carries zero commands (e.g. execution claims or previews alone). */
export function isAssertionOnlyFact(fact: Pick<SignedFact, 'parts'>): boolean {
  const imported = importedFactOf(fact)
  if (imported !== null) return false
  return fact.parts.every(part => part.kind !== 'command')
}

/** Check whether any of `topics` matches a remote peer's advertised interest filter (`'*'` or topic set). */
export function peerInterestsMatch(peerInterests: ReadonlySet<string> | '*', topics: readonly string[]): boolean {
  if (peerInterests === '*' || topics.length === 0) return true
  for (const topic of topics) if (peerInterests.has(topic)) return true
  return false
}

export class TopicAffinityController implements LogTopicInterestsApi {
  #mode: TopicAffinityMode
  #always = new Set<string>()
  readonly #joined = new Map<string, number>()
  readonly #listeners = new Set<() => void>()
  readonly backgroundFlushMs: number
  readonly backgroundFoldMs: number

  constructor(options: TopicAffinityOptions = {}) {
    if (options.mode !== undefined && options.mode !== 'all' && options.mode !== 'focused') {
      throw new TypeError(`TOPIC_AFFINITY_MODE_INVALID:${String(options.mode)}`)
    }
    this.#mode = options.mode ?? 'all'
    this.backgroundFlushMs = boundMs(options.backgroundFlushMs ?? DEFAULT_BACKGROUND_FLUSH_MS, 'backgroundFlushMs')
    this.backgroundFoldMs = boundMs(options.backgroundFoldMs ?? DEFAULT_BACKGROUND_FOLD_MS, 'backgroundFoldMs')
    if (options.always !== undefined) {
      for (const topic of options.always) {
        assertTopicName(topic)
        this.#always.add(topic)
      }
    }
  }

  get mode(): TopicAffinityMode {
    return this.#mode
  }

  active(): string[] {
    const combined = new Set<string>(this.#always)
    for (const topic of this.#joined.keys()) combined.add(topic)
    return [...combined].sort()
  }

  /** Explicitly joined topics (excluding `always`): used by the mesh for focused group discovery. */
  joined(): string[] {
    return [...this.#joined.keys()].sort()
  }

  always(): string[] {
    return [...this.#always].sort()
  }

  isInterested(topic: string): boolean {
    if (this.#mode === 'all' || this.#always.has(topic) || this.#joined.has(topic)) return true
    return isTemplate(topic) && [...this.#always, ...this.#joined.keys()].some(t => templateOf(t) === topic)
  }

  /** Whether a fact with `topics` (from `factCommandTopics`) should be handled on the fast path. */
  matchesTopics(topics: readonly string[]): boolean {
    if (this.#mode === 'all' || topics.length === 0) return true
    for (const topic of topics) {
      if (this.#always.has(topic) || this.#joined.has(topic)) return true
    }
    return false
  }

  /** Compact wire advertisement sent to peers over the `facts` lane. */
  wireTopics(): readonly string[] | '*' {
    if (this.#mode === 'all') return '*'
    const topics = this.active()
    return topics.length > MAX_INTEREST_TOPICS ? '*' : topics
  }

  join(topic: string): () => void {
    assertTopicName(topic)
    const count = this.#joined.get(topic) ?? 0
    this.#joined.set(topic, count + 1)
    if (count === 0) this.#emit()
    let released = false
    return () => {
      if (released) return
      released = true
      this.leave(topic)
    }
  }

  leave(topic: string): void {
    const count = this.#joined.get(topic)
    if (count === undefined) return
    if (count > 1) {
      this.#joined.set(topic, count - 1)
      return
    }
    this.#joined.delete(topic)
    this.#emit()
  }

  setMode(mode: TopicAffinityMode): void {
    if (mode !== 'all' && mode !== 'focused') throw new TypeError(`TOPIC_AFFINITY_MODE_INVALID:${String(mode)}`)
    if (this.#mode === mode) return
    this.#mode = mode
    this.#emit()
  }

  setAlways(topics: readonly string[]): void {
    const next = new Set<string>()
    for (const topic of topics) {
      assertTopicName(topic)
      next.add(topic)
    }
    if (next.size === this.#always.size && [...next].every(t => this.#always.has(t))) return
    this.#always = next
    this.#emit()
  }

  onChange(listener: () => void): () => void {
    this.#listeners.add(listener)
    return () => { this.#listeners.delete(listener) }
  }

  #emit(): void {
    for (const listener of [...this.#listeners]) {
      try { listener() } catch { /* A listener's failure is its own */ }
    }
  }
}

function boundMs(value: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < 0 || value > 3_600_000) {
    throw new TypeError(`TOPIC_AFFINITY_OPTION_INVALID:${name}`)
  }
  return value
}
