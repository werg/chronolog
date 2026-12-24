import type { FoldedFact, LogEntry } from '@chronolog/kernel'

/** What the facts kept may hold at most, about. */
const KEPT_BYTES = 16 * 1024 * 1024
/** What a fact holds besides the topic states it wrote, about. */
const FACT_BYTES = 1024

interface KeptFact {
  readonly folded: FoldedFact
  /** Its place in the log, which its programs and rights are those of, and in a domain that batches order the time it was judged at. */
  readonly at: number
  readonly ms: number | undefined
  readonly bytes: number
}

/**
 * What the facts of a domain's live fold that are not final yet came to. Whoever folds them again
 * takes it over where all that a fact read is as it was (`FoldRow.folded`): the final fold, once
 * they are final, and the live one after an older fact arrived or one was withdrawn. So only what
 * reads something else now runs. It keeps the topic states the facts wrote alive, so it is bounded. A
 * full one refuses more, since the oldest turn final first, or, where nothing turns final, lets the oldest go.
 */
export class FoldedTail {
  readonly #facts = new Map<string, KeptFact>()
  #bytes = 0
  /** The authority its facts were judged by. */
  #version = -1
  #authority: ReadonlySet<string> = new Set()

  get size(): number { return this.#facts.size }
  has(id: string): boolean { return this.#facts.has(id) }
  get(id: string): Pick<KeptFact, 'folded' | 'at' | 'ms'> | undefined { return this.#facts.get(id) }

  /** The authority is now `entries`, at `version`: what stands at or after one that is new would be judged by it. */
  judgedBy(version: number, entries: ReadonlyMap<string, Pick<LogEntry, 'head'>>): this {
    if (version === this.#version) return this
    let since = Infinity
    if (this.#facts.size > 0) for (const [id, { head }] of entries) if (!this.#authority.has(id)) since = Math.min(since, head.at!)
    for (const [id, { at }] of this.#facts) if (at >= since) this.delete(id)
    this.#version = version
    this.#authority = new Set(entries.keys())
    return this
  }

  /** `version`: the authority it was judged by; with another than the last one it isn't kept. */
  put(id: string, folded: FoldedFact, { at, ms }: Pick<KeptFact, 'at' | 'ms'>, version: number, settles: boolean): void {
    if (version !== this.#version) return
    this.delete(id)
    const bytes = FACT_BYTES + roughBytes([...folded.change?.states.values() ?? []])
    while (this.#bytes + bytes > KEPT_BYTES) {
      const [oldest] = this.#facts.keys()
      if (settles || oldest === undefined) return
      this.delete(oldest)
    }
    this.#facts.set(id, { folded, at, ms, bytes })
    this.#bytes += bytes
  }

  /** Let all go but `ids`. */
  only(ids: ReadonlySet<string>): void { for (const id of this.#facts.keys()) if (!ids.has(id)) this.delete(id) }

  delete(id: string): void {
    this.#bytes -= this.#facts.get(id)?.bytes ?? 0
    this.#facts.delete(id)
  }
}

/** About how much memory `values` hold, counted no further than the tail may keep. */
function roughBytes(values: readonly unknown[]): number {
  const left: unknown[] = [...values]
  let bytes = 0
  while (left.length > 0 && bytes < KEPT_BYTES) {
    const v = left.pop()
    bytes += 16
    if (typeof v === 'string') bytes += v.length
    else if (v instanceof Uint8Array) bytes += v.byteLength
    else if (Array.isArray(v)) for (const one of v) left.push(one)
    else if (v !== null && typeof v === 'object') for (const key of Object.keys(v)) { bytes += key.length; left.push((v as Record<string, unknown>)[key]) }
  }
  return bytes
}
