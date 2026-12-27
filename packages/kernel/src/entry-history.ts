import type { CommandOutcomeRecord } from './domain-fold.js'

/** An entry that was folded, and what came of it. Who signed it and what it asked for is not said here: its id stands for that. */
export interface FoldedEntry {
  readonly id: string
  /**
   * In a private domain what hides the entry's parts: it hides here what came of them. Null in a public one. It goes by the domain and not by who sums up: a device
   * that waits for a new key has a public tree meanwhile, and all copies share the sum.
   */
  readonly seed: Uint8Array | null
  /** What came of its commands, in their order. */
  readonly parts: readonly PartOutcome[]
}
export type PartOutcome = { readonly answer: unknown } | { readonly refused: string; readonly at?: string } | { readonly unfinished: true }

export const partOutcome = ({ status, reason, at, answer, result }: CommandOutcomeRecord): PartOutcome =>
  status === 'accepted' ? { answer: answer ?? result ?? null } : status === 'yielded' ? { unfinished: true } : { refused: reason ?? status, ...(at === undefined ? {} : { at }) }

interface Link { readonly count: number; before: Link | null; entry: FoldedEntry | null; end?: unknown }

/**
 * What came of every entry of a domain, in the order of the fold. The entries go once somebody summed them up (`end`), and nobody has to keep them: whoever goes
 * on needs the sum alone. A copy costs nothing, and shares the sums.
 */
export class EntryHistory {
  #last: Link

  private constructor(last: Link) { this.#last = last }
  /** `end`: what `count` entries were summed up to. */
  static from(count: number, end: unknown): EntryHistory { return new EntryHistory({ count, before: null, entry: null, end }) }
  static readonly none = (): EntryHistory => new EntryHistory({ count: 0, before: null, entry: null })

  copy(): EntryHistory { return new EntryHistory(this.#last) }
  /** How many entries there were. */
  get count(): number { return this.#last.count }
  same(other: EntryHistory): boolean { return this.#last === other.#last }
  add(entry: FoldedEntry): void { this.#last = { count: this.#last.count + 1, before: this.#last, entry } }

  /** The sum of all. `sum` goes on from the last one there is, null where there is none, with the entries after it. */
  end<E>(sum: (from: E | null, entries: readonly FoldedEntry[]) => E): E {
    const last = this.#last, after: FoldedEntry[] = []
    let at = last
    for (; at.end === undefined && at.before !== null; at = at.before) after.push(at.entry!)
    if (last.end === undefined) {
      last.end = sum((at.end ?? null) as E | null, after.reverse())
      last.before = last.entry = null
    }
    return last.end as E
  }
}
