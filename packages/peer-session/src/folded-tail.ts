import type { FoldedFact } from '@chronolog/kernel'

/** The facts kept, and their topic states, at most. */
const KEPT = 512
const KEPT_BYTES = 16 * 1024 * 1024

/**
 * What the live fold's facts that are not final yet came to. The final fold takes it over once they
 * are, and runs their programs no second time. Each keeps the topic states it wrote alive, so the
 * tail is bounded: of a long one (an offline page, a large state) only the oldest facts are kept,
 * which turn final first; the final fold runs the others itself.
 */
export class FoldedTail implements Iterable<string> {
  readonly #facts = new Map<string, { readonly folded: FoldedFact; readonly bytes: number }>()
  #bytes = 0

  /** Of `from`, those among `ids`. */
  static of(from: FoldedTail | undefined, ids: Iterable<string> = from ?? []): FoldedTail {
    const tail = new FoldedTail()
    if (from !== undefined && from.size > 0) {
      for (const id of ids) {
        const one = from.#facts.get(id)
        if (one !== undefined) tail.#put(id, one)
      }
    }
    return tail
  }

  get size(): number { return this.#facts.size }
  has(id: string): boolean { return this.#facts.has(id) }
  get(id: string): FoldedFact | undefined { return this.#facts.get(id)?.folded }
  [Symbol.iterator](): Iterator<string> { return this.#facts.keys() }

  add(id: string, folded: FoldedFact): this {
    if (this.#facts.size < KEPT && this.#bytes < KEPT_BYTES && !this.#facts.has(id)) this.#put(id, { folded, bytes: roughBytes([...folded.change?.states.values() ?? []]) })
    return this
  }

  #put(id: string, one: { readonly folded: FoldedFact; readonly bytes: number }): void {
    this.#facts.set(id, one)
    this.#bytes += one.bytes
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
