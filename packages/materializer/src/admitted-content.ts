import { bytesToHex, concatBytes, hexToBytes } from '@chronolog/canonical'
import { CasContentInvalidError, type CasNode } from '@chronolog/records'

const HASH_BYTES = 32
/** How many hashes a node of the list has. */
const NODE_HASHES = 4096

/**
 * The stored content that a resident process has heard of from the log or has made, which it may read and link in any later step.
 * A checkpoint names it as a list of nodes, of which only the last one changes: the hashes in the order in which they came, with links to
 * the content that the process made itself, since nothing else may name that yet.
 */
export class AdmittedContent {
  readonly #kept: readonly string[]
  readonly #node: (hash: string) => CasNode
  /** By hash, whether the process made it. Read when first asked for. */
  #hashes: Map<string, boolean> | undefined
  #before = 0

  constructor(kept: readonly string[], node: (hash: string) => CasNode) {
    this.#kept = kept
    this.#node = node
    if (kept.length === 0) this.#hashes = new Map()
  }

  #all(): Map<string, boolean> {
    if (this.#hashes !== undefined) return this.#hashes
    const hashes = new Map<string, boolean>()
    this.#kept.forEach((at, i) => {
      const { bytes, links } = this.#node(at), made = new Set(links)
      const whole = i === this.#kept.length - 1 ? bytes.byteLength > 0 && bytes.byteLength <= NODE_HASHES * HASH_BYTES : bytes.byteLength === NODE_HASHES * HASH_BYTES
      if (!whole || bytes.byteLength % HASH_BYTES !== 0) throw new CasContentInvalidError('WASI_ADMITTED_CONTENT_INVALID')
      for (let from = 0; from < bytes.byteLength; from += HASH_BYTES) {
        const hash = bytesToHex(bytes.subarray(from, from + HASH_BYTES))
        hashes.set(hash, made.has(hash))
      }
    })
    this.#before = hashes.size
    return this.#hashes = hashes
  }

  has(hash: string): boolean { return this.#all().has(hash) }
  add(hash: string): void { if (!this.has(hash)) this.#all().set(hash, false) }
  make(hash: string): void { if (!this.has(hash)) this.#all().set(hash, true) }

  /** The list for a checkpoint, whose new nodes `keep` stores: their hashes. */
  keep(keep: (node: CasNode) => string): readonly string[] {
    const hashes = this.#hashes
    if (hashes === undefined || hashes.size === this.#before) return this.#kept
    const full = Math.floor(this.#before / NODE_HASHES), rest = [...hashes].slice(full * NODE_HASHES), list = this.#kept.slice(0, full)
    for (let at = 0; at < rest.length; at += NODE_HASHES) {
      const part = rest.slice(at, at + NODE_HASHES)
      list.push(keep({ bytes: concatBytes(...part.map(([hash]) => hexToBytes(hash))), links: part.filter(([, made]) => made).map(([hash]) => hash).sort() }))
    }
    return list
  }
}
