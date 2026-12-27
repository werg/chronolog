import { nameInKey } from '@chronolog/canonical'
/**
 * A device's store of the parts of its states (domain-tree.ts): content nodes under their hashes, each once. They stand outside of what a session reads when it
 * opens, so opening costs what is looked at and not what there is.
 *
 * A part is written before the record that names its state. When as much was written as the states still named take up, the parts that nobody names any more go
 * (`keep`): it reads what stays, so keeping the store small costs as much again as writing did, and no more.
 */
import { decodeCasNode, deleteBytesMany, encodeCasNode, readBytesMany, writeBytesMany, type BytesStore, type CasNode } from '@chronolog/records'
import type { StateNode } from './domain-tree.js'

const BATCH = 64
/** So much may lie there before anybody looks what is still needed. */
const SWEEP_MIN_BYTES = 256 * 1024

/** What a record that names a state says of the store: bytes that were needed at the last look, and bytes written since. */
export interface KeptSize { readonly needed: number; readonly since: number }

/** Writes go one after the other, and `written` resolves when all so far are done. */
export interface WriteOrder { write(op: () => Promise<void>): void; written(): Promise<void> }

const readable = (bytes: Uint8Array): CasNode | null => { try { return decodeCasNode(bytes) } catch { return null } }

export class KeptParts {
  readonly #store: BytesStore
  readonly #prefix: string
  readonly #order: WriteOrder
  #size: KeptSize = { needed: 0, since: 0 }

  constructor(store: BytesStore, logId: string, domain: string, order: WriteOrder) {
    this.#store = store
    this.#prefix = `state-parts/${logId}/${nameInKey(domain)}/`
    this.#order = order
  }

  get size(): KeptSize { return this.#size }
  /** Goes on counting where a stored record stopped. */
  resume(size: KeptSize): void { this.#size = size }

  /** Null for each that is not here. */
  async read(hashes: readonly string[]): Promise<readonly (CasNode | null)[]> {
    await this.#order.written()
    const out: (CasNode | null)[] = []
    for (let i = 0; i < hashes.length; i += BATCH) {
      const found = await readBytesMany(this.#store, hashes.slice(i, i + BATCH).map(hash => this.#prefix + hash))
      for (const bytes of found) out.push(bytes === null ? null : readable(bytes))
    }
    return out
  }

  put(nodes: readonly StateNode[]): void {
    if (nodes.length === 0) return
    const entries = nodes.map(node => ({ key: this.#prefix + node.hash, value: encodeCasNode(node.bytes, node.links) }))
    this.#size = { ...this.#size, since: this.#size.since + entries.reduce((n, e) => n + e.value.length, 0) }
    this.#order.write(async () => { for (let i = 0; i < entries.length; i += BATCH) await writeBytesMany(this.#store, entries.slice(i, i + BATCH)) })
  }

  /** Removes a damaged one. */
  bad(hash: string): void { this.#order.write(() => deleteBytesMany(this.#store, [this.#prefix + hash])) }

  get due(): boolean { return this.#size.since > Math.max(SWEEP_MIN_BYTES, this.#size.needed) }

  /** Removes all parts that are written by now, but those under `tops`, and tells which stayed. `more`: what the records that stand there then name. */
  keep(tops: readonly string[], more: () => Promise<readonly string[]>, stayed: (kept: ReadonlySet<string>) => void): void {
    this.#size = { needed: this.#size.needed, since: 0 }
    this.#order.write(async () => {
      const kept = new Set([...tops, ...await more()])
      let needed = 0
      for (const next = [...kept]; next.length > 0;) {
        for (const bytes of await readBytesMany(this.#store, next.splice(0, BATCH).map(hash => this.#prefix + hash))) if (bytes !== null) {
          needed += bytes.length
          for (const link of readable(bytes)?.links ?? []) if (!kept.has(link)) { kept.add(link); next.push(link) }
        }
      }
      await deleteBytesMany(this.#store, (await this.#names()).filter(key => !kept.has(key.slice(this.#prefix.length))))
      this.#size = { ...this.#size, needed }
      stayed(kept)
    })
  }

  async #names(): Promise<readonly string[]> {
    if (this.#store.keys !== undefined) return this.#store.keys(this.#prefix)
    const names: string[] = []
    for await (const { key } of this.#store.iteratePrefix!(this.#prefix)) names.push(key)
    return names
  }
}
