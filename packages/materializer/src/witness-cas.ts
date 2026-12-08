import { bytesToHex, compareEntryKeys } from '@chronolog/canonical'
import { ContentAddressedStore, encodeCasNode, MemoryBytesStore, type CasNode, type CasPartition } from '@chronolog/records'

/** A disclosed authenticated node, never an authorization grant for a different log. */
export interface ExecutionWitnessNode {
  readonly hash: string
  readonly partition: CasPartition
  readonly encoded: string
}

export class WitnessCapacityError extends Error {
  constructor() { super('EXECUTION_WITNESS_CAPACITY'); this.name = 'WitnessCapacityError' }
}
interface Read {
  readonly source: ContentAddressedStore
  readonly hash: string
  readonly partition: CasPartition
  encoded?: Uint8Array
}

/** Exists only for an explicitly requested witness. Ordinary CAS reads have no observer. */
export class WitnessReads {
  readonly #reads = new Map<string, Read>()
  #bytes = 0
  #exhausted = false
  constructor(readonly budget: { readonly maxNodes: number; readonly maxBytes: number }) {}

  observe(source: ContentAddressedStore, hash: string, partition: CasPartition, node?: CasNode): void {
    if (this.#exhausted) return
    const key = `${hash}/${partition}`, prior = this.#reads.get(key)
    if (prior === undefined && this.#reads.size >= this.budget.maxNodes) { this.#exhausted = true; return }
    const read = prior ?? { source, hash, partition }
    if (read.encoded === undefined && node !== undefined) {
      const encoded = encodeCasNode(node.bytes, node.links)
      this.#bytes += encoded.byteLength
      if (this.#bytes > this.budget.maxBytes) { this.#exhausted = true; return }
      read.encoded = encoded
    }
    this.#reads.set(key, read)
  }

  async nodes(): Promise<readonly ExecutionWitnessNode[]> {
    if (this.#exhausted) throw new WitnessCapacityError()
    const result: ExecutionWitnessNode[] = []
    for (const [, read] of [...this.#reads].sort(compareEntryKeys)) {
      if (read.encoded === undefined) {
        const encoded = await read.source.getRaw(read.hash, read.partition)
        if (encoded === null) throw new Error(`EXECUTION_WITNESS_READ_DISAPPEARED:${read.hash}`)
        this.#bytes += encoded.byteLength
        if (this.#bytes > this.budget.maxBytes) throw new WitnessCapacityError()
        read.encoded = encoded
      }
      result.push({ hash: read.hash, partition: read.partition, encoded: bytesToHex(read.encoded) })
    }
    return result
  }
}

/**
 * Isolated writes and scoped read-through access. Child candidate overlays keep the same explicit
 * recorder; neither the source CAS nor its retention state is modified. Only bytes actually read
 * (including positive availability checks) are disclosed. This is not a complete DAG traversal.
 */
export class WitnessCas extends ContentAddressedStore {
  readonly #source: ContentAddressedStore
  readonly #reads: WitnessReads
  constructor(source: ContentAddressedStore, reads: WitnessReads) {
    super({ store: new MemoryBytesStore(), ...(source.scope === null ? {} : { scope: source.scope }) })
    this.#source = source
    this.#reads = reads
  }

  override createOverlay(): ContentAddressedStore { return new WitnessCas(this, this.#reads) }

  #partition(hash: string, allowed: CasPartition | 'any'): CasPartition {
    return allowed === 'any' ? this.#source.hasSync(hash, 'public') ? 'public' : 'private' : allowed
  }

  override getSync(hash: string, allowed: CasPartition | 'any' = 'any'): CasNode | null {
    const own = super.getSync(hash, allowed)
    if (own !== null) return own
    const node = this.#source.getSync(hash, allowed)
    if (node !== null) this.#reads.observe(this.#source, hash, this.#partition(hash, allowed), node)
    return node
  }

  override async get(hash: string, allowed: CasPartition | 'any' = 'any', options: { readonly cache?: boolean } = {}): Promise<CasNode | null> {
    const own = await super.get(hash, allowed, options)
    if (own !== null) return own
    const node = await this.#source.get(hash, allowed, options)
    if (node !== null) this.#reads.observe(this.#source, hash, this.#partition(hash, allowed), node)
    return node
  }

  override async getRaw(hash: string, allowed: CasPartition | 'any' = 'any'): Promise<Uint8Array | null> {
    const node = await this.get(hash, allowed)
    return node === null ? null : encodeCasNode(node.bytes, node.links)
  }

  override hasSync(hash: string, allowed: CasPartition | 'any' = 'any'): boolean {
    if (super.hasSync(hash, allowed)) return true
    if (!this.#source.hasSync(hash, allowed)) return false
    this.#reads.observe(this.#source, hash, this.#partition(hash, allowed))
    return true
  }
}
