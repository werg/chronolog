import type { CasPartition, ContentAddressedStore } from './cas.js'

const CAS_MISSING_NODE_BRAND = Symbol.for('chronolog.CasMissingNodeError')

/** A CAS node a synchronous read needs is not in RAM. `hydrateCasRead` loads it and retries. */
export class CasMissingNodeError extends Error {
  readonly code = 'CAS_MISSING_NODE'
  readonly [CAS_MISSING_NODE_BRAND] = true
  /** `treeRoot`: the tree of which none of what lies under its root is held, so whoever fetches brings it whole. */
  constructor(readonly hash: string, readonly partition: CasPartition | 'any', readonly treeRoot?: string) {
    super(`CAS_MISSING_NODE: ${hash}`)
    this.name = 'CasMissingNodeError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (CAS_MISSING_NODE_BRAND in value || Object.prototype.isPrototypeOf.call(CasMissingNodeError.prototype, value))
  }
}

/**
 * Run a synchronous CAS read, loading each node it faults on until it completes. Retains
 * faulted nodes for the duration of the read so a working set larger than the LRU cache
 * never evicts an already-loaded node across restarts. A node the store does not hold rethrows.
 */
export async function hydrateCasRead<T>(cas: ContentAddressedStore, read: () => T): Promise<T> {
  const seen = new Set<string>()
  const release = cas.retainReads()
  try {
    for (;;) {
      try { return read() } catch (error) {
        if (!(error instanceof CasMissingNodeError)) throw error
        const key = `${error.partition}:${error.hash}`
        if (seen.has(key) || !(await cas.ensureLoaded(error.hash, error.partition, { prefetch: false }))) throw error
        seen.add(key)
      }
    }
  } finally {
    release()
  }
}

/**
 * Content that is held and contradicts itself: a chunk that is not as long as its file says, a page
 * tree with a node that is none. Its hash binds the bytes that show it, so every device that reads
 * the same part finds the same. A node that is not held is a missing one, never this. Its `name`
 * stays `Error`: a reducer that catches one sees that, and may have recorded it.
 */
export class CasContentInvalidError extends Error {}
