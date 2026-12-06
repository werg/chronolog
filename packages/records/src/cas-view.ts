import { ContentAddressedStore, decodeCasNode, type CasPartition } from './cas.js'
import { MemoryBytesStore } from './bytes-store.js'

export interface AuthenticatedCasNode {
  readonly hash: string
  readonly partition: CasPartition
  readonly encoded: Uint8Array
}
export interface CasViewBudget { readonly maxNodes: number; readonly maxBytes: number }
export const DEFAULT_CAS_VIEW_BUDGET: CasViewBudget = Object.freeze({ maxNodes: 65_536, maxBytes: 64 * 1024 * 1024 })
export class CasViewCapacityError extends Error {
  constructor() { super('CAS_VIEW_CAPACITY'); this.name = 'CasViewCapacityError' }
}
function budgetOf(value: CasViewBudget | undefined): CasViewBudget {
  const budget = value ?? DEFAULT_CAS_VIEW_BUDGET
  if (!Number.isSafeInteger(budget.maxNodes) || budget.maxNodes < 1 ||
      !Number.isSafeInteger(budget.maxBytes) || budget.maxBytes < 1) throw new Error('CAS_VIEW_BUDGET_INVALID')
  return { maxNodes: budget.maxNodes, maxBytes: budget.maxBytes }
}

/**
 * Explicit bounded traversal; unavailable nodes are separate requirements, never proof of absence.
 * Deduplicate at enqueue, including missing hashes, so repeated DAG edges cannot grow the queue.
 * Each individual read enforces the source's private scope and requested public/private visibility.
 */
export async function readCasClosure(source: ContentAddressedStore, roots: readonly string[], options: {
  readonly partition?: CasPartition | 'any'
  readonly budget?: CasViewBudget
} = {}): Promise<{ readonly nodes: readonly AuthenticatedCasNode[]; readonly missing: readonly string[] }> {
  const budget = budgetOf(options.budget), allowed = options.partition ?? 'any'
  const queue: string[] = [], seen = new Set<string>(), nodes: AuthenticatedCasNode[] = [], missing: string[] = []
  const enqueue = (hash: string) => {
    if (!/^[0-9a-f]{64}$/u.test(hash)) throw new Error('CAS_VIEW_HASH_INVALID')
    if (seen.has(hash)) return
    if (seen.size >= budget.maxNodes) throw new CasViewCapacityError()
    seen.add(hash); queue.push(hash)
  }
  roots.forEach(enqueue)
  let bytes = 0
  for (let cursor = 0; cursor < queue.length; cursor++) {
    const hash = queue[cursor]!
    let partition: CasPartition = allowed === 'private' ? 'private' : 'public'
    let encoded = await source.getRaw(hash, partition)
    if (encoded === null && allowed === 'any') { partition = 'private'; encoded = await source.getRaw(hash, partition) }
    if (encoded === null) { missing.push(hash); continue }
    bytes += encoded.byteLength
    if (bytes > budget.maxBytes) throw new CasViewCapacityError()
    const node = decodeCasNode(encoded)
    nodes.push({ hash, partition, encoded })
    node.links.forEach(enqueue)
  }
  return { nodes, missing }
}

/**
 * A closed authenticated read view: only supplied nodes are available, even if a warmer physical
 * store exists elsewhere. Private byte disclosure must be authorized by the caller before import;
 * this constructor does not turn a hash into a grant on another log's source store.
 */
export async function createCasReadView(options: {
  readonly scope: string | null
  readonly nodes: readonly AuthenticatedCasNode[]
  readonly budget?: CasViewBudget
}): Promise<ContentAddressedStore> {
  const budget = budgetOf(options.budget)
  if (options.nodes.length > budget.maxNodes) throw new CasViewCapacityError()
  // Own the exact bytes before the first asynchronous store operation.
  let total = 0
  const nodes = options.nodes.map(node => {
    if (!/^[0-9a-f]{64}$/u.test(node.hash) || (node.partition !== 'public' && node.partition !== 'private') || !(node.encoded instanceof Uint8Array)) throw new Error('CAS_VIEW_NODE_INVALID')
    total += node.encoded.byteLength
    if (total > budget.maxBytes) throw new CasViewCapacityError()
    return { hash: node.hash, partition: node.partition, encoded: node.encoded.slice() }
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore(), ...(options.scope === null ? {} : { scope: options.scope }) })
  for (const node of nodes) await cas.putRaw(node.hash, node.encoded, node.partition)
  return cas
}
