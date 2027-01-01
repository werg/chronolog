import { compressedCasBodyPlainLength, decodeCasNode, hashCasNodes, inflateCasTransferFrames, isCompressedCasBody, type ContentAddressedStore } from '@chronolog/records'
import { casNodeNamed, CONTENT_TREE_FETCH_LIMITS, type ContentFetchLimits } from './content-limits.js'

export { casNodeNamed, CONTENT_TREE_FETCH_LIMITS, type ContentFetchLimits }

interface ContentResponse {
  readonly nodes: readonly { readonly hash: string; readonly encoded: Uint8Array; readonly partition: 'public' | 'private' }[]
  readonly absent: readonly string[]
}

const HASH = /^[0-9a-f]{64}$/u

/**
 * Requests one round of a traversal sends at once, and the most nodes each asks for. A host stops
 * each answer at its byte budget (2 MB over the wire), so a tree of N budgets came in N round trips,
 * one after the other (25 MB of a Python library: 13 round trips, 9 s in a browser); split, a round
 * brings up to this many budgets in parallel. Keeping each part to 24 sorted hashes (~1.7 KiB
 * encoded) stays under the 2048-byte HTTP GET limit so public `getContent` requests hit CDN/edge
 * immutable caches instead of falling back to uncacheable POSTs.
 */
export const CONTENT_FETCH_PARALLEL = 6
export const CONTENT_FETCH_PART_NODES = 24

/** `missing` in deterministic sorted slices of at most `CONTENT_FETCH_PART_NODES` hashes. */
function fetchParts(missing: readonly string[]): string[][] {
  if (missing.length <= CONTENT_FETCH_PART_NODES) return [[...missing]]
  const sorted = [...missing].sort()
  const parts: string[][] = []
  for (let at = 0; at < sorted.length; at += CONTENT_FETCH_PART_NODES) {
    parts.push(sorted.slice(at, at + CONTENT_FETCH_PART_NODES))
  }
  return parts
}
// Preserve the readonly API types; Array.isArray's built-in predicate narrows them to any[].
const isArray = (value: unknown): boolean => Array.isArray(value)

/**
 * Traverse cached nodes as well as downloaded ones. Each received batch is admitted in full
 * before any of it is stored or followed. Earlier valid batches may remain cached on failure;
 * fetching does not create retention or application authority. Transport response allocation
 * is outside these limits and must have its own transport-level bound.
 *
 * With `closure: true` (a `tree` traversal whose `fetch` asks the host for closures) an answer
 * may also carry what the requested nodes link, breadth first, so a cold tree arrives in about
 * one answer per host byte budget instead of one per level. Each node it carries must be
 * requested or linked from a node admitted before it, and counts against the same limits.
 */
export async function fetchBoundedContent(
  cas: ContentAddressedStore,
  roots: readonly string[],
  limits: ContentFetchLimits,
  fetch?: (hashes: readonly string[]) => Promise<ContentResponse>,
  traversal: 'tree' | 'nodes' = 'tree',
  options: {
    readonly closure?: boolean
    /** Each node of the graph as it is admitted, held or fetched (`ContentReadProgress.node`). */
    readonly onNode?: (hash: string, bytes: number, links: readonly string[], fetched: boolean) => void
    /** After each answer is stored. */
    readonly onAnswer?: () => void
  } = {},
): Promise<number> {
  const closure = options.closure === true && traversal === 'tree'
  // Capture limits and roots before the first await: a mutable caller cannot expand the budget.
  const { maxRoots, maxNodes, maxBytes, maxEdges } = limits
  if ([maxRoots, maxNodes, maxBytes, maxEdges].some(value => !Number.isSafeInteger(value) || value < 0)) {
    throw new Error('CONTENT_FETCH_LIMITS_INVALID')
  }
  if (!isArray(roots) || roots.length > maxRoots) throw new Error('CONTENT_FETCH_LIMIT_EXCEEDED:roots')
  const pending: string[] = []
  const discovered = new Set<string>()
  const visited = new Set<string>()
  const discover = (hash: string): void => {
    if (typeof hash !== 'string' || !HASH.test(hash)) throw new Error('CONTENT_FETCH_HASH_INVALID')
    if (discovered.has(hash)) return
    if (discovered.size >= maxNodes) throw new Error('CONTENT_FETCH_LIMIT_EXCEEDED:nodes')
    discovered.add(hash)
    pending.push(hash)
  }
  for (const hash of roots) discover(hash)
  let bytes = 0
  let edges = 0
  let fetched = 0
  let cursor = 0
  /** Nodes admitted and not yet checked against their hashes (`verify`), with what `onNode` is told of each. */
  let unverified: { readonly hash: string; readonly encoded: Uint8Array; readonly size: number; readonly links: readonly string[]; readonly fetched: boolean }[] = []
  /**
   * Admit a node's canonical encoding: its budget, its structure and its links now; its hash with
   * the others of its batch (`verify`), before any of them is stored, followed or reported.
   */
  const admit = (hash: string, encoded: Uint8Array, fetched: boolean): readonly string[] => {
    if (encoded.byteLength > maxBytes - bytes) throw new Error('CONTENT_FETCH_LIMIT_EXCEEDED:bytes')
    bytes += encoded.byteLength
    const node = decodeCasNode(encoded)
    if (node.links.some((link, index) => index > 0 && link <= node.links[index - 1]!)) throw new Error('CONTENT_FETCH_NODE_INVALID')
    if (node.links.length > maxEdges - edges) throw new Error('CONTENT_FETCH_LIMIT_EXCEEDED:edges')
    edges += node.links.length
    unverified.push({ hash, encoded, size: node.bytes.byteLength, links: node.links, fetched })
    return traversal === 'tree' ? node.links : []
  }
  /**
   * Hash every node admitted since the last call in one batch (`hashCasNodes`: WebCrypto in
   * parallel in a browser, instead of JavaScript SHA-256 one node after another); any that does not
   * hash to its name fails the fetch. A decoded node's encoding is canonical, so its hash is
   * `computeCasHash` of its bytes and links. Each verified one is remembered, so `putManyVerified`
   * compares it instead of hashing it again.
   */
  const verify = async (): Promise<void> => {
    const batch = unverified
    unverified = []
    if (batch.length === 0) return
    const hashes = await hashCasNodes(batch.map(node => node.encoded))
    if (batch.some((node, index) => hashes[index] !== node.hash)) throw new Error('CONTENT_FETCH_NODE_INVALID')
    for (const node of batch) options.onNode?.(node.hash, node.size, node.links, node.fetched)
  }
  while (cursor < pending.length) {
    // A byte-capped host can answer one requested node at a time. Discard processed queue
    // prefixes so unanswered-node retries cannot retain quadratic bookkeeping history.
    if (cursor >= 1024 && cursor >= pending.length / 2) { pending.splice(0, cursor); cursor = 0 }
    const batch = pending.slice(cursor, cursor + 1024)
    cursor += batch.length
    const missing: string[] = []
    const held: string[] = []
    const unvisited = batch.filter(hash => !visited.has(hash))
    const localEncoded = typeof cas.getRawMany === 'function'
      ? await cas.getRawMany(unvisited.map(hash => ({ hash, partition: 'public' as const })))
      : await Promise.all(unvisited.map(hash => cas.getRaw(hash, 'public')))
    for (let i = 0; i < unvisited.length; i++) {
      const hash = unvisited[i]!
      if (visited.has(hash)) continue
      const encoded = localEncoded[i] ?? null
      if (encoded === null) { missing.push(hash); continue }
      held.push(...admit(hash, encoded, false))
      visited.add(hash)
    }
    await verify()
    for (const link of held) discover(link)
    if (missing.length === 0) continue
    if (fetch === undefined) throw new Error(`CONTENT_MISSING:${missing[0]}`)
    // In parallel (bounded to CONTENT_FETCH_PARALLEL in flight), each answered up to the host's
    // budget; admitted one answer after another, in order.
    const parts = fetchParts(missing)
    const responses = new Array<ContentResponse>(parts.length)
    let nextPart = 0
    const workerCount = Math.min(CONTENT_FETCH_PARALLEL, parts.length)
    await Promise.all(Array.from({ length: workerCount }, async () => {
      while (nextPart < parts.length) {
        const idx = nextPart++
        responses[idx] = await fetch(parts[idx]!)
      }
    }))
    for (const [index, part] of parts.entries()) {
      const response = responses[index]!
      const requested = new Set(part)
      if (response === null || typeof response !== 'object' || !isArray(response.nodes) || !isArray(response.absent) ||
          (!closure && response.nodes.length > part.length) || response.absent.length > part.length ||
          response.absent.some(hash => !requested.has(hash))) throw new Error('CONTENT_FETCH_RESPONSE_INVALID')
      if (response.absent.length > 0) throw new Error(`CONTENT_MISSING:${response.absent[0]}`)
      if (response.nodes.length === 0) throw new Error('CONTENT_FETCH_NO_PROGRESS')
      const answered = new Set<string>()
      const captured: { hash: string; bytes: Uint8Array; partition: 'public' }[] = []
      const children = new Set<string>()
      // Closure answers: what the answer may still carry, the links of the nodes admitted from it.
      const linked = new Set<string>()
      let unasked = 0
      // Copy response buffers up front and asynchronously inflate compressed transfer frames whose
      // declared plain lengths fit within the remaining byte budget, preserving exact ordered validation.
      const copies: (Uint8Array | null)[] = response.nodes.map(item => {
        if (item === null || typeof item !== 'object' || !(item.encoded instanceof Uint8Array)) return null
        if (Math.max(item.encoded.byteLength, compressedCasBodyPlainLength(item.encoded) ?? 0) > maxBytes - bytes) return null
        return new Uint8Array(item.encoded)
      })
      const inflatedByIndex = new Map<number, { readonly ok: true; readonly bytes: Uint8Array } | { readonly ok: false }>()
      let inflateBudget = maxBytes - bytes
      const inflateIndices: number[] = []
      for (let i = 0; i < copies.length; i++) {
        const copy = copies[i]
        if (copy === null || copy === undefined || !isCompressedCasBody(copy)) continue
        const declared = compressedCasBodyPlainLength(copy)
        if (declared === null || declared > inflateBudget) continue
        inflateBudget -= declared
        inflateIndices.push(i)
      }
      if (inflateIndices.length > 0) {
        const results = await Promise.all(inflateIndices.map(async idx => {
          const copy = copies[idx]!
          try {
            const [plain] = await inflateCasTransferFrames([copy], maxBytes - bytes)
            return { idx, result: { ok: true as const, bytes: plain! } }
          } catch {
            return { idx, result: { ok: false as const } }
          }
        }))
        for (const { idx, result } of results) inflatedByIndex.set(idx, result)
      }
      for (let nodeIndex = 0; nodeIndex < response.nodes.length; nodeIndex++) {
        const item = response.nodes[nodeIndex]!
        if (item === null || typeof item !== 'object' || answered.has(item.hash) ||
            !(requested.has(item.hash) || (closure && linked.has(item.hash))) ||
            item.partition !== 'public' || !(item.encoded instanceof Uint8Array)) throw new Error('CONTENT_FETCH_RESPONSE_INVALID')
        // The host cannot know what this store holds: a node already traversed (carried, or an
        // answer before this one of the round brought it) is skipped; a requested one counts as answered.
        if (visited.has(item.hash)) {
          if (requested.has(item.hash)) answered.add(item.hash)
          continue
        }
        if (!requested.has(item.hash) && !discovered.has(item.hash)) unasked++
        // Check the budget before copying a response buffer. The private copy is also what CAS
        // verifies and stores, so a host cannot mutate bytes between inspection and persistence.
        // A compressed body is held to the budget by the plain length it declares, before inflating.
        if (Math.max(item.encoded.byteLength, compressedCasBodyPlainLength(item.encoded) ?? 0) > maxBytes - bytes) throw new Error('CONTENT_FETCH_LIMIT_EXCEEDED:bytes')
        let encoded: Uint8Array = copies[nodeIndex] ?? new Uint8Array(item.encoded)
        if (isCompressedCasBody(encoded)) {
          // The store keeps the frame as it came (`putManyVerified`), never compressing the node again
          const pre = inflatedByIndex.get(nodeIndex)
          if (pre !== undefined) {
            if (!pre.ok || pre.bytes.byteLength > maxBytes - bytes) throw new Error('CONTENT_FETCH_NODE_INVALID')
            encoded = pre.bytes
          } else {
            try {
              const [plain] = await inflateCasTransferFrames([encoded], maxBytes - bytes)
              encoded = plain!
            } catch { throw new Error('CONTENT_FETCH_NODE_INVALID') }
          }
        }
        const links = admit(item.hash, encoded, true)
        answered.add(item.hash)
        children.delete(item.hash)
        captured.push({ hash: item.hash, bytes: encoded, partition: 'public' })
        for (const link of links) {
          if (closure) linked.add(link)
          if (!discovered.has(link) && !answered.has(link)) children.add(link)
        }
        if (children.size + unasked > maxNodes - discovered.size) throw new Error('CONTENT_FETCH_LIMIT_EXCEEDED:nodes')
      }
      // Progress is an answered request: carried nodes alone could repeat forever.
      if (!part.some(hash => answered.has(hash))) throw new Error('CONTENT_FETCH_NO_PROGRESS')
      await verify()
      await cas.putManyVerified(captured)
      fetched += captured.length
      options.onAnswer?.()
      for (const hash of answered) {
        // A node the answer carried unasked is discovered here, and is not asked for again.
        if (!discovered.has(hash)) discovered.add(hash)
        visited.add(hash)
      }
      for (const link of children) discover(link)
      // A real host may stop a response at its byte cap. Require progress, then retry only the
      // unanswered requested nodes; they remain within the original distinct-node budget.
      for (const hash of part) if (!answered.has(hash)) pending.push(hash)
    }
  }
  return fetched
}
