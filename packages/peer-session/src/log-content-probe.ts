/**
 * What a publication sends (`LogSession.publishContent`): the nodes under its roots the host does
 * not hold. The session knows what it put on the host itself (`held`, closed under links). Before
 * sending a large new graph, or one that reaches nodes this device does not hold, it asks the host
 * once about the top of that graph (`holdsContent`): a node the host holds whole (an image every
 * page of a host shares, content another device put) joins `held`, and nothing under it is sent.
 *
 * The probe only shortens the walk. A host that answers wrongly makes a reader miss a node, and the
 * reader takes it from another source (a peer, another host), checked against its hash.
 */
import type { CasNode, CasPartition, ContentAddressedStore } from '@chronolog/records'
import { LOG_SERVICE_HOLDS_CONTENT_HASHES } from './log-session-wire-limits.js'

/** New nodes from which a publication first asks the host what it holds: below it, no round trip is added. */
export const CONTENT_PROBE_MIN_NODES = 64

// Bound outstanding CAS reads and the memory held by a batch of transfer bodies.
export const PUBLICATION_READS = 16

/** Where a publication reads what it sends. */
export interface ContentToSend {
  get(hash: string, partition?: CasPartition | 'any', options?: { readonly cache?: boolean }): Promise<CasNode | null>
  readonly getTransferBodies: ContentAddressedStore['getTransferBodies']
}

const HEX32 = /^[0-9a-f]{64}$/u

/** Asks the host which of `hashes` it holds whole (`LogServiceApi.holdsContent`). */
export type HeldContentProbe = (hashes: readonly string[]) => Promise<readonly string[]>

interface Walk {
  /** Nodes visited, breadth first (the frontier past a cap included, unread). */
  readonly order: readonly string[]
  /** How many of `order` were read (all but the frontier past a cap). */
  readonly read: number
  /** Nodes read that link nothing: they are never worth asking about. */
  readonly leaves: ReadonlySet<string>
  /** Nodes this device does not hold. */
  readonly missing: readonly string[]
  /** Whether the walk stopped at `cap` before reading everything. */
  readonly capped: boolean
}

/** Breadth first under `roots`, never into `except`; reads at most `cap` nodes. */
async function walk(cas: ContentToSend, roots: readonly string[], except: ReadonlySet<string>, cap = Infinity): Promise<Walk> {
  const order: string[] = []
  const seen = new Set<string>()
  const leaves = new Set<string>()
  const missing: string[] = []
  for (const hash of roots) if (HEX32.test(hash) && !except.has(hash) && !seen.has(hash)) { seen.add(hash); order.push(hash) }
  let at = 0
  while (at < order.length && at < cap) {
    // Read a known frontier together. Append links in traversal order even when reads
    // finish out of order, and drain the batch before propagating the first failure.
    const frontier = order.slice(at, Math.min(cap, at + PUBLICATION_READS))
    const results = await Promise.allSettled(frontier.map(hash => cas.get(hash, 'any', { cache: false })))
    for (const result of results) {
      if (result.status === 'rejected') throw result.reason
      const hash = order[at++]!
      const node = result.value
      if (node === null) { missing.push(hash); continue }
      if (node.links.length === 0) leaves.add(hash)
      for (const link of node.links) if (!except.has(link) && !seen.has(link)) { seen.add(link); order.push(link) }
    }
  }
  return { order, read: at, leaves, missing, capped: at < order.length }
}

/**
 * Ask about `candidates` (`most` of them, one request's worth) and add what the host holds whole to `held`,
 * with what this device holds under it: `held` stays closed under links, so no other path into a
 * held graph sends a node of it. Returns how many nodes the host said it holds.
 */
async function ask(cas: ContentToSend, probe: HeldContentProbe, candidates: readonly string[], held: Set<string>, most = LOG_SERVICE_HOLDS_CONTENT_HASHES): Promise<number> {
  const asked = candidates.slice(0, most)
  if (asked.length === 0) return 0
  let answer: readonly string[]
  try {
    const requests = Array.from({ length: Math.ceil(asked.length / LOG_SERVICE_HOLDS_CONTENT_HASHES) }, (_, i) => asked.slice(i * LOG_SERVICE_HOLDS_CONTENT_HASHES, (i + 1) * LOG_SERVICE_HOLDS_CONTENT_HASHES))
    answer = (await Promise.all(requests.map(probe))).flat()
  } catch {
    // A host that cannot say holds nothing for this publication: everything new is sent
    return 0
  }
  const wanted = new Set(asked)
  const added: string[] = []
  for (const hash of Array.isArray(answer) ? answer : []) {
    if (typeof hash === 'string' && wanted.has(hash) && !held.has(hash) && !added.includes(hash)) added.push(hash)
  }
  // Local reads only; a node this device lacks under a held one is held too
  for (const hash of (await walk(cas, added, held)).order) held.add(hash)
  return added.length
}

/**
 * The nodes under `roots` to send: those outside `held`, after asking the host (`probe`, null for
 * none) about the top of a large or partly absent new graph. What the host holds whole is added to
 * `held`, which stays closed under links.
 */
export async function contentToPublish(
  cas: ContentToSend,
  roots: readonly string[],
  held: Set<string>,
  probe: HeldContentProbe | null,
): Promise<string[]> {
  if (probe === null) return [...(await walk(cas, roots, held)).order]
  const top = await walk(cas, roots, held, CONTENT_PROBE_MIN_NODES)
  if (!top.capped && top.missing.length === 0) return [...top.order]
  const asked = new Set<string>()
  // The nodes read that link others (or that this device lacks): the frontier is unknown, leaves never pay
  const first = top.order.slice(0, top.read).filter(hash => !top.leaves.has(hash))
  for (const hash of first.slice(0, LOG_SERVICE_HOLDS_CONTENT_HASHES)) asked.add(hash)
  const firstHeld = await ask(cas, probe, first, held)
  const all = await walk(cas, roots, held)
  // Second probe (at most 2 total): check either nodes this device lacks below the top, or deeper
  // internal subtrees revealed after the first probe pruned upper branches (e.g. CoW RAM trees).
  const unaskedMissing = all.missing.filter(hash => !asked.has(hash))
  const second = unaskedMissing.length > 0
    ? unaskedMissing
    : (firstHeld > 0 && all.order.length >= CONTENT_PROBE_MIN_NODES
      ? all.order.filter(hash => !all.leaves.has(hash) && !asked.has(hash))
      : [])
  // What this device lacks it can't send, so it asks about all of that: a state it opened is here only as far as somebody looked
  if (second.length === 0 || (await ask(cas, probe, second, held, unaskedMissing.length > 0 ? Infinity : undefined)) === 0) return [...all.order]
  return [...(await walk(cas, roots, held)).order]
}
