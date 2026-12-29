/**
 * What a publication sends (`LogSession.publishContent`): the nodes under its roots the host does
 * not hold. The session knows what it put on the host itself (`held`, closed under links). Before
 * sending a large new graph it asks the host
 * once about the top of that graph (`holdsContent`): a node the host holds whole (an image every
 * page of a host shares, content another device put) joins `held`, and nothing under it is sent.
 *
 * All that only shortens the walk. What counts is what the host says of the roots it is given: what it
 * names as missing then is sent, whatever it said before (`NamedContent`).
 */
import { contentNamedIn } from '@chronolog/materializer/named-content'
import type { ContentAddressedStore } from '@chronolog/records'
import type { LogSessionDerivationsAccess } from './log-session-derivations.js'
import type { TransferredCasNode } from './log-session-types.js'
import { LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES, LOG_SERVICE_HOLDS_CONTENT_HASHES } from './log-session-wire-limits.js'

/** New nodes from which a publication first asks the host what it holds: below it, no round trip is added. */
export const CONTENT_PROBE_MIN_NODES = 64
/** The same in bytes: a few large files of another device's may be there already. */
const CONTENT_PROBE_MIN_BYTES = 128 * 1024
const LARGE_LEAF_BYTES = 16 * 1024

/** Up to so many new nodes go out with the write that names them. */
const MAX_INLINE_NODES = 512

/** The nodes read together, each batch in one read of the store: it bounds what lies in memory of them. */
export const PUBLICATION_READS = 64
/** A walk's first batch. The next are twice as large each time, so one that ends soon reads little beyond its end. */
const FIRST_READS = 16

/** Where a publication reads what it sends. */
export interface ContentToSend {
  readonly getMany: ContentAddressedStore['getMany']
  readonly leafSize: ContentAddressedStore['leafSize']
  readonly getTransferBodies: ContentAddressedStore['getTransferBodies']
}

const HEX32 = /^[0-9a-f]{64}$/u

/** Asks the host which of `hashes` it holds whole (`LogServiceApi.holdsContent`). */
export type HeldContentProbe = (hashes: readonly string[]) => Promise<readonly string[]>

interface Walk {
  /** The nodes this device has, breadth first, each after one that links it. */
  readonly here: readonly string[]
  /** Those of them that link nothing and are small: they are never worth asking about. */
  readonly leaves: ReadonlySet<string>
  /** Nodes it only knows by a link. It can't send them, so whether the host has them is for the host to say. */
  readonly elsewhere: readonly string[]
  /** What the programs among them only name (`contentNamedIn`): it doesn't go with them, and nobody can run them without it. */
  readonly named: readonly string[]
  /** Whether there were more than `cap` nodes here, or `most` bytes. */
  readonly capped: boolean
}

/** What a walk keeps of a node: the names under it and its size. Null: it isn't here. */
type Looked = Map<string, { readonly links: readonly string[]; readonly named: readonly string[]; readonly bytes: number } | null>

/**
 * The public content under `roots`, breadth first, never into `except`, up to `cap` nodes and `most` bytes that are here. Walks that
 * share `looked` read and check each node once, and a leaf that the store knows is not read at all.
 */
export async function walkContent(cas: Pick<ContentToSend, 'getMany' | 'leafSize'>, roots: readonly string[], except: Pick<ReadonlySet<string>, 'has'>, cap = Infinity, most = Infinity, looked: Looked = new Map()): Promise<Walk> {
  const todo: string[] = [], here: string[] = [], elsewhere: string[] = []
  const seen = new Set<string>()
  const leaves = new Set<string>(), named = new Set<string>()
  let bytes = 0
  for (const hash of roots) if (HEX32.test(hash) && !except.has(hash) && !seen.has(hash)) { seen.add(hash); todo.push(hash) }
  for (let at = 0, reads = FIRST_READS; at < todo.length; reads = Math.min(2 * reads, PUBLICATION_READS)) {
    const frontier = todo.slice(at, at + reads)
    const unread = frontier.filter(hash => {
      if (looked.has(hash)) return false
      const size = cas.leafSize(hash, 'public')
      if (size !== null) looked.set(hash, { links: [], named: [], bytes: size })
      return size === null
    })
    const nodes = unread.length === 0 ? [] : await cas.getMany(unread, 'public', { cache: false, view: true })
    for (const [i, hash] of unread.entries()) { const node = nodes[i]!; looked.set(hash, node && { links: node.links, named: contentNamedIn(node.bytes), bytes: node.bytes.length }) }
    for (const hash of frontier) {
      at++
      const node = looked.get(hash)!
      if (node === null) { elsewhere.push(hash); continue }
      if (here.length >= cap || (bytes += node.bytes) > most) return { here, leaves, elsewhere, named: [...named], capped: true }
      here.push(hash)
      for (const name of node.named) named.add(name)
      if (node.links.length === 0 && node.bytes < LARGE_LEAF_BYTES) leaves.add(hash)
      for (const link of node.links) if (!except.has(link) && !seen.has(link)) { seen.add(link); todo.push(link) }
    }
  }
  return { here, leaves, elsewhere, named: [...named], capped: false }
}

/**
 * Ask about `candidates` (one request's worth) and add what the host holds whole to `held`,
 * with what this device knows under it: `held` stays closed under links, so no other path into a
 * held graph sends a node of it. Returns how many nodes the host said it holds.
 */
async function ask(cas: ContentToSend, probe: HeldContentProbe, candidates: readonly string[], held: Set<string>, looked: Looked): Promise<number> {
  const asked = candidates.slice(0, LOG_SERVICE_HOLDS_CONTENT_HASHES)
  if (asked.length === 0) return 0
  let answer: readonly string[]
  try {
    answer = await probe(asked)
  } catch {
    // A host that cannot say holds nothing for this publication: everything new is sent
    return 0
  }
  const wanted = new Set(asked)
  const added: string[] = []
  for (const hash of Array.isArray(answer) ? answer : []) {
    if (typeof hash === 'string' && wanted.has(hash) && !held.has(hash) && !added.includes(hash)) added.push(hash)
  }
  const { here, elsewhere } = await walkContent(cas, added, held, Infinity, Infinity, looked)
  for (const hash of [...here, ...elsewhere]) held.add(hash)
  return added.length
}

/**
 * The nodes under `roots` to send: those this device has outside `held`, after asking the host (`probe`, null for
 * none) about the top of a large new graph. What the host holds whole is added to
 * `held`, which stays closed under links. Of a node this device lacks nothing is asked: it couldn't
 * send it, and the host refuses a root it lacks one of.
 */
export async function contentToPublish(
  cas: ContentToSend,
  roots: readonly string[],
  held: Set<string>,
  probe: HeldContentProbe | null,
): Promise<Pick<Walk, 'here' | 'elsewhere' | 'named'>> {
  if (probe === null) return walkContent(cas, roots, held)
  const looked: Looked = new Map(), walk = () => walkContent(cas, roots, held, Infinity, Infinity, looked)
  const top = await walkContent(cas, roots, held, CONTENT_PROBE_MIN_NODES, CONTENT_PROBE_MIN_BYTES, looked)
  if (!top.capped) return top
  // The nodes read that link others, or are large: the frontier is unknown, small leaves never pay
  const first = top.here.filter(hash => !top.leaves.has(hash))
  const firstHeld = await ask(cas, probe, first, held, looked)
  const all = await walk()
  // Second probe (at most 2 total): deeper internal subtrees revealed after the first probe
  // pruned upper branches (e.g. CoW RAM trees).
  if (firstHeld === 0 || all.here.length < CONTENT_PROBE_MIN_NODES) return all
  const asked = new Set(first), second = all.here.filter(hash => !all.leaves.has(hash) && !asked.has(hash))
  return (await ask(cas, probe, second, held, looked)) === 0 ? all : walk()
}

/**
 * The nodes under `roots` that go in the request with what names them, all of them that the host isn't known to have (`held`), as long as they are
 * few and no larger than `most` as sent. Null: they go in requests of their own. `hashes`: what the host has once it has taken them.
 */
export async function contentToInline(cas: ContentToSend, roots: readonly string[], held: ReadonlySet<string>, most: number):
  Promise<{ readonly nodes: readonly TransferredCasNode[]; readonly hashes: readonly string[]; readonly named: readonly string[] } | null> {
  let walked: Walk
  try { walked = await walkContent(cas, roots, held, MAX_INLINE_NODES) } catch { return null }
  if (walked.capped) return null
  const nodes: TransferredCasNode[] = []
  let bytes = 0, plainBytes = 0
  for (let at = 0; at < walked.here.length; at += PUBLICATION_READS) {
    const slice = walked.here.slice(at, at + PUBLICATION_READS), bodies = await cas.getTransferBodies(slice, 'deflate-raw', { unread: true })
    for (const [i, hash] of slice.entries()) {
      const read = bodies[i]!
      if (!read.ok || read.value === null) return null
      bytes += read.value.body.byteLength
      plainBytes += read.value.plainByteLength
      if (bytes > most || plainBytes > LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES) return null
      nodes.push({ hash, encoded: read.value.body, partition: 'public' })
    }
  }
  return { nodes, hashes: [...walked.here, ...walked.elsewhere], named: walked.named }
}

/** Content of which all lies in the clear in this store, the nodes that name others. */
const allOpen = new WeakMap<object, Set<string>>()

/**
 * Of `hashes` and all below them, one that would have to go out openly and is private on this device; `sealed`: also one that is not here, and that a private domain
 * names. It goes only as far down as nobody has looked yet and the service doesn't have, and in a large tree also not below what the log names in the clear.
 */
export async function privateBelow(claimed: LogSessionDerivationsAccess['claimed'], hashes: readonly string[], sealed = false): Promise<string | undefined> {
  const { hostHolds, states } = claimed, cas = claimed.cas()
  if (cas === undefined) return undefined
  let known = allOpen.get(cas)
  if (known === undefined) allOpen.set(cas, known = new Set())
  const open = known, passed = { has: (hash: string) => hostHolds.has(hash) || open.has(hash) }
  if (hashes.every(hash => passed.has(hash))) return undefined
  const looked: Looked = new Map()
  let walked = await walkContent(cas, hashes, passed, MAX_INLINE_NODES, 512 * 1024, looked)
  if (walked.capped) {
    const named = (await states.content()).named()
    walked = await walkContent(cas, hashes, { has: hash => passed.has(hash) || named.has(hash) }, Infinity, Infinity, looked)
  }
  const { here, leaves, elsewhere } = walked
  if (elsewhere.length === 0) { for (const hash of here) if (!leaves.has(hash)) open.add(hash); return undefined }
  const own = await Promise.all(elsewhere.map(hash => cas.getRaw(hash, 'private'))), asked = sealed ? elsewhere : elsewhere.filter((_, i) => own[i] !== null)
  return asked.length === 0 ? undefined : (await states.content()).foreign(asked)
}

/** The nodes a host named as nowhere to be found when it refused roots (`putContent`), or null when it refused for another reason. */
export function namedMissing(error: unknown): readonly string[] | null {
  const said = /CONTENT_UNAVAILABLE:([0-9a-f]{64}(?:,[0-9a-f]{64})*)/u.exec(error instanceof Error ? error.message : '')?.[1]
  return said?.split(',') ?? null
}
