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
  /** The nodes this device has, breadth first, each after one that links it. */
  readonly here: readonly string[]
  /** Those of them that link nothing: they are never worth asking about. */
  readonly leaves: ReadonlySet<string>
  /** Nodes it only knows by a link. It can't send them, so whether the host has them is for the host to say. */
  readonly elsewhere: readonly string[]
  /** Whether there were more than `cap` nodes here. */
  readonly capped: boolean
}

/** Breadth first under `roots`, never into `except`, up to `cap` nodes that are here. */
export async function walkContent(cas: Pick<ContentToSend, 'get'>, roots: readonly string[], except: ReadonlySet<string>, cap = Infinity, partition: CasPartition | 'any' = 'any'): Promise<Walk> {
  const todo: string[] = [], here: string[] = [], elsewhere: string[] = []
  const seen = new Set<string>()
  const leaves = new Set<string>()
  for (const hash of roots) if (HEX32.test(hash) && !except.has(hash) && !seen.has(hash)) { seen.add(hash); todo.push(hash) }
  for (let at = 0; at < todo.length;) {
    // Read a known frontier together. Append links in traversal order even when reads
    // finish out of order, and drain the batch before propagating the first failure.
    const frontier = todo.slice(at, at + PUBLICATION_READS)
    const results = await Promise.allSettled(frontier.map(hash => cas.get(hash, partition, { cache: false })))
    for (const result of results) {
      if (result.status === 'rejected') throw result.reason
      const hash = todo[at++]!
      const node = result.value
      if (node === null) { elsewhere.push(hash); continue }
      if (here.length >= cap) return { here, leaves, elsewhere, capped: true }
      here.push(hash)
      if (node.links.length === 0) leaves.add(hash)
      for (const link of node.links) if (!except.has(link) && !seen.has(link)) { seen.add(link); todo.push(link) }
    }
  }
  return { here, leaves, elsewhere, capped: false }
}

/**
 * Ask about `candidates` (one request's worth) and add what the host holds whole to `held`,
 * with what this device knows under it: `held` stays closed under links, so no other path into a
 * held graph sends a node of it. Returns how many nodes the host said it holds.
 */
async function ask(cas: ContentToSend, probe: HeldContentProbe, candidates: readonly string[], held: Set<string>): Promise<number> {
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
  const { here, elsewhere } = await walkContent(cas, added, held)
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
): Promise<Pick<Walk, 'here' | 'elsewhere'>> {
  if (probe === null) return walkContent(cas, roots, held)
  const top = await walkContent(cas, roots, held, CONTENT_PROBE_MIN_NODES)
  if (!top.capped) return top
  // The nodes read that link others: the frontier is unknown, leaves never pay
  const first = top.here.filter(hash => !top.leaves.has(hash))
  const firstHeld = await ask(cas, probe, first, held)
  const all = await walkContent(cas, roots, held)
  // Second probe (at most 2 total): deeper internal subtrees revealed after the first probe
  // pruned upper branches (e.g. CoW RAM trees).
  if (firstHeld === 0 || all.here.length < CONTENT_PROBE_MIN_NODES) return all
  const asked = new Set(first), second = all.here.filter(hash => !all.leaves.has(hash) && !asked.has(hash))
  return (await ask(cas, probe, second, held)) === 0 ? all : walkContent(cas, roots, held)
}

/** The nodes a host named as nowhere to be found when it refused roots (`putContent`), or null when it refused for another reason. */
export function namedMissing(error: unknown): readonly string[] | null {
  const said = /CONTENT_UNAVAILABLE:([0-9a-f]{64}(?:,[0-9a-f]{64})*)/u.exec(error instanceof Error ? error.message : '')?.[1]
  return said?.split(',') ?? null
}

/**
 * What a host named as missing of one publication, or of one entry's content. Its word on that beats everything else it said: they are sent, with what
 * this device has under them, until it is content. It ends when the host names a node a second time, one that doesn't lie under
 * `roots`, or one that is nowhere. So a host that lies gets no more out of a device than the content it was offered, and each node once more.
 */
export class NamedContent {
  /** What was sent since. */
  readonly #given = new Set<string>()
  /** What lies under the roots as far as it was looked at, and what of it is still to be opened. */
  readonly #under: Set<string>
  #open: string[]

  /** `fetch` brings the nodes it is given alone, never what they link: a host may serve what it doesn't hold for the log, or a peer has it. */
  constructor(readonly cas: ContentToSend, roots: readonly string[], readonly fetch: (hashes: readonly string[]) => Promise<unknown>) {
    this.#under = new Set(roots)
    this.#open = [...this.#under]
  }

  /** The nodes to send now that the host named these, or why it is over. */
  async take(hashes: readonly string[], probe: HeldContentProbe): Promise<readonly string[] | { readonly why: string }> {
    if (hashes.length === 0) return { why: 'the service names no node' }
    const again = hashes.find(hash => this.#given.has(hash))
    if (again !== undefined) return { why: `this device sent ${again} and it is named again` }
    const strange = await this.#outside(hashes)
    if (strange !== undefined) return { why: `${strange} does not lie under what was declared` }
    const lacking: string[] = []
    for (const hash of hashes) {
      if (await this.cas.get(hash, 'public', { cache: false }) !== null) continue
      if (await this.cas.get(hash, 'any', { cache: false }) !== null) return { why: `this device keeps ${hash} as private content, which never goes out openly` }
      lacking.push(hash)
    }
    if (lacking.length > 0) {
      const { here, failed } = await this.#bring(lacking), gone = lacking.find(hash => !here.includes(hash))
      if (gone !== undefined) return { why: `this device lacks ${gone} too, and found it nowhere${failed}` }
    }
    // Asked once what it holds of a large graph below them, as always. A host that then names something else gave a wrong answer
    const { here } = await contentToPublish(this.cas, hashes, new Set(this.#given), this.#given.size > 0 ? null : probe)
    for (const hash of here) this.#given.add(hash)
    return here
  }

  /** The first of `hashes` that no root leads to. Goes only as far down as it takes to find them all, and fetches a node on the way only when those here lead to nothing more. */
  async #outside(hashes: readonly string[]): Promise<string | undefined> {
    let away: string[] = []
    for (;;) {
      const strange = hashes.find(hash => !this.#under.has(hash))
      if (strange === undefined) { this.#open.push(...away); return undefined }
      if (this.#open.length === 0) {
        const got = away.length === 0 ? [] : (await this.#bring(away.slice(0, PUBLICATION_READS))).here
        // Those that are nowhere lead nowhere
        away = away.slice(PUBLICATION_READS)
        if (got.length === 0 && away.length === 0) return strange
        this.#open.push(...got)
      }
      const some = this.#open.splice(0, PUBLICATION_READS)
      for (const [i, node] of (await Promise.all(some.map(hash => this.cas.get(hash, 'any', { cache: false })))).entries()) {
        if (node === null) away.push(some[i]!)
        for (const link of node?.links ?? []) if (!this.#under.has(link)) { this.#under.add(link); this.#open.push(link) }
      }
    }
  }

  /** Fetch these nodes alone. Which of them are here now, and why not all. */
  async #bring(hashes: readonly string[]): Promise<{ readonly here: readonly string[]; readonly failed: string }> {
    let failed = ''
    try { await this.fetch(hashes) } catch (error) { failed = ` (${error instanceof Error ? error.message : String(error)})` }
    const nodes = await Promise.all(hashes.map(hash => this.cas.get(hash, 'any', { cache: false })))
    return { here: hashes.filter((_, i) => nodes[i] !== null), failed }
  }
}
