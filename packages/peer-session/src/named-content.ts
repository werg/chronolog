/** Loaded when a host refuses content because it lacks some of it. */
import { contentToPublish, PUBLICATION_READS, type ContentToSend, type HeldContentProbe } from './log-content-probe.js'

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
