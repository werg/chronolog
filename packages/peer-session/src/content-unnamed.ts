import type { ContentAddressedStore } from '@chronolog/records'

/** What is read of an image that is here in part, to know what else is of it. */
const MAX_READ_BYTES = 8 * 1024 * 1024

/**
 * Content that belongs to no log: the images that programs name, and all they link. A device asks for it without saying which log it
 * reads (`LogServiceApi.getContent` with null), from whoever gives that. Which programs a private log runs stays with its members.
 */
export class UnnamedContent {
  readonly #hashes = new Set<string>()
  readonly #read = new Set<string>()

  get size(): number { return this.#hashes.size }
  has(hash: string): boolean { return this.#hashes.has(hash) }

  /** `hash` came, or was read: what it links is of the same image. */
  learn(hash: string, links: readonly string[]): void {
    if (this.#hashes.has(hash)) for (const link of links) this.#hashes.add(link)
  }

  /** A program names the image `root`. Of what is here of it already the links are read, from the top: its packages before anybody asks for one. */
  async root(cas: ContentAddressedStore, root: string): Promise<void> {
    this.#hashes.add(root)
    if (this.#read.has(root)) return
    this.#read.add(root)
    let bytes = 0
    const read = async (hashes: readonly string[]): Promise<string[]> => {
      const nodes = await cas.getMany(hashes, 'public', { view: true }), next: string[] = []
      for (const [i, node] of nodes.entries()) {
        if (node === null) continue
        bytes += node.bytes.byteLength
        this.learn(hashes[i]!, node.links)
        next.push(...node.links)
      }
      return next
    }
    const packages = await read([root])
    void (async () => {
      const seen = new Set<string>()
      for (let level = packages; level.length > 0;) {
        const next: string[] = []
        for (let i = 0; i < level.length && bytes < MAX_READ_BYTES; i += 64) next.push(...await read(level.slice(i, i + 64)))
        level = next.filter(hash => !seen.has(hash) && seen.add(hash) !== undefined)
      }
    })().catch(() => { this.#read.delete(root) })
  }
}
