/** So many entries of one member of one day, by the dates they have, may come to nothing in a domain where programs decide themselves what a key may do. */
export const SPARED = { entries: 256, spanMs: 86_400_000 } as const

/**
 * What came of the entries that members write for batch programs (docs/BATCH_PROGRAMS.md#what-members-send). Theirs are kept without a trial, so that a payment
 * gets through while nobody is there who can judge it. That holds for so many that came to nothing: past `SPARED` the next one is treated like that of a key without a right.
 * Counted by the entries' own dates, so that whoever dates back gains nothing, and a device that starts again counts the same.
 */
export class SparedEntries {
  /** By domain, member and day, the entries of which nothing is known to have come. */
  readonly #open = new Map<string, Set<string>>()
  readonly #of = new Map<string, string>()

  #name(domain: string, by: string, atMs: number): string { return `${domain} ${by} ${Math.floor(atMs / SPARED.spanMs)}` }

  note(domain: string, by: string, atMs: number, id: string): void {
    const name = this.#name(domain, by, atMs), open = this.#open.get(name) ?? new Set<string>()
    this.#open.set(name, open.add(id))
    this.#of.set(`${domain} ${id}`, name)
  }
  /** Something came of these. */
  came(domain: string, ids: Iterable<string>): void {
    for (const id of ids) {
      const at = `${domain} ${id}`, name = this.#of.get(at)
      if (name === undefined) continue
      this.#of.delete(at)
      const open = this.#open.get(name)!
      open.delete(id)
      if (open.size === 0) this.#open.delete(name)
    }
  }
  /**
   * Whether this member has none left on that day. `cameOf`, for whoever isn't told of each (`came`): whether something came of one, undefined where that isn't
   * known yet. `sure`: only those count of which it is known that nothing came.
   */
  spent(domain: string, by: string, atMs: number, cameOf?: (id: string) => boolean | undefined, sure = false): boolean {
    const open = this.#open.get(this.#name(domain, by, atMs))
    if (open === undefined || open.size < SPARED.entries) return false
    if (cameOf === undefined) return true
    let nothing = 0
    const came: string[] = []
    for (const id of open) { const did = cameOf(id); if (did === true) came.push(id); else if (did === false || !sure) nothing++ }
    this.came(domain, came)
    return nothing >= SPARED.entries
  }
}
