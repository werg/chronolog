/**
 * The key a person makes ids with for things that are done once (docs/AUTHORITY_MODEL.md §12). All their
 * devices have it, and it stays when a device leaves. It changes only when somebody else may have it:
 *
 *     closed    no service holds the person's keys any more. What ends within 33 days may be on its way
 *               under the old key, so the new one counts for what ends after that.
 *     lost      all other devices are lost. The new one counts at once.
 */
export interface OnceChange {
  readonly why: 'closed' | 'lost'
  readonly fromMs: number
}

/** Longer than any name for something done once may last. */
export const ONCE_CLOSES_MS = 33 * 24 * 60 * 60 * 1000

/** The number of the key, from 1, for something `person` does at `atMs` that ends at `ends` (null: never). Whoever names another one is refused. */
export function onceKeyAt(registers: { readonly onceChanges: ReadonlyMap<string, readonly OnceChange[]> }, person: string, ends: number | null, atMs: number): number {
  const changes = registers.onceChanges.get(person) ?? []
  return 1 + changes.findLastIndex(({ why, fromMs }) => (why === 'closed' && ends !== null ? ends > fromMs : atMs >= fromMs)) + 1
}
