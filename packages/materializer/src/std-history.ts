/**
 * The refs every standard program shipped under before its current one (`std/programs/history.json`,
 * kept by `tools/compile-std-programs.mjs`). A page bound to a ref listed here runs a program a
 * newer build replaced, so an owner's device may rebind it to its own; a ref it does not list (a
 * newer build's, or a program of the page's own) it leaves alone. The history only grows: an
 * entry once listed stays, so no build forgets a ref an older one shipped.
 */

export const STD_HISTORY_FORMAT = 'chronolog-std-history/v1'

export interface StdHistoryEntry {
  /** The ref this build ships. */
  readonly current: string
  /** Every ref shipped before it, oldest first. */
  readonly superseded: readonly string[]
}

export interface StdHistory {
  readonly format: typeof STD_HISTORY_FORMAT
  readonly programs: Readonly<Record<string, StdHistoryEntry>>
}

const sorted = <T>(record: Readonly<Record<string, T>>): Record<string, T> =>
  Object.fromEntries(Object.entries(record).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))

/**
 * `history` after a build whose standard programs have `refs` (specifier -> ref): a program whose
 * ref changed lists its former one as superseded. A program no longer shipped keeps its entry.
 */
export function advanceStdHistory(history: StdHistory | null, refs: Readonly<Record<string, string>>): StdHistory {
  const programs: Record<string, StdHistoryEntry> = { ...(history?.programs ?? {}) }
  for (const [specifier, ref] of Object.entries(refs)) {
    const entry = programs[specifier]
    if (entry === undefined) {
      programs[specifier] = { current: ref, superseded: [] }
    } else if (entry.current !== ref) {
      programs[specifier] = {
        current: ref,
        superseded: entry.superseded.includes(entry.current) ? [...entry.superseded] : [...entry.superseded, entry.current],
      }
    }
  }
  return { format: STD_HISTORY_FORMAT, programs: sorted(programs) }
}

/**
 * Refuses `next` unless it keeps everything `previous` (the committed history) lists: each
 * program, each superseded ref, and the former current ref, as current or superseded.
 * Throws `STD_HISTORY_ENTRY_REMOVED` naming the first entry missing.
 */
export function checkStdHistory(previous: StdHistory | null, next: StdHistory): void {
  if (next.format !== STD_HISTORY_FORMAT) throw Object.assign(new Error(`STD_HISTORY_FORMAT:${String(next.format)}`), { code: 'STD_HISTORY_FORMAT' })
  const removed = (specifier: string, ref: string): never => {
    throw Object.assign(new Error(`STD_HISTORY_ENTRY_REMOVED:${specifier}:${ref}`), { code: 'STD_HISTORY_ENTRY_REMOVED' })
  }
  for (const [specifier, before] of Object.entries(previous?.programs ?? {})) {
    const after = next.programs[specifier]
    if (after === undefined) removed(specifier, before.current)
    for (const ref of before.superseded) if (!after!.superseded.includes(ref)) removed(specifier, ref)
    if (after!.current !== before.current && !after!.superseded.includes(before.current)) removed(specifier, before.current)
  }
}

/** Each program's superseded refs, for the generated module. */
export function supersededRefs(history: StdHistory): Record<string, readonly string[]> {
  return sorted(Object.fromEntries(Object.entries(history.programs).map(([specifier, entry]) => [specifier, entry.superseded])))
}
