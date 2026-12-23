/**
 * What an importing device sends to move a delegation import to a newer cut: the view's changes
 * since the cut the import holds (`readExportedView` with `since`, O(changed)), split into facts
 * of bounded size. Every fact but the last is `partial`; the last completes the cut, and the
 * authority checks the changed tree's root against the one the source sequencer signed.
 */
import { decodeUtf8 } from '@chronolog/canonical'
import {
  delegationGrantKey,
  delegationViewChanges,
  parseDelegationViewEntry,
  type DelegationGrant,
  type DelegationViewChanges,
  type ImportRegister,
} from './datalog-authority.js'
import type { ExportedViewPage, LogServiceApi } from './log-session.js'

/** Bytes of grant keys one import fact carries at most: a larger change spans several (`partial`). */
export const DELEGATION_IMPORT_FACT_BYTES = 512 * 1024

const keySize = (key: string): number => (key.startsWith('account:') ? key.length : key.length / 2)

/** Split `changes` into facts of at most `DELEGATION_IMPORT_FACT_BYTES`, all but the last `partial`. */
export function chunkDelegationChanges(changes: DelegationViewChanges, maxBytes = DELEGATION_IMPORT_FACT_BYTES): DelegationViewChanges[] {
  const out: { set: DelegationGrant[]; removed: string[] }[] = [{ set: [], removed: [] }]
  let bytes = 0
  const room = (size: number): { set: DelegationGrant[]; removed: string[] } => {
    let last = out[out.length - 1]!
    if (bytes + size > maxBytes && last.set.length + last.removed.length > 0) {
      last = { set: [], removed: [] }
      out.push(last)
      bytes = 0
    }
    bytes += size
    return last
  }
  for (const g of changes.set) room(keySize(delegationGrantKey(g)) + 16).set.push(g)
  for (const key of changes.removed) room(keySize(key)).removed.push(key)
  return out.map((c, i) => (i < out.length - 1 ? { ...c, partial: true as const } : c))
}

/**
 * The cut of delegation view `viewName` (the latest, or `cutTimeMs`) and the changes, in facts,
 * that take import `held` to it (`held` undefined: from an empty view, as a new declaration).
 * Reads only what changed when the source still serves the held cut, else the whole cut (compared
 * with the held grants here). Throws when the view is not a delegation view.
 */
export async function readDelegationImport(
  source: Pick<LogServiceApi, 'readExportedView'>,
  params: { readonly sourceLogId: string; readonly viewName: string; readonly cutTimeMs?: number; readonly held?: ImportRegister },
): Promise<{ readonly cut: ExportedViewPage; readonly facts: readonly DelegationViewChanges[] }> {
  const base = params.held?.grants
  const read = async (since: number | undefined): Promise<{ cut: ExportedViewPage; entries: ExportedViewPage['entries'][number][] }> => {
    const entries: ExportedViewPage['entries'][number][] = []
    let page = await source.readExportedView(params.sourceLogId, params.viewName, {
      ...(params.cutTimeMs !== undefined ? { cutTimeMs: params.cutTimeMs } : {}),
      ...(since !== undefined ? { since } : {}),
    })
    const cut = page
    for (;;) {
      entries.push(...page.entries)
      if (page.next === null) return { cut, entries }
      page = await source.readExportedView(params.sourceLogId, params.viewName, { cutTimeMs: cut.cutTimeMs, after: page.next, ...(since !== undefined ? { since } : {}) })
    }
  }
  if (base !== undefined && params.held !== undefined) {
    let changed: Awaited<ReturnType<typeof read>> | null = null
    try {
      changed = await read(params.held.cutTimeMs)
    } catch (err) {
      // The source no longer serves the held cut: read the whole one below
      if (!/EXPORT_VIEW_HEIGHT_NOT_FOUND/u.test(String(err))) throw err
    }
    if (changed !== null) {
      const set: DelegationGrant[] = []
      const removed: string[] = []
      for (const e of changed.entries) {
        if (e.value === null) removed.push(decodeUtf8(e.key))
        else set.push(parseDelegationViewEntry(e.key, e.value))
      }
      return { cut: changed.cut, facts: chunkDelegationChanges({ set, removed }) }
    }
  }
  const whole = await read(undefined)
  const grants = new Map<string, DelegationGrant>()
  for (const e of whole.entries) {
    const g = parseDelegationViewEntry(e.key, e.value!)
    grants.set(delegationGrantKey(g), g)
  }
  return { cut: whole.cut, facts: chunkDelegationChanges(delegationViewChanges(base ?? null, grants)) }
}
