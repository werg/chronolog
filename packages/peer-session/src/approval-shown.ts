/** Rows of a log that the page shows to the approval window (docs/SHOWN.md): what the window says about them comes from the log's own signers, not from the page. */
import { hexToBytes } from '@chronolog/canonical'
import { encodeKernelCbor, shownPart, type GivenRow } from '@chronolog/kernel'
import { checkShown } from '@chronolog/state-tree/shown'
import { NotShown } from './approval-window.js'
import type { ShownWithKeys } from './log-session-types.js'

/**
 * What stands in `domain` of the log `logId`, by what `LogApplicationSession.show` gave the page there (without `as`, so it begins at the log's id). `throughMs`: up to when
 * enough of its signers say so. A page may show an older state than there is now: only go by what stays as it is, or by what the log checks again.
 */
export function checkedRows(shown: unknown, logId: string, domain: string): { readonly throughMs: number; readonly rows: readonly GivenRow[] } {
  try {
    const { rows: [part, ...more], keys } = shown as ShownWithKeys
    if (part === undefined || more.length > 0 || typeof part.of === 'string') throw new Error('one part, of a log that introduces itself')
    // Encoded here, so the page can't change it any more
    const { given, takes } = checkShown(encodeKernelCbor([shownPart(0, { ...part, of: [hexToBytes(logId), domain] }), keys]), null)
    if (takes.length > 0 || given.by === null) throw new Error('nothing is taken here')
    return { throughMs: given.by.throughMs, rows: given.rows }
  } catch { throw new NotShown('The page shows something of this log that its signers don\'t vouch for. Nothing was approved.') }
}
