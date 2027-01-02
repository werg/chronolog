import { entryRow, type OuterEntry, signerKeys } from './entry-log.js'
import type { KeyOf, WholeKey } from './log-keys.js'
import type { DomainRecord, GivenEntry, PendingEntry, StoredLogEntry } from './log-session-types.js'
import { errorMessage } from './log-session-wire-limits.js'
import { type PrincipalId, throwHostFault } from '@chronolog/canonical'
import { type LogEntry, readEntry } from '@chronolog/kernel'

/** One to store, read: with the keys of who signed it, and what it says, if everybody may know. */
export type NewEntry = Omit<PendingEntry, 'pendingIndex' | 'wants'>

/** What somebody gave, read; nothing of it is checked yet but its form. `holds`: whether its signatures do. */
export interface ReadEntry { readonly row: StoredLogEntry; readonly outer: OuterEntry; readonly said: LogEntry | null; readonly keys: readonly WholeKey[] }

/** Whose signatures a given entry has. `keyOf`: the keys that came beside it and those the log has. */
export interface GivenSigners {
  readonly outer: OuterEntry
  readonly keyOf: KeyOf
  readonly holds: () => boolean
  /** It came without some key, and with those here it doesn't hold: either the key isn't here or the signature is wrong. Nobody is told which. */
  readonly needsKey: () => boolean
}

export const KEY_NEEDED = Object.freeze({ ok: false, code: 'KEY_NEEDED', reason: 'it does not hold without the keys of those who signed it: give them with it' } as const)

export const suspended = (id: PrincipalId) => ({ ok: false, code: 'PRINCIPAL_SUSPENDED', reason: `Principal ${id.slice(0, 12)} is suspended on this service` } as const)

/** What somebody gave, read and found to belong in `spec`'s domain; nothing of it is checked yet but its form. */
export function readGiven(logId: string, spec: DomainRecord, { entry }: GivenEntry, signers: GivenSigners | null): { readonly ok: false; readonly code: 'ENTRY_INVALID'; readonly reason: string } | ReadEntry {
  try {
    const { row, outer } = entryRow(logId, spec, entry)
    return { row, outer, said: 'sealing' in outer.entry ? null : readEntry(outer.entry, outer), keys: signerKeys([entry], signers!.keyOf) }
  } catch (err) { throwHostFault(err); return { ok: false, code: 'ENTRY_INVALID', reason: errorMessage(err) } }
}
