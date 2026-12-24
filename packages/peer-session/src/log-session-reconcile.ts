import type { SignedHostRequest } from './datalog-authority.js'
import type { WholeKey } from './log-keys.js'
import type { StoredLogEntry } from './log-session-types.js'
import type { LogSession } from './log-session.js'
import { PULL_PAGE_ENTRIES } from './log-session-wire-limits.js'

export interface LogSessionReconcileAccess {
  readonly host: LogSession['host']
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  readonly logId: LogSession['logId']
  readRequest(): SignedHostRequest<null>
}

export interface NamedEntries { readonly entries: readonly StoredLogEntry[]; readonly keys: readonly WholeKey[] }

/** Those of the entries of `domain` with these names that the service has. */
export async function entriesNamed(session: LogSessionReconcileAccess, domain: string, wanted: readonly string[]): Promise<NamedEntries> {
  const entries: StoredLogEntry[] = [], keys: WholeKey[] = []
  for (let names = wanted; names.length > 0;) {
    const asked = names.slice(0, PULL_PAGE_ENTRIES)
    const given = await session.withHostClock(() => session.host!.entriesNamed(session.logId, domain, asked, { reader: session.readRequest() }))
    entries.push(...given.entries); keys.push(...given.keys)
    // What a full answer left out is asked for again. After one with nothing new the rest isn't there
    const had = new Set(given.entries.flatMap(e => [e.id, e.copy])), rest = names.filter(name => !had.has(name))
    names = rest.length < names.length ? rest : names.slice(asked.length)
  }
  return { entries, keys }
}
