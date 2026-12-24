import { NegentropyReconciler, type NegentropyItem, type NegentropyMessage } from '@chronolog/kernel'
import type { SignedHostRequest } from './datalog-authority.js'
import type { WholeKey } from './log-keys.js'
import type { StoredLogEntry } from './log-session-types.js'
import type { LogSession } from './log-session.js'
import { PULL_PAGE_ENTRIES } from './log-session-wire-limits.js'

/** Rounds one reconciliation runs at most. */
const MAX_NEGENTROPY_ROUNDS = 64

export interface LogSessionReconcileAccess {
  readonly host: LogSession['host']
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  readonly logId: LogSession['logId']
  readRequest(): SignedHostRequest<null>
}

/** Those of the entries of `domain` with these names that the service has. */
export async function entriesNamed(session: LogSessionReconcileAccess, domain: string, wanted: readonly string[]): Promise<{ readonly entries: StoredLogEntry[]; readonly keys: WholeKey[] }> {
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

/** How a copy of a domain and a host's differ (`compareWithHost`). */
export interface HostDifference {
  /** Copies here that the host lacks. */
  readonly lacked: ReadonlySet<string>
  /** Copies there that are missing here. */
  readonly missing: ReadonlySet<string>
  /** Where that host's store ended before they were compared: with what is `missing`, whoever pulls from here has all of it. */
  readonly next: string
}

/** Compare the entries of `domain` that are here with a host's, by date and name (`LogService.reconcileUnsequenced`). One round where both are equal. */
export async function compareWithHost(session: LogSessionReconcileAccess, domain: string, items: readonly NegentropyItem[]): Promise<HostDifference> {
  if (session.host === null) throw new Error('SESSION_NO_HOST')
  const here = new NegentropyReconciler(items), lacked = new Set<string>(), missing = new Set<string>()
  let next: string | null = null
  let msg: NegentropyMessage | null = here.initiate()
  for (let round = 0; msg !== null; round++) {
    if (round === MAX_NEGENTROPY_ROUNDS) throw new Error(`RECONCILE_UNFINISHED: ${domain} differs in more places than ${MAX_NEGENTROPY_ROUNDS} rounds find`)
    const sent = msg, answer = await session.withHostClock(() => session.host!.reconcileUnsequenced(session.logId, domain, sent, { reader: session.readRequest() }))
    next ??= answer.next
    for (const id of answer.needIds) lacked.add(id)
    for (const id of answer.haveIds) missing.add(id)
    if (answer.nextMessage === null) break
    const mine = here.reconcile(answer.nextMessage)
    for (const id of mine.haveIds) lacked.add(id)
    for (const id of mine.needIds) missing.add(id)
    msg = mine.nextMessage
  }
  return { lacked, missing, next: next! }
}
