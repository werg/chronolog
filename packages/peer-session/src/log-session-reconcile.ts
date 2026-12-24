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

/** What is here of a domain, to compare. */
export interface CopyHere {
  readonly items: readonly NegentropyItem[]
  /** Where this copy starts from a signed state: what is dated before isn't here, and isn't missing. */
  readonly fromMs?: number
}

/** How a copy and a host's differ (`compareWithHost`). */
export interface HostDifference {
  /** By domain, copies here that the host lacks. */
  readonly lacked: ReadonlyMap<string, ReadonlySet<string>>
  /** By domain, copies there that are missing here. */
  readonly missing: ReadonlyMap<string, ReadonlySet<string>>
  /** Where that host's store ended before they were compared: with what is `missing`, whoever pulls from here has all of it. */
  readonly next: string
}

/** Compare what is here of these domains with a host's, by date and name (`LogService.compareCopies`). One request where both are equal. */
export async function compareWithHost(session: LogSessionReconcileAccess, here: ReadonlyMap<string, CopyHere>): Promise<HostDifference> {
  if (session.host === null) throw new Error('SESSION_NO_HOST')
  const sets = new Map([...here].map(([domain, { items }]) => [domain, new NegentropyReconciler(items)]))
  const lacked = new Map([...here.keys()].map(domain => [domain, new Set<string>()])), missing = new Map([...here.keys()].map(domain => [domain, new Set<string>()]))
  let messages = Object.fromEntries([...here].map(([domain, { fromMs }]): [string, NegentropyMessage] => [domain, sets.get(domain)!.initiate(fromMs)])), next: string | null = null
  for (let round = 0; Object.keys(messages).length > 0; round++) {
    if (round === MAX_NEGENTROPY_ROUNDS) throw new Error(`COMPARE_UNFINISHED: ${Object.keys(messages).join(', ')} in more places than ${MAX_NEGENTROPY_ROUNDS} rounds find`)
    const sent = messages, answer = await session.withHostClock(() => session.host!.compareCopies(session.logId, sent, { reader: session.readRequest() }))
    next ??= answer.next
    messages = {}
    for (const domain of Object.keys(sent)) {
      const { needIds, haveIds, nextMessage } = answer.domains[domain]!, lacks = lacked.get(domain)!, misses = missing.get(domain)!
      for (const id of needIds) lacks.add(id)
      for (const id of haveIds) misses.add(id)
      if (nextMessage === null) continue
      const mine = sets.get(domain)!.reconcile(nextMessage)
      for (const id of mine.haveIds) lacks.add(id)
      for (const id of mine.needIds) misses.add(id)
      if (mine.nextMessage !== null) messages[domain] = mine.nextMessage
    }
  }
  return { lacked, missing, next: next ?? '' }
}
