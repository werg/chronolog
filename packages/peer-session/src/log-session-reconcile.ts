import { NegentropyReconciler, type NegentropyMessage } from '@chronolog/kernel'
import type { SignedHostRequest } from './datalog-authority.js'
import type { TakenEntries } from './entry-log.js'
import type { WholeKey } from './log-keys.js'
import type { StoredLogEntry } from './log-session-types.js'
import type { LogSession } from './log-session.js'
import { PULL_PAGE_ENTRIES } from './log-session-wire-limits.js'

/** Rounds one reconciliation runs at most; a result with `complete: false` is continued by the next. */
const MAX_NEGENTROPY_ROUNDS = 64

export interface LogSessionReconcileAccess {
  readonly exportNegentropyItems: LogSession['exportNegentropyItems']
  readonly host: LogSession['host']
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  readonly logId: LogSession['logId']
  readRequest(): SignedHostRequest<null>
  ingestEntries(domain: string, entries: readonly StoredLogEntry[], keys: readonly WholeKey[]): Promise<TakenEntries>
  rebuildDomainEngine(domain: string): Promise<void>
}

/** Those of the entries of `domain` with these names that the service has. */
export async function entriesNamed(session: Pick<LogSessionReconcileAccess, 'host' | 'withHostClock' | 'logId' | 'readRequest'>, domain: string, wanted: readonly string[]): Promise<{ readonly entries: StoredLogEntry[]; readonly keys: WholeKey[] }> {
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

/** Reconcile unsequenced set with `LogService.reconcileUnsequenced` using content-intrinsic keys. */
export async function reconcileWithHost(session: LogSessionReconcileAccess,
  domain: string,
): Promise<{ readonly rounds: number; readonly downloaded: number; readonly hostMissingIds: readonly string[]; readonly complete: boolean }> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const localRec = new NegentropyReconciler(session.exportNegentropyItems(domain))
  let msg: NegentropyMessage | null = localRec.initiate()
  const needFromHost = new Set<string>()
  const hostNeeds = new Set<string>()
  let rounds = 0

  while (msg !== null && rounds < MAX_NEGENTROPY_ROUNDS) {
    rounds += 1
    const sent = msg
    const hostRes = await session.withHostClock(() => session.host!.reconcileUnsequenced(session.logId, domain, sent, {
      reader: session.readRequest(),
    }))
    for (const id of hostRes.haveIds) needFromHost.add(id)
    for (const id of hostRes.needIds) hostNeeds.add(id)
    if (hostRes.nextMessage === null) {
      msg = null
      break
    }
    const localRes = localRec.reconcile(hostRes.nextMessage)
    for (const id of localRes.needIds) needFromHost.add(id)
    for (const id of localRes.haveIds) hostNeeds.add(id)
    msg = localRes.nextMessage
  }

  const { entries, keys } = await entriesNamed(session, domain, [...needFromHost])
  const downloaded = (await session.ingestEntries(domain, entries, keys)).added.length
  if (downloaded > 0) {
    await session.rebuildDomainEngine(domain)
  }
  return { rounds, downloaded, hostMissingIds: [...hostNeeds], complete: msg === null }
}
