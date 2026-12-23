import { NegentropyReconciler, type NegentropyMessage } from '@chronolog/kernel'
import type { HostRequestAction, SignedHostRequest } from './datalog-authority.js'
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
  request<B>(action: HostRequestAction, logId: string, body: B): SignedHostRequest<B>
  ingestEntries(domain: string, entries: readonly StoredLogEntry[]): Promise<{ added: number; locked: boolean }>
  rebuildDomainEngine(domain: string): Promise<void>
}

/** Those of the entries of `domain` with these names that the service has. */
export async function entriesNamed(session: Pick<LogSessionReconcileAccess, 'host' | 'withHostClock' | 'logId' | 'request'>, domain: string, wanted: readonly string[]): Promise<StoredLogEntry[]> {
  const out: StoredLogEntry[] = []
  for (let names = wanted; names.length > 0;) {
    const asked = names.slice(0, PULL_PAGE_ENTRIES)
    const given = await session.withHostClock(() => session.host!.entriesNamed(session.logId, domain, asked, { reader: session.request('pull', session.logId, { domain }) }))
    out.push(...given)
    // What a full answer left out is asked for again. After one with nothing new the rest isn't there
    const had = new Set(given.map(e => e.factId)), rest = names.filter(name => !had.has(name))
    names = rest.length < names.length ? rest : names.slice(asked.length)
  }
  return out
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
      reader: session.request('pull', session.logId, { domain }),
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

  const {added:downloaded} = await session.ingestEntries(domain, await entriesNamed(session, domain, [...needFromHost]))
  if (downloaded > 0) {
    await session.rebuildDomainEngine(domain)
  }
  return { rounds, downloaded, hostMissingIds: [...hostNeeds], complete: msg === null }
}
