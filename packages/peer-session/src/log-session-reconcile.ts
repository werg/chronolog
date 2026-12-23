import { NegentropyReconciler, type NegentropyMessage } from '@chronolog/kernel'
import type { HostRequestAction, SignedHostRequest } from './datalog-authority.js'
import type { TakenEntries } from './entry-log.js'
import type { WholeKey } from './log-keys.js'
import type { StoredLogEntry } from './log-session-types.js'
import type { LogSession } from './log-session.js'

/** Rounds one reconciliation runs at most; a result with `complete: false` is continued by the next. */
const MAX_NEGENTROPY_ROUNDS = 64

export interface LogSessionReconcileAccess {
  readonly exportNegentropyItems: LogSession['exportNegentropyItems']
  readonly host: LogSession['host']
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  readonly logId: LogSession['logId']
  request<B>(action: HostRequestAction, logId: string, body: B): SignedHostRequest<B>
  ingestEntries(domain: string, entries: readonly StoredLogEntry[], keys: readonly WholeKey[]): Promise<TakenEntries>
  rebuildDomainEngine(domain: string): Promise<void>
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

  const missing =
    needFromHost.size === 0
      ? { entries: [], keys: [] }
      : await session.withHostClock(() => session.host!.getEntriesByCopies(session.logId, domain, [...needFromHost], {
          reader: session.request('pull', session.logId, { domain }),
        }))
  const downloaded = (await session.ingestEntries(domain, missing.entries, missing.keys)).added.length
  if (downloaded > 0) {
    await session.rebuildDomainEngine(domain)
  }
  return { rounds, downloaded, hostMissingIds: [...hostNeeds], complete: msg === null }
}
