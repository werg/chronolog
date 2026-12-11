import { NegentropyReconciler, type NegentropyMessage, type DomainSettlementStatement } from '@chronolog/kernel'
import type { HostRequestAction, SignedHostRequest } from './datalog-authority.js'
import type { StoredLogEntry } from './log-session-types.js'
import type { LogSession } from './log-session.js'

/** Rounds one reconciliation runs at most; a result with `complete: false` is continued by the next. */
const MAX_NEGENTROPY_ROUNDS = 64

export interface LogSessionReconcileAccess {
  readonly exportNegentropyItems: LogSession['exportNegentropyItems']
  readonly getKnownFactsByIds: LogSession['getKnownFactsByIds']
  readonly ingestPeerFacts: LogSession['ingestPeerFacts']
  readonly host: LogSession['host']
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  readonly logId: LogSession['logId']
  request<B>(action: HostRequestAction, logId: string, body: B): SignedHostRequest<B>
  ingestStoredEntry(domain: string, entry: StoredLogEntry, statement?: DomainSettlementStatement, deferRebuild?: boolean): Promise<'new' | 'known' | 'locked' | 'invalid' | 'withdrawn'>
  rebuildDomainEngine(domain: string): Promise<void>
}

/** Multi-round content-intrinsic Negentropy reconciliation directly between two peers (§11.1). */
export async function reconcileWithPeer(session: LogSessionReconcileAccess,
  peer: LogSession,
  domain: string,
): Promise<{ readonly rounds: number; readonly sentToPeer: number; readonly receivedFromPeer: number; readonly complete: boolean }> {
  const localRec = new NegentropyReconciler(session.exportNegentropyItems(domain))
  const peerRec = new NegentropyReconciler(peer.exportNegentropyItems(domain))

  const localNeeds = new Set<string>()
  const peerNeeds = new Set<string>()
  let msg: NegentropyMessage | null = localRec.initiate()
  let rounds = 0
  let turn: 'peer' | 'local' = 'peer'

  while (msg !== null && rounds < MAX_NEGENTROPY_ROUNDS) {
    rounds += 1
    if (turn === 'peer') {
      const res = peerRec.reconcile(msg)
      for (const id of res.haveIds) localNeeds.add(id)
      for (const id of res.needIds) peerNeeds.add(id)
      msg = res.nextMessage
      turn = 'local'
    } else {
      const res = localRec.reconcile(msg)
      for (const id of res.haveIds) peerNeeds.add(id)
      for (const id of res.needIds) localNeeds.add(id)
      msg = res.nextMessage
      turn = 'peer'
    }
  }

  const toSend = session.getKnownFactsByIds(domain, [...peerNeeds])
  const toReceive = peer.getKnownFactsByIds(domain, [...localNeeds])
  const sentToPeer = await peer.ingestPeerFacts(domain, toSend)
  const receivedFromPeer = await session.ingestPeerFacts(domain, toReceive)
  // Past the round limit what was found so far is exchanged, and `complete: false` says another
  // reconciliation finds the rest
  return { rounds, sentToPeer, receivedFromPeer, complete: msg === null }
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

  const missingEntries =
    needFromHost.size === 0
      ? []
      : await session.withHostClock(() => session.host!.getEntriesByFactIds(session.logId, domain, [...needFromHost], {
          reader: session.request('pull', session.logId, { domain }),
        }))
  let downloaded = 0
  for (const entry of missingEntries) {
    if ((await session.ingestStoredEntry(domain, entry, undefined, true)) === 'new') downloaded += 1
  }
  if (downloaded > 0) {
    await session.rebuildDomainEngine(domain)
  }
  return { rounds, downloaded, hostMissingIds: [...hostNeeds], complete: msg === null }
}
