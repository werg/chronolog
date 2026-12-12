import { epochKeyCommitment } from '@chronolog/crypto'
import type { ContentAddressedStore } from '@chronolog/records'
import { declaredContent } from './log-programs.js'
import type { SignedFact } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { evaluateNotaryAuthority, type NotaryReceipt } from './log-notary.js'
import type { LogSessionStore } from './log-session-store.js'
import { type GroupLockbox, sealGroupLockbox } from './log-session-identity.js'
import type { DomainSpec, DomainLogGenesis } from './log-session-types.js'
import {signHostRequest} from './datalog-authority.js'
import {RESTORE_PAGE_ENTRIES} from './log-session-wire-limits.js'
import type {LogServiceApi} from './log-service-runtime.js'
import type {RestoreStep,StoredLogEntry} from './log-session-types.js'
import { LOG_HISTORY_FORMAT, LOG_HISTORY_MAX_ENTRIES, LOG_HISTORY_MAX_FACTS, type LogHistoryRequest, type LogHistoryFact, type LogHistoryExport, historyFailure, HISTORY_FACT_ID } from './log-session-history.js'
import { errorMessage } from './log-session-wire-limits.js'
import type { LogSession } from './log-session.js'

export interface LogSessionRecoveryAccess {
  readonly notaryFacts: Map<string, Map<string, NotaryReceipt>>
  readonly store: LogSessionStore | null
  readonly genesis: DomainLogGenesis | null
  readonly host: LogSession['host']
  logGenesis(): Promise<DomainLogGenesis>
  readonly domainSpecs: Map<string, DomainSpec>
  readonly knownFacts: Map<string, Map<string, SignedFact>>
  readonly logId: LogSession['logId']
  unrestorable(): string | null
  syncClock(): Promise<void>
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  readonly identity: LogSession['identity']
  hostNow(): number
  readonly groupKeys: Map<string, Map<number, Uint8Array>>
  readonly pseudonymSeeds: Map<string, Uint8Array>
  readonly storeLockboxes: LogSession['storeLockboxes']
  readonly cas: ContentAddressedStore | undefined
  readonly hostHolds: Set<string>
  readonly publishContent: LogSession['publishContent']
}

/** Export the locally held signed facts and notary receipts, by time range or fact id. Sealed facts named by id disclose their plaintext. */
export async function exportHistory(session: LogSessionRecoveryAccess, request: LogHistoryRequest): Promise<LogHistoryExport> {
  const store = session.store
  if (store === null) throw historyFailure('notHeld', 'no device store keeps this log\'s history')
  // The genesis, checked against the log id, once this device took it (from its service if not yet)
  let genesis = session.genesis
  if (genesis === null && session.host !== null) genesis = await session.logGenesis().catch(() => null)
  if (genesis === null) throw historyFailure('notHeld', 'this device holds no genesis of the log yet: sync with its service first')
  await store.flush()
  const loaded = await store.load()
  if (!loaded) throw historyFailure('notHeld','no local history')
  const {received} = loaded
  const facts: LogHistoryFact[] = []
  let entries: readonly StoredLogEntry[]
  if ('factIds' in request) {
    if (!request.factIds.length || request.factIds.length > LOG_HISTORY_MAX_FACTS || request.factIds.some(id=>!HISTORY_FACT_ID.test(id))) throw historyFailure('request','invalid fact ids')
    const wanted = new Set<string>()
    for (const id of new Set(request.factIds)) {
      let found = false
      for (const [domain,known] of session.knownFacts) {
        const fact = known.get(id)
        if (!fact) continue
        const receipt = session.notaryFacts.get(domain)?.get(id)
        facts.push({domain, fact, settled: receipt ? {entryId:receipt.factId} : null})
        if (receipt) wanted.add(`${domain}:${receipt.factId}`)
        found = true; break
      }
      if (!found) throw historyFailure('notHeld',id)
    }
    entries = received.filter(e=>wanted.has(`${e.domain}:${e.factId}`))
  } else {
    const {domain,fromMs=0,throughMs=Number.MAX_SAFE_INTEGER} = request
    if (!Number.isSafeInteger(fromMs) || !Number.isSafeInteger(throughMs) || fromMs < 0 || fromMs > throughMs || ![AUTHORITY_DOMAIN,...session.domainSpecs.keys()].includes(domain)) throw historyFailure('request','invalid receipt range')
    entries = received.filter(e=>e.domain===domain && e.receipt.receivedAtMs>=fromMs && e.receipt.receivedAtMs<=throughMs)
    if (entries.length > LOG_HISTORY_MAX_ENTRIES) throw historyFailure('request','select a narrower receipt range')
  }
  return {format:LOG_HISTORY_FORMAT,genesis,facts,runs:[...new Set(entries.map(e=>e.domain))].map(domain=>({domain,entries:entries.filter(e=>e.domain===domain)}))}
}

export interface LogHistorySource { readonly genesis: DomainLogGenesis; readonly entries: readonly StoredLogEntry[] }
export async function restoreLog(params:{service:LogServiceApi; history:LogHistorySource; signer:LogSession['identity']; now?:()=>number}) {
  const {service,history,signer} = params
  const {logId} = history.genesis
  const req = async(step:RestoreStep) => signHostRequest({logId,action:'restore_log',body:{step},signer,issuedAtMs:params.now?.() ?? (await service.info()).nowMs})
  await service.beginRestore({genesis:history.genesis,request:await req('begin')})
  for (const domain of new Set(history.entries.map(e=>e.domain))) {
    const rows = history.entries.filter(e=>e.domain===domain)
    for(let i=0;i<rows.length;i+=RESTORE_PAGE_ENTRIES) await service.restoreRecords(logId,{domain,entries:rows.slice(i,i+RESTORE_PAGE_ENTRIES)},await req('records'))
  }
  await service.completeRestore(logId,await req('complete'))
  return {entries:history.entries.length}
}

/** Only signed declarations authorize republication. A cached root alone does not mean this replica has its public DAG. */
async function restoreDeclaredContent(session: LogSessionRecoveryAccess, entries: readonly StoredLogEntry[], withdrawn: ReadonlySet<string>): Promise<void> {
  session.hostHolds.clear()
  const cas = session.cas
  if (!cas) return
  const roots = new Set<string>()
  for (const entry of entries) {
    if (withdrawn.has(entry.factId)) continue
    for (const hash of entry.publicFact ? declaredContent(entry.publicFact) : entry.encryptedEnvelope?.content ?? []) roots.add(hash)
  }
  for (const root of roots) {
    const pending = [root], visited = new Set<string>()
    let complete = true
    while (pending.length) {
      const hash = pending.pop()!
      if (visited.has(hash) || session.hostHolds.has(hash)) continue
      visited.add(hash)
      const node = await cas.get(hash, 'public', { cache: false })
      if (!node) { complete = false; break }
      for (const child of node.links) pending.push(child)
    }
    if (complete) await session.publishContent([root])
  }
}

/** Restore the locally held verified entries onto a service with the genesis notary key. Checkpoints, other recipients’ lockboxes and exported views are not reconstructed. */
export async function restoreHost(session: LogSessionRecoveryAccess): Promise<{ readonly restored: boolean; readonly entries: number; readonly lockboxes: number }> {
  const host = session.host
  if (host === null) throw new Error('SESSION_NO_HOST')
  try {
    await host.genesisOf(session.logId)
    return { restored: false, entries: 0, lockboxes: 0 }
  } catch (err) {
    if (!errorMessage(err).startsWith('LOG_NOT_FOUND')) throw err
  }
  const why = session.unrestorable()
  if (why !== null) throw new Error(`RESTORE_HISTORY_INCOMPLETE: ${why}`)
  const store = session.store!
  await store.flush()
  const history: LogHistorySource = {genesis:session.genesis!,entries:(await store.load())!.received}
  await session.syncClock()
  const res = await session.withHostClock(() => restoreLog({ service: host, history, signer: session.identity, now: () => session.hostNow() }))
  // A sibling may have persisted a withdrawal this session has not polled yet. Use the cut we restored.
  const { registers } = evaluateNotaryAuthority(history.genesis, history.entries.filter(e => e.domain === AUTHORITY_DOMAIN))
  await restoreDeclaredContent(session, history.entries, registers.withdrawn)
  // This device's own lockboxes, for every epoch key it holds that the log lists
  const lockboxes: GroupLockbox[] = []
  for (const [group, byEpoch] of session.groupKeys) {
    const commitments = registers.groups.get(group)?.commitments
    for (const [epoch, key] of byEpoch) {
      if (commitments?.get(epoch) !== epochKeyCommitment(key)) continue
      const pseudonymSeed = session.pseudonymSeeds.get(`${group}@${epoch}`)
      lockboxes.push(await sealGroupLockbox({
        logId: session.logId,
        group,
        epoch,
        epochKey: key,
        recipientPublicKeyHex: session.identity.publicKeyHex,
        recipientWrapPublicKey: session.identity.wrapPublicKey,
        ...(pseudonymSeed !== undefined ? { pseudonymSeed } : {}),
      }))
    }
  }
  for (let i = 0; i < lockboxes.length; i += 64) await session.storeLockboxes(lockboxes.slice(i, i + 64))
  return { restored: true, entries: res.entries, lockboxes: lockboxes.length }
}
