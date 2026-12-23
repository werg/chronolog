import { epochKeyCommitment } from '@chronolog/crypto'
import type { ContentAddressedStore } from '@chronolog/records'
import { decodeEntry, readEntry } from '@chronolog/kernel'
import { contentOf } from './log-programs.js'
import { domainFactKey, AUTHORITY_DOMAIN, prepareAuthorityHooks } from './datalog-authority.js'
import { evaluateLogAuthority } from './log-entries.js'
import type { KeptEntry } from './entry-log.js'
import type { LogSessionStore } from './log-session-store.js'
import { type GroupLockbox, sealGroupLockbox } from './log-session-identity.js'
import type { DomainRecord, DomainLogGenesis } from './log-session-types.js'
import {signHostRequest, type HostRequestAction, type SignedHostRequest} from './datalog-authority.js'
import {RESTORE_PAGE_ENTRIES} from './log-session-wire-limits.js'
import type {LogServiceApi} from './log-service-runtime.js'
import type {GivenEntry,RestoreStep,StoredLogEntry} from './log-session-types.js'
import { LOG_HISTORY_FORMAT, LOG_HISTORY_MAX_ENTRIES, LOG_HISTORY_MAX_FACTS, type LogHistoryRequest, type LogHistoryFact, type LogHistoryExport, historyFailure, HISTORY_FACT_ID } from './log-session-history.js'
import { errorMessage } from './log-session-wire-limits.js'
import type { LogSession } from './log-session.js'
import { asSent, keysById, shownOpenly, signerKeys, type EntryLogs, type KeptEntry, type KeyOf } from './entry-log.js'
import type { WholeKey } from './log-keys.js'

export interface LogSessionRecoveryAccess {
  readonly store: LogSessionStore | null
  readonly genesis: DomainLogGenesis | null
  readonly host: LogSession['host']
  logGenesis(): Promise<DomainLogGenesis>
  readonly domainSpecs: Map<string, DomainRecord>
  readonly entries: EntryLogs
  readonly keyOf: KeyOf
  /** Note durably that somebody gets these. */
  handOut(domain: string, factIds: readonly string[]): Promise<ReadonlySet<string>>
  readonly logId: LogSession['logId']
  unrestorable(): string | null
  syncClock(): Promise<void>
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  request<B>(action: HostRequestAction, logId: string, body: B): SignedHostRequest<B>
  readRequest(): SignedHostRequest<null>
  readonly identity: LogSession['identity']
  hostNow(): number
  readonly groupKeys: Map<string, Map<number, Uint8Array>>
  readonly pseudonymSeeds: Map<string, Uint8Array>
  readonly storeLockboxes: LogSession['storeLockboxes']
  readonly cas: ContentAddressedStore | undefined
  readonly hostHolds: Set<string>
  readonly publishContent: LogSession['publishContent']
  readonly contentGone: LogSession['contentGone']
  readonly holdFact: LogSession['holdFact']
}

/** All entries and votes in the store, whatever state this device starts from. What waits to go out isn't in the log yet, and a vote without its voter's key counts for nobody. */
async function wholeLog(session: LogSessionRecoveryAccess, store: LogSessionStore): Promise<{ readonly entries: readonly KeptEntry[]; readonly votes: ReadonlyMap<string, readonly Uint8Array[]> } | null> {
  const loaded = await store.load(() => undefined)
  if (loaded === null) return null
  const domains = [...loaded.domains.values()], waiting = new Set(loaded.outbox.map(item => item.row.copy))
  const keyed = (entry: Uint8Array): boolean => signerKeys([entry], session.keyOf).length > 0
  return {
    entries: domains.flatMap(d => d.entries).filter(e => !waiting.has(e.copy)),
    votes: new Map([...loaded.domains].map(([domain, { votes }]) => [domain, votes.filter(v => v.unchecked !== true && v.entry !== undefined && keyed(v.entry)).sort((a, b) => a.at - b.at).map(v => v.entry!)])),
  }
}

/** Export the locally held entries and the votes on their domains, by time range or id, without those the log withdrew or hid. Sealed ones named by id are shown opened. */
export async function exportHistory(session: LogSessionRecoveryAccess, request: LogHistoryRequest): Promise<LogHistoryExport> {
  const store = session.store
  if (store === null) throw historyFailure('notHeld', 'no device store keeps this log\'s history')
  // The genesis, checked against the log id, once this device took it (from its service if not yet)
  let genesis = session.genesis
  if (genesis === null && session.host !== null) genesis = await session.logGenesis().catch(() => null)
  if (genesis === null) throw historyFailure('notHeld', 'this device holds no genesis of the log yet: sync with its service first')
  await store.flush()
  const loaded = await wholeLog(session, store)
  if (!loaded) throw historyFailure('notHeld','no local history')
  const held = loaded.entries.filter(e => e.entry !== undefined && !session.contentGone(e.domain, e.id))
  const facts: LogHistoryFact[] = []
  let entries: readonly KeptEntry[]
  if ('factIds' in request) {
    if (!request.factIds.length || request.factIds.length > LOG_HISTORY_MAX_FACTS || request.factIds.some(id=>!HISTORY_FACT_ID.test(id))) throw historyFailure('request','invalid ids')
    for (const id of new Set(request.factIds)) {
      await session.holdFact(id)
      const domain = [...session.entries.known.keys()].find(d => session.entries.known.get(d)!.has(id) && !session.contentGone(d, id))
      if (domain === undefined) throw historyFailure('notHeld',id)
      await session.handOut(domain, [id])
      facts.push({ domain, ...shownOpenly(session.entries.rows(domain, id)[0]!) })
    }
    const named = new Set(request.factIds.flatMap(id => [...session.entries.known.keys()].flatMap(d => session.entries.rows(d, id).map(row => row.copy))))
    entries = held.filter(e => named.has(e.copy))
  } else {
    const {domain,fromMs=0,throughMs=Number.MAX_SAFE_INTEGER} = request
    if (!Number.isSafeInteger(fromMs) || !Number.isSafeInteger(throughMs) || fromMs < 0 || fromMs > throughMs || ![AUTHORITY_DOMAIN,...session.domainSpecs.keys()].includes(domain)) throw historyFailure('request','invalid time range')
    entries = held.filter(e=>e.domain===domain && e.at>=fromMs && e.at<=throughMs)
    if (entries.length > LOG_HISTORY_MAX_ENTRIES) throw historyFailure('request','select a narrower time range')
  }
  const domains = new Set(entries.map(e=>e.domain))
  const votes = [...new Set([AUTHORITY_DOMAIN, ...domains])].flatMap(d => loaded.votes.get(d) ?? [])
  return {format:LOG_HISTORY_FORMAT,genesis,facts,keys:signerKeys([...entries.map(e => e.entry!), ...facts.map(f => f.entry), ...votes], session.keyOf),runs:[...domains].map(domain=>({domain,entries:entries.filter(e=>e.domain===domain).map(asSent)})),...(votes.length > 0 ? {votes} : {})}
}

export interface LogHistorySource { readonly genesis: DomainLogGenesis; readonly entries: readonly StoredLogEntry[]; /** The votes on each domain, the earliest first. */ readonly votes?: ReadonlyMap<string, readonly Uint8Array[]>; /** The whole keys of who signed all of these. */ readonly keys: readonly WholeKey[] }
export async function restoreLog(params:{service:LogServiceApi; history:LogHistorySource; signer:LogSession['identity']; now?:()=>number}) {
  const {service,history,signer} = params
  const {logId} = history.genesis, keyOf = keysById(history.keys)
  const req = async(step:RestoreStep) => signHostRequest({logId,to:service.address,action:'restore_log',body:{step},signer,issuedAtMs:params.now?.() ?? (await service.info()).nowMs})
  await service.beginRestore({genesis:history.genesis,request:await req('begin')})
  for (const domain of new Set(history.entries.map(e=>e.domain))) {
    const rows = history.entries.filter(e=>e.domain===domain)
    for(let i=0;i<rows.length;i+=RESTORE_PAGE_ENTRIES) {
      const entries = rows.slice(i,i+RESTORE_PAGE_ENTRIES)
      await service.restoreRecords(logId,{domain,entries,keys:signerKeys(entries.flatMap(e => e.entry ?? []), keyOf)},await req('records'))
    }
  }
  // Before it opens: a service that votes itself goes on after its own last vote, which it no longer knows of
  for (const [domain, votes] of history.votes ?? []) {
    for (let i = 0; i < votes.length; i += RESTORE_PAGE_ENTRIES) {
      const page = votes.slice(i, i + RESTORE_PAGE_ENTRIES)
      await service.restoreRecords(logId, { domain, votes: page, keys: signerKeys(page, keyOf) }, await req('records'))
    }
  }
  await service.completeRestore(logId, await req('complete'))
  return {entries:history.entries.length}
}

/** Only signed declarations authorize republication. A cached root alone does not mean this replica has its public DAG. */
async function restoreDeclaredContent(session: LogSessionRecoveryAccess, entries: readonly StoredLogEntry[], gone: ReadonlySet<string>): Promise<void> {
  session.hostHolds.clear()
  const cas = session.cas
  if (!cas) return
  const roots = new Set<string>()
  for (const entry of entries) {
    if (gone.has(domainFactKey(entry.domain, entry.id))) continue
    for (const hash of entry.entry === undefined ? [] : contentOf(entry)) roots.add(hash)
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

/** Restore the locally held entries and votes onto a service, as an owner or admin of the log. Checkpoints, other recipients’ lockboxes and exported views are not reconstructed. */
export async function restoreHost(session: LogSessionRecoveryAccess): Promise<{ readonly restored: boolean; readonly entries: number; readonly lockboxes: number }> {
  const host = session.host
  if (host === null) throw new Error('SESSION_NO_HOST')
  try {
    await session.withHostClock(() => host.genesisOf(session.logId, { reader: session.readRequest() }))
    return { restored: false, entries: 0, lockboxes: 0 }
  } catch (err) {
    if (!errorMessage(err).startsWith('LOG_NOT_FOUND')) throw err
  }
  const why = session.unrestorable()
  if (why !== null) throw new Error(`RESTORE_HISTORY_INCOMPLETE: ${why}`)
  const store = session.store!
  await store.flush()
  const loaded = (await wholeLog(session, store))!
  // What the log withdrew or hid goes back without its body
  const entries = loaded.entries.map(e => { const { entry, ...stub } = asSent(e); return entry === undefined || session.contentGone(e.domain, e.id) ? stub : { ...stub, entry } })
  const signed = [...entries.flatMap(e => 'entry' in e ? e.entry : []), ...[...loaded.votes.values()].flat()]
  const history: LogHistorySource = {genesis:session.genesis!,entries,keys:signerKeys(signed, session.keyOf),votes:loaded.votes}
  await session.syncClock()
  const res = await session.withHostClock(() => restoreLog({ service: host, history, signer: session.identity, now: () => session.hostNow() }))
  // A sibling may have persisted a withdrawal this session has not polled yet. Use the cut we restored.
  const authority = history.entries.flatMap(e => e.domain === AUTHORITY_DOMAIN && e.entry !== undefined ? [readEntry(decodeEntry(e.entry))] : [])
  await prepareAuthorityHooks({ entries: authority })
  const { registers } = evaluateLogAuthority(history.genesis, authority)
  await restoreDeclaredContent(session, history.entries, new Set([...registers.withdrawn.keys(), ...registers.hidden.keys()]))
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
        recipientHex: session.identity.publicKeyHex,
        recipientWrapPublicKey: session.identity.wrapPublicKey,
        ...(pseudonymSeed !== undefined ? { pseudonymSeed } : {}),
      }))
    }
  }
  for (let i = 0; i < lockboxes.length; i += 64) await session.storeLockboxes(lockboxes.slice(i, i + 64))
  return { restored: true, entries: res.entries, lockboxes: lockboxes.length }
}
