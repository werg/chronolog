import { bytesToHex } from '@chronolog/canonical'
import { epochKeyCommitment } from '@chronolog/crypto'
import type { ContentAddressedStore } from '@chronolog/records'
import { declaredContent } from './log-programs.js'
import { decodeAnyEntry, type SignedFact } from '@chronolog/kernel'
import { domainFactKey, AUTHORITY_DOMAIN, prepareAuthorityHooks } from './datalog-authority.js'
import { evaluateLogAuthority } from './log-entries.js'
import { votesDomain, type KeptEntry } from './entry-log.js'
import type { LogSessionStore } from './log-session-store.js'
import { type GroupLockbox, sealGroupLockbox } from './log-session-identity.js'
import type { DomainRecord, DomainLogGenesis } from './log-session-types.js'
import {signHostRequest, type HostRequestAction, type SignedHostRequest} from './datalog-authority.js'
import {SUBMIT_BATCH_ENTRIES,RESTORE_PAGE_ENTRIES} from './log-session-wire-limits.js'
import type {LogServiceApi} from './log-service-runtime.js'
import type {GivenEntry,RestoreStep,StoredLogEntry} from './log-session-types.js'
import { LOG_HISTORY_FORMAT, LOG_HISTORY_MAX_ENTRIES, LOG_HISTORY_MAX_FACTS, type LogHistoryRequest, type LogHistoryFact, type LogHistoryExport, historyFailure, HISTORY_FACT_ID } from './log-session-history.js'
import { errorMessage } from './log-session-wire-limits.js'
import type { LogSession } from './log-session.js'

export interface LogSessionRecoveryAccess {
  /** The envelope ids each private fact is known by. */
  aliases(domain: string, factId: string): readonly string[]
  /** The whole key of who votes on `domain` under this id, or null. */
  voterKey(domain: string, by: Uint8Array): Uint8Array | null
  readonly store: LogSessionStore | null
  readonly genesis: DomainLogGenesis | null
  readonly host: LogSession['host']
  logGenesis(): Promise<DomainLogGenesis>
  readonly domainSpecs: Map<string, DomainRecord>
  readonly knownFacts: Map<string, Map<string, SignedFact>>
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

/** All entries and votes in the store, whatever state this device starts from. */
async function wholeLog(session: LogSessionRecoveryAccess, store: LogSessionStore): Promise<{ readonly received: readonly StoredLogEntry[]; readonly votes: ReadonlyMap<string, readonly GivenEntry[]> } | null> {
  const loaded = await store.load(() => undefined)
  if (loaded === null) return null
  const given = (domain: string, { entry, unchecked }: KeptEntry): readonly GivenEntry[] => {
    const key = unchecked === true || entry === undefined ? null : session.voterKey(domain, decodeAnyEntry(entry).head.by)
    return key === null ? [] : [{ entry: entry!, key }]
  }
  return {
    received: [...loaded.domains.values()].flatMap(d => d.received),
    votes: new Map([...loaded.domains].map(([domain, { votes }]) => [domain, [...votes].sort((a, b) => a.authorTime - b.authorTime).flatMap(v => given(domain, v))])),
  }
}

/** Export the locally held entries and the votes on their domains, by author-time range or fact id, without those the log withdrew or hid. Sealed facts named by id disclose their plaintext. */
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
  const received = loaded.received.filter(e => !session.contentGone(e.domain, e.factId))
  const facts: LogHistoryFact[] = []
  let entries: readonly StoredLogEntry[]
  if ('factIds' in request) {
    if (!request.factIds.length || request.factIds.length > LOG_HISTORY_MAX_FACTS || request.factIds.some(id=>!HISTORY_FACT_ID.test(id))) throw historyFailure('request','invalid fact ids')
    const wanted = new Set<string>()
    for (const id of new Set(request.factIds)) {
      let found = false
      await session.holdFact(id)
      for (const [domain,known] of session.knownFacts) {
        const fact = known.get(id)
        if (!fact || session.contentGone(domain, id)) continue
        await session.handOut(domain, [id])
        const entryId = session.aliases(domain, id).find(alias => received.some(e => e.domain === domain && e.factId === alias)) ?? (received.some(e => e.domain === domain && e.factId === id) ? id : undefined)
        facts.push({domain, fact, settled: entryId !== undefined ? {entryId} : null})
        if (entryId !== undefined) wanted.add(`${domain}:${entryId}`)
        found = true; break
      }
      if (!found) throw historyFailure('notHeld',id)
    }
    entries = received.filter(e=>wanted.has(`${e.domain}:${e.factId}`))
  } else {
    const {domain,fromMs=0,throughMs=Number.MAX_SAFE_INTEGER} = request
    if (!Number.isSafeInteger(fromMs) || !Number.isSafeInteger(throughMs) || fromMs < 0 || fromMs > throughMs || ![AUTHORITY_DOMAIN,...session.domainSpecs.keys()].includes(domain)) throw historyFailure('request','invalid time range')
    entries = received.filter(e=>e.domain===domain && e.authorTime>=fromMs && e.authorTime<=throughMs)
    if (entries.length > LOG_HISTORY_MAX_ENTRIES) throw historyFailure('request','select a narrower time range')
  }
  const domains = new Set(entries.map(e=>e.domain))
  const votes = [...new Set([AUTHORITY_DOMAIN, ...domains])].flatMap(d => loaded.votes.get(d) ?? [])
  return {format:LOG_HISTORY_FORMAT,genesis,facts,runs:[...domains].map(domain=>({domain,entries:entries.filter(e=>e.domain===domain)})),...(votes.length > 0 ? {votes} : {})}
}

export interface LogHistorySource { readonly genesis: DomainLogGenesis; readonly entries: readonly StoredLogEntry[]; /** The votes on each domain, the earliest first. */ readonly votes?: ReadonlyMap<string, readonly GivenEntry[]> }
export async function restoreLog(params:{service:LogServiceApi; history:LogHistorySource; signer:LogSession['identity']; now?:()=>number}) {
  const {service,history,signer} = params
  const {logId} = history.genesis
  const req = async(step:RestoreStep) => signHostRequest({logId,to:service.address,action:'restore_log',body:{step},signer,issuedAtMs:params.now?.() ?? (await service.info()).nowMs})
  await service.beginRestore({genesis:history.genesis,request:await req('begin')})
  for (const domain of new Set(history.entries.map(e=>e.domain))) {
    const rows = history.entries.filter(e=>e.domain===domain)
    for(let i=0;i<rows.length;i+=RESTORE_PAGE_ENTRIES) await service.restoreRecords(logId,{domain,entries:rows.slice(i,i+RESTORE_PAGE_ENTRIES)},await req('records'))
  }
  // Each voter's last vote on a domain goes with the opening, before the service signs anything: one
  // that votes itself goes on after its own, which it no longer knows of. The rest follow.
  const votes = [...history.votes ?? []].map(([domain, given]) => {
    const last = new Map(given.map(vote => [bytesToHex(vote.key), vote]))
    return { domain, last: [...last.values()], rest: given.filter(vote => last.get(bytesToHex(vote.key)) !== vote) }
  })
  const opening = votes.flatMap(v => v.last).slice(0, SUBMIT_BATCH_ENTRIES), sent = new Set(opening)
  await service.completeRestore(logId, await req('complete'), opening)
  for (const { domain, last, rest } of votes) {
    const items = [...rest, ...last.filter(vote => !sent.has(vote))]
    for (let i = 0; i < items.length; i += 64) await service.submitEntries(logId, { domain: votesDomain(domain), items: items.slice(i, i + 64) })
  }
  return {entries:history.entries.length}
}

/** Only signed declarations authorize republication. A cached root alone does not mean this replica has its public DAG. */
async function restoreDeclaredContent(session: LogSessionRecoveryAccess, entries: readonly StoredLogEntry[], gone: ReadonlySet<string>): Promise<void> {
  session.hostHolds.clear()
  const cas = session.cas
  if (!cas) return
  const roots = new Set<string>()
  for (const entry of entries) {
    if (gone.has(domainFactKey(entry.domain, entry.factId))) continue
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
  const entries = loaded.received.map(e => {
    if (!session.contentGone(e.domain, e.factId)) return e
    const { publicFact: _fact, encryptedEnvelope: _envelope, ...stub } = e
    return stub
  })
  const history: LogHistorySource = {genesis:session.genesis!,entries,votes:loaded.votes}
  await session.syncClock()
  const res = await session.withHostClock(() => restoreLog({ service: host, history, signer: session.identity, now: () => session.hostNow() }))
  // A sibling may have persisted a withdrawal this session has not polled yet. Use the cut we restored.
  const authorityFacts = history.entries.flatMap(e => e.domain === AUTHORITY_DOMAIN && e.publicFact ? [e.publicFact] : [])
  await prepareAuthorityHooks({ facts: authorityFacts })
  const { registers } = evaluateLogAuthority(history.genesis, authorityFacts)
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
