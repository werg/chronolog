import { bytesToHex } from '@chronolog/canonical'
import { epochKeyCommitment } from '@chronolog/crypto'
import type { ContentAddressedStore } from '@chronolog/records'
import { decodeAnyEntry, decodeEntry, readEntry } from '@chronolog/kernel'
import { contentOf } from './log-programs.js'
import { type AuthorityRegisters, domainFactKey, AUTHORITY_DOMAIN, prepareAuthorityHooks } from './datalog-authority.js'
import { evaluateLogAuthority } from './log-entries.js'
import type { LogSessionStore } from './log-session-store.js'
import { type GroupLockbox, sealGroupLockbox } from './log-session-identity.js'
import type { DomainRecord, DomainLogGenesis } from './log-session-types.js'
import {signHostRequest, type HostRequestAction, type SignedHostRequest} from './datalog-authority.js'
import {RESTORE_PAGE_ENTRIES, SUBMIT_BATCH_ENTRIES} from './log-session-wire-limits.js'
import { lackedByHost } from './log-session-reconcile.js'
import { entryRow, votesDomain, votesRecord } from './entry-log.js'
import { genesisRecordOf } from './log-session-genesis.js'
import type {LogServiceApi} from './log-service-runtime.js'
import type {GivenEntry,RestoreStep,StoredLogEntry} from './log-session-types.js'
import { LOG_HISTORY_FORMAT, LOG_HISTORY_MAX_ENTRIES, LOG_HISTORY_MAX_FACTS, type LogHistoryRequest, type LogHistoryFact, type LogHistoryExport, historyFailure, HISTORY_FACT_ID } from './log-session-history.js'
import { errorMessage } from './log-session-wire-limits.js'
import type { LogSession } from './log-session.js'
import { asSent, shownOpenly, signerKeys, type EntryLogs, type KeptEntry } from './entry-log.js'
import { keysBeside, type KeyOf, type WholeKey } from './log-keys.js'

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
  mayRestore(): boolean
  /** This device governs the log, as it reads it. */
  governs(): boolean
  /** The authority as this device reads it now. */
  registers(): AuthorityRegisters
  /** The service lets this device read the log. */
  reads(): boolean
  /** `LogSession.onlyHere`, durably. */
  noteOnlyHere(count: number): void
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
type RestoreRequest = (step: RestoreStep) => Promise<SignedHostRequest<{ readonly step: RestoreStep }>>

/** Entries of a domain and votes on it, a page at a time, each page with the whole keys of who signed it. */
async function sendRecords(service: LogServiceApi, logId: string, domain: string, rows: { readonly entries?: readonly StoredLogEntry[]; readonly votes?: readonly Uint8Array[] }, keyOf: KeyOf, req: RestoreRequest): Promise<void> {
  const { entries = [], votes = [] } = rows
  for (let i = 0; i < entries.length; i += RESTORE_PAGE_ENTRIES) {
    const page = entries.slice(i, i + RESTORE_PAGE_ENTRIES)
    await service.restoreRecords(logId, { domain, entries: page, keys: signerKeys(page.flatMap(e => e.entry ?? []), keyOf) }, await req('records'))
  }
  for (let i = 0; i < votes.length; i += RESTORE_PAGE_ENTRIES) {
    const page = votes.slice(i, i + RESTORE_PAGE_ENTRIES)
    await service.restoreRecords(logId, { domain, votes: page, keys: signerKeys(page, keyOf) }, await req('records'))
  }
}

export async function restoreLog(params:{service:LogServiceApi; history:LogHistorySource; signer:LogSession['identity']; now?:()=>number}) {
  const {service,history,signer} = params
  const {logId} = history.genesis, keyOf = keysBeside(history.keys)
  const req = async(step:RestoreStep) => signHostRequest({logId,to:service.address,action:'restore_log',body:{step},signer,issuedAtMs:params.now?.() ?? (await service.info()).nowMs})
  await service.beginRestore({genesis:history.genesis,request:await req('begin')})
  for (const domain of new Set(history.entries.map(e=>e.domain))) await sendRecords(service, logId, domain, { entries: history.entries.filter(e=>e.domain===domain) }, keyOf, req)
  for (const [domain, votes] of history.votes ?? []) await sendRecords(service, logId, domain, { votes }, keyOf, req)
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

/** Restore the locally held entries and votes onto a service, where this device may (`mayRestore`). Checkpoints, other recipients’ lockboxes and exported views are not reconstructed. */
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
  if (!session.mayRestore()) throw new Error('RESTORE_UNAUTHORIZED: a device that governs the page gives its log back')
  const store = session.store!
  await store.flush()
  const loaded = (await wholeLog(session, store))!
  const entries = loaded.entries.map(e => givenBack(session, e))
  const signed = [...entries.flatMap(e => e.entry ?? []), ...[...loaded.votes.values()].flat()]
  const history: LogHistorySource = {genesis:session.genesis!,entries,keys:signerKeys(signed, session.keyOf),votes:loaded.votes}
  await session.syncClock()
  const res = await session.withHostClock(() => restoreLog({ service: host, history, signer: session.identity, now: () => session.hostNow() }))
  // A sibling may have persisted a withdrawal this session has not polled yet. Use the cut we restored.
  const authority = history.entries.flatMap(e => e.domain === AUTHORITY_DOMAIN && e.entry !== undefined ? [readEntry(decodeEntry(e.entry))] : [])
  await prepareAuthorityHooks({ entries: authority })
  const { registers } = evaluateLogAuthority(history.genesis, authority)
  await restoreDeclaredContent(session, history.entries, new Set([...registers.withdrawn.keys(), ...registers.hidden.keys()]))
  return { restored: true, entries: res.entries, lockboxes: await storeOwnKeys(session, registers) }
}

/** An entry as it goes back: what the log withdrew or hid, without its body. */
function givenBack(session: LogSessionRecoveryAccess, row: KeptEntry): StoredLogEntry {
  const sent = asSent(row), { entry: _, ...stub } = sent
  return session.contentGone(row.domain, row.id) ? stub : sent
}

/** Seal every epoch key this device holds, and the log lists, to itself on the service. Answers how many. */
async function storeOwnKeys(session: LogSessionRecoveryAccess, registers: AuthorityRegisters): Promise<number> {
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
  return lockboxes.length
}

/** `LogSession.addToRestored`. False where this device can't add anything now. */
export async function addToRestored(session: LogSessionRecoveryAccess): Promise<boolean> {
  const { host, store, genesis } = session
  if (host === null) throw new Error('SESSION_NO_HOST')
  const governs = session.governs(), knowsMe = session.reads()
  if (store === null || genesis === null || (!governs && !knowsMe)) return false
  await store.flush()
  const loaded = await wholeLog(session, store)
  if (loaded === null) return false
  const { logId } = session, others = [...session.domainSpecs.keys()].filter(domain => domain !== AUTHORITY_DOMAIN)
  const held = (domain: string) => loaded.entries.filter(e => e.domain === domain)
  await session.syncClock()
  const req: RestoreRequest = async step => session.request('restore_log', logId, { step })
  const compared = async <R extends StoredLogEntry>(domain: string, rows: readonly R[]): Promise<R[]> => {
    const copies = await lackedByHost(session, domain, rows.map(e => ({ timestamp: e.at, id: e.copy })))
    return rows.filter(e => copies.has(e.copy))
  }
  if (governs) await session.withHostClock(async () => host.beginRestore({ genesis, request: await req('begin') }))
  // One the log doesn't know yet can compare nothing: its authority entries go whole, and show who it is
  if (!knowsMe) session.noteOnlyHere(loaded.entries.length)
  const lacks = new Map<string, readonly KeptEntry[]>([[AUTHORITY_DOMAIN, knowsMe ? await compared(AUTHORITY_DOMAIN, held(AUTHORITY_DOMAIN)) : held(AUTHORITY_DOMAIN)]])
  const compareOthers = async () => { for (const domain of others) lacks.set(domain, await compared(domain, held(domain))) }
  if (knowsMe) await compareOthers()
  const added: KeptEntry[] = []
  const give = async (domain: string) => {
    const rows = lacks.get(domain)!
    if (governs) {
      await sendRecords(host, logId, domain, { entries: rows.map(e => givenBack(session, e)) }, session.keyOf, req)
      added.push(...rows)
      lacks.set(domain, [])
      return
    }
    const own = new Set(rows.filter(e => e.entry !== undefined && !session.contentGone(domain, e.id) && bytesToHex(decodeAnyEntry(e.entry).head.by) === session.identity.id))
    const mine = [...own], left = rows.filter(e => !own.has(e))
    for (let i = 0; i < mine.length; i += SUBMIT_BATCH_ENTRIES) {
      const some = mine.slice(i, i + SUBMIT_BATCH_ENTRIES)
      const items = some.map(({ entry }): GivenEntry => ({ entry: entry!, keys: signerKeys([entry!], session.keyOf) }))
      const taken = domain === AUTHORITY_DOMAIN ? await submitOwnAuthority(session, items) : await session.withHostClock(() => host.submitEntries(logId, { domain, items }))
      for (const [j, { ok }] of taken.entries()) (ok ? added : left).push(some[j]!)
    }
    lacks.set(domain, left)
  }
  const note = () => session.noteOnlyHere([...lacks.values()].reduce((n, rows) => n + rows.length, 0))
  if (knowsMe) note()
  await give(AUTHORITY_DOMAIN)
  if (!knowsMe) { await compareOthers(); note() }
  for (const domain of others) { await give(domain); note() }
  if (governs) for (const [domain, votes] of loaded.votes) {
    if (votes.length === 0) continue
    const records = votesRecord(genesisRecordOf(genesis, domain)!), rows = votes.map(entry => entryRow(logId, records, entry).row)
    const missing = await compared(votesDomain(domain), rows)
    await sendRecords(host, logId, domain, { votes: missing.map(row => row.entry!) }, session.keyOf, req)
  }
  if (added.length > 0) {
    const gone = new Set(added.filter(e => session.contentGone(e.domain, e.id)).map(e => domainFactKey(e.domain, e.id)))
    await restoreDeclaredContent(session, added, gone)
  }
  if (governs) await session.withHostClock(async () => host.completeRestore(logId, await req('complete')))
  // The service lost the keys sealed to this device too
  await storeOwnKeys(session, session.registers())
  note()
  return true
}

/** Each on its own: one that is refused holds up none of the others. */
async function submitOwnAuthority(session: LogSessionRecoveryAccess, entries: readonly GivenEntry[]): Promise<readonly { readonly ok: boolean }[]> {
  const out: { readonly ok: boolean }[] = []
  for (const entry of entries) out.push(await session.withHostClock(() => session.host!.submitTogether(session.logId, { entries: [{ domain: AUTHORITY_DOMAIN, ...entry }] })))
  return out
}
