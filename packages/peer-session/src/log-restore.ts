/** Bringing a log back to a service, a page at a time. What gathers it from a session is in `log-session-recovery.ts`, which a page loads when it needs it. */
import { signHostRequest, type SignedHostRequest } from './datalog-authority.js'
import { outerEntry, signerKeys } from './entry-log.js'
import { keysBeside, type KeyOf, type WholeKey } from './log-keys.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { LogSession } from './log-session.js'
import { RESTORE_PAGE_ENTRIES } from './log-session-wire-limits.js'
import type { DomainLogGenesis, RestoreStep, StoredLogEntry } from './log-session-types.js'

export interface LogHistorySource { readonly genesis: DomainLogGenesis; readonly entries: readonly StoredLogEntry[]; /** The votes on each domain, the earliest first. */ readonly votes?: ReadonlyMap<string, readonly Uint8Array[]>; /** The whole keys of who signed all of these. */ readonly keys: readonly WholeKey[] }
export type RestoreRequest = (step: RestoreStep) => Promise<SignedHostRequest<{ readonly step: RestoreStep }>>

/** Entries of a domain and votes on it, a page at a time, each page with the whole keys of who signed it. */
export async function sendRecords(service: LogServiceApi, logId: string, domain: string, rows: { readonly entries?: readonly StoredLogEntry[]; readonly votes?: readonly Uint8Array[] }, keyOf: KeyOf, req: RestoreRequest): Promise<void> {
  const { entries = [], votes = [] } = rows
  for (let i = 0; i < entries.length; i += RESTORE_PAGE_ENTRIES) {
    const page = entries.slice(i, i + RESTORE_PAGE_ENTRIES)
    await service.restoreRecords(logId, { domain, entries: page, keys: signerKeys(page.flatMap(e => e.entry ?? []), keyOf) }, await req('records'))
  }
  // The newest first: one without its signature needs the one after it there
  const newest = votes.map(vote => ({ vote, at: outerEntry(vote).entry.head.at! })).sort((a, b) => b.at - a.at).map(({ vote }) => vote)
  for (let i = 0; i < newest.length; i += RESTORE_PAGE_ENTRIES) {
    const page = newest.slice(i, i + RESTORE_PAGE_ENTRIES)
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
