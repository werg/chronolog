/** A whole log for a host that doesn't have it, from its history. */
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { signHostRequest } from './authority-fold.js'
import { endCopy, sendCopy, type CopyRequest } from './log-copies.js'
import { keysBeside, type WholeKey } from './log-keys.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { LogSession } from './log-session.js'
import type { DomainLogGenesis, StoredLogEntry } from './log-session-types.js'

export interface LogHistorySource { readonly genesis: DomainLogGenesis; readonly entries: readonly StoredLogEntry[]; /** The votes on each domain, the earliest first. */ readonly votes?: ReadonlyMap<string, readonly Uint8Array[]>; /** The whole keys of who signed these, each once. */ readonly keys: readonly WholeKey[] }

/** Give a whole log to a host that doesn't have it. */
export async function restoreLog(params: { readonly service: LogServiceApi; readonly history: LogHistorySource; readonly signer: LogSession['identity']; readonly now?: () => number }): Promise<{ readonly entries: number }> {
  const { service, history, signer } = params, { genesis } = history, { logId } = genesis, keyOf = keysBeside(history.keys)
  const ahead = params.now === undefined ? (await service.info()).nowMs - Date.now() : 0, now = params.now ?? (() => Date.now() + ahead)
  const sign: CopyRequest = body => signHostRequest({ logId, to: service.address, action: 'give_copy', body, signer, issuedAtMs: now() })
  const of = (domain: string) => history.entries.filter(e => e.domain === domain)
  await sendCopy(service, logId, AUTHORITY_DOMAIN, { genesis, entries: of(AUTHORITY_DOMAIN) }, keyOf, sign)
  for (const domain of new Set(history.entries.map(e => e.domain))) if (domain !== AUTHORITY_DOMAIN) await sendCopy(service, logId, domain, { entries: of(domain) }, keyOf, sign)
  for (const [domain, votes] of history.votes ?? []) await sendCopy(service, logId, domain, { votes }, keyOf, sign)
  await endCopy(service, logId, sign)
  return { entries: history.entries.length }
}
