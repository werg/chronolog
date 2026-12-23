import { hexToBytes, KEY_SCHEME } from '@chronolog/canonical'
import { decodeAnyEntry, encodeEntry, readEntry, signDrafts, type EntryDraft, type LogEntry } from '@chronolog/kernel'
import type { AuthoredEntry } from './datalog-authority.js'
import type { TakeOptions } from './entry-log.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import type { LogSession } from './log-session.js'
import type { GivenEntry, PeerIngestResult } from './log-session-types.js'

export interface WrittenDraft extends EntryDraft { readonly logId: string; readonly domain: string; readonly at: number }

/** An entry by `author`, as anybody can give it to a service or a peer. */
export function written(author: Pick<LogPrincipalIdentity, 'publicKey' | 'signingSeed'>, { logId, ...draft }: WrittenDraft): AuthoredEntry {
  const entry = signDrafts(author, [{ log: hexToBytes(logId), ...draft }])[0]!
  return { entry: encodeEntry(entry), keys: [[KEY_SCHEME, author.publicKey]], said: readEntry(entry) }
}

/** What an entry in clear says. */
export function said(entry: Uint8Array | undefined): LogEntry {
  const open = decodeAnyEntry(entry!)
  if ('sealing' in open) throw new Error('it is sealed')
  return readEntry(open)
}

/** `entry` with another signature than its author's. */
export function badlySigned<E extends GivenEntry>(entry: E): E {
  const open = decodeAnyEntry(entry.entry)
  if ('sealing' in open) throw new Error('it is sealed')
  const signatures = open.seal.signatures.map(s => s.map((b, i) => i === 40 ? b ^ 1 : b))
  return { ...entry, entry: encodeEntry({ ...open, seal: { ...open.seal, signatures } }) }
}

/** Give `session` entries as a link does. */
export const give = (session: Pick<LogSession, 'ingestPeerEntries'>, domain: string, entries: readonly GivenEntry[], options: TakeOptions = {}): Promise<PeerIngestResult> =>
  session.ingestPeerEntries(domain, entries.map(e => e.entry), { ...options, keys: entries.flatMap(e => e.keys) })

/** What `session` gives a link of these copies, each with the keys of who signed it. */
export async function given(session: Pick<LogSession, 'peerEntries'>, domain: string, copies: readonly string[]): Promise<(GivenEntry & { readonly copy: string })[]> {
  const { entries, keys } = await session.peerEntries(domain, copies)
  return entries.map(e => ({ ...e, keys }))
}

/** The entry `id` with all somebody else needs to check it. */
export const held = (session: Pick<LogSession, 'heldEntries'>, domain: string, id: string): AuthoredEntry | undefined =>
  session.heldEntries(domain)?.find(e => e.said.id === id)

