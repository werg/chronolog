import { hexToBytes, KEY_SCHEME, principalIdSync } from '@chronolog/canonical'
import { epochKeyCommitment, mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { claimsIn, type SaidClaim } from '@chronolog/derivations'
import { decodeAnyEntry, decodeEntry, encodeEntry, encodeSentEntry, entryContents, entryCopy, entryId, entryPart, entryRoot, readEntry, sealEntries, showPart, signDrafts, type Entry, type EntryDraft, type LogEntry, encodeKernelCbor, keysBeside, type WholeKey } from '@chronolog/kernel'
import type { AuthoredEntry } from './datalog-authority.js'
import { sealFor, type TakeOptions } from './entry-log.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import type { LogSession } from './log-session.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { GivenEntry, PeerIngestResult, SubmitEntriesParams, SubmitEntryResult, SubmittedEntry } from './log-session-types.js'

export interface WrittenDraft extends Omit<EntryDraft, 'takes'> { readonly logId: string; readonly domain: string; readonly at: number; readonly takes?: GivenEntry }

/** An entry by `author`, as anybody can give it to a service or a peer. */
export function written(author: Pick<LogPrincipalIdentity, 'publicKey' | 'signingSeed'>, { logId, takes, ...draft }: WrittenDraft): AuthoredEntry {
  const entry = signDrafts(author, [{ log: hexToBytes(logId), ...draft, ...(takes === undefined ? {} : { takes: openly(takes.entry) }) }])[0]!
  return { entry: encodeEntry(entry), keys: [[KEY_SCHEME, author.publicKey], ...takes?.keys ?? []], said: readEntry(entry) }
}

function openly(entry: Uint8Array): Entry {
  return decodeEntry(entry)
}

/** What an entry in clear says; undefined where the log took its bytes back. */
export function said(entry: Uint8Array): LogEntry
export function said(entry: Uint8Array | undefined): LogEntry | undefined
export function said(entry: Uint8Array | undefined): LogEntry | undefined { return entry && readEntry(openly(entry)) }

/** `entry` with another signature than its author's. */
export function badlySigned<E extends GivenEntry>(entry: E): E {
  const open = decodeAnyEntry(entry.entry)
  const seal = { ...open.seal!, signatures: open.seal!.signatures.map(s => s.map((b, i) => i === 40 ? b ^ 1 : b)) }
  return { ...entry, entry: 'sealing' in open ? encodeSentEntry({ ...open, seal }) : encodeEntry({ ...open, seal }) }
}

/** Give `session` entries as a link does. */
export const give = (session: Pick<LogSession, 'ingestPeerEntries'>, domain: string, entries: readonly GivenEntry[], options: TakeOptions = {}): Promise<PeerIngestResult> =>
  session.ingestPeerEntries(domain, entries.map(e => e.entry), { ...options, keys: entries.flatMap(e => e.keys) })

/** What `session` gives a link of these copies, each with the keys of who signed it. */
export async function given(session: Pick<LogSession, 'peerEntries'>, domain: string, copies: readonly string[]): Promise<(AuthoredEntry & { readonly copy: string })[]> {
  const { entries, keys } = await session.peerEntries(domain, copies)
  return entries.map(e => ({ ...e, keys, get said() { return said(e.entry) } }))
}

/** What `session` holds that somebody claimed of the runs of the write `id`, in entries that follow it. */
export const claimsAbout = (session: Pick<LogSession, 'heldEntries'>, domain: string, id: string): readonly SaidClaim[] =>
  (session.heldEntries(domain) ?? []).flatMap(e => claimsIn(e.said)).filter(({ context }) => (context as { readonly of?: string } | null)?.of === id)

/** The entry `id` with all somebody else needs to check it. */
export const held = (session: Pick<LogSession, 'heldEntries'>, domain: string, id: string): AuthoredEntry | undefined =>
  session.heldEntries(domain)?.find(e => e.said.id === id)


/** `entry` as its author seals it for a group. `hidden`: the author's pseudonym in it, which is then all that others see of who wrote it. `inside`: the keys sealed with it, in place of those it has to have. */
export async function sealed(entry: AuthoredEntry, author: Pick<LogPrincipalIdentity, 'signingSeed'>, { group, key, named = key, hidden, inside }: { readonly group: string; readonly key: Uint8Array; readonly named?: Uint8Array; readonly hidden?: Uint8Array; readonly inside?: readonly WholeKey[] }): Promise<GivenEntry> {
  let { head, seed, parts } = openly(entry.entry), keys = entry.keys, signer = author.signingSeed
  if (hidden !== undefined) {
    const as = mldsa65PublicKeyFromSeedSync(hidden)
    head = { ...head, by: principalIdSync(as), at: null }; seed = new Uint8Array(32).fill(7); parts = [...parts[0]?.[0] === 'content' ? [parts[0]] : [], entryPart(openly(entry.entry))]
    keys = [[KEY_SCHEME, as]]; signer = hidden
  }
  const id = entryId(head, entryRoot(seed, parts)), content = parts[0]?.[0] === 'content' ? showPart(seed, parts, 0) : null
  const contents = inside === undefined ? entryContents(seed, parts, keysBeside(entry.keys)) : encodeKernelCbor([seed, content === null ? parts : parts.slice(1), inside])
  const sealing = { ...await sealFor(group, key, contents, id), epoch: hexToBytes(epochKeyCommitment(named)) }, [seal] = sealEntries([entryCopy(id, sealing)], signer)
  return { entry: encodeSentEntry({ head, root: entryRoot(seed, parts), content, sealing, seal: seal! }), keys }
}

/** Hand one entry to a service, as it comes, and its answer. */
export async function handIn(service: Pick<LogServiceApi, 'submitEntries'>, logId: string, { domain, content, after, ...item }: SubmittedEntry & Omit<SubmitEntriesParams, 'items'>): Promise<SubmitEntryResult> {
  return (await service.submitEntries(logId, { domain, items: [item], ...(content !== undefined ? { content } : {}), ...(after !== undefined ? { after } : {}) }))[0]!
}
