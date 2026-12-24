import { bytesToHex, hexToBytes, KEY_SCHEME, principalIdSync, principalOf } from '@chronolog/canonical'
import { readVote, voteParts, wholeKeys, type LogEntry, type Vote } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN, signHostRequest, type SignedHostRequest } from './datalog-authority.js'
import { votesDomain } from './entry-log.js'
import { signVote } from './own-votes.js'
import { voteOf } from './vote-book.js'
import type { LogSession } from './log-session.js'
import type { GivenEntry, LogCheckpoint, PublishedCheckpoint } from './log-session-types.js'
import { showRoot } from './signed-root.js'

interface Voter { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }

/** The votes on `domain` that `session` holds from this key, the earliest first. */
export const votesBy = (session: LogSession, domain: string, keyHex: string): readonly LogEntry[] =>
  session.votesOn(domain).filter(v => bytesToHex(v.head.by) === principalOf(keyHex)).sort((a, b) => a.head.at! - b.head.at!)
/** Whether each of these votes follows the one before it. */
export const follows = (votes: readonly LogEntry[]): boolean => votes.every((v, i) => i === 0 || voteOf({ id: hexToBytes(v.id), head: v.head, parts: v.parts })?.after === votes[i - 1]!.id)
/** What a vote says. */
export const said = ({ head, parts }: LogEntry): Vote => readVote(head, parts)!
/** The votes on `domain` as links carry them, all or those that `which` picks. */
export const votesOf = (session: LogSession, domain: string, which: (vote: LogEntry) => boolean = () => true): Uint8Array[] =>
  session.peerVotes(domain, session.votesOn(domain).filter(which).map(v => v.copy))
/** `to` gets what `from` holds of the votes on these domains. */
export async function giveVotes(from: LogSession, to: LogSession, domains: readonly string[] = [AUTHORITY_DOMAIN]): Promise<void> {
  for (const domain of domains) await to.ingestPeerVotes(domain, votesOf(from, domain), { keys: wholeKeys(from.votesOn(domain).map(v => v.head.by), from.keyOf) })
}
/** The votes for a certificate of `domain`. */
export const votesFor = async (session: LogSession, domain: string) =>
  ({ authorityVotes: await session.openedVotes(AUTHORITY_DOMAIN), votes: domain === AUTHORITY_DOMAIN ? [] : await session.openedVotes(domain), keyOf: session.keyOf })
/** A vote by `key` on `domain`, as somebody may sign it who follows no rule: `list` names copies in hex, `after` is the id of the vote before. */
export async function signedVote({ publicKey, signingSeed }: Voter, { logId, domain, at, after = null, list = [], ...vote }: Partial<Omit<Vote, 'list'>> & { readonly logId: string; readonly domain: string; readonly at: number; readonly after?: string | null | undefined; readonly list?: readonly (readonly [string, number | null])[] }): Promise<GivenEntry & { readonly id: string; readonly at: number }> {
  const head = { log: hexToBytes(logId), domain: votesDomain(domain), by: principalIdSync(publicKey), at }
  const { id, entry } = await signVote({ publicKey, signingSeed }, head, [['after', after === null ? null : hexToBytes(after)], ...voteParts({ ...vote, list: list.map(([copy, at]) => ({ copy: hexToBytes(copy), at })) })])
  return { id: bytesToHex(id), at, entry, keys: [[KEY_SCHEME, publicKey]] }
}
/** A checkpoint with this root, said by `signer` alone, on its way to the service `to`: right in form, whoever signs and whatever the log holds. */
export async function rootSaidBy(signer: Voter, to: string, { logId, domain, throughMs, root, now = throughMs, bundle }: { readonly logId: string; readonly domain: string; readonly throughMs: number; readonly root: string; readonly now?: number; readonly bundle?: LogCheckpoint['bundle'] }): Promise<SignedHostRequest<PublishedCheckpoint>> {
  const { entry } = await signedVote(signer, { logId, domain, at: now, root: { through: throughMs, authority: throughMs, root: hexToBytes(root) } })
  return signHostRequest({ to, action: 'publish_checkpoint', logId, issuedAtMs: now, signer, body: { domain, throughMs, before: [], votes: [showRoot({ entry, sealing: null })], state: null, ...(bundle === undefined ? {} : { bundle }) } })
}
