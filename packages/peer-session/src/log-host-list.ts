/** Changing where a log is kept (`hosts`): what a page loads when somebody does it. */
import { domainsOf } from './domain-records.js'
import { principalOf } from '@chronolog/canonical'
import { NOTHING_HELD } from '@chronolog/kernel/negentropy'
import { AUTHORITY_DOMAIN, signHostRequest, type AuthorityAssertion } from './datalog-authority.js'
import { votesDomain } from './entry-log.js'
import { isHostAddress, type LogHost } from './log-hosts.js'
import { LogKeys } from './log-keys.js'
import { compareCopies, sendCopy } from './log-copies.js'
import type { CopySize, LogServiceApi } from './log-service-runtime.js'
import { infoInTime } from './log-host-choice.js'
import type { LogSession } from './log-session.js'
import { errorMessage } from './log-session-wire-limits.js'
import type { CopyMessages, DomainLogGenesis, StoredLogEntry } from './log-session-types.js'

/** `host` as a log lists it: its address, and the key it names itself by. */
async function entryFor(host: LogServiceApi, address: string): Promise<Extract<LogHost, { keeps: 'all' }>> {
  if (!isHostAddress(address)) throw new Error('HOST_ADDRESS_INVALID')
  const { voterId } = await host.info()
  if (voterId === undefined) throw new Error('HOST_KEY_UNKNOWN: it names no key of its own')
  return { address, keeps: 'all', key: principalOf(voterId) }
}

/** `host` as a log lists it for its content alone. */
async function contentAtAddress(host: LogServiceApi, address: string): Promise<LogHost> {
  if (!isHostAddress(address)) throw new Error('HOST_ADDRESS_INVALID')
  await host.holdsContent(null, [])
  return { address, keeps: 'content' }
}

const listed = (session: LogSession): readonly LogHost[] | null => session.authority!.latest().registers.hosts

/** The list with one more host that keeps all of the log, or only content, or null where it is there. The host the log was opened at comes first in a new list. */
export async function hostAdded(session: LogSession, first: LogServiceApi, address: string, keeps: LogHost['keeps']): Promise<AuthorityAssertion | null> {
  if (first.at === undefined || first.url === undefined) throw new Error('HOST_ADDRESS_UNKNOWN: this connection has no address that others could use')
  const hosts = listed(session) ?? [await entryFor(first, first.url)]
  if (hosts.some(h => h.address === address && (h.keeps === 'all' || keeps === 'content'))) return null
  return { relation: 'hosts', hosts: [...hosts.filter(h => h.address !== address), keeps === 'all' ? await entryFor(first.at(address), address) : await contentAtAddress(first.at(address), address)] }
}

/** The list without that host; null where it isn't listed. Where the one that is left is the first, there is no list any more. */
export function hostRemoved(session: LogSession, first: LogServiceApi, address: string): AuthorityAssertion | null {
  const hosts = listed(session), left = hosts?.filter(h => h.address !== address) ?? []
  if (hosts === null || left.length === hosts.length) return null
  if (!left.some(h => h.keeps === 'all')) throw new Error('HOST_LAST: nobody else keeps all of it')
  return { relation: 'hosts', hosts: left.length === 1 && left[0]!.address === first.url ? null : left }
}

/** Tell a new host of the log: with the authority from the host in use it sees that it is listed, and fetches the rest from the others by itself (`HostCopies`). */
export async function begin(session: LogSession, genesis: DomainLogGenesis, there: LogServiceApi): Promise<void> {
  const { logId, identity } = session, here = session.host!, keys = new LogKeys(), entries: StoredLogEntry[] = []
  const signed = async (api: LogServiceApi) => { const ahead = (await api.info()).nowMs - session.nowMs(); return () => session.nowMs() + ahead }
  const [hereNow, thereNow] = await Promise.all([signed(here), signed(there)])
  for (let cursor = '', more = true; more;) {
    const reader = signHostRequest({ to: here.address, action: 'read', logId, body: null, issuedAtMs: hereNow(), signer: identity }), page = await here.pullAfter(logId, AUTHORITY_DOMAIN, cursor, { reader })
    for (const [, key] of page.keys) keys.add(key)
    entries.push(...page.entries)
    cursor = page.next; more = page.more
  }
  await sendCopy(there, logId, AUTHORITY_DOMAIN, { genesis, entries }, keys.get, body => signHostRequest({ to: there.address, action: 'give_copy', logId, body, issuedAtMs: thereNow(), signer: identity }))
}

/** How one host's copy of a log stands to the others' (`hostStates`). */
export interface HostState {
  readonly address: string
  /** This device talks to it. */
  readonly inUse: boolean
  /** It has every entry and vote that any of the others has, and all content they name. */
  readonly whole: boolean
  /** What it lacks of that: entries and votes, and content by its hash. */
  readonly lacks: { readonly entries: number; readonly content: readonly string[] }
  /** The domains that it doesn't have from their beginning, since it got the log from a device that started from a signed state: with the date of that state. */
  readonly since: Readonly<Record<string, number>>
  /** Why it couldn't be asked. Then it isn't known what it lacks. */
  readonly error: string | null
}

/** Compare the hosts that keep all of the log with each other: one request to each where they are equal. */
export async function hostStates(session: LogSession, genesis: DomainLogGenesis, first: LogServiceApi, patienceMs?: number): Promise<readonly HostState[]> {
  const { logId, identity } = session, inUse = session.host!.url ?? session.host!.address, addresses = session.hosts.length > 0 ? session.hosts : [first.url ?? first.address]
  const sides = await Promise.all(addresses.map(async address => {
    const api = address === (first.url ?? first.address) ? first : first.at!(address), lacks = { entries: new Set<string>(), content: [] as readonly string[], since: {} as Readonly<Record<string, number>> }
    try {
      const { nowMs } = await infoInTime(api, patienceMs), reader = signHostRequest({ to: api.address, action: 'read', logId, body: null, issuedAtMs: nowMs, signer: identity })
      return { address, lacks, error: null as string | null, ask: (messages: CopyMessages) => api.compareCopies(logId, messages, { reader }) }
    } catch (err) { return { address, lacks, error: errorMessage(err), ask: null } }
  }))
  const names = domainsOf(genesis).all.map(d => d.domain).flatMap(d => [d, votesDomain(d)]), nothing = Object.fromEntries(names.map(d => [d, NOTHING_HELD]))
  // The one in use is what the others are held against; what it lacks itself shows in what they have
  const order = [...sides].sort((a, b) => Number(b.address === inUse) - Number(a.address === inUse)), one = order.find(s => s.ask !== null)
  if (one !== undefined) {
    const own = await one.ask(nothing), says = Object.fromEntries(names.map(d => [d, own.domains[d]!.nextMessage ?? NOTHING_HELD])), others = order.filter(s => s !== one && s.ask !== null)
    one.lacks.content = own.lacks
    one.lacks.since = own.since ?? {}
    const differ = await Promise.all(others.map(async other => {
      try { return await compareCopies(one.ask, other.ask!, says) } catch (err) { other.error = errorMessage(err); return null }
    }))
    const all = (sets: ReadonlyMap<string, ReadonlySet<string>>) => [...sets].flatMap(([domain, set]) => [...set].map(copy => `${domain}/${copy}`))
    for (const [i, d] of differ.entries()) if (d !== null) { for (const copy of all(d.missing)) one.lacks.entries.add(copy); others[i]!.lacks.content = d.lacks; others[i]!.lacks.since = d.since }
    // What one of the others has beyond it is missing at the rest too, unless they have it as well
    for (const [i, d] of differ.entries()) if (d !== null) { const had = new Set(all(d.missing)); for (const copy of [...all(d.lacked), ...one.lacks.entries]) if (!had.has(copy)) others[i]!.lacks.entries.add(copy) }
  }
  return sides.map(({ address, lacks: { entries, content, since }, error }) => ({ address, inUse: address === inUse, whole: error === null && entries.size === 0 && content.length === 0, lacks: { entries: entries.size, content }, since, error }))
}

/** Delete the log at every host that has it, the first of them last, so that whoever does it can ask again. Gives the addresses of those that didn't do it, with why. */
export async function deleteEverywhere(session: LogSession, first: LogServiceApi): Promise<readonly { readonly address: string; readonly error: string }[]> {
  const others = session.hosts.filter(address => address !== first.url), left: { readonly address: string; readonly error: string }[] = []
  for (const [address, host] of [...others.map(address => [address, first.at!(address)] as const), [first.url ?? '', first] as const]) {
    try { await deleteCopy(session, host) } catch (err) { if (!errorMessage(err).startsWith('LOG_NOT_FOUND')) left.push({ address, error: errorMessage(err) }) }
  }
  return left
}

/** What another copy of the log would take, by the host in use. */
export async function copySize(session: LogSession): Promise<CopySize> {
  const here = session.host!, { nowMs } = await here.info()
  return here.copySize(signHostRequest({ to: here.address, action: 'copy_size', logId: session.logId, body: {}, issuedAtMs: nowMs, signer: session.identity }))
}

/** Delete the copy at one host. */
export async function deleteCopy(session: LogSession, there: LogServiceApi): Promise<void> {
  const { nowMs } = await there.info()
  await there.deleteLog(signHostRequest({ to: there.address, action: 'delete_log', logId: session.logId, body: {}, issuedAtMs: nowMs, signer: session.identity }))
}
