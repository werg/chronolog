/** Changing where a log is kept (`hosts`): what a page loads when somebody does it. */
import { principalOf, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { NegentropyReconciler, NOTHING_HELD } from '@chronolog/kernel/negentropy'
import { signHostRequest } from './authority-fold.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { domainLabel } from './domain-records.js'
import { entryRow, signerKeys, votesDomain } from './entry-log.js'
import { isHostAddress, type HostCheckResult, type HostFault, type LogHost } from './log-hosts.js'
import { keysBeside, LogKeys } from './log-keys.js'
import { compareCopies, sendCopy } from './log-copies.js'
import type { CopySize, LogServiceApi } from './log-service-runtime.js'
import { HOST_PATIENCE_MS, infoInTime } from './log-host-choice.js'
import type { LogSession } from './log-session.js'
import { errorMessage, PULL_PAGE_ENTRIES, SUBMIT_BATCH_ENTRIES } from './log-session-wire-limits.js'
import type { CopyMessages, DomainLogGenesis, StoredLogEntry } from './log-session-types.js'
import { rootNamed } from './signed-root.js'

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
export async function hostStates(session: LogSession, first: LogServiceApi, patienceMs?: number): Promise<readonly HostState[]> {
  const { logId, identity } = session, inUse = session.host!.url ?? session.host!.address, addresses = session.hosts.length > 0 ? session.hosts : [first.url ?? first.address]
  const sides = await Promise.all(addresses.map(async address => {
    const api = address === (first.url ?? first.address) ? first : first.at!(address), lacks = { entries: new Set<string>(), content: [] as readonly string[], since: {} as Readonly<Record<string, number>> }
    try {
      const { nowMs } = await infoInTime(api, patienceMs), reader = signHostRequest({ to: api.address, action: 'read', logId, body: null, issuedAtMs: nowMs, signer: identity })
      return { address, lacks, error: null as string | null, ask: (messages: CopyMessages) => api.compareCopies(logId, messages, { reader }) }
    } catch (err) { return { address, lacks, error: errorMessage(err), ask: null } }
  }))
  const names = [AUTHORITY_DOMAIN, ...session.domains.map(d => d.domain)].flatMap(d => [d, votesDomain(d)]), nothing = Object.fromEntries(names.map(d => [d, NOTHING_HELD]))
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

/** Codes an honest lagging host may legitimately return when a non-governor submits an older entry from another host. */
const HONEST_LAG_CODES: ReadonlySet<string> = new Set(['EPOCH_ROTATION_REQUIRED', 'EPOCH_EXPIRED', 'EPOCH_UNKNOWN', 'FACT_FROM_FUTURE', 'INGRESS_RATE_LIMITED', 'RATE_LIMITED', 'VOTERS_JUDGE'])

/** Bound one remote host RPC during cross-checking so a selective-stalling host (which answers `info()` fast) cannot hang `checkHosts`. */
async function inTime<T>(call: T | Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    return await Promise.race([
      call,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => { reject(new Error('HOST_STALLED: host stopped answering during cross-check')) }, ms)
        ;(timer as { unref?: () => void }).unref?.()
      }),
    ])
  } finally { clearTimeout(timer) }
}

/**
 * Cross-check this session's state against every other `'all'` host the log lists (plus `also`):
 * pulls verified entries and votes that another host holds, pushes entries another host lacks,
 * checks checkpoints for forged votes or root equivocation, checks for host vote-chain forks,
 * and proves whether the active host is withholding entries, votes, or checkpoints.
 */
export async function checkHosts(
  session: LogSession,
  first: LogServiceApi,
  options: {
    readonly also?: readonly string[] | undefined
    readonly patienceMs?: number | undefined
    readonly checkAfterMs?: number | false | undefined
    readonly noteFault: (fault: HostFault) => void
    readonly switchTo?: (api: LogServiceApi) => void
    readonly seenRoots?: Map<string, { readonly stateRoot: string; readonly address: string }>
  },
): Promise<HostCheckResult> {
  const { logId, identity } = session
  const active = session.host
  const activeAddr = active?.url ?? active?.address ?? ''
  const listed = session.hosts
  const urls = [...new Set([...listed, ...(options.also ?? [])])]
  const firstAddr = first.url ?? first.address
  const firstListed = listed.length === 0 || first.url === undefined || listed.includes(first.url)
  const otherAddrs = [...new Set([...(firstListed ? [firstAddr] : []), ...urls])].filter(addr => addr !== activeAddr && (addr === firstAddr || first.at !== undefined))

  const faults: HostFault[] = []
  const record = (fault: HostFault): void => { faults.push(fault); options.noteFault(fault) }
  const seenRoots = options.seenRoots ?? new Map<string, { readonly stateRoot: string; readonly address: string }>()

  // Check whether any listed host equivocated its own vote chain (`finality(d).forks`)
  const authorityHosts = session.authority?.latest().registers.hosts ?? []
  for (const domain of [AUTHORITY_DOMAIN, ...session.domains.map(d => d.domain)]) {
    const forks = session.finality(domain).forks
    if (forks.length === 0) continue
    for (const h of authorityHosts) {
      if (h.keeps === 'all' && forks.some(f => f.by === h.key)) {
        record({ address: h.address, kind: 'wrong-root', domain, reason: 'VOTE_FORK_EQUIVOCATION', atMs: session.nowMs() })
      }
    }
  }

  if (otherAddrs.length === 0) return { checked: [], pulledEntries: 0, pulledVotes: 0, pushedEntries: 0, faults }
  await session.flush()

  const isReader = session.authority === null || session.authority.can(identity.id, 'read', logId, Number.MAX_SAFE_INTEGER)
  const readableDomains = [
    AUTHORITY_DOMAIN,
    ...session.domains
      .filter(spec => !session.heldForCheckpoint(spec.domain) && (isReader || domainLabel(spec) === 'public'))
      .map(spec => spec.domain),
  ]

  const buildLocalSets = (domains: readonly string[]) => {
    const sets = new Map<string, { readonly reconciler: NegentropyReconciler; readonly fromMs: number }>()
    for (const domain of domains) {
      const fromMs = session.startsAfter(domain)
      const items = session.peerItems(domain, fromMs).filter(i => i.timestamp > fromMs)
      sets.set(domain, { reconciler: new NegentropyReconciler(items), fromMs })
      sets.set(votesDomain(domain), { reconciler: new NegentropyReconciler(session.peerVoteItems(domain, fromMs)), fromMs })
    }
    return sets
  }

  const compareWith = (api: LogServiceApi, nowMs: number, domains: readonly string[]) => {
    const reader = signHostRequest({ to: api.address, action: 'read', logId, body: null, issuedAtMs: nowMs, signer: identity })
    const sets = buildLocalSets(domains)
    const keys = [...sets.keys()]
    return compareCopies(
      messages => ({ domains: Object.fromEntries(Object.keys(messages).map(d => [d, sets.get(d)!.reconciler.reconcile(messages[d]!)])), next: '', lacks: [] }),
      messages => api.compareCopies(logId, messages, { reader }),
      Object.fromEntries(keys.map(d => [d, sets.get(d)!.reconciler.initiate(sets.get(d)!.fromMs + 1)])),
    )
  }

  const checked: string[] = []
  const rpcMs = Math.max(200, (options.patienceMs ?? HOST_PATIENCE_MS) * 4)
  let pulledEntries = 0
  let pulledVotes = 0
  let pushedEntries = 0
  const pulledByDomain = new Map<string, { readonly copy: string; readonly entry: Uint8Array; readonly keys: ReturnType<LogSession['signersKeys']> }[]>()
  const pulledVotesByDomain = new Map<string, { readonly copy: string; readonly entry: Uint8Array; readonly keys: ReturnType<LogSession['signersKeys']> }[]>()
  const otherCheckpoints = new Map<string, { readonly address: string; readonly throughMs: number }>()
  let cleanOther: LogServiceApi | null = null

  for (const address of otherAddrs) {
    const api = address === firstAddr ? first : first.at!(address)
    let info: Awaited<ReturnType<LogServiceApi['info']>>
    try { info = await infoInTime(api, options.patienceMs) } catch { continue }
    checked.push(address)
    let otherFaulted = false
    const reader = signHostRequest({ to: api.address, action: 'read', logId, body: null, issuedAtMs: info.nowMs, signer: identity })

    let diff: Awaited<ReturnType<typeof compareWith>>
    try {
      diff = await inTime(compareWith(api, info.nowMs, readableDomains), rpcMs)
    } catch (err) {
      const msg = errorMessage(err)
      if (msg.startsWith('HOST_STALLED')) record({ address, kind: 'stalled', reason: msg, atMs: session.nowMs() })
      else if (msg.startsWith('COMPARE_UNFINISHED')) record({ address, kind: 'invalid-response', reason: msg, atMs: session.nowMs() })
      continue
    }

    // 1. Pull missing entries & votes from `other` (authority first, then readable domains)
    for (const domain of readableDomains) {
      const missingEntries = [...(diff.missing.get(domain) ?? [])]
      for (let i = 0; i < missingEntries.length; i += PULL_PAGE_ENTRIES) {
        const chunk = missingEntries.slice(i, i + PULL_PAGE_ENTRIES)
        const res = await inTime(api.entriesNamed(logId, domain, chunk, { reader }), rpcMs).catch((err: unknown) => {
          if (errorMessage(err).startsWith('HOST_STALLED')) {
            record({ address, kind: 'stalled', domain, reason: errorMessage(err), atMs: session.nowMs() })
            otherFaulted = true
          }
          return null
        })
        if (res === null) break
        const withBytes = res.entries.filter(e => e.entry !== undefined)
        if (withBytes.length === 0) continue
        const taken = await session.ingestPeerEntries(domain, withBytes.map(e => e.entry!), { keys: res.keys })
        if (taken.rejected > taken.broken) {
          record({ address, kind: 'invalid-response', domain, reason: 'LOG_ENTRY_INVALID', atMs: session.nowMs() })
          otherFaulted = true
        }
        if (taken.added.length > 0) {
          pulledEntries += taken.added.length
          const addedSet = new Set(taken.added)
          const list = pulledByDomain.get(domain) ?? []
          for (const row of withBytes) {
            if (addedSet.has(row.copy)) list.push({ copy: row.copy, entry: row.entry!, keys: session.signersKeys([row.entry!]) })
          }
          pulledByDomain.set(domain, list)
        }
      }

      const missingVotes = [...(diff.missing.get(votesDomain(domain)) ?? [])]
      for (let i = 0; i < missingVotes.length; i += PULL_PAGE_ENTRIES) {
        const chunk = missingVotes.slice(i, i + PULL_PAGE_ENTRIES)
        const res = await inTime(api.entriesNamed(logId, votesDomain(domain), chunk, { reader }), rpcMs).catch((err: unknown) => {
          if (errorMessage(err).startsWith('HOST_STALLED')) {
            record({ address, kind: 'stalled', domain, reason: errorMessage(err), atMs: session.nowMs() })
            otherFaulted = true
          }
          return null
        })
        if (res === null) break
        const withBytes = res.entries.filter(v => v.entry !== undefined)
        if (withBytes.length === 0) continue
        const taken = await session.ingestPeerVotes(domain, withBytes.map(v => v.entry!), { keys: res.keys })
        if (taken.rejected > taken.broken) {
          record({ address, kind: 'invalid-response', domain, reason: 'LOG_ENTRY_INVALID', atMs: session.nowMs() })
          otherFaulted = true
        }
        if (taken.added.length > 0) {
          pulledVotes += taken.added.length
          const addedSet = new Set(taken.added)
          const list = pulledVotesByDomain.get(domain) ?? []
          for (const row of withBytes) {
            if (addedSet.has(row.copy)) list.push({ copy: row.copy, entry: row.entry!, keys: session.signersKeys([row.entry!]) })
          }
          pulledVotesByDomain.set(domain, list)
        }
      }
    }

    // 2. Push entries `other` lacks (all held entries if governing, else this device's own entries)
    for (const domain of readableDomains) {
      if (otherFaulted) break
      const lackedNames = [...(diff.lacked.get(domain) ?? [])]
      if (lackedNames.length === 0) continue
      const spec = session.peerDomain(domain)
      if (spec === undefined) continue
      const { entries: held, keys } = await session.peerEntries(domain, lackedNames)
      if (held.length === 0) continue
      if (session.canRestoreHost && domain !== AUTHORITY_DOMAIN) {
        const rows = held.map(e => entryRow(logId, spec, e.entry).row)
        try {
          await inTime(sendCopy(api, logId, domain, { entries: rows }, keysBeside(keys), step => signHostRequest({ to: api.address, action: 'give_copy', logId, body: step, issuedAtMs: info.nowMs, signer: identity })), rpcMs)
          pushedEntries += rows.length
        } catch (err) {
          if (errorMessage(err).startsWith('HOST_STALLED')) {
            record({ address, kind: 'stalled', domain, reason: errorMessage(err), atMs: session.nowMs() })
            otherFaulted = true
          }
        }
      } else {
        const toSend = domain === AUTHORITY_DOMAIN
          ? held.map(e => ({ e, at: entryRow(logId, spec, e.entry).row.at })).sort((a, b) => a.at - b.at).map(x => x.e)
          : held.filter(e => session.isOwnEntry(domain, e.copy))
        for (let i = 0; i < toSend.length; i += SUBMIT_BATCH_ENTRIES) {
          const slice = toSend.slice(i, i + SUBMIT_BATCH_ENTRIES)
          const items = slice.map(e => ({ entry: e.entry, keys: signerKeys([e.entry], keysBeside(keys)) }))
          const taken = await inTime(api.submitEntries(logId, { domain, items }), rpcMs).catch((err: unknown) => {
            if (errorMessage(err).startsWith('HOST_STALLED')) {
              record({ address, kind: 'stalled', domain, reason: errorMessage(err), atMs: session.nowMs() })
              otherFaulted = true
            }
            return []
          })
          pushedEntries += taken.filter(r => r.ok).length
        }
      }
    }

    // 3. Check `other`'s latest checkpoints for forged votes or root equivocation
    for (const domain of readableDomains) {
      if (otherFaulted) break
      const cp = await inTime(api.getLatestCheckpoint(logId, domain, { reader }), rpcMs).catch(() => null)
      if (cp === null) continue
      const named = rootNamed(cp.votes)
      if (named === null) {
        record({ address, kind: 'wrong-root', domain, reason: 'CHECKPOINT_VOTES_INVALID', atMs: session.nowMs() })
        otherFaulted = true
        continue
      }
      try {
        await session.signedRoot(cp, cp.steps)
      } catch (err) {
        const msg = errorMessage(err)
        if (/^(?:CHECKPOINT_|PATH_)/u.test(msg)) {
          record({ address, kind: 'wrong-root', domain, reason: msg, stateRoot: named.stateRoot, throughMs: named.cut.throughMs, atMs: session.nowMs() })
          otherFaulted = true
        }
        continue
      }
      const cutKey = `${domain}\0${named.cut.throughMs}\0${named.cut.authorityMs}`
      const prior = seenRoots.get(cutKey)
      if (prior !== undefined && prior.stateRoot !== named.stateRoot) {
        record({ address, kind: 'wrong-root', domain, reason: 'CHECKPOINT_ROOT_EQUIVOCATION', stateRoot: named.stateRoot, throughMs: named.cut.throughMs, atMs: session.nowMs() })
        if (prior.address !== address) {
          record({ address: prior.address, kind: 'wrong-root', domain, reason: 'CHECKPOINT_ROOT_EQUIVOCATION', stateRoot: prior.stateRoot, throughMs: named.cut.throughMs, atMs: session.nowMs() })
        }
        otherFaulted = true
      } else {
        seenRoots.set(cutKey, { stateRoot: named.stateRoot, address })
      }
      const best = otherCheckpoints.get(domain)
      if (best === undefined || named.cut.throughMs > best.throughMs) otherCheckpoints.set(domain, { address, throughMs: named.cut.throughMs })
    }

    if (!otherFaulted && cleanOther === null) cleanOther = api
  }

  // 4. Active-host withholding verification (runs only when another host supplied entries/votes we lacked, or active pruned without a checkpoint)
  let activeFaulted = false
  if (active !== null && (pulledByDomain.size > 0 || pulledVotesByDomain.size > 0 || otherCheckpoints.size > 0)) {
    const affected = [...new Set([...pulledByDomain.keys(), ...pulledVotesByDomain.keys()])]
    let activeNow = session.nowMs()
    try { activeNow = (await infoInTime(active, options.patienceMs)).nowMs } catch { /* fall through */ }
    const activeReader = signHostRequest({ to: active.address, action: 'read', logId, body: null, issuedAtMs: activeNow, signer: identity })

    if (affected.length > 0) {
      let activeDiff: Awaited<ReturnType<typeof compareWith>> | null = null
      try { activeDiff = await inTime(compareWith(active, activeNow, affected), rpcMs) } catch (err) {
        const msg = errorMessage(err)
        if (msg.startsWith('HOST_STALLED')) {
          record({ address: activeAddr, kind: 'stalled', reason: msg, atMs: session.nowMs() })
          activeFaulted = true
        } else if (msg.startsWith('HOST_LEFT')) {
          activeFaulted = true
        }
      }
      if (activeDiff !== null) {
        for (const domain of affected) {
          const pulled = pulledByDomain.get(domain) ?? []
          const lackedAtActive = activeDiff.lacked.get(domain) ?? new Set<string>()
          const spec = session.peerDomain(domain)
          if (pulled.length > 0 && spec !== undefined) {
            const alreadyAtActive = pulled.filter(p => !lackedAtActive.has(p.copy))
            const missingAtActive = pulled.filter(p => lackedAtActive.has(p.copy))
            // Case A: active's compareCopies says it ALREADY holds entries we never got from its pull/newsSince
            if (alreadyAtActive.length > 0) {
              const cur = session.hostCursor(domain)
              const news = await inTime(active.newsSince(logId, { [domain]: { entries: cur.entries, votes: cur.votes } }, { reader: activeReader }), rpcMs).catch(() => null)
              const page = await inTime(active.pullAfter(logId, domain, cur.entries, { votesAfter: cur.votes, reader: activeReader }), rpcMs).catch(() => null)
              const returned = new Set((page?.entries ?? []).map(e => e.copy))
              const hiddenInNews = news !== null && !news.includes(domain)
              const hiddenInPull = page !== null && !page.more && alreadyAtActive.some(p => !returned.has(p.copy))
              if (hiddenInNews || hiddenInPull) {
                record({ address: activeAddr, kind: 'withholding', domain, reason: 'ENTRIES_WITHHELD', atMs: session.nowMs() })
                activeFaulted = true
              }
            }
            // Case B: active lacks verified entries from another host -> offer them; honest lag heals, withholding refuses or drops
            if (missingAtActive.length > 0 && !activeFaulted) {
              let refusedReason: string | null = null
              let acceptedCopies: string[] = []
              if (session.canRestoreHost && domain !== AUTHORITY_DOMAIN) {
                try {
                  const rows = missingAtActive.map(p => entryRow(logId, spec, p.entry).row)
                  const allKeys = missingAtActive.flatMap(p => p.keys)
                  await inTime(sendCopy(active, logId, domain, { entries: rows }, keysBeside(allKeys), step => signHostRequest({ to: active.address, action: 'give_copy', logId, body: step, issuedAtMs: activeNow, signer: identity })), rpcMs)
                  acceptedCopies = missingAtActive.map(p => p.copy)
                } catch (err) {
                  refusedReason = errorMessage(err)
                }
              } else {
                const ordered = domain === AUTHORITY_DOMAIN
                  ? [...missingAtActive].sort((a, b) => entryRow(logId, spec, a.entry).row.at - entryRow(logId, spec, b.entry).row.at)
                  : missingAtActive
                try {
                  for (let i = 0; i < ordered.length; i += SUBMIT_BATCH_ENTRIES) {
                    const slice = ordered.slice(i, i + SUBMIT_BATCH_ENTRIES)
                    const results = await inTime(active.submitEntries(logId, { domain, items: slice.map(p => ({ entry: p.entry, keys: p.keys })) }), rpcMs)
                    for (const [j, r] of results.entries()) {
                      if (r.ok) acceptedCopies.push(slice[j]!.copy)
                      else if (!HONEST_LAG_CODES.has(r.code)) refusedReason ??= r.code
                    }
                  }
                } catch (err) {
                  refusedReason = errorMessage(err)
                }
              }
              if (refusedReason !== null) {
                if (!refusedReason.startsWith('HOST_LEFT')) {
                  const kind = refusedReason.startsWith('HOST_STALLED') ? 'stalled' : 'withholding'
                  record({ address: activeAddr, kind, domain, reason: kind === 'stalled' ? refusedReason : `ENTRIES_WITHHELD:${refusedReason}`, atMs: session.nowMs() })
                }
                activeFaulted = true
              } else if (acceptedCopies.length > 0) {
                // Verify active did not pretend ok:true and drop/hide them
                const recheck = await inTime(compareWith(active, activeNow, [domain]), rpcMs).catch(() => null)
                const stillLacked = recheck?.lacked.get(domain)
                if (stillLacked !== undefined && acceptedCopies.some(copy => stillLacked.has(copy))) {
                  record({ address: activeAddr, kind: 'withholding', domain, reason: 'ENTRIES_WITHHELD:dropped', atMs: session.nowMs() })
                  activeFaulted = true
                }
              }
            }
          }

          // Check withheld votes similarly
          const pulledV = pulledVotesByDomain.get(domain) ?? []
          const lackedVotes = activeDiff.lacked.get(votesDomain(domain)) ?? new Set<string>()
          if (pulledV.length > 0 && !activeFaulted) {
            const alreadyV = pulledV.filter(p => !lackedVotes.has(p.copy))
            const missingV = pulledV.filter(p => lackedVotes.has(p.copy))
            if (alreadyV.length > 0) {
              const cur = session.hostCursor(domain)
              const page = await inTime(active.pullAfter(logId, domain, cur.entries, { votesAfter: cur.votes, reader: activeReader }), rpcMs).catch(() => null)
              const returned = new Set((page?.votes ?? []).map(v => v.copy))
              if (page !== null && !page.more && alreadyV.some(p => !returned.has(p.copy))) {
                record({ address: activeAddr, kind: 'withholding', domain, reason: 'VOTES_WITHHELD', atMs: session.nowMs() })
                activeFaulted = true
              }
            }
            if (missingV.length > 0 && !activeFaulted) {
              let refusedReason: string | null = null
              try {
                const results = await inTime(active.submitEntries(logId, { domain: votesDomain(domain), items: missingV.map(v => ({ entry: v.entry, keys: v.keys })) }), rpcMs)
                for (const r of results) if (!r.ok && !HONEST_LAG_CODES.has(r.code)) refusedReason ??= r.code
              } catch (err) { refusedReason = errorMessage(err) }
              if (refusedReason !== null) {
                if (!refusedReason.startsWith('HOST_LEFT')) {
                  const kind = refusedReason.startsWith('HOST_STALLED') ? 'stalled' : 'withholding'
                  record({ address: activeAddr, kind, domain, reason: kind === 'stalled' ? refusedReason : `VOTES_WITHHELD:${refusedReason}`, atMs: session.nowMs() })
                }
                activeFaulted = true
              }
            }
          }
        }
      }
    }

    // Check active host's checkpoints for equivocation against other hosts and withholding behind pruned history
    for (const [domain, otherCp] of otherCheckpoints) {
      if (activeFaulted) break
      const activeCp = await inTime(active.getLatestCheckpoint(logId, domain, { reader: activeReader }), rpcMs).catch(() => null)
      if (activeCp !== null) {
        const activeNamed = rootNamed(activeCp.votes)
        if (activeNamed === null) {
          record({ address: activeAddr, kind: 'wrong-root', domain, reason: 'CHECKPOINT_VOTES_INVALID', atMs: session.nowMs() })
          activeFaulted = true
        } else {
          const cutKey = `${domain}\0${activeNamed.cut.throughMs}\0${activeNamed.cut.authorityMs}`
          const prior = seenRoots.get(cutKey)
          if (prior !== undefined && prior.stateRoot !== activeNamed.stateRoot) {
            record({ address: activeAddr, kind: 'wrong-root', domain, reason: 'CHECKPOINT_ROOT_EQUIVOCATION', stateRoot: activeNamed.stateRoot, throughMs: activeNamed.cut.throughMs, atMs: session.nowMs() })
            if (prior.address !== activeAddr) record({ address: prior.address, kind: 'wrong-root', domain, reason: 'CHECKPOINT_ROOT_EQUIVOCATION', stateRoot: prior.stateRoot, throughMs: activeNamed.cut.throughMs, atMs: session.nowMs() })
            activeFaulted = true
          } else {
            seenRoots.set(cutKey, { stateRoot: activeNamed.stateRoot, address: activeAddr })
          }
        }
      }
      if (session.prunedBehind().includes(domain) && (activeCp === null || activeCp.throughMs < otherCp.throughMs)) {
        record({ address: activeAddr, kind: 'withholding', domain, reason: 'CHECKPOINT_WITHHELD', throughMs: otherCp.throughMs, atMs: session.nowMs() })
        activeFaulted = true
      }
    }
  }

  if ((activeFaulted || faults.some(f => f.address === activeAddr)) && cleanOther !== null) {
    options.switchTo?.(cleanOther)
  }

  return { checked, pulledEntries, pulledVotes, pushedEntries, faults }
}
