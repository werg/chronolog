import { bytesToHex, sameStep, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { ContentAddressedStore } from '@chronolog/records'
import { decodeAnyEntry, decodeEntry, readEntry } from '@chronolog/kernel'
import { NegentropyReconciler, type NegentropyItem } from '@chronolog/kernel/negentropy'
import { shownCheck } from './shown-check.js'
import { contentOf } from './log-programs.js'
import { type AuthorityRegisters, domainFactKey } from './authority-registers.js'
import type { HostRequestAction, SignedHostRequest } from './authority-fold.js'
import { evaluateLogAuthority } from './log-entries.js'
import type { LogSessionStore } from './log-session-store.js'
import { type GroupLockbox, sealGroupLockbox } from './log-session-identity.js'
import type { DomainRecord, DomainLogGenesis } from './log-session-types.js'
import {SUBMIT_BATCH_ENTRIES} from './log-session-wire-limits.js'
import { entriesNamed, type NamedEntries } from './log-session-reconcile.js'
import { entryRow, votesDomain, votesRecord } from './entry-log.js'
import { domainRecordOf } from './log-session-genesis.js'
import type { GivenEntry, LogCheckpoint, StoredLogEntry } from './log-session-types.js'
import { encodeCheckpointBundle, type LogCheckpointBase } from './log-session-checkpoint-format.js'
import { rootNamed, rootsList, showRoot, signersOf } from './signed-root.js'
import { LOG_HISTORY_FORMAT, LOG_HISTORY_MAX_ENTRIES, LOG_HISTORY_MAX_FACTS, type LogHistoryRequest, type LogHistoryFact, type LogHistoryExport, historyFailure, HISTORY_FACT_ID } from './log-session-history.js'
import { errorMessage } from './log-session-wire-limits.js'
import type { SessionJudging } from './log-session-judging.js'
import type { LogSession } from './log-session.js'
import { compareCopies, endCopy, sendCopy, type CopiesDiffer, type CopyRequest, type HostLacks } from './log-copies.js'
import { asSent, shownOpenly, signerKeys, type EntryLogs, type KeptEntry } from './entry-log.js'
import type { KeyOf } from './log-keys.js'

export interface LogSessionRecoveryAccess {
  readonly store: LogSessionStore | null
  readonly host: LogSession['host']
  readonly genesis: DomainLogGenesis
  readonly domainSpecs: Map<string, DomainRecord>
  readonly entries: EntryLogs
  readonly keyOf: KeyOf
  /** Note durably that somebody gets these. */
  handOut(domain: string, factIds: readonly string[]): Promise<ReadonlySet<string>>
  readonly logId: LogSession['logId']
  unrestorable(): string | null
  mayRestore(): boolean
  /** Take what came of a domain and the votes on it, and go on pulling it from `next`. */
  takeFrom(domain: string, next: string, entries: NamedEntries | null, votes: NamedEntries | null): Promise<void>
  /** Note what the host in use lacks, by domain, until it is given. */
  owe(owed: HostLacks): void
  owed(): HostLacks | null
  /** From when on this device has all of `domain`: later than this (-1: from the beginning). Null where it can't say. */
  since(domain: string): number | null
  /** Whether `domain` is still held waiting to start from a checkpoint: never pull it from genesis before boot offers one. */
  heldForCheckpoint(domain: string): boolean
  /** The host has a domain only from there on. Whether this device can go on with that. */
  reaches(domain: string, since: number): boolean
  /** `BootResponse.startless` of the host in use. */
  startless(domain: string): boolean
  /** The state that enough signers signed and that this device started `domain` from. */
  publishedBase(domain: string): LogCheckpointBase | undefined
  /** Keep the hints of a checkpoint as content, for its readers (`encodeCheckpointBundle`). */
  keepBundle(domain: string, bytes: Uint8Array): Promise<NonNullable<LogCheckpoint['bundle']> | null>
  /** Give the host a checkpoint, now or as soon as somebody within reach has all of its state. */
  offerCheckpoint(said: LogCheckpoint, state: string | null): Promise<void>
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
  readonly groupKeys: Map<string, Map<string, Uint8Array>>
  readonly pseudonymSeeds: Map<string, Uint8Array>
  readonly storeLockboxes: LogSession['storeLockboxes']
  readonly cas: ContentAddressedStore | undefined
  readonly hostHolds: Set<string>
  readonly publishContent: LogSession['publishContent']
  readonly contentGone: SessionJudging['contentGone']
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

/** Only a vote with a root keeps its signature wherever it goes (`votesTogether`), so the others may come without. */
const namesRoot = (vote: ReturnType<typeof decodeAnyEntry>): boolean => vote.seal !== null && 'parts' in vote && vote.parts.some(([name]) => name === 'root')

/** Give the host the signed state that this device started `domain` from, as others start from it: with the votes for it, if enough of those who sign now gave them. Otherwise who signs states makes a new one (`owesStart`). */
async function offerStart(session: LogSessionRecoveryAccess, registers: AuthorityRegisters, domain: string, votes: readonly Uint8Array[]): Promise<void> {
  const base = session.publishedBase(domain)
  if (base === undefined) return
  const { lists, signers: { step } } = signersOf(session.logId, registers), { need, signers } = lists.get(rootsList(lists, domain))!, shown = new Map<string, ReturnType<typeof showRoot>>()
  for (const vote of (await session.entries.open(votesDomain(domain), votes)).filter(({ entry }) => namesRoot(decodeAnyEntry(entry))).map(showRoot)) {
    const by = bytesToHex(vote.head.by), named = rootNamed([vote])
    if (Object.hasOwn(signers, by) && signers[by]!.until * 60_000 > Math.max(vote.head.at ?? 0, base.cut.throughMs) && named !== null && sameStep(named.under, step) && named.stateRoot === base.stateRoot && named.cut.throughMs === base.cut.throughMs && named.cut.authorityMs === base.cut.authorityMs) shown.set(by, vote)
  }
  const enough: ReturnType<typeof showRoot>[] = []
  let left = need
  for (const [by, vote] of [...shown].sort(([a], [b]) => signers[b]!.weight - signers[a]!.weight || (a < b ? -1 : 1))) if (left > 0) { enough.push(vote); left -= signers[by]!.weight }
  const bundle = left > 0 ? null : await session.keepBundle(domain, encodeCheckpointBundle({ base }))
  if (bundle !== null) await session.offerCheckpoint({ domain, throughMs: base.throughMs, before: base.before, votes: enough, bundle }, base.state?.hash ?? null)
}

/** Export the locally held entries and the votes on their domains, by time range or id, without those the log withdrew or hid. Sealed ones named by id are shown opened. */
export async function exportHistory(session: LogSessionRecoveryAccess, request: LogHistoryRequest): Promise<LogHistoryExport> {
  const store = session.store
  if (store === null) throw historyFailure('notHeld', 'no device store keeps this log\'s history')
  const { genesis } = session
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
  const later = [...new Set([...domains, ...facts.map(f => f.domain)])].filter(d => domainRecordOf(genesis, d) === undefined).map(d => [d, session.domainSpecs.get(d)!.privacy.content] as const)
  return {format:LOG_HISTORY_FORMAT,genesis,facts,...later.length > 0 ? { readers: Object.fromEntries(later) } : {},keys:signerKeys([...entries.map(e => e.entry!), ...facts.map(f => f.entry), ...votes], session.keyOf),runs:[...domains].map(domain=>({domain,entries:entries.filter(e=>e.domain===domain).map(asSent)})),...(votes.length > 0 ? {votes} : {})}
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

/** Give a service that lost the log all of it that is held here, where this device may (`mayRestore`). Checkpoints, other recipients’ lockboxes and exported views are not reconstructed. */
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
  if (why !== null) throw new Error(`COPY_INCOMPLETE: ${why}`)
  if (!session.mayRestore()) throw new Error('COPY_UNAUTHORIZED: a device that governs the page gives its log back')
  return { restored: true, ...(await giveHeld(session, session.genesis))! }
}

/** An entry as another copy gets it: what the log withdrew or hid, without its body. */
function givenBack(row: KeptEntry, gone: ReadonlySet<string>): StoredLogEntry {
  const sent = asSent(row), { entry: _, ...stub } = sent
  return gone.has(domainFactKey(row.domain, row.id)) ? stub : sent
}

/** Seal every epoch key this device holds, and the log lists, to itself on the service. Answers how many. */
async function storeOwnKeys(session: LogSessionRecoveryAccess, registers: AuthorityRegisters): Promise<number> {
  const lockboxes: GroupLockbox[] = []
  for (const [group, byEpoch] of session.groupKeys) {
    const epochs = registers.groups.get(group)?.epochs
    for (const [epoch, key] of byEpoch) {
      if (epochs?.has(epoch) !== true) continue
      const pseudonymSeed = session.pseudonymSeeds.get(`${group}@${epoch}`)
      lockboxes.push(await sealGroupLockbox({
        logId: session.logId,
        group,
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
  return await giveHeld(session, null) !== null
}

/** What is held here of these domains and the votes on them, to compare with a host's. */
function copiesHere(session: LogSessionRecoveryAccess, genesis: DomainLogGenesis, loaded: { readonly entries: readonly KeptEntry[]; readonly votes: ReadonlyMap<string, readonly Uint8Array[]> }, domains: readonly string[], votes: boolean): Map<string, CopyHere> {
  const out = new Map<string, CopyHere>()
  for (const domain of domains) {
    const fromMs = (session.since(domain) ?? -1) + 1, items = (rows: readonly StoredLogEntry[]) => rows.map(e => ({ timestamp: e.at, id: e.copy }))
    out.set(domain, { fromMs, items: items(loaded.entries.filter(e => e.domain === domain)) })
    if (votes) out.set(votesDomain(domain), { fromMs, items: items(voteRows(session, genesis, domain, loaded.votes.get(domain) ?? [])) })
  }
  return out
}

const voteRows = ({ logId, domainSpecs }: LogSessionRecoveryAccess, genesis: DomainLogGenesis, domain: string, votes: readonly Uint8Array[]): StoredLogEntry[] => {
  const records = votesRecord(domainSpecs.get(domain) ?? domainRecordOf(genesis, domain)!)
  return votes.map(entry => entryRow(logId, records, entry).row)
}

/** What is here of a domain, to compare. */
interface CopyHere {
  readonly items: readonly NegentropyItem[]
  /** Where this copy starts from a signed state: what is dated before isn't here, and isn't missing. */
  readonly fromMs?: number
}

/** Compare what is here of these domains with the host's. */
function compareWithHost(session: LogSessionRecoveryAccess, copies: ReadonlyMap<string, CopyHere>): Promise<CopiesDiffer> {
  const sets = new Map([...copies].map(([domain, { items }]) => [domain, new NegentropyReconciler(items)])), of = <T>(domains: Iterable<string>, get: (domain: string) => T) => Object.fromEntries([...domains].map(d => [d, get(d)]))
  return compareCopies(
    messages => ({ domains: of(Object.keys(messages), d => sets.get(d)!.reconcile(messages[d]!)), next: '', lacks: [] }),
    messages => session.withHostClock(() => session.host!.compareCopies(session.logId, messages, { reader: session.readRequest() })),
    of(copies.keys(), d => sets.get(d)!.initiate(copies.get(d)!.fromMs)),
  )
}

/**
 * Compare what this device read from one host with what another has: what is missing here is taken, and the pulls go on from where that
 * host's store ends. What that host lacks is owed to it (`addToRestored`). One request where both are equal. False where nothing is kept here to compare.
 */
export async function meetHost(session: LogSessionRecoveryAccess): Promise<boolean> {
  const { store, genesis } = session
  if (store === null) return false
  await store.flush()
  const loaded = await wholeLog(session, store)
  if (loaded === null) return false
  // Do not bypass checkpoint-first boot for domains that have not started yet (held for their
  // checkpoint, or authority before any authority entries or checkpoint base exist locally).
  const hasAuthority = loaded.entries.some(e => e.domain === AUTHORITY_DOMAIN) || session.publishedBase(AUTHORITY_DOMAIN) !== undefined
  const domains = [
    ...(hasAuthority ? [AUTHORITY_DOMAIN] : []),
    ...[...session.domainSpecs.keys()].filter(domain => domain !== AUTHORITY_DOMAIN && !session.heldForCheckpoint(domain)),
  ]
  if (domains.length === 0) return false
  const { lacked, missing, next, since } = await compareWithHost(session, copiesHere(session, genesis, loaded, domains, true))
  for (const domain of domains) {
    if (since[domain] !== undefined && !session.reaches(domain, since[domain])) continue
    const names = missing.get(domain)!, votes = missing.get(votesDomain(domain))!
    const entries = names.size > 0 ? await entriesNamed(session, domain, [...names]) : null, given = votes.size > 0 ? await entriesNamed(session, votesDomain(domain), [...votes]) : null
    await session.takeFrom(domain, next, entries, given)
  }
  session.owe({ lacked, since })
  return true
}

/**
 * Give the host what is held here and it lacks: all of it where this device may (`mayRestore`), its own entries otherwise. `missing`:
 * the genesis, of a log that it doesn't have. Null where nothing can be given now.
 */
async function giveHeld(session: LogSessionRecoveryAccess, missing: DomainLogGenesis | null): Promise<{ readonly entries: number; readonly lockboxes: number } | null> {
  const { host, store, genesis, logId } = session
  if (host === null) throw new Error('SESSION_NO_HOST')
  const mayGive = session.mayRestore(), knowsMe = missing === null && session.reads()
  if (store === null || (!mayGive && !knowsMe)) return null
  await store.flush()
  const loaded = await wholeLog(session, store)
  if (loaded === null) return null
  const others = [...session.domainSpecs.keys()].filter(domain => domain !== AUTHORITY_DOMAIN)
  const held = (domain: string) => loaded.entries.filter(e => e.domain === domain)
  // What all that is held here says: a session beside this one may have noted a withdrawal that this one hasn't read
  const authority = held(AUTHORITY_DOMAIN).flatMap(e => e.entry === undefined ? [] : [readEntry(decodeEntry(e.entry))])
  const { registers } = evaluateLogAuthority(genesis, authority, { ...shownCheck(session.keyOf), decides: await import('./authority-decides.js') }), gone = new Set([...registers.withdrawn.keys(), ...registers.hidden.keys()])
  await session.syncClock()
  const sign: CopyRequest = step => session.request('give_copy', logId, step)
  // What a session found as it met this host is known already (`meetHost`)
  let owed = missing === null ? session.owed() : null
  const compared = async (domains: readonly string[]): Promise<void> => {
    owed ??= await compareWithHost(session, copiesHere(session, genesis, loaded, [AUTHORITY_DOMAIN, ...others], mayGive))
    for (const domain of domains) lacks.set(domain, held(domain).filter(e => owed!.lacked.get(domain)?.has(e.copy) === true))
  }
  // One the log doesn't know yet can compare nothing: its authority entries go whole, and show who it is
  if (!knowsMe) session.noteOnlyHere(loaded.entries.length)
  const lacks = new Map<string, readonly KeptEntry[]>([[AUTHORITY_DOMAIN, held(AUTHORITY_DOMAIN)]])
  if (knowsMe) await compared([AUTHORITY_DOMAIN, ...others])
  const added: KeptEntry[] = []
  /** Up to where the host's copy goes back with this one's, if that is further than it did, or not to the beginning. */
  const goesBackTo = (domain: string): number | undefined => {
    const here = domain === AUTHORITY_DOMAIN ? null : session.since(domain)
    if (here === null) return undefined
    return (missing === null ? here < (owed!.since[domain] ?? -1) : here >= 0) ? here : undefined
  }
  const give = async (domain: string) => {
    const rows = lacks.get(domain)!, since = goesBackTo(domain)
    if (mayGive) {
      if (rows.length > 0 || since !== undefined || (missing !== null && domain === AUTHORITY_DOMAIN)) await session.withHostClock(() => sendCopy(host, logId, domain, { ...(missing === null || domain !== AUTHORITY_DOMAIN ? {} : { genesis: missing }), entries: rows.map(e => givenBack(e, gone)), ...(since === undefined ? {} : { since }) }, session.keyOf, sign))
      added.push(...rows)
      lacks.set(domain, [])
      return
    }
    const own = new Set(rows.filter(e => e.entry !== undefined && !gone.has(domainFactKey(domain, e.id)) && bytesToHex(decodeAnyEntry(e.entry).head.by) === session.identity.id))
    const mine = [...own], left = rows.filter(e => !own.has(e))
    for (let i = 0; i < mine.length; i += SUBMIT_BATCH_ENTRIES) {
      const some = mine.slice(i, i + SUBMIT_BATCH_ENTRIES)
      const items = some.map(({ entry }): GivenEntry => ({ entry: entry!, keys: signerKeys([entry!], session.keyOf) }))
      const taken = await session.withHostClock(() => host.submitEntries(logId, { domain, items }))
      for (const [j, { ok }] of taken.entries()) (ok ? added : left).push(some[j]!)
    }
    lacks.set(domain, left)
  }
  const note = () => session.noteOnlyHere([...lacks.values()].reduce((n, rows) => n + rows.length, 0))
  if (knowsMe) note()
  await give(AUTHORITY_DOMAIN)
  if (missing !== null) for (const domain of others) lacks.set(domain, held(domain))
  else if (!knowsMe) { await compared(others); note() }
  for (const domain of others) { await give(domain); note() }
  if (mayGive) for (const [domain, votes] of loaded.votes) {
    if (votes.length === 0) continue
    const known = owed?.lacked.get(votesDomain(domain)), left = known === undefined ? votes : voteRows(session, genesis, domain, votes).flatMap(row => known.has(row.copy) ? row.entry! : [])
    if (left.length > 0) await session.withHostClock(() => sendCopy(host, logId, domain, { votes: left }, session.keyOf, sign))
  }
  // Whoever comes first finds a state to start from. One whose parts aren't all here goes there as soon as somebody has them
  if (mayGive) for (const domain of [AUTHORITY_DOMAIN, ...others]) {
    if (missing === null && !session.startless(domain)) continue
    await offerStart(session, registers, domain, loaded.votes.get(domain) ?? [])
  }
  if (missing !== null) await session.withHostClock(() => endCopy(host, logId, sign))
  // On `addToRestored` (`missing === null`), check all held entries' declared content too: the device
  // that restored the log may have held every authority bind entry without holding a bound module's
  // CAS body locally (e.g. a topic it never folded), whereas this device holds it and can replenish it.
  const contentEntries = missing === null ? loaded.entries : added
  if (contentEntries.length > 0) await restoreDeclaredContent(session, contentEntries, gone)
  // The service lost the keys sealed to this device too
  const lockboxes = await storeOwnKeys(session, registers)
  note()
  return { entries: added.length, lockboxes }
}
