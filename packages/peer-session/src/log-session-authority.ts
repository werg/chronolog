import { checkpointWhole } from './signed-root.js'
import type { LogCheckpoint, PullAfterResponse, StoredLogEntry, TransferredCasNode } from './log-session-types.js'
import type { DomainFoldEngine } from '@chronolog/kernel'
import { domainRecordOf } from './log-session-genesis.js'
import { entryRow, type EntryLogs, type TakenEntries } from './entry-log.js'
import type { WholeKey } from './log-keys.js'
import { domainFactKey, factsNamedIn } from './authority-registers.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { SignedHostRequest } from './authority-fold.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { LogEntrance, LogJoin } from './log-entrance.js'
import type { GroupLockbox } from './log-session-identity.js'
import type { DomainRecord, DomainLogGenesis, BootResponse, SettledCommandRecord } from './log-session-types.js'
import type { LogBase } from './log-session-checkpoint-format.js'
import type { LogSession } from './log-session.js'
import type { ServiceCursor } from './log-session-store.js'
import { isGenesisOf } from './genesis-parts.js'
import { errorMessage } from './log-session-wire-limits.js'

export interface LogSessionAuthorityAccess {
  passKeys(keys: readonly WholeKey[]): void
  ingestEntries(domain: string, entries: readonly StoredLogEntry[], keys?: readonly WholeKey[]): Promise<TakenEntries>
  pullDomain(domain: string, initialPage?: PullAfterResponse, told?: boolean): Promise<number>
  askNews(): Promise<void>
  takeBootDelta(domain: string, response: BootResponse, from: 'cursor' | LogCheckpoint | null): Promise<void>
  /** Hand the service the votes on `domain` held here that aren't among those `given` (`EntryLogs.again`). */
  repairServiceVotes(domain: string, given: ReadonlySet<string>): void
  /** The author time for a new fact of `domain` (clock clamped above all that voters have closed and the last write). */
  authorNow(domain: string): number
  readonly serviceCursors: Map<string, string>
  readonly host: LogSession['host']
  ensureAuthorityView(): LogAuthorityView
  readonly genesis: DomainLogGenesis
  readonly logId: LogSession['logId']
  readonly authorityView: LogAuthorityView | null
  readonly domainSpecs: Map<string, DomainRecord>
  readonly settledHistory: Map<string, SettledCommandRecord[]>
  readonly entries: EntryLogs
  readonly checkpointBases: Map<string, LogBase>
  readonly staleCheckpoints: Set<string>
  /** `LogSession.holdEarlier`. */
  holdEarlier(domain: string): Promise<void>
  /** Whether what the log withdrew since `domain`'s base was made is all held here, so none of it is in the base. */
  withdrawnSince(domain: string): boolean
  readonly settledEngines: Map<string, { readonly engine: DomainFoldEngine; applied: number; readonly withdrawn: ReadonlySet<string> }>
  rebuildDomainEngine(domain: string): Promise<void>
  readonly now: () => number
  readonly identity: LogSession['identity']
  hostNow(): number
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  lastBootResponse: BootResponse | null
  takeCheckpointContent(nodes: readonly TransferredCasNode[]): Promise<void>
  /** Put those of `hashes` that are standard programs of this build into the store; gives back the others. */
  takeStandardPrograms(hashes: readonly string[]): Promise<readonly string[]>
  /** The standard programs in this device's store. */
  standardHere(): readonly string[]
  skewMs: number
  openLockbox(lb: GroupLockbox, group: string, epoch: string): Promise<Uint8Array>
  /** Open any lockboxes delivered before authority knew their epoch (via peer or `SelfAdmitted.lockboxes`). */
  openHeldPeerLockboxes(): Promise<number>
  readRequest(): SignedHostRequest<null>
  boxesListed(boxes: readonly GroupLockbox[]): void
  entrance(): Promise<LogEntrance>
  readonly seatSecrets: LogSession['seatSecrets']
  /** The host in use doesn't have the log: open it there, if this device made it and no host ever had it. */
  beginAtHost(): Promise<boolean>
  /** A host has it. */
  begun(): void
  pullAuthority(reply?: { readonly from: ServiceCursor; readonly page: PullAfterResponse }): Promise<number>
  /**
   * Domains whose bindings wait for the boot answer's checkpoint (`bootFromHost`): an authority pull
   * binds no topic of theirs, so their programs are not fetched before the bundle that carries them
   * is checked and installed.
   */
  readonly bindingsAfterCheckpoint: Set<string>
  /** A checkpoint is bringing `domains`, until the answer is called: whoever asks what they hold waits for that (`LogSession.arrived`). */
  bringing(domains: readonly string[]): () => void
  /** Bind every topic the authority bound that an engine does not run yet (`onBindings` first). */
  applyNewBindings(): Promise<void>
}

/** Pull the authority's new facts: how many were new, and whether the log withdrew more facts with them (`foldWithoutWithdrawn`). */
export async function pullAuthorityNow(session: LogSessionAuthorityAccess, initialPage?: PullAfterResponse, told = false): Promise<{ readonly added: number; readonly withdrew: boolean }> {
  if (!session.host) return { added: 0, withdrew: false }
  const view = session.ensureAuthorityView()
    const withdrawnBefore = view.latest().registers.withdrawn.size
    const added = await session.pullDomain(AUTHORITY_DOMAIN, initialPage, told)
  return { added, withdrew: view.latest().registers.withdrawn.size > withdrawnBefore }
}

/**
 * The log withdrew more facts: a withdrawn fact folds as if it was never sent, wherever it stands
 * in history. A domain whose history this device holds is folded again from its base without them;
 * one whose checkpoint base predates the withdrawal (its `withdrawn`) waits for an
 * administrator's checkpoint that leaves them out (`checkpointStale`).
 */
export async function foldWithoutWithdrawn(session: LogSessionAuthorityAccess): Promise<void> {
  for (const domain of session.domainSpecs.keys()) {
    const { registers } = session.authorityView!.latest(), withdrawn = factsNamedIn(registers.withdrawn, domain)
    if (withdrawn.size === 0) continue
    const settled = session.settledHistory.get(domain) ?? []
    const known = session.entries.known.get(domain)
    // An entry that this device never had leaves its mark all the same, where its request is shown
    const folded = session.settledEngines.get(domain), marked = folded !== undefined && [...withdrawn].some(id => !folded.withdrawn.has(id) && registers.withdrawnRequests.has(domainFactKey(domain, id)))
    const touched = marked || settled.some(r => withdrawn.has(r.factId)) || [...(known?.keys() ?? [])].some(id => withdrawn.has(id))
    // A base of this device's own that holds one of them makes way for the history
    if (!session.withdrawnSince(domain)) await session.holdEarlier(domain)
    const base = session.checkpointBases.get(domain)
    if (base !== undefined && !session.withdrawnSince(domain)) session.staleCheckpoints.add(domain)
    if (!touched) continue
    session.settledEngines.delete(domain)
    await session.rebuildDomainEngine(domain)
  }
}
/**
 * Hand the service back the votes it does not hold (it may have lost some, say restored from an
 * older copy): one that votes itself then goes on after its latest vote instead of beginning a
 * second chain. Only domains whose votes the boot answer carried in full are compared.
 */
function repairServiceVotes(session: LogSessionAuthorityAccess, response: BootResponse): void {
  for (const [domain, { more }] of Object.entries(response.firstPages)) {
    if (!more) session.repairServiceVotes(domain, new Set((response.votes[domain] ?? []).map(v => v.copy)))
  }
}

/** `domain`'s first page as a boot answer carries it, or undefined when it carries none or was cut short on its way. */
export function bootFirstPage(response: BootResponse, domain: string): PullAfterResponse | undefined {
  const page = response.firstPages[domain], next = response.cursors[domain], nextVotes = response.voteCursors?.[domain]
  const entries = response.deltaEntries[domain], votes = response.votes?.[domain]
  if (page === undefined || next === undefined || nextVotes === undefined || entries?.length !== page.entries || votes?.length !== page.votes) return undefined
  return { entries, votes, keys: response.keys, next, nextVotes, more: page.more, ...(page.since === undefined ? {} : { since: page.since }) }
}

/** 1-RTT Boot against the host service (unauthenticated brand-new device OR returning authenticated principal). */
export async function bootFromHost(session: LogSessionAuthorityAccess, options?: {
  readonly authenticated?: boolean
  /** `false`: replay from the genesis; the boot answer offers no checkpoints. */
  readonly checkpoints?: boolean
  /** Bring the pictures beside the checkpoints along (`BootRequest.pictures`). */
  readonly pictures?: boolean
  /**
   * Optional hook invoked right after `boot()` answers (before `pullAuthority`) so the caller can
   * fetch and install an offered `authority` checkpoint (`response.bestCheckpoints.authority`).
   */
  readonly beforeAuthorityCatchUp?: (response: BootResponse) => Promise<void>
  /**
   * Runs once the boot answer is in and lockboxes are open, before the authority is pulled: the
   * place to start empty domains from the answer's checkpoints (`installCheckpoints`), so
   * neither the authority nor the domains are replayed from the genesis. It may go on installing
   * them after it returns (`installing`, which settles once it is done): the domains whose programs
   * the checkpoint carries then stay unbound until it settles, or until `LogSession.catchUpFromBoot`
   * takes the domain.
   */
  readonly beforeCatchUp?: (response: BootResponse) => Promise<void | { readonly installing: Promise<void> }>
  /** Optional boot response already fetched (e.g. piggybacked on `selfAdmit`) so this call skips a duplicate `/boot` RTT. */
  readonly preloadedBoot?: BootResponse
}): Promise<{
  readonly response: BootResponse
  readonly unwrappedLockboxCount: number
}> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const wantAuth = options?.authenticated ?? true
  const cursors: Record<string, string> = {}
  for (const [d, cursor] of session.serviceCursors) cursors[d] = cursor

  // Who asks without a name takes the answer that a cache has for everybody
  const has = wantAuth ? session.standardHere() : []
  const bootOnce = (): Promise<BootResponse> => {
    const reader = wantAuth ? session.readRequest() : undefined
    return session.host!.boot({
      logId: session.logId,
      ...(reader !== undefined ? { reader } : {}),
      ...(options?.checkpoints === false ? { checkpoints: false } : {}),
      ...(options?.pictures === true ? { pictures: true } : {}),
      ...(has.length > 0 ? { has } : {}),
      cursors,
    })
  }
  // What came along is kept in the store and not with the answer
  const preloaded = options?.preloadedBoot
  const { content, ...answer } = preloaded !== undefined && Object.keys(cursors).length === 0
    ? preloaded
    : await session.withHostClock(bootOnce).catch(async (err: unknown) => {
        if (!errorMessage(err).startsWith('LOG_NOT_FOUND') || !await session.beginAtHost()) throw err
        return session.withHostClock(bootOnce)
      })
  session.begun()
  const bestCheckpoints = Object.fromEntries(Object.entries(answer.bestCheckpoints).map(([domain, cp]) => [domain, cp === null ? null : checkpointWhole(cp, answer.votes[domain] ?? [])]))
  const response: BootResponse = { ...answer, bestCheckpoints, content: [] }
  session.lastBootResponse = response
  // Anonymous boot answers can spend minutes in an edge cache. Keep the
  // current clock estimate until a fresh signed boot or clock sync updates it.
  if (wantAuth && Number.isFinite(response.nowMs)) session.skewMs = response.nowMs - session.now()

    if (!isGenesisOf(response.genesis, session.logId)) throw new Error('SESSION_GENESIS_MISMATCH')
    repairServiceVotes(session, response)
    session.passKeys(response.keys)
    // What is missing or wrong is fetched when it is read
    await session.takeCheckpointContent(content).catch(() => undefined)
    // What the answer left out this build has: in the store before anything that runs it
    if (response.omitted !== undefined) await session.takeStandardPrograms(response.omitted).catch(() => undefined)
    // Install an offered authority checkpoint before pulling authority so cold readers skip historical
    // release/rebind entries and votes in O(1). If absent or refused, full authority pull runs below.
    if (options?.checkpoints !== false && response.bestCheckpoints[AUTHORITY_DOMAIN] != null) {
      await options?.beforeAuthorityCatchUp?.(response)
    }
    // An empty domain offered a checkpoint gets its programs from the bundle (its working
    // set): bind it once the checkpoint is checked and installed, not from the service before. A
    // refused or unreadable bundle changes nothing: the bindings then fetch what they lack
    const firstPage = (domain: string): PullAfterResponse | undefined => {
      if (cursors[domain] !== undefined || session.serviceCursors.has(domain)) return undefined
      return bootFirstPage(response, domain)
    }
    const deferred = options?.beforeCatchUp !== undefined && options.checkpoints !== false
      ? Object.entries(response.bestCheckpoints).filter(([domain, cp]) => domain !== AUTHORITY_DOMAIN && cp?.bundle !== undefined &&
        session.domainSpecs.has(domain) && !session.checkpointBases.has(domain) && !(session.entries.known.get(domain)?.size)).map(([domain]) => domain)
      : []
    for (const domain of deferred) session.bindingsAfterCheckpoint.add(domain)
    const arrived = session.bringing(deferred)
    /** What the checkpoints left unbound (refused, failed, or not to be installed) binds now, and nobody waits any more. */
    const bindRest = async (): Promise<void> => {
      try { if (deferred.filter(domain => session.bindingsAfterCheckpoint.delete(domain)).length > 0) await session.applyNewBindings() } finally { arrived() }
    }
    let statements: Promise<number> | undefined
    try {
      const authCp = response.bestCheckpoints[AUTHORITY_DOMAIN] ?? null
      const authCursor = response.cursors?.[AUTHORITY_DOMAIN]
      if (authCp !== null && authCursor !== undefined && cursors[AUTHORITY_DOMAIN] === undefined) {
        await session.takeBootDelta(AUTHORITY_DOMAIN, response, authCp)
        // Its entries came with the answer, and only the signers' statements about them are missing. Whatever stands on this checkpoint can show already;
        // a checkpoint that needs more waits for them (`installCheckpoints`)
        if (session.checkpointBases.has(AUTHORITY_DOMAIN)) statements = session.pullAuthority()
        else await session.pullAuthority()
      } else {
        const page = firstPage(AUTHORITY_DOMAIN)
        await session.pullAuthority(page ? { from: { entries: '', votes: '' }, page } : undefined)
      }
    } catch (err) {
      for (const domain of deferred) session.bindingsAfterCheckpoint.delete(domain)
      arrived()
      throw err
    }
    // Whoever waits for it hears of its failure
    statements?.catch(() => undefined)
    let unwrappedLockboxCount = 0
    for (const lb of response.lockboxes) {
      try { await session.openLockbox(lb, lb.group, lb.epoch); unwrappedLockboxCount++ } catch { /* not our lockbox */ }
    }
    unwrappedLockboxCount += await session.openHeldPeerLockboxes()
    if (wantAuth) session.boxesListed(response.lockboxes)
    let installing: Promise<void> | undefined
    try {
      installing = (await options?.beforeCatchUp?.(response))?.installing
    } finally {
      if (installing === undefined) await bindRest()
    }
    // Still installing: the rest binds once that ends
    if (installing !== undefined) void installing.catch(() => undefined).then(bindRest).catch(() => undefined)
    const pages = await Promise.all(Object.keys(response.deltaEntries).filter(domain => session.domainSpecs.has(domain)).map(async domain => {
      const cursor = response.cursors?.[domain]
      // The delta starts at this device's cursor, or past the checkpoint the answer offered: only
      // usable if this device installed that checkpoint (otherwise it goes on from its cursor, or from the start)
      const from = cursors[domain] !== undefined && response.votes[domain] === undefined ? 'cursor' : response.bestCheckpoints[domain] ?? null
      const page = firstPage(domain)
      const cutShort = response.firstPages[domain] !== undefined && bootFirstPage(response, domain) === undefined
      if (!page && !cutShort && cursor !== undefined) await session.takeBootDelta(domain, response, from)
      return [domain, page] as const
    }))
    // Whoever comes back has the entries now. Votes came with none of them, and most domains have no new ones
    if (pages.some(([domain, page]) => page === undefined && cursors[domain] !== undefined)) await session.askNews()
    await Promise.all(pages.map(([domain, page]) => session.pullDomain(domain, page, true)))
    await statements
    return { response, unwrappedLockboxCount }
}
/** Join as this device (`LogEntrance.join`), and take what the answer brings where the log is open to it now. */
export async function selfAdmit(session: LogSessionAuthorityAccess, how: LogJoin & { readonly lockboxes?: readonly GroupLockbox[] }): Promise<{ readonly unwrappedLockboxCount: number }> {
  const { genesis, entry, lockboxes } = await (await session.entrance()).join(how, session.seatSecrets)
  if (genesis === null) return { unwrappedLockboxCount: 0 }
  session.ensureAuthorityView()
  await session.ingestEntries(AUTHORITY_DOMAIN, [entryRow(genesis.logId, domainRecordOf(genesis, AUTHORITY_DOMAIN)!, entry.entry).row], entry.keys)
  await session.pullAuthority()
  for (const lb of lockboxes) await session.openLockbox(lb, lb.group, lb.epoch)
  return { unwrappedLockboxCount: lockboxes.length }
}
