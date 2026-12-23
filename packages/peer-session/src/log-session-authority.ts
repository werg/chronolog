import type { LogCheckpoint, PullAfterResponse, StoredLogEntry, TransferredCasNode } from './log-session-types.js'
import { bytesToHex, type PrincipalId } from '@chronolog/canonical'
import type { DomainFoldEngine, SignedFact } from '@chronolog/kernel'
import { factsNamedIn, AUTHORITY_DOMAIN, createAuthorityFact, signHostRequest, type JoinAttestation, type AuthorityAssertion } from './datalog-authority.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { AnchorStatement } from './log-anchors.js'
import type { GroupLockbox } from './log-session-identity.js'
import type { DomainRecord, DomainLogGenesis, BootResponse, SettledCommandRecord } from './log-session-types.js'
import { computeGenesisLogId } from './log-session-genesis.js'
import { domainLabel } from './domain-records.js'
import { PULL_PAGE_ENTRIES } from './log-session-wire-limits.js'
import type { LogBase } from './log-session-checkpoint-format.js'
import type { LogSession } from './log-session.js'
import type { ServiceCursor } from './log-session-store.js'

export interface LogSessionAuthorityAccess {
  ingestEntries(domain: string, entries: readonly StoredLogEntry[]): Promise<{ added: number; locked: boolean }>
  pullDomain(domain: string, initialPage?: PullAfterResponse): Promise<number>
  takeBootDelta(domain: string, response: BootResponse, from: 'cursor' | LogCheckpoint | null): Promise<void>
  /** Prewarm ML-DSA-65 verification of anchor statements in parallel before taking them. */
  prewarmAnchors(statements: readonly AnchorStatement[]): Promise<void>
  /** Take statements into their books without folding; returns the domains that took any. */
  takeAnchors(statements: readonly AnchorStatement[]): Set<string>
  anchorStatements(domain: string): readonly AnchorStatement[]
  /** The author time for a new fact of `domain` (clock clamped above the newest anchor and the last write). */
  authorNow(domain: string): number
  readonly serviceCursors: Map<string, string>
  /** Per domain started from a checkpoint's chain heads: per signer id, the seq its chain starts at here. */
  readonly anchorsFrom: ReadonlyMap<string, ReadonlyMap<string, number>>
  readonly host: LogSession['host']
  ensureAuthorityView(genesis: DomainLogGenesis): LogAuthorityView
  logGenesis(): Promise<DomainLogGenesis>
  readonly logId: LogSession['logId']
  readonly authorityView: LogAuthorityView | null
  readonly domainSpecs: Map<string, DomainRecord>
  readonly settledHistory: Map<string, SettledCommandRecord[]>
  readonly knownFacts: Map<string, Map<string, SignedFact>>
  readonly checkpointBases: Map<string, LogBase>
  readonly staleCheckpoints: Set<string>
  /** `LogSession.holdEarlier`. */
  holdEarlier(domain: string): Promise<void>
  /** Whether what the log withdrew since `domain`'s base was made is all held here, so none of it is in the base. */
  withdrawnSince(domain: string): boolean
  readonly settledEngines: Map<string, { readonly engine: DomainFoldEngine; applied: number }>
  rebuildDomainEngine(domain: string): Promise<void>
  readonly now: () => number
  readonly identity: LogSession['identity']
  hostNow(): number
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  lastBootResponse: BootResponse | null
  takeCheckpointContent(nodes: readonly TransferredCasNode[]): Promise<void>
  skewMs: number
  openLockbox(lb: GroupLockbox, group: string, epoch: number): Promise<Uint8Array>
  /** New secrets for the seat of whoever joins; their digests (`SeatSecrets.make`). */
  readonly makeSeatSecret: () => { readonly changingHex: string; readonly lastingHex: string | null }
  pullAuthority(reply?: { readonly from: ServiceCursor; readonly page: PullAfterResponse }): Promise<number>
  /**
   * Domains whose bindings wait for the boot answer's checkpoint (`bootFromHost`): an authority pull
   * binds no topic of theirs, so their programs are not fetched before the bundle that carries them
   * is checked and installed.
   */
  readonly bindingsAfterCheckpoint: Set<string>
  /** Bind every topic the authority bound that an engine does not run yet (`onBindings` first). */
  applyNewBindings(): Promise<void>
}

/** Pull the authority's new facts: how many were new, and whether the log withdrew more facts with them (`foldWithoutWithdrawn`). */
export async function pullAuthorityNow(session: LogSessionAuthorityAccess, initialPage?: PullAfterResponse): Promise<{ readonly added: number; readonly withdrew: boolean }> {
  if (!session.host) return { added: 0, withdrew: false }
  const genesis = await session.logGenesis()
  const view = session.ensureAuthorityView(genesis)
    const withdrawnBefore = view.latest().registers.withdrawn.size
    const added = await session.pullDomain(AUTHORITY_DOMAIN, initialPage)
  return { added, withdrew: view.latest().registers.withdrawn.size > withdrawnBefore }
}

/**
 * The log withdrew more facts: a withdrawn fact folds as if it was never sent, wherever it stands
 * in history. A domain whose history this device holds is folded again from its base without them;
 * one whose checkpoint base predates the withdrawal (`withdrawn` in its header) waits for an
 * administrator's checkpoint that leaves them out (`checkpointStale`).
 */
export async function foldWithoutWithdrawn(session: LogSessionAuthorityAccess): Promise<void> {
  for (const domain of session.domainSpecs.keys()) {
    const withdrawn = factsNamedIn(session.authorityView!.latest().registers.withdrawn, domain)
    if (withdrawn.size === 0) continue
    const settled = session.settledHistory.get(domain) ?? []
    const known = session.knownFacts.get(domain)
    const touched = settled.some(r => withdrawn.has(r.factId)) || [...(known?.keys() ?? [])].some(id => withdrawn.has(id))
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
 * Hand the service back each signer's latest statement it does not hold (it may have lost
 * statements, say restored from an older copy): a service that signs for the log then resumes its
 * own chain after its latest statement instead of signing a position again. Only domains whose
 * statements the boot answer carried in full are compared.
 */
async function repairServiceAnchors(session: LogSessionAuthorityAccess, response: BootResponse): Promise<void> {
  const repair: AnchorStatement[] = []
  for (const [domain, given] of Object.entries(response.anchors ?? {})) {
    if (given.length >= PULL_PAGE_ENTRIES) continue
    const known = new Map<string, number>()
    for (const a of given) known.set(a.signer, Math.max(known.get(a.signer) ?? -1, a.seq))
    const heads = new Map<string, AnchorStatement>()
    for (const a of session.anchorStatements(domain)) {
      const head = heads.get(a.signer)
      if (head === undefined || a.seq > head.seq) heads.set(a.signer, a)
    }
    for (const [signer, head] of heads) if (head.seq > (known.get(signer) ?? -1)) repair.push(head)
  }
  if (repair.length === 0 || !session.host) return
  // Best effort: the statements also reach the service from other devices
  await session.host.putAnchors(session.logId, repair.slice(0, 256)).catch(() => undefined)
}

/** `domain`'s first page as a boot answer carries it, or undefined when it carries none or was cut short on its way. */
export function bootFirstPage(response: BootResponse, domain: string): PullAfterResponse | undefined {
  const page = response.firstPages[domain], next = response.cursors[domain], nextAnchors = response.anchorCursors?.[domain], nextVotes = response.voteCursors?.[domain]
  const entries = response.deltaEntries[domain], anchors = response.anchors?.[domain], votes = response.votes?.[domain]
  if (page === undefined || next === undefined || nextAnchors === undefined || nextVotes === undefined || entries?.length !== page.entries || anchors?.length !== page.anchors || votes?.length !== page.votes) return undefined
  return { entries, anchors, votes, next, nextAnchors, nextVotes, more: page.more }
}

/** 1-RTT Boot against the host service (unauthenticated brand-new device OR returning authenticated principal). */
export async function bootFromHost(session: LogSessionAuthorityAccess, options?: {
  readonly authenticated?: boolean
  readonly trustedClaimers?: ReadonlySet<PrincipalId>
  /** `false`: replay from the genesis; the boot answer offers no checkpoints. */
  readonly checkpoints?: boolean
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
}): Promise<{
  readonly response: BootResponse
  readonly unwrappedLockboxCount: number
}> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const wantAuth = options?.authenticated ?? true
  const cursors: Record<string, string> = {}
  for (const [d, cursor] of session.serviceCursors) cursors[d] = cursor
  // Its chains from the heads its checkpoints named: the answer leaves out what came before
  const anchorsFrom: Record<string, (readonly [string, number])[]> = {}
  for (const [d, from] of session.anchorsFrom) if (from.size > 0) anchorsFrom[d] = [...from]

  const bootOnce = (): Promise<BootResponse> => {
    const reader = wantAuth ? signHostRequest({ action: 'boot', logId: session.logId, body: null, issuedAtMs: session.hostNow(), signer: session.identity }) : undefined
    return session.host!.boot({
      logId: session.logId,
      ...(reader !== undefined ? { reader } : {}),
      ...(options?.trustedClaimers !== undefined ? { trustedClaimers: options.trustedClaimers } : {}),
      ...(options?.checkpoints === false ? { checkpoints: false } : {}),
      cursors,
      ...(Object.keys(anchorsFrom).length > 0 ? { anchorsFrom } : {}),
    })
  }
  // What came along is kept in the store and not with the answer
  const { content, ...answer } = await session.withHostClock(bootOnce), response: BootResponse = { ...answer, content: [] }
  session.lastBootResponse = response
  // Anonymous boot answers can spend minutes in an edge cache. Keep the
  // current clock estimate until a fresh signed boot or clock sync updates it.
  if (wantAuth && Number.isFinite(response.nowMs)) session.skewMs = response.nowMs - session.now()

    if (computeGenesisLogId(response.genesis) !== session.logId || response.genesis.logId !== session.logId) throw new Error('SESSION_GENESIS_MISMATCH')
    // Prewarm anchor signatures in parallel before taking them (no fold yet): entries below are decided against them
    const allBootAnchors = Object.values(response.anchors ?? {}).flat()
    if (allBootAnchors.length > 0) await session.prewarmAnchors(allBootAnchors)
    for (const statements of Object.values(response.anchors ?? {})) session.takeAnchors(statements)
    await repairServiceAnchors(session, response)
    // What is missing or wrong is fetched when it is read
    await session.takeCheckpointContent(content).catch(() => undefined)
    // Install an offered authority checkpoint before pulling authority so cold readers skip historical
    // release/rebind entries and anchors in O(1). If absent or refused, full authority pull runs below.
    if (options?.checkpoints !== false && response.bestCheckpoints[AUTHORITY_DOMAIN] != null) {
      await options?.beforeAuthorityCatchUp?.(response)
    }
    // An empty public domain offered a checkpoint gets its programs from the bundle (its working
    // set): bind it once the checkpoint is checked and installed, not from the service before. A
    // refused or unreadable bundle changes nothing: the bindings then fetch what they lack
    const firstPage = (domain: string): PullAfterResponse | undefined => {
      if (cursors[domain] !== undefined || session.serviceCursors.has(domain)) return undefined
      // `response.anchors[domain]` was verified and taken above: `[]`, so `#pullDomain` only moves on past them
      const page = bootFirstPage(response, domain)
      return page && { ...page, anchors: [] }
    }
    const deferred = options?.beforeCatchUp !== undefined && options.checkpoints !== false
      ? Object.entries(response.bestCheckpoints).filter(([domain, cp]) => domain !== AUTHORITY_DOMAIN && cp?.bundle !== undefined &&
        domainLabel(session.domainSpecs.get(domain)) === 'public' && !session.checkpointBases.has(domain) && !(session.knownFacts.get(domain)?.size)).map(([domain]) => domain)
      : []
    for (const domain of deferred) session.bindingsAfterCheckpoint.add(domain)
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
        await session.pullAuthority(page ? { from: { entries: '', anchors: '', votes: '' }, page } : undefined)
      }
    } catch (err) {
      for (const domain of deferred) session.bindingsAfterCheckpoint.delete(domain)
      throw err
    }
    // Whoever waits for it hears of its failure
    statements?.catch(() => undefined)
    let unwrappedLockboxCount = 0
    for (const lb of response.lockboxes) {
      try { await session.openLockbox(lb, lb.group, lb.epoch); unwrappedLockboxCount++ } catch { /* not our lockbox */ }
    }
    let installing: Promise<void> | undefined
    try {
      installing = (await options?.beforeCatchUp?.(response))?.installing
    } finally {
      if (deferred.length > 0 && installing === undefined) {
        for (const domain of deferred) session.bindingsAfterCheckpoint.delete(domain)
        await session.applyNewBindings()
      }
    }
    // Still installing: what it leaves unbound (a refused or failed checkpoint) binds once it ends
    if (deferred.length > 0 && installing !== undefined) {
      void installing.catch(() => undefined).then(async () => {
        if (deferred.filter(domain => session.bindingsAfterCheckpoint.delete(domain)).length > 0) await session.applyNewBindings()
      }).catch(() => undefined)
    }
    await Promise.all(Object.keys(response.deltaEntries).filter(domain=>session.domainSpecs.has(domain)).map(async domain => {
      const cursor = response.cursors?.[domain]
      // The delta starts at this device's cursor, or past the checkpoint the answer offered: only
      // usable if this device installed that checkpoint (otherwise it replays from the start)
      const from = cursors[domain] !== undefined ? 'cursor' : response.bestCheckpoints[domain] ?? null
      const page = firstPage(domain)
      const cutShort = response.firstPages[domain] !== undefined && bootFirstPage(response, domain) === undefined
      if (!page && !cutShort && cursor !== undefined) await session.takeBootDelta(domain, response, from)
      await session.pullDomain(domain, page)
    }))
    await statements
    return { response, unwrappedLockboxCount }
}
export async function selfAdmit(session: LogSessionAuthorityAccess, params: (
  | {
      readonly accountId: string
      readonly attestation: {
        readonly issuerHex: string
        readonly issuedAtMs: number
        readonly expiresAtMs: number
        readonly signatureHex: string
      }
    }
  /**
   * Join with an invitation: the invite key's signature over this log, the invite and this device.
   * An invite bound to an account also needs that account's attested join, sent in the same fact.
   */
  | {
      readonly invite: { readonly inviteId: string; readonly signatureHex: string }
      readonly accountId?: string
      readonly attestation?: JoinAttestation
    }
  /** Join an open page (one that grants `@anyone` read): the device makes its key known. */
  | { readonly open: true }
) & {
  readonly lockboxes?: readonly GroupLockbox[]
  /** The name the device's person confirmed (`validDisplayName`): it rides with the join (`display_name`). */
  readonly displayName?: string
}): Promise<{
  readonly ok: boolean
  readonly unwrappedLockboxCount: number
  readonly reason?: string
}> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const joinFact = createAuthorityFact({
    logId: session.logId,
    author: session.identity,
    authorTimeMs: session.authorNow(AUTHORITY_DOMAIN),
    assertions: (() => {
      const join = (accountId: string, attestation: JoinAttestation): AuthorityAssertion => ({
        relation: 'join',
        accountId,
        issuerHex: attestation.issuerHex,
        issuedAtMs: attestation.issuedAtMs,
        expiresAtMs: attestation.expiresAtMs,
        signatureHex: attestation.signatureHex,
        ...(attestation.groups !== undefined && attestation.groups.length > 0 ? { groups: attestation.groups } : {}),
        ...(attestation.inviteId !== undefined ? { inviteId: attestation.inviteId } : {}),
        ...(attestation.limit !== undefined ? { limit: attestation.limit } : {}),
      })
      // The join carries this device's wrap key: an admitter's next sync (or an approval) seals it
      // the group keys without waiting for this device to come back and publish it
      // then a secret for its seat, which counts where its person has none yet, so that they can show
      // rights without a name from their first minute, and, last, the name its person confirmed, so the others know it by name from its first fact
      const tail: AuthorityAssertion[] = [
        { relation: 'wrap_key', wrapKeyHex: bytesToHex(session.identity.wrapPublicKey) },
        // A key that only works for its person has no seat, and gives them no secret
        ...('attestation' in params && (params.attestation as JoinAttestation | undefined)?.limit !== undefined ? [] : [{ relation: 'seat_secret' as const, ...session.makeSeatSecret() }]),
        ...(params.displayName !== undefined ? [{ relation: 'display_name' as const, displayName: params.displayName }] : []),
      ]
      if ('invite' in params) {
        const redeem: AuthorityAssertion = { relation: 'redeem', inviteId: params.invite.inviteId, signatureHex: params.invite.signatureHex }
        return params.accountId !== undefined && params.attestation !== undefined ? [join(params.accountId, params.attestation), redeem, ...tail] : [redeem, ...tail]
      }
      if ('open' in params) return [{ relation: 'open_join' }, ...tail]
      return [join(params.accountId, params.attestation), ...tail]
    })(),
  })
  const res = await session.host.selfAdmit(session.logId, {
    joinFact,
    ...(params.lockboxes !== undefined ? { lockboxes: params.lockboxes } : {}),
  })
  if (!res.ok) {
    return { ok: false, unwrappedLockboxCount: 0, reason: res.reason }
  }
    await session.ingestEntries(AUTHORITY_DOMAIN, [res.entry]); await session.pullAuthority()
    let unwrappedLockboxCount = 0
    for (const lb of res.lockboxes) { await session.openLockbox(lb, lb.group, lb.epoch); unwrappedLockboxCount++ }
    return { ok: true, unwrappedLockboxCount }
}
