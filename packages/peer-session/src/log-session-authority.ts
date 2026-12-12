import { bytesToHex } from '@chronolog/canonical'
import type { ReferenceResult } from '@chronolog/datalog'
import type { DomainFoldEngine } from '@chronolog/kernel'
import { computeFactId, type DomainSettlementStatement, type SignedFact } from '@chronolog/kernel'
import { verifyProllyProof } from '@chronolog/prolly'
import type { AuthorityRegisters } from './datalog-authority.js'
import {
  AUTHORITY_DOMAIN,
  createAuthorityFact,
  type JoinAttestation,
  sequencerChainOf,
  type SequencerChain,
  type SequencerTakeover,
  type AuthorityAssertion,
  type AuthorityRole,
} from './datalog-authority.js'
import { canLookupKey } from './authority-index.js'
import { LogAuthorityView, authorityGenesisAtEpoch, authorityViewEntries } from './log-authority-view.js'
import type { LogSessionStore } from './log-session-store.js'
import { createBootAuthProof, type GroupLockbox } from './log-session-identity.js'
import type {
  TrustAxesConfig,
  DomainSpec,
  DomainLogGenesis,
  StoredLogEntry,
  BootResponse,
  ChainTip,
  StatementDivergence,
  ChainWalk,
  SettledCommandRecord,
} from './log-session-types.js'
import { computeGenesisLogId, verifyAuthorityBinding, authorityGenesisOf } from './log-session-genesis.js'
import type { LogCheckpointBase } from './log-session-checkpoint-format.js'
import type { LogSession } from './log-session.js'
import { atBootTip } from './log-session-sync.js'

export interface LogSessionAuthorityAccess {
  readonly host: LogSession['host']
  ensureAuthorityView(genesis: DomainLogGenesis): LogAuthorityView
  logGenesis(): Promise<DomainLogGenesis>
  readonly divergences: Map<string, StatementDivergence>
  readonly authorityCursor: number
  readonly chainTips: Map<string, ChainTip>
  readonly logId: LogSession['logId']
  takeovers: readonly SequencerTakeover[]
  readonly store: LogSessionStore | null
  walkChain(domain: string, cursor: number, entries: readonly StoredLogEntry[], statements: readonly DomainSettlementStatement[], takeovers: readonly SequencerTakeover[], fill: boolean): Promise<ChainWalk>
  tipAt(domain: string, linked: readonly DomainSettlementStatement[], reached: number): ChainTip | null
  keepHistory(domain: string, linked: readonly DomainSettlementStatement[], reached: number, entries: readonly { readonly entry: StoredLogEntry; readonly byReference: boolean }[]): void
  setCursor(domain: string, position: number, tip?: ChainTip | null): void
  linkEmptyTail(domain: string, tipHeight: number, takeovers: readonly SequencerTakeover[]): Promise<void>
  readonly onBindings: (() => void) | undefined
  applyNewBindings(): Promise<void>
  readonly authorityView: LogAuthorityView | null
  readonly domainSpecs: Map<string, DomainSpec>
  readonly settledHistory: Map<string, SettledCommandRecord[]>
  readonly knownFacts: Map<string, Map<string, SignedFact>>
  readonly checkpointBases: Map<string, LogCheckpointBase>
  readonly staleCheckpoints: Set<string>
  readonly settledEngines: Map<string, { readonly engine: DomainFoldEngine; applied: number }>
  rebuildDomainEngine(domain: string): Promise<void>
  chainFor: { readonly takeovers: readonly SequencerTakeover[]; readonly chain: SequencerChain } | null
  readonly now: () => number
  readonly cursors: Map<string, number>
  readonly identity: LogSession['identity']
  hostNow(): number
  withHostClock<T>(call: () => Promise<T>): Promise<T>
  lastBootResponse: BootResponse | null
  genesisAxes: TrustAxesConfig | null
  skewMs: number
  openLockbox(lb: GroupLockbox, group: string, epoch: number): Promise<Uint8Array>
  pullAuthority(): Promise<number>
  ingestChainedPage(domain: string, cursor: number, entries: readonly StoredLogEntry[], walk: ChainWalk): Promise<{ readonly reached: number; readonly lockedAt?: number; readonly newCount: number; readonly touched: boolean }>
}

export async function pullAuthorityNow(session: LogSessionAuthorityAccess): Promise<number> {
  if (!session.host) return 0
  const view = session.ensureAuthorityView(await session.logGenesis())
  const withdrawnBefore = view.latest().registers.withdrawn.size
  let added = 0
  let retried = false
  // Along the authority's verified statement chain, as every domain's (`#walkChain`)
  while (!session.divergences.has(AUTHORITY_DOMAIN)) {
    const cursor = session.authorityCursor
    const tipBefore = session.chainTips.get(AUTHORITY_DOMAIN)?.hash
    const pulled = await session.host.pullAfter(session.logId, AUTHORITY_DOMAIN, cursor)
    if (pulled.takeovers.length !== session.takeovers.length) session.store?.putTakeovers(pulled.takeovers)
    session.takeovers = pulled.takeovers
    const walk = await session.walkChain(AUTHORITY_DOMAIN, cursor, pulled.entries, pulled.statements, pulled.takeovers, true)
    // The entries that go on from the cursor without a gap, each settled by a linked statement
    const taken: StoredLogEntry[] = []
    let reached = cursor
    for (const e of [...pulled.entries].sort((a, b) => a.position - b.position)) {
      if (e.position <= reached) continue
      if (e.position !== reached + 1 || !walk.settling.has(e.statementHeight)) break
      taken.push(e)
      reached = e.position
    }
    const entries = authorityViewEntries(taken, walk.settling, computeFactId)
    for (const e of entries) if (!view.has(e.factId)) session.store?.putAuthorityEntry(e)
    added += view.ingest(entries)
    const tip = session.tipAt(AUTHORITY_DOMAIN, walk.linked, reached)
    if (reached !== cursor || tip?.hash !== tipBefore) {
      session.keepHistory(AUTHORITY_DOMAIN, walk.linked, reached, taken.map(entry => ({ entry, byReference: true })))
      session.setCursor(AUTHORITY_DOMAIN, reached, tip)
    }
    if (walk.stop !== null) {
      if (walk.stop.kind === 'diverged') break
      // Pull again from the last verified position; a gap that persists fails the pull
      const progressed = reached > cursor || tip?.hash !== tipBefore
      if (!progressed && retried) {
        throw new Error(`${walk.stop.kind === 'gap' ? 'PULL_GAP' : 'PULL_STATEMENT_INVALID'}:${AUTHORITY_DOMAIN}: ${walk.stop.reason}`)
      }
      retried = !progressed
      continue
    }
    if (pulled.more !== true || reached === cursor) {
      if (pulled.more !== true) await session.linkEmptyTail(AUTHORITY_DOMAIN, pulled.tipHeight, pulled.takeovers)
      break
    }
  }
  if (added > 0) {
    // Before the domains fold under them: a heavy builtin their programs use starts loading now
    session.onBindings?.()
    await session.applyNewBindings()
  }
  if (view.latest().registers.withdrawn.size > withdrawnBefore) await foldWithoutWithdrawn(session)
  return added
}

/**
 * The log withdrew more facts: a withdrawn fact folds as if it was never sent, wherever it stands
 * in history. A domain whose history this device holds is folded again from its base without them;
 * one whose checkpoint base predates the withdrawal (`withdrawn` in its header) waits for an
 * administrator's checkpoint that leaves them out (`checkpointStale`).
 */
async function foldWithoutWithdrawn(session: LogSessionAuthorityAccess): Promise<void> {
  const withdrawn = session.authorityView!.latest().registers.withdrawn
  for (const domain of session.domainSpecs.keys()) {
    const settled = session.settledHistory.get(domain) ?? []
    const known = session.knownFacts.get(domain)
    const touched = settled.some(r => withdrawn.has(r.factId)) || [...(known?.keys() ?? [])].some(id => withdrawn.has(id))
    const base = session.checkpointBases.get(domain)
    if (base !== undefined && (base.withdrawn ?? 0) < withdrawn.size) session.staleCheckpoints.add(domain)
    if (!touched) continue
    session.settledEngines.delete(domain)
    await session.rebuildDomainEngine(domain)
  }
}

/** An authority view of this log: from the genesis, or from a verified `base` (a checkpoint's). */
export function newAuthorityView(session: LogSessionAuthorityAccess,
  genesis: DomainLogGenesis,
  base?: { readonly height: number; readonly registers: AuthorityRegisters; readonly evaluation: ReferenceResult },
): LogAuthorityView {
  const authorityGenesis = authorityGenesisOf(genesis)
  return new LogAuthorityView({
    logId: session.logId,
    genesisAt: epoch => {
      if (session.chainFor?.takeovers !== session.takeovers) {
        session.chainFor = { takeovers: session.takeovers, chain: sequencerChainOf(genesis, session.takeovers, { nowMs: session.now() }) }
      }
      return authorityGenesisAtEpoch(authorityGenesis, session.chainFor.chain, epoch)
    },
    ...(base !== undefined ? { base } : {}),
  })
}

/** 1-RTT Boot against the host service (unauthenticated brand-new device OR returning authenticated principal). */
export async function bootFromHost(session: LogSessionAuthorityAccess, options?: {
  readonly authenticated?: boolean
  readonly trustedClaimers?: ReadonlySet<string>
  /** `false`: replay from the genesis; the boot answer offers no checkpoints. */
  readonly checkpoints?: boolean
  /**
   * Runs once the boot answer is in and lockboxes are open, before the authority is pulled: the
   * place to start empty domains from the answer's checkpoints (`installCheckpoints`), so
   * neither the authority nor the domains are replayed from the genesis.
   */
  readonly beforeCatchUp?: (response: BootResponse) => Promise<void>
}): Promise<{
  readonly response: BootResponse
  readonly principalProofVerified: boolean
  readonly unwrappedLockboxCount: number
}> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const wantAuth = options?.authenticated ?? true
  const knownPositions: Record<string, number> = {}
  for (const [d, pos] of session.cursors.entries()) knownPositions[d] = pos

  const bootOnce = (): Promise<BootResponse> => {
    const authProof = wantAuth
      ? createBootAuthProof(
          session.identity,
          session.logId,
          bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(12))),
          session.hostNow(),
        )
      : undefined
    return session.host!.boot({
      logId: session.logId,
      ...(authProof !== undefined ? { authProof } : {}),
      ...(options?.trustedClaimers !== undefined ? { trustedClaimers: options.trustedClaimers } : {}),
      ...(options?.checkpoints === false ? { checkpoints: false } : {}),
      knownPositions,
    })
  }
  const response = await session.withHostClock(bootOnce)
  session.lastBootResponse = response
  if (response.genesis.logId === session.logId && computeGenesisLogId(response.genesis) === session.logId) session.genesisAxes = response.genesis.trustAxes
  if (Number.isFinite(response.nowMs)) session.skewMs = response.nowMs - session.now()

  let principalProofVerified = false
  const rootBound =
    response.genesis.logId === session.logId &&
    verifyAuthorityBinding(response.genesis, response.authorityStatement, response.authorityRoot, response.takeovers)
  if (rootBound && response.authenticated && response.principalProof !== null) {
    const verified = verifyProllyProof(response.authorityRoot, response.principalProof, {
      expectedKey: canLookupKey(session.identity.publicKeyHex, 'read', session.logId),
      expectedKeyMode: 'hash-keyed',
      expectedDomain: 'authority:can',
    })
    principalProofVerified = verified.valid && verified.kind === 'inclusion'
  }

  let unwrappedLockboxCount = 0
  for (const lb of response.lockboxes) {
    try {
      await session.openLockbox(lb, lb.group, lb.epoch)
      unwrappedLockboxCount += 1
    } catch {
      // Ignore lockboxes not meant for us
    }
  }

  if (options?.beforeCatchUp !== undefined) await options.beforeCatchUp(response)

  // The log's authority (public) comes first: domain commands fold under the heights they link
  if (!rootBound || session.authorityView === null || session.takeovers.length !== response.takeovers.length ||
    !atBootTip(session.chainTips.get(AUTHORITY_DOMAIN), session.authorityCursor, response.authorityStatement)) {
    await session.pullAuthority()
  }

  // Ingest delta entries returned directly in RTT #1, rebuilding each domain engine ONCE!
  for (const [dName, entries] of Object.entries(response.deltaEntries)) {
    if (!session.domainSpecs.has(dName)) continue
    if (entries.length === 0) continue
    // Only entries that go on from this session's verified chain are taken (a delta after a
    // checkpoint, or one leaving statements out, waits for the sync); each moves the cursor on
    const cursor = session.cursors.get(dName) ?? 0
    const walk = await session.walkChain(dName, cursor, entries, response.deltaStatements?.[dName] ?? [], response.takeovers, false)
    const page = await session.ingestChainedPage(dName, cursor, entries, walk)
    if (page.touched) await session.rebuildDomainEngine(dName)
  }

  return { response, principalProofVerified, unwrappedLockboxCount }
}

/**
 * RTT #2 self-admission for a brand-new device after unauthenticated RTT #1 boot: the device
 * signs a `join` fact carrying the issuer's attestation; the log decides its role.
 */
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
  /** Join an open log with one of its open roles. */
  | { readonly openRole: AuthorityRole }
) & {
  readonly lockboxes?: readonly GroupLockbox[]
  /** The name the device's person confirmed (`validDisplayName`): it rides with the join (`display_name`). */
  readonly displayName?: string
}): Promise<{
  readonly ok: boolean
  readonly principalProofVerified: boolean
  readonly unwrappedLockboxCount: number
  readonly reason?: string
}> {
  if (!session.host) throw new Error('SESSION_NO_HOST')
  const joinFact = createAuthorityFact({
    logId: session.logId,
    author: session.identity,
    authorTimeMs: session.now(),
    assertions: (() => {
      const join = (accountId: string, attestation: JoinAttestation): AuthorityAssertion => ({
        relation: 'join',
        accountId,
        issuerHex: attestation.issuerHex,
        issuedAtMs: attestation.issuedAtMs,
        expiresAtMs: attestation.expiresAtMs,
        signatureHex: attestation.signatureHex,
        ...(attestation.groups !== undefined && attestation.groups.length > 0 ? { groups: attestation.groups } : {}),
      })
      // The join carries this device's wrap key: an admitter's next sync (or an approval) seals it
      // the group keys without waiting for this device to come back and publish it
      // and, last, the name its person confirmed, so the others know it by name from its first fact
      const tail: AuthorityAssertion[] = [
        { relation: 'wrap_key', wrapKeyHex: bytesToHex(session.identity.wrapPublicKey) },
        ...(params.displayName !== undefined ? [{ relation: 'display_name' as const, displayName: params.displayName }] : []),
      ]
      if ('invite' in params) {
        const redeem: AuthorityAssertion = { relation: 'redeem', inviteId: params.invite.inviteId, signatureHex: params.invite.signatureHex }
        return params.accountId !== undefined && params.attestation !== undefined ? [join(params.accountId, params.attestation), redeem, ...tail] : [redeem, ...tail]
      }
      if ('openRole' in params) return [{ relation: 'open_join', role: params.openRole }, ...tail]
      return [join(params.accountId, params.attestation), ...tail]
    })(),
  })
  const res = await session.host.selfAdmit(session.logId, {
    joinFact,
    ...(params.lockboxes !== undefined ? { lockboxes: params.lockboxes } : {}),
  })
  if (!res.ok) {
    return { ok: false, principalProofVerified: false, unwrappedLockboxCount: 0, reason: res.reason }
  }
  // The root counts only when a statement signed by the genesis sequencer names it.
  const genesis = session.lastBootResponse?.genesis
  const rootBound =
    genesis !== undefined &&
    genesis.logId === session.logId &&
    verifyAuthorityBinding(genesis, res.authorityStatement, res.authorityRoot, res.takeovers)
  const verified = verifyProllyProof(res.authorityRoot, res.principalProof, {
    expectedKey: canLookupKey(session.identity.publicKeyHex, 'read', session.logId),
  })
  let unwrapped = 0
  for (const lb of res.lockboxes) {
    await session.openLockbox(lb, lb.group, lb.epoch)
    unwrapped += 1
  }
  return {
    ok: true,
    principalProofVerified: rootBound && verified.valid && verified.kind === 'inclusion',
    unwrappedLockboxCount: unwrapped,
  }
}
