import { bytesToHex } from '@chronolog/canonical'
import { verifyCheckpointClaim } from './log-signatures.js'
import type { DomainDecisions } from './log-anchors.js'
import type { GuestQuotaCarried, LogCheckpointBase, LogCheckpointHeader } from './log-session-checkpoint-format.js'
import type { DomainFoldEngine, SignedFact } from '@chronolog/kernel'
import { decodeCasNode } from '@chronolog/records'
import { AUTHORITY_DOMAIN, effectiveRole, type AuthorityRole } from './datalog-authority.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { ModulePrograms } from './log-programs.js'
import type { LogSessionStore } from './log-session-store.js'
import type { BootCheckpoint, DomainSpec, DomainLogGenesis, TransferredCasNode } from './log-session-types.js'
import { LOG_CHECKPOINT_FORMAT, type LogCheckpointBundle, checkpointBaseRecord, checkpointStateRoot, decodeCheckpointBundle } from './log-session-checkpoint-format.js'
import type { LogSession } from './log-session.js'

export interface LogSessionCheckpointsAccess {
  readonly prunedBehind: Set<string>
  readonly checkpointBases: Map<string, LogCheckpointBase>
  readonly serviceCursors: Map<string, string>
  readonly settledHistory: Map<string, readonly { readonly factId: string }[]>
  finality: LogSession['finality']
  /** Decide a domain's facts against the statements held (the authority's first). */
  decide(domain: string): DomainDecisions | null
  readonly knownFacts: Map<string, Map<string, SignedFact>>
  readonly domainSpecs: Map<string, DomainSpec>
  authorityView: LogAuthorityView | null
  rebuildDomainEngine(domain: string): Promise<void>
  withDomainLock<T>(domain: string, fn: () => Promise<T>): Promise<T>
  verifyForRelease(domain: string): Promise<boolean>
  readonly settledEngines: Map<string, { readonly engine: DomainFoldEngine; applied: number }>
  readonly staleCheckpoints: Set<string>
  readonly logId: LogSession['logId']
  readonly modulePrograms: ModulePrograms | null
  readonly host: LogSession['host']
  logGenesis(): Promise<DomainLogGenesis>
  readonly store: LogSessionStore | null
  /** The counted guest facts of `domain` at or before `throughMs` whose window reaches past it. */
  guestQuotaCarry(domain: string, throughMs: number): readonly GuestQuotaCarried[]
  /** Keep a checked checkpoint as a starting point for reads of the past. */
  keepPastCheckpoint(base: LogCheckpointBase): void
  /** Drop the live fold of `domain` and the copies reads of the past kept of it. */
  forgetFolds(domain: string): void
}

/** Export the final fold and referenced content at the domain's final cut. */
export async function exportCheckpoint(session: LogSessionCheckpointsAccess, domain: string): Promise<LogCheckpointBundle | null> {
  if (!session.domainSpecs.has(domain)) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
  if (session.authorityView === null) return null
  await session.rebuildDomainEngine(domain)
  return session.withDomainLock(domain, async () => {
    if (!await session.verifyForRelease(domain)) return null
    const base = session.settledEngines.get(domain)
      const spec = session.domainSpecs.get(domain)!
      const throughMs = session.finality(domain).finalThroughMs
      if (throughMs === null || !base || session.staleCheckpoints.has(domain)) return null
      const rows = session.settledHistory.get(domain) ?? []
      if (rows.length !== base.applied) return null
      const previous = session.checkpointBases.get(domain)
      if (previous !== undefined && previous.throughMs >= throughMs && rows.length === 0) return null
      const { settledHeight: _kernelHeight, ...state } = base.engine.exportState()
      const { nodes, externalPublicRoots } = await contentClosure(session, state, spec.label === 'public')
      const header: LogCheckpointHeader = { format: LOG_CHECKPOINT_FORMAT, domain, logId: session.logId,
        state, nodes: nodes.map(n => n.hash), throughMs, entryCount: rows.length + (previous?.entryCount ?? 0),
        withdrawn: session.authorityView!.latest().registers.withdrawn.size,
        ...(carry => carry.length > 0 ? { guestQuota: carry } : {})(session.guestQuotaCarry(domain, throughMs)) }
      return { header, nodes, externalPublicRoots, stateRoot: checkpointStateRoot(header) }
  })
}

// A broad layer of binary chunks must not crowd out the many small pages
// below an index. Keep the original payload allowance for large leaves and
// allow a further 2 MiB only for pages and indexes.
const PAGE_BYTES = 16 * 1024
const MAX_PUBLIC_CHECKPOINT_NODE_BYTES = 64 * 1024
const PAYLOAD_BUDGET = 2 * 1024 * 1024
const MAX_PUBLIC_CHECKPOINT_INLINE_BYTES = 4 * 1024 * 1024

/** Every content node the state references (`cas:sha256-…` values) and everything they link. */
async function contentClosure(session: LogSessionCheckpointsAccess, state: LogCheckpointHeader['state'], isPublic: boolean): Promise<Pick<LogCheckpointBundle, 'nodes' | 'externalPublicRoots'>> {
  const cas = session.modulePrograms?.options.cas
  const externalPublicRoots: string[] = []
  if (cas === undefined) return { nodes: [], externalPublicRoots }
  const roots = new Set<string>()
  const scan = (v: unknown): void => {
    if (typeof v === 'string') {
      const m = /^cas:sha256-([0-9a-f]{64})$/u.exec(v)
      if (m !== null) roots.add(m[1]!)
    } else if (Array.isArray(v)) for (const x of v) scan(x)
    else if (v !== null && typeof v === 'object') for (const x of Object.values(v as Record<string, unknown>)) scan(x)
  }
  for (const [, , value] of state.topics) scan(value)
  const out: TransferredCasNode[] = []
  const seen = new Set<string>()
  const queue = [...roots]
  let cursor = 0
  const deferred: TransferredCasNode[] = []
  let deferredBytes = 0
  let inlineBytes = 0
  while (cursor < queue.length) {
    const hash = queue[cursor++]!
    if (seen.has(hash)) continue
    seen.add(hash)
    let partition: 'public' | 'private' = 'public'
    let encoded = await cas.getRaw(hash, 'public')
    if (encoded === null && isPublic) {
      // A publisher may itself have booted from a sparse checkpoint.
      // Keep lazy nodes external and check availability before publication.
      externalPublicRoots.push(hash)
      continue
    }
    if (encoded === null) {
      encoded = await cas.getRaw(hash, 'private')
      partition = 'private'
    }
    if (encoded === null) throw new Error(`CHECKPOINT_CONTENT_MISSING:${hash}`)
    if (isPublic && (encoded.length > MAX_PUBLIC_CHECKPOINT_NODE_BYTES ||
      inlineBytes + encoded.length > MAX_PUBLIC_CHECKPOINT_INLINE_BYTES)) {
      externalPublicRoots.push(hash)
      continue
    }
    const { links } = decodeCasNode(encoded)
    if (isPublic && links.length === 0 && encoded.length > PAGE_BYTES) {
      if (deferredBytes + encoded.length <= PAYLOAD_BUDGET) {
        deferred.push({ hash, encoded, partition })
        deferredBytes += encoded.length
      } else externalPublicRoots.push(hash)
      continue
    }
    inlineBytes += encoded.length
    out.push({ hash, encoded, partition })
    for (const link of links) if (!seen.has(link)) queue.push(link)
  }
  for (const node of deferred) {
    if (inlineBytes + node.encoded.length > PAYLOAD_BUDGET) externalPublicRoots.push(node.hash)
    else {
      inlineBytes += node.encoded.length
      out.push(node)
    }
  }
  out.sort((a, b) => (a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0))
  return { nodes: out, externalPublicRoots }
}

/**
 * Verify the signed fold commitment, and the publisher's role in the final authority at the cut,
 * before installing the base. The cut must be inside the authority's final prefix here (so no later
 * authority fact can change who could sign it). Refused domains replay instead.
 */
type CheckpointCandidate = { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }

/**
 * A published checkpoint's bundle checked against its claim: the claim is signed, names this log,
 * the bundle's domain, cut and root; the authority is final through the cut; the claimer was an
 * owner or admin (of `trustedRoles`) at the cut; the log is not Paranoid; and no fact was withdrawn
 * since. Throws the reason otherwise.
 */
function checkPublished(session: LogSessionCheckpointsAccess, genesis: DomainLogGenesis, trustedRoles: ReadonlySet<AuthorityRole>, { checkpoint, bundle }: CheckpointCandidate, named: (domain: string) => void) {
  const { header, nodes, headerText } = decodeCheckpointBundle(bundle)
  const domain = header.domain
  named(domain)
  if (header.format !== LOG_CHECKPOINT_FORMAT || header.logId !== session.logId || !session.domainSpecs.has(domain)) throw new Error('CHECKPOINT_NOT_THIS_LOG')
  const claim = checkpoint.claim
  if (!verifyCheckpointClaim(claim) || claim.logId !== session.logId || claim.domain !== domain || claim.throughMs !== header.throughMs || claim.stateRoot !== checkpointStateRoot(headerText) || claim.stateRoot !== checkpoint.stateRoot || checkpoint.throughMs !== claim.throughMs) throw new Error('CHECKPOINT_CLAIM_INVALID')
  const authorityFinal = session.decide(AUTHORITY_DOMAIN)?.finalThroughMs ?? null
  if (authorityFinal === null || claim.throughMs > authorityFinal) throw new Error('CHECKPOINT_AUTHORITY_AHEAD')
  const regs = session.authorityView!.atTime(claim.throughMs).registers
  const role = effectiveRole(regs, genesis, bytesToHex(claim.signer))
  if (!role || !trustedRoles.has(role) || (role !== 'admin' && role !== 'owner')) throw new Error('CHECKPOINT_CLAIMER_UNTRUSTED')
  if (regs.approvalScope === 'every' || session.authorityView!.latest().registers.approvalScope === 'every') throw new Error('CHECKPOINT_PARANOID_LOG')
  if ((header.withdrawn ?? 0) < session.authorityView!.latest().registers.withdrawn.size) throw new Error('CHECKPOINT_WITHDRAWN')
  return { domain, header, nodes, headerText, claim }
}

/** The bundle carries every content node its header names, and its count is a count. */
async function takeContent(session: LogSessionCheckpointsAccess, header: LogCheckpointHeader, nodes: readonly TransferredCasNode[]): Promise<void> {
  if (!Number.isSafeInteger(header.entryCount) || header.entryCount < 0) throw new Error('CHECKPOINT_COUNT_INVALID')
  const hashes = new Set(nodes.map(n => n.hash))
  if (nodes.length !== header.nodes.length || header.nodes.some(h => !hashes.has(h))) throw new Error('CHECKPOINT_CONTENT_INCOMPLETE')
  await session.modulePrograms?.options.cas.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.encoded, partition: n.partition })))
}

export async function installCheckpoints(session: LogSessionCheckpointsAccess,
  candidates: readonly CheckpointCandidate[],
  options?: {
    readonly trustedRoles?: readonly AuthorityRole[]
    /**
     * Domains to start again from the checkpoint though they hold history: ones the service's
     * kept history moved past (`prunedBehind`). The checkpoint must reach past the domain's cursor;
     * the history before it is left behind (and this device no longer restores the service).
     */
    readonly rebase?: ReadonlySet<string>
  },
): Promise<{ readonly installed: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }> {
  const trustedRoles = new Set<AuthorityRole>(options?.trustedRoles ?? ['owner', 'admin'])
  const rebase = options?.rebase ?? new Set<string>()
  const refused: { domain: string; reason: string }[] = []
  const installed: string[] = []
  const host = session.host
  if (!host) return { installed, refused: candidates.map(() => ({ domain: '?', reason: 'SESSION_NO_HOST' })) }
  const genesis = await session.logGenesis()
  for (const candidate of candidates) {
      let domain = '?'
      try {
        const { header, nodes, headerText, claim } = checkPublished(session, genesis, trustedRoles, candidate, d => { domain = d })
        if (rebase.has(domain)) {
          if (!session.prunedBehind.has(domain) || claim.throughMs <= (session.checkpointBases.get(domain)?.throughMs ?? -1)) throw new Error('CHECKPOINT_NOT_AHEAD')
        } else if (session.checkpointBases.has(domain) || session.knownFacts.get(domain)?.size) throw new Error('CHECKPOINT_DOMAIN_NOT_EMPTY')
        await takeContent(session, header, nodes)
        const base = { ...header, stateRoot: claim.stateRoot }
        if (rebase.has(domain)) {
          for (const [id, fact] of session.knownFacts.get(domain) ?? []) if ((fact.authorTime ?? 0) <= claim.throughMs) {
            session.knownFacts.get(domain)?.delete(id)
            session.store?.deleteFact(domain,id)
          }
          session.prunedBehind.delete(domain)
          // The base it leaves stays a starting point for reads of the past, at its own cut
          const previous = session.checkpointBases.get(domain)
          if (previous !== undefined) session.keepPastCheckpoint(previous)
        }
        session.settledEngines.delete(domain)
        // A fold that went on from the base it leaves goes no further (one holding no fact past it
        // would otherwise pass for the new base's). Only an install that changes the base gets
        // here: an empty domain takes its first base, and a rebase a later cut; the same checkpoint
        // again is refused above, and a reopen restores its base and kept fold without installing
        session.forgetFolds(domain)
        session.checkpointBases.set(domain, base)
        session.store?.putCheckpointBase(domain, checkpointBaseRecord(claim.stateRoot, headerText))
        await session.rebuildDomainEngine(domain)
        installed.push(domain)
      } catch (err) { refused.push({ domain, reason: err instanceof Error ? err.message : String(err) }) }
    }
    return { installed, refused }
}

/**
 * Keep published checkpoints as starting points for reads of the past (`LogSession.snapshotAt`),
 * checked as `installCheckpoints` checks them, whatever history the domain holds. A domain keeps
 * the newest `PAST_CHECKPOINTS` of them.
 */
export async function addPastCheckpoints(session: LogSessionCheckpointsAccess, candidates: readonly CheckpointCandidate[]): Promise<{ readonly kept: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }> {
  const genesis = await session.logGenesis()
  const trusted = new Set<AuthorityRole>(['owner', 'admin'])
  const kept: string[] = []
  const refused: { domain: string; reason: string }[] = []
  for (const candidate of candidates) {
    let domain = '?'
    try {
      const { header, nodes, claim } = checkPublished(session, genesis, trusted, candidate, d => { domain = d })
      await takeContent(session, header, nodes)
      session.keepPastCheckpoint({ ...header, stateRoot: claim.stateRoot })
      kept.push(domain)
    } catch (err) { refused.push({ domain, reason: err instanceof Error ? err.message : String(err) }) }
  }
  return { kept, refused }
}
