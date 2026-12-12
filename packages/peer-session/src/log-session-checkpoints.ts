import { bytesToHex } from '@chronolog/canonical'
import { verifyNotaryCheckpoint, type NotaryReceipt } from './log-notary.js'
import type { NotaryCursor } from './log-session-store.js'
import type { NotaryCheckpointBase, NotaryCheckpointHeader } from './log-session-checkpoint-format.js'
import type { DomainFoldEngine, SignedFact } from '@chronolog/kernel'
import { decodeCasNode } from '@chronolog/records'
import { AUTHORITY_DOMAIN, effectiveRole, type AuthorityRole } from './datalog-authority.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { ModulePrograms } from './log-programs.js'
import type { LogSessionStore } from './log-session-store.js'
import type { BootCheckpoint, DomainSpec, DomainLogGenesis, TransferredCasNode } from './log-session-types.js'
import { LOG_CHECKPOINT_FORMAT, type LogCheckpointBundle, checkpointStateRoot, decodeCheckpointBundle } from './log-session-checkpoint-format.js'
import type { LogSession } from './log-session.js'

export interface LogSessionCheckpointsAccess {
  readonly prunedBehind: Set<string>
  readonly notaryBases: Map<string, NotaryCheckpointBase>
  readonly notaryCursors: Map<string, NotaryCursor>
  readonly notaryFacts: Map<string, Map<string, NotaryReceipt>>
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
}

/** Export the settled fold and referenced content at the minimum of the verified authority and domain watermarks. */
export async function exportCheckpoint(session: LogSessionCheckpointsAccess, domain: string): Promise<LogCheckpointBundle | null> {
  if (!session.domainSpecs.has(domain)) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
  if (session.authorityView === null) return null
  await session.rebuildDomainEngine(domain)
  return session.withDomainLock(domain, async () => {
    if (!await session.verifyForRelease(domain)) return null
    const base = session.settledEngines.get(domain)
      const spec = session.domainSpecs.get(domain)!
      const throughMs = Math.min(session.notaryCursors.get(domain)?.throughMs ?? -1, session.notaryCursors.get(AUTHORITY_DOMAIN)?.throughMs ?? -1)
      if (throughMs < 0 || !base || session.staleCheckpoints.has(domain)) return null
      const rows = [...(session.notaryFacts.get(domain) ?? [])].filter(([, r]) => r.receivedAtMs <= throughMs)
      if (rows.length !== base.applied) return null
      const previous = session.notaryBases.get(domain)
      let lastAuthorKey = previous?.lastAuthorKey
      if (spec.order === 'authored') for (const [factId] of rows) {
        const authorTime = session.knownFacts.get(domain)!.get(factId)!.authorTime ?? 0
        if (!lastAuthorKey || authorTime > lastAuthorKey.authorTime || (authorTime === lastAuthorKey.authorTime && factId > lastAuthorKey.factId)) lastAuthorKey = { authorTime, factId }
      }
      const { settledHeight: _kernelHeight, ...state } = base.engine.exportState()
      const { nodes, externalPublicRoots } = await contentClosure(session, state, spec.label === 'public')
      const header: NotaryCheckpointHeader = { format: LOG_CHECKPOINT_FORMAT, domain, logId: session.logId,
        state, nodes: nodes.map(n => n.hash), throughMs, authorityThroughMs: throughMs, entryCount: rows.length + (previous?.entryCount ?? 0),
        withdrawn: session.authorityView!.latest().registers.withdrawn.size, ...(lastAuthorKey ? { lastAuthorKey } : {}) }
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
async function contentClosure(session: LogSessionCheckpointsAccess, state: NotaryCheckpointHeader['state'], isPublic: boolean): Promise<Pick<LogCheckpointBundle, 'nodes' | 'externalPublicRoots'>> {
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

/** Verify the signed fold commitment and publisher role at the authority cut before installing the base. Refused domains replay instead. */
export async function installCheckpoints(session: LogSessionCheckpointsAccess,
  candidates: readonly { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }[],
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
  for (const { checkpoint, bundle } of candidates) {
      let domain = '?'
      try {
        const { header, nodes, headerText } = decodeCheckpointBundle(bundle)
        domain = header.domain
        if (header.format !== LOG_CHECKPOINT_FORMAT || header.logId !== session.logId || !session.domainSpecs.has(domain)) throw new Error('CHECKPOINT_NOT_THIS_LOG')
        const claim = checkpoint.notaryClaim
        if (!verifyNotaryCheckpoint(claim) || claim.logId !== session.logId || claim.domain !== domain || claim.throughMs !== header.throughMs || claim.authorityThroughMs !== header.authorityThroughMs || claim.lastAuthorKey?.authorTime !== header.lastAuthorKey?.authorTime || claim.lastAuthorKey?.factId !== header.lastAuthorKey?.factId || claim.stateRoot !== checkpointStateRoot(headerText) || claim.stateRoot !== checkpoint.stateRoot || checkpoint.throughMs !== claim.throughMs || checkpoint.authorityThroughMs !== claim.authorityThroughMs) throw new Error('CHECKPOINT_CLAIM_INVALID')
        if (claim.authorityThroughMs !== claim.throughMs || claim.authorityThroughMs > (session.notaryCursors.get(AUTHORITY_DOMAIN)?.throughMs ?? -1)) throw new Error('CHECKPOINT_AUTHORITY_AHEAD')
        const regs = session.authorityView!.atTime(claim.authorityThroughMs).registers
        const role = effectiveRole(regs, genesis, bytesToHex(claim.signer))
        if (!role || !trustedRoles.has(role) || (role !== 'admin' && role !== 'owner')) throw new Error('CHECKPOINT_CLAIMER_UNTRUSTED')
        if (regs.approvalScope === 'every' || session.authorityView!.latest().registers.approvalScope === 'every') throw new Error('CHECKPOINT_PARANOID_LOG')
        if ((header.withdrawn ?? 0) < session.authorityView!.latest().registers.withdrawn.size) throw new Error('CHECKPOINT_WITHDRAWN')
        if (rebase.has(domain)) {
          if (!session.prunedBehind.has(domain) || claim.throughMs <= (session.notaryCursors.get(domain)?.throughMs ?? -1)) throw new Error('CHECKPOINT_NOT_AHEAD')
        } else if (session.notaryBases.has(domain) || session.notaryFacts.get(domain)?.size) throw new Error('CHECKPOINT_DOMAIN_NOT_EMPTY')
        if (!Number.isSafeInteger(header.entryCount) || header.entryCount < 0 || (session.domainSpecs.get(domain)?.order === 'authored' && header.entryCount > 0 && !header.lastAuthorKey)) throw new Error('CHECKPOINT_ORDER_INVALID')
        const hashes = new Set(nodes.map(n => n.hash))
        if (nodes.length !== header.nodes.length || header.nodes.some(h => !hashes.has(h))) throw new Error('CHECKPOINT_CONTENT_INCOMPLETE')
        await session.modulePrograms?.options.cas.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.encoded, partition: n.partition })))
        const base = { ...header, stateRoot: claim.stateRoot }
        if (rebase.has(domain)) {
          for (const [id,r] of session.notaryFacts.get(domain) ?? []) if (r.receivedAtMs <= claim.throughMs) {
            session.knownFacts.get(domain)?.delete(id)
            session.store?.deleteFact(domain,id)
            session.notaryFacts.get(domain)?.delete(id)
          }
          session.prunedBehind.delete(domain)
        }
        session.settledEngines.delete(domain)
        session.notaryBases.set(domain, base)
        session.store?.putNotaryBase(domain, base)
        await session.rebuildDomainEngine(domain)
        installed.push(domain)
      } catch (err) { refused.push({ domain, reason: err instanceof Error ? err.message : String(err) }) }
    }
    return { installed, refused }
}
