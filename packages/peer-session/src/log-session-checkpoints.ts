import { domainLabel } from './domain-records.js'
import { bytesToHex, perfTimeAsync } from '@chronolog/canonical'
import { verifyCheckpointClaim } from './log-signatures.js'
import type { DomainDecisions } from './log-anchors.js'
import type { GuestQuotaCarried, LogCheckpointBase, LogCheckpointHeader } from './log-session-checkpoint-format.js'
import type { DomainFoldEngine, SignedFact } from '@chronolog/kernel'
import { contentResourceHashes, decodeCasNode } from '@chronolog/records'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import type { LogAuthorityView } from './log-authority-view.js'
import type { ModulePrograms } from './log-programs.js'
import type { LogSessionStore } from './log-session-store.js'
import type { BootCheckpoint, DomainRecord, DomainLogGenesis, TransferredCasNode } from './log-session-types.js'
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
  readonly domainSpecs: Map<string, DomainRecord>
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
      const isPublic = domainLabel(spec) === 'public'
      // A public checkpoint carries its domain's working set too: the modules, imports and
      // configuration its bindings name at the cut, so a reader runs the domain from the bundle alone
      const workingSet = isPublic
        ? contentResourceHashes([...session.authorityView!.bindings(throughMs).values()].filter(b => b.domain === domain).flatMap(b => [b.module, b.imports, b.config]))
        : []
      const { nodes, externalPublicRoots } = await contentClosure(session, state, isPublic, workingSet)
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
async function contentClosure(session: LogSessionCheckpointsAccess, state: LogCheckpointHeader['state'], isPublic: boolean, workingSet: readonly string[]): Promise<Pick<LogCheckpointBundle, 'nodes' | 'externalPublicRoots'>> {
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
  // The working set comes first, within the payload allowance, with every node it links; the state's
  // pages fill what is left. Only public content: a private node never rides in a public bundle.
  const working = new Set(workingSet)
  const included = new Map<string, readonly string[]>()
  for (const hash of working) {
    if (inlineBytes >= PAYLOAD_BUDGET) break
    const encoded = await cas.getRaw(hash, 'public')
    if (encoded === null || encoded.length > PAYLOAD_BUDGET - inlineBytes) continue
    const { links } = decodeCasNode(encoded)
    included.set(hash, links)
    out.push({ hash, encoded, partition: 'public' })
    inlineBytes += encoded.length
    for (const link of links) working.add(link)
  }
  while (cursor < queue.length) {
    const hash = queue[cursor++]!
    if (seen.has(hash)) continue
    seen.add(hash)
    const carried = included.get(hash)
    if (carried !== undefined) {
      for (const link of carried) if (!seen.has(link)) queue.push(link)
      continue
    }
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
export async function installCheckpoints(...args: Parameters<typeof installCheckpointsNow>): ReturnType<typeof installCheckpointsNow> {
  return perfTimeAsync('checkpoint.install', () => installCheckpointsNow(...args))
}

async function installCheckpointsNow(session: LogSessionCheckpointsAccess,
  candidates: readonly { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }[],
  options?: {
    /** The capability a checkpoint's signer holds on its domain when it signed (default `anchor`). */
    readonly trustedCap?: string
    /**
     * Domains to start again from the checkpoint though they hold history: ones the service's
     * kept history moved past (`prunedBehind`). The checkpoint must reach past the domain's cursor;
     * the history before it is left behind (and this device no longer restores the service).
     */
    readonly rebase?: ReadonlySet<string>
  },
): Promise<{ readonly installed: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }> {
  const trustedCap = options?.trustedCap ?? 'anchor'
  const rebase = options?.rebase ?? new Set<string>()
  const refused: { domain: string; reason: string }[] = []
  const installed: string[] = []
  // Everything checked here is on this device (the claim, the authority at its cut, the bundle):
  // a replica with no service (peers only) installs a checkpoint a peer handed it alike. The log's
  // genesis is loaded and checked against its id before anything is installed
  await session.logGenesis()
  for (const { checkpoint, bundle } of candidates) {
      let domain = '?'
      try {
        const { header, nodes, headerText } = decodeCheckpointBundle(bundle)
        domain = header.domain
        if (header.format !== LOG_CHECKPOINT_FORMAT || header.logId !== session.logId || !session.domainSpecs.has(domain)) throw new Error('CHECKPOINT_NOT_THIS_LOG')
        const claim = checkpoint.claim
        if (!verifyCheckpointClaim(claim) || claim.logId !== session.logId || claim.domain !== domain || claim.throughMs !== header.throughMs || claim.stateRoot !== checkpointStateRoot(headerText) || claim.stateRoot !== checkpoint.stateRoot || checkpoint.throughMs !== claim.throughMs) throw new Error('CHECKPOINT_CLAIM_INVALID')
        const authorityFinal = session.decide(AUTHORITY_DOMAIN)?.finalThroughMs ?? null
        if (authorityFinal === null || claim.throughMs > authorityFinal) throw new Error('CHECKPOINT_AUTHORITY_AHEAD')
        const regs = session.authorityView!.atTime(claim.throughMs).registers
        if (!session.authorityView!.can(bytesToHex(claim.signer), trustedCap, `domain:${domain}`, claim.throughMs)) throw new Error('CHECKPOINT_CLAIMER_UNTRUSTED')
        if (regs.approvalScope === 'every' || session.authorityView!.latest().registers.approvalScope === 'every') throw new Error('CHECKPOINT_PARANOID_LOG')
        if ((header.withdrawn ?? 0) < session.authorityView!.latest().registers.withdrawn.size) throw new Error('CHECKPOINT_WITHDRAWN')
        if (rebase.has(domain)) {
          if (!session.prunedBehind.has(domain) || claim.throughMs <= (session.checkpointBases.get(domain)?.throughMs ?? -1)) throw new Error('CHECKPOINT_NOT_AHEAD')
        } else if (session.checkpointBases.has(domain) || session.knownFacts.get(domain)?.size) throw new Error('CHECKPOINT_DOMAIN_NOT_EMPTY')
        if (!Number.isSafeInteger(header.entryCount) || header.entryCount < 0) throw new Error('CHECKPOINT_COUNT_INVALID')
        const hashes = new Set(nodes.map(n => n.hash))
        if (nodes.length !== header.nodes.length || header.nodes.some(h => !hashes.has(h))) throw new Error('CHECKPOINT_CONTENT_INCOMPLETE')
        await session.modulePrograms?.options.cas.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.encoded, partition: n.partition })))
        const base = { ...header, stateRoot: claim.stateRoot }
        if (rebase.has(domain)) {
          for (const [id, fact] of session.knownFacts.get(domain) ?? []) if ((fact.authorTime ?? 0) <= claim.throughMs) {
            session.knownFacts.get(domain)?.delete(id)
            session.store?.deleteFact(domain,id)
          }
          session.prunedBehind.delete(domain)
        }
        session.settledEngines.delete(domain)
        session.checkpointBases.set(domain, base)
        session.store?.putCheckpointBase(domain, checkpointBaseRecord(claim.stateRoot, headerText))
        await session.rebuildDomainEngine(domain)
        installed.push(domain)
      } catch (err) { refused.push({ domain, reason: err instanceof Error ? err.message : String(err) }) }
    }
    return { installed, refused }
}
