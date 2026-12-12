import type { ReferenceResult } from '@chronolog/datalog'
import { extractClaimAssertions } from '@chronolog/derivations'
import type { DomainFoldEngine } from '@chronolog/kernel'
import {
  computeDerivationHash,
  computeStatementHash,
  type DomainSettlementStatement,
  type DomainFoldState,
} from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore, decodeCasNode } from '@chronolog/records'
import {
  AUTHORITY_DOMAIN,
  AuthorityRegisters,
  evaluateAuthority,
  sequencerChainOf,
  statementInChain,
  effectiveRole,
  type AuthorityRegistersRecord,
  type SequencerChain,
  type SequencerTakeover,
  type AuthorityGenesis,
  type AuthorityRole,
  type HostRequestAction,
  type SignedHostRequest,
} from './datalog-authority.js'
import { commitAuthorityIndex } from './authority-index.js'
import type { LogAuthorityView } from './log-authority-view.js'
import { authorityGenesisAtEpoch } from './log-authority-view.js'
import type { ModulePrograms } from './log-programs.js'
import type { LogSessionStore } from './log-session-store.js'
import { encodeLogWire } from './log-wire.js'
import type {
  BootCheckpoint,
  DomainSpec,
  DomainLogGenesis,
  TransferredCasNode,
  ChainTip,
  SettledCommandRecord,
} from './log-session-types.js'
import {
  checkpointDerivation,
  LOG_CHECKPOINT_FORMAT,
  type LogCheckpointHeader,
  type LogCheckpointBundle,
  type LogCheckpointBase,
  checkpointStateRoot,
  decodeCheckpointBundle,
} from './log-session-checkpoint-format.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import type { LogSession } from './log-session.js'

export interface LogSessionCheckpointsAccess {
  readonly domainSpecs: Map<string, DomainSpec>
  authorityView: LogAuthorityView | null
  rebuildDomainEngine(domain: string): Promise<void>
  withDomainLock<T>(domain: string, fn: () => Promise<T>): Promise<T>
  verifyForRelease(domain: string): Promise<boolean>
  readonly settledEngines: Map<string, { readonly engine: DomainFoldEngine; applied: number }>
  readonly settledHistory: Map<string, SettledCommandRecord[]>
  readonly chainTips: Map<string, ChainTip>
  readonly cursors: Map<string, number>
  authorityReached(): number
  readonly staleCheckpoints: Set<string>
  readonly logId: LogSession['logId']
  readonly modulePrograms: ModulePrograms | null
  readonly host: LogSession['host']
  logGenesis(): Promise<DomainLogGenesis>
  readonly takeovers: readonly SequencerTakeover[]
  readonly now: () => number
  request<B>(action: HostRequestAction, logId: string, body: B): SignedHostRequest<B>
  readonly authorityCursor: number
  newAuthorityView(genesis: DomainLogGenesis, base?: { readonly height: number; readonly registers: AuthorityRegisters; readonly evaluation: ReferenceResult }): LogAuthorityView
  readonly onBindings: (() => void) | undefined
  readonly store: LogSessionStore | null
  setCursor(domain: string, position: number, tip?: ChainTip | null): void
  readonly checkpointBases: Map<string, LogCheckpointBase>
  readonly historyComplete: Set<string>
  readonly prunedDomains: Set<string>
  notifyChange(domains: readonly string[]): void
}

/**
 * The domain's settled state at its verified chain tip, as a checkpoint bundle: the state, the
 * content it references (SQLite pages and the like), and the authority registers at the height
 * the tip links, so a reader needs no history before it. `null` while settled facts wait to be
 * folded or the tip is not yet reached. `stateRoot` is what a claim signs.
 */
export async function exportCheckpoint(session: LogSessionCheckpointsAccess, domain: string): Promise<LogCheckpointBundle | null> {
  if (!session.domainSpecs.has(domain)) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
  if (session.authorityView === null) return null
  await session.rebuildDomainEngine(domain)
  return session.withDomainLock(domain, async () => {
    if (!await session.verifyForRelease(domain)) return null
    const base = session.settledEngines.get(domain)
    const settled = session.settledHistory.get(domain) ?? []
    const tip = session.chainTips.get(domain)
    if (base === undefined || tip === undefined || base.applied !== settled.length) return null
    if ((session.cursors.get(domain) ?? 0) !== tip.to) return null
    const authorityHeight = tip.statement.links.authorityHeight
    if (session.authorityReached() < authorityHeight || session.authorityView!.baseHeight > authorityHeight) return null
    // A state still holding facts withdrawn since its own base is not one to hand on
    if (session.staleCheckpoints.has(domain)) return null
    const withdrawn = session.authorityView!.latest().registers.withdrawn.size
    const authority = session.authorityView!.at(authorityHeight)
    const state = base.engine.exportState()
    const spec = session.domainSpecs.get(domain)!
    const nodes = await contentClosure(session, state, spec.label === 'public')
    const header: LogCheckpointHeader = {
      format: LOG_CHECKPOINT_FORMAT,
      logId: session.logId,
      domain,
      height: tip.height,
      position: tip.to,
      statementHash: tip.hash,
      // The height the statement links (one that settled no fact has the registers of the one before)
      authority: { height: authorityHeight, registers: authority.registers.toRecord() },
      state,
      nodes: nodes.map(n => n.hash),
      ...(withdrawn > 0 ? { withdrawn } : {}),
    }
    return { header, stateRoot: checkpointStateRoot(header), nodes }
  })
}

/** Inline node ceiling for public domain checkpoints; larger immutable public blobs stay in host CAS and fault in on demand. */
const MAX_PUBLIC_CHECKPOINT_NODE_BYTES = 64 * 1024
/** Total inline node byte budget for a public domain checkpoint so cold boot stays fast (~1 edge-cached GET). */
const MAX_PUBLIC_CHECKPOINT_INLINE_BYTES = 2 * 1024 * 1024

/** Every content node the state references (`cas:sha256-…` values) and everything they link. */
async function contentClosure(session: LogSessionCheckpointsAccess, state: DomainFoldState, isPublic: boolean): Promise<TransferredCasNode[]> {
  const cas = session.modulePrograms?.options.cas
  if (cas === undefined) return []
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
  let inlineBytes = 0
  while (cursor < queue.length) {
    const hash = queue[cursor++]!
    if (seen.has(hash)) continue
    seen.add(hash)
    let partition: 'public' | 'private' = 'public'
    let encoded = await cas.getRaw(hash, 'public')
    if (encoded === null) {
      encoded = await cas.getRaw(hash, 'private')
      partition = 'private'
    }
    if (encoded === null) {
      // On a public domain, an unhydrated external/lazy public CAS node can stay omitted;
      // on a private domain (or local private node) missing content is still fatal.
      if (isPublic) continue
      throw new Error(`CHECKPOINT_CONTENT_MISSING:${hash}`)
    }
    // Keep public checkpoints lean: inline small hot state nodes (SQLite pages, directory trees,
    // descriptors) up to 2 MiB, leaving huge immutable Wasm/binary blobs in host public CAS for
    // demand-paged edge-cached fetching only when executed.
    if (isPublic && partition === 'public') {
      if (encoded.byteLength > MAX_PUBLIC_CHECKPOINT_NODE_BYTES || inlineBytes + encoded.byteLength > MAX_PUBLIC_CHECKPOINT_INLINE_BYTES) {
        continue
      }
      inlineBytes += encoded.byteLength
    }
    out.push({ hash, encoded, partition })
    for (const link of decodeCasNode(encoded).links) if (!seen.has(link)) queue.push(link)
  }
  out.sort((a, b) => (a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0))
  return out
}

/**
 * Start empty domains from checkpoints instead of their history. Each bundle must hash to its
 * claim's output root, the claim must name the domain's statement the bundle stands at, that
 * statement and the authority statement it links must be signed in the sequencer chain, and the
 * bundle's authority registers must rebuild the authority root that statement signs: so the
 * reader takes only the sequencer's word (as it does for order) plus the claimer's for the fold.
 * `trust` decides whose claims count; the default takes a claimer that held one of
 * `trustedRoles` (owner or admin) in those verified registers. The authority starts from the
 * lowest checkpoint's height, so every domain's later facts fold under heights it can answer.
 * Returns the domains installed and why others were not (they replay from the genesis instead).
 */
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
  const chain = sequencerChainOf(genesis, session.takeovers, { nowMs: session.now() })
  const authorityGenesis = authorityGenesisOf(genesis)
  const verified = await Promise.all(candidates.map(async ({ checkpoint, bundle }) => {
    let domain = '?'
    try {
      const decoded = decodeCheckpointBundle(bundle)
      const header = decoded.header
      domain = String(header?.domain)
      const spec = session.domainSpecs.get(domain)
      if (header?.format !== LOG_CHECKPOINT_FORMAT || header.logId !== session.logId || spec === undefined) throw new Error('CHECKPOINT_NOT_THIS_LOG')
      if (checkpointStateRoot(decoded.headerText) !== checkpoint.stateRoot || header.height !== checkpoint.height) throw new Error('CHECKPOINT_ROOT_MISMATCH')
      if (rebase.has(domain)) {
        if (header.position <= (session.cursors.get(domain) ?? 0)) throw new Error('CHECKPOINT_BEHIND_CURSOR')
      } else if ((session.cursors.get(domain) ?? 0) > 0 || (session.settledHistory.get(domain)?.length ?? 0) > 0) throw new Error('CHECKPOINT_DOMAIN_NOT_EMPTY')
      const signed = spec.label !== 'public'
      const statement = checkpoint.statement !== undefined ? checkpoint.statement
        : await host.getStatement(session.logId, domain, header.height, signed ? { reader: session.request('pull', session.logId, { domain }) } : undefined)
      if (statement === null || statement.domain !== domain || statement.log !== session.logId || !statementInChain(chain, statement)) throw new Error('CHECKPOINT_STATEMENT_UNSIGNED')
      if (statement.height !== header.height || computeStatementHash(statement) !== header.statementHash || statement.to !== header.position) throw new Error('CHECKPOINT_STATEMENT_MISMATCH')
      if (statement.links.authorityHeight !== header.authority.height) throw new Error('CHECKPOINT_AUTHORITY_HEIGHT_MISMATCH')
      // The claim: signed, by a principal this reader trusts, over this statement's checkpoint derivation
      const expectedDrv = computeDerivationHash(checkpointDerivation(session.logId, domain, statement))
      const claim = extractClaimAssertions(checkpoint.claim).find(c => c.derivationHash === expectedDrv && c.outputRoot === checkpoint.stateRoot && c.height === header.height)
      if (claim === undefined) throw new Error('CHECKPOINT_CLAIM_INVALID')
      const authority = await verifiedAuthorityAt(session, chain, authorityGenesis, statement.links, header.authority.registers, checkpoint.authorityStatement)
      const role = effectiveRole(authority.registers.toRecord(), authorityGenesis, claim.signerHex)
      if (role === null || !trustedRoles.has(role)) throw new Error('CHECKPOINT_CLAIMER_UNTRUSTED')
      // A Paranoid log (every join approved): its readers compute the state themselves
      if (authority.registers.approvalScope === 'every') throw new Error('CHECKPOINT_PARANOID_LOG')
      // The content: every node the header names, each hashing to its name
      const byHash = new Map(decoded.nodes.map(n => [n.hash, n]))
      if (header.nodes.some(h => !byHash.has(h)) || decoded.nodes.length !== header.nodes.length) throw new Error('CHECKPOINT_CONTENT_INCOMPLETE')
      return { header, nodes: decoded.nodes, statement, authority }
    } catch (err) {
      return { domain, reason: err instanceof Error ? err.message : String(err) }
    }
  }))
  // Install and report refusals in candidate order, regardless of which lookups completed first.
  const accepted = []
  for (const result of verified) {
    if (result.reason !== undefined) refused.push(result)
    else accepted.push(result)
  }
  if (accepted.length === 0) return { installed, refused }
  // The authority starts at the lowest checkpoint's height (only on a session that has none yet)
  const lowest = accepted.reduce((a, b) => (a.header.authority.height <= b.header.authority.height ? a : b))
  if (session.authorityView === null && session.authorityCursor === 0) {
    const st = lowest.authority.statement
    session.authorityView = session.newAuthorityView(genesis, { height: st.height, registers: lowest.authority.registers, evaluation: lowest.authority.evaluation })
    session.onBindings?.()
    const tip: ChainTip = { height: st.height, hash: computeStatementHash(st), to: st.to, statement: st }
    session.store?.putAuthorityBase({ height: st.height, epoch: st.epoch, timeMs: st.time, registers: encodeLogWire(lowest.header.authority.registers) })
    session.setCursor(AUTHORITY_DOMAIN, st.to, tip)
  }
  const view = session.authorityView
  for (const a of accepted) {
    const { header } = a
    if (view === null || view.baseHeight > header.authority.height) {
      refused.push({ domain: header.domain, reason: 'CHECKPOINT_AUTHORITY_AHEAD' })
      continue
    }
    const cas = session.modulePrograms?.options.cas
    if (cas !== undefined && a.nodes.length > 0) await cas.putManyVerified(a.nodes.map(n => ({ hash: n.hash, bytes: n.encoded, partition: n.partition })))
    const base: LogCheckpointBase = { format: LOG_CHECKPOINT_FORMAT, height: header.height, position: header.position, authorityHeight: header.authority.height, state: header.state, ...(header.withdrawn !== undefined ? { withdrawn: header.withdrawn } : {}) }
    // Made before the log's latest withdrawals: usable, until an administrator's later one
    if ((header.withdrawn ?? 0) < (session.authorityView?.latest().registers.withdrawn.size ?? 0)) session.staleCheckpoints.add(header.domain)
    else session.staleCheckpoints.delete(header.domain)
    session.checkpointBases.set(header.domain, base)
    session.store?.putDomainBase(header.domain, base)
    session.settledEngines.delete(header.domain)
    if (rebase.has(header.domain)) {
      // The settled history so far is in the checkpoint's state; its facts stay known as settled
      session.settledHistory.set(header.domain, [])
      session.historyComplete.delete(header.domain)
      session.store?.markHistoryIncomplete(header.domain)
      session.prunedDomains.delete(header.domain)
    }
    const tip: ChainTip = { height: a.statement.height, hash: header.statementHash, to: header.position, statement: a.statement }
    session.setCursor(header.domain, header.position, tip)
    installed.push(header.domain)
  }
  for (const d of installed) await session.rebuildDomainEngine(d)
  if (installed.length > 0) session.notifyChange(installed)
  return { installed, refused }
}

/**
 * The authority registers at `height`, checked against the authority statement the sequencer
 * signed there: they must rebuild its `authorityRoot` (the index covers every register row and
 * every derived `can` tuple, so equal roots mean equal authority).
 */
async function verifiedAuthorityAt(session: LogSessionCheckpointsAccess,
  chain: SequencerChain,
  authorityGenesis: AuthorityGenesis,
  links: DomainSettlementStatement['links'],
  record: AuthorityRegistersRecord,
  inline?: DomainSettlementStatement,
): Promise<{ statement: DomainSettlementStatement; registers: AuthorityRegisters; evaluation: ReferenceResult }> {
  const statement = inline !== undefined ? inline : await session.host!.getStatement(session.logId, AUTHORITY_DOMAIN, links.authorityHeight)
  if (statement === null || statement.domain !== AUTHORITY_DOMAIN || statement.log !== session.logId || !statementInChain(chain, statement)) {
    throw new Error('CHECKPOINT_AUTHORITY_STATEMENT_UNSIGNED')
  }
  if (statement.height !== links.authorityHeight || computeStatementHash(statement) !== links.authorityStatementHash) throw new Error('CHECKPOINT_AUTHORITY_STATEMENT_MISMATCH')
  const registers = AuthorityRegisters.fromRecord(record)
  const genesisAt = authorityGenesisAtEpoch(authorityGenesis, chain, statement.epoch)
  const evaluation = evaluateAuthority(genesisAt, registers, statement.time)
  const scratch = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const { root } = await commitAuthorityIndex(scratch, null, registers, evaluation)
  if (root !== statement.context?.['authorityRoot']) throw new Error('CHECKPOINT_AUTHORITY_ROOT_MISMATCH')
  return { statement, registers, evaluation }
}
