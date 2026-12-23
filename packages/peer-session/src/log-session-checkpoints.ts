import { domainLabel } from './domain-records.js'
import { bytesToHex, perfTimeAsync, sha256Sync, setOwn } from '@chronolog/canonical'
import { verifyCheckpointClaim } from './log-signatures.js'
import { validAnchorHeads, validSettledTail, type AnchorChainHead, type DomainDecisions } from './log-anchors.js'
import type { CheckpointTopicPage, GuestQuotaCarried, LogCheckpointBase, LogCheckpointHeader } from './log-session-checkpoint-format.js'
import { encodeKernelCbor, hasNoEncoding, TopicPage, unrecordableAt, type DomainFoldEngine, type SignedFact } from '@chronolog/kernel'
import { contentResourceHashes, decodeCasNode, sealedContentIds } from '@chronolog/records'
import { factsNamedIn, AUTHORITY_DOMAIN, AuthorityRegisters, capable, type BindRegister } from './datalog-authority.js'
import { authorityGenesisOf, metadataHiddenAt } from './log-session-genesis.js'
import { PAGE } from '@chronolog/authority'
import type { LogAuthorityView } from './log-authority-view.js'
import { bindingDerivations, type ModulePrograms } from './log-programs.js'
import type { LogSessionStore } from './log-session-store.js'
import type { BootCheckpoint, DomainRecord, DomainLogGenesis, TransferredCasNode } from './log-session-types.js'
import {
  CHECKPOINT_TOPIC_PAGE_INLINE_BYTES,
  LOG_CHECKPOINT_FORMAT,
  type LogCheckpointBundle,
  checkpointPosition,
  checkpointBaseRecord,
  checkpointStateRoot,
  checkpointTopicPageHash,
  decodeCheckpointBundle,
} from './log-session-checkpoint-format.js'
import type { LogSession } from './log-session.js'
import { validCheckpointSequence, type CheckpointSequence } from './log-session-lane.js'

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
  ensureAuthorityView(genesis: DomainLogGenesis): LogAuthorityView
  rebuildDomainEngine(domain: string): Promise<void>
  withDomainLock<T>(domain: string, fn: () => Promise<T>): Promise<T>
  verifyForRelease(domain: string, release: 'final' | 'checkpoint'): Promise<boolean>
  readonly settledEngines: Map<string, { readonly engine: DomainFoldEngine; applied: number }>
  readonly staleCheckpoints: Set<string>
  readonly logId: LogSession['logId']
  readonly modulePrograms: ModulePrograms | null
  readonly host: LogSession['host']
  fetchContent: LogSession['fetchContent']
  logGenesis(): Promise<DomainLogGenesis>
  readonly store: LogSessionStore | null
  /** The counted guest facts of `domain` at or before `throughMs` whose window reaches past it. */
  guestQuotaCarry(domain: string, throughMs: number): readonly GuestQuotaCarried[]
  /** The chain heads a checkpoint of `domain` through `throughMs` names (`anchorHeadsAt`). */
  anchorHeads(domain: string, throughMs: number): readonly AnchorChainHead[]
  /** The facts a checkpoint naming `heads` settles past them (`LogCheckpointHeader.settled`): undefined for none to name, null past the bound. */
  settledTail(domain: string, throughMs: number, heads: readonly AnchorChainHead[]): readonly string[] | null | undefined
  /** `LogSession.hasOwnUndecided`, of the writes dated at or before `throughMs`. */
  hasOwnUndecided(domain: string, throughMs: number): boolean
  /** Before the facts of `domain` at or before `throughMs` go: keep why this device's own there were refused, and send none of them any more. */
  keepRefusals(domain: string, throughMs: number): void
  /** Start the domain's chains at a checkpoint's heads, before its statements are read. */
  startChains(domain: string, heads: readonly AnchorChainHead[] | undefined): void
  /** Start them again at a later checkpoint's heads, the chains held already included (a rebase). */
  restartChains(domain: string, heads: readonly AnchorChainHead[] | undefined): void
  /** Start the domain's heights at a checkpoint's position on the `settled-sequence` lane. */
  startLane(domain: string, sequence: CheckpointSequence | undefined): void
  /** `LogCheckpointHeader.sequence` at `throughMs`: undefined for a domain never on the lane, null past the bound. */
  checkpointSequence(domain: string, throughMs: number): CheckpointSequence | null | undefined
  /** Whether the authority states a domain was ever on the lane. */
  onSequenceLane(domain: string): boolean
  /** Keep a checked checkpoint as a starting point for reads of the past. */
  keepPastCheckpoint(base: LogCheckpointBase): void
  /** Drop the folds of `domain`, one going on included (a device writes while it installs), and the copies reads of the past kept of it. */
  forgetFolds(domain: string): void
  /** Check an installed authority base against the authority history, in the background (`LogSession`). */
  checkAuthorityBase(): void
  /** Load the authority's history where it starts here after `fromMs` or after a domain (`LogSession`). */
  coverAuthority(fromMs: number): Promise<void>
}

/**
 * Why a domain has no checkpoint: a topic's state holds something that has no encoding
 * (`hasNoEncoding`). A program's state is accepted with it, so nothing here changes it: the domain
 * has a checkpoint again once a write replaces it.
 */
function unwritableState(engine: DomainFoldEngine | undefined, domain: string, error: unknown): unknown {
  if (!hasNoEncoding(error)) return error
  for (const [topic, , value] of engine?.exportState(true).topics ?? []) {
    const at = value instanceof TopicPage ? null : unrecordableAt(value)
    if (at !== null) return new Error(`CHECKPOINT_STATE_TEXT: ${domain} has no checkpoint while the state of ${topic} holds, at ${at === '' ? 'its top' : JSON.stringify(at)}, half of a character, text that begins with U+FEFF or an object whose only key is $f64; a write that replaces it brings checkpoints back`, { cause: error })
  }
  return error
}

/** Export the final fold and referenced content at the domain's final cut (the authority's at `atMostMs`, when that is earlier). */
export async function exportCheckpoint(session: LogSessionCheckpointsAccess, domain: string, atMostMs = Number.POSITIVE_INFINITY): Promise<LogCheckpointBundle | null> {
  if (domain === AUTHORITY_DOMAIN) {
    const view = session.authorityView
    if (view === null) return null
    const decided = session.decide(AUTHORITY_DOMAIN)
    const finalMs = decided?.finalThroughMs ?? null
    if (decided === null || finalMs === null) return null
    const throughMs = Math.min(finalMs, atMostMs)
    // Behind the base this device started from: it has published or taken a later one
    if (throughMs < (view.base?.throughMs ?? (await session.logGenesis()).createdAtMs)) return null
    const at = view.atTime(throughMs)
    if (at.registers.approvalScope === 'every' || view.latest().registers.approvalScope === 'every') return null
    let entryCount = session.finality(AUTHORITY_DOMAIN).finalCount
    for (const [id, fact] of view.facts()) if ((fact.authorTime ?? 0) > throughMs && decided.decisions.get(id) === 'accepted') entryCount--
    const previous = session.checkpointBases.get(AUTHORITY_DOMAIN)
    if (previous !== undefined && previous.throughMs >= throughMs && entryCount <= previous.entryCount) return null
    const anchorHeads = session.anchorHeads(AUTHORITY_DOMAIN, throughMs)
    const inlineBodies = view.programs.snapshot()
    // Programs topics still run that the bindings at the cut no longer name (a template's instances
    // made before it was bound again): a reader restoring those topics takes them from here
    const atCut = new Set([...at.registers.bindings.values()].map(b => `${b.domain}\0${b.programHash}`))
    const kept = new Map<string, BindRegister>()
    for (const domain of session.domainSpecs.keys()) {
      if (!session.settledEngines.has(domain)) await session.rebuildDomainEngine(domain)
      const engine = session.settledEngines.get(domain)?.engine
      const keep = (hash: string, binding = view.bindingOfProgram(domain, hash)) => {
        const key = `${domain}\0${hash}`
        if (!atCut.has(key) && !kept.has(key) && binding !== undefined) kept.set(key, binding)
      }
      for (const hash of engine?.topicPrograms().values() ?? []) keep(hash)
      // Not final here through the cut: a topic made before it may turn up yet, on any earlier program
      if (engine === undefined || (session.finality(domain).finalThroughMs ?? Number.NEGATIVE_INFINITY) < throughMs) {
        for (const binding of view.replacedBindings(domain)) keep(binding.programHash, binding)
      }
    }
    const programBindings = [...kept].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, b]) => b)
    const header: LogCheckpointHeader = {
      format: LOG_CHECKPOINT_FORMAT,
      logId: session.logId,
      domain: AUTHORITY_DOMAIN,
      throughMs,
      entryCount,
      state: { topics: [], lastOps: [], authorLastOps: [] },
      nodes: [],
      withdrawn: 0,
      ...(anchorHeads.length > 0 ? { anchorHeads } : {}),
      authority: {
        registers: at.registers.toRecord(),
        history: view.historyThrough(throughMs),
        ...(Object.keys(inlineBodies).length > 0 ? { inlineBodies } : {}),
        ...(programBindings.length > 0 ? { programBindings } : {}),
      },
    }
    return { header, stateRoot: checkpointStateRoot(header), nodes: [], externalPublicRoots: [], content: [] }
  }
  if (!session.domainSpecs.has(domain)) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
  if (session.authorityView === null) return null
  await session.rebuildDomainEngine(domain)
  return session.withDomainLock(domain, async () => {
    if (!await session.verifyForRelease(domain, 'checkpoint')) return null
    const base = session.settledEngines.get(domain)
      const spec = session.domainSpecs.get(domain)!
      const throughMs = session.finality(domain).finalThroughMs
      if (throughMs === null || !base || session.staleCheckpoints.has(domain)) return null
      const rows = session.settledHistory.get(domain) ?? []
      if (rows.length !== base.applied) return null
      const previous = session.checkpointBases.get(domain)
      if (previous !== undefined && previous.throughMs >= throughMs && rows.length === 0) return null
      const sequence = session.checkpointSequence(domain, throughMs)
      if (sequence === null) return null
      const position = checkpointPosition({ throughMs, ...(sequence !== undefined ? { sequence } : {}) })
      const isPublic = domainLabel(spec) === 'public'
      const cas = session.modulePrograms?.options.cas
      let state: LogCheckpointHeader['state']
      let topicPages: Record<string, CheckpointTopicPage> | undefined
      const segmentedRoots: string[] = []
      if (isPublic && cas !== undefined) {
        // Segment large/cold public topics into independent CAS nodes so checkpoint headers stay
        // compact and cold readers never download historical topics they do not query.
        const rest = base.engine.exportState(true)
        const packedTopics: [string, string | null, unknown][] = []
        const pages: Record<string, CheckpointTopicPage> = {}
        for (const [topic, binding, rawValue] of rest.topics) {
          if (rawValue instanceof TopicPage) {
            const existingHash = checkpointTopicPageHash(rawValue)
            if (existingHash !== undefined && await cas.get(existingHash, 'public') !== null) {
              setOwn(pages, topic, { ref: `cas:sha256-${existingHash}`, digest: rawValue.digest })
              segmentedRoots.push(existingHash)
              packedTopics.push([topic, binding, null])
              continue
            }
            await rawValue.hydrate()
          }
          const value = rawValue instanceof TopicPage ? rawValue.read() : rawValue
          const encoded = encodeKernelCbor(value)
          if (encoded.byteLength >= CHECKPOINT_TOPIC_PAGE_INLINE_BYTES) {
            const links = contentResourceHashes([value])
            const hash = await cas.put(encoded, links, 'public')
            setOwn(pages, topic, { ref: `cas:sha256-${hash}`, digest: bytesToHex(sha256Sync(encoded)) })
            segmentedRoots.push(hash)
            packedTopics.push([topic, binding, null])
          } else {
            packedTopics.push([topic, binding, value])
          }
        }
        state = { ...rest, topics: packedTopics }
        if (Object.keys(pages).length > 0) topicPages = pages
      } else {
        await base.engine.hydrateTopics()
        state = base.engine.exportState()
      }
      // A public checkpoint carries its domain's working set too: the modules, imports and
      // configuration its bindings name at the cut, so a reader runs the domain from the bundle alone
      const bindings = isPublic ? [...session.authorityView!.bindings(position).values()].filter(b => b.domain === domain) : []
      const workingSet = contentResourceHashes(bindings.flatMap(b => [b.module, b.imports, b.config]))
      // A derivation descriptor the configuration names rides alone: a reader that takes claims
      // keys them by it and never needs the program, image or packages it names, and one that runs
      // the step fetches those with their closure when it runs it
      const descriptors = new Set(bindings.flatMap(b => bindingDerivations(b) ?? []).map(ref => ref.slice('cas:sha256-'.length)))
      const heads = session.anchorHeads(domain, throughMs)
      // More facts than a checkpoint names may still be listed past its heads: the next cut publishes
      const settled = session.settledTail(domain, throughMs, heads)
      if (settled === null) return null
      const { nodes, externalPublicRoots } = await contentClosure(session, state, isPublic, workingSet, descriptors)
      const allExternalRoots = segmentedRoots.length > 0
        ? [...new Set([...externalPublicRoots, ...segmentedRoots])].sort()
        : externalPublicRoots
      const header: LogCheckpointHeader = { format: LOG_CHECKPOINT_FORMAT, domain, logId: session.logId,
        state, ...(topicPages !== undefined ? { topicPages } : {}), nodes: nodes.map(n => n.hash), throughMs, entryCount: rows.length + (previous?.entryCount ?? 0),
        withdrawn: factsNamedIn(session.authorityView!.latest().registers.withdrawn, domain).size,
        ...(carry => carry.length > 0 ? { guestQuota: carry } : {})(session.guestQuotaCarry(domain, throughMs)),
        ...(heads.length > 0 ? { anchorHeads: heads } : {}), ...(settled !== undefined ? { settled } : {}), ...(sequence !== undefined ? { sequence } : {}) }
      const named = [state, ...Object.values(topicPages ?? {}).map(page => page.ref)]
      return { header, nodes, externalPublicRoots: allExternalRoots, content: [...new Set([...contentResourceHashes(named), ...sealedContentIds(named)])].sort(), stateRoot: checkpointStateRoot(header) }
  }).catch((error: unknown) => { throw unwritableState(session.settledEngines.get(domain)?.engine, domain, error) })
}

/** The bytes of working-set nodes a public checkpoint carries at most (`contentClosure`). */
const PAYLOAD_BUDGET = 2 * 1024 * 1024

/**
 * The content a checkpoint carries besides its state. A public checkpoint carries none of what its
 * state references: its state names content by reference (`cas:sha256-…`), and a reader fetches
 * what it reads when it reads it (a fold or a query faults the node in), so a visitor pays for what
 * it looks at and never for a process image, memory page or program it does not touch. Its
 * publisher puts those roots on the log before the checkpoint (`externalPublicRoots`). It carries
 * its domain's working set instead (`workingSet`: the modules, imports and configuration its
 * bindings name at the cut, with every node they link, public nodes only, within
 * `PAYLOAD_BUDGET`; a derivation descriptor in it (`alone`) without what it links: the program a
 * trusting reader never runs): what any reader needs at once to run the domain, listed in the header so the
 * claimed root covers it, and hash-checked on install. A private checkpoint carries everything its
 * state references, sealed with it: its content is readable only through the bundle. What this
 * device never read (a tool of an OS, say) it fetches from the log first.
 */
async function contentClosure(session: LogSessionCheckpointsAccess, state: LogCheckpointHeader['state'], isPublic: boolean, workingSet: readonly string[], alone: ReadonlySet<string>): Promise<Pick<LogCheckpointBundle, 'nodes' | 'externalPublicRoots'>> {
  const cas = session.modulePrograms?.options.cas
  if (cas === undefined) return { nodes: [], externalPublicRoots: [] }
  const roots = new Set<string>()
  const scan = (v: unknown): void => {
    if (typeof v === 'string') {
      const m = /^cas:sha256-([0-9a-f]{64})$/u.exec(v)
      if (m !== null) roots.add(m[1]!)
    } else if (Array.isArray(v)) for (const x of v) scan(x)
    else if (v !== null && typeof v === 'object') for (const x of Object.values(v as Record<string, unknown>)) scan(x)
  }
  for (const [, , value] of state.topics) scan(value)
  scan(state.results)
  const out: TransferredCasNode[] = []
  if (isPublic) {
    let inlineBytes = 0
    const working = new Set(workingSet)
    for (const hash of working) {
      if (inlineBytes >= PAYLOAD_BUDGET) break
      const encoded = await cas.getRaw(hash, 'public')
      if (encoded === null || encoded.length > PAYLOAD_BUDGET - inlineBytes) continue
      out.push({ hash, encoded, partition: 'public' })
      inlineBytes += encoded.length
      if (!alone.has(hash)) for (const link of decodeCasNode(encoded).links) working.add(link)
    }
    out.sort((a, b) => (a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0))
    return { nodes: out, externalPublicRoots: [...roots].sort() }
  }
  const held = async (hash: string): Promise<{ readonly encoded: Uint8Array; readonly partition: 'public' | 'private' } | null> => {
    const open = await cas.getRaw(hash, 'public')
    if (open !== null) return { encoded: open, partition: 'public' }
    const sealed = await cas.getRaw(hash, 'private')
    return sealed === null ? null : { encoded: sealed, partition: 'private' }
  }
  // All of them in one request; one the log lacks must not keep the others back
  const missing: string[] = []
  for (const hash of roots) if (await held(hash) === null) missing.push(hash)
  if (missing.length > 1) await session.fetchContent(missing).catch(() => undefined)
  const seen = new Set<string>()
  const queue = [...roots]
  for (let cursor = 0; cursor < queue.length; cursor++) {
    const hash = queue[cursor]!
    if (seen.has(hash)) continue
    seen.add(hash)
    let node = await held(hash)
    if (node === null) {
      const cause = await session.fetchContent([hash]).then(() => undefined, (error: unknown) => error)
      node = await held(hash)
      if (node === null) throw new Error(`CHECKPOINT_CONTENT_MISSING:${hash}`, { cause })
    }
    out.push({ hash, ...node })
    for (const link of decodeCasNode(node.encoded).links) if (!seen.has(link)) queue.push(link)
  }
  out.sort((a, b) => (a.hash < b.hash ? -1 : a.hash > b.hash ? 1 : 0))
  return { nodes: out, externalPublicRoots: [] }
}

/**
 * Verify the signed fold commitment, and the publisher's role in the final authority at the cut,
 * before installing the base. The cut must be inside the authority's final prefix here (so no later
 * authority fact can change who could sign it). Refused domains replay instead.
 */
type CheckpointCandidate = { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }

/**
 * A published checkpoint's bundle checked against its claim: the claim is signed, names this log,
 * the bundle's domain, cut and root; the authority is final through the cut; the claimer held
 * `trustedCap` on the domain at the cut; the log is not Paranoid; and no fact was withdrawn since.
 * Throws the reason otherwise.
 */
function checkPublished(session: LogSessionCheckpointsAccess, trustedCap: string, { checkpoint, bundle }: CheckpointCandidate, named: (domain: string) => void) {
  const { header, nodes, headerText } = decodeCheckpointBundle(bundle)
  const domain = header.domain
  named(domain)
  if (header.format !== LOG_CHECKPOINT_FORMAT || header.logId !== session.logId || !session.domainSpecs.has(domain)) throw new Error('CHECKPOINT_NOT_THIS_LOG')
  const claim = checkpoint.claim
  if (!verifyCheckpointClaim(claim) || claim.logId !== session.logId || claim.domain !== domain || claim.throughMs !== header.throughMs || claim.stateRoot !== checkpointStateRoot(headerText) || claim.stateRoot !== checkpoint.stateRoot || checkpoint.throughMs !== claim.throughMs) throw new Error('CHECKPOINT_CLAIM_INVALID')
  const authorityFinal = session.decide(AUTHORITY_DOMAIN)?.finalThroughMs ?? null
  if (header.sequence !== undefined && (!validCheckpointSequence(header.sequence) || header.sequence.positionMs < header.throughMs)) throw new Error('CHECKPOINT_SEQUENCE_INVALID')
  // On the `settled-sequence` lane the fold also stands on the authority its last batch named
  const position = Math.max(checkpointPosition(header), header.sequence?.authorityMs ?? claim.throughMs)
  if (authorityFinal === null || position > authorityFinal) throw new Error('CHECKPOINT_AUTHORITY_AHEAD')
  // The authority is final here through the cut, so whether the domain was ever on the lane is known
  if (session.onSequenceLane(domain) !== (header.sequence !== undefined)) throw new Error('CHECKPOINT_SEQUENCE_INVALID')
  const regs = session.authorityView!.atTime(position).registers
  if (!session.authorityView!.can(bytesToHex(claim.signer), trustedCap, `domain:${domain}`, position)) throw new Error('CHECKPOINT_CLAIMER_UNTRUSTED')
  if (regs.approvalScope === 'every' || session.authorityView!.latest().registers.approvalScope === 'every') throw new Error('CHECKPOINT_PARANOID_LOG')
  if (!(header.withdrawn >= factsNamedIn(session.authorityView!.latest().registers.withdrawn, domain).size)) throw new Error('CHECKPOINT_WITHDRAWN')
  if (header.anchorHeads !== undefined && !validAnchorHeads(header.anchorHeads)) throw new Error('CHECKPOINT_HEADS_INVALID')
  if (metadataHiddenAt(session.authorityView!, domain, header.throughMs) ? !validSettledTail(header.settled) : header.settled !== undefined) throw new Error('CHECKPOINT_HEADS_INVALID')
  if (header.topicPages !== undefined) {
    if (header.topicPages === null || typeof header.topicPages !== 'object' || Array.isArray(header.topicPages)) {
      throw new Error('CHECKPOINT_TOPIC_PAGES_INVALID')
    }
    const topicNames = new Set(header.state.topics.map(([name]) => name))
    for (const [name, page] of Object.entries(header.topicPages)) {
      if (!topicNames.has(name) || !page || typeof page !== 'object' ||
          !/^cas:sha256-[0-9a-f]{64}$/u.test(page.ref) || !/^[0-9a-f]{64}$/u.test(page.digest)) {
        throw new Error('CHECKPOINT_TOPIC_PAGES_INVALID')
      }
    }
  }
  return { domain, header, nodes, headerText, claim }
}

/** The bundle carries every content node its header names, and its count is a count. */
async function takeContent(session: LogSessionCheckpointsAccess, header: LogCheckpointHeader, nodes: readonly TransferredCasNode[]): Promise<void> {
  if (!Number.isSafeInteger(header.entryCount) || header.entryCount < 0) throw new Error('CHECKPOINT_COUNT_INVALID')
  const hashes = new Set(nodes.map(n => n.hash))
  if (nodes.length !== header.nodes.length || header.nodes.some(h => !hashes.has(h))) throw new Error('CHECKPOINT_CONTENT_INCOMPLETE')
  await session.modulePrograms?.options.cas.putManyVerified(nodes.map(n => ({ hash: n.hash, bytes: n.encoded, partition: n.partition })))
}

export async function installCheckpoints(...args: Parameters<typeof installCheckpointsNow>): ReturnType<typeof installCheckpointsNow> {
  return perfTimeAsync('checkpoint.install', () => installCheckpointsNow(...args))
}

async function installCheckpointsNow(session: LogSessionCheckpointsAccess,
  candidates: readonly CheckpointCandidate[],
  options?: {
    /** The capability a checkpoint's signer holds on its domain when it signed (default `anchor`). */
    readonly trustedCap?: string
    /** When given, the only signers whose authority checkpoints are taken (any signer must still anchor the page in the registers it signs). */
    readonly trustedClaimers?: ReadonlySet<string>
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
  const genesis = await session.logGenesis()
  for (const candidate of candidates) {
      let domain = '?'
      try {
        if (candidate.checkpoint?.claim?.domain === AUTHORITY_DOMAIN) {
          const { header, nodes, headerText } = decodeCheckpointBundle(candidate.bundle)
          domain = header.domain
          if (header.format !== LOG_CHECKPOINT_FORMAT || header.logId !== session.logId || domain !== AUTHORITY_DOMAIN || !header.authority) {
            throw new Error('CHECKPOINT_NOT_THIS_LOG')
          }
          const claim = candidate.checkpoint.claim
          if (!verifyCheckpointClaim(claim) || claim.logId !== session.logId || claim.domain !== AUTHORITY_DOMAIN
            || claim.throughMs !== header.throughMs || claim.stateRoot !== checkpointStateRoot(headerText)
            || claim.stateRoot !== candidate.checkpoint.stateRoot || candidate.checkpoint.throughMs !== claim.throughMs) {
            throw new Error('CHECKPOINT_CLAIM_INVALID')
          }
          const signerHex = bytesToHex(claim.signer)
          if (options?.trustedClaimers !== undefined && !options.trustedClaimers.has(signerHex)) throw new Error('CHECKPOINT_CLAIMER_UNTRUSTED')
          if (header.anchorHeads !== undefined && !validAnchorHeads(header.anchorHeads)) throw new Error('CHECKPOINT_HEADS_INVALID')
          if (nodes.length !== 0 || header.nodes.length !== 0) throw new Error('CHECKPOINT_CONTENT_INCOMPLETE')
          if (!Number.isSafeInteger(header.entryCount) || header.entryCount < 0) throw new Error('CHECKPOINT_COUNT_INVALID')
          const registers = AuthorityRegisters.fromRecord(header.authority.registers)
          if (registers.approvalScope === 'every') throw new Error('CHECKPOINT_PARANOID_LOG')
          if (typeof header.authority.history !== 'string' || !/^[0-9a-f]{64}$/u.test(header.authority.history)) throw new Error('CHECKPOINT_HISTORY_INVALID')
          const existingAuth = session.authorityView
          // A trust shortcut, checked: its signer anchors the page (owner or admin) in the registers it
          // signs, and in any later authority this device already folded. The registers themselves
          // are checked against the authority history in the background (`checkAuthorityBase`): a
          // snapshot that history does not produce is dropped and the authority replayed from it.
          const rules = authorityGenesisOf(genesis)
          if (!capable(rules, registers, signerHex, 'anchor', PAGE, claim.throughMs)) throw new Error('CHECKPOINT_CLAIMER_UNTRUSTED')
          if (existingAuth !== null && existingAuth.latestTimeMs > claim.throughMs &&
            !capable(rules, existingAuth.latest().registers, signerHex, 'anchor', PAGE, existingAuth.latestTimeMs)) throw new Error('CHECKPOINT_CLAIMER_UNTRUSTED')
          // A device that follows the authority goes on from what it holds, `rebase` or not: a later
          // checkpoint would tell it nothing, and take what answers for the time before it
          if (session.checkpointBases.has(AUTHORITY_DOMAIN)
            || [...(existingAuth?.facts().values() ?? [])].some(fact => (fact.authorTime ?? 0) <= claim.throughMs)) {
            throw new Error('CHECKPOINT_DOMAIN_NOT_EMPTY')
          }
          const base = { ...header, stateRoot: claim.stateRoot }
          const view = session.ensureAuthorityView(genesis)
          view.installBase({
            throughMs: header.throughMs,
            entryCount: header.entryCount,
            history: header.authority.history,
            registers,
            ...(header.authority.inlineBodies !== undefined ? { inlineBodies: header.authority.inlineBodies } : {}),
            ...(Array.isArray(header.authority.programBindings) ? { programBindings: header.authority.programBindings } : {}),
          })
          session.checkpointBases.set(AUTHORITY_DOMAIN, base)
          session.store?.putCheckpointBase(AUTHORITY_DOMAIN, checkpointBaseRecord(claim.stateRoot, headerText))
          session.startChains(AUTHORITY_DOMAIN, header.anchorHeads)
          session.decide(AUTHORITY_DOMAIN)
          session.checkAuthorityBase()
          installed.push(AUTHORITY_DOMAIN)
          continue
        }
        domain = candidate.checkpoint?.claim?.domain ?? '?'
        // Judged by the authority at its cut, which may lie before the authority's own checkpoint
        await session.coverAuthority(candidate.checkpoint.claim.throughMs)
        const { header, nodes, headerText, claim } = checkPublished(session, trustedCap, candidate, d => { domain = d })
        if (rebase.has(domain)) {
          if (!session.prunedBehind.has(domain) || claim.throughMs <= (session.checkpointBases.get(domain)?.throughMs ?? -1)) throw new Error('CHECKPOINT_NOT_AHEAD')
          // The facts behind its cut go: never one of this device's whose fate it does not know yet
          if (session.hasOwnUndecided(domain, claim.throughMs)) throw new Error('CHECKPOINT_OWN_WRITES_UNDECIDED')
        } else if (session.checkpointBases.has(domain) || [...session.knownFacts.get(domain)?.values() ?? []].some(fact => (fact.authorTime ?? 0) <= claim.throughMs)) {
          // A fact past the cut folds on the base as one pulled after it would (a device writes
          // while it reads the checkpoint); one at or before it is history the base would hide
          throw new Error('CHECKPOINT_DOMAIN_NOT_EMPTY')
        }
        await takeContent(session, header, nodes)
        const base = { ...header, stateRoot: claim.stateRoot }
        if (rebase.has(domain)) {
          // One may have been written while the content came
          if (session.hasOwnUndecided(domain, claim.throughMs)) throw new Error('CHECKPOINT_OWN_WRITES_UNDECIDED')
          session.keepRefusals(domain, claim.throughMs)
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
        // Its statements from the heads it names on (a chain held already goes on as it is, but on a
        // rebase, which drops the facts the new base settles, starts again at the new head)
        if (rebase.has(domain)) session.restartChains(domain, header.anchorHeads)
        else session.startChains(domain, header.anchorHeads)
        session.startLane(domain, header.sequence)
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
  await session.logGenesis()
  const kept: string[] = []
  const refused: { domain: string; reason: string }[] = []
  for (const candidate of candidates) {
    let domain = '?'
    try {
      domain = candidate.checkpoint?.claim?.domain ?? '?'
      await session.coverAuthority(candidate.checkpoint.claim.throughMs)
      const { header, nodes, claim } = checkPublished(session, 'anchor', candidate, d => { domain = d })
      await takeContent(session, header, nodes)
      session.keepPastCheckpoint({ ...header, stateRoot: claim.stateRoot })
      kept.push(domain)
    } catch (err) { refused.push({ domain, reason: err instanceof Error ? err.message : String(err) }) }
  }
  return { kept, refused }
}
