import { domainLabel } from './domain-records.js'
import { bytesToHex, perfTimeAsync } from '@chronolog/canonical'
import { verifyCheckpointClaim } from './log-signatures.js'
import { validAnchorHeads, validSettledTail, type AnchorChainHead, type DomainDecisions } from './log-anchors.js'
import type { FirstQuery, FirstReads, GuestQuotaCarried, LogCheckpointBase, LogCheckpointHeader } from './log-session-checkpoint-format.js'
import type { DomainFoldEngine, SignedFact } from '@chronolog/kernel'
import type { StateRef } from './domain-tree.js'
import type { DomainStates } from './log-session-states.js'
import { contentResourceHashes, decodeCasNode, encodeCasNode, hashCasNode, sealedContentIds } from '@chronolog/records'
import { factsNamedIn, AUTHORITY_DOMAIN, AuthorityRegisters, capable, type BindRegister } from './datalog-authority.js'
import { authorityGenesisOf, metadataHiddenAt } from './log-session-genesis.js'
import { PAGE } from '@chronolog/authority'
import type { LogAuthorityView } from './log-authority-view.js'
import { bindingDerivations, type ModulePrograms } from './log-programs.js'
import { loadAfter, type LogSessionStore } from './log-session-store.js'
import type { BootCheckpoint, DomainRecord, DomainLogGenesis } from './log-session-types.js'
import {
  FIRST_PARTS_BYTES,
  PROGRAMS_BYTES,
  LOG_CHECKPOINT_FORMAT,
  type LogCheckpointBundle,
  checkpointPosition,
  checkpointBaseRecord,
  checkpointStateRoot,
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
  readonly states: DomainStates
  /** The content with these hashes sealed for the readers of a private domain: under which hash each is found now. */
  sealContent(domain: string, epoch: number, hashes: readonly string[]): Promise<Record<string, string>>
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
  /** Stand on this device's own base for `domain` no more (`OwnBase`): another took its place. */
  leaveOwnBase(domain: string): void
  /** The published checkpoint `domain` starts from, whatever own base lies on it. */
  publishedBase(domain: string): LogCheckpointBase | undefined
  /** Keep a checked checkpoint as a starting point for reads of the past. */
  keepPastCheckpoint(base: LogCheckpointBase): void
  /** Drop the folds of `domain`, one going on included (a device writes while it installs), and the copies reads of the past kept of it. */
  forgetFolds(domain: string): void
  /** Check an installed authority base against the authority history, in the background (`LogSession`). */
  checkAuthorityBase(): void
  /** Runs a page's first queries on a state as a new device does (`LogSession`). */
  askFirst(domain: string, ref: StateRef, atMs: number, queries: readonly FirstQuery[]): Promise<FirstReads>
  /** Load the authority's history where it starts here after `fromMs` or after a domain (`LogSession`). */
  coverAuthority(fromMs: number): Promise<void>
}

/** What a header says of a domain's log at the cut `throughMs`, beside the state; null where a device could not go on from there. */
export function standingAt(session: Pick<LogSessionCheckpointsAccess, 'checkpointSequence' | 'anchorHeads' | 'settledTail'>, domain: string, throughMs: number) {
  const sequence = session.checkpointSequence(domain, throughMs), heads = session.anchorHeads(domain, throughMs)
  // More facts than a header names may still be listed past its heads: a later cut will do
  const settled = session.settledTail(domain, throughMs, heads)
  if (sequence === null || settled === null) return null
  return { heads, settled, sequence, position: checkpointPosition({ throughMs, ...(sequence !== undefined ? { sequence } : {}) }) }
}

/** The header of a domain's `state` at a cut. `count`: the facts folded since the base. */
export function stateHeader(session: Pick<LogSessionCheckpointsAccess, 'logId' | 'checkpointBases' | 'authorityView' | 'guestQuotaCarry'>, domain: string, throughMs: number, count: number, { heads, settled, sequence }: NonNullable<ReturnType<typeof standingAt>>, state: StateRef, sealed: Readonly<Record<string, string>>): LogCheckpointHeader {
  const guestQuota = session.guestQuotaCarry(domain, throughMs)
  return { format: LOG_CHECKPOINT_FORMAT, domain, logId: session.logId,
    state, ...(Object.keys(sealed).length > 0 ? { sealed } : {}), throughMs, entryCount: count + (session.checkpointBases.get(domain)?.entryCount ?? 0),
    withdrawn: factsNamedIn(session.authorityView!.latest().registers.withdrawn, domain).size,
    ...(guestQuota.length > 0 ? { guestQuota } : {}),
    ...(heads.length > 0 ? { anchorHeads: heads } : {}), ...(settled !== undefined ? { settled } : {}), ...(sequence !== undefined ? { sequence } : {}) }
}

/** Export the final fold and referenced content at the domain's final cut (the authority's at `atMostMs`, when that is earlier). */
export async function exportCheckpoint(session: LogSessionCheckpointsAccess, domain: string, atMostMs = Number.POSITIVE_INFINITY, firstQueries: readonly FirstQuery[] = []): Promise<LogCheckpointBundle | null> {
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
      withdrawn: 0,
      ...(anchorHeads.length > 0 ? { anchorHeads } : {}),
      authority: {
        registers: at.registers.toRecord(),
        history: view.historyThrough(throughMs),
        ...(Object.keys(inlineBodies).length > 0 ? { inlineBodies } : {}),
        ...(programBindings.length > 0 ? { programBindings } : {}),
      },
    }
    return { header, stateRoot: checkpointStateRoot(header), first: [], answers: [], programs: [], publish: { parts: [], content: [] }, content: [] }
  }
  if (!session.domainSpecs.has(domain)) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
  if (session.authorityView === null) return null
  await session.rebuildDomainEngine(domain)
  return session.withDomainLock(domain, async () => {
    if (!await session.verifyForRelease(domain, 'checkpoint')) return null
    const base = session.settledEngines.get(domain)
      const spec = session.domainSpecs.get(domain)!
      const { finalThroughMs: throughMs, sequence: ordered } = session.finality(domain)
      // Before an ordered domain's first batch there is nothing to start from that the authority does not say
      if (throughMs === null || ordered?.height === 0 || !base || session.staleCheckpoints.has(domain)) return null
      const rows = session.settledHistory.get(domain) ?? []
      if (rows.length !== base.applied) return null
      const previous = session.publishedBase(domain)
      if (previous !== undefined && previous.throughMs >= throughMs) return null
      const standing = standingAt(session, domain, throughMs)
      if (standing === null) return null
      const { position } = standing, isPublic = domainLabel(spec) === 'public'
      // Whole, for the content it names. What was loaded before costs nothing
      await base.engine.hydrateTopics()
      const { topics, results } = base.engine.exportState(), values = [topics.map(([, , value]) => value), results]
      const state = session.states.save(domain, base.engine.rows(), position), parts = session.states.parts(domain)
      // The service must never see the parts of a private state open
      if ((state.epoch === undefined) !== isPublic) return null
      const named = contentResourceHashes(values)
      const sealed = isPublic ? {} : await session.sealContent(domain, state.epoch!, named.filter(hash => !sealedContentIds(values).includes(hash)))
      const header = stateHeader(session, domain, throughMs, rows.length, standing, state, sealed)
      // What the page asks first, then from the top down as much as there is room for
      const asked = firstQueries.length > 0 ? await session.askFirst(domain, state, position, firstQueries) : { parts: [], answers: [] }
      const first = new Map<string, Uint8Array>()
      let bytes = 0
      const take = async (hashes: readonly string[]): Promise<string[]> => {
        const nodes = await parts.read(hashes), below: string[] = []
        nodes.forEach((node, i) => {
          if (node === null) return
          const hash = hashes[i]!, encoded = first.get(hash) ?? encodeCasNode(node.bytes, node.links)
          if (!first.has(hash)) {
            if (bytes + encoded.length > FIRST_PARTS_BYTES) return
            bytes += encoded.length
            first.set(hash, encoded)
          }
          below.push(...node.links)
        })
        return below
      }
      await take(asked.parts)
      for (let next = [state.hash]; next.length > 0 && bytes < FIRST_PARTS_BYTES;) next = await take(next)
      const cas = session.modulePrograms?.options.cas
      const programs = cas === undefined ? [] : await programsOf(session, domain, position, hash => cas.getRaw(hash, 'public'))
      const content = [...new Set([...isPublic ? named : [], ...Object.values(sealed), ...sealedContentIds(values)])].sort()
      return { header, first: [...first.values()], answers: asked.answers, programs, stateRoot: checkpointStateRoot(header), content, publish: { parts: [state.hash, ...Object.values(sealed)], content: isPublic ? named : [] } }
  })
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
  const { header, first, programs, headerText } = decodeCheckpointBundle(bundle)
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
  const { state, sealed = {} } = header, isPublic = domainLabel(session.domainSpecs.get(domain)!) === 'public'
  if (state === undefined || !HASH.test(state.root) || !HASH.test(state.hash) || (isPublic ? state.epoch !== undefined : !Number.isSafeInteger(state.epoch))
    || (isPublic && header.sealed !== undefined) || Object.entries(sealed).some(pair => !pair.every(hash => HASH.test(hash)))) throw new Error('CHECKPOINT_STATE_INVALID')
  if (!Number.isSafeInteger(header.entryCount) || header.entryCount < 0) throw new Error('CHECKPOINT_COUNT_INVALID')
  return { domain, header, first, programs, headerText, claim }
}

const HASH = /^[0-9a-f]{64}$/u

/** What the programs that `domain` runs as of `atMs` are made of: modules, imports and configuration, with all they link, as far as `read` has it. */
async function programsOf(session: LogSessionCheckpointsAccess, domain: string, atMs: number, read: (hash: string) => Promise<Uint8Array | null>): Promise<Uint8Array[]> {
  const bindings = [...session.authorityView!.bindings(atMs).values()].filter(b => b.domain === domain)
  // A step's descriptor alone: who takes its answer needs none of what it names, and who runs it fetches that then
  const alone = new Set(bindings.flatMap(b => bindingDerivations(b) ?? []).map(ref => ref.slice('cas:sha256-'.length)))
  const out: Uint8Array[] = []
  let bytes = 0
  const names = new Set(contentResourceHashes(bindings.flatMap(b => [b.module, b.imports, b.config])))
  for (const hash of names) {
    const encoded = await read(hash)
    if (encoded === null || bytes + encoded.length > PROGRAMS_BYTES) continue
    bytes += encoded.length
    out.push(encoded)
    if (!alone.has(hash)) for (const link of decodeCasNode(encoded).links) names.add(link)
  }
  return out
}

/** Keeps what came along, and opens the state: whatever it takes from now on is loaded when it is asked for, and checked against the root. */
async function takeState(session: LogSessionCheckpointsAccess, domain: string, state: StateRef, first: readonly Uint8Array[], atMs: number, programs: readonly Uint8Array[]): Promise<void> {
  const cas = session.modulePrograms?.options.cas, came = new Map(programs.map(encoded => [hashCasNode(encoded), encoded]))
  if (cas !== undefined && came.size > 0) {
    const named = await programsOf(session, domain, atMs, hash => Promise.resolve(came.get(hash) ?? null))
    await cas.putManyVerified(named.map(encoded => ({ hash: hashCasNode(encoded), bytes: encoded, partition: 'public' })))
  }
  session.states.parts(domain).put(first.map(encoded => ({ hash: hashCasNode(encoded), ...decodeCasNode(encoded) })))
  await session.states.open(domain, state)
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
          const { header, first, headerText } = decodeCheckpointBundle(candidate.bundle)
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
          if (first.length !== 0 || header.state !== undefined) throw new Error('CHECKPOINT_CONTENT_INCOMPLETE')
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
        const { header, first, programs, headerText, claim } = checkPublished(session, trustedCap, candidate, d => { domain = d })
        if (rebase.has(domain)) {
          if (!session.prunedBehind.has(domain) || claim.throughMs <= (session.checkpointBases.get(domain)?.throughMs ?? -1)) throw new Error('CHECKPOINT_NOT_AHEAD')
          // The facts behind its cut go: never one of this device's whose fate it does not know yet
          if (session.hasOwnUndecided(domain, claim.throughMs)) throw new Error('CHECKPOINT_OWN_WRITES_UNDECIDED')
        } else if (session.checkpointBases.has(domain) || [...session.knownFacts.get(domain)?.values() ?? []].some(fact => (fact.authorTime ?? 0) <= claim.throughMs)) {
          // A fact past the cut folds on the base as one pulled after it would (a device writes
          // while it reads the checkpoint); one at or before it is history the base would hide
          throw new Error('CHECKPOINT_DOMAIN_NOT_EMPTY')
        }
        await takeState(session, domain, header.state!, first, checkpointPosition(header), programs)
        const base = { ...header, stateRoot: claim.stateRoot }
        if (rebase.has(domain)) {
          // One may have been written while the content came
          if (session.hasOwnUndecided(domain, claim.throughMs)) throw new Error('CHECKPOINT_OWN_WRITES_UNDECIDED')
          session.keepRefusals(domain, claim.throughMs)
          for (const [id, fact] of session.knownFacts.get(domain) ?? []) if ((fact.authorTime ?? 0) <= claim.throughMs) {
            session.knownFacts.get(domain)?.delete(id)
          }
          session.prunedBehind.delete(domain)
          // The published base it leaves stays a starting point for reads of the past, at its own cut. What this device kept over it goes
          session.leaveOwnBase(domain)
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
        if (rebase.has(domain)) session.store?.forgetThrough(domain, loadAfter(base))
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
      const { header, first, programs, claim } = checkPublished(session, 'anchor', candidate, d => { domain = d })
      await takeState(session, domain, header.state!, first, checkpointPosition(header), programs)
      session.keepPastCheckpoint({ ...header, stateRoot: claim.stateRoot })
      kept.push(domain)
    } catch (err) { refused.push({ domain, reason: err instanceof Error ? err.message : String(err) }) }
  }
  return { kept, refused }
}
