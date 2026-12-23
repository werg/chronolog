import { domainLabel } from './domain-records.js'
import { bytesToHex, perfTimeAsync } from '@chronolog/canonical'
import { checkRoot } from '@chronolog/state-tree/path-check'
import { type LogSigners, rootNamed, type ShownStep, signersOf, walkSteps } from './signed-root.js'
import { validAnchorHeads, validSettledTail, type AnchorChainHead, type DomainDecisions } from './log-anchors.js'
import type { DomainFoldEngine, SignedFact } from '@chronolog/kernel'
import type { StateRef } from './domain-tree.js'
import { type LogRows, NO_LOG_ROWS } from './log-rows.js'
import type { DomainStates } from './log-session-states.js'
import { decodeStateNode } from '@chronolog/materializer'
import { contentResourceHashes, decodeCasNode, encodeCasNode, hashCasNode } from '@chronolog/records'
import { factsNamedIn, AUTHORITY_DOMAIN, AuthorityRegisters, capable, type BindRegister } from './datalog-authority.js'
import { authorityGenesisOf, metadataHiddenAt } from './log-session-genesis.js'
import { PAGE } from '@chronolog/authority'
import type { LogAuthorityView } from './log-authority-view.js'
import { bindingDerivations, type ModulePrograms } from './log-programs.js'
import { loadAfter, type LogSessionStore } from './log-session-store.js'
import type { BootCheckpoint, DomainRecord, DomainLogGenesis } from './log-session-types.js'
import {
  baseOf, checkpointBaseRecord, type CheckpointHints, decodeCheckpointBundle, type FirstQuery, type FirstReads, FIRST_PARTS_BYTES, type LogBase, type LogCheckpointBase, type LogCheckpointBundle, PROGRAMS_BYTES,
} from './log-session-checkpoint-format.js'
import type { AuthorityRoots } from './authority-roots.js'
import type { Since } from './sequence-runtime.js'
import type { LogSession } from './log-session.js'

export interface LogSessionCheckpointsAccess {
  readonly prunedBehind: Set<string>
  readonly checkpointBases: Map<string, LogBase>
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
  logGenesis(): Promise<DomainLogGenesis>
  readonly store: LogSessionStore | null
  /** What the log goes by once the first `count` settled facts of `domain` since its base are folded. */
  logRows(domain: string, count: number): LogRows
  /** The chain heads a checkpoint of `domain` through `throughMs` names (`anchorHeadsAt`). */
  anchorHeads(domain: string, throughMs: number): readonly AnchorChainHead[]
  /** The facts a checkpoint naming `heads` settles past them (`LogCheckpointBase.settled`): undefined for none to name, null past the bound. */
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
  startLane(domain: string, base: LogBase): void
  /** Since when this device has had what a checkpoint of `domain` installed now stands for. */
  baseSince(domain: string): Since
  /** Whether this device left a checkpoint that ends with this batch, since the chain goes on from before it. */
  leftBehind(domain: string, head: string): boolean
  /** Whether the authority states a domain was ever on the lane. */
  onSequenceLane(domain: string): boolean
  /** Stand on this device's own base for `domain` no more (`OwnBase`): another took its place. */
  leaveOwnBase(domain: string): void
  /** The published checkpoint `domain` starts from, whatever own base lies on it. */
  publishedBase(domain: string): LogBase | undefined
  /** Keep a checked checkpoint as a starting point for reads of the past. */
  keepPastCheckpoint(base: LogCheckpointBase): void
  /** Drop the folds of `domain`, one going on included (a device writes while it installs), and the copies reads of the past kept of it. */
  forgetFolds(domain: string): void
  readonly authorityRoots: AuthorityRoots
  /** Who signs for the log as far as this device knows: by its genesis, its authority, or a chain of steps shown to it. */
  signers(): LogSigners
  /** These come after the ones known, and `signers` answers with them. */
  takeSigners(signers: LogSigners): void
  /** The votes dated up to `throughMs` that whoever starts there still needs. */
  votesFrom(domain: string, throughMs: number): readonly string[]
  /** Runs a page's first queries on a state as a new device does (`LogSession`). */
  askFirst(domain: string, ref: StateRef, atMs: number, queries: readonly FirstQuery[]): Promise<FirstReads>
  /** Load the authority's history where it starts here after `fromMs` or after a domain (`LogSession`). */
  coverAuthority(fromMs: number): Promise<void>
  /** Settles once the authority's pulls under way have ended. */
  authorityPulled(): Promise<void>
}

/** What a base says of a domain at the cut `throughMs` beside its state (`anchorHeads`, `settled`), and the root's own cut; null where a device could not go on from there. */
export function standingAt(session: Pick<LogSessionCheckpointsAccess, 'authorityView' | 'anchorHeads' | 'settledTail'>, domain: string, throughMs: number, { chain, withdrawn }: Pick<LogRows, 'chain' | 'withdrawn'>) {
  const heads = session.anchorHeads(domain, throughMs)
  // More facts than a base names may still be listed past its heads: a later cut will do
  const settled = session.settledTail(domain, throughMs, heads)
  if (settled === null) return null
  const positionMs = Math.max(throughMs, chain?.authorityMs ?? throughMs)
  return {
    // As of its last batch, where somebody orders the domain. By the rights there, or as of the last withdrawal it leaves out
    cut: { throughMs: chain?.throughMs == null ? throughMs : chain.atMs, authorityMs: Math.max(positionMs, withdrawn === 0 ? positionMs : session.authorityView!.lastWithdrawalMs(domain)) }, positionMs,
    more: { ...(heads.length > 0 ? { anchorHeads: heads } : {}), ...(settled !== undefined ? { settled } : {}) },
  }
}

/** Export the final fold at the domain's final cut (the authority's at `atMostMs`, when that is earlier). */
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
    if (previous !== undefined && previous.throughMs >= throughMs && entryCount <= previous.authority!.entryCount) return null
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
    const { log: _, ...base } = baseOf(session.logId, AUTHORITY_DOMAIN, { stateRoot: session.authorityRoots.rootOf(at.registers), cut: { throughMs, authorityMs: throughMs } }, {
      log: NO_LOG_ROWS, ...(anchorHeads.length > 0 ? { anchorHeads } : {}),
      authority: {
        registers: at.registers.toRecord(), entryCount,
        ...(Object.keys(inlineBodies).length > 0 ? { inlineBodies } : {}),
        ...(programBindings.length > 0 ? { programBindings } : {}),
      },
    })
    return { base, count: entryCount, votes: session.votesFrom(AUTHORITY_DOMAIN, throughMs), first: [], answers: [], programs: [] }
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
      const log = session.logRows(domain, rows.length), standing = standingAt(session, domain, throughMs, log)
      if (standing === null) return null
      const { positionMs } = standing, isPublic = domainLabel(spec) === 'public'
      const state = await session.states.saveWithContent(domain, base.engine.rows(), positionMs, log), parts = session.states.parts(domain)
      // The service must never see the parts of a private state open
      if ((state.epoch === undefined) !== isPublic) return null
      // What the page asks first, then from the top down as much as there is room for
      const asked = firstQueries.length > 0 ? await session.askFirst(domain, state, positionMs, firstQueries) : { parts: [], answers: [] }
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
          below.push(...decodeStateNode(node)?.links.map(link => link.hash) ?? [])
        })
        return below
      }
      await take(asked.parts)
      for (let next = [state.hash]; next.length > 0 && bytes < FIRST_PARTS_BYTES;) next = await take(next)
      const cas = session.modulePrograms?.options.cas
      const programs = cas === undefined ? [] : await programsOf(session, domain, positionMs, hash => cas.getRaw(hash, 'public'))
      const { log: _, ...made } = baseOf(session.logId, domain, { stateRoot: state.root, cut: standing.cut }, { log, state, ...standing.more })
      return { base: made, count: log.count, votes: session.votesFrom(domain, throughMs), first: [...first.values()], answers: asked.answers, programs }
  })
}

/** A published checkpoint with its hints as they were fetched. `steps`: the log's steps up to those who signed it, as the authority's comes with. */
export interface CheckpointCandidate { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }

/**
 * What enough of the log's signers signed as a domain's state (`checkRoot`): its root, and the hints that came along. The authority is final here
 * through the position its rights are read at, and nothing was withdrawn since. Throws the reason otherwise.
 */
function checkPublished(session: LogSessionCheckpointsAccess, { checkpoint, bundle }: CheckpointCandidate) {
  const { domain, votes } = checkpoint
  if (!session.domainSpecs.has(domain)) throw new Error('CHECKPOINT_NOT_THIS_LOG')
  const view = session.authorityView!, authorityFinal = session.decide(AUTHORITY_DOMAIN)?.finalThroughMs ?? null, named = rootNamed(votes)
  if (named === null) throw new Error('CHECKPOINT_VOTES_INVALID')
  // Before the signatures, which take the time
  if (authorityFinal === null || named.cut.authorityMs > authorityFinal) throw new Error('CHECKPOINT_AUTHORITY_AHEAD')
  if (view.atTime(named.cut.authorityMs).registers.approvalScope === 'every' || view.latest().registers.approvalScope === 'every') throw new Error('CHECKPOINT_PARANOID_LOG')
  checkRoot(session.signers(), domain, votes)
  const hints = decodeCheckpointBundle(bundle), { state, anchorHeads, settled } = hints, isPublic = domainLabel(session.domainSpecs.get(domain)!) === 'public'
  if (state === undefined || state.root !== named.stateRoot || !HASH.test(state.hash) || (isPublic ? state.epoch !== undefined : !Number.isSafeInteger(state.epoch))) throw new Error('CHECKPOINT_STATE_INVALID')
  if (anchorHeads !== undefined && !validAnchorHeads(anchorHeads)) throw new Error('CHECKPOINT_HEADS_INVALID')
  if (metadataHiddenAt(view, domain, named.cut.throughMs) ? !validSettledTail(settled) : settled !== undefined) throw new Error('CHECKPOINT_HEADS_INVALID')
  return { domain, named, hints, state }
}

/** What a checked checkpoint makes of a domain here. What its state says of itself has to fit the authority: with enough signers it does, unless they lied. */
async function takeChecked(session: LogSessionCheckpointsAccess, { checkpoint }: CheckpointCandidate, { domain, named, hints, state }: ReturnType<typeof checkPublished>, since?: Since): Promise<LogBase> {
  const { anchorHeads, settled } = hints, log = await takeState(session, domain, state, hints, named.cut.authorityMs)
  const base = baseOf(session.logId, domain, named, { log, state, ...(anchorHeads === undefined ? {} : { anchorHeads }), ...(settled === undefined ? {} : { settled }), ...(since === undefined ? {} : { since }) })
  if (base.positionMs > named.cut.authorityMs || (log.chain !== null && !session.onSequenceLane(domain))) throw new Error('CHECKPOINT_STATE_INVALID')
  if (log.withdrawn < factsNamedIn(session.authorityView!.latest().registers.withdrawn, domain).size) throw new Error('CHECKPOINT_WITHDRAWN')
  // Entries were asked for from the time that came beside the root: with a later one, some would be missed
  if (checkpoint.throughMs > base.throughMs) throw new Error('CHECKPOINT_CUT_INVALID')
  if (log.chain !== null && session.leftBehind(domain, log.chain.head)) throw new Error('CHECKPOINT_LEFT_BEHIND')
  return base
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
async function takeState(session: LogSessionCheckpointsAccess, domain: string, state: StateRef, { first, programs }: CheckpointHints, atMs: number): Promise<LogRows> {
  const cas = session.modulePrograms?.options.cas, came = new Map(programs.map(encoded => [hashCasNode(encoded), encoded]))
  if (cas !== undefined && came.size > 0) {
    const named = await programsOf(session, domain, atMs, hash => Promise.resolve(came.get(hash) ?? null))
    await cas.putManyVerified(named.map(encoded => ({ hash: hashCasNode(encoded), bytes: encoded, partition: 'public' })))
  }
  session.states.parts(domain).put(first.map(encoded => ({ hash: hashCasNode(encoded), ...decodeCasNode(encoded) })))
  const { log } = await session.states.open(domain, state)
  if (log === null) throw new Error('CHECKPOINT_STATE_INVALID')
  return log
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
          if (!Number.isSafeInteger(header.authority.entryCount) || header.authority.entryCount < 0) throw new Error('CHECKPOINT_COUNT_INVALID')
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
          const base = { ...header, stateRoot: claim.stateRoot, log: NO_LOG_ROWS }
          const view = session.ensureAuthorityView(genesis)
          view.installBase({
            throughMs: header.throughMs,
            entryCount: header.authority.entryCount,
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
        const check = () => checkPublished(session, trustedCap, candidate, d => { domain = d })
        let checked: ReturnType<typeof check>
        try { checked = check() } catch (err) {
          if (!(err instanceof Error) || err.message !== 'CHECKPOINT_AUTHORITY_AHEAD') throw err
          // How far the authority is final may be on its way
          await session.authorityPulled()
          checked = check()
        }
        const { header, first, programs, headerText, claim } = checked
        if (rebase.has(domain)) {
          if (!session.prunedBehind.has(domain) || claim.throughMs <= (session.checkpointBases.get(domain)?.throughMs ?? -1)) throw new Error('CHECKPOINT_NOT_AHEAD')
          // The facts behind its cut go: never one of this device's whose fate it does not know yet
          if (session.hasOwnUndecided(domain, claim.throughMs)) throw new Error('CHECKPOINT_OWN_WRITES_UNDECIDED')
        } else if (session.checkpointBases.has(domain) || [...session.knownFacts.get(domain)?.values() ?? []].some(fact => (fact.authorTime ?? 0) <= claim.throughMs)) {
          // A fact past the cut folds on the base as one pulled after it would (a device writes
          // while it reads the checkpoint); one at or before it is history the base would hide
          throw new Error('CHECKPOINT_DOMAIN_NOT_EMPTY')
        }
        if (header.sequence !== undefined && session.leftBehind(domain, header.sequence.head)) throw new Error('CHECKPOINT_LEFT_BEHIND')
        const log = await takeState(session, domain, header.state!, first, checkpointPosition(header), programs), since = session.baseSince(domain)
        const base: LogBase = { ...header, stateRoot: claim.stateRoot, since, log }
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
        session.store?.putCheckpointBase(domain, checkpointBaseRecord(claim.stateRoot, headerText, since))
        if (rebase.has(domain)) session.store?.forgetThrough(domain, loadAfter(base))
        // Its statements from the heads it names on (a chain held already goes on as it is, but on a
        // rebase, which drops the facts the new base settles, starts again at the new head)
        if (rebase.has(domain)) session.restartChains(domain, header.anchorHeads)
        else session.startChains(domain, header.anchorHeads)
        session.startLane(domain, base)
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
