import { domainLabel } from './domain-records.js'
import { perfTimeAsync, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { checkRoot, type RootAnswer } from '@chronolog/state-tree/signers'
import { laterSigners, type LogSigners, rootNamed, type ShownStep, signersOf, walkSteps } from './signed-root.js'
import type { DomainDecisions } from './log-anchors.js'
import type { PictureQuestion } from './picture.js'
import type { DomainFoldEngine, DomainRows, LogEntry } from '@chronolog/kernel'
import type { EntryLogs } from './entry-log.js'
import type { KeyOf, LogKeys } from './log-keys.js'
import type { StateRef } from './domain-tree.js'
import { type LogRows, NO_LOG_ROWS } from './log-rows.js'
import type { DomainStates } from './log-session-states.js'
import { decodeStateNode } from '@chronolog/materializer/state-node'
import { type ContentAddressedStore, contentResourceHashes, decodeCasNode, encodeCasNode } from '@chronolog/records'
import { entersNamed } from './authority-asked.js'
import { factsNamedIn, AuthorityRegisters, type BindRegister } from './authority-registers.js'
import type { FoldsOnto } from './authority-fold.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import type { AuthorityCheckpointBase, LogAuthorityView } from './log-authority-view.js'
import { bindingDerivations, type ModulePrograms } from './log-programs.js'
import { loadAfter, type LogSessionStore } from './log-session-store.js'
import type { BootCheckpoint, DomainRecord, DomainLogGenesis, SettledCommandRecord } from './log-session-types.js'
import {
  baseOf, checkpointBaseRecord, type EarlierVotes, decodeCheckpointBundle, type FirstReads, FIRST_PARTS_BYTES, NAMED_PARTS, type LogBase, type LogCheckpointBase, type LogCheckpointBundle, PROGRAMS_BYTES, standingAt,
} from './log-session-checkpoint-format.js'
export { standingAt } from './log-session-checkpoint-format.js'
import type { AuthorityRoots } from './authority-roots.js'
import type { Since } from './sequence-runtime.js'
import type { LogSession } from './log-session.js'

export interface LogSessionCheckpointsAccess {
  /** Loads what the folds of these, and of others onto such registers, need (`SessionLaws.readyFor_`). */
  readyFor(entries: readonly LogEntry[], registers?: FoldsOnto): Promise<void>
  readonly prunedBehind: Set<string>
  lacksContent(domain: string): boolean
  readonly keyOf: KeyOf
  readonly keys: LogKeys
  readonly checkpointBases: Map<string, LogBase>
  readonly serviceCursors: Map<string, string>
  readonly settledHistory: Map<string, readonly SettledCommandRecord[]>
  finality: LogSession['finality']
  /** Decide a domain's facts against the votes held (the authority's first). */
  decide(domain: string): DomainDecisions | null
  readonly entries: EntryLogs
  readonly domainSpecs: Map<string, DomainRecord>
  authorityView: LogAuthorityView | null
  /** Begin the authority with this state of it. */
  startAuthority(base: AuthorityCheckpointBase): void
  rebuildDomainEngine(domain: string): Promise<void>
  withDomainLock<T>(domain: string, fn: () => Promise<T>): Promise<T>
  verifyForRelease(domain: string, release: 'final' | 'checkpoint'): Promise<boolean>
  readonly settledEngines: Map<string, { readonly engine: DomainFoldEngine; applied: number }>
  readonly staleCheckpoints: Set<string>
  readonly logId: LogSession['logId']
  readonly modulePrograms: ModulePrograms | null
  readonly host: LogSession['host']
  readonly states: DomainStates
  readonly genesis: DomainLogGenesis
  readonly store: LogSessionStore | null
  /** What the log goes by once the first `count` settled facts of `domain` since its base are folded. */
  logRows(domain: string, count: number): LogRows
  /** `LogSession.hasOwnUndecided`, of the writes dated at or before `throughMs`. */
  hasOwnUndecided(domain: string, throughMs: number): boolean
  /** Before the facts of `domain` at or before `throughMs` go: keep why this device's own there were refused, and send none of them any more. */
  keepRefusals(domain: string, throughMs: number): void
  /** Count of the votes on `domain` only those dated after the state it starts from. */
  startVotes(domain: string, throughMs: number): void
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
  /** Keep how far this device's own reading has got, before a state through that time takes its place (`LogSession.checkBases`). */
  setAside(domain: string, throughMs: number): void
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
  votesBefore(domain: string, throughMs: number): EarlierVotes
  /** The latest time up to `ms` that somebody can start `domain` from: any, or a closing where each topic is settled by itself. */
  cutBy(domain: string, ms: number): number
  /** `SessionPrograms.caughtUp_`. */
  caughtUp(engine: DomainFoldEngine, domain: string, throughMs: number, atMs: number): Promise<DomainFoldEngine>
  /** Runs a page's first queries on a state as a new device does (`LogSession`). */
  askFirst(domain: string, ref: StateRef, at: { readonly positionMs: number; readonly throughMs: number }, queries: readonly PictureQuestion[]): Promise<FirstReads>
  /** Materializes any declared state-tree exports for `engine` at root/checkpoint time (`ExportCache`). */
  rowsWithExports(domain: string, engine: DomainFoldEngine, positionMs: number): Promise<DomainRows>
  /** Load the authority's history where it starts here after `fromMs` or after a domain (`LogSession`). */
  coverAuthority(fromMs: number): Promise<void>
  /** Settles once the authority's pulls under way have ended. */
  authorityPulled(): Promise<void>
}

/** Export the final fold at the domain's final cut, or at `atMostMs` when that is earlier: null for a domain that has final entries after it. */
export async function exportCheckpoint(session: LogSessionCheckpointsAccess, domain: string, atMostMs = Number.POSITIVE_INFINITY, firstQueries: readonly PictureQuestion[] = []): Promise<LogCheckpointBundle | null> {
  if (domain === AUTHORITY_DOMAIN) {
    const view = session.authorityView
    if (view === null) return null
    const decided = session.decide(AUTHORITY_DOMAIN)
    const finalMs = decided?.finalThroughMs ?? null
    if (decided === null || finalMs === null) return null
    // Where somebody orders the rules, it stands at the end of a batch
    const { order } = view.latest().registers, throughMs = order === null ? Math.min(finalMs, atMostMs) : view.registersAt(Math.min(finalMs, atMostMs)).order?.atMs ?? Number.NEGATIVE_INFINITY
    // Behind the base this device started from: it has published or taken a later one
    if (throughMs < (view.base?.throughMs ?? session.genesis.createdAtMs)) return null
    const at = view.atTime(throughMs)
    if (!entersNamed(at.registers) || !entersNamed(view.latest().registers)) return null
    let entryCount = session.finality(AUTHORITY_DOMAIN).finalCount
    for (const [id, entry] of view.entries()) if (view.positionOf(entry) > throughMs && decided.decisions.get(id) === 'accepted') entryCount--
    const previous = session.checkpointBases.get(AUTHORITY_DOMAIN)
    if (previous !== undefined && previous.throughMs >= throughMs && entryCount <= previous.authority!.entryCount) return null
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
      log: NO_LOG_ROWS, before: session.votesBefore(AUTHORITY_DOMAIN, throughMs),
      authority: {
        registers: at.registers.toRecord(), entryCount,
        ...(Object.keys(inlineBodies).length > 0 ? { inlineBodies } : {}),
        ...(programBindings.length > 0 ? { programBindings } : {}),
      },
    })
    return { base, count: entryCount, first: [], picture: null, gaps: [], programs: [] }
  }
  if (!session.domainSpecs.has(domain)) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
  if (session.authorityView === null) return null
  await session.rebuildDomainEngine(domain)
  const made = await session.withDomainLock(domain, async (): Promise<LogCheckpointBundle | null> => {
    if (!await session.verifyForRelease(domain, 'checkpoint')) return null
    const base = session.settledEngines.get(domain)
      const spec = session.domainSpecs.get(domain)!
      const { finalThroughMs, sequence: ordered } = session.finality(domain)
      const throughMs = finalThroughMs === null ? null : session.cutBy(domain, Math.min(finalThroughMs, atMostMs))
      // Before an ordered domain's first batch there is nothing to start from that the authority does not say
      if (throughMs === null || ordered?.height === 0 || !base || session.staleCheckpoints.has(domain)) return null
      const rows = session.settledHistory.get(domain) ?? []
      if (rows.length !== base.applied || (throughMs !== finalThroughMs && (ordered !== undefined || (rows.at(-1)?.entry.head.at ?? 0) > throughMs))) return null
      const previous = session.publishedBase(domain)
      if (previous !== undefined && previous.throughMs >= throughMs) return null
      const log = session.logRows(domain, rows.length), { cut, positionMs } = standingAt(session.authorityView!, domain, throughMs, log), isPublic = domainLabel(spec) === 'public'
      if (cut.authorityMs > (session.decide(AUTHORITY_DOMAIN)?.finalThroughMs ?? Number.NEGATIVE_INFINITY)) return null
      const engine = await session.caughtUp(base.engine, domain, throughMs, positionMs)
      await engine.mergeAdds()
      const exportedRows = await session.rowsWithExports(domain, engine, positionMs)
      const state = await session.states.saveWithContent(domain, exportedRows, positionMs, log), parts = session.states.parts(domain)
      // The service must never see the parts of a private state open
      if ((state.epoch === undefined) !== isPublic) return null
      // What the page asks first, then from the top down as much as there is room for
      const asked = firstQueries.length > 0 ? await session.askFirst(domain, state, { positionMs, throughMs }, firstQueries) : { parts: [], picture: null, gaps: [] }
      const first = new Map<string, Uint8Array>()
      let bytes = 0
      const take = async (hashes: readonly string[]): Promise<string[]> => {
        const nodes = await parts.read(hashes), below: string[] = []
        nodes.forEach((node, i) => {
          if (node === null) return
          const hash = hashes[i]!, encoded = first.get(hash) ?? encodeCasNode(node.bytes, node.links)
          if (!first.has(hash)) {
            if (first.size === NAMED_PARTS || bytes + encoded.length > FIRST_PARTS_BYTES) return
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
      const programs = cas === undefined ? [] : await programsOf(session, domain, positionMs, cas)
      const { log: _, ...made } = baseOf(session.logId, domain, { stateRoot: state.root, cut }, { log, state, before: session.votesBefore(domain, throughMs) })
      return { base: made, count: log.count, first: [...first.values()], picture: asked.picture, gaps: asked.gaps, programs }
  })
  // Whoever starts from it asks this device for the results that its state names
  if (made !== null) await session.modulePrograms?.options.cas.assertStored()
  return made
}

/** A published checkpoint with its hints as they were fetched. `steps`: the log's steps up to those who signed it, as the authority's comes with. */
export interface CheckpointCandidate { readonly checkpoint: BootCheckpoint; readonly bundle: Uint8Array }

/** Who signed a root that a domain here starts from: their keys stay, since this device offers the root to others. */
function keepSigners(session: LogSessionCheckpointsAccess, { signedBy: { keys } }: RootAnswer): string[] {
  const ids = Object.keys(keys)
  for (const id of ids) session.keys.add(session.keyOf(id)!)
  return ids
}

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
  if (!entersNamed(view.atTime(named.cut.authorityMs).registers) || !entersNamed(view.latest().registers)) throw new Error('CHECKPOINT_PARANOID_LOG')
  const signedBy = keepSigners(session, checkRoot(session.signers(), domain, votes, session.keyOf))
  const { state } = decodeCheckpointBundle(bundle), isPublic = domainLabel(session.domainSpecs.get(domain)!) === 'public'
  if (state === undefined || state.root !== named.stateRoot || !HASH.test(state.hash) || (isPublic ? state.epoch !== undefined : !Number.isSafeInteger(state.epoch))) throw new Error('CHECKPOINT_STATE_INVALID')
  return { domain, named, signedBy, state }
}

/** What a checked checkpoint makes of a domain here. What its state says of itself has to fit the authority: with enough signers it does, unless they lied. */
async function takeChecked(session: LogSessionCheckpointsAccess, { checkpoint }: CheckpointCandidate, { domain, named, signedBy, state }: ReturnType<typeof checkPublished>, since?: Since): Promise<LogBase> {
  const log = await takeState(session, domain, state, checkpoint.bundle?.first ?? [])
  const base = baseOf(session.logId, domain, named, { log, state, before: checkpoint.before, signedBy, ...(since === undefined ? {} : { since }) })
  if (base.positionMs > named.cut.authorityMs || (log.chain !== null && !session.onSequenceLane(domain))) throw new Error('CHECKPOINT_STATE_INVALID')
  if (log.withdrawn < factsNamedIn(session.authorityView!.latest().registers.withdrawn, domain).size) throw new Error('CHECKPOINT_WITHDRAWN')
  // Entries were asked for from the time that came beside the root: with a later one, some would be missed
  if (checkpoint.throughMs > base.throughMs) throw new Error('CHECKPOINT_CUT_INVALID')
  if (log.chain !== null && session.leftBehind(domain, log.chain.head)) throw new Error('CHECKPOINT_LEFT_BEHIND')
  return base
}

const HASH = /^[0-9a-f]{64}$/u

/** What the programs that `domain` runs as of `atMs` are made of: modules, imports and configuration, with all they link, as far as `cas` has it. */
async function programsOf(session: LogSessionCheckpointsAccess, domain: string, atMs: number, cas: ContentAddressedStore): Promise<Uint8Array[]> {
  const bindings = [...session.authorityView!.bindings(atMs).values()].filter(b => b.domain === domain)
  // A step's descriptor alone: who takes its answer needs none of what it names, and who runs it fetches that then
  const alone = new Set(bindings.flatMap(b => bindingDerivations(b) ?? []).map(ref => ref.slice('cas:sha256-'.length)))
  const out: Uint8Array[] = []
  let bytes = 0
  const names = new Set(contentResourceHashes(bindings.flatMap(b => [b.module, b.imports, b.config])))
  for (const hash of names) {
    const encoded = await cas.getRaw(hash, 'public')
    if (encoded === null || bytes + encoded.length > PROGRAMS_BYTES) continue
    if (out.length === NAMED_PARTS) break
    bytes += encoded.length
    out.push(encoded)
    if (!alone.has(hash)) for (const link of decodeCasNode(encoded).links) names.add(link)
  }
  return out
}

/** Keeps the parts that came along with the domain's others, and opens the state: whatever it takes from now on is loaded when it is asked for, and checked against the root. */
async function takeState(session: LogSessionCheckpointsAccess, domain: string, state: StateRef, first: readonly string[]): Promise<LogRows> {
  const nodes = await session.modulePrograms?.options.cas.getRawMany(first.map(hash => ({ hash, partition: 'public' }))) ?? []
  session.states.parts(domain).put(nodes.flatMap((encoded, i) => (encoded === null ? [] : [{ hash: first[i]!, ...decodeCasNode(encoded) }])))
  const { log } = await session.states.open(domain, state)
  if (log === null) throw new Error('CHECKPOINT_STATE_INVALID')
  return log
}

export async function installCheckpoints(...args: Parameters<typeof installCheckpointsNow>): ReturnType<typeof installCheckpointsNow> {
  return perfTimeAsync('checkpoint.install', () => installCheckpointsNow(...args))
}

/**
 * Whether this device knows nothing of the authority yet. Then it takes a step that nothing but a sign-in stands behind (`walkSteps`): the log's own rule let that in, and from
 * this answer it learns that it was so (`takeovers`). One that follows the authority saw for itself whose days were counted, and is told of no such step.
 */
const isNew = (session: LogSessionCheckpointsAccess): boolean => !session.checkpointBases.has(AUTHORITY_DOMAIN) && (session.authorityView?.entries().size ?? 0) === 0

/** The steps of the log that came along lead from its genesis to those who sign now, unless this device knows later ones. */
const takeSteps = (session: LogSessionCheckpointsAccess, genesis: DomainLogGenesis, steps: readonly ShownStep[] = []): void => {
  if (steps.length > 0) session.takeSigners(walkSteps(signersOf(session.logId, AuthorityRegisters.initial(authorityGenesisOf(genesis))), steps, session.keyOf, undefined, isNew(session)))
}

/**
 * The root that enough of the log's signers signed for `checkpoint`, by what came in one answer and nothing else: `steps`, the log's own from its
 * genesis, and the votes. What this device knows of the log goes before both. Throws where they aren't enough.
 */
export async function signedRoot(session: LogSessionCheckpointsAccess, { domain, votes }: BootCheckpoint, steps: readonly ShownStep[] = []): Promise<RootAnswer> {
  const genesis = session.genesis, first = signersOf(session.logId, AuthorityRegisters.initial(authorityGenesisOf(genesis)))
  return checkRoot(laterSigners(session.signers(), walkSteps(first, steps, session.keyOf, undefined, isNew(session))), domain, votes, session.keyOf, session.checkpointBases.get(domain)?.cut.throughMs)
}

/** Start the authority from the root that enough of the log's signers signed. The registers are whole beside it, and come to that root or are not taken. */
async function installAuthority(session: LogSessionCheckpointsAccess, genesis: DomainLogGenesis, { checkpoint: { steps, votes, throughMs, before }, bundle }: CheckpointCandidate): Promise<void> {
  const named = rootNamed(votes), { authority, state } = decodeCheckpointBundle(bundle)
  if (named === null) throw new Error('CHECKPOINT_VOTES_INVALID')
  if (authority === undefined || state !== undefined || !Number.isSafeInteger(authority.entryCount) || authority.entryCount < 0) throw new Error('CHECKPOINT_STATE_INVALID')
  // What judges the entries after it, before anything of it is looked at: from here on nothing comes in between
  await session.readyFor([], authority.registers)
  if (throughMs > named.cut.throughMs || named.cut.authorityMs !== named.cut.throughMs) throw new Error('CHECKPOINT_CUT_INVALID')
  takeSteps(session, genesis, steps)
  const signedBy = keepSigners(session, checkRoot(session.signers(), AUTHORITY_DOMAIN, votes, session.keyOf))
  const registers = AuthorityRegisters.fromRecord(authority.registers)
  if (session.authorityRoots.rootOf(registers) !== named.stateRoot) throw new Error('CHECKPOINT_STATE_INVALID')
  if (!entersNamed(registers)) throw new Error('CHECKPOINT_PARANOID_LOG')
  // A device that follows the authority goes on from what it holds: a later checkpoint would tell it nothing, and take what answers for the time before it
  if (session.checkpointBases.has(AUTHORITY_DOMAIN) || [...(session.authorityView?.entries().values() ?? [])].some(entry => entry.head.at! <= named.cut.throughMs)) throw new Error('CHECKPOINT_DOMAIN_NOT_EMPTY')
  const base = baseOf(session.logId, AUTHORITY_DOMAIN, named, { log: NO_LOG_ROWS, before, authority, signedBy })
  const { inlineBodies, programBindings, entryCount } = authority
  session.startAuthority({
    throughMs: base.throughMs, entryCount, registers,
    ...(inlineBodies !== undefined ? { inlineBodies } : {}), ...(programBindings !== undefined ? { programBindings } : {}),
  })
  session.checkpointBases.set(AUTHORITY_DOMAIN, base)
  session.store?.putCheckpointBase(AUTHORITY_DOMAIN, checkpointBaseRecord(base))
  session.startVotes(AUTHORITY_DOMAIN, base.throughMs)
  session.decide(AUTHORITY_DOMAIN)
}

async function installCheckpointsNow(session: LogSessionCheckpointsAccess,
  candidates: readonly CheckpointCandidate[],
  options?: {
    /**
     * Domains to start again from the checkpoint though they hold history: ones the service's kept history moved past
     * (`prunedBehind`) or whose state's content is gone (`lacksContent`), whose history here goes, and ones that lack much under it (`signedAhead`), whose history stays in the store.
     */
    readonly rebase?: ReadonlySet<string>
    /** Brings what came after the state, before anything of it is shown: whoever looks goes over from one state to the next in one step. */
    readonly bring?: (domain: string) => Promise<void>
  },
): Promise<{ readonly installed: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }> {
  const rebase = options?.rebase ?? new Set<string>()
  const refused: { domain: string; reason: string }[] = [], installed: string[] = []
  // Everything checked here is on this device: a replica with no service (peers only) installs a checkpoint
  // a peer handed it alike. The log's genesis is loaded and checked against its id before anything is installed
  const genesis = session.genesis
  for (const candidate of candidates) {
    const domain = candidate.checkpoint?.domain ?? '?'
    try {
      if (domain === AUTHORITY_DOMAIN) {
        await installAuthority(session, genesis, candidate)
        installed.push(domain)
        continue
      }
      const checked = await checkCovered(session, candidate), { throughMs } = checked.named.cut
      if (rebase.has(domain)) {
        if (throughMs <= (session.checkpointBases.get(domain)?.cut.throughMs ?? -1)) throw new Error('CHECKPOINT_NOT_AHEAD')
      } else if (session.checkpointBases.has(domain)) throw new Error('CHECKPOINT_DOMAIN_NOT_EMPTY')
      const base = await takeChecked(session, candidate, checked, session.baseSince(domain)), decided = ({ head }: LogEntry): boolean => head.at! <= base.throughMs
      const gone = session.prunedBehind.has(domain) || session.lacksContent(domain)
      if (rebase.has(domain)) {
        // The facts behind its cut go: never one of this device's whose fate it does not know yet. One may have been written while the content came
        if (session.hasOwnUndecided(domain, base.throughMs)) throw new Error('CHECKPOINT_OWN_WRITES_UNDECIDED')
        session.keepRefusals(domain, base.throughMs)
        if (!gone) session.setAside(domain, base.throughMs)
        for (const entry of session.entries.of(domain)) if (decided(entry)) session.entries.drop(domain, entry.id)
        session.prunedBehind.delete(domain)
        // The published base it leaves stays a starting point for reads of the past, at its own cut. What this device kept over it goes
        session.leaveOwnBase(domain)
        const previous = session.checkpointBases.get(domain)
        if (previous !== undefined) session.keepPastCheckpoint(previous)
      } else if (session.entries.of(domain).some(decided)) {
        // A fact past the cut folds on the base as one pulled after it would (a device writes
        // while it reads the checkpoint); one at or before it is history the base would hide
        throw new Error('CHECKPOINT_DOMAIN_NOT_EMPTY')
      }
      session.settledEngines.delete(domain)
      // A fold that went on from the base it leaves goes no further (one holding no fact past it
      // would otherwise pass for the new base's). Only an install that changes the base gets
      // here: an empty domain takes its first base, and a rebase a later cut; the same checkpoint
      // again is refused above, and a reopen restores its base and kept fold without installing
      session.forgetFolds(domain)
      session.checkpointBases.set(domain, base)
      session.store?.putCheckpointBase(domain, checkpointBaseRecord(base))
      // Where the service still has what is missing, this device keeps what it holds from before
      if (gone) session.store?.forgetThrough(domain, loadAfter(base))
      session.startVotes(domain, base.throughMs)
      session.startLane(domain, base)
      await options?.bring?.(domain)
      await session.rebuildDomainEngine(domain)
      installed.push(domain)
    } catch (err) { refused.push({ domain, reason: err instanceof Error ? err.message : String(err) }) }
  }
  return { installed, refused }
}

/** `checkPublished` by the authority at the root's cut, which may lie before the authority's own checkpoint. */
async function checkCovered(session: LogSessionCheckpointsAccess, candidate: CheckpointCandidate): Promise<ReturnType<typeof checkPublished>> {
  await session.coverAuthority(rootNamed(candidate.checkpoint.votes)?.cut.authorityMs ?? Number.POSITIVE_INFINITY)
  try { return checkPublished(session, candidate) } catch (err) {
    if (!(err instanceof Error) || err.message !== 'CHECKPOINT_AUTHORITY_AHEAD') throw err
    // How far the authority is final may be on its way
    await session.authorityPulled()
    return checkPublished(session, candidate)
  }
}

/**
 * Keep published checkpoints as starting points for reads of the past (`LogSession.snapshotAt`),
 * checked as `installCheckpoints` checks them, whatever history the domain holds. A domain keeps
 * the newest `PAST_CHECKPOINTS` of them.
 */
export async function addPastCheckpoints(session: LogSessionCheckpointsAccess, candidates: readonly CheckpointCandidate[]): Promise<{ readonly kept: readonly string[]; readonly refused: readonly { readonly domain: string; readonly reason: string }[] }> {
  const kept: string[] = [], refused: { domain: string; reason: string }[] = []
  for (const candidate of candidates) {
    const domain = candidate.checkpoint?.domain ?? '?'
    try {
      session.keepPastCheckpoint(await takeChecked(session, candidate, await checkCovered(session, candidate)))
      kept.push(domain)
    } catch (err) { refused.push({ domain, reason: err instanceof Error ? err.message : String(err) }) }
  }
  return { kept, refused }
}
