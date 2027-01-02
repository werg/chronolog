import { stateRootOf } from './domain-tree.js'
import { SessionError, unknownTopic } from './operation-error.js'
import { exactNames, needsBindingSync, NOT_SAID, syncBinding } from './binding-sync.js'
import { domainLabel, settingsOptionsOf } from './domain-records.js'
import type { FoldScratch, ForkBase } from './log-session-types.js'
import { compareAuthored } from './log-entries.js'
import { isCircle } from '@chronolog/protocol/primitives'
import { assertKnownOptions, bytesToHex, optionKeys, ROOT_TOPIC, setOwn, sha256Sync, type PrincipalId } from '@chronolog/canonical'
import {
  reconstructCleanForkDb,
  type CleanForkReconstructionResult,
} from '@chronolog/derivations/clean-fork'
import {
  encodeKernelCbor,
  FoldInterruptedError,
  TopicPageMiss,
  type FoldRow,
  type LogRules,
  type CommandOutcomeRecord,
  type DomainFoldEngine,
  type DomainFoldState,
  type DomainProgram,
  type DomainRows,
  type EntryStatement,
  type LogEntry,
} from '@chronolog/kernel'
import { decodeCasNode, type ContentAddressedStore } from '@chronolog/records'
import { opensWrites } from './authority-asked.js'
import type { AuthorityAssertion } from './authority-statements.js'
import type { BindRegister } from './authority-registers.js'
import { bindingProgramHash } from './named-bytes.js'
import { BATCH_INTERPRETER_REF, DEFAULT_INTERPRETER } from './program-registry.js'
import type { LogAuthorityView } from './log-authority-view.js'
import { bindingDerivations, declaredContent, isDeterministicSandboxCode, ModulePrograms, type LogProgram } from './log-programs.js'
import { forkBaseTailDigest, type LogBranchExportCasOptions, type LogBranchExportedCasNode, type SessionBranchEngine } from './log-branch.js'
import type { DerivationModule } from './log-session-derivations.js'
import { domainCut } from './log-session-states.js'
import type { DerivationAnswer, MissingContent } from '@chronolog/materializer/derivation-table'
import type { ProgramBuilds } from '@chronolog/materializer'
import type {
  DomainRecord,
  DomainLogGenesis,
  LogSettings,
  CandidateState,
  CommandSimulation,
  CandidateOptions,
  CandidateSimulationOptions,
  DomainCandidate,
  StateSnapshot,
  LogSessionOptions,
  ForkGroupKey,
  SessionForkOptions,
  SessionForkResult,
  SettledCommandRecord,
} from './log-session-types.js'
import { type GroupEpochSpec, groupEpoch } from './log-session-genesis.js'
import { createPseudonym, generateEpochKey } from './log-session-identity.js'
import { createLog } from './log-session-authority-commands.js'
import { haveKeys, openOwn, refusePrivate } from './log-session-authoring.js'
import type { LogSessionDerivationsAccess } from './log-session-derivations.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { SessionTables } from './log-session-tables.js'
import type { LogSession } from './log-session.js'
import type { DomainWithDrafts, DraftSays } from './log-drafts.js'
import type { BlobAsked } from './process-prefetch.js'

export interface LogSessionBranchesAccess {
  readonly domainSpecs: Map<string, DomainRecord>
  syncBindings(engine: DomainFoldEngine, domain: string, cutTimeMs: number): Promise<void>
  flushDeferredFolds(domain?: string): Promise<void>
  readonly engines: Map<string, DomainFoldEngine>
  readonly domainOf: LogSession['domainOf']
  readonly hasTopic: LogSession['hasTopic']
  readonly modulePrograms: ModulePrograms | null
  programFor(b: BindRegister): Promise<LogProgram>
  /** Has a copy go on as if `a` stood at the end of the log. Why it can't, or null. */
  carryOut(engine: DomainFoldEngine, a: AuthorityAssertion): Promise<string | null>
  readonly keyOf: LogSession['keyOf']
  readonly wantKeys: LogSession['wantKeys']
  queryEngine(engine: DomainFoldEngine, topic: string, input: unknown, programs?: ModulePrograms | null): Promise<unknown>
  readonly captureSnapshot: LogSession['captureSnapshot']
  readonly queryAtSnapshot: LogSession['queryAtSnapshot']
  readonly needAtSnapshot: LogSession['needAtSnapshot']
  commitmentParts(engines: ReadonlyMap<string, DomainFoldEngine>): Pick<StateSnapshot, 'authorityRoot' | 'bindingsRoot' | 'stateRoot'>
  readonly now: () => number
  readonly getGroupKey: LogSession['getGroupKey']
  readonly identity: LogSession['identity']
  mayWriteIn(domain?: string): boolean
  readonly authorityView: LogAuthorityView | null
  readonly privateContentBridge: SessionTables['privateContentBridge']
  readonly logId: LogSession['logId']
  readonly claimed: LogSessionDerivationsAccess['claimed']
  /** What a write of a private domain declares that stays on this device and runs with `cas` (`OwnContent.tried`). */
  triedContent(cas: ContentAddressedStore, domain: string, hashes: readonly string[]): Promise<readonly string[]>
  guestCredentialNotes(spec: DomainRecord): readonly EntryStatement[]
  /** Writes this device prepares that an abort may stop, by id. */
  readonly abortable: Map<string, AbortSignal>
  fold(engine: DomainFoldEngine, rows: readonly FoldRow[], tried?: Set<string>, scratch?: FoldScratch): Promise<readonly CommandOutcomeRecord[]>
  foldRows(engine: DomainFoldEngine, domain: string, rows: readonly { readonly id: string; readonly entry: LogEntry; readonly t: number }[]): Promise<readonly CommandOutcomeRecord[]>
  trialOf(domain: string, entry: LogEntry): FoldRow
  ensureDerivations(): Promise<void>
  readonly deriveOptions: NonNullable<LogSessionOptions['modules']>['derive']
  readonly derivations: DerivationModule | null
  fetchContentInto(cas: ContentAddressedStore, hashes: readonly string[], progress?: {
    readonly onBytes?: (bytes: number) => void
    readonly signal?: AbortSignal
    readonly links?: false
    readonly closure?: false | 'adaptive'
    readonly isPublic?: boolean
  }): Promise<number>
  /** What a run in `domain` lacks, while it waits. */
  fetchForRun(cas: ContentAddressedStore, domain: string, missing: MissingContent, signal?: AbortSignal): Promise<void>
  blobOf(host: LogServiceApi, ...asked: BlobAsked): Promise<Response | null>
  /** The latest derivation answer the session learned for a descriptor (`cas:sha256-…`). */
  latestAnswer(fn: string): DerivationAnswer | undefined
  /** The program builds a run for `topic` of `domain` takes instead of compiling (`LogSession.programBuilds`). */
  buildsFor(domain: string, names: readonly string[]): ProgramBuilds
  readonly programs: Map<string, DomainProgram>
  readonly initialBindings: Array<{ domain: string; topic: string; programHash: string; initialState: unknown }>
  baseEngine(domain: string): Promise<DomainFoldEngine>
  readonly checkpointBaseOf: LogSession['checkpointBaseOf']
  readonly startsAfter: LogSession['startsAfter']
  holdEarlier(domain: string): Promise<void>
  /** The domain's final cut (null: nothing final). */
  finalThroughMs(domain: string): number | null
  readonly settledHistory: Map<string, SettledCommandRecord[]>
  /** The entries the live fold holds beyond the final prefix, in authored order. */
  provisionalFacts(domain: string): readonly LogEntry[]
  /** Every entry of the domain this device holds and can read, by id. */
  entriesOf(domain: string): ReadonlyMap<string, LogEntry>
  /** Loads what the folds of these need (`SessionLaws.readyFor_`). */
  readyFor(entries: readonly LogEntry[]): Promise<void>
  readonly groupKeys: Map<string, Map<string, Uint8Array>>
  readonly host: LogSession['host']
  noteHostHolds(hashes: readonly string[]): void
  familyRootIfCopy(): Promise<{ readonly familyRootLogId?: string }>
  readonly genesis: DomainLogGenesis
}

/**
 * A write as `authorCommand` would make it, for one fold here and nobody else. Its request and its seed come from what it
 * says and what it is written on: the same write simulated and then applied is the same entry, and finds the same runs.
 */
async function isolatedEntry(session: LogSessionBranchesAccess, spec: DomainRecord, engine: DomainFoldEngine, parts: Parameters<SessionBranchEngine['apply']>[0], options: CandidateSimulationOptions) {
  const at = options.authorTimeMs ?? session.now(), by = options.by?.id ?? session.identity.id
  const draft = {
    at, commands: parts.map(p => ({ topic: p.topic, command: p.command, input: p.input })), notes: options.by?.notes ?? session.guestCredentialNotes(spec),
    expects: options.expects ?? [], content: [...options.content ?? []].sort(), family: options.family ?? null, shown: options.shown?.rows ?? [],
    // What it would do once its author agreed
    approved: true,
  }
  const key: Uint8Array = sha256Sync(encodeKernelCbor([spec.domain, draft, options.request ?? null, parts.map(p => engine.getTopicLastOp(p.topic))]))
  const said = { ...draft, request: options.request ?? { id: bytesToHex(key) } }, { entry } = openOwn(session, spec.domain, said, key, by)
  // Whose signatures its commands carry, as `stageAuthored` names them and has their keys: a batch program refuses an entry that leaves one out
  const signers = engine.signersOf(entry).filter(id => bytesToHex(id) !== by)
  if (signers.length === 0) return { entry, key: bytesToHex(key) }
  await haveKeys(session, signers)
  return { entry: openOwn(session, spec.domain, { ...said, signers }, key, by).entry, key: bytesToHex(key) }
}

/** Candidates and local branches both fold one isolated entry. Only
 * the caller chooses its family, authority and destination head. */
async function foldIsolated(
  session: LogSessionBranchesAccess,
  spec: DomainRecord,
  engine: DomainFoldEngine,
  parts: Parameters<SessionBranchEngine['apply']>[0],
  options: CandidateSimulationOptions,
  /** `rules`: what else holds where it is tried. */
  policy: { readonly rules?: (rules: LogRules) => LogRules; readonly scratch?: FoldScratch } = {},
) {
  const { signal } = options, { scratch } = policy
  signal?.throwIfAborted()
  const isPublic = domainLabel(spec) === 'public', cas = scratch?.cas ?? session.modulePrograms?.options.cas
  if (!isPublic && cas !== undefined && options.content !== undefined && options.content.length > 0) options = { ...options, content: await session.triedContent(cas, spec.domain, options.content) }
  const { entry, key } = await isolatedEntry(session, spec, engine, parts, options), factId = entry.id
  if (isPublic && scratch === undefined) await refusePrivate(session.claimed, declaredContent(entry, 'public'))
  await session.readyFor([entry])
  if (signal) session.abortable.set(factId, signal)
  try {
    const row = session.trialOf(spec.domain, entry), outcomes = await session.fold(engine, [{ ...row, rules: policy.rules?.(row.rules) ?? row.rules, applies: true }], undefined, scratch)
    signal?.throwIfAborted()
    // Each with what its command answered (`CommandOutcomeRecord.result`) and sent to other topics
    return { factId, outcomes: outcomes.map(o => ({ ...engine.getOutcome(o.factId, o.index) ?? o, ...(o.applies === undefined ? {} : { applies: o.applies }) })), key }
  } catch (error) {
    signal?.throwIfAborted()
    throw error
  } finally {
    if (signal && session.abortable.get(factId) === signal) session.abortable.delete(factId)
  }
}

/**
 * An isolated candidate of a domain: a copy of this device's local cut (settled facts, then
 * pending ones) that writes fold onto apart from the live state. Each `simulate` makes an entry of its parts
 * as `authorCommand` would and folds it onto a fresh copy of the candidate's base, through the
 * same engine and programs as the log; nothing is stored, sent or shown to the live engine. The
 * base stays as it was when the candidate opened, whatever the log does meanwhile.
 */
export async function openCandidate(session: LogSessionBranchesAccess, domain: string, options: CandidateOptions & { readonly trial?: boolean } = {}): Promise<DomainCandidate> {
  const spec = session.domainSpecs.get(domain)
  if (!spec) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
  // The candidate starts from the live engine with the log's current bindings
  const live = session.engines.get(domain)!
  const base = options.trial === true ? live.trial() : live.ahead.clone()
  await session.syncBindings(base, domain, Number.MAX_SAFE_INTEGER)
  // Topics the caller runs under another program in this candidate only (their state as it is)
  const overrides = Object.entries(options.programs ?? {})
  for (const [topic, p] of overrides) {
    if (session.domainOf(topic) !== domain || !session.hasTopic(topic)) throw unknownTopic(topic)
    if (session.modulePrograms === null) throw new Error('SESSION_NO_MODULE_PROGRAMS')
    // Under the interpreter that the topic has, or that it would get now
    const registers = session.authorityView?.latest().registers, bound = registers?.bindingOf(topic)
    const { interpreter, interpreterRef } = bound === undefined || bound.interpreterRef === BATCH_INTERPRETER_REF
      ? { interpreter: DEFAULT_INTERPRETER, interpreterRef: registers?.registry.get(DEFAULT_INTERPRETER)?.at(-1)?.ref ?? session.genesis.interpreter } : bound
    const binding: BindRegister = {
      topics: [topic], domain, module: p.module, exportName: p.exportName, imports: p.imports, builtins: p.builtins, initialState: null,
      ...(p.config !== undefined ? { config: p.config } : {}),
      interpreter, interpreterRef, programHash: bindingProgramHash({ ...p, interpreterRef }), revision: 0, boundMs: [0], sinceMs: 0, ...(bound === undefined ? NOT_SAID : { owner: bound.owner, made: bound.made }),
    }
    const program = await session.programFor(binding)
    if (!base.hasProgram(program.hash)) base.registerProgram(program)
    base.rebind(topic, program.hash)
  }
  for (const act of options.after ?? []) {
    const refused = await session.carryOut(base, act)
    if (refused !== null) throw new SessionError('CANDIDATE_BIND_REFUSED', `CANDIDATE_BIND_REFUSED: ${refused}`)
  }
  const view = (engine: DomainFoldEngine): CandidateState => ({
    topicState: topic => engine.getTopicState(topic),
    topicLastOp: topic => engine.getTopicLastOp(topic),
    query: (topic, input) => session.queryEngine(engine, topic, input),
  })
  return {
    domain,
    ...view(base),
    simulate: async (parts, options = {}) => {
      if (parts.length === 0) throw new Error('SIMULATE_EMPTY')
      const guest = domainLabel(spec) === 'public' && !session.mayWriteIn(spec.domain) &&
        session.authorityView !== null && opensWrites(session.authorityView.latest().registers)
      const engine = base.clone()
      const { factId, outcomes } = await foldIsolated(session, spec, engine, parts, guest ? { ...options, family: null } : options)
      return { ...view(engine), factId, outcomes, onlyRead: outcomes.length === parts.length && outcomes.every(o => o.status === 'accepted' && !o.applies?.length) && !changes(base.rows(), engine.rows()) }
    },
  }
}

/** Whether a command did more than answer: what it answered and that somebody asked is no change (`keep` and `result` of a program). */
function changes(before: DomainRows, after: DomainRows): boolean {
  return [after.states.changedSince(before.states), after.programs.changedSince(before.programs), after.own.changedSince(before.own), after.deadlines.changedSince(before.deadlines),
    after.out.changedSince(before.out)].some(names => names.next().done !== true)
}

export interface SessionOpenBranchOptions {
  /** Scratch writes go to a disposable CAS overlay with guest-elevated local writes. */
  readonly scratchpad?: boolean
  /** Durable key prefix for a persistent CAS overlay (`PersistentOverlayBytesStore`) on this branch. */
  readonly casPrefix?: string
  /** Admit local writes as guest on any bound topic without granting `ctx.can` capabilities. */
  readonly guestElevate?: boolean
  /** Isolate writes in an in-memory CAS overlay even when `scratchpad` is false. */
  readonly isolateCas?: boolean
  /** The engine the branch starts from (default: the domain's live engine), e.g. a past moment's. */
  readonly base?: DomainFoldEngine
}
const OPEN_BRANCH_OPTIONS = optionKeys<SessionOpenBranchOptions>()(['scratchpad', 'casPrefix', 'guestElevate', 'isolateCas', 'base'])
const FORK_OPTIONS = optionKeys<SessionForkOptions>()(['lifetime', 'forkMode', 'at', 'topic', 'cleanForkSql'])
const CLEAN_FORK_SQL_OPTIONS = optionKeys<NonNullable<SessionForkOptions['cleanForkSql']>>()(['driver', 'cas', 'sourceDbRoot', 'permittedTables', 'permittedContentRefs'])

/**
 * The builds a branch's runs take: the session's, by its rules. One a branch's run made stays in
 * the branch, beside the overlay that holds it, and is never claimed.
 */
function branchBuilds(session: ProgramBuilds): ProgramBuilds {
  const own = new Map<string, string>()
  return {
    find: (key, pinned) => own.get(key) ?? session.find(key, pinned),
    built: (key, programRef) => { own.set(key, programRef.slice('cas:sha256-'.length)) },
    own: key => own.get(key) ?? session.own?.(key),
    keep: (key, programRef) => { own.set(key, programRef.slice('cas:sha256-'.length)) },
    claims: key => session.claims(key),
  }
}

/**
 * Open a stateful local in-memory branch over `domain`'s real `DomainFoldEngine`.
 * Runs real bindings, derivations (`chronolog:derive`), and `applyFrom` without mutating or
 * publishing to the parent log, and can reset/rebase onto the parent log's latest state.
 */
export async function openBranch(session: LogSessionBranchesAccess, domain: string, options: SessionOpenBranchOptions = {}): Promise<SessionBranchEngine> {
  assertKnownOptions(options, OPEN_BRANCH_OPTIONS, 'LogSession.openBranch')
  const spec = session.domainSpecs.get(domain)
  if (!spec) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
  let overlayPrograms: ModulePrograms | null = null
  // A closed durable branch can still be destroyed without retaining its fold or cache.
  let savedOverlay: ContentAddressedStore['overlayStore'] = null
  const abort = new AbortController()
  const usePersistentOverlay = typeof options.casPrefix === 'string' && options.casPrefix.length > 0
  const useOverlay = options.scratchpad === true || usePersistentOverlay || (options.isolateCas === true && session.modulePrograms !== undefined)
  const guestElevate = options.scratchpad === true || options.guestElevate === true
  if (useOverlay) {
    const parent = session.modulePrograms?.options
    if (parent === undefined) {
      if (options.scratchpad === true || usePersistentOverlay) throw new Error('SESSION_NO_MODULE_PROGRAMS')
    } else {
      if (domainLabel(spec) !== 'public' && session.getGroupKey(domainLabel(spec)) === null) throw new SessionError('BRANCH_DOMAIN_LOCKED')
      await session.ensureDerivations()
      const cas = parent.cas.createOverlay({
        readThrough: true, compressWrites: usePersistentOverlay,
        ...(usePersistentOverlay && { persistPrefix: options.casPrefix }),
      })
      if (usePersistentOverlay) savedOverlay = cas.overlayStore
      const derive = session.deriveOptions
      overlayPrograms = new ModulePrograms({
        ...parent, cas,
        deriveHost: binding => {
          const descriptors = bindingDerivations(binding)
          if (descriptors === null) return undefined
          const label = domainLabel(spec)
          const isPrivate = label !== 'public'
          return new session.derivations!.DerivationTable({
            cas, partition: isPrivate ? 'private' : 'public', memoScope: label,
            ...(isPrivate ? {
              privateContent: {
                get: ref => session.privateContentBridge ? session.privateContentBridge.get(ref) : Promise.reject(new FoldInterruptedError({ reason: 'host-fault', detail: 'PRIVATE_CONTENT_UNAVAILABLE' })),
              },
            } : {}),
            sandbox: parent.sandbox, logId: session.logId, allowed: new Set(descriptors), policy: { mode: 'execute' },
            ...(derive?.processProofs === undefined ? {} : { processProofs: derive.processProofs }),
            // A batch with a signal stops its one-shot runs at the abort, at once on a run lane.
            ...(derive?.runLane === undefined ? {} : { runLane: derive.runLane }),
            abortFor: factId => factId === undefined ? undefined : session.abortable.get(factId),
            isDeterministicCode: isDeterministicSandboxCode,
            // Into the branch overlay, as its faults are: a run's program, package roots and (on public
            // domains) the drive files the session's latest answer read, before its first attempt.
            fetchMissing: missing => session.fetchForRun(cas, binding.domain, missing, abort.signal),
            prefetchRun: (hashes, request) => session.fetchContentInto(cas, hashes, {
              signal: abort.signal, isPublic: !isPrivate,
              ...(request?.links === false ? { links: false as const } : {}),
              ...(request?.closure !== undefined ? { closure: request.closure } : {}),
            }),
            ...(session.host?.fetchBlob !== undefined ? {
              fetchBlob: (rootHash: string, opts?: { readonly mediaType?: 'wasm' | 'octet-stream' | 'pack'; readonly encoding?: 'gzip'; readonly signal?: AbortSignal }) =>
                session.blobOf(session.host!, rootHash, { ...opts, signal: opts?.signal ?? abort.signal }),
            } : {}),
            onHostHolds: hashes => session.noteHostHolds(hashes),
            earlierAnswer: fn => session.latestAnswer(fn),
            builds: branchBuilds(session.buildsFor(binding.domain, binding.topics)),
          })
        },
      })
    }
  }
  const fetchOverlay = async (hashes: readonly string[]): Promise<number> => {
    abort.signal.throwIfAborted()
    return session.fetchContentInto(overlayPrograms!.options.cas, hashes, { signal: abort.signal, isPublic: domainLabel(spec) === 'public' })
  }
  const cloneParent = async (): Promise<DomainFoldEngine> => {
    abort.signal.throwIfAborted()
    if (options.base === undefined) await session.flushDeferredFolds(domain)
    // A branch from a past moment resets to that moment, never to the log as it is now
    const clone = (options.base ?? session.engines.get(domain)!.ahead).clone()
    if (overlayPrograms === null) {
      await session.syncBindings(clone, domain, Number.MAX_SAFE_INTEGER)
      return clone
    }
    const bindingsAtCut: ReadonlyMap<string, BindRegister> = session.authorityView?.bindings(Number.MAX_SAFE_INTEGER) ?? new Map()
    for (const binding of bindingsAtCut.values()) {
      if (binding.domain !== domain) continue
      clone.registerProgram(await overlayPrograms.prepare(binding))
      if (needsBindingSync(clone, binding)) await syncBinding(clone, binding, overlayPrograms, exactNames(bindingsAtCut.values()))
    }
    for (const hash of clone.topicPrograms().values()) {
      const binding = session.modulePrograms?.get(hash, domain)?.binding
      if (overlayPrograms.get(hash, domain) !== undefined) continue
      if (binding === undefined) {
        if (options.scratchpad === true) throw new SessionError('BRANCH_SCRATCHPAD_UNSUPPORTED_PROGRAM')
        continue
      }
      clone.registerProgram(await overlayPrograms.prepare(binding))
    }
    return clone
  }
  let current: DomainFoldEngine | null = await cloneParent()
  const active = (): DomainFoldEngine => {
    if (current === null) throw new SessionError('BRANCH_CLOSED')
    return current
  }
  // Retain the latest accepted one-shot simulation's folded engine so an immediately following
  // identical `apply` against the same unmodified head commits it in O(1) without re-cloning or
  // re-running reducers.
  let lastSimulation: {
    readonly base: DomainFoldEngine
    readonly key: string
    readonly factId: string
    readonly outcomes: readonly CommandOutcomeRecord[]
    readonly next: DomainFoldEngine
  } | null = null
  const foldOn = async (
    engine: DomainFoldEngine,
    parts: Parameters<SessionBranchEngine['apply']>[0],
    options: Parameters<SessionBranchEngine['apply']>[1],
  ) => {
    if (!parts.length) throw new SessionError('BRANCH_EMPTY')
    // Local writes are admitted as guests', which gives no word: what a program asks for and what a
    // command needs still hold. Include
    // instance-template children (e.g. proc-tree/<pid>) so
    // private persisted branches can spawn processes on read-only logs.
    const elevated = (rules: LogRules): LogRules => ({
      ...rules,
      admit: (entry, topic) => {
        const standing = rules.admit(entry, topic)
        if (standing?.guest !== undefined || standing?.joins !== undefined || (engine.getBinding(topic) === undefined && engine.instanceTemplate(topic) === undefined)) return standing
        const who = rules.standsAs(entry)
        return { ...standing, ...who, guest: { account: who.account ?? null } }
      },
    })
    // Branch commands are always for this log alone. A caller cannot name a
    // family or a request of the parent through a branch submission.
    const { authorTimeMs, expects, content, signal } = options ?? {}
    return foldIsolated(session, spec, engine, parts, {
      ...(authorTimeMs !== undefined && { authorTimeMs }),
      ...(expects !== undefined && { expects }),
      ...(content !== undefined && { content }),
      ...(signal !== undefined && { signal }),
    }, {
      ...(guestElevate && { rules: elevated }),
      ...(overlayPrograms && { scratch: { cas: overlayPrograms.options.cas, signal: abort.signal } }),
    })
  }
  /** Whether something of it is to stay: a write that may only read leaves nothing if it did. */
  const keeps = (before: DomainFoldEngine, after: DomainFoldEngine, outcomes: readonly CommandOutcomeRecord[], options: Parameters<SessionBranchEngine['apply']>[1]) =>
    options?.mayOnlyRead !== true || outcomes.some(o => o.applies?.length) || changes(before.rows(), after.rows())
  const advance = (
    head: () => DomainFoldEngine,
    commit: ((next: DomainFoldEngine) => void) | null,
    use: 'apply' | 'simulate',
    cachePreview = false,
  ): SessionBranchEngine['apply'] => async (parts, options) => {
    abort.signal.throwIfAborted()
    options?.signal?.throwIfAborted()
    if (use === 'apply' && cachePreview && lastSimulation !== null && lastSimulation.base === head() && options?.authorTimeMs !== undefined && parts.length > 0) {
      const { key } = await isolatedEntry(session, spec, head(), parts, {
        authorTimeMs: options.authorTimeMs,
        ...(options.expects !== undefined && { expects: options.expects }),
        ...(options.content !== undefined && { content: options.content }),
      })
      // Another apply may have used it up, or moved the head, meanwhile
      if (lastSimulation?.key === key && lastSimulation.base === head()) {
        const hit = lastSimulation, topicStates = await namedStates(hit.next, options.states)
        lastSimulation = null
        const stored = keeps(hit.base, hit.next, hit.outcomes, options)
        if (stored) commit?.(hit.next)
        return { factId: hit.factId, accepted: true, stored, outcomes: hit.outcomes, topicStates }
      }
    }
    if (use === 'apply') lastSimulation = null
    const baseEngine = head(), next = baseEngine.clone()
    const { factId, outcomes, key } = await foldOn(next, parts, options)
    abort.signal.throwIfAborted()
    const accepted = outcomes.length > 0 && outcomes.every(o => o.status === 'accepted')
    // A one-shot simulation reports the attempted state. A persistent
    // cursor reports its last accepted state on rejection.
    const topicStates = await namedStates(accepted || commit === null ? next : baseEngine, options?.states)
    const stored = accepted && commit !== null && keeps(baseEngine, next, outcomes, options)
    if (accepted) {
      if (stored) commit(next)
      if (use === 'simulate' && cachePreview && head() === baseEngine) {
        lastSimulation = { base: baseEngine, key, factId, outcomes, next }
      }
    }
    return { factId, accepted, stored, outcomes, topicStates }
  }
  /** A read that may need content of the log which neither it nor the branch has here: that goes into the overlay. */
  const reading = async <T>(read: () => Promise<T>): Promise<T> => {
    const programs = overlayPrograms, tried = new Set<string>()
    for (;;) {
      abort.signal.throwIfAborted()
      try {
        const value = await read()
        abort.signal.throwIfAborted()
        return value
      } catch (err) {
        if (programs === null || !(err instanceof Error) || !('code' in err) || err.code !== 'MISSING_DEPENDENCY' ||
            !('hash' in err) || typeof err.hash !== 'string' || tried.has(err.hash)) throw err
        tried.add(err.hash)
        if (await fetchOverlay([err.hash]) === 0) throw err
      }
    }
  }
  const casHere = () => (overlayPrograms ?? session.modulePrograms)?.options.cas
  return {
    domain,
    get cas() { return casHere() },
    topicState: topic => active().getTopicState(topic),
    query: (topic, input) => {
      const engine = active(), programs = overlayPrograms
      return reading(() => session.queryEngine(engine, topic, input, programs ?? undefined))
    },
    view: () => {
      // A write puts another engine in its place, so this one stays as it is
      const engine = active(), programs = overlayPrograms ?? session.modulePrograms, cas = casHere()
      if (cas === undefined) throw new Error('SESSION_NO_MODULE_PROGRAMS')
      const cut = domainCut(session.claimed.states, engine, hash => programs?.get(hash, domain)), now = session.captureSnapshot()
      const snapshot: StateSnapshot = { ...now, ...session.commitmentParts(new Map([[domain, engine]])), domains: new Map([[domain, cut]]) }
      const beside: StateSnapshot = { ...snapshot, domains: new Map([...now.domains, [domain, cut]]) }
      return { snapshot, cas, query: (topic, input) => reading(() => session.queryAtSnapshot(beside, topic, input)), needOf: (topic, command) => reading(() => session.needAtSnapshot(beside, topic, command)) }
    },
    openPreview: () => {
      let head = active()
      return advance(() => head, next => { head = next }, 'simulate')
    },
    apply: advance(active, next => { current = next }, 'apply', true),
    simulate: advance(active, null, 'simulate', true),
    resetToParent: async () => {
      const parent = await cloneParent()
      abort.signal.throwIfAborted()
      lastSimulation = null
      current = parent
    },
    exportState: () => active().exportState(),
    importState: (state: DomainFoldState): boolean => {
      const engine = active()
      // Only restore directly if every topic's bound program hash is already registered in this engine.
      for (const [, programHash] of state.topics) {
        if (programHash !== null && !engine.hasProgram(programHash)) return false
      }
      lastSimulation = null
      engine.importState(state)
      return true
    },
    promoteCasToParent: async (): Promise<number> => {
      active()
      const parentCas = session.modulePrograms?.options.cas
      const branchOverlay = overlayPrograms?.options.cas.overlayStore
      if (parentCas === undefined || branchOverlay == null) return 0
      await overlayPrograms!.options.cas.assertStored()
      return parentCas.promoteOverlay(branchOverlay)
    },
    clearOverlay: async (): Promise<void> => {
      if (overlayPrograms) await overlayPrograms.options.cas.clearOverlay()
      else await savedOverlay?.clear()
    },
    exportCas: async (roots: readonly string[], exportOptions: LogBranchExportCasOptions = {}): Promise<readonly LogBranchExportedCasNode[]> => {
      active()
      abort.signal.throwIfAborted()
      const isPrivate = domainLabel(spec) !== 'public'
      if (isPrivate && exportOptions.allowPrivate !== true) throw new SessionError('BRANCH_EXPORT_PRIVATE_DOMAIN_UNSUPPORTED')
      const cas = overlayPrograms?.options.cas ?? session.modulePrograms?.options.cas
      if (cas === undefined) throw new Error('SESSION_NO_MODULE_PROGRAMS')
      const maxNodes = exportOptions.maxNodes ?? 4096
      const maxBytes = exportOptions.maxBytes ?? (32 * 1024 * 1024)
      if (!Number.isSafeInteger(maxNodes) || maxNodes < 1 || !Number.isSafeInteger(maxBytes) || maxBytes < 1) {
        throw new SessionError('BRANCH_EXPORT_INVALID_BOUNDS')
      }
      const queue = new Set<string>()
      const enqueue = (hash: string): void => {
        queue.add(hash)
        if (queue.size > maxNodes) throw new SessionError('BRANCH_EXPORT_LIMIT_EXCEEDED')
      }
      for (const raw of roots) {
        if (typeof raw !== 'string') throw new SessionError('BRANCH_EXPORT_INVALID_ROOT')
        const m = /^(?:cas:sha256-)?([0-9a-f]{64})$/iu.exec(raw)
        if (!m) throw new SessionError('BRANCH_EXPORT_INVALID_ROOT')
        enqueue(m[1]!.toLowerCase())
      }
      const out: LogBranchExportedCasNode[] = []
      let totalBytes = 0
      const readRaw = async (hash: string): Promise<{ readonly bytes: Uint8Array; readonly partition: 'public' | 'private' } | null> => {
        if (isPrivate) {
          const priv = await cas.getRaw(hash, 'private')
          if (priv !== null) return { bytes: priv, partition: 'private' }
        }
        const pub = await cas.getRaw(hash, 'public')
        return pub !== null ? { bytes: pub, partition: 'public' } : null
      }
      for (const hash of queue) {
        abort.signal.throwIfAborted()
        let found = await readRaw(hash)
        if (found === null && overlayPrograms !== null) {
          await fetchOverlay([hash])
          abort.signal.throwIfAborted()
          found = await readRaw(hash)
        }
        if (found === null) throw new SessionError('BRANCH_EXPORT_MISSING', `BRANCH_EXPORT_MISSING:${hash}`)
        totalBytes += found.bytes.byteLength
        if (totalBytes > maxBytes) throw new SessionError('BRANCH_EXPORT_LIMIT_EXCEEDED')
        out.push({ hash, bytes: found.bytes, partition: found.partition })
        for (const link of decodeCasNode(found.bytes).links) enqueue(link)
      }
      return out
    },
    close: () => {
      abort.abort(new SessionError('BRANCH_CLOSED'))
      lastSimulation = null
      current = null
      overlayPrograms = null
    },
  }
}

/**
 * What a write would do, without making it: an entry is made as `authorCommand` makes it and
 * folded into a candidate of the domain at this device's local cut (`openCandidate`), never
 * stored, sent or shown to the live engine. Returns each part's outcome and the states after it of
 * the topics in `states`.
 */
export async function simulateCommand(session: LogSessionBranchesAccess, params: CandidateSimulationOptions & {
  /** Reject (`fact-unfinished`) rather than answer where the command rests on an entry not folded yet. */
  readonly trial?: boolean
  readonly states?: readonly string[]
  readonly domain: string
  readonly parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
}): Promise<CommandSimulation> {
  const { domain, parts, trial, states, ...options } = params
  const candidate = await openCandidate(session, domain, { trial: trial === true })
  const run = await candidate.simulate(parts, options)
  return { outcomes: run.outcomes, topicStates: await namedStates({ getTopicState: topic => run.topicState(topic) }, states), onlyRead: run.onlyRead }
}

/** `domain` as this device has it, with `drafts` on it, each as the entry of its author. What one of them is refused for leaves the others as they are. */
export async function withDrafts(session: LogSessionBranchesAccess, domain: string, drafts: readonly { readonly by: PrincipalId; readonly says: DraftSays }[], trial: boolean): Promise<DomainWithDrafts> {
  const spec = session.domainSpecs.get(domain)
  if (!spec) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
  const live = session.engines.get(domain)!, family = drafts.some(d => d.says.family) ? (await session.familyRootIfCopy()).familyRootLogId ?? session.logId : null
  let engine = trial ? live.trial() : live.ahead.clone()
  await session.syncBindings(engine, domain, Number.MAX_SAFE_INTEGER)
  const refused: (string | null)[] = []
  for (const { by, says } of drafts) {
    const next = engine.clone()
    try {
      const { outcomes } = await foldIsolated(session, spec, next, says.commands, {
        by: { id: by, notes: says.notes }, authorTimeMs: says.atMs, request: { id: says.request }, expects: says.expects, content: says.content, family: says.family ? family : null,
      })
      const not = outcomes.find(o => o.status !== 'accepted')
      refused.push(not === undefined ? null : not.reason ?? not.status)
      engine = next
    } catch (error) {
      if (error instanceof FoldInterruptedError && error.reason === 'fact-unfinished') throw error
      // It can't run here yet, or is no entry at all: the others can
      refused.push(error instanceof FoldInterruptedError ? error.reason : error instanceof Error ? error.message : String(error))
    }
  }
  return { refused, query: (topic, input) => session.queryEngine(engine, topic, input), topicState: topic => engine.getTopicState(topic) }
}

/** Copies of the states of the topics that a caller named. One that is still in storage is loaded. */
async function namedStates(at: Pick<DomainFoldEngine, 'getTopicState'>, topics: readonly string[] = []): Promise<Readonly<Record<string, unknown>>> {
  const states: Record<string, unknown> = {}
  for (const topic of topics) {
    let held: unknown
    try { held = at.getTopicState(topic) } catch (error) {
      if (!(error instanceof TopicPageMiss)) throw error
      await error.page.hydrate()
      held = at.getTopicState(topic)
    }
    setOwn(states, topic, structuredClone(held))
  }
  return states
}

/** This device's current view of a domain, named as a fork base: its final prefix, then the tail its live fold holds. */
export function currentForkBase(session: LogSessionBranchesAccess, domain: string): { readonly base: ForkBase; readonly tail: readonly LogEntry[] } {
  const rows = session.provisionalFacts(domain).map(entry => ({ entry, id: entry.id, t: entry.head.at! })).sort(compareAuthored)
  const last = rows.at(-1)
  return {
    base: {
      domain,
      finalThroughMs: session.finalThroughMs(domain),
      tailThrough: last === undefined ? null : { authorTimeMs: last.t, factId: last.id },
      tailCount: rows.length,
      tailDigest: forkBaseTailDigest(rows.map(r => r.id)),
    },
    tail: rows.map(r => r.entry),
  }
}

/**
 * The tail `base` names, from the entries this device holds: every one after its final cut through
 * `tailThrough`, in authored order. Null unless it is exactly that tail (count and digest): one
 * is missing here, or one its creator did not hold sorts inside it.
 */
export function heldForkBaseTail(session: LogSessionBranchesAccess, base: ForkBase): readonly LogEntry[] | null {
  const rows: { readonly t: number; readonly id: string; readonly entry: LogEntry }[] = []
  if (base.tailThrough !== null) {
    const through = { t: base.tailThrough.authorTimeMs, id: base.tailThrough.factId }
    for (const [id, entry] of session.entriesOf(base.domain)) {
      const t = entry.head.at!
      if (base.finalThroughMs !== null && t <= base.finalThroughMs) continue
      if (compareAuthored({ t, id }, through) > 0) continue
      rows.push({ t, id, entry })
    }
    rows.sort(compareAuthored)
  }
  if (rows.length !== base.tailCount || forkBaseTailDigest(rows.map(r => r.id)) !== base.tailDigest) return null
  return rows.map(r => r.entry)
}

/**
 * Fold a fork base from the entries this device holds, as the live fold folds them: the final prefix
 * through the base's cut, then its tail, then the bindings in force after it. A device whose final
 * cut is behind the base's, or whose checkpoint is past it, cannot (`FORK_BASE_NOT_FINAL_HERE`,
 * `FORK_BASE_NOT_HELD`).
 */
export async function foldForkBase(session: LogSessionBranchesAccess, base: ForkBase, tail: readonly LogEntry[]): Promise<DomainFoldEngine> {
  const domain = base.domain
  if (base.finalThroughMs !== null) {
    const final = session.finalThroughMs(domain)
    if (final === null || final < base.finalThroughMs) throw new Error('FORK_BASE_NOT_FINAL_HERE')
    if (base.finalThroughMs < session.startsAfter(domain)) await session.holdEarlier(domain)
    const checkpoint = session.checkpointBaseOf(domain)
    if (checkpoint && base.finalThroughMs < checkpoint.throughMs) throw new Error('FORK_BASE_NOT_HELD')
  }
  const engine = await session.baseEngine(domain)
  const through = base.finalThroughMs
  const covered = through === null ? [] : (session.settledHistory.get(domain) ?? []).map(r => r.entry).filter(e => e.head.at! <= through)
  await session.foldRows(engine, domain, [...covered, ...tail].map(entry => ({ id: entry.id, entry, t: entry.head.at! })))
  await session.syncBindings(engine, domain, Number.MAX_SAFE_INTEGER)
  return engine
}

/** Who orders and who reads, for each name that began a domain after the log did, or that says it for others (`game/*`). */
function laterSettings({ genesis, authorityView }: LogSessionBranchesAccess): LogSettings {
  const registers = authorityView?.latest().registers
  return Object.fromEntries([...registers?.settings ?? []].filter(([name]) => !Object.hasOwn(genesis.settings, name)).map(([name, { order, readers, authorTime }]) => {
    const began = registers!.began.get(name)
    if (began !== undefined) return [name, { order: began.finality, readers: began.privacy.content, authorTime: began.privacy.authorTime }]
    return [name, { ...order === undefined ? {} : { order }, ...readers === undefined ? {} : { readers }, ...authorTime === undefined ? {} : { authorTime } }]
  }))
}

/** Fork a domain (§8.4): in memory, or as a log of its own (full-history / clean-fork). */
export async function fork(session: LogSessionBranchesAccess, options: SessionForkOptions): Promise<SessionForkResult> {
  assertKnownOptions(options, FORK_OPTIONS, 'LogSession.fork')
  assertKnownOptions(options.cleanForkSql, CLEAN_FORK_SQL_OPTIONS, 'LogSession.fork cleanForkSql')
  const domainName = session.domainOf(options.topic ?? ROOT_TOPIC)
  await session.holdEarlier(domainName)

  // From this device's current view (`full-history`, all of its state, OR
  // `clean-fork` disclosure-scoped reconstruction). Its base is named (`ForkBase`): the final prefix
  // and the tail this fold holds beyond it, so every participant replays the same base. Never the
  // final cut alone, which trails what the creator sees by the settlement window (or forever).
  const forkMode = options.forkMode ?? 'full-history'
  const { base, tail } = options.at ?? currentForkBase(session, domainName)
  const baseEngine = options.at?.engine ?? await foldForkBase(session, base, tail)
  const parentThroughMs = base.finalThroughMs ?? 0

  let cleanForkResult: CleanForkReconstructionResult | undefined
  // The fork goes on from the state this session folded from the base (never a root the service
  // names: a checkpoint can be stale, of another height, or wrong)
  await baseEngine.hydrate()
  let sharedStateRoot = stateRootOf(baseEngine)

  if (forkMode === 'clean-fork' && options.cleanForkSql !== undefined) {
    cleanForkResult = reconstructCleanForkDb({
      driver: options.cleanForkSql.driver,
      cas: options.cleanForkSql.cas,
      sourceDbRoot: options.cleanForkSql.sourceDbRoot,
      ...(options.cleanForkSql.permittedTables !== undefined
        ? { permittedTables: options.cleanForkSql.permittedTables }
        : {}),
      ...(options.cleanForkSql.permittedContentRefs !== undefined
        ? { permittedContentRefs: options.cleanForkSql.permittedContentRefs }
        : {}),
    })
    sharedStateRoot = cleanForkResult.cleanDbRoot
  }

  const isLog = session.host !== null && session.host !== undefined && (options.lifetime === 'persistent' || options.lifetime === 'ephemeral')
  // The parent's keys as this device holds them: with them it still reads what the parent sealed. They stay here (never with a clean fork)
  const inheritedGroupKeys = new Map<string, Map<string, Uint8Array>>()
  // A full-history fork that is a log goes on with each group under a key of its own. Under the parent's, whoever is let into the
  // fork alone could open what the parent seals, before the fork and after it. A circle stays with the people of its log.
  const groupSpecs: GroupEpochSpec[] = [], groupKeys = new Map<string, ForkGroupKey>()
  if (forkMode === 'full-history') for (const [group, byEpoch] of session.groupKeys) {
    inheritedGroupKeys.set(group, new Map([...byEpoch].map(([epoch, key]) => [epoch, Uint8Array.from(key)])))
    if (!isLog || isCircle(group)) continue
    const g = session.authorityView?.latest().registers.groups.get(group)
    if (g === undefined) throw new Error(`GROUP_EPOCH_NOT_ON_LOG:${group}`)
    // Who may hide their name there gets a new one too, so nobody knows them by the old. The others get theirs with the group's next epoch
    const key = generateEpochKey(), pseudonym = (g.pseudonyms.get(g.currentEpoch)?.size ?? 0) > 0 ? createPseudonym() : null
    groupKeys.set(group, { key, ...(pseudonym === null ? {} : { pseudonymSeed: pseudonym.seed }) })
    // States name a key by its number: the parent's numbers stay the parent's
    groupSpecs.push({ ...groupEpoch(group, key, pseudonym === null ? [] : [pseudonym.publicKey]), number: g.epochs.get(g.currentEpoch)! + 1 })
  }

  let childGenesis: DomainLogGenesis | undefined
  if (isLog) {
    const parent = session.genesis
    // The child's creator is this device under the account the parent log knows it as, if any
    const account = session.authorityView?.latest().registers.accountOf(session.identity.id)
    childGenesis = await createLog(session.host, {
      creator: session.identity,
      ...(account !== undefined ? { creatorAccountId: account } : {}),
      // The child settles, orders and seals as its parent started (the same signers, window and quorum), and has its domains
      settings: settingsOptionsOf({ ...parent.settings, ...laterSettings(session) }),
      // The parent's first power is its founder's: this device founds the copy, and has one of its own. Whose word counts for who somebody is, the host of the copy says
      powers: parent.powers.slice(1).filter(({ may }) => may.join() !== 'vouch'),
      origin: {
        parentLogId: session.logId,
        ...(await session.familyRootIfCopy()),
        parentThroughMs,
        forkMode,
        ...(forkMode === 'full-history' ? { inheritedGroups: groupSpecs.map(({ group }) => group) } : {}),
        base,
      },
      ...(groupSpecs.length > 0 ? { initialGroups: groupSpecs } : {}),
    })
  }

  const descriptor: SessionForkResult['descriptor'] = {
    lifetime: options.lifetime,
    parentLogId: session.logId,
    parentThroughMs,
    provisional: base.tailCount > 0,
    stateRoot: sharedStateRoot,
  }

  return {
    descriptor,
    engine: baseEngine,
    ...(childGenesis !== undefined ? { childLogId: childGenesis.logId, childGenesis } : {}),
    ...(forkMode === 'full-history' ? { inheritedGroupKeys, groupKeys } : {}),
    ...(cleanForkResult !== undefined ? { cleanForkResult } : {}),
  }
}
