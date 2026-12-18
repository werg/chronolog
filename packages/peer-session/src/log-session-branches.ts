import { queryTopics } from './log-programs.js'
import { syncTrackedBinding } from './release-migration.js'
import { domainLabel, domainOptionsOf } from './domain-records.js'
import type { FoldScratch, ForeignImportCut, ForkBase } from './log-session-types.js'
import { compareAuthored } from './log-entries.js'
import { assertKnownOptions, bytesToHex, optionKeys, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  computeCleanForkDerivationHash,
  reconstructCleanForkDb,
  type CleanForkReconstructionResult,
} from '@chronolog/derivations'
import {
  computeDerivationHash,
  computeFactId,
  computeIntentId,
  decodeSignedFact,
  encodeKernelCbor,
  encodeSignedFact,
  signFact,
  type ApplyBatchParams,
  type ApplyBatchResult,
  type AuthorityOracle,
  type CommandOutcomeRecord,
  type DerivationRecord,
  type DomainFoldEngine,
  type DomainFoldState,
  type DomainProgram,
  type FactAssumption,
  type DomainFoldHeads,
  type SignedFact,
  type FactPart,
  type UnsignedFact,
} from '@chronolog/kernel'
import type { ContentAddressedStore, PersistentOverlayBytesStore } from '@chronolog/records'
import { bindingProgramHash, opensWrites, type BindRegister } from './datalog-authority.js'
import { DEFAULT_INTERPRETER, QUICKJS_INTERPRETER_REF } from './program-registry.js'
import type { LogAuthorityView } from './log-authority-view.js'
import { bindingDerivations, isDeterministicSandboxCode, ModulePrograms, type ModuleProgram } from './log-programs.js'
import type { LogBranchExportCasOptions, LogBranchExportedCasNode, SessionBranchEngine } from './log-branch.js'
import type { DerivationModule } from './log-session-derivations.js'
import type { DerivationAnswer } from '@chronolog/materializer/derivation-table'
import type {
  DomainRecord,
  DomainLogGenesis,
  CandidateState,
  CandidateProgram,
  CandidateSimulationOptions,
  DomainCandidate,
  LogSessionOptions,
  SessionForkOptions,
  SessionForkResult,
  SettledCommandRecord,
} from './log-session-types.js'
import { type GroupEpochSpec, groupEpoch } from './log-session-genesis.js'
import { createLog } from './log-session-authority-commands.js'
import type { LogSession } from './log-session.js'

/** A fold's heads at this point: the engine's live maps change as later facts commit. */
export function copyFoldHeads(heads: DomainFoldHeads): DomainFoldHeads {
  return { topics: new Map(heads.topics), authors: new Map(heads.authors), known: heads.known }
}

export interface LogSessionBranchesAccess {
  readonly domainSpecs: Map<string, DomainRecord>
  syncBindings(engine: DomainFoldEngine, domain: string, cutTimeMs: number): Promise<void>
  readonly engines: Map<string, DomainFoldEngine>
  readonly domainOfTopic: LogSession['domainOfTopic']
  readonly modulePrograms: ModulePrograms | null
  programFor(b: BindRegister): Promise<ModuleProgram>
  queryEngine(engine: DomainFoldEngine, topic: string, input: unknown, programs?: ModulePrograms | null): Promise<unknown>
  readonly now: () => number
  readonly getGroupKey: LogSession['getGroupKey']
  readonly identity: LogSession['identity']
  authorityAllowsMe(action: string): boolean
  readonly authorityView: LogAuthorityView | null
  readonly logId: LogSession['logId']
  guestCredentialParts(spec: DomainRecord): readonly FactPart[]
  declarations(fact: Pick<UnsignedFact, 'label' | 'parts'>, extra?: readonly string[]): readonly string[]
  readonly simulatedNonces: Map<string, Uint8Array>
  /** Writes this device prepares that an abort may stop, by fact id. */
  readonly abortable: Map<string, AbortSignal>
  suppressPendingAttestations: number
  fold(engine: DomainFoldEngine, params: ApplyBatchParams, tried?: Set<string>, scratch?: FoldScratch): Promise<ApplyBatchResult>
  makeAuthorityOracle(foreignImports?: Readonly<Record<string, ForeignImportCut>>): AuthorityOracle
  readonly latestForeignCut: Map<string, ForeignImportCut>
  ensureDerivations(): Promise<void>
  readonly deriveOptions: NonNullable<LogSessionOptions['modules']>['derive']
  readonly derivations: DerivationModule | null
  fetchContentInto(cas: ContentAddressedStore, hashes: readonly string[], progress?: {
    readonly onBytes?: (bytes: number) => void
    readonly signal?: AbortSignal
    readonly links?: false
  }): Promise<number>
  readonly openCandidate: LogSession['openCandidate']
  /** The latest derivation answer the session learned for a descriptor (`cas:sha256-…`). */
  latestAnswer(fn: string): DerivationAnswer | undefined
  readonly programs: Map<string, DomainProgram>
  readonly initialBindings: Array<{ domain: string; topic: string; programHash: string; initialState: unknown }>
  baseEngine(domain: string): Promise<DomainFoldEngine>
  readonly checkpointBaseOf: LogSession['checkpointBaseOf']
  /** The domain's final cut (null: nothing final). */
  finalThroughMs(domain: string): number | null
  readonly settledHistory: Map<string, SettledCommandRecord[]>
  readonly replaySettledPrefix: LogSession['replaySettledPrefix']
  /** The facts the live fold holds beyond the final prefix, in authored order. */
  provisionalFacts(domain: string): readonly SignedFact[]
  /** Every fact of the domain this device holds, by id. */
  heldFacts(domain: string): ReadonlyMap<string, SignedFact>
  readonly groupKeys: Map<string, Map<number, Uint8Array>>
  onLogGroupEpoch(group: string, epoch: number): Promise<{ readonly keyCommitment: string; readonly pseudonyms: readonly string[] }>
  readonly pseudonymSeeds: Map<string, Uint8Array>
  readonly host: LogSession['host']
  familyRootIfCopy(): Promise<{ readonly familyRootLogId?: string }>
  logGenesis(): Promise<DomainLogGenesis>
}

/**
 * An isolated candidate of a domain: a copy of this device's local cut (settled facts, then
 * pending ones) that writes fold onto apart from the live state. Each `simulate` signs its parts
 * as `authorCommand` would and folds them onto a fresh copy of the candidate's base, through the
 * same engine and programs as the log; nothing is stored, sent or shown to the live engine. The
 * base stays as it was when the candidate opened, whatever the log does meanwhile.
 */
export async function openCandidate(session: LogSessionBranchesAccess, domain: string, options: { readonly programs?: Readonly<Record<string, CandidateProgram>> } = {}): Promise<DomainCandidate> {
  const spec = session.domainSpecs.get(domain)
  if (!spec) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
  // The candidate starts from the live engine with the log's current bindings
  await session.syncBindings(session.engines.get(domain)!, domain, Number.MAX_SAFE_INTEGER)
  const base = session.engines.get(domain)!.clone()
  // Topics the caller runs under another program in this candidate only (their state as it is)
  const overrides = Object.entries(options.programs ?? {})
  for (const [topic, p] of overrides) {
    if (session.domainOfTopic(topic) !== domain) throw new Error(`UNKNOWN_TOPIC:${topic}`)
    if (session.modulePrograms === null) throw new Error('SESSION_NO_MODULE_PROGRAMS')
    const binding: BindRegister = {
      topic, domain, module: p.module, exportName: p.exportName, imports: p.imports, builtins: p.builtins, initialState: null,
      ...(p.config !== undefined ? { config: p.config } : {}),
      // A candidate runs under this client's own runtime
      interpreter: DEFAULT_INTERPRETER, interpreterRef: QUICKJS_INTERPRETER_REF,
      programHash: bindingProgramHash({ ...p, interpreterRef: QUICKJS_INTERPRETER_REF }), revision: 0,
    }
    const program = await session.programFor(binding)
    if (!base.hasProgram(program.hash)) base.registerProgram(program)
    base.rebind(topic, program.hash)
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
      const nowMs = options.authorTimeMs ?? session.now()
      const epoch = domainLabel(spec) === 'public' ? undefined : (session.getGroupKey(domainLabel(spec))?.epoch ?? 1)
      const unsigned: UnsignedFact = {
        v: 1,
        author: session.identity.publicKey,
        authorTime: nowMs,
        target: domainLabel(spec) === 'public' && !session.authorityAllowsMe('write') && session.authorityView !== null && opensWrites(session.authorityView.latest().registers)
          ? { kind: 'log', logId: session.logId } : (options.target ?? { kind: 'log', logId: session.logId }),
        label: domainLabel(spec),
        ...(epoch !== undefined ? { epoch } : {}),
        parts: [
          ...parts.map(p => ({ kind: 'command' as const, topic: p.topic, command: p.command, input: p.input })),
          ...session.guestCredentialParts(spec),
        ],
        ...(options.commandId !== undefined ? { commandId: options.commandId } : {}),
        ...(options.assumes !== undefined && options.assumes.length > 0 ? { assumes: options.assumes } : {}),
      }
      // Declared as the write would be, so the candidate reads what the write would read
      const content = session.declarations(unsigned)
      const core = content.length > 0 ? { ...unsigned, content } : unsigned
      const cacheKey = options.commandId === undefined || options.authorTimeMs === undefined || overrides.length > 0
        ? null : computeIntentId(core)
      const nonce = (cacheKey === null ? undefined : session.simulatedNonces.get(cacheKey)) ?? globalThis.crypto.getRandomValues(new Uint8Array(12))
      const fact = decodeSignedFact(encodeSignedFact(signFact({ ...core, nonce }, session.identity.signingSeed)))
      const engine = base.clone()
      session.suppressPendingAttestations++
      const factId = computeFactId(fact)
      if (options.signal !== undefined) session.abortable.set(factId, options.signal)
      let outcomes: readonly CommandOutcomeRecord[]
      try {
        ;({ outcomes } = await session.fold(engine, {
          facts: [fact],
          authorityPosition: Number.MAX_SAFE_INTEGER,
          authority: session.makeAuthorityOracle(Object.fromEntries(session.latestForeignCut.entries())),
          statementTimeMs: nowMs,
          isSettled: false,
        }))
      } catch (error) {
        // A run the abort stopped fails the fold: the simulation rejects with the reason.
        options.signal?.throwIfAborted()
        throw error
      } finally {
        session.suppressPendingAttestations--
        if (options.signal !== undefined) session.abortable.delete(factId)
      }
      if (cacheKey !== null && outcomes.length > 0) {
        session.simulatedNonces.set(cacheKey, nonce)
        if (session.simulatedNonces.size > 64) session.simulatedNonces.delete(session.simulatedNonces.keys().next().value!)
      }
      return { ...view(engine), factId, outcomes }
    },
  }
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
const FORK_OPTIONS = optionKeys<SessionForkOptions>()(['scope', 'lifetime', 'baseCut', 'following', 'forkMode', 'at', 'domain', 'cleanForkSql'])
const CLEAN_FORK_SQL_OPTIONS = optionKeys<NonNullable<SessionForkOptions['cleanForkSql']>>()(['driver', 'cas', 'sourceDbRoot', 'permittedTables', 'permittedContentRefs'])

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
  let persistentOverlay: PersistentOverlayBytesStore | null = null
  const abort = new AbortController()
  const usePersistentOverlay = typeof options.casPrefix === 'string' && options.casPrefix.length > 0
  const useOverlay = options.scratchpad === true || usePersistentOverlay || (options.isolateCas === true && session.modulePrograms !== undefined)
  const guestElevate = options.scratchpad === true || options.guestElevate === true
  if (useOverlay) {
    const parent = session.modulePrograms?.options
    if (parent === undefined) {
      if (options.scratchpad === true || usePersistentOverlay) throw new Error('SESSION_NO_MODULE_PROGRAMS')
    } else {
      if (domainLabel(spec) !== 'public' && session.getGroupKey(domainLabel(spec)) === null) throw new Error('BRANCH_DOMAIN_LOCKED')
      await session.ensureDerivations()
      let cas: ContentAddressedStore
      if (usePersistentOverlay) {
        const created = parent.cas.createPersistentOverlay(options.casPrefix, { readThrough: true, compressWrites: true })
        cas = created.cas
        persistentOverlay = created.overlay
      } else {
        // Disposable and in memory: its own writes are never deflated (what it fetches stays as it came)
        cas = parent.cas.createOverlay({ readThrough: true, compressWrites: false })
      }
      const derive = session.deriveOptions
      overlayPrograms = new ModulePrograms({
        ...parent, cas,
        deriveHost: binding => {
          const descriptors = bindingDerivations(binding)
          if (descriptors === null) return undefined
          return new session.derivations!.DerivationTable({
            cas, sandbox: parent.sandbox, logId: session.logId, allowed: new Set(descriptors), policy: { mode: 'execute' },
            ...(domainLabel(spec) !== 'public' ? { refuse: 'DERIVE_PRIVATE_DOMAIN_UNSUPPORTED' } : {}),
            ...(derive?.continuationRunners === undefined ? {} : { continuationRunners: derive.continuationRunners }),
            ...(derive?.maxContinuationReplaySteps === undefined ? {} : { maxContinuationReplaySteps: derive.maxContinuationReplaySteps }),
            ...(derive?.processProofs === undefined ? {} : { processProofs: derive.processProofs }),
            // A batch with a signal stops its one-shot runs at the abort, at once on a run lane.
            ...(derive?.runLane === undefined ? {} : { runLane: derive.runLane }),
            abortFor: factId => factId === undefined ? undefined : session.abortable.get(factId),
            isDeterministicCode: isDeterministicSandboxCode,
            // Into the branch overlay, as its faults are: a run's program, package roots and the drive
            // files the session's latest answer of its descriptor read, before its first attempt
            prefetchRun: (hashes, request) => session.fetchContentInto(cas, hashes, { signal: abort.signal, ...(request?.links === false ? { links: false as const } : {}) }),
            earlierAnswer: fn => session.latestAnswer(fn),
          })
        },
      })
    }
  }
  const fetchOverlay = async (hashes: readonly string[]): Promise<number> => {
    abort.signal.throwIfAborted()
    return session.fetchContentInto(overlayPrograms!.options.cas, hashes, { signal: abort.signal })
  }
  const cloneParent = async (): Promise<DomainFoldEngine> => {
    abort.signal.throwIfAborted()
    // A branch from a past moment resets to that moment, never to the log as it is now
    const live = options.base ?? session.engines.get(domain)!
    if (overlayPrograms === null) {
      await session.syncBindings(live, domain, Number.MAX_SAFE_INTEGER)
      return live.clone()
    }
    const clone = live.clone()
    for (const binding of session.authorityView?.bindings(Number.MAX_SAFE_INTEGER).values() ?? []) {
      if (binding.domain !== domain) continue
      clone.registerProgram(overlayPrograms.forBinding(binding))
      if (clone.getBinding(binding.topic) !== binding.programHash) await syncTrackedBinding(clone, binding, overlayPrograms)
    }
    for (const hash of clone.topicPrograms().values()) {
      const binding = session.modulePrograms?.get(hash, domain)?.binding
      if (overlayPrograms.get(hash, domain) !== undefined) continue
      if (binding === undefined) {
        if (options.scratchpad === true) throw new Error('BRANCH_SCRATCHPAD_UNSUPPORTED_PROGRAM')
        continue
      }
      clone.registerProgram(overlayPrograms.forBinding(binding))
    }
    return clone
  }
  let current: DomainFoldEngine | null = await cloneParent()
  const active = (): DomainFoldEngine => {
    if (current === null) throw new Error('BRANCH_CLOSED')
    return current
  }
  // The nonce of an intent this branch simulated, kept for the identical write to take (as
  // simulatedNonces keeps a candidate's for the log's write): the write is then the fact the
  // simulation ran, the same fact id and so the same run, steps and state. Keyed on the intent
  // without its nonce, with an explicit author time; taken once; at most 64.
  const simulatedNonces = new Map<string, Uint8Array>()
  const buildFact = (
    parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[],
    options: { readonly authorTimeMs?: number; readonly assumes?: readonly FactAssumption[] } = {},
    use: 'simulate' | 'apply',
  ): { readonly fact: SignedFact; readonly nowMs: number; readonly keep: () => void } => {
    if (parts.length === 0) throw new Error('BRANCH_EMPTY')
    const nowMs = options.authorTimeMs ?? session.now()
    const epoch = domainLabel(spec) === 'public' ? undefined : (session.getGroupKey(domainLabel(spec))?.epoch ?? 1)
    const unsigned = (nonce: Uint8Array | undefined): UnsignedFact => ({
      v: 1,
      author: session.identity.publicKey,
      authorTime: nowMs,
      target: { kind: 'log', logId: session.logId },
      label: domainLabel(spec),
      ...(epoch !== undefined ? { epoch } : {}),
      parts: [
        ...parts.map(p => ({ kind: 'command' as const, topic: p.topic, command: p.command, input: p.input })),
        ...session.guestCredentialParts(spec),
      ],
      ...(nonce !== undefined ? { nonce } : {}),
      ...(options.assumes !== undefined && options.assumes.length > 0 ? { assumes: options.assumes } : {}),
    })
    const declared = (u: UnsignedFact): UnsignedFact => {
      const content = session.declarations(u)
      return content.length > 0 ? { ...u, content } : u
    }
    const key = options.authorTimeMs === undefined ? null : computeIntentId(declared(unsigned(undefined)))
    const kept = key === null ? undefined : simulatedNonces.get(key)
    if (kept !== undefined && use === 'apply') simulatedNonces.delete(key!)
    const nonce = kept ?? globalThis.crypto.getRandomValues(new Uint8Array(12))
    const keep = (): void => {
      if (key === null || use !== 'simulate') return
      simulatedNonces.set(key, nonce)
      if (simulatedNonces.size > 64) simulatedNonces.delete(simulatedNonces.keys().next().value!)
    }
    return { fact: signFact(declared(unsigned(nonce)), session.identity.signingSeed), nowMs, keep }
  }
  const snapshotStates = (engine: DomainFoldEngine) => queryTopics(engine.topicStates(true))
  const foldOn = async (
    engine: DomainFoldEngine,
    parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[],
    options: { readonly authorTimeMs?: number; readonly assumes?: readonly FactAssumption[]; readonly signal?: AbortSignal } | undefined,
    use: 'simulate' | 'apply',
  ) => {
    options?.signal?.throwIfAborted()
    const { fact, nowMs, keep } = buildFact(parts, options, use)
    const base = session.makeAuthorityOracle(Object.fromEntries(session.latestForeignCut.entries()))
    const authority: AuthorityOracle = !guestElevate ? base : {
      ...base,
      // Local writes are admitted as guests without granting any ctx.can capability. Existing
      // membership and role checks, path seals and program policy still apply.
      guest: (request, topic, position, timeMs) => base.guest?.(request, topic, position, timeMs) ??
        (engine.getBinding(topic) === undefined ? undefined : { account: base.account?.(session.identity.publicKeyHex, position) ?? null }),
    }
    const hasOverlay = overlayPrograms !== null
    const factId = computeFactId(fact)
    // Its runs may stop at the signal's abort (a one-shot run on a run lane stops at once).
    const signal = options?.signal
    if (signal !== undefined) session.abortable.set(factId, signal)
    if (!hasOverlay) session.suppressPendingAttestations++
    try {
      const { outcomes } = await session.fold(engine, {
        facts: [fact],
        authorityPosition: Number.MAX_SAFE_INTEGER,
        authority,
        statementTimeMs: nowMs,
        isSettled: false,
      }, undefined, overlayPrograms !== null ? { cas: overlayPrograms.options.cas, signal: abort.signal } : undefined)
      // An abort while it folded rejects it: the caller keeps nothing of the fold.
      signal?.throwIfAborted()
      if (outcomes.length > 0) keep()
      return { factId, outcomes }
    } catch (error) {
      // A run the abort stopped fails the fold: the batch rejects with the reason.
      signal?.throwIfAborted()
      throw error
    } finally {
      if (signal !== undefined) session.abortable.delete(factId)
      if (!hasOverlay) session.suppressPendingAttestations--
    }
  }
  return {
    domain,
    topicState: topic => active().getTopicState(topic),
    query: async (topic, input) => {
      const engine = active()
      const programs = overlayPrograms
      const tried = new Set<string>()
      for (;;) {
        try {
          const value = await session.queryEngine(engine, topic, input, programs ?? undefined)
          abort.signal.throwIfAborted()
          return value
        } catch (err) {
          if (programs === null || !(err instanceof Error) || !('code' in err) || err.code !== 'MISSING_DEPENDENCY' ||
              !('hash' in err) || typeof err.hash !== 'string' || tried.has(err.hash)) throw err
          tried.add(err.hash)
          if (await fetchOverlay([err.hash]) === 0) throw err
        }
      }
    },
    apply: async (parts, options) => {
      const next = active().clone()
      const { factId, outcomes } = await foldOn(next, parts, options, 'apply')
      const accepted = outcomes.length > 0 && outcomes.every(o => o.status === 'accepted')
      abort.signal.throwIfAborted()
      if (accepted) current = next
      return { factId, accepted, outcomes, topicStates: snapshotStates(active()) }
    },
    simulate: async (parts, options) => {
      const probe = active().clone()
      const { factId, outcomes } = await foldOn(probe, parts, options, 'simulate')
      abort.signal.throwIfAborted()
      return { factId, outcomes, topicStates: snapshotStates(probe) }
    },
    resetToParent: async () => {
      const parent = await cloneParent()
      abort.signal.throwIfAborted()
      current = parent
    },
    exportState: () => active().exportState(false),
    importState: (state: DomainFoldState): boolean => {
      const engine = active()
      // Only restore directly if every topic's bound program hash is already registered in this engine.
      for (const [, programHash] of state.topics) {
        if (programHash !== null && !engine.hasProgram(programHash)) return false
      }
      for (const [, programHash] of state.prefixBindings) {
        if (!engine.hasProgram(programHash)) return false
      }
      engine.importState(state)
      return true
    },
    promoteCasToParent: async (): Promise<number> => {
      active()
      const parentCas = session.modulePrograms?.options.cas
      const branchOverlay = overlayPrograms?.options.cas.overlayStore
      if (parentCas === undefined || branchOverlay == null) return 0
      return parentCas.promoteOverlay(branchOverlay)
    },
    clearOverlay: async (): Promise<void> => {
      if (persistentOverlay !== null) await persistentOverlay.clear()
    },
    exportCas: async (roots: readonly string[], exportOptions: LogBranchExportCasOptions = {}): Promise<readonly LogBranchExportedCasNode[]> => {
      active()
      abort.signal.throwIfAborted()
      if (domainLabel(spec) !== 'public') throw new Error('BRANCH_EXPORT_PRIVATE_DOMAIN_UNSUPPORTED')
      const cas = overlayPrograms?.options.cas ?? session.modulePrograms?.options.cas
      if (cas === undefined) throw new Error('SESSION_NO_MODULE_PROGRAMS')
      const maxNodes = exportOptions.maxNodes ?? 4096
      const maxBytes = exportOptions.maxBytes ?? (32 * 1024 * 1024)
      if (!Number.isSafeInteger(maxNodes) || maxNodes < 1 || !Number.isSafeInteger(maxBytes) || maxBytes < 1) {
        throw new Error('BRANCH_EXPORT_INVALID_BOUNDS')
      }
      const queue: string[] = []
      for (const raw of roots) {
        if (typeof raw !== 'string') throw new Error('BRANCH_EXPORT_INVALID_ROOT')
        const m = /^(?:cas:sha256-)?([0-9a-f]{64})$/iu.exec(raw)
        if (!m) throw new Error('BRANCH_EXPORT_INVALID_ROOT')
        queue.push(m[1]!.toLowerCase())
      }
      const seen = new Set<string>()
      const out: LogBranchExportedCasNode[] = []
      let totalBytes = 0
      while (queue.length > 0) {
        abort.signal.throwIfAborted()
        const hash = queue.shift()!
        if (seen.has(hash)) continue
        seen.add(hash)
        if (seen.size > maxNodes) throw new Error('BRANCH_EXPORT_LIMIT_EXCEEDED')
        let node = await cas.get(hash, 'public')
        if (node === null && overlayPrograms !== null) {
          await fetchOverlay([hash])
          abort.signal.throwIfAborted()
          node = await cas.get(hash, 'public')
        }
        if (node === null) throw new Error(`BRANCH_EXPORT_MISSING:${hash}`)
        const raw = await cas.getRaw(hash, 'public')
        if (raw === null) throw new Error(`BRANCH_EXPORT_MISSING:${hash}`)
        totalBytes += raw.byteLength
        if (totalBytes > maxBytes) throw new Error('BRANCH_EXPORT_LIMIT_EXCEEDED')
        out.push({ hash, bytes: new Uint8Array(raw), partition: 'public' })
        for (const link of node.links) {
          if (!seen.has(link)) queue.push(link)
        }
      }
      return out
    },
    close: () => {
      abort.abort(new Error('BRANCH_CLOSED'))
      current = null
      overlayPrograms = null
      persistentOverlay = null
    },
  }
}

/**
 * What a write would do, without making it: the fact is signed as `authorCommand` signs it and
 * folded into a candidate of the domain at this device's local cut (`openCandidate`), never
 * stored, sent or shown to the live engine. Returns each part's outcome and the touched topics'
 * state after it.
 */
export async function simulateCommand(session: LogSessionBranchesAccess, params: CandidateSimulationOptions & {
  readonly domain: string
  readonly parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
}): Promise<{ readonly outcomes: readonly CommandOutcomeRecord[]; readonly topicStates: Readonly<Record<string, unknown>> }> {
  const { domain, parts, ...options } = params
  const candidate = await session.openCandidate(domain)
  const run = await candidate.simulate(parts, options)
  const topicStates: Record<string, unknown> = {}
  for (const topic of new Set(params.parts.map(p => p.topic))) topicStates[topic] = run.topicState(topic)
  return { outcomes: run.outcomes, topicStates }
}

/** Replay the final fold through an author-time cut, looking up authority and foreign roots at each fact's author time. */
export async function replaySettledPrefix(session: LogSessionBranchesAccess,
  domain: string,
  throughMs?: number,
): Promise<{
  readonly outcomes: readonly CommandOutcomeRecord[]
  readonly stateRoot: string
  readonly topicStates: Readonly<Record<string, unknown>>
}> {
  const base = session.checkpointBaseOf(domain)
  if (base && throughMs !== undefined && throughMs < base.throughMs) throw new Error('LOG_HISTORY_NOT_HELD: requested time precedes checkpoint')
  const engine = await session.baseEngine(domain)

  const allOutcomes: CommandOutcomeRecord[] = []
  const settled = session.settledHistory.get(domain) ?? []
  for (const rec of settled) {
    const at = rec.fact.authorTime ?? 0
    if (throughMs !== undefined && at > throughMs) continue
    await session.syncBindings(engine, domain, at)
    const { outcomes } = await session.fold(engine, {
      facts: [rec.fact],
      authorityPosition: at,
      authority: session.makeAuthorityOracle(session.authorityView?.atTime(at).registers.imports ? Object.fromEntries(session.authorityView.atTime(at).registers.imports) : undefined),
      statementTimeMs: at,
      isSettled: true,
    })
    allOutcomes.push(...outcomes)
  }

  const topicStates: Record<string, unknown> = {}
  for (const t of engine.topics) {
    topicStates[t] = engine.getTopicState(t)
  }
  return {
    outcomes: allOutcomes,
    stateRoot: engine.computeStateRoot(),
    topicStates,
  }
}

/** sha256 over a fork base's tail fact ids, in authored order (`ForkBase.tailDigest`). */
export function forkBaseTailDigest(factIds: readonly string[]): string {
  return bytesToHex(sha256Sync(utf8(`chronolog/fork-base-tail/v1\n${factIds.join('\n')}`)))
}

/** This device's current view of a domain, named as a fork base: its final prefix, then the tail its live fold holds. */
export function currentForkBase(session: LogSessionBranchesAccess, domain: string): { readonly base: ForkBase; readonly tail: readonly SignedFact[] } {
  const rows = session.provisionalFacts(domain).map(fact => ({ fact, id: computeFactId(fact), t: fact.authorTime ?? 0 })).sort(compareAuthored)
  const last = rows.at(-1)
  return {
    base: {
      domain,
      finalThroughMs: session.finalThroughMs(domain),
      tailThrough: last === undefined ? null : { authorTimeMs: last.t, factId: last.id },
      tailCount: rows.length,
      tailDigest: forkBaseTailDigest(rows.map(r => r.id)),
    },
    tail: rows.map(r => r.fact),
  }
}

/**
 * The tail `base` names, from the facts this device holds: every fact after its final cut through
 * `tailThrough`, in authored order. Null unless it is exactly that tail (count and digest): a fact
 * is missing here, or one its creator did not hold sorts inside it.
 */
export function heldForkBaseTail(session: LogSessionBranchesAccess, base: ForkBase): readonly SignedFact[] | null {
  const rows: { readonly t: number; readonly id: string; readonly fact: SignedFact }[] = []
  if (base.tailThrough !== null) {
    const through = { t: base.tailThrough.authorTimeMs, id: base.tailThrough.factId }
    for (const [id, fact] of session.heldFacts(base.domain)) {
      const t = fact.authorTime ?? 0
      if (base.finalThroughMs !== null && t <= base.finalThroughMs) continue
      if (compareAuthored({ t, id }, through) > 0) continue
      rows.push({ t, id, fact })
    }
    rows.sort(compareAuthored)
  }
  if (rows.length !== base.tailCount || forkBaseTailDigest(rows.map(r => r.id)) !== base.tailDigest) return null
  return rows.map(r => r.fact)
}

/**
 * Fold a fork base from the facts this device holds, as the live fold folds them: the final prefix
 * through the base's cut, then its tail, then the bindings in force after it. A device whose final
 * cut is behind the base's, or whose checkpoint is past it, cannot (`FORK_BASE_NOT_FINAL_HERE`,
 * `FORK_BASE_NOT_HELD`).
 */
export async function foldForkBase(session: LogSessionBranchesAccess, base: ForkBase, tail: readonly SignedFact[]): Promise<DomainFoldEngine> {
  const domain = base.domain
  if (base.finalThroughMs !== null) {
    const final = session.finalThroughMs(domain)
    if (final === null || final < base.finalThroughMs) throw new Error('FORK_BASE_NOT_FINAL_HERE')
    const checkpoint = session.checkpointBaseOf(domain)
    if (checkpoint && base.finalThroughMs < checkpoint.throughMs) throw new Error('FORK_BASE_NOT_HELD')
  }
  const engine = await session.baseEngine(domain)
  const fold = async (fact: SignedFact, settled: boolean): Promise<void> => {
    const at = fact.authorTime ?? 0
    await session.syncBindings(engine, domain, at)
    const imports = session.authorityView?.atTime(at).registers.imports
    await session.fold(engine, { facts: [fact], authorityPosition: at, authority: session.makeAuthorityOracle(imports ? Object.fromEntries(imports) : undefined), statementTimeMs: at, isSettled: settled })
  }
  if (base.finalThroughMs !== null) {
    for (const rec of session.settledHistory.get(domain) ?? []) if ((rec.fact.authorTime ?? 0) <= base.finalThroughMs) await fold(rec.fact, true)
  }
  for (const fact of tail) await fold(fact, false)
  await session.syncBindings(engine, domain, Number.MAX_SAFE_INTEGER)
  return engine
}

/** A topic state's digest, as fork participants compare the base they replayed with the child's bindings. */
export function forkStateDigest(state: unknown): string {
  return bytesToHex(sha256Sync(encodeKernelCbor(state ?? null)))
}

// --- Unified Fork Primitive (§8.4): `local` in-memory cut AND `current` child logs (full-history / clean-fork) ---
export async function fork(session: LogSessionBranchesAccess, options: SessionForkOptions): Promise<SessionForkResult> {
  assertKnownOptions(options, FORK_OPTIONS, 'LogSession.fork')
  assertKnownOptions(options.cleanForkSql, CLEAN_FORK_SQL_OPTIONS, 'LogSession.fork cleanForkSql')
  const domainName = options.domain ?? [...session.domainSpecs.keys()][0]!
  const spec = session.domainSpecs.get(domainName)
  if (!spec) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domainName}`)

  // 1. Exact local provisional cut (offline `simulate` / `forkSql`, works with zero host or no contract!)
  if (options.baseCut === 'local') {
    const currentEngine = session.engines.get(domainName)!
    const { engine, descriptor } = currentEngine.fork({
      parentLogId: session.logId,
      scope: options.scope,
      lifetime: options.lifetime,
      baseCut: 'local',
      following: options.following,
    })
    const {parentHeight:_parentHeight, ...rest} = descriptor
    return {engine,descriptor:{...rest,parentThroughMs:session.finalThroughMs(domainName) ?? 0}}
  }

  // 2. A child log from this device's current view (`full-history` O(1) inherited-epoch OR
  // `clean-fork` disclosure-scoped reconstruction). Its base is named (`ForkBase`): the final prefix
  // and the tail this fold holds beyond it, so every participant replays the same base. Never the
  // final cut alone, which trails what the creator sees by the settlement window (or forever).
  const forkMode = options.forkMode ?? 'full-history'
  const { base, tail } = options.at ?? currentForkBase(session, domainName)
  const baseEngine = options.at?.engine ?? await foldForkBase(session, base, tail)
  const parentThroughMs = base.finalThroughMs ?? 0

  let cleanForkResult: CleanForkReconstructionResult | undefined
  let bootstrapDerivationHash: string
  // The fork goes on from the state this session folded from the base (never a root the service
  // names: a checkpoint can be stale, of another height, or wrong)
  let sharedStateRoot = baseEngine.computeStateRoot()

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
    bootstrapDerivationHash = computeCleanForkDerivationHash(
      options.cleanForkSql.sourceDbRoot,
      cleanForkResult.tablesReconstructed,
    )
  } else {
    const drv: DerivationRecord = {
      v: 1,
      format: 'chronolog-drv/v1',
      kind: 'fork-bootstrap',
      fnHash: bytesToHex(sha256Sync(utf8('chronolog/fork-bootstrap/v3'))),
      inputs: { parentLogId: session.logId, parentStateRoot: sharedStateRoot },
      params: { parentThroughMs, forkMode, tail: base.tailDigest, tailCount: base.tailCount },
      limits: { maxFuel: 5_000_000 },
    }
    bootstrapDerivationHash = computeDerivationHash(drv)
  }

  // Inherit parent epoch keys for O(1) full-history private forks (never for clean forks!)
  const inheritedGroupKeys = new Map<string, Map<number, Uint8Array>>()
  if (forkMode === 'full-history') {
    for (const [g, byEpoch] of session.groupKeys.entries()) {
      const copy = new Map<number, Uint8Array>()
      for (const [ep, key] of byEpoch.entries()) copy.set(ep, Uint8Array.from(key))
      inheritedGroupKeys.set(g, copy)
    }
  }
  // A full-history fork continues each inherited group at its parent's latest epoch, keeping the
  // parent's pseudonym list so members can still write hidden with the seeds they hold
  const inheritedGroupSpecs: GroupEpochSpec[] = []
  const inheritedPseudonymSeeds = new Map<string, Uint8Array>()
  for (const [group, byEpoch] of inheritedGroupKeys) {
    const epoch = Math.max(...byEpoch.keys())
    const onLog = await session.onLogGroupEpoch(group, epoch)
    inheritedGroupSpecs.push({ ...groupEpoch(group, byEpoch.get(epoch)!, epoch), pseudonyms: [...onLog.pseudonyms].sort() })
    const seed = session.pseudonymSeeds.get(`${group}@${epoch}`)
    if (seed !== undefined) inheritedPseudonymSeeds.set(`${group}@${epoch}`, Uint8Array.from(seed))
  }

  let childGenesis: DomainLogGenesis | undefined
  if (session.host && (options.lifetime === 'persistent' || options.lifetime === 'ephemeral')) {
    const parent = await session.logGenesis()
    childGenesis = await createLog(session.host, {
      creator: session.identity,
      // The child settles, orders and seals as its parent started (the same signers, window and quorum)
      finality: parent.authorityFinality.policy,
      grants: parent.grants,
      domains: [...session.domainSpecs.values()].map(domainOptionsOf),
      origin: {
        parentLogId: session.logId,
        ...(await session.familyRootIfCopy()),
        parentThroughMs,
        bootstrapDerivationHash,
        forkMode,
        ...(forkMode === 'full-history' ? { inheritedGroups: [...inheritedGroupKeys.keys()] } : {}),
        base,
      },
      ...(inheritedGroupSpecs.length > 0 ? { initialGroups: inheritedGroupSpecs } : {}),
      // Retention follows references, not logs (§8.4): the child retains the shared root too
      retain: [sharedStateRoot, ...(cleanForkResult ? cleanForkResult.permittedClosureRoots : [])],
    })
  }

  const descriptor: SessionForkResult['descriptor'] = {
    scope: options.scope,
    lifetime: options.lifetime,
    baseCut: 'current',
    parentLogId: session.logId,
    parentThroughMs,
    provisional: base.tailCount > 0,
    following: options.following,
    stateRoot: sharedStateRoot,
  }

  return {
    descriptor,
    engine: baseEngine,
    ...(childGenesis !== undefined ? { childLogId: childGenesis.logId, childGenesis } : {}),
    ...(forkMode === 'full-history' ? { inheritedGroupKeys, inheritedPseudonymSeeds } : {}),
    ...(cleanForkResult !== undefined ? { cleanForkResult } : {}),
  }
}
