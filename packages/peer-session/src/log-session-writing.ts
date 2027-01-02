import { type PrincipalId, principalIdSync, ROOT_TOPIC } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { type DomainFoldEngine, type EntryRequest, FoldInterruptedError } from '@chronolog/kernel'
import { isBatch } from './batch-config.js'
import type { SessionBranchEngine } from './log-branch.js'
import type { DomainWithDrafts, DraftSays } from './log-drafts.js'
import { readOrWrite } from './log-head-start.js'
import type { authorCommand as AuthorCommandFn, AuthoredWrite, LogSessionAuthoringAccess } from './log-session-authoring.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionBatchReads } from './log-session-batch-reads.js'
import type { LogSessionBranchesAccess, SessionOpenBranchOptions } from './log-session-branches.js'
import type { SessionClaims } from './log-session-claims.js'
import type { SessionContent } from './log-session-content.js'
import type { SessionDecisions } from './log-session-decisions.js'
import { once, ranAlready } from './log-session-derivations.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFoldWork } from './log-session-fold-work.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionGuests } from './log-session-guests.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionIdle } from './log-session-idle.js'
import type { SessionKeyring } from './log-session-keyring.js'
import { authoring } from './log-session-later.js'
import type { SessionLaws } from './log-session-laws.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionOutbox } from './log-session-outbox.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPeerAccess } from './log-session-peer-access.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionPublishing } from './log-session-publishing.js'
import type { SessionReads } from './log-session-reads.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { SessionRoots } from './log-session-roots.js'
import type { SessionStanding } from './log-session-standing.js'
import type { SessionSteps } from './log-session-steps.js'
import type { SessionTables } from './log-session-tables.js'
import type { SessionTimes } from './log-session-times.js'
import type { CandidateOptions, CandidateSimulationOptions, CommandSimulation, DomainCandidate, ForkBase, SessionForkOptions, SessionForkResult, ShownWithKeys } from './log-session-types.js'
import { CLOCK_NOISE_MS } from './vote-due.js'

/** Simulations, branches and forks: loaded with the first. */
const branches = () => import('./log-session-branches.js')

/** What `SessionWriting` uses of the session. */
export interface SessionWritingParts extends Pick<SessionBase, 'claimed' | 'deriveOptions' | 'entries' | 'genesis' | 'identity' | 'keyOf' | 'keys' | 'logId' | 'modulePrograms' | 'now' | 'states' | 'store'> {
  readonly host: Pick<SessionHost, 'at_' | 'host' | 'online'>
  readonly standing: Pick<SessionStanding, 'familyRootIfCopy_'>
  readonly guests: Pick<SessionGuests, 'guestCredentialNotes_' | 'mayWriteIn_'>
  readonly claims: Pick<SessionClaims, 'abortable_' | 'buildsFor_' | 'claimFacts_' | 'derivationAccess_' | 'derivations_' | 'ensureDerivations_' | 'fetchForRun_'>
  readonly tables: Pick<SessionTables, 'latestAnswer_' | 'privateContentBridge'>
  readonly steps: Pick<SessionSteps, 'actOnPending_' | 'untilFolded_'>
  readonly idle: Pick<SessionIdle, 'requested_'>
  readonly content: Pick<SessionContent, 'blobOf_' | 'fetchContentInto_'>
  readonly publishing: Pick<SessionPublishing, 'publishContent'>
  readonly programs: Pick<SessionPrograms, 'baseEngine_' | 'initialBindings_' | 'ownContent_' | 'programFor_' | 'programs_' | 'syncBindings_' | 'trialOf_'>
  readonly reads: Pick<SessionReads, 'captureSnapshot' | 'hasTopic' | 'needAtSnapshot' | 'queryAtSnapshot' | 'queryEngine_'>
  readonly batches: Pick<SessionBatchReads, 'batchCalls_'>
  readonly laws: Pick<SessionLaws, 'readyFor_' | 'takeShown_'>
  readonly keyring: Pick<SessionKeyring, 'getGroupKey' | 'groupKeys_' | 'pseudonymSeeds_' | 'sealsAt_' | 'wantKeys'>
  readonly outbox: Pick<SessionOutbox, 'pendingOutbox_' | 'storing_' | 'writers_'>
  readonly authority: Pick<SessionAuthority, 'authorityReplay_' | 'coverAuthority_' | 'lacksHistory_' | 'view_'>
  readonly bases: Pick<SessionBases, 'arrived' | 'checkpointBaseOf' | 'startsAfter'>
  readonly roots: Pick<SessionRoots, 'computeCommitmentParts_'>
  readonly decisions: Pick<SessionDecisions, 'decide_' | 'verifiers_' | 'workedOut_'>
  readonly own: Pick<SessionOwnWrites, 'copiesOf_' | 'heldBack_' | 'heldBackWrites_' | 'noteOwnWrite_' | 'writesUnsent_'>
  readonly times: Pick<SessionTimes, 'assertAfterGenesis_' | 'assertBoundAt_' | 'authorNow_' | 'nextAuthorTime' | 'startWriting_'>
  readonly work: Pick<SessionFoldWork, 'fold_' | 'interrupted_' | 'pendingSteps_' | 'setInterruption_'>
  readonly folding: Pick<SessionFolding, 'inDomain_' | 'rebuildDomainEngine_' | 'rebuildDomainEngineNow_' | 'settledHistory_' | 'shownFolds_' | 'withDomainLock_'>
  readonly live: Pick<SessionLiveFolds, 'appendLive_' | 'foldRows_'>
  readonly earlier: Pick<SessionOwnBases, 'holdEarlier'>
  readonly refolding: Pick<SessionRefolding, 'flushDeferredFolds'>
  readonly peers: Pick<SessionPeerAccess, 'emitPeerFacts_'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'domainOfAll' | 'engines_' | 'privacyAt' | 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'closing_' | 'notifyChange_' | 'openBranches_' | 'whileOpen_'>
}

/** Writing commands, simulating them, and branches. */
export class SessionWriting {
  readonly #parts: SessionWritingParts

  constructor(parts: SessionWritingParts) {
    this.#parts = parts
  }

  /**
   * Offline-first authoring: the entry is signed at once with no network, folded here (`DomainFoldEngine`, provisional),
   * and queued for the next sync.
   */
  authorCommand(params: Omit<Parameters<typeof AuthorCommandFn>[1], 'domain'>): Promise<AuthoredWrite> {
    return this.#parts.life.whileOpen_(() => this.#parts.idle.requested_(async () => {
      const domain = this.#parts.domains.domainOfAll([params.topic, ...(params.more ?? []).map(({ topic }) => topic)])
      const write = (content = params.content): Promise<AuthoredWrite> => {
        const args = { ...params, domain, ...(content !== undefined ? { content } : {}) }
        return authoring.now !== null
          ? authoring.now.authorCommand(this.authoringAccess_, args)
          : authoring().then(m => m.authorCommand(this.authoringAccess_, args))
      }
      const engine = this.#parts.domains.engines_.get(domain), hash = engine?.programAt(params.topic), names = params.content ?? [], programs = this.#parts.modulePrograms
      // In a private domain the sealed copies go out of what this device keeps as private, and to a batch program of all that may not lie open
      const sealed = names.length > 0 && programs !== null && this.#parts.states.epochs(domain) !== null
      if (params.shown !== undefined) await this.#parts.laws.takeShown_(params.shown)
      return sealed ? write(await (await this.#parts.programs.ownContent_()).names(domain, names, params.authorTimeMs, hash !== undefined && isBatch(programs.get(hash, domain)))) : write()
    }))
  }

  /** Show a root that somebody signed for a source of the domain of `name`, with no command beside it. */
  authorSource(name: string, { shown, authorTimeMs }: { readonly shown: ShownWithKeys; readonly authorTimeMs?: number }): Promise<AuthoredWrite> {
    return this.#parts.life.whileOpen_(() => this.#parts.idle.requested_(async () => {
      await this.#parts.laws.takeShown_(shown)
      const { commitAuthored } = await authoring(), domain = this.#parts.domains.domainOf(name)
      return commitAuthored(this.authoringAccess_, domain, { at: authorTimeMs ?? this.#parts.times.nextAuthorTime(domain), commands: [], shown: shown.rows }, {})
    }))
  }

  /**
   * What a write would do, without making it: the entry is signed as `authorCommand` signs it and
   * folded into a candidate of the domain at this device's local cut (`openCandidate`), never
   * stored, sent or shown to the live engine. Returns each part's outcome and the states after it of
   * the topics in `states`. Like a write, it acts on its topics: the steps this replica left pending that
   * it rests on run first.
   */
  async simulateCommand(params: CandidateSimulationOptions & {
    readonly states?: readonly string[]
    readonly parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
  }): Promise<CommandSimulation> {
    return this.#parts.life.whileOpen_(async () => {
      if (params.shown !== undefined) await this.#parts.laws.takeShown_(params.shown)
      const topics = params.parts.map(p => p.topic), domain = this.#parts.domains.domainOfAll(topics)
      return this.#onFolded(domain, topics, params.signal, async pending => (await branches()).simulateCommand(this.#branchesAccess, { ...params, domain, trial: pending }))
    })
  }

  /** What `run` finds on this device's state of `domain`, once all that `topics` rest on is folded. `pending`: other entries wait. */
  #onFolded<T>(domain: string, topics: readonly string[], signal: AbortSignal | undefined, run: (pending: boolean) => Promise<T>): Promise<T> {
    return this.#parts.life.whileOpen_(async () => {
      await this.#parts.bases.arrived([domain], signal)
      if (this.#parts.work.pendingSteps_.has(domain)) await this.#parts.folding.withDomainLock_(domain, () => this.#parts.steps.actOnPending_(domain, this.#parts.steps.untilFolded_(domain, topics)))
      for (;;) {
        const pending = this.#parts.work.pendingSteps_.has(domain)
        try {
          return await run(pending)
        } catch (err) {
          // Its programs read another topic that waits
          if (!(err instanceof FoldInterruptedError) || err.reason !== 'fact-unfinished' || !await this.#parts.folding.withDomainLock_(domain, () => this.#parts.steps.actOnPending_(domain, once(topics)))) throw err
        }
      }
    })
  }

  /** `domain` as it will be once `drafts` are entries of their authors (log-drafts.ts). It stays as it is, whatever the log does meanwhile. */
  withDrafts(domain: string, drafts: readonly { readonly by: PrincipalId; readonly says: DraftSays }[]): Promise<DomainWithDrafts> {
    return this.#onFolded(domain, [...new Set(drafts.flatMap(d => d.says.commands.map(c => c.topic)))], undefined, async pending =>
      (await branches()).withDrafts(this.#branchesAccess, domain, drafts, pending))
  }

  /**
   * Make a write that perhaps changes nothing (`readOrWrite`): what it answers if its programs end soon and only read, or what `write` made of it. `write` authors
   * the same commands as the same request, dated `authorTimeMs`, with `running`: then the run that began here is the one of its fold too. It calls `sent` once the entry is stored.
   */
  readOrWrite<T>(params: CandidateSimulationOptions & {
    readonly parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
    readonly request: EntryRequest
    readonly authorTimeMs: number
  }, write: (sent: () => void) => Promise<T>): Promise<{ readonly read: CommandSimulation } | { readonly written: T }> {
    // No vote of this device closes past its date before it is out
    const writing = this.#parts.times.startWriting_(this.#parts.domains.domainOfAll(params.parts.map(p => p.topic)), params.authorTimeMs)
    return readOrWrite({ run: signal => this.simulateCommand({ ...params, signal }), reads: found => found.onlyRead, write: () => write(() => { writing.end() }), signal: params.signal })
      .finally(() => { writing.end() })
  }

  /**
   * An isolated candidate of a domain: a copy of this device's local cut (settled entries, then
   * pending ones) that writes fold onto apart from the live state. Each `simulate` signs its parts
   * as `authorCommand` would and folds them onto a fresh copy of the candidate's base, through the
   * same engine and programs as the log; nothing is stored, sent or shown to the live engine. The
   * base stays as it was when the candidate opened, whatever the log does meanwhile. With `after` it shows
   * what a change of the log's programs would do before anybody carries it out.
   */
  openCandidate(name = ROOT_TOPIC, options: CandidateOptions = {}): Promise<DomainCandidate> {
    return this.#parts.life.whileOpen_(async () => {
      await this.#parts.bases.arrived([this.#parts.domains.domainOf(name)])
      return (await branches()).openCandidate(this.#branchesAccess, this.#parts.domains.domainOf(name), options)
    })
  }

  /**
   * Open a stateful local in-memory branch over `domain`'s real `DomainFoldEngine`.
   * Runs real bindings, derivations (`chronolog:derive`), and `applyFrom` without mutating or
   * publishing to the parent log, and can reset/rebase onto the parent log's latest state, or onto
   * `base` (a past moment's engine, `branchBaseAt`) when it starts from one.
   */
  async openBranch(name = ROOT_TOPIC, options: SessionOpenBranchOptions = {}): Promise<SessionBranchEngine> {
    this.#parts.life.assertOpen_()
    await this.#parts.bases.arrived([this.#parts.domains.domainOf(name)])
    const branch = await (await branches()).openBranch(this.#branchesAccess, this.#parts.domains.domainOf(name), options)
    // The session closes it on `close` unless its holder did first
    const close = branch.close.bind(branch)
    branch.close = () => { this.#parts.life.openBranches_.delete(branch); close() }
    if (this.#parts.life.closing_ !== null) branch.close()
    this.#parts.life.assertOpen_()
    this.#parts.life.openBranches_.add(branch)
    return branch
  }

  readonly #pseudonymIds = new WeakMap<Uint8Array, Uint8Array>()

  /** The pseudonym this member hides behind in an epoch, or null: it was given none. Its key is learned here, since it goes out beside what it signs. */
  #pseudonymFor(group: string, epoch: string): { readonly seed: Uint8Array; readonly by: Uint8Array } | null {
    const seed = this.#parts.keyring.pseudonymSeeds_.get(`${group}@${epoch}`)
    if (seed === undefined) return null
    let by = this.#pseudonymIds.get(seed)
    if (by === undefined) {
      const key = mldsa65PublicKeyFromSeedSync(seed)
      this.#parts.keys.add(key)
      this.#pseudonymIds.set(seed, by = principalIdSync(key))
    }
    return { seed, by }
  }

  fork(options: SessionForkOptions): Promise<SessionForkResult> {
    return this.#parts.life.whileOpen_(async () => (await branches()).fork(this.#branchesAccess, options))
  }

  /**
   * Fold a named fork base (`ForkBase`) from the entries this device holds, as a participant checks
   * the base a child log says it forked from. `missing`: this device does not hold exactly its tail
   * (sync, then ask again). Throws `FORK_BASE_NOT_FINAL_HERE` / `FORK_BASE_NOT_HELD` when its final
   * prefix cannot be replayed here.
   */
  async foldForkBase(base: ForkBase): Promise<{ readonly kind: 'folded'; readonly engine: DomainFoldEngine } | { readonly kind: 'missing' }> {
    if (!this.#parts.domains.specs_.has(base.domain)) throw new Error(`SESSION_UNKNOWN_DOMAIN:${base.domain}`)
    const { foldForkBase, heldForkBaseTail } = await branches(), tail = heldForkBaseTail(this.#branchesAccess, base)
    if (tail === null) return { kind: 'missing' }
    return { kind: 'folded', engine: await foldForkBase(this.#branchesAccess, base, tail) }
  }

  #branchesAccessView?: LogSessionBranchesAccess

  get #branchesAccess(): LogSessionBranchesAccess {
    if (this.#branchesAccessView !== undefined) return this.#branchesAccessView
    const parts = this.#parts
    return this.#branchesAccessView = {
      genesis: parts.genesis,
      readyFor: entries => parts.laws.readyFor_(entries),
      domainSpecs: parts.domains.specs_,
      syncBindings: (...args) => parts.programs.syncBindings_(...args),
      flushDeferredFolds: (...args) => parts.refolding.flushDeferredFolds(...args),
      engines: parts.domains.engines_,
      domainOf: name => parts.domains.domainOf(name),
      hasTopic: name => parts.reads.hasTopic(name),
      keyOf: parts.keyOf,
      wantKeys: (...args) => parts.keyring.wantKeys(...args),
      modulePrograms: parts.modulePrograms,
      programFor: (...args) => parts.programs.programFor_(...args),
      carryOut: async (engine, a) => {
        if (a.relation !== 'bind' && a.relation !== 'rebind') return null
        const bound = parts.authority.view_?.latest().registers.bindingsOf(a.topics)[0]
        if ((a.relation === 'rebind' && bound === undefined) || parts.domains.domainOf(a.topics[0]!) !== engine.domain) return null
        const made = await (await parts.batches.batchCalls_()).carryOut(engine, a, engine.domain, a.relation === 'bind' ? undefined : bound)
        return 'ok' in made ? made.reason : null
      },
      queryEngine: (...args) => parts.reads.queryEngine_(...args),
      captureSnapshot: () => parts.reads.captureSnapshot(),
      queryAtSnapshot: (...args) => parts.reads.queryAtSnapshot(...args),
      needAtSnapshot: (...args) => parts.reads.needAtSnapshot(...args),
      commitmentParts: engines => parts.roots.computeCommitmentParts_(engines),
      now: parts.now,
      getGroupKey: (...args) => parts.keyring.getGroupKey(...args),
      identity: parts.identity,
      mayWriteIn: (...args) => parts.guests.mayWriteIn_(...args),
      get authorityView() { return parts.authority.view_ },
      get privateContentBridge() { return parts.tables.privateContentBridge },
      logId: parts.logId,
      guestCredentialNotes: spec => parts.guests.guestCredentialNotes_(spec),
      abortable: parts.claims.abortable_,
      fold: (...args) => parts.work.fold_(...args),
      foldRows: (...args) => parts.live.foldRows_(...args),
      trialOf: (...args) => parts.programs.trialOf_(...args),
      ensureDerivations: (...args) => parts.claims.ensureDerivations_(...args),
      deriveOptions: parts.deriveOptions,
      get derivations() { return parts.claims.derivations_ },
      fetchContentInto: (...args) => parts.content.fetchContentInto_(...args),
      fetchForRun: (...asked) => parts.claims.fetchForRun_(...asked),
      blobOf: (...args) => parts.content.blobOf_(...args),
      latestAnswer: fn => parts.tables.latestAnswer_(fn),
      buildsFor: (domain, names) => parts.claims.buildsFor_(domain, names),
      programs: parts.programs.programs_,
      initialBindings: parts.programs.initialBindings_,
      settledHistory: parts.folding.settledHistory_,
      baseEngine: domain => parts.programs.baseEngine_(domain),
      claimed: parts.claimed,
      triedContent: async (...asked) => (await parts.programs.ownContent_()).tried(...asked),
      startsAfter: domain => parts.bases.startsAfter(domain),
      holdEarlier: domain => parts.earlier.holdEarlier(domain),
      checkpointBaseOf: domain => parts.bases.checkpointBaseOf(domain),
      finalThroughMs: domain => parts.decisions.workedOut_(domain)?.finalThroughMs ?? null,
      provisionalFacts: domain => parts.folding.shownFolds_.get(domain)?.provisional ?? [],
      entriesOf: domain => parts.entries.known.get(domain) ?? new Map(),
      groupKeys: parts.keyring.groupKeys_,
      get host() { return parts.host.host },
      noteHostHolds: hashes => { for (const h of hashes) parts.host.at_.holds.add(h) },
      familyRootIfCopy: (...args) => parts.standing.familyRootIfCopy_(...args),
    }
  }

  #authoringAccessView?: LogSessionAuthoringAccess

  get authoringAccess_(): LogSessionAuthoringAccess {
    if (this.#authoringAccessView !== undefined) return this.#authoringAccessView
    const parts = this.#parts
    return this.#authoringAccessView = {
      keyOf: parts.keyOf,
      domainSpecs: parts.domains.specs_,
      now: parts.now,
      wantKeys: ids => parts.keyring.wantKeys(ids),
      keepKeys: ids => { for (const id of ids) parts.keys.add(parts.keyOf(id)!) },
      getGroupKey: (...args) => parts.keyring.getGroupKey(...args),
      sealsAt: (...args) => parts.keyring.sealsAt_(...args),
      get authorityView() { return parts.authority.view_ },
      mayWriteIn: (...args) => parts.guests.mayWriteIn_(...args),
      guestCredentialNotes: spec => parts.guests.guestCredentialNotes_(spec),
      identity: parts.identity,
      logId: parts.logId,
      creator: () => parts.genesis.creator,
      get service() { return parts.host.host },
      get online() { return parts.host.online },
      withDomainLock: (...args) => parts.folding.withDomainLock_(...args),
      writing: (domain, at) => parts.times.startWriting_(domain, at, parts.now() + CLOCK_NOISE_MS),
      ownWrite: (domain, factId, origin) => parts.own.noteOwnWrite_(domain, factId, origin),
      learnKey: publicKey => { parts.keys.add(publicKey) },
      claimed: parts.claimed,
      claimFacts: parts.claims.claimFacts_,
      ranAlready: (domain, entry) => ranAlready(parts.claims.derivationAccess_, domain, entry),
      rebuildDomainEngineNow: domain => parts.folding.rebuildDomainEngineNow_(domain),
      appendLive: (domain, entry) => parts.live.appendLive_(domain, entry, entry.id),
      coverAuthority: (domain, atMs) => parts.authority.authorityReplay_ === null && parts.authority.lacksHistory_(domain) !== 'fold' && atMs >= (parts.authority.view_?.startsAtMs ?? Number.NEGATIVE_INFINITY) ? undefined : parts.authority.coverAuthority_([domain], atMs),
      inDomain: (...args) => parts.folding.inDomain_(...args),
      entries: parts.entries,
      actOnPending: (domain, until) => parts.steps.actOnPending_(domain, until),
      pendingSteps: parts.work.pendingSteps_,
      interruptedFolds: parts.work.interrupted_,
      engines: parts.domains.engines_,
      syncBindings: (...args) => parts.programs.syncBindings_(...args),
      fold: (...args) => parts.work.fold_(...args),
      setInterruption: (...args) => parts.work.setInterruption_(...args),
      liveFold: parts.folding.shownFolds_,
      store: parts.store,
      rebuildDomainEngine: (...args) => parts.folding.rebuildDomainEngine_(...args),
      outboxWriter: parts.outbox.writers_?.id,
      pendingOutbox: parts.outbox.pendingOutbox_,
      notifyChange: (...args) => parts.life.notifyChange_(...args),
      writesUnsent: (...args) => parts.own.writesUnsent_(...args),
      storing: parts.outbox.storing_,
      notifyAuthored: (domain, factIds) => {
        // A write dated above every quiet bound needs no verifier call (no vote can list it yet)
        for (const factId of factIds) {
          const t = parts.entries.known.get(domain)?.get(factId)?.head.at
          if (t !== undefined && t !== null) parts.decisions.verifiers_.noteAuthored(domain, parts.own.copiesOf_(domain, [factId]), t)
        }
        // A write dated behind a closed window is refused at once (it never folds), as every replica will
        const decisions = parts.decisions.decide_(domain)?.decisions
        if (factIds.some(id => decisions?.get(id) === 'refused')) void parts.folding.rebuildDomainEngine_(domain)
        const heldBack = parts.own.heldBackWrites_(domain)
        if (heldBack.size > 0) parts.own.heldBack_.set(domain, heldBack)
        const out = factIds.filter(id => !heldBack.has(id))
        if (out.length > 0) parts.peers.emitPeerFacts_({ domain, copies: parts.own.copiesOf_(domain, out), source: 'author' })
      },
      authorNow: domain => parts.times.authorNow_(domain),
      privacyAt: (domain, position) => parts.domains.privacyAt(domain, position),
      assertAfterGenesis: authorTimeMs => parts.times.assertAfterGenesis_(authorTimeMs),
      assertBoundAt: (domain, topics, authorTimeMs) => parts.times.assertBoundAt_(domain, topics, authorTimeMs),
      pseudonymFor: (...args) => this.#pseudonymFor(...args),
      modulePrograms: parts.modulePrograms,
      get hostHolds() { return parts.host.at_.holds },
      publishContent: (...args) => parts.publishing.publishContent(...args),
    }
  }
}

/** What `LogSession` hands on to `SessionWriting`. */
export type SessionWritingCalls = Pick<SessionWriting, 'authorCommand' | 'authorSource' | 'simulateCommand' | 'withDrafts' | 'readOrWrite' | 'openCandidate' | 'openBranch' | 'fork' | 'foldForkBase'>
