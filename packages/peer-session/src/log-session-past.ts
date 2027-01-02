import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionClaims } from './log-session-claims.js'
import type { SessionDecisions } from './log-session-decisions.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionRoots } from './log-session-roots.js'
import type { SessionStatus } from './log-session-status.js'
import type { LogCheckpointBase } from './log-session-store.js'
import type { SessionTables } from './log-session-tables.js'
import type { LogMomentSnapshot, LogMomentTarget } from './log-session-types.js'
import type { BranchBase, PastReads } from './past-reads.js'

/** What `SessionPast` uses of the session. */
export interface SessionPastParts extends Pick<SessionBase, 'deriveOptions' | 'entries' | 'genesis' | 'identity' | 'logId' | 'meter' | 'modulePrograms' | 'states'> {
  readonly claims: Pick<SessionClaims, 'claimAllowed' | 'derivationClaims' | 'derivations' | 'ensureDerivations' | 'fetchClaimNodes'>
  readonly tables: Pick<SessionTables, 'answers'>
  readonly programs: Pick<SessionPrograms, 'freshEngine' | 'registerStatePrograms' | 'startFrom' | 'syncBindings'>
  readonly authority: Pick<SessionAuthority, 'coverAuthority' | 'view'>
  readonly bases: Pick<SessionBases, 'checkpointBases'>
  readonly roots: Pick<SessionRoots, 'computeCommitmentParts'>
  readonly lanes: Pick<SessionBatchLanes, 'laneRecord' | 'laneSegments'>
  readonly decisions: Pick<SessionDecisions, 'byDomain'>
  readonly status: Pick<SessionStatus, 'evidenceOf'>
  readonly folding: Pick<SessionFolding, 'laneRows' | 'settledEngines' | 'settledHistory'>
  readonly live: Pick<SessionLiveFolds, 'foldRows' | 'foldedAlike' | 'folding' | 'liveFolds' | 'liveStanding' | 'liveStands' | 'withdrawnAsIn' | 'withdrawnNow'>
  readonly earlier: Pick<SessionOwnBases, 'domainOfFact' | 'holdEarlier' | 'holdFact' | 'startedOwn'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'engines' | 'specs'>
}

/** Reads of a past moment. */
export class SessionPast {
  readonly #parts: SessionPastParts

  constructor(parts: SessionPastParts) {
    this.#parts = parts
  }

  // --- Reads of the past: folded lazily, never running a guest step ---

  /** Published checkpoints kept as starting points for reads of the past, by domain, oldest first. */
  readonly pastCheckpoints = new Map<string, LogCheckpointBase[]>()

  pastReads: PastReads | null = null
  /** Loaded with the first read of the past. */
  async past(): Promise<PastReads> {
    const { PastReads } = await import(/*! @chronolog-lazy */ './past-reads.js')
    return this.pastReads ??= new PastReads({
      session: { logId: this.#parts.logId, identity: this.#parts.identity, holdFact: id => this.#parts.earlier.holdFact(id), holdEarlier: name => this.#parts.earlier.holdEarlier(name) }, entries: this.#parts.entries, states: this.#parts.states, costs: this.#parts.meter, programs: this.#parts.modulePrograms, derive: this.#parts.deriveOptions, answers: this.#parts.tables.answers,
      specs: this.#parts.domains.specs, engines: this.#parts.domains.engines, bases: this.#parts.bases.checkpointBases, published: this.pastCheckpoints, startedOwn: this.#parts.earlier.startedOwn, decisions: this.#parts.decisions.byDomain,
      settledEngines: this.#parts.folding.settledEngines, settledHistory: this.#parts.folding.settledHistory, liveFolds: this.#parts.live.liveFolds, folding: this.#parts.live.folding,
      view: () => this.#parts.authority.view, createdAtMs: () => this.#parts.genesis.createdAtMs,
      derivations: async () => { await this.#parts.claims.ensureDerivations(); return { module: this.#parts.claims.derivations!, claims: this.#parts.claims.derivationClaims! } },
      claimAllowed: claim => this.#parts.claims.claimAllowed(claim), fetchClaimNodes: (...args) => this.#parts.claims.fetchClaimNodes(...args),
      coverAuthority: (...args) => this.#parts.authority.coverAuthority(...args), domainOfFact: id => this.#parts.earlier.domainOfFact(id),
      laneRecord: domain => this.#parts.lanes.laneRecord(domain), laneRows: (...args) => this.#parts.folding.laneRows(...args), hasLanes: domain => this.#parts.lanes.laneSegments(domain) !== null,
      withdrawnNow: domain => this.#parts.live.withdrawnNow(domain), withdrawnAsIn: (...args) => this.#parts.live.withdrawnAsIn(...args),
      foldedAlike: (...args) => this.#parts.live.foldedAlike(...args), liveStanding: (...args) => this.#parts.live.liveStanding(...args), liveStands: (...args) => this.#parts.live.liveStands(...args),
      freshEngine: domain => this.#parts.programs.freshEngine(domain), syncBindings: (...args) => this.#parts.programs.syncBindings(...args), startFrom: (...args) => this.#parts.programs.startFrom(...args),
      registerStatePrograms: (...args) => this.#parts.programs.registerStatePrograms(...args), foldRows: (...args) => this.#parts.live.foldRows(...args),
      evidenceOf: (...args) => this.#parts.status.evidenceOf(...args), commitmentParts: (...args) => this.#parts.roots.computeCommitmentParts(...args),
    })
  }

  /**
   * A read of the state at a past moment: just after entry `factId` in this device's fold order, or
   * at time `atMs` (after every entry at or before it). Each domain is folded from the nearest engine
   * this device kept, its checkpoint or genesis, with the answers it recorded and the claims it
   * trusts: no guest step runs, a claimed step stays a claim, and a step neither answers shows as
   * pending (its domain stops before it). Content an entry needs is fetched as the fold asks for it.
   * The snapshot commits to the authority and bindings as of the moment, and not to local views,
   * so it equals what a replica that folded exactly up to the moment would show.
   *
   * Refuses with `TIME_TRAVEL_UNKNOWN_FACT` (no such entry here), `TIME_TRAVEL_BEFORE_HISTORY`
   * (before the log, or before a domain's checkpoint: that history is not held here) and
   * `TIME_TRAVEL_NO_ACCESS` (the entry is in a private domain this device could not read then, or
   * cannot now: `access` says which). Other private domains it cannot read are left out (`withheld`).
   */
  async snapshotAt(target: LogMomentTarget): Promise<LogMomentSnapshot> { return (await this.past()).snapshotAt(target) }

  /**
   * A branch's base at a past moment: `domain` just after entry `factId`, folded as `snapshotAt`
   * folds it (nothing runs), with the log's own programs and latest bindings again, so the branch
   * runs as one from now does; and the fork base naming it (`ForkBase`: the final prefix through
   * a time every entry of which is at or before the moment, then the tail through it), which every
   * participant of a shared branch folds alike. Refuses as `snapshotAt` does, and with
   * `BRANCH_AT_PENDING` when a step at or before the moment cannot be answered without running it.
   */
  async branchBaseAt(name: string, target: { readonly factId: string }): Promise<BranchBase> {
    const domain = this.#parts.domains.domainOf(name)
    return (await this.past()).branchBaseAt(domain, target)
  }
}

/** What `LogSession` hands on to `SessionPast`. */
export type SessionPastCalls = Pick<SessionPast, 'snapshotAt' | 'branchBaseAt'>
