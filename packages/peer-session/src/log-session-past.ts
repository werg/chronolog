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
  readonly claims: Pick<SessionClaims, 'claimAllowed_' | 'derivationClaims_' | 'derivations_' | 'ensureDerivations_' | 'fetchClaimNodes_'>
  readonly tables: Pick<SessionTables, 'answers_'>
  readonly programs: Pick<SessionPrograms, 'freshEngine_' | 'registerStatePrograms_' | 'startFrom_' | 'syncBindings_'>
  readonly authority: Pick<SessionAuthority, 'coverAuthority_' | 'view_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_'>
  readonly roots: Pick<SessionRoots, 'computeCommitmentParts_'>
  readonly lanes: Pick<SessionBatchLanes, 'laneRecord_' | 'laneSegments_'>
  readonly decisions: Pick<SessionDecisions, 'byDomain_'>
  readonly status: Pick<SessionStatus, 'evidenceOf_'>
  readonly folding: Pick<SessionFolding, 'laneRows_' | 'settledEngines_' | 'settledHistory_'>
  readonly live: Pick<SessionLiveFolds, 'foldRows_' | 'foldedAlike_' | 'folding_' | 'liveFolds_' | 'liveStanding_' | 'liveStands_' | 'withdrawnAsIn_' | 'withdrawnNow_'>
  readonly earlier: Pick<SessionOwnBases, 'domainOfFact_' | 'holdEarlier' | 'holdFact' | 'startedOwn_'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'engines_' | 'specs_'>
}

/** Reads of a past moment. */
export class SessionPast {
  readonly #parts: SessionPastParts

  constructor(parts: SessionPastParts) {
    this.#parts = parts
  }

  // --- Reads of the past: folded lazily, never running a guest step ---

  /** Published checkpoints kept as starting points for reads of the past, by domain, oldest first. */
  readonly pastCheckpoints_ = new Map<string, LogCheckpointBase[]>()

  pastReads_: PastReads | null = null
  /** Loaded with the first read of the past. */
  async past_(): Promise<PastReads> {
    const { PastReads } = await import(/*! @chronolog-lazy */ './past-reads.js')
    return this.pastReads_ ??= new PastReads({
      session: { logId: this.#parts.logId, identity: this.#parts.identity, holdFact: id => this.#parts.earlier.holdFact(id), holdEarlier: name => this.#parts.earlier.holdEarlier(name) }, entries: this.#parts.entries, states: this.#parts.states, costs: this.#parts.meter, programs: this.#parts.modulePrograms, derive: this.#parts.deriveOptions, answers: this.#parts.tables.answers_,
      specs: this.#parts.domains.specs_, engines: this.#parts.domains.engines_, bases: this.#parts.bases.checkpointBases_, published: this.pastCheckpoints_, startedOwn: this.#parts.earlier.startedOwn_, decisions: this.#parts.decisions.byDomain_,
      settledEngines: this.#parts.folding.settledEngines_, settledHistory: this.#parts.folding.settledHistory_, liveFolds: this.#parts.live.liveFolds_, folding: this.#parts.live.folding_,
      view: () => this.#parts.authority.view_, createdAtMs: () => this.#parts.genesis.createdAtMs,
      derivations: async () => { await this.#parts.claims.ensureDerivations_(); return { module: this.#parts.claims.derivations_!, claims: this.#parts.claims.derivationClaims_! } },
      claimAllowed: claim => this.#parts.claims.claimAllowed_(claim), fetchClaimNodes: (...args) => this.#parts.claims.fetchClaimNodes_(...args),
      coverAuthority: (...args) => this.#parts.authority.coverAuthority_(...args), domainOfFact: id => this.#parts.earlier.domainOfFact_(id),
      laneRecord: domain => this.#parts.lanes.laneRecord_(domain), laneRows: (...args) => this.#parts.folding.laneRows_(...args), hasLanes: domain => this.#parts.lanes.laneSegments_(domain) !== null,
      withdrawnNow: domain => this.#parts.live.withdrawnNow_(domain), withdrawnAsIn: (...args) => this.#parts.live.withdrawnAsIn_(...args),
      foldedAlike: (...args) => this.#parts.live.foldedAlike_(...args), liveStanding: (...args) => this.#parts.live.liveStanding_(...args), liveStands: (...args) => this.#parts.live.liveStands_(...args),
      freshEngine: domain => this.#parts.programs.freshEngine_(domain), syncBindings: (...args) => this.#parts.programs.syncBindings_(...args), startFrom: (...args) => this.#parts.programs.startFrom_(...args),
      registerStatePrograms: (...args) => this.#parts.programs.registerStatePrograms_(...args), foldRows: (...args) => this.#parts.live.foldRows_(...args),
      evidenceOf: (...args) => this.#parts.status.evidenceOf_(...args), commitmentParts: (...args) => this.#parts.roots.computeCommitmentParts_(...args),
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
  async snapshotAt(target: LogMomentTarget): Promise<LogMomentSnapshot> { return (await this.past_()).snapshotAt(target) }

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
    return (await this.past_()).branchBaseAt(domain, target)
  }
}

/** What `LogSession` hands on to `SessionPast`. */
export type SessionPastCalls = Pick<SessionPast, 'snapshotAt' | 'branchBaseAt'>
