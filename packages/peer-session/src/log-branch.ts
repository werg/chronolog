import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
import type { CommandOutcomeRecord, DomainFoldState, EntryExpectation, Lacks, TopicCommands } from '@chronolog/kernel'
import type { DomainLogGenesis } from './log-session.js'
import type { ContentAddressedStore } from '@chronolog/records'
import type { StateSnapshot } from './log-session-types.js'
import type { LogAsking, LogContent, LogOperation, LogPlaceView, LogSimulation, LogSubmission, NamedStates } from './log-application.js'

export type LogBranchUpdate = LogSubmission['updates'][number]
/** What one update of a simulated or branch write came to. */
export interface LogBranchOutcome {
  readonly topic: string
  readonly command: string | null
  readonly outcome: 'accepted' | 'rejected'
  readonly reason: string | null
  /** The right that was missing, where that is why. */
  readonly lacks?: Lacks
  readonly fuel: number
  /** What the command returned as its `result`, while its topic keeps it. */
  readonly result?: unknown
  /**
   * What its program sent to other topics, as the fold handed it on. A simulation and a local branch's `submit` say it. Nothing keeps it, so
   * a write in a log (a shared branch has one too) and a branch's `pending` don't have it.
   */
  readonly applies?: readonly TopicCommands[]
}

/** One submission accepted on a branch and not yet published back onto the parent log. */
export interface LogBranchEntry {
  /** Its first entry on the branch, retained when replay produces another one. */
  readonly originalFactId?: string
  readonly factId: string
  readonly submission: Pick<LogSubmission, 'updates' | 'authorTimeMs' | 'expects' | 'content'>
  readonly outcomes: readonly LogBranchOutcome[]
}

/** Result of submitting one command/update batch onto a branch. */
export interface LogBranchSubmitResult {
  /** `null`: it only read, on a shared branch, so there is no entry. */
  readonly factId: string | null
  readonly accepted: boolean
  /** Whether the branch has it now: it was accepted, and it did not only read (`mayOnlyRead`). */
  readonly stored: boolean
  readonly outcomes: readonly LogBranchOutcome[]
  /** The topics that `states` of the submission named, as they are after it. */
  readonly states: Readonly<Record<string, unknown>>
}

/** One entry that rejected when rebasing a local branch onto a newer parent log cut. */
export interface LogBranchConflict {
  readonly entry: LogBranchEntry
  readonly outcomes: readonly LogBranchOutcome[]
}

/** One CAS node exported from a branch's local CAS overlay for explicit promotion or packaging. */
export interface LogBranchExportedCasNode {
  readonly hash: string
  readonly bytes: Uint8Array
  readonly partition: 'public' | 'private'
}

/** Bounds for `branch.exportCas(roots, options)`. */
export interface LogBranchExportCasOptions {
  readonly maxNodes?: number
  readonly maxBytes?: number
  /** Allow reading local overlay CAS nodes on a private domain (preserves `'private'` partition; default false). */
  readonly allowPrivate?: boolean
}

/** Outcome of rebasing a local branch onto the parent log's current state. */
export interface LogBranchRebaseResult {
  readonly rebased: number
  readonly conflicts: readonly LogBranchConflict[]
}

/** Summary of one locally persisted private branch stored in this device's `BytesStore`. */
export interface PersistedBranchSummary {
  readonly id: string
  readonly domain: string
  readonly entryCount: number
  readonly updatedAtMs: number
}

export interface LogBranchOptions {
  /** A topic of the domain to branch; by default the root. */
  readonly topic?: string
  /**
   * `false` (default): local in-memory branch over a clone of the real `DomainFoldEngine`
   * (zero host writes, zero RTT; real bindings, derivations, `applyFrom`, and claim policy).
   * `true`: shared branch backed by a child log on the host with O(1) CAS state sharing;
   * other participants join via `app.joinBranch(branch.genesis)`.
   */
  readonly shared?: boolean
  /** Local-only scratch writes go to a disposable CAS overlay; no parent publication. Defaults to not following. */
  readonly scratchpad?: boolean
  /**
   * Persist this private local branch durably in the device's `BytesStore` under the given branch
   * ID (`[A-Za-z0-9._-]{1,64}`). Survives reloads with O(1) fold snapshot restore and a durable
   * isolated CAS overlay; never published to the remote log or gossiped to peers until `publish()`.
   * Defaults `follow` to `false`. Refuses `shared: true` and `at`.
   */
  readonly persist?: string
  /**
   * Automatically rebase a local branch when the parent log advances (default: `true` for
   * ephemeral non-scratchpad local branches; `false` for `scratchpad`, `persist`, and `at`).
   * Ignored for shared branches (which sync directly through their child log).
   */
  readonly follow?: boolean
  /**
   * Start from a past moment: the domain just after this write in this device's fold order
   * (`LogApplicationSession.readViewAt`), folded without running anything. Such a branch does not
   * follow the log (`follow: true` is refused) and a rebase returns it to that moment. Refuses as
   * `readViewAt` does, and with `BRANCH_AT_PENDING` when a step there was never answered here.
   */
  readonly at?: { readonly factId: string }
  /** Called whenever an automatic or manual rebase completes on a local branch. */
  readonly onRebase?: (result: LogBranchRebaseResult) => void
}

/**
 * A live branch over a log's real fold engine — private ephemeral (in-memory), private persisted
 * (durable locally in `BytesStore`, never pushed to host/peers), or shared ephemeral (a child log
 * participants join). Uses the log's real bindings, derivations (`chronolog:derive`), `applyFrom`,
 * and claim policy; nothing touches the parent log until `publish()` promotes entries back.
 */
export interface LogBranch {
  readonly domain: string
  readonly shared: boolean
  /** `true` when this branch is durably persisted in local `BytesStore` (`options.persist`). */
  readonly persisted: boolean
  /** Durable branch ID when `persisted === true`. */
  readonly persistId?: string
  /** Present for shared branches: pass to `peerApp.joinBranch(branch.genesis)` to collaborate. */
  readonly genesis?: DomainLogGenesis
  /** Present for shared branches: the child log's ID. */
  readonly logId?: string
  /** Uncommitted accepted submissions currently held on this branch. */
  readonly pending: readonly LogBranchEntry[]
  /**
   * Run an update batch on the branch using the real reducers, derivations, and `applyFrom`. With
   * `signal`, as for `LogApplicationSession.submit`: an abort rejects it with the signal's reason, at
   * once for a one-shot run on a run lane (`derive.runLane`), and the branch keeps nothing of the
   * batch (no pending entry, no state change). `content` declares what its programs may read beyond
   * the references its updates carry, as for a log write (a CAS-staged `writeTree` names its files so).
   * With `mayOnlyRead`, one that changed nothing leaves no entry.
   */
  submit(submission: Pick<LogSubmission, 'updates' | 'authorTimeMs' | 'expects' | 'content' | 'signal'> & Partial<Pick<LogAsking, 'mayOnlyRead'>> & NamedStates): Promise<LogBranchSubmitResult>
  /** Convenience single-topic write on the branch (mirrors `app.write`). */
  write(topic: string, command: string, input: unknown, options?: { readonly authorTimeMs?: number }): Promise<LogBranchSubmitResult>
  /** Query a topic against the branch's current state. */
  query<T = unknown>(topic: string, input?: unknown): Promise<T>
  /** A topic's state on the branch. */
  topic<T = unknown>(name: string): T | undefined
  /** The branch as it is now, for several reads that belong together. It shows the topics of the branch's domain; programs that read other domains see them as they were then. */
  readView(): Promise<LogPlaceView>
  /** Content for the branch's writes. A local branch keeps what is put here to itself until `publish` (content for a private domain goes to the log, encrypted), and reads what its programs wrote. */
  readonly content: Pick<LogContent, 'put' | 'get' | 'has'>
  /**
   * Preview a submission against the branch's current state without keeping its mutations. `signal`: as for `submit`.
   * On a local branch, with an `authorTimeMs`, the identical `submit` that follows is the entry this ran, so its
   * run, step ids and state are the ones previewed, and a second preview of it agrees.
   */
  simulate(submission: Pick<LogSubmission, 'updates' | 'authorTimeMs' | 'expects' | 'content' | 'signal'> & NamedStates): Promise<LogSimulation>
  /** Local only. Successive previews build on accepted batches at one snapshot.
   * Close the preview to release the snapshot. No journal or notifications. */
  openPreview?(): Promise<Pick<LogBranch, 'submit' | 'close'>>
  /** Hear of changes of the branch (local submits, rebases, or shared-branch syncs). */
  onChange(listener: () => void): () => void
  /** Rebase a local branch onto the parent log's current state (or sync a shared branch). */
  rebase(): Promise<LogBranchRebaseResult>
  /**
   * Shared only. Let a member of the parent into the branch (needs `admit` there, which whoever opened it has), with the keys of its private domains.
   * Then `joinBranch(branch.genesis)` works for them.
   */
  admit?(principalHex: string, role?: string): Promise<void>
  /**
   * Roll back a local branch to the first `toIndex` pending entries (`0 <= toIndex <= pending.length`),
   * refolding cleanly from the parent base and persisting the rolled-back state.
   */
  rollback(toIndex: number): Promise<void>
  /** Clear all local pending entries, reset state to the parent base, and clear local CAS overlay. */
  reset(): Promise<void>
  /**
   * Cherry-pick pending entries back onto the parent log (all entries, or the given indices).
   * Promotes any locally created overlay CAS nodes before submitting and removes each entry only
   * after the parent accepts it.
   */
  publish(options?: { readonly indices?: readonly number[] }): Promise<readonly LogOperation[]>
  /**
   * Read-only bounded export of reachable public CAS nodes for explicit opt-in promotion (for
   * example, transferring a locally executed checkpoint DAG before `spawn({ initialCheckpointRoot })`).
   * Never mutates the parent CAS or publishes branch entries.
   */
  exportCas?(roots: readonly string[], options?: LogBranchExportCasOptions): Promise<readonly LogBranchExportedCasNode[]>
  /** Unsubscribe and release in-memory resources (persisted branches retain their stored state). */
  close(): Promise<void>
  /** Close the branch and permanently wipe its persisted local state and CAS overlay (if persisted). */
  destroy(): Promise<void>
}

/** What a caller reads and writes through, whether that is the log (`LogApplicationSession`) or a branch of it. */
export interface LogPlace {
  query<T = unknown>(topic: string, input?: unknown): Promise<T>
  readView(): Promise<LogPlaceView>
  /** On the log it is sent; on a branch it is done when this resolves. `stored: false`: nothing came of it but an answer. */
  submit(submission: Pick<LogSubmission, 'updates' | 'authorTimeMs' | 'expects' | 'content' | 'signal'> & Partial<Pick<LogAsking, 'mayOnlyRead'>>): Promise<{ readonly stored: boolean }>
  simulate(submission: Pick<LogSubmission, 'updates' | 'authorTimeMs' | 'expects' | 'content' | 'signal'> & NamedStates): Promise<LogSimulation>
  onChange(listener: () => void): () => void
  readonly content: Pick<LogContent, 'get' | 'has'>
}

/** Low-level stateful local branch engine exposed by `LogSession.openBranch`. */
export interface SessionBranchEngine {
  readonly domain: string
  topicState(topic: string): unknown
  query(topic: string, input: unknown): Promise<unknown>
  /** What it holds now, and reads of just that, whatever is written to it later. */
  view(): { readonly snapshot: StateSnapshot; readonly cas: ContentAddressedStore; readonly query: (topic: string, input: unknown) => Promise<unknown>; readonly needOf: (topic: string, command: string) => Promise<string | null> }
  /** Where its programs read and write content. */
  readonly cas: ContentAddressedStore | undefined
  apply: (
    parts: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[],
    options?: { readonly authorTimeMs?: number; readonly expects?: readonly EntryExpectation[]; readonly content?: readonly string[]; readonly signal?: AbortSignal; readonly states?: readonly string[]; readonly mayOnlyRead?: boolean },
  ) => Promise<{
    readonly factId: string
    readonly accepted: boolean
    /** Whether the head moved on to it. */
    readonly stored: boolean
    readonly outcomes: readonly CommandOutcomeRecord[]
    readonly topicStates: Readonly<Record<string, unknown>>
  }>
  simulate: SessionBranchEngine['apply']
  openPreview(): SessionBranchEngine['apply']
  resetToParent(): Promise<void>
  exportState(): DomainFoldState
  importState(state: DomainFoldState): boolean
  promoteCasToParent(): Promise<number>
  clearOverlay(): Promise<void>
  exportCas?(roots: readonly string[], options?: LogBranchExportCasOptions): Promise<readonly LogBranchExportedCasNode[]>
  close(): void
}

export function mapBranchOutcomes(
  parts: readonly { readonly command: string }[],
  outcomes: readonly CommandOutcomeRecord[],
): readonly LogBranchOutcome[] {
  return outcomes.map((o, i) => ({
    topic: o.topic,
    command: parts[i]?.command ?? null,
    outcome: o.status === 'accepted' ? 'accepted' : 'rejected',
    reason: o.status === 'accepted' ? null : (o.reason ?? o.status),
    ...(o.lacks === undefined ? {} : { lacks: o.lacks }),
    fuel: o.totalFuel,
    ...(o.result !== undefined ? { result: o.result } : {}),
    ...(o.applies !== undefined ? { applies: o.applies } : {}),
  }))
}

/** The command a fact carries: the update's own, else its input's `command` (definition routes). */
export function commandOfUpdate(u: LogBranchUpdate): string {
  const named = (u.input as { command?: unknown } | null)?.command
  return u.command ?? (typeof named === 'string' && named.length > 0 ? named : 'update')
}

/** sha256 over a fork base's tail entry ids, in authored order (`ForkBase.tailDigest`). */
export function forkBaseTailDigest(factIds: readonly string[]): string {
  return bytesToHex(sha256Sync(utf8(`chronolog/fork-base-tail/v1\n${factIds.join('\n')}`)))
}

/** A topic state's digest, as fork participants compare the base they replayed with the child's bindings. */
export function forkStateDigest(state: unknown): string {
  return bytesToHex(sha256Sync(encodeKernelCbor(state ?? null)))
}
