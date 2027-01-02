import type { AskingRight } from './asked-right.js'
import type { DomainReadEvidence, LogMoment, LogMomentCost } from './log-session-types.js'
import type { LogChangeSource, SettledCommand } from './log-session.js'
import type { SqlJoinResult, SqlJoinSources } from './sql-join.js'
import type { Lacks } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'

export interface ReadViewOptions {
  /** What the view is for: it waits for these, where a device that is new here is still getting them. */
  readonly topics?: readonly string[]
}

/** A state of the application: `digest` changes whenever any topic state does. */
export interface LogRevision {
  readonly digest: string
  /** Canonical SHA-256 state root across all active domains at this revision. */
  readonly stateRoot?: string
  /**
   * A digest of every domain's read evidence at this revision (`LogReadView.evidenceForDomain`):
   * it changes when a fact turns final or is refused, or a cut moves, even when no state does.
   */
  readonly evidence: string
}

/** A change of the application's state. */
export interface LogChange {
  readonly kind: 'materialized'
  readonly changedTopics: readonly string[]
  /** `store`: taken from the device store another session (a sibling tab) wrote. */
  readonly source: LogChangeSource
  /** The revision the change made; computed (a hash of the state) when first read, so read it in the listener. */
  readonly revision: LogRevision
}

/** One entry of a batched read-view query (`LogReadView.queryMany`). */
export interface LogReadViewQuery {
  readonly topic: string
  readonly input?: unknown
}

/** One outcome of a batched read-view query (`LogReadView.queryMany`). */
export type LogReadViewQueryResult<T = unknown> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly code: string; readonly message: string; /** The right that the program found missing (`ctx.need`). */ readonly lacks?: Lacks }

/** One coherent read of the application at a revision. */
/** Where a topic's answers come from in one captured state (`LogReadView.topicSource`). */
export interface ReadTopicSource {
  readonly domain: string
  /** The domain's state root. */
  readonly root: string
  /** Everything final up to this time of the log is in that state (`null`: nothing is final yet). */
  readonly throughMs: number | null
  /** The program that answers, by its binding's hash. `null`: none this device can run. */
  readonly program: string | null
  /** The topic's own state root: changes with any change of its state, one from a late write included. */
  readonly stateRoot: string | null
  /** The fact id of its last accepted write. */
  readonly lastOpId: string | null
}

export interface LogReadView {
  readonly applicationId: string
  readonly revision: LogRevision
  /** Canonical SHA-256 state root of this captured immutable snapshot. */
  readonly stateRoot: string
  /** Authority cut commitment at this snapshot (`null` when no authority view is attached). */
  readonly authorityRoot: string | null
  /** Active topic bindings commitment at this snapshot. */
  readonly bindingsRoot: string
  /** Registered incremental Prolly view roots at this snapshot (`<domain>:<relation> -> root`). */
  /** All active topic names captured in this snapshot (genesis + dynamically bound topics). */
  readonly topics: readonly string[]
  topic<T = unknown>(name: string): T | undefined
  query<T = unknown>(topic: string, input?: unknown): Promise<T>
  /** Execute multiple topic queries against this pinned snapshot in one round trip. */
  queryMany(requests: readonly LogReadViewQuery[]): Promise<readonly LogReadViewQueryResult[]>
  /**
   * Run a read-only SQLite `JOIN` / analytical query across committed SQLite-CAS topics from
   * one or more domains in this pinned snapshot (`docs/CROSS_DOMAIN.md §3.1`).
   * Reference tables as `<alias>.<table>` (or `<alias>__<table>`).
   */
  sqlJoin<T = Record<string, unknown>>(sources: SqlJoinSources, sql: string, params?: readonly JsonValue[]): Promise<SqlJoinResult<T>>
  /** The fact id of `topic`'s last accepted write at this revision (`null`: none yet): what `LogSubmission.expects` names. */
  topicLastOpId(topic: string): string | null
  /** What an answer of `topic` rests on at this revision. `null`: the log has no such topic. */
  topicSource(topic: string): ReadTopicSource | null
  /** The writes this revision folded, in fold order, a page at a time (`LogEvents`). */
  readEvents(options?: LogReadEventsOptions): Promise<LogEvents>
  /**
   * What this revision's state of the domain of `name` rests on, by default the root's (docs/FINALITY.md "Read evidence"): its final
   * and provisional facts, how it was computed and how much history this device holds, as of the
   * capture. `undefined` for a domain the view does not show (the authority domain: `finality`).
   */
  evidenceForDomain(name?: string): DomainReadEvidence | undefined
  /** Whether somebody had this word there at this revision (`LogApplicationSession.can`). */
  can(word: string, asking?: AskingRight): boolean
  /** `LogApplicationSession.needOf`, of the program that answers at this revision. */
  needOf(topic: string, command: string): Promise<string | null>
  release(): void
}

/** What a view shows of any place, the log or a branch. What only the log has is how final it is, and the writes of others: a branch has its own as `pending`. */
export type LogPlaceView = Omit<LogReadView, 'readEvents' | 'evidenceForDomain'>

/** A read of a past moment (`LogApplicationSession.readViewAt`): the view, the moment it shows, and what it cost. */
export interface LogMomentView extends LogReadView {
  readonly at: LogMoment
  readonly cost: LogMomentCost
}

/** One update of a write a revision folded (`LogReadView.readEvents`). */
export interface LogEvent {
  /** `<opId>:<partIndex>`. */
  readonly id: string
  /** The write's fact id (`LogOperation.id`). */
  readonly opId: string
  /** The request it carries (`LogOperation.operationId`): the caller's operation id, else a random one. */
  readonly operationId: string
  readonly partIndex: number
  /** Who wrote it, by the id of their key. */
  readonly author: string
  readonly authorTimeMs: number | null
  readonly topic: string
  readonly command: string
  /** The update's input (the reducer's `tx.payload`). */
  readonly payload: unknown
  /** Its outcome in this revision's fold. */
  readonly outcome: 'accepted' | 'rejected' | 'fuel_exhausted'
  readonly reason: string | null
  /** The right that was missing, where that is why. */
  readonly lacks?: Lacks
  /** The topic whose program refused it, if that is one below `topic`. */
  readonly at?: string
  /** Whether it is final (inside its domain's final cut; its outcome can no longer change). */
  readonly final: boolean
}

export interface LogReadEventsOptions {
  /** Keep updates of these topics. */
  readonly topics?: readonly string[]
  /** The previous page's `cursor` (omit to start at the first write). */
  readonly cursor?: string
  /** Events per page (default 100, at most 1000). */
  readonly limit?: number
}

/** A page of events: `cursor` continues it on the same view, while `hasMore`. */
export interface LogEvents {
  readonly revision: LogRevision
  readonly events: readonly LogEvent[]
  readonly hasMore: boolean
  readonly cursor: string | null
}

/** Alias naming the immutable captured-revision contract. */
export type SnapshotHandle = LogReadView

/** A command `LogApplicationSession.history()` lists: final, or provisional in the current fold. */
export interface LogHistoryCommand extends SettledCommand {
  /** Whether it is final (its place and outcome never change); otherwise provisional. */
  readonly final: boolean
}

/** One page of `LogApplicationSession.history()`. */
export interface LogHistoryPage {
  readonly commands: readonly LogHistoryCommand[]
  /** Where the next page starts (pass it as `cursor`). */
  readonly next: string
  /** More commands were found past this page. */
  readonly more: boolean
}
