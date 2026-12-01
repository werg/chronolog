import type { EventPayload, JsonValue, OperationAssumptionsConfig, OperationAttestation } from '@chronolog/protocol'
import type { RefutedTopicBindingInfo, SqliteQueryResult } from '@chronolog/materializer'

export interface MaterializedRevision {
  readonly digest: string
  readonly stateRoot: string
  readonly historyDigest: string
  readonly view: 'local' | 'final'
  readonly orderLength: number
  /**
   * Order position from which outcomes and events are readable (`readEvents`, history): ops before
   * it are folded from a snapshot frontier, state only. It drops to 0 when the history replays,
   * with the same `digest`; views over events must treat `(digest, eventsFrom)` as the revision.
   */
  readonly eventsFrom: number
  /**
   * What reads and access decisions rest on (`status.snapshot`, `status.controlSnapshot`): this
   * replica's own replay, or another device's snapshot bundle adopted provisionally or trusted.
   * A settlement, rejection or trust change moves it with the same `digest` (membership and keys
   * may change meanwhile), so it is part of the readable revision (`sameReadableRevision`).
   */
  readonly basis: RevisionBasis
}

export type RevisionBasisState = 'replayed' | 'provisional' | 'trusted'

export interface RevisionBasis {
  /** Application state: `replayed`, or a snapshot bundle's adoption. */
  readonly state: RevisionBasisState
  /** Control state (`$*` topics: members, keys) that access decisions use. */
  readonly control: RevisionBasisState
}

export type QueryParameter = null | string | number | bigint | Uint8Array

export type QueryRows = SqliteQueryResult

export interface ApplicationEvent {
  readonly id: string
  readonly opId: string
  readonly operationId: string
  readonly author: string
  readonly authorTimestampMs: string
  readonly topic: string
  readonly payload: EventPayload
}

export interface ApplicationEventBatch {
  readonly revision: MaterializedRevision
  readonly events: readonly ApplicationEvent[]
  readonly cursor: string
  readonly hasMore: boolean
}

export interface ApplicationEventOptions {
  readonly cursor?: string
  readonly topics?: readonly string[]
  readonly limit?: number
}

export interface ApplicationReadView {
  readonly applicationId: string
  readonly revision: MaterializedRevision
  topic(name: string): JsonValue | null
  query(topic: string, input?: JsonValue): Promise<JsonValue>
  opOutcome?(opId: string): Promise<'accepted' | 'rejected' | null>
  topicLastOpId?(topic: string): Promise<string | null>
  readEvents(options?: ApplicationEventOptions): ApplicationEventBatch
  release(): void
}

export interface CommandOptions {
  readonly operationId?: string
  readonly authorTimestampMs?: bigint
  readonly visibility?: 'public' | 'encrypted'
  /** Wait for background materialization before resolving submit/command (defaults to false for instant local append). */
  readonly awaitMaterialized?: boolean
  /** Explicit signed causal and/or state assumptions evaluated deterministically before applying updates. */
  readonly assumptions?: OperationAssumptionsConfig
  /** Optional issuer-signed capability attestation verified by `$admission` (stateless public writers). */
  readonly attestation?: OperationAttestation
}

export interface ApplicationChange {
  readonly kind: 'materialized' | 'finalized' | 'dependency'
  readonly revision: MaterializedRevision
  readonly revisedOpIds: readonly string[]
  readonly changedTopics?: readonly string[]
  readonly changedTables?: readonly string[]
}

export type SessionKeyState = 'public' | 'ready' | 'missing-lockbox' | 'pending-unseal'

export interface TopicVerificationAuditMismatch {
  readonly topic: string
  readonly specId: string
  readonly drvRef: string
  readonly expectedOutputRef: string
  readonly actualOutputRef: string
}

export interface TopicVerificationAuditSkip {
  readonly topic: string
  readonly specId: string
  readonly drvRef: string
  readonly reason: 'wasi_runner_missing' | 'missing_dependency' | 'salt_key_missing' | 'error'
}

export interface SessionStatus {
  readonly pendingDependencies?: readonly string[]
  /**
   * The op materialization halted at: its unmetered invocation (`topic`'s binding, `method`) ran past
   * the LOCAL watchdog. It has no outcome and later ops wait; an administrator's
   * `session.quarantine(opId)` assigns it `quarantined` on every replica.
   */
  readonly stuck?: { readonly opId: string; readonly topic: string; readonly method: string; readonly authorTimestampMs: string }
  readonly canAuthor: boolean
  readonly canAuthorData?: boolean
  readonly canAuthorControl?: boolean
  readonly keyState?: SessionKeyState
  readonly phase: 'ready' | 'awaiting-keys' | 'closed'
  readonly database: 'idle' | 'opening' | 'ready' | 'failed' | 'closed'
  readonly connectedPeers: number
  readonly connectionRevision?: number
  readonly pendingOperations: number
  readonly materializationError: string | null
  /** True while the state rests on a bundle trusted without replay (`snapshotTrust: 'administrators'`). */
  readonly snapshotTrusted?: boolean
  /** Advisory minimum Chronolog outer-shell SemVer declared on `$admission.minClientVersion`. */
  readonly minClientVersion?: string
  /** Set when this client's SemVer is older than `$admission.minClientVersion` (advisory; never blocks reads or replay). */
  readonly clientUpgradeRecommended?: {
    readonly current: string
    readonly minimum: string
  }
  /** Active topic bindings whose verification claim is currently refuted in `$builders`. */
  readonly refutedBindings?: readonly RefutedTopicBindingInfo[]
  /** Active topic verification derivations whose local recomputation (`sample`/`full` or `auditTopicVerifications()`) disagreed with the claimed `outputRef`. */
  readonly verificationAuditMismatches?: readonly TopicVerificationAuditMismatch[]
  /** Active topic verification derivations that `sample`/`full` auditing could not evaluate (e.g. missing WASI runner or missing salt key). */
  readonly verificationAuditSkipped?: readonly TopicVerificationAuditSkip[]
  /**
   * How the application state rests on an adopted snapshot bundle (`importMaterializedSnapshot`,
   * a host-cached or re-staged bundle): `provisional` (another device's bundle under
   * `snapshotTrust: 'verify'`, serving reads while a background replay verifies it) or `trusted`
   * (an administrator's bundle under `snapshotTrust: 'administrators'`, no replay). Absent when the
   * state is this replica's own or verified.
   */
  readonly snapshot?: 'provisional' | 'trusted'
  /**
   * How the control state rests on an adopted control bundle (`session.importControlSnapshot`):
   * `provisional` (reads only; access decisions still come from this replica's own control
   * replay, which verifies the bundle in the background) or `trusted` (an administrator's bundle
   * under `snapshotTrust: 'administrators'`, no replay). Absent otherwise.
   */
  readonly controlSnapshot?: 'provisional' | 'trusted'
  /**
   * Owner-defined status fields (`session.setStatusExtension(name, value)`), carried with every
   * status notice, e.g. a page owner's history state. Names are the owner's; values plain JSON.
   */
  readonly extensions?: Readonly<Record<string, JsonValue>>
  /**
   * Snapshot bundles a replay disproved (latest 8): each names its `sealer` and frontier. The
   * bundle was discarded, the state re-derived from ops, and it is never adopted again.
   */
  readonly snapshotRejections?: readonly {
    readonly kind: 'snapshot_rejected'
    /** `state` (an application snapshot) or `control` (a control bundle). */
    readonly scope: 'state' | 'control'
    readonly sealer: string
    readonly frontier: { readonly opCount: number; readonly maxTimestampMs: string; readonly stateRoot: string; readonly historyDigest: string }
    readonly reason: 'replay_mismatch'
    readonly trusted: boolean
  }[]
}

export interface WaitOptions {
  readonly signal?: AbortSignal
  readonly timeoutMs?: number
}

export const APPLICATION_EVENT_CURSOR_LIMIT = 128 * 1024

/**
 * `FactsDelta` item `source` for facts a session ingested from its shared multi-tab store
 * (`syncFromStore`). Tab owners do not rebroadcast such facts to sibling tabs.
 */
export const FACTS_SOURCE_STORE = 'store'
