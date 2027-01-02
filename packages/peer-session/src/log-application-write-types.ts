import type { LogRevision } from './log-application-view-types.js'
import type { LogApplicationSession } from './log-application.js'
import type { Approver } from './log-approver.js'
import type { LogBranchOutcome } from './log-branch.js'
import type { ShownWithKeys } from './log-session-types.js'
import type { LogSession } from './log-session.js'
import type { Path, Step } from '@chronolog/canonical'
import type { EntryExpectation, FoldInterruption, Lacks, OutboxTarget } from '@chronolog/kernel'

/** One write of a submission: a topic and its reducer input (the reducer's `tx.payload`). */
export interface LogTopicUpdate {
  readonly topic: string
  readonly input: unknown
  /** The command name the fact carries (`tx.intent`); defaults to `update`. */
  readonly command?: string
}

/** What a submission would do (a local branch's `simulate`). */
export interface LogSimulation {
  readonly outcomes: readonly LogBranchOutcome[]
  /** The states after it of the topics that the caller named (`states`), and of no others. */
  readonly states: Readonly<Record<string, unknown>>
  /** The author time it ran under: the caller's, or one chosen for it. */
  readonly authorTimeMs?: number
}

/** What a preview, or a write on a branch, is to answer besides its outcomes. */
export interface NamedStates {
  /** Topics whose states after it the answer brings. Without it there are none: ask for what you need with `query`. */
  readonly states?: readonly string[]
}

/** What `LogApplicationSession.simulate` found. `submit({ ...asked, operationId: trial.operationId })` makes it. */
export interface LogTrial extends LogSimulation {
  /** The caller's, or one chosen for it. */
  readonly operationId: string
  readonly authorTimeMs: number
  /** Whether it changed nothing. Then there is nothing to submit: `submit` with this operation id is a write all the same. */
  readonly onlyRead: boolean
}

/** What a submission answered that changed nothing (`LogAsking`): nobody was sent anything. Each command's answer is its outcome's `result`. */
export interface LogAnswer extends Omit<LogTrial, 'states' | 'onlyRead'> {
  readonly stored: false
}

/**
 * High-level verified reference to a row in a sibling domain or external log (`LogSubmission.refs`,
 * docs/CROSS_DOMAIN.md §2.1). Automatically builds a compact `shown` witness against the source
 * domain's latest signed root.
 */
export interface LogRef {
  /** Source domain name (sibling domain in this log unless `log` is supplied). */
  readonly domain: string
  /** Optional external log session when referencing another log instead of a sibling domain. */
  readonly log?: LogApplicationSession
  /** Optional named source when referencing an external log (`ShowRowsOptions.as`). */
  readonly as?: string
  /** Path in the source domain (e.g. `['topic', 'payments', id]` or `['export', 'invoices', 'byId', id]`). */
  readonly path: Path
  /**
   * Optional child field names to auto-expand under `path`, sharing one Merkle witness.
   * Pass `'*'` to automatically expand all scalar leaf fields of an object at `path` (bounded by `MAX_SHOWN_ROWS`).
   */
  readonly fields?: readonly string[] | '*'
  /** Consume-once taker path in the reading domain (e.g. `['topic', 'orders']`). */
  readonly once?: Path | null
  /** Allow showing neighbour keys for absence proofs in private domains. */
  readonly neighbours?: boolean
  /** Optional zero-knowledge Plonky3 BLAKE3 STARK proof anchored at `path` (`docs/CROSS_DOMAIN.md §4`). */
  readonly zk?: {
    readonly statement: Uint8Array
    readonly stark: Uint8Array
    readonly verifier?: string
  }
}

export interface ShowZkInput {
  /** Anchor path in the source domain whose container holds the proved list or map (e.g. `['export', 'seats', 'rows']` or `['out', receiverKey]`). */
  readonly anchorPath: Path
  /** 179-byte encoded Plonky3 statement (`encodeSeatStatement`, `encodeMessageStatement`, `encodeTotalStatement`, `encodeMapMessageStatement`, `encodeBalanceStatement`). */
  readonly statement: Uint8Array
  /** Plonky3 BLAKE3 STARK proof bytes. */
  readonly stark: Uint8Array
  /** Proof registry verifier name (defaults to `'zk-shown'`). */
  readonly verifier?: string
  /** Optional consume-once taker path in the reading domain (e.g. `['topic', 'ballots']`). */
  readonly taker?: Path | null
}

/** High-level input for `app.proveBalanceRef()` (`Shape::Balance`, `kind=5`). */
export interface ProveBalanceRefInput {
  /** Source domain containing the private `layout: 'balance16'` / 16-byte balance map. */
  readonly domain: string
  /** Path to the balance map (e.g. `['export', 'balances', 'byAccount']`). */
  readonly path: Path
  /** Hidden account/key inside `path` whose balance is proved `>= least`. */
  readonly key: Step
  /** Minimum threshold proved in zero knowledge (`> 0`). */
  readonly least: bigint | number
  /** 32-byte purpose digest or UTF-8 purpose string (hashed with BLAKE3). */
  readonly purpose: string | Uint8Array
  /** Optional padded map depth `1..=55` (defaults to `Math.max(8, realDepth)`). */
  readonly paddedDepth?: number
  /** Optional external log session when proving from another log. */
  readonly log?: LogApplicationSession
  /** Optional named source when proving from another log. */
  readonly as?: string
  /** Proof registry verifier name (defaults to `'zk-shown'`). */
  readonly verifier?: string
}

/** High-level input for `app.proveOutboxRef()` (`Shape::MapMessage`, `kind=4`, dual-blind nullifier). */
export interface ProveOutboxRefInput {
  /** Private source domain that emitted the outbox row. */
  readonly domain: string
  /** Receiver key string (`self:<domain>/<topic>`) or structured `OutboxTarget`. */
  readonly receiver: string | OutboxTarget
  /** Outbox row ID (`effectId` hex) to claim in zero knowledge. */
  readonly rowId: string
  /** Receiving topic name (normalized to `['topic', name]`) or full taker `Path`. */
  readonly taker: string | Path
  /** Minimum `amount` predicate (defaults to `0n`). */
  readonly leastAmount?: bigint | number
  /** Validity timestamp in whole minutes (defaults to `Math.floor(Date.now() / 60_000)`). */
  readonly validAtMinute?: number
  /** Expected `kind` predicate (defaults to `0`). */
  readonly kind?: number
  /** Expected `to` receiver number predicate (defaults to `0`). */
  readonly to?: number
  /** 32-byte purpose digest or UTF-8 purpose string (hashed with BLAKE3). */
  readonly purpose: string | Uint8Array
  /** Optional padded map depth `1..=52` (defaults to `Math.max(8, outRealDepth)`). */
  readonly paddedDepth?: number
  /** Optional external log session when proving from another log. */
  readonly log?: LogApplicationSession
  /** Optional named source when proving from another log. */
  readonly as?: string
  /** Proof registry verifier name (defaults to `'zk-shown'`). */
  readonly verifier?: string
}

export interface LogSubmission {
  readonly updates: readonly LogTopicUpdate[]
  /**
   * The caller's stable id for this write (letters, digits and `_.:#-`, at most 128): submitting the same id again (after a
   * reload, a lost reply) returns the write already made instead of making another. It is signed
   * into the write as its request's id, so programs see it as `tx.operationId` and a retry signed
   * elsewhere (another device of the author) is the same request to them.
   *
   * With the id of a simulation of the same updates (`LogTrial.operationId`) it makes that one: its programs see the clock they saw then (`tx.clockMs`) where their
   * bindings allow one that old (`config.clockBehindMs`), so nothing runs again unless what it read has changed. It is dated when it goes out. Any number of
   * simulations may wait at once.
   */
  readonly operationId?: string
  /**
   * What may happen only once however often you ask for it, on whichever of your devices: `{ name: 'fee-2026-12', ends: null }`. The log counts the first
   * one that its program accepts and refuses each later one (`operation:counted:<entry>`). `ends` is a time in ms, at most 32 days ahead, and `null` for good;
   * with another end it is another request. It goes by the person: two people who ask for the same name get one each. It makes the write's operation id
   * (`LogOperation.operationId`), so there is no `operationId` beside it. One that was refused for good may be submitted again.
   */
  readonly once?: { readonly name: string; readonly ends: number | null }
  readonly authorTimeMs?: number
  /**
   * `family`: the write is valid in every log of this log's fork family (docs/FORKS.md), so copies
   * that follow this log, or this log's parent merging from it, can admit it with its signature.
   * Only on public domains. Defaults to this log alone.
   */
  readonly target?: 'log' | 'family'
  /**
   * Optimistic concurrency: the topics' last writes this write was made from (each a topic of the
   * write's domain), each by its entry's id as a read view's `topicLastOpId` gave it (`null`: no write
   * changed the topic yet). Signed into the write; wherever it folds, a topic that moved since refuses
   * the whole write (`ASSUMPTION_FAILED:<topic>`), so it never applies over a change its author
   * did not see.
   */
  readonly expects?: readonly EntryExpectation[]
  /**
   * Content ids (64-hex) the write declares beyond the content references its updates carry
   * (`LogEntry.content`): what its programs may read, which the service holds before it settles
   * the write. A write to a private domain declares its private content references itself; name
   * here a `cas:` reference it should read. What this device stored as private goes to the readers of
   * the domain as sealed copies, with all that it links; a public domain refuses it at once.
   */
  readonly content?: readonly string[]
  /**
   * Rows of other logs that the write shows, with whose word they are (docs/SHOWN.md), and the whole keys behind those words. They are checked wherever
   * the write folds, before its commands run, and a program gets them as `tx.shown`.
   */
  readonly shown?: ShownWithKeys
  /**
   * Ergonomic sibling-domain or cross-log references (`docs/CROSS_DOMAIN.md §2.1`). Each ref is
   * resolved against the source domain's latest signed root (using compact `['self', domain]` for
   * sibling domains) and merged into `shown` before signing.
   */
  readonly refs?: readonly LogRef[]
  /**
   * The person was shown these updates and agreed to them (`LogEntry.approved`). A program that asks for it (a ledger, for whatever
   * spends) refuses a write without it: `ENTRY_NEEDS_APPROVAL:<topic>`. Only the app that holds the session can say so, after asking
   * the person itself: from a client of `serveLogApplication` it is refused. An `Approver` is somebody else who is asked and signs the
   * write, where the log guards what it changes (docs/APPROVALS.md): it goes to this log alone, and is not signed again by itself.
   */
  readonly approved?: boolean | Approver
  /**
   * Abort this write as long as nobody has it: before it is stored, which takes a moment, or the head start of one that perhaps only reads (`LogAsking`), whose
   * programs it stops. After that they run wherever it arrives, and nobody takes it back. What may take long and should be stopped then is a process
   * (docs/WASI_PROCESSES.md): it is asked to end by another write. Never part of the fact.
   */
  readonly signal?: AbortSignal
  /**
   * A small picture of what the author saw when writing (a window's thumbnail), at most
   * `PREVIEW_MAX_BYTES`, on a topic the write updates (the first by default; public domains only).
   * Stored as public content and signed into the write by reference: readers fetch it only when they
   * show it (`app.previews`). It is never state.
   */
  readonly preview?: { readonly bytes: Uint8Array; readonly mediaType: string; readonly topic?: string }
  /**
   * What happens when the write, accepted in this device's fold, is refused later (an
   * earlier-authored write arrived and moved a topic it assumed, its signers or the service refused
   * it). `report` (the default): the refusal is recorded on the device (`refusals()`, `onRefusal`)
   * until the app acknowledges it. `rebase`: when the code is one of `rebaseOn`, the session signs
   * the same updates again on the current state, as the same request, which the log counts once (for 32 days, or as `once` says), each
   * assumed topic assumed at its last write then; at most `MAX_REBASES` times, then reported. Only
   * for a write whose effect is right on any state its assumptions allow (append-only input). A
   * write refused at once in the fold is never rebased (the app saw that refusal), only reported.
   */
  readonly onLateRefusal?: 'report' | 'rebase'
  /** Rejection codes `rebase` signs again on (each equal to the code, or `<code>:<detail>`). Default `['ASSUMPTION_FAILED']`. */
  readonly rebaseOn?: readonly string[]
}

/**
 * A submission that perhaps changes nothing. Its programs begin at once, and if they end in a moment (`HEAD_START_MS`) and only read, `submit` gives their answer and
 * nobody is sent anything. Otherwise it goes out as every write does, while the same run goes on. It only read if each command was accepted, returned `keep: true`
 * (with what it answers as `result`) and sent nothing to another topic.
 */
export interface LogAsking extends LogSubmission {
  readonly mayOnlyRead: true
}

export interface LogMaterialized {
  readonly opId: string
  readonly revision: LogRevision
  readonly outcome: 'accepted' | 'rejected'
  readonly rejectionCode: string | null
  /** The right that was missing, where that is why (`AUTHORITY_ASK`). */
  readonly lacks?: Lacks
  /** The topic whose program refused it, if that is one below the topic it was written to. */
  readonly rejectedAt?: string
  /** What whoever refused it says beside the code, such as the content that is missing and where was looked for it. */
  readonly rejectionReason?: string
}

/** Where one write stands. */
export interface LogOperationInspection {
  readonly applicationId: string
  /** This device, by the id of its key. */
  readonly author: string
  readonly authorTimestampMs: string | null
  readonly opId: string
  readonly operationId: string
  readonly visibility: 'public' | 'encrypted'
  readonly stored: boolean
  /**
   * What its outcome here waits for: a key, content, a step's claim or a runtime that recovers (`interruptedFolds`); past the limit for guests, the next
   * window (`againMs`), and then a new sign-in where the one it was written with is over (`writeAsGuest`); or, where its author's right to write here has
   * ended by the clock, that somebody gives them a new one (`right-ended`). One that came too late waits until those who vote have said whether a later write of
   * this device to the same topic counts (`voters`). It is written again by itself then with the
   * same operation id, also after the page was closed; `withdraw` takes it back. Null for one that is folded, or is in a moment.
   */
  readonly pending: FoldInterruption | NonNullable<ReturnType<LogSession['waitsFor']>> | null
  /** Its outcome as folded here (provisional until finalized), or the refusal, also of one that was accepted here first. */
  readonly materialized: LogMaterialized | null
  /** Inside its domain's final cut and folded in the final prefix, or refused for good. */
  readonly finalized: boolean
  /** Its effect stays: it is final, or its domain settles each topic by itself and nothing it rests on is open (`LogSession.lasts`). Show it as done from here on. */
  readonly lasts: boolean
  /** `accepted`: its signers accepted it but the cut has not passed it yet; `refused`: refused by the service or as late. */
  readonly status: 'provisional' | 'accepted' | 'final' | 'refused'
  readonly excluded: boolean
  /**
   * The facts this write was signed as before, oldest first, each refused for good with its code
   * (`late`: its window had closed; the session wrote it again in the open one, as `opId`).
   * Empty for a write never written again.
   */
  readonly revisions: readonly RefusedRevision[]
}

/** A fact that a write was signed as before, and why it was refused. */
export interface RefusedRevision { readonly factId: string; readonly code: string; readonly lacks?: Lacks }

/** A submitted write: durable here, folded provisionally, final once its domain's signers decide it (docs/FINALITY.md). */
export interface LogOperation {
  readonly id: string
  readonly operationId: string
  /**
   * What the programs see as `tx.opId`, one for each command in order: so the app knows by which name a record was made. It stays
   * when the write is signed again, and `operations.get` finds the write by it.
   */
  readonly commandIds: readonly string[]
  readonly stored: true
  inspect(): Promise<LogOperationInspection>
  /** Its outcome as folded here, once folded, or `rejected` with `withdrawn` (never waits for finality; the final outcome can differ). */
  materialized(options?: { readonly signal?: AbortSignal }): Promise<LogMaterialized>
  /** The outcome once it is final (or `rejected`: with `late` or the service's code if refused, with `withdrawn` once its withdrawal is final). */
  finalized(options?: { readonly signal?: AbortSignal }): Promise<LogMaterialized>
}
