import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { encodeKernelCbor, type CommandOutcomeRecord, type DomainFoldState, type WriteResult } from '@chronolog/kernel'
import { compareAuthored } from './log-entries.js'
import type { LogCheckpointBase } from './log-session-checkpoint-format.js'

/**
 * A device's own fold of a domain, kept across reopen.
 *
 * Unlike a published checkpoint, nobody else reads it and nobody signs it: it is this device's
 * record of what its own fold reached, at a digest of exactly what went into that fold (the
 * ordered fact ids, the authority facts dated up to the last of them, the latest withdrawals, the
 * published checkpoint the fold started from). Reopening restores it only when the facts held now
 * begin with exactly those facts under exactly that authority, and then folds only the facts after
 * it; any difference discards it and the domain is folded again from the start. Each fact is
 * checked once, when it arrives; the snapshot spares the fold, not a check.
 */
export const LOG_FOLD_SNAPSHOT_FORMAT = 'chronolog/fold-snapshot/v6'

/**
 * A domain with at least this many folded facts is kept. Every domain that folded a fact is: a
 * warm reopen of an unchanged page runs no reducer, however short its history (a threshold of 32
 * once left every small page refolding on each reload).
 */
export const FOLD_SNAPSHOT_MIN_FACTS = 1

/** One engine's fold: the state after `count` facts, and the outcomes of those facts. */
export interface FoldWrite {
  readonly count: number
  /** `foldDigest` of what went into the fold. */
  readonly digest: string
  readonly state: DomainFoldState
  readonly outcomes: readonly CommandOutcomeRecord[]
}

export interface FoldSnapshotPart extends Pick<FoldWrite, 'count' | 'digest'> {
  /** The pages of each table, in order (`FoldPages`): a `KeptTopic` for each topic, each author's last write, each family fact taken over. */
  readonly topics: readonly string[]
  readonly authors: readonly string[]
  readonly imported: readonly string[]
  readonly outcomes: readonly string[]
  readonly stateDigest: string
}

/** A topic as a page has it: its state by digest, and, where that is a page of a published checkpoint this device hasn't read, by its public CAS hash. */
export type KeptTopic = readonly [name: string, binding: string | null, digest: string, lastOp: string | null, results: readonly WriteResult[], checkpointPage: string | null]

export interface LogFoldSnapshot<Part = FoldSnapshotPart> {
  readonly format: string
  readonly logId: string
  readonly domain: string
  /** The settled engine: the first `count` final facts, folded as settled. */
  readonly settled: Part
  /** The live engine, when it held provisional facts: every final fact, then the first `count` provisional ones. */
  readonly live?: Part
  /**
   * How each folded fact's derivation steps were obtained when it was kept (`factAttestation` after
   * a reopen): per fact id, its steps, each naming its claimers by index into `claimers`.
   */
  readonly steps?: KeptFactSteps
}

/** Per-fact derivation steps kept with a fold (claimer keys listed once). */
export interface KeptFactSteps {
  readonly claimers: readonly string[]
  /**
   * Each step's answer as the fold used it (`readsRoot`, `outputRoot`): what a warm reopen holds
   * without folding again (`LogSession.derivationOutputs`, `attestation`).
   */
  readonly facts: Readonly<Record<string, readonly { readonly drvHash: string; readonly basis: string; readonly claimers: readonly number[]; readonly proofRef?: string; readonly readsRoot?: string; readonly outputRoot?: string }[]>>
}

/** What the fold of a list of facts depends on besides the facts: the authority up to the last one. */
export interface FoldAuthority {
  /** The digest of the authority facts that count through a time, those a checkpoint stands for included. */
  historyThrough(ms: number): string
  /** The latest withdrawals: a withdrawn fact never happened, wherever it stands. */
  readonly withdrawn: ReadonlySet<string>
}

export interface FoldItem {
  readonly id: string
  /** Its author time. */
  readonly t: number
  /** On the `settled-sequence` lane, a settled fact's place in the settled order; absent for one ordered by author time. */
  readonly rank?: number
  /** The position whose bindings it folds under, where that is not `t`: the latest author time folded before it. */
  readonly at?: number
}

/** The position a fact's topic bindings are read at: along a fold it never goes back. */
export function positionOf(r: Pick<FoldItem, 't' | 'at'>): number {
  return r.at ?? r.t
}

/** Fold order: the settled facts in their certified order, then the others by author time and id. */
export function compareFolded(a: FoldItem, b: FoldItem): number {
  if (a.rank !== undefined || b.rank !== undefined) return (a.rank ?? Number.POSITIVE_INFINITY) < (b.rank ?? Number.POSITIVE_INFINITY) ? -1 : a.rank === b.rank ? 0 : 1
  return compareAuthored(a, b)
}

/** `rows` with their positions: each at its author time, or at the latest one before it (`from`: where the fold starts). */
export function positioned<R extends FoldItem>(rows: readonly R[], from = Number.NEGATIVE_INFINITY): R[] {
  let at = from
  return rows.map(r => {
    at = Math.max(at, r.t)
    if (at === r.t) return r
    return { ...r, at }
  })
}

/**
 * The digest of what a fold of `items` (in order) used: their ids, the authority facts that count
 * dated up to the last of them, the latest withdrawals and the base it started from. `split` is how
 * many of the items were folded as settled.
 */
export function foldDigest(logId: string, domain: string, base: LogCheckpointBase | undefined, items: readonly FoldItem[], split: number, authority: FoldAuthority): string {
  const cut = items.length === 0 ? -1 : positionOf(items[items.length - 1]!)
  return bytesToHex(sha256Sync(encodeKernelCbor([
    LOG_FOLD_SNAPSHOT_FORMAT, logId, domain,
    base === undefined ? null : [base.throughMs, base.stateRoot],
    split, items.map(i => i.id), authority.historyThrough(cut), [...authority.withdrawn].sort(),
  ])))
}

export function stateDigest({ topics, authors, imported, outcomes, count, digest }: Omit<FoldSnapshotPart, 'stateDigest'>): string {
  return bytesToHex(sha256Sync(encodeKernelCbor([topics, authors, imported, outcomes, count, digest])))
}

/** Whether a stored snapshot is one this version reads, for this log and domain, and undamaged. */
export function readableFoldSnapshot(snapshot: LogFoldSnapshot, logId: string, domain: string): boolean {
  try {
    if (snapshot.format !== LOG_FOLD_SNAPSHOT_FORMAT || snapshot.logId !== logId || snapshot.domain !== domain) return false
    for (const part of [snapshot.settled, ...(snapshot.live === undefined ? [] : [snapshot.live])]) {
      if (!Number.isSafeInteger(part.count) || part.count < 0 || stateDigest(part) !== part.stateDigest) return false
      for (const pages of [part.topics, part.authors, part.imported, part.outcomes]) {
        if (!Array.isArray(pages) || !pages.every(hash => typeof hash === 'string' && /^[0-9a-f]{64}$/u.test(hash))) return false
      }
    }
    return true
  } catch { return false }
}
