import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { encodeKernelCbor, type CommandOutcomeRecord, type DomainFoldState, type SignedFact } from '@chronolog/kernel'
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
export const LOG_FOLD_SNAPSHOT_FORMAT = 'chronolog/fold-snapshot/v1'

/**
 * A domain with at least this many folded facts is kept. Every domain that folded a fact is: a
 * warm reopen of an unchanged page runs no reducer, however short its history (a threshold of 32
 * once left every small page refolding on each reload).
 */
export const FOLD_SNAPSHOT_MIN_FACTS = 1

/** One engine's fold: the state after `count` facts, and the outcomes of those facts. */
export interface FoldSnapshotPart {
  readonly count: number
  /** `foldDigest` of what went into the fold. */
  readonly digest: string
  readonly state: DomainFoldState
  /** SHA-256 of the state's encoding, checked before the state is used (a damaged record is discarded). */
  readonly stateDigest: string
  readonly outcomes: readonly CommandOutcomeRecord[]
}

export interface LogFoldSnapshot {
  readonly format: string
  readonly logId: string
  readonly domain: string
  /** The settled engine: the first `count` final facts, folded as settled. */
  readonly settled: FoldSnapshotPart
  /** The live engine, when it held provisional facts: every final fact, then the first `count` provisional ones. */
  readonly live?: FoldSnapshotPart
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
  /** Authority facts by id (the session's authority view). */
  readonly facts: ReadonlyMap<string, SignedFact>
  /** The latest withdrawals: a withdrawn fact never happened, wherever it stands. */
  readonly withdrawn: ReadonlySet<string>
}

export interface FoldItem { readonly id: string; readonly t: number }

/**
 * The digest of what a fold of `items` (in order) used: their ids, the authority facts dated up to
 * the last of them, the latest withdrawals and the base it started from. `split` is how many of
 * the items were folded as settled.
 */
export function foldDigest(logId: string, domain: string, base: LogCheckpointBase | undefined, items: readonly FoldItem[], split: number, authority: FoldAuthority): string {
  const cut = items.length === 0 ? -1 : items[items.length - 1]!.t
  const authorityIds: string[] = []
  for (const [id, fact] of authority.facts) if ((fact.authorTime ?? 0) <= cut) authorityIds.push(id)
  authorityIds.sort()
  return bytesToHex(sha256Sync(encodeKernelCbor([
    LOG_FOLD_SNAPSHOT_FORMAT, logId, domain,
    base === undefined ? null : [base.throughMs, base.stateRoot],
    split, items.map(i => i.id), authorityIds, [...authority.withdrawn].sort(),
  ])))
}

export function stateDigest(state: DomainFoldState): string {
  return bytesToHex(sha256Sync(encodeKernelCbor(state)))
}

/** Whether a stored snapshot is one this version reads, for this log and domain, and undamaged. */
export function readableFoldSnapshot(snapshot: LogFoldSnapshot, logId: string, domain: string): boolean {
  try {
    if (snapshot.format !== LOG_FOLD_SNAPSHOT_FORMAT || snapshot.logId !== logId || snapshot.domain !== domain) return false
    for (const part of [snapshot.settled, ...(snapshot.live === undefined ? [] : [snapshot.live])]) {
      if (!Number.isSafeInteger(part.count) || part.count < 0 || stateDigest(part.state) !== part.stateDigest) return false
      if (!Array.isArray(part.outcomes)) return false
    }
    return true
  } catch { return false }
}
