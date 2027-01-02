import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor, type CommandOutcomeRecord, type LogEntry } from '@chronolog/kernel'
import { prepareCasNode, type CasNode } from '@chronolog/records'
import type { StateNode, StateRef } from './domain-tree.js'
import type { KeptSize } from './kept-parts.js'
import { compareAuthored } from './log-entries.js'
import { LOG_CHECKPOINT_FORMAT, readCheckpointBaseRecord, type CheckpointBaseRecord, type LogCheckpointBase } from './log-session-checkpoint-format.js'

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
export const LOG_FOLD_SNAPSHOT_FORMAT = 'chronolog/fold-snapshot'

/**
 * A domain with at least this many folded facts is kept. Every domain that folded a fact is: a
 * warm reopen of an unchanged page runs no reducer, however short its history (a threshold of 32
 * once left every small page refolding on each reload).
 */
export const FOLD_SNAPSHOT_MIN_FACTS = 1

/** One engine's fold: the state after `count` facts, and the outcomes of those facts, as parts of the domain's (kept-parts.ts). */
export interface FoldSnapshotPart {
  readonly count: number
  /** `foldDigest` of what went into the fold. */
  readonly digest: string
  readonly state: StateRef
  /** The hashes of parts with up to `OUTCOMES_KEPT_TOGETHER` outcomes each, in order. */
  readonly outcomes: readonly string[]
}

const OUTCOMES_KEPT_TOGETHER = 64

/** Outcomes as parts. `made`: what was written for the same ones before, which costs nothing again. */
export function outcomeParts(outcomes: readonly CommandOutcomeRecord[], made: readonly { readonly of: CommandOutcomeRecord; readonly count: number; readonly hash: string }[] = []): { readonly nodes: readonly StateNode[]; readonly made: readonly { readonly of: CommandOutcomeRecord; readonly count: number; readonly hash: string }[] } {
  const nodes: StateNode[] = [], all: { of: CommandOutcomeRecord; count: number; hash: string }[] = []
  for (let i = 0; i < outcomes.length; i += OUTCOMES_KEPT_TOGETHER) {
    const some = outcomes.slice(i, i + OUTCOMES_KEPT_TOGETHER), before = made[all.length]
    if (before !== undefined && before.count === some.length && before.of === some.at(-1)) { all.push(before); continue }
    const bytes = encodeKernelCbor(some), { hash } = prepareCasNode(bytes)
    nodes.push({ hash, bytes, links: [] })
    all.push({ of: some.at(-1)!, count: some.length, hash })
  }
  return { nodes, made: all }
}

/** What `parts` hold, read under these names; null when one is missing or damaged. */
export function readOutcomes(names: readonly string[], parts: readonly (CasNode | null)[]): readonly CommandOutcomeRecord[] | null {
  const out: CommandOutcomeRecord[] = []
  for (const [i, part] of parts.entries()) {
    if (part === null || prepareCasNode(part.bytes, part.links).hash !== names[i]) return null
    out.push(...decodeKernelCbor(part.bytes) as CommandOutcomeRecord[])
  }
  return out
}

/**
 * Where a device starts a domain from: a state of its own fold, written as a checkpoint's base is
 * (nobody signs it, nobody else reads it). Opening reads the entries after it, so it costs the same
 * however long the log is; the entries before stay in the store for whoever asks
 * (`LogSession.holdEarlier`).
 */
export interface OwnBase extends CheckpointBaseRecord {
  /** The published checkpoint the fold itself started from (`foldDigest`'s base), null for the genesis. */
  readonly on: readonly [throughMs: number, stateRoot: string] | null
  /** The digest of the authority facts that count through its position (`FoldAuthority`): it holds under these alone. */
  readonly authority: string
  /** How many facts were folded before it since `on`, and the last of them. */
  readonly count: number
  readonly last: string
  /** The last of the parts that say what became of them (`EarlierFacts`); each links to the one before. */
  readonly earlier: string
}

/** What became of up to `OUTCOMES_KEPT_TOGETHER` facts in the order they were folded. */
interface EarlierFacts { readonly ids: readonly string[]; readonly outcomes: readonly CommandOutcomeRecord[]; readonly steps: KeptFactSteps }

/** At least so many facts after its own base a device starts from a later one, */
export const OWN_BASE_EVERY = 64
/** which leaves the latest facts out, so that a list of the last of them needs none from before. */
export const OWN_BASE_TAIL = 32

/** The parts that say what became of `ids`, after `before`. */
export function earlierParts(ids: readonly string[], outcomes: readonly CommandOutcomeRecord[], stepsOf: (ids: readonly string[]) => KeptFactSteps, before: string | undefined): StateNode[] {
  const nodes: StateNode[] = [], byFact = new Map<string, CommandOutcomeRecord[]>()
  for (const outcome of outcomes) byFact.set(outcome.factId, [...byFact.get(outcome.factId) ?? [], outcome])
  for (let i = 0; i < ids.length; i += OUTCOMES_KEPT_TOGETHER) {
    const some = ids.slice(i, i + OUTCOMES_KEPT_TOGETHER), last = nodes.at(-1)?.hash ?? before
    const bytes = encodeKernelCbor({ ids: some, outcomes: some.flatMap(id => byFact.get(id) ?? []), steps: stepsOf(some) } satisfies EarlierFacts), links = last === undefined ? [] : [last]
    nodes.push({ hash: prepareCasNode(bytes, links).hash, bytes, links })
  }
  return nodes
}

/** All that was kept through the part `last`, in order; null when one is missing or damaged. */
export async function readEarlier(last: string, read: (hashes: readonly string[]) => Promise<readonly (CasNode | null)[]>): Promise<readonly EarlierFacts[] | null> {
  const out: EarlierFacts[] = []
  for (let hash: string | undefined = last; hash !== undefined;) {
    const [part] = await read([hash])
    if (part == null || prepareCasNode(part.bytes, part.links).hash !== hash) return null
    out.push(decodeKernelCbor(part.bytes) as EarlierFacts)
    hash = part.links[0]
  }
  return out.reverse()
}

/** The base in `snapshot` that a device starts `domain` from, unless it stands on another published one than the device does now. */
export function ownBaseOn(snapshot: LogFoldSnapshot | undefined, logId: string, domain: string, published: Pick<LogCheckpointBase, 'throughMs' | 'stateRoot'> | null | undefined): LogCheckpointBase | null {
  if (snapshot?.own === undefined || !readableFoldSnapshot(snapshot, logId, domain) || published === null) return null
  const { on } = snapshot.own, base = readCheckpointBaseRecord(snapshot.own)
  if ((on === null) !== (published === undefined) || (on !== null && (on[0] !== published!.throughMs || on[1] !== published!.stateRoot))) return null
  return base !== null && base.format === LOG_CHECKPOINT_FORMAT && base.logId === logId && base.domain === domain && base.state !== undefined ? base : null
}

export interface LogFoldSnapshot {
  readonly format: string
  readonly logId: string
  readonly domain: string
  /** Where the device starts the domain next time, once there is enough of it. `settled` and `live` count from there on. */
  readonly own?: OwnBase
  /** The settled engine: the first `count` final facts, folded as settled. */
  readonly settled: FoldSnapshotPart
  /** The live engine, when it held provisional facts: every final fact, then the first `count` provisional ones. */
  readonly live?: FoldSnapshotPart
  /**
   * How each folded fact's derivation steps were obtained when it was kept (`factAttestation` after
   * a reopen): per fact id, its steps, each naming its claimers by index into `claimers`.
   */
  readonly steps?: KeptFactSteps
  /** What it knew of its store of parts (`KeptParts.size`). */
  readonly size: KeptSize
}

/** The parts a kept fold names itself. */
export function partsNamed({ own, settled, live }: LogFoldSnapshot): readonly string[] {
  const state = own === undefined ? undefined : readCheckpointBaseRecord(own)?.state?.hash
  return [...[settled, ...(live === undefined ? [] : [live])].flatMap(part => [part.state.hash, ...part.outcomes]), ...(own === undefined ? [] : [own.earlier]), ...(state === undefined ? [] : [state])]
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
}

export interface FoldItem {
  readonly id: string
  /** Its author time. */
  readonly t: number
  /** On the `settled-sequence` lane, a settled fact's place in the settled order; absent for one ordered by author time. */
  readonly rank?: number
  /** Up to where it goes by the authority's changes, where that is not `t`: of a settled one its batch's `authorityMs`, of any other the furthest before it. */
  readonly at?: number
  /** Where batches order the domain, the time it is judged at: its batch's, of one not settled its own or the last batch's. */
  readonly ms?: number | undefined
  /** A write of this device that came too late and is still to be written again: only this device shows it, behind all that is final. */
  readonly late?: true
}
/** With its entry. */
export interface LogRow extends FoldItem { readonly entry: LogEntry }

/** A row without its entry. */
export const itemOf = ({ id, t, rank, at, ms, late }: FoldItem): FoldItem => ({ id, t, ...(late === true ? { late } : {}), ...(rank !== undefined ? { rank } : {}), ...(at !== undefined ? { at } : {}), ...(ms !== undefined ? { ms } : {}) })

/** The live fold keeps a copy of its engine every this many entries, and the last LIVE_KEPT_COPIES copies (`log-session-live-folds.ts`). */
export const LIVE_KEEP_EVERY = 8

/** The position a fact's topic bindings are read at, and in a domain that batches order its author's rights: along a fold it never goes back. */
export function positionOf(r: Pick<FoldItem, 't' | 'at'>): number {
  return r.at ?? r.t
}

/** Fold order: the settled facts in their certified order, then the others by author time and id. */
export function compareFolded(a: FoldItem, b: FoldItem): number {
  if (a.rank !== undefined || b.rank !== undefined) return (a.rank ?? Number.POSITIVE_INFINITY) < (b.rank ?? Number.POSITIVE_INFINITY) ? -1 : a.rank === b.rank ? 0 : 1
  return compareAuthored(a, b)
}

/** Where a fold stands: up to where it went by the authority's changes, and in a domain that batches order the time of the last one. */
export interface FoldPlace { readonly at: number; readonly ms: number }

/** `rows` with their positions and times: each at its own (its author time, or those of the batch that settled it), or at the latest one before it (`from`: where the fold starts). */
export function positioned<R extends FoldItem>(rows: readonly R[], from?: FoldPlace): R[] {
  let at = from?.at ?? Number.NEGATIVE_INFINITY, ms = from?.ms ?? Number.NEGATIVE_INFINITY
  return rows.map(r => {
    at = Math.max(at, positionOf(r))
    if (r.ms !== undefined) ms = Math.max(ms, r.ms)
    return at === positionOf(r) && (r.ms === undefined || r.ms === ms) ? r : { ...r, at, ...(r.ms === undefined ? {} : { ms }) }
  })
}

/**
 * The digest of what a fold of `items` (in order) used: their ids, the authority facts that count
 * dated up to the last of them and the base it started from. `split` is how
 * many of the items were folded as settled.
 */
export function foldDigest(logId: string, domain: string, base: Pick<LogCheckpointBase, 'throughMs' | 'stateRoot'> | undefined, items: readonly FoldItem[], split: number, authority: FoldAuthority): string {
  const cut = items.length === 0 ? -1 : positionOf(items[items.length - 1]!)
  return bytesToHex(sha256Sync(encodeKernelCbor([
    LOG_FOLD_SNAPSHOT_FORMAT, logId, domain,
    base === undefined ? null : [base.throughMs, base.stateRoot],
    split, items.map(i => i.late === true ? [i.id] : i.id), items.at(-1)?.ms ?? null, authority.historyThrough(cut),
  ])))
}

const HASH = /^[0-9a-f]{64}$/u

/** Whether a stored snapshot is one for this log and domain, and whole. What it names is checked when it is read. */
export function readableFoldSnapshot(snapshot: LogFoldSnapshot, logId: string, domain: string): boolean {
  try {
    return snapshot.format === LOG_FOLD_SNAPSHOT_FORMAT && snapshot.logId === logId && snapshot.domain === domain
      && [snapshot.settled, ...(snapshot.live === undefined ? [] : [snapshot.live])].every(part => Number.isSafeInteger(part.count) && part.count >= 0 && HASH.test(part.state.root) && [part.state.hash, ...part.outcomes].every(hash => HASH.test(hash)))
      && (snapshot.own === undefined || (Number.isSafeInteger(snapshot.own.count) && snapshot.own.count > 0 && [snapshot.own.authority, snapshot.own.last, snapshot.own.earlier].every(hash => HASH.test(hash))))
      && Number.isSafeInteger(snapshot.size.needed) && Number.isSafeInteger(snapshot.size.since)
  } catch { return false }
}
