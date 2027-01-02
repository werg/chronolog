import { holdsWithin } from './authority-rights.js'
import { isSeatGroup } from './authority-seats.js'
import { AuthorityRegisters } from './authority-registers.js'
import { authorityStateOf } from './authority-rights.js'
import { deviceSubjectOf } from './authority-values.js'
import { genesisBytes, isGenesisOf, readGenesis } from './genesis-parts.js'
import { type LaneSegment, laneSegments } from './lane-records.js'
import { DEFAULT_SETTLEMENT, type ResolvedSettlement, settlementOf } from './log-anchors.js'
import type { Voter } from './log-service-voter.js'
import { authorityGenesisOf, finalityOf } from './log-session-genesis.js'
import type { GroupLockbox } from './log-session-identity.js'
import type { StoredLogMeta } from './log-session-storage.js'
import type { DomainLogGenesis, EntryReceipt, LogCheckpoint, StoredLogEntry } from './log-session-types.js'
import type { HeldRules } from './ordered-rules.js'
import { seatNames } from './seat-secrets.js'
import { rootNamed } from './signed-root.js'
import { bytesToHex, type PrincipalId, principalOf, sameStep } from '@chronolog/canonical'
import { decodeAnyEntry } from '@chronolog/kernel'

export interface HostLogState {
  readonly genesis: DomainLogGenesis
  /** `StoredLogMeta.store`. */
  readonly store: string
  /** The authority registers folded from every authority fact held (provisional: replicas decide finality). */
  authority: AuthorityRegisters
  /** The fold behind `authority`, built on first use and dropped when an authority fact arrives. */
  fold: AuthorityFold | null
  /** What folds it where somebody orders the rules, built on first use. */
  rules?: HeldRules
  /** Names the stored state of the authority: the hash of the state before and the rows a statement changed. */
  authorityVersion: string
  /** Ingress events of the current rate window only. */
  ingressEvents: Array<{ readonly principal: string; readonly eventId: string; readonly time: number }>
  /** `StoredLogMeta.state`: only one that is `open` is there for whoever asks. */
  state: StoredLogMeta['state']
  /** `StoredLogMeta.restored`. */
  restored: boolean
  /** `StoredLogMeta.lacks`. */
  lacks: boolean
  /** `StoredLogMeta.since`. */
  since: Readonly<Record<string, number>>
  /** Whom this service votes as (`ServiceVoter.voterOf_`). */
  voter?: Voter
}

/** The authority domain folded: the registers after each time at which something counts. */
export interface AuthorityFold {
  /** Ascending author times, each with the registers after every fact at or before it. */
  readonly times: readonly number[]
  readonly registers: readonly AuthorityRegisters[]
  readonly latestTimeMs: number
  /** Whether a key may vote on a domain under a policy, as far as asked (`ServiceVoter.maySign_`). */
  readonly signers: Map<string, boolean>
}

// Do not release the service transaction on the first failure while another
// read still uses it. Surface failures in argument order, independent of timing.
export async function readTogether<T extends readonly unknown[]>(...reads: { [K in keyof T]: Promise<T[K]> }): Promise<T> {
  const results = await Promise.allSettled(reads)
  return results.map(result => {
    if (result.status === 'rejected') throw result.reason
    return result.value
  }) as unknown as T
}

/** Who signed, by the id of the key. */
export const idOf = (key: Uint8Array): PrincipalId => principalOf(bytesToHex(key))

export const receiptOf = ({ id, copy, at }: StoredLogEntry): EntryReceipt => ({ id, copy, at })

/** Where a reader stands: the store that said so (`StoredLogMeta.store`), and a place in the order things were stored, or first in the order of their times. */
export const CURSOR = /^([0-9a-f]{8})\.(?:s(\d{15})|t(\d{15})\.(\d{15}-(?:[0-9a-f]{64}|~)))$/u

/** The place in the store up to which the holder of a cursor has everything. None for one of another store, or who started from a signed state. */
export const readUpTo = ({ store }: Pick<HostLogState, 'store'>, cursor = ''): string => { const at = CURSOR.exec(cursor); return at?.[1] === store ? at[2] ?? '' : '' }

/** From when on this copy has the domain, for an answer, where that isn't from its beginning. */
export const sinceOf = ({ since }: Pick<HostLogState, 'since'>, domain: string): { readonly since?: number } => (since[domain] === undefined ? {} : { since: since[domain] })

export const newStoreName = (): string => bytesToHex(crypto.getRandomValues(new Uint8Array(4)))

/** How long another host of a log leaves it to the first to tell others of it (`tell`). */
export const OTHER_HOST_TELLS_MS = 10_000

/** The date an entry shows, or null where its author is hidden. */
export function shownAuthorTime({ entry, at }: StoredLogEntry): number | null {
  return entry === undefined || decodeAnyEntry(entry).head.at !== null ? at : null
}

/** A genesis somebody sent, as it will be read from the store: its own fields and no others, each in its place. */
export function asRead(genesis: DomainLogGenesis): DomainLogGenesis {
  if (!isGenesisOf(genesis, genesis.logId)) throw new Error('GENESIS_INVALID: the log id does not hash the genesis')
  return readGenesis(genesisBytes(genesis))
}

/** Whether the log still names what a kept lockbox holds: the epoch, or in somebody's seat a secret of their own. */
export function inForce(registers: AuthorityRegisters, lb: GroupLockbox): boolean {
  return isSeatGroup(lb.group) ? seatNames(registers, lb) : registers.groups.get(lb.group)?.epochs.has(lb.epoch) === true
}

/** The registers after every authority fact dated before `t` (the genesis's before the first). */
export function registersBeforeIn(log: HostLogState, fold: AuthorityFold, t: number): AuthorityRegisters {
  let lo = 0, hi = fold.times.length
  while (lo < hi) {
    const mid = (lo + hi) >> 1
    if (fold.times[mid]! <= t) lo = mid + 1
    else hi = mid
  }
  return lo === 0 ? AuthorityRegisters.initial(authorityGenesisOf(log.genesis)) : fold.registers[lo - 1]!
}

/** Whether a member writes anything in `domain` (without it, on the page) under `registers`, those in force at an authored time (`ServiceAuthority.registersAt_`). A sealed entry does not say where: the fold judges its topic. */
export function writesIn(log: HostLogState, registers: AuthorityRegisters, principalHex: PrincipalId, at: number, domain?: string): boolean {
  return holdsWithin(authorityStateOf(authorityGenesisOf(log.genesis), registers), deviceSubjectOf(principalHex), 'write', at, domain)
}

/** How far ahead of this clock a domain's facts may be dated (the policy's, or the default's with no policy). */
export function maxFutureSkewMs({ authority }: Pick<HostLogState, 'authority'>, domain: string): number {
  return finalityOf(authority, domain, authority.domainFinality.get(domain)?.[0]?.from)?.maxFutureSkewMs ?? DEFAULT_SETTLEMENT.maxFutureSkewMs
}

/** Whether some program of `domain` decides itself who may do what (`AuthorityRegisters.programsDecide`). */
export function hasPrograms(log: HostLogState, domain: string): boolean { return log.authority.programsDecide(domain, null) }

/** `checkpoint` if whoever starts today takes it: they know the log's last step, and take no root under an earlier one. */
export function standingCheckpoint({ authority }: HostLogState, checkpoint: LogCheckpoint | null): LogCheckpoint | null {
  return checkpoint !== null && sameStep(rootNamed(checkpoint.votes)!.under, authority.signers.step) ? checkpoint : null
}

/** Null where the domain settles no batches, or there is none of this name. */
export function laneSegmentsOf(log: HostLogState, domain: string): readonly LaneSegment[] | null {
  const segments = laneSegments(log.authority.domainFinality.get(domain) ?? [])
  return segments.some(s => s.lane === 'settled-sequence') ? segments : null
}

/**
 * The settlement policies of every binding `domain` ever had, latest first. Not the latest alone: the
 * voters a rotation replaces still close what lies before it, and replicas may refuse the
 * rotation itself as late, which this service does not judge.
 */
export function policiesOf(log: HostLogState, domain: string): readonly ResolvedSettlement[] {
  return (log.authority.domainFinality.get(domain) ?? []).flatMap(b => settlementOf(b.verifier) ?? []).reverse()
}
