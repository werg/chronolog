/**
 * Guest write limits (`guest_writes.limits`), decided from the facts themselves: every replica and
 * the service count each guest's facts per key, per signed-in account and for all guests of the log
 * together, in windows of the facts' author time (`floor(authorTime / windowMs)`), in authored order
 * `(authorTime, factId)`; a key new to the log at a fact's time counts against `perNewKey`. A fact past a limit is excluded (refused as `quota`) and counts toward
 * nothing; so is a guest fact larger than `maxFactBytes`. The answer depends only on the facts held,
 * not on when or how they arrived (service, peer link, restore), nor on any service clock.
 */
import { bytesToHex } from '@chronolog/canonical'
import { encodeSignedFact, type SignedFact } from '@chronolog/kernel'
import { guestLimitsOf, guestStanding, type AuthorityGenesis, type AuthorityRegisters, type GuestLimits } from './datalog-authority.js'

/** One guest fact as the limits count it. */
export interface GuestQuotaItem {
  readonly id: string
  readonly t: number
  readonly key: string
  readonly account: string | null
  readonly bytes: number
  readonly limits: Required<GuestLimits>
  /**
   * Already decided as counted (a checkpoint carries it, or the service holds it): it counts toward
   * every limit and is never excluded again, whatever earlier facts are missing around it.
   */
  readonly decided?: true
}

/** The rejection code of a fact excluded by the guest limits. */
export const GUEST_QUOTA_CODE = 'quota'

/**
 * `fact` as the guest limits count it, or null when they do not: it carries no command, the log
 * takes no guest writes at its time, its author may write there as a member, or it lacks guest
 * standing for one of its commands (the fold refuses it as unauthorized; it is not a guest write).
 * `regs` are the authority registers through the fact's author time; `isWriter` whether its author
 * may write a topic then.
 */
export function guestQuotaItem(
  id: string,
  fact: SignedFact,
  genesis: Pick<AuthorityGenesis, 'logId' | 'trustedIssuers'>,
  regs: Pick<AuthorityRegisters, 'guestWrites' | 'banned'>,
  isWriter: (authorHex: string, topic: string) => boolean,
): GuestQuotaItem | null {
  if (regs.guestWrites === null) return null
  const topics = fact.parts.flatMap(p => (p.kind === 'command' ? [p.topic] : []))
  if (topics.length === 0) return null
  const key = bytesToHex(fact.author)
  if (isWriter(key, topics[0]!)) return null
  const t = fact.authorTime ?? 0
  let account: string | null = null
  for (const topic of topics) {
    const standing = guestStanding(genesis, regs, fact, topic, t)
    if (standing === undefined) return null
    account = standing.account
  }
  return { id, t, key, account, bytes: encodeSignedFact(fact).byteLength, limits: guestLimitsOf(regs.guestWrites) }
}

const compare = (a: GuestQuotaItem, b: GuestQuotaItem) => a.t - b.t || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)

/**
 * Whether a key is new at `t` under `limits` (`perNewKey` applies): `newKeyMs` is set and none of
 * its counted facts (`times`) is dated in `[t - 2 * newKeyMs, t - newKeyMs]`. A key is so new until
 * it has written for `newKeyMs`, and new again after a pause longer than that.
 */
export function guestQuotaNewKey(times: readonly number[] | undefined, t: number, limits: Required<GuestLimits>): boolean {
  const n = limits.newKeyMs
  return n > 0 && !(times ?? []).some(u => u >= t - 2 * n && u <= t - n)
}

/**
 * The ids of the guest facts the limits exclude, among `items` (any order): in authored order, a
 * fact is excluded when it is too large or when its key, its account or the log's guests together
 * already reached their limit in its window, a new key's limit being `perNewKey` (`newKeyMs`); an
 * excluded fact counts toward nothing, and a decided one (`decided`) is counted as it stands.
 */
export function guestQuotaExcluded(items: readonly GuestQuotaItem[]): Set<string> {
  const excluded = new Set<string>()
  const counts = new Map<string, number>()
  const counted = new Map<string, number[]>()
  for (const item of [...items].sort(compare)) {
    const l = item.limits
    const bucket = `${l.windowMs}:${Math.floor(item.t / l.windowMs)}`
    const times = counted.get(item.key)
    const fresh = guestQuotaNewKey(times, item.t, l)
    const subjects: [string, number][] = [[`${bucket}:log`, l.perLog], [`${bucket}:key:${item.key}`, fresh ? Math.min(l.perKey, l.perNewKey) : l.perKey]]
    if (item.account !== null) subjects.push([`${bucket}:account:${item.account}`, l.perAccount])
    if (item.decided !== true) {
      if (item.bytes > l.maxFactBytes) { excluded.add(item.id); continue }
      if (subjects.some(([s, max]) => (counts.get(s) ?? 0) >= max)) { excluded.add(item.id); continue }
    }
    for (const [s] of subjects) counts.set(s, (counts.get(s) ?? 0) + 1)
    if (times === undefined) counted.set(item.key, [item.t])
    else times.push(item.t)
  }
  return excluded
}

/** How far before a fact the newcomer rule looks: facts dated from `t - lookBackMs` say whether its key is new. */
export function guestQuotaLookBackMs(limits: Required<GuestLimits>): number {
  return 2 * limits.newKeyMs
}

/** The author-time window `[from, to)` a fact dated `t` is counted in under `limits`. */
export function guestQuotaWindow(t: number, limits: Required<GuestLimits>): { readonly from: number; readonly to: number } {
  const from = Math.floor(t / limits.windowMs) * limits.windowMs
  return { from, to: from + limits.windowMs }
}
