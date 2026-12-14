/**
 * Guest write limits (`guest_limits`), decided from the facts themselves: every replica and
 * the service count each guest's facts per key, per signed-in account and for all guests of the log
 * together, in windows of the facts' author time (`floor(authorTime / windowMs)`), in authored order
 * `(authorTime, factId)`. A fact past a limit is excluded (refused as `quota`) and counts toward
 * nothing; so is a guest fact larger than `maxFactBytes`. The answer depends only on the facts held,
 * not on when or how they arrived (service, peer link, restore), nor on any service clock.
 */
import { bytesToHex } from '@chronolog/canonical'
import { encodeSignedFact, importedFactOf, type SignedFact } from '@chronolog/kernel'
import { guestLimitsOf, guestStanding, opensGuestWrites, type AuthorityGenesis, type AuthorityRegisters, type GuestLimits } from './datalog-authority.js'

/** One guest fact as the limits count it. */
export interface GuestQuotaItem {
  readonly id: string
  readonly t: number
  readonly key: string
  readonly account: string | null
  readonly bytes: number
  readonly limits: Required<GuestLimits>
}

/** The rejection code of a fact excluded by the guest limits. */
export const GUEST_QUOTA_CODE = 'quota'

/**
 * `fact` as the guest limits count it, or null when they do not: it carries no command, no grant
 * opens a topic to non-members at its time (`opensGuestWrites`), or for one of its commands its
 * author has no guest standing (`guestStanding`: a joined device writes as itself, a member, and an
 * unjoined key without `write` is refused by the fold as unauthorized) or its write joins an open
 * page (`joins`: `write` on the page itself, a member's write). As the fold judges it: a guest is
 * a key that has not joined whose `write` comes only from a grant below the page, so a topic grant
 * to `@anyone` or `@signed-in` never makes it a member. `regs` are the authority registers through
 * the fact's author time. An import (`importedFactOf`) counts as the command it carries, written
 * by that command's author at the import's author time.
 */
export function guestQuotaItem(
  id: string,
  fact: SignedFact,
  genesis: AuthorityGenesis,
  regs: AuthorityRegisters,
): GuestQuotaItem | null {
  if (!opensGuestWrites(regs)) return null
  // An import counts as its command's author writing here, at the import's place: in the window of
  // the import's author time, like any guest write dated then (the original's window is long closed)
  const imported = importedFactOf(fact)
  const writing: SignedFact = imported === null ? fact : { ...imported, target: fact.target }
  const topics = writing.parts.flatMap(p => (p.kind === 'command' ? [p.topic] : []))
  if (topics.length === 0) return null
  const key = bytesToHex(writing.author)
  const t = fact.authorTime ?? 0
  let account: string | null = null
  for (const topic of topics) {
    const standing = guestStanding(genesis, regs, writing, topic, t)
    if (standing === undefined || standing.joins !== undefined) return null
    account = standing.account
  }
  return { id, t, key, account, bytes: encodeSignedFact(imported ?? fact).byteLength, limits: guestLimitsOf(regs.guestLimits) }
}

const compare = (a: GuestQuotaItem, b: GuestQuotaItem) => a.t - b.t || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)

/**
 * The ids of the guest facts the limits exclude, among `items` (any order): in authored order, a
 * fact is excluded when it is too large or when its key, its account or the log's guests together
 * already reached their limit in its window; an excluded fact counts toward nothing.
 */
export function guestQuotaExcluded(items: readonly GuestQuotaItem[]): Set<string> {
  const excluded = new Set<string>()
  const counts = new Map<string, number>()
  for (const item of [...items].sort(compare)) {
    const l = item.limits
    if (item.bytes > l.maxFactBytes) { excluded.add(item.id); continue }
    const bucket = `${l.windowMs}:${Math.floor(item.t / l.windowMs)}`
    const subjects: [string, number][] = [[`${bucket}:log`, l.perLog], [`${bucket}:key:${item.key}`, l.perKey]]
    if (item.account !== null) subjects.push([`${bucket}:account:${item.account}`, l.perAccount])
    if (subjects.some(([s, max]) => (counts.get(s) ?? 0) >= max)) { excluded.add(item.id); continue }
    for (const [s] of subjects) counts.set(s, (counts.get(s) ?? 0) + 1)
  }
  return excluded
}

/** The author-time window `[from, to)` a fact dated `t` is counted in under `limits`. */
export function guestQuotaWindow(t: number, limits: Required<GuestLimits>): { readonly from: number; readonly to: number } {
  const from = Math.floor(t / limits.windowMs) * limits.windowMs
  return { from, to: from + limits.windowMs }
}
