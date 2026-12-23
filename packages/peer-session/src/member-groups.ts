/**
 * Members present are drawn into groups, and each topic is decided by one of them (chronolog-ledger,
 * docs/specs/10-MEMBER-CONSENSUS.md section 6). While there are few there is one group: everybody.
 *
 * **The draw** needs no secret that others hold. Whoever enrols fixes a hash chain, one number for each
 * period, so all numbers are settled before anybody knows a seed. When the list of those present for
 * the next period is closed, a few *openers*, drawn from all present, publish their next numbers. The
 * next seed is the hash of the last one and of the numbers that are in. All a liar can do is keep its
 * number back, so `n` liars among the openers choose between `2 ** n` seeds, and the groups are large
 * enough for that.
 *
 * Integers only, so that every replica draws the same.
 */
import { bytesToHex, encodeCanonicalCbor, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import type { SignerSegment } from './log-anchors.js'

/** How many open a number: enough that one of them is honest nearly always, few enough that they have little to choose from. */
export const OPENERS = 8
/** Of how many in a group fewer than one may lie, so that the honest alone make an entry final (`placeWeight`). */
const SHARE = 5
/** With hourly periods and the worst choice of seeds each time, a group has more liars than it reckons with less than once in a million years. */
const PERIODS_PER_BAD_GROUP = 1_000_000n * 8_766n * 2n ** BigInt(OPENERS)

const hash = (label: string, ...parts: Uint8Array[]): string => bytesToHex(sha256Sync(encodeCanonicalCbor([`chronolog/member-groups/${label}`, ...parts])))
const keyed = (label: string, seed: string, name: string): string => hash(label, hexToBytes(seed), utf8(name))

/** The number before `number` in a member's chain. What a member publishes on enrolling is `periods` steps before its last one. */
export const before = (number: string): string => hash('chain', hexToBytes(number))

/** Whether `number` is the one for `steps` periods after that in which `known` was. */
export function opens(known: string, number: string, steps: number): boolean {
  let at = number
  for (let i = 0; i < steps; i++) at = before(at)
  return at === known
}

/** Members in the order a seed puts them into. */
const inOrder = (label: string, seed: string, members: readonly string[]): readonly string[] =>
  members.map(m => [keyed(label, seed, m), m] as const).sort(([a], [b]) => a < b ? -1 : 1).map(([, m]) => m)

/** Who opens a number in the period that `seed` is for, `present` in it. */
export const openersOf = (seed: string, present: readonly string[]): readonly string[] => inOrder('opener', seed, present).slice(0, OPENERS)

/** The seed after `seed`: `opened` are the numbers that are in, by opener. With none it follows from the last one alone. */
export function nextSeed(seed: string, opened: ReadonlyMap<string, string>): string {
  const parts = [...opened].sort(([a], [b]) => a < b ? -1 : 1).flatMap(([who, number]) => [utf8(who), hexToBytes(number)])
  return hash('seed', hexToBytes(seed), ...parts)
}

function choose(n: number, k: number): bigint {
  if (k < 0 || k > n) return 0n
  let c = 1n
  for (let i = 1; i <= Math.min(k, n - k); i++) c = c * BigInt(n - i + 1) / BigInt(i)
  return c
}

/** Whether `count` groups of `size`, drawn from `present` of whom `liars` lie, are all sound often enough. */
function sound(present: number, liars: number, size: number, count: number): boolean {
  const reckoned = Math.floor((size - 1) / SHARE), most = Math.min(liars, size)
  // The ways to draw a group with more liars than it reckons with
  let bad = 0n, i = Math.max(reckoned + 1, size - (present - liars))
  let ways = choose(liars, i) * choose(present - liars, size - i)
  for (; i <= most; i++) {
    bad += ways
    ways = ways * BigInt(liars - i) * BigInt(size - i) / (BigInt(i + 1) * BigInt(present - liars - size + i + 1))
  }
  return bad * BigInt(count) * PERIODS_PER_BAD_GROUP <= choose(present, size)
}

/** Into how many groups `present` members are drawn when `liars` of them may lie. */
export function groupCount(present: number, liars: number): number {
  const fits = (count: number): boolean => {
    const size = Math.floor(present / count)
    return size > SHARE && sound(present, liars, size, count) && (present % count === 0 || sound(present, liars, size + 1, count))
  }
  let low = 1, high = Math.max(1, Math.floor(present / (SHARE + 1)))
  while (low < high) {
    const mid = Math.ceil((low + high) / 2)
    if (fits(mid)) low = mid; else high = mid - 1
  }
  return low
}

/** The groups of the period that begins at `segment.from`. Each member present is in one, and each group reckons with less than a fifth of liars; one alone with all there may be. */
export function drawGroups(seed: string, segment: SignerSegment<string>): readonly SignerSegment<string>[] {
  const { from, signers, liars = 0 } = segment, count = groupCount(signers.length, liars)
  if (count === 1) return [segment]
  const row = inOrder('group', seed, signers)
  return Array.from({ length: count }, (_, g) => {
    const of = row.filter((_, i) => i % count === g).sort()
    return { from, signers: of, liars: Math.floor((of.length - 1) / SHARE) }
  })
}

/** Which of `count` groups decides about `topic`. */
export const groupOfTopic = (seed: string, topic: string, count: number): number => Number(BigInt('0x' + keyed('topic', seed, topic)) % BigInt(count))
