/**
 * Into how many groups the members present are drawn (member-groups.ts). Integers only, so that every replica comes to the same.
 */

/** Of how many in a group fewer than one may lie, so that the honest alone make an entry final (`placeWeight`). */
export const SHARE = 5
/** Between how many seeds the openers can choose at most, if all of them lie. */
const CHOICES = 2n ** 8n
/** With hourly periods and the worst choice of seeds each time, a group has more liars than it reckons with less than once in a million years. */
const PERIODS_PER_BAD_GROUP = 1_000_000n * 8_766n * CHOICES

/**
 * How likely it is, times `2 ** bits`, that `k` of `n` fall into one of `count` groups, for k = 0 … n: each member falls by itself. Never less than it is.
 * The first is the smallest, about `2 ** (-2 * n / count)` at least, and `bits` have to be well more than that takes.
 */
function* fallInto(n: number, count: number, bits: bigint): Generator<bigint> {
  const others = BigInt(count - 1)
  // ((count - 1) / count) ** n, in exact numbers but for the last step
  let p = ((others ** BigInt(n) << bits) + BigInt(count) ** BigInt(n) - 1n) / BigInt(count) ** BigInt(n)
  for (let k = 0; ; k++) {
    yield p
    if (k === n) return
    const under = BigInt(k + 1) * others
    p = (p * BigInt(n - k) + under - 1n) / under
  }
}

/** Whether `count` groups that `present` members fall into, of whom `liars` lie, are all sound often enough. */
function sound(present: number, liars: number, count: number): boolean {
  const honest = present - liars, bits = BigInt(4 * Math.ceil(present / count) + 128), ways = fallInto(honest, count, bits)
  // A group is not if a fifth or more of it lie: with x liars it has 4 * x honest ones at most. One that nobody is in isn't either
  let few = 0n, next = 0, bad = 0n, x = 0
  for (const p of fallInto(liars, count, bits)) {
    for (; next <= Math.min(honest, (SHARE - 1) * x); next++) few += ways.next().value as bigint
    bad += p * few
    x++
  }
  return bad * BigInt(count) * PERIODS_PER_BAD_GROUP <= 1n << 2n * bits
}

const COUNTS = new Map<string, number>()
/** Into how many groups `present` members are drawn when `liars` of them may lie. */
export function groupCount(present: number, liars: number): number {
  const of = `${present}/${liars}`, known = COUNTS.get(of) ?? countGroups(present, liars)
  if (COUNTS.size > 1_000) COUNTS.clear()
  COUNTS.set(of, known)
  return known
}
function countGroups(present: number, liars: number): number {
  let low = 1, high = Math.max(1, Math.floor(present / (SHARE + 1)))
  while (low < high) {
    const mid = Math.ceil((low + high) / 2)
    if (sound(present, Math.min(liars, present), mid)) low = mid; else high = mid - 1
  }
  return low
}
