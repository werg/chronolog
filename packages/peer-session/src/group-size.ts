/**
 * Into how many pieces the members who were asked are cut (member-draw.ts), and how many liars each reckons with. Integers only, so that every replica comes to the same.
 */

/** So many times as many as may lie have to be in a piece: then those who are honest make an entry final in one exchange (`placeWeight`), even where about a sixth of them went away. */
const ROOM = 6
/** Fewer than so many in a piece are too easily bribed, and too often too few by chance. */
const LEAST = 100
/** Between how many draws somebody can choose in a period, at most: by numbers kept back, and by staying away so that there are more pieces, or fewer (member-draw.ts). */
const CHOICES = 2n ** 12n
/** With hourly periods and the worst choice each time, a piece has more liars than it reckons with less than once in a million years. */
const PERIODS_PER_BAD_PIECE = 1_000_000n * 8_766n * CHOICES

/**
 * How many of `liars` people a part that everybody falls into by itself, with a chance of `num` in `den`, has at most: more in one of `parts` such parts less than once in
 * `PERIODS_PER_BAD_PIECE`. Rounded up all along, so that it is never too few.
 */
export function mostLiars(liars: number, num: number, den: number, parts = 1): number {
  if (liars === 0 || num >= den) return liars
  const of = `${liars}/${num}/${den}/${parts}`, known = MOST.get(of)
  if (known !== undefined) return known
  const p = BigInt(num), q = BigInt(den - num), n = BigInt(liars)
  // The first is the smallest before the middle, about e ** (-n * num / den): the numbers have twice that many bits more than the end needs
  const bits = BigInt(Math.ceil(4 * liars * num / den) + 192), one = 1n << bits
  const chances: bigint[] = []
  let chance = (q ** n * one) / BigInt(den) ** n + 1n
  for (let k = 0n; ; k++) {
    chances.push(chance)
    if (k === n) break
    const under = (k + 1n) * q
    chance = (chance * (n - k) * p + under - 1n) / under
  }
  let more = 0n, most = liars
  while (most > 0) {
    more += chances[most]!
    if (more * BigInt(parts) * PERIODS_PER_BAD_PIECE > one) break
    most--
  }
  if (MOST.size > 1_000) MOST.clear()
  MOST.set(of, most)
  return most
}
const MOST = new Map<string, number>()

/** How many pieces, and how many liars each reckons with, where `there` people came of those asked: `num` in `den` of all, among whom `liars` lie. */
export function piecesOf(there: number, liars: number, num: number, den: number): { readonly pieces: number; readonly liars: number } {
  for (let pieces = Math.floor(there / LEAST); pieces > 1; pieces--) {
    const each = mostLiars(liars, num, den * pieces, pieces)
    if (there >= ROOM * each * pieces) return { pieces, liars: each }
  }
  return { pieces: 1, liars: mostLiars(liars, num, den) }
}
