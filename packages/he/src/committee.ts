/** Seats and subsets (docs/HOMOMORPHIC.md §5.2): a subset is all seats but `f`, and its rank the place of those among all such `f`. */
export class Committee {
  /** By rank: the seats of the subset, ascending. */
  readonly subsets: readonly (readonly number[])[]
  constructor(readonly n: number, readonly f: number) {
    if (!(f >= 1 && f <= 4 && n === 3 * f + 1)) throw new RangeError(`HE_COMMITTEE: ${n} seats of which ${f} may be corrupt`)
    const out: (readonly number[])[] = []
    const leave = (without: readonly number[], next: number): void => {
      if (without.length === f) out.push(Array.from({ length: n }, (_, seat) => seat).filter(seat => !without.includes(seat)))
      else for (let seat = next; seat < n; seat++) leave([...without, seat], seat + 1)
    }
    leave([], 0)
    this.subsets = out
  }
  /** How many have to post the same (§5.5). */
  get quorum(): number { return this.f + 1 }
  has(rank: number, seat: number): boolean { return this.subsets[rank]?.includes(seat) === true }
  /** The subsets that the seat is in, ascending. */
  ranksOf(seat: number): readonly number[] { return this.subsets.flatMap((of, rank) => of.includes(seat) ? [rank] : []) }
  /** Who deals the subset once `skip` may not; null if nobody is left. */
  dealer(rank: number, skip: readonly number[] = []): number | null {
    const members = this.subsets[rank]!
    for (let i = 0; i < members.length; i++) {
      const seat = members[(rank + i) % members.length]!
      if (!skip.includes(seat)) return seat
    }
    return null
  }
}
const known = new Map<number, Committee>()
export function committeeOf({ f, seats }: { readonly f: number; readonly seats: { readonly length: number } }): Committee {
  let of = known.get(f)
  if (of === undefined || of.n !== seats.length) known.set(f, of = new Committee(seats.length, f))
  return of
}
