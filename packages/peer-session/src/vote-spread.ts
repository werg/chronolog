/**
 * How a vote reaches everybody whom it is for, each once, when no device is linked to all the others (docs/FINALITY.md, "Votes by tag").
 *
 * All ids lie on a ring. Whoever has a vote hands it to the devices it is linked to, and with it the tags for those whom each is
 * closest to. A device passes on only through one that is closer to the recipient than it is itself. So nothing goes in circles, also where
 * two devices don't see the same ones there, and nobody has to know who is linked to whom.
 */

const RING = 2n ** 64n
/** What of an id says where it lies. */
export const placeOf = (id: string): string => id.slice(0, 16)
const at = (id: string): bigint => BigInt(`0x${placeOf(id)}`)
const apart = (a: bigint, b: bigint): bigint => { const d = a < b ? b - a : a - b; return d * 2n > RING ? RING - d : d }

/**
 * For whom each of `linked` gets the vote, all by their ids in hex or by their places (`placeOf`). Those to whom no linked device is closer are with none: they get the vote signed, as
 * anybody does who asks for what they lack.
 */
export function passOn(self: string, linked: Iterable<string>, to: Iterable<string>): Map<string, string[]> {
  const out = new Map<string, string[]>(), wanting = new Map([...to].map(id => [placeOf(id), id])), own = at(self)
  const links = [...linked].map(id => ({ id, at: at(id) })), first = links.filter(({ id }) => wanting.has(placeOf(id)))
  const closest = (among: typeof links, place: bigint): string | null => {
    let best: string | null = null, near = apart(own, place)
    for (const link of among) { const d = apart(link.at, place); if (d < near) { best = link.id; near = d } }
    return best
  }
  for (const [place, id] of wanting) {
    if (place === placeOf(self)) continue
    // Through somebody who gets it anyway, if one of them is closer
    const best = closest(first, at(id)) ?? closest(links, at(id))
    if (best === null) continue
    const theirs = out.get(best)
    if (theirs === undefined) out.set(best, [id])
    else theirs.push(id)
  }
  return out
}
