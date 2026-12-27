import { isTemplate } from '@chronolog/canonical'

/** `to` needs what `from` has. `strict`: all of it, so `from` has to be done first and no circle may lead through here. */
export interface Arrow { readonly from: string; readonly to: string; readonly strict: boolean }

/** A strict arrow lies on a circle. */
export class CircleError extends Error {
  readonly code = 'CIRCLE' as const
  /** `circle`: each name with the one it leads to after it, the first one again at the end. */
  constructor(readonly circle: readonly string[], readonly arrow: Arrow) {
    super(`CIRCLE: ${circle.join(' -> ')}`)
    this.name = 'CircleError'
  }
}

/** The shortest way over `next` from `from` to `to`, both included. */
function way(from: string, to: string, next: ReadonlyMap<string, readonly string[]>): string[] {
  const before = new Map<string, string | undefined>([[from, undefined]])
  for (const at of before.keys()) {
    if (at === to) break
    for (const n of next.get(at) ?? []) if (!before.has(n)) before.set(n, at)
  }
  const out: string[] = []
  for (let at: string | undefined = to; at !== undefined; at = before.get(at)) out.unshift(at)
  return out
}

/**
 * The names in layers, each after all that lead into it. Names that lead to each other over arrows that aren't strict share one; a strict arrow within a
 * layer is a `CircleError`. The same names and arrows give the same layers, in whatever order they come.
 */
export function layersOf(names: Iterable<string>, arrows: readonly Arrow[]): readonly (readonly string[])[] {
  const next = new Map<string, string[]>()
  for (const name of new Set([...names, ...arrows.flatMap(a => [a.from, a.to])].sort())) next.set(name, [])
  for (const { from, to } of arrows) next.get(from)!.push(to)
  for (const [name, to] of next) next.set(name, [...new Set(to)].sort())

  // Tarjan's components, without a call for each name on the way: a chain of topics may be longer than a device's stack
  const found = new Map<string, number>(), low = new Map<string, number>(), layerOf = new Map<string, number>(), open: string[] = [], layers: string[][] = []
  const enter = (name: string): { readonly name: string; readonly rest: Iterator<string> } => {
    found.set(name, found.size)
    low.set(name, found.get(name)!)
    open.push(name)
    return { name, rest: next.get(name)!.values() }
  }
  for (const first of next.keys()) {
    const path = found.has(first) ? [] : [enter(first)]
    while (path.length > 0) {
      const { name, rest } = path.at(-1)!, step = rest.next()
      if (!step.done) {
        if (!found.has(step.value)) path.push(enter(step.value))
        else if (!layerOf.has(step.value)) low.set(name, Math.min(low.get(name)!, found.get(step.value)!))
        continue
      }
      path.pop()
      const above = path.at(-1)?.name
      if (above !== undefined) low.set(above, Math.min(low.get(above)!, low.get(name)!))
      if (low.get(name) !== found.get(name)) continue
      const layer = open.splice(open.lastIndexOf(name)).sort()
      for (const member of layer) layerOf.set(member, layers.length)
      layers.push(layer)
    }
  }
  const bad = arrows.find(a => a.strict && layerOf.get(a.from) === layerOf.get(a.to))
  if (bad !== undefined) throw new CircleError([bad.from, ...way(bad.to, bad.from, next)], bad)
  // The last that anything leads to was found first
  return layers.reverse()
}

/** Whether some topic could have both names: they have as many parts, and each part is the same or `*` in one of them. */
function meet(a: string, b: string): boolean {
  const x = a.split('/'), y = b.split('/')
  return x.length === y.length && x.every((part, i) => part === y[i] || part === '*' || y[i] === '*')
}

/**
 * The topics that send to each other, in layers: each topic runs at most once, after all that send to it. A name is a topic or a family (`procs/*`). A
 * family is one place, together with every name that some topic of it could have, so one that sends to its own topics is a circle. A circle is a `CircleError`.
 */
export function topicLayers(sends: readonly { readonly from: string; readonly to: string }[]): readonly (readonly string[])[] {
  const names = [...new Set(sends.flatMap(s => [s.from, s.to]))].sort(), place = new Map(names.map(n => [n, n]))
  const placeOf = (name: string): string => { let at = name; while (place.get(at) !== at) at = place.get(at)!; return at }
  // A family gives the place its name, the widest one first
  const stars = (n: string): number => n.split('*').length
  for (const family of names.filter(isTemplate).sort((a, b) => stars(b) - stars(a))) {
    for (const name of names) {
      const [at, other] = [placeOf(family), placeOf(name)]
      if (at !== other && meet(family, name)) place.set(other, at)
    }
  }
  const members = new Map<string, string[]>()
  for (const name of names) members.set(placeOf(name), [...members.get(placeOf(name)) ?? [], name])
  return layersOf(members.keys(), sends.map(s => ({ from: placeOf(s.from), to: placeOf(s.to), strict: true }))).map(layer => layer.flatMap(at => members.get(at)!))
}
