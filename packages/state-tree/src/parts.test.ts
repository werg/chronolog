import { blake3 } from '@noble/hashes/blake3.js'
import { afterEach, describe, expect, it } from 'vitest'
import { amount, amounts, areSteps, placeOf, type Step } from '@chronolog/canonical'
import { digestBytes } from './oracle/blake3.js'
import { placeOf as oraclePlaceOf } from './oracle/layout.js'
import { changes, check, keyOf, type NewPart, type PartsTree, type StateParts, stateParts, Tree, treeNodes, WitnessError, type Path } from './index.js'

const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex')

/** Keeps parts by a hash of its own, as a store of content does, and finds them by the ways a tree names them. */
class Shelf {
  readonly parts = new Map<string, { readonly bytes: Uint8Array; readonly links: readonly string[] }>()
  put(known: Map<string, string>, made: readonly NewPart[]): string | undefined {
    const names: string[] = []
    for (const part of made) {
      const links = part.links.map(l => 'made' in l ? names[l.made]! : 'node' in l ? this.parts.get(known.get(hex(l.node))!)!.links[l.at]! : known.get(hex(l.digest))!)
      const name = hex(blake3(Buffer.concat([part.bytes, Buffer.from(links.join(''), 'hex')])))
      this.parts.set(name, { bytes: part.bytes, links })
      known.set(hex(part.digest), name)
      names.push(name)
    }
    return names.at(-1)
  }
}

const open: StateParts[] = []
afterEach(() => { for (const parts of open.splice(0)) parts.close() })
const shelf = (keys?: Parameters<typeof stateParts>[0]): StateParts => { const parts = stateParts(keys); open.push(parts); return parts }

/** The value at `path`, with what it lacks loaded, and how often something had to be asked for. */
function read(parts: StateParts, tree: PartsTree, path: readonly string[], from: Shelf, known: Map<string, string>, look: 'whole' | 'keys' = 'whole'): { readonly value: unknown; readonly rounds: number; readonly loaded: number } {
  let loaded = 0
  for (let rounds = 0; ; rounds++) {
    const answer = parts[look](tree, path)
    if (answer.found !== 'lacking') return { value: answer.found ? answer.value : undefined, rounds, loaded }
    for (const digest of answer.digests) {
      const place = parts.placeOf(digest)
      if (place !== null) known.set(hex(digest), from.parts.get(known.get(hex(place.node))!)!.links[place.at]!)
      parts.load(digest, from.parts.get(known.get(hex(digest))!)!.bytes)
      loaded++
    }
  }
}

const made = <T extends object>(value: T): Exclude<T, { readonly found: 'missing' }> => {
  if ('found' in value && value.found === 'missing') throw new Error('a part is missing')
  return value as Exclude<T, { readonly found: 'missing' }>
}
const state = (rows: number) => ({
  topic: { notes: { rows: Array.from({ length: rows }, (_, i) => ({ id: `n${i}`, text: `note ${i} says nothing much`, done: i % 3 === 0, at: 1.5 + i })) }, title: { text: 'Plans', long: 'a longer text '.repeat(700) } },
  last: new Map<string | number, unknown>([['notes', new Uint8Array(32).fill(3)], [7, null]]),
})
const secret = (n: number) => keyOf(new Uint8Array(32).fill(n))

describe.each([['public', undefined], ['private', { all: new Map([[1, secret(1)], [2, secret(2)]]), write: 2 }]] as const)('a %s state in parts', (_name, keys) => {
  it('has the root of the whole tree, and is read back from that root alone', () => {
    const value = state(400), whole = Tree.of(value, keys && [secret(1), secret(2)])
    const writer = shelf(keys), store = new Shelf(), tree = writer.of(value)
    expect(hex(tree.root)).toBe(hex(whole.root))
    const parts = made(writer.write(tree)), top = store.put(new Map(), parts)!
    expect(store.parts.size).toBeGreaterThan(8)
    expect(writer.write(tree)).toEqual([])
    const reader = shelf(keys), known = new Map([[hex(tree.root), top]]), again = reader.open(tree.root)
    const title = read(reader, again, ['topic', 'title'], store, known)
    expect(title.value).toEqual(value.topic.title)
    // Only the way there and the text's own pieces
    expect(title.loaded).toBeLessThan(store.parts.size / 2)
    const all = read(reader, again, [], store, known)
    expect(all.value).toEqual(value)
    expect(all.rounds).toBeLessThanOrEqual(5)
    expect(read(reader, again, ['topic', 'none'], store, known).value).toBeUndefined()
    // A link's digest is that of the part it leads to
    for (const part of parts) for (const link of part.links) if ('made' in link) expect(link.digest).toEqual(parts[link.made]!.digest)
    writer.release(tree); reader.release(again); whole.release()
  })

  it('tells the keys of a map without loading what stands under them', () => {
    const value = { topic: Object.fromEntries(Array.from({ length: 60 }, (_, i) => [`t${i}`, { text: 'x'.repeat(3000), by: {} }])) }
    const writer = shelf(keys), store = new Shelf(), tree = writer.of(value), top = store.put(new Map(), made(writer.write(tree)))!
    const reader = shelf(keys), again = reader.open(tree.root), known = new Map([[hex(tree.root), top]])
    const ways = read(reader, again, ['topic'], store, known, 'keys')
    expect((ways.value as string[]).sort()).toEqual(Object.keys(value.topic).sort())
    expect(ways.loaded).toBeLessThan(6)
    expect(read(reader, again, ['none'], store, known, 'keys').value).toBeUndefined()
    writer.release(tree); reader.release(again)
  })

  it('proves what stands in a place as if that were a state of its own, with only the parts on the way', () => {
    const writer = shelf(keys), store = new Shelf(), tree = writer.of(state(400)), known = new Map<string, string>()
    known.set(hex(tree.root), store.put(new Map(), made(writer.write(tree)))!)
    const reader = shelf(keys), again = reader.open(tree.root)
    let loaded = 0
    const proof = (start: number, path: Path): Uint8Array | null => {
      for (;;) {
        const answer = reader.proof(again, start, path, { neighbours: true })
        if (answer === null || !('found' in answer)) return answer
        const digest = answer.digest, place = reader.placeOf(digest)
        if (place !== null) known.set(hex(digest), store.parts.get(known.get(hex(place.node))!)!.links[place.at]!)
        reader.load(digest, store.parts.get(known.get(hex(digest))!)!.bytes)
        loaded++
      }
    }
    const row = ['topic', 'notes', 'rows', 300, 'text'], witness = proof(1, row)!, root = made(reader.digest(again, ['topic'])!)
    expect(loaded).toBeLessThan(store.parts.size / 2)
    expect(check(root, row.slice(1), witness)).toMatchObject({ found: 'value', value: 'note 300 says nothing much' })
    expect(check(root, ['none'], proof(1, ['topic', 'none'])!)).toEqual({ found: false })
    expect(check(tree.root, row, proof(0, row)!)).toMatchObject({ found: 'value' })
    expect(() => check(tree.root, row.slice(1), witness)).toThrow(WitnessError)
    expect(proof(1, ['none', 'a'])).toBeNull()
    if (keys === undefined) expect(hex(root)).toBe(hex(Tree.of(state(400).topic).root))
    else expect(() => reader.proof(again, 1, ['topic', 'none'])).toThrow('NEIGHBOUR')
  })

  it('writes only what a change made new, and a device that opened the root writes the same', () => {
    const before = state(400), after = structuredClone(before)
    after.topic.notes.rows[17]!.text = 'changed'
    const one = shelf(keys), store = new Shelf(), known = new Map<string, string>()
    const first = one.of(before), top = store.put(known, made(one.write(first)))!, size = store.parts.size
    const next = made(one.with(first, changes(before, after))), parts = made(one.write(next))
    expect(parts.length).toBeLessThan(size / 4)
    const told = store.put(known, parts)
    const other = shelf(keys), theirs = new Map([[hex(first.root), top]]), opened = other.open(first.root)
    let step = other.with(opened, changes(before, after))
    for (let i = 0; 'found' in step; i++) {
      expect(i).toBeLessThan(20)
      const place = other.placeOf(step.digest)
      if (place !== null) theirs.set(hex(step.digest), store.parts.get(theirs.get(hex(place.node))!)!.links[place.at]!)
      other.load(step.digest, store.parts.get(theirs.get(hex(step.digest))!)!.bytes)
      step = other.with(opened, changes(before, after))
    }
    expect(hex(step.root)).toBe(hex(next.root))
    expect(store.put(theirs, made(other.write(step)))).toBe(told)
    one.release(first); one.release(next); other.release(opened); other.release(step)
  })

  it('writes a value again whose node a sweep took, though it was only loaded, and names a state of its own as before', () => {
    const before = { topic: { a: { rows: Object.fromEntries(Array.from({ length: 60 }, (_, i) => [`k${i}`, `value ${i} `.repeat(4)])) }, b: { n: 1 } } }
    const without = { topic: { b: { n: 1 } } }
    const writer = shelf(keys), store = new Shelf(), tree = writer.of(before), top = store.put(new Map(), made(writer.write(tree)))!
    const reader = shelf(keys), opened = reader.open(tree.root), known = new Map([[hex(tree.root), top]])
    expect(read(reader, opened, [], store, known).value).toEqual(before)
    const next = made(reader.with(opened, changes(before, without)))
    const nextTop = store.put(known, made(reader.write(next)))!
    reader.release(opened)
    reader.keep([next.root])
    const stays = new Set<string>()
    for (const names = [nextTop]; names.length > 0;) { const name = names.pop()!; stays.add(name); names.push(...store.parts.get(name)!.links) }
    for (const name of store.parts.keys()) if (!stays.has(name)) store.parts.delete(name)
    const back = made(reader.with(next, changes(without, before))), parts = made(reader.write(back))
    expect(parts.flatMap(part => part.links.filter(link => 'own' in link))).toEqual([])
    const cold = shelf(keys), theirs = new Map([[hex(back.root), store.put(known, parts)!]])
    expect(read(cold, cold.open(back.root), [], store, theirs).value).toEqual(before)
    // A state that stands here by its root alone is nobody's to write here: it stays named as that
    const other = Tree.of({ rows: before.topic.a.rows, apart: true }, keys && [secret(1), secret(2)])
    const with_ = made(reader.with(back, [{ path: ['topic', 'c'], known: other.root, private: keys !== undefined }]))
    for (let turn = 0; turn < 2; turn++) {
      const written = made(reader.write(with_)), own = written.flatMap(part => part.links.filter(link => 'own' in link).map(link => hex(link.digest)))
      expect(own).toEqual([hex(other.root)])
      expect(written.map(part => hex(part.digest))).not.toContain(hex(other.root))
      reader.keep([])
    }
    writer.release(tree); reader.release(next); reader.release(back); reader.release(with_); other.release()
  })

  it('refuses the bytes of another part, and goes on with the right ones', () => {
    const value = state(200), one = shelf(keys), store = new Shelf(), tree = one.of(value)
    const parts = made(one.write(tree)), top = store.put(new Map(), parts)!
    const reader = shelf(keys), again = reader.open(tree.root)
    expect(reader.whole(again, [])).toMatchObject({ found: 'lacking', digests: [tree.root] })
    expect(() => reader.load(tree.root, parts[0]!.bytes)).toThrow(WitnessError)
    expect(read(reader, again, [], store, new Map([[hex(tree.root), top]])).value).toEqual(value)
    one.release(tree); reader.release(again)
  })
})

it('keeps an amount and a row of the same name apart, says which is which, and takes nothing else for an amount', () => {
  const parts = shelf(), empty = parts.of({}), gold = amount('money', 'gold'), plain = ['money', 'gold']
  const maps = [{ path: ['money'], value: {} }, { path: amounts('money'), value: {} }], rows = [{ path: gold, value: 5 }, { path: plain, value: 'x' }]
  const ways = [rows, rows.toReversed()].map(some => some.reduce((tree, edit) => made(parts.with(tree, [edit])), made(parts.with(empty, maps))))
  expect(hex(ways[0]!.root)).toBe(hex(ways[1]!.root))
  expect(parts.whole(ways[0]!, gold)).toEqual({ found: 'value', value: 5 })
  expect(parts.whole(ways[0]!, plain)).toEqual({ found: 'value', value: 'x' })
  const all = parts.whole(ways[0]!, []) as { value: Map<Step, unknown> }
  expect([...all.value].sort(([a], [b]) => (String(a) < String(b) ? 1 : -1))).toEqual([['money', { gold: 'x' }], [[5, 'money'], new Map([[[4, 'gold'], 5]])]])
  for (const value of [-1, 'x', null, {}]) expect(() => parts.with(ways[0]!, [{ path: gold, value }])).toThrow()
  for (const path of [[[4, 'gold']], [[5, 'money'], 'gold'], ['money', [4, 'gold']], [...gold, 'more']] as Path[]) {
    expect(areSteps(path)).toBe(false)
    expect(() => parts.with(ways[0]!, [{ path, value: 1 }])).toThrow()
  }
  for (const step of gold) expect(digestBytes(oraclePlaceOf(step))).toEqual(placeOf(step))
})

it('gives all of its memory back', () => {
  const nodes = treeNodes(), parts = shelf()
  let tree = parts.of(state(50)), was = state(50)
  for (let i = 0; i < 30; i++) {
    const now = structuredClone(was)
    now.topic.notes.rows[i]!.done = !now.topic.notes.rows[i]!.done
    const next = made(parts.with(tree, changes(was, now)))
    parts.release(tree)
    tree = next; was = now
  }
  expect(parts.whole(tree, [])).toEqual({ found: 'value', value: was })
  parts.release(tree)
  expect(treeNodes()).toBe(nodes)
})
