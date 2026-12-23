import { bytesToHex } from '@chronolog/canonical'
import { residentValue, TopicPage, TopicState, type DomainRows } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { DomainTree, stateKeyOf, type StateNode } from './domain-tree.js'
import { KeptParts } from './kept-parts.js'

const id = (n: number): string => n.toString(16).padStart(64, '0')
const AUTHOR = id(0xa)
const stateOf = (rows: DomainRows, topic: string): unknown => rows.topics.get(topic)

/** A state with a few topics, `big` of them with 400 entries each. */
function rowsOf(topics: Record<string, unknown>, results: Record<string, number> = {}): DomainRows {
  const state = new TopicState()
  for (const [topic, value] of Object.entries(topics)) state.set(topic, value)
  return {
    topics: state, programs: new Map(Object.keys(topics).map(t => [t, id(1)])), writes: new Map(Object.keys(topics).map((t, i) => [t, id(100 + i)])),
    results: new Map(Object.entries(results).map(([topic, first]) => [topic, { first, kept: [0, 1].map(i => ({ factId: id(first + i), operationId: `op-${first + i}`, authorHex: 'ab'.repeat(8), timeMs: 5, result: { n: first + i } })) }])),
    authors: new Map([[AUTHOR, { opId: id(7), authorTimestampMs: 9 }]]), imported: new Set([id(3)]),
  }
}
const big = (of: string): Record<string, unknown> => Object.fromEntries(Array.from({ length: 400 }, (_, i) => [`${of}-${i}`, { text: `${of} says ${i}`.repeat(3), n: i }]))
const topicsOf = (n: number): Record<string, unknown> => ({ small: { n: 1 }, ...Object.fromEntries(Array.from({ length: n }, (_, i) => [`big-${i}`, big(`t${i}`)])) })

/** A store that tells which parts were read. */
function store() {
  const nodes = new Map<string, StateNode>(), read: string[] = []
  return {
    nodes, read, keep: (some: readonly StateNode[]) => { for (const node of some) nodes.set(node.hash, node) },
    here: async (hashes: readonly string[]) => hashes.map(hash => nodes.get(hash) ?? null),
    bad: () => undefined,
    all: async (hashes: readonly string[]) => hashes.map(hash => { read.push(hash); const node = nodes.get(hash); if (node === undefined) throw new Error(`gone ${hash}`); return node }),
  }
}

describe.each([['public', undefined], ['private', stateKeyOf(new Uint8Array(32).fill(7), 3, id(1), 'app')]] as const)('a %s domain as a tree', (_name, key) => {
  it('is opened from where it lies, and a topic is loaded when somebody asks for it', async () => {
    const kept = store(), maker = new DomainTree(key)
    const rows = rowsOf(topicsOf(6), { small: 4, 'big-2': 40 })
    const { ref, nodes } = maker.save(rows)
    kept.keep(nodes)
    expect(ref.root).toBe(bytesToHex(maker.root(rows)))
    expect(ref.epoch).toBe(key?.epoch)

    const reader = new DomainTree(key, kept), opened = await reader.open(ref)
    const first = kept.read.length
    expect(first).toBeLessThan(nodes.length / 4)
    expect([...opened.topics.keys()].sort()).toEqual([...rows.topics.keys()].sort())
    expect([opened.programs, opened.writes, opened.authors, opened.imported]).toEqual([rows.programs, rows.writes, rows.authors, rows.imported])
    // The root of a state nobody looked into needs none of it
    expect(bytesToHex(reader.root(opened))).toBe(ref.root)
    expect(kept.read.length).toBe(first)

    await (opened.topics.raw('big-3') as TopicPage).hydrate()
    expect(stateOf(opened, 'big-3')).toEqual(rows.topics.get('big-3'))
    await (opened.results.get('big-2') as TopicPage).hydrate()
    expect(residentValue(opened.results.get('big-2')!)).toEqual(rows.results.get('big-2'))
    expect((opened.topics.raw('big-4') as TopicPage).resident).toBe(false)
    expect(new Set(kept.read).size).toBe(kept.read.length)
    maker.close(); reader.close()
  })

  it('loads what is here, and asks nobody for the rest', async () => {
    const kept = store(), maker = new DomainTree(key), rows = rowsOf(topicsOf(4), { small: 4 }), { ref, nodes } = maker.save(rows)
    kept.keep(nodes)
    const whole = new DomainTree(key, kept), all = await whole.open(ref), asked = kept.read.length
    await whole.loadHere(all)
    expect(DomainTree.whole(all)).toBe(true)
    expect(Object.fromEntries(all.topics)).toEqual(Object.fromEntries(rows.topics))
    expect(kept.read.length).toBe(asked)
    const some = new DomainTree(key, { ...kept, here: async hashes => hashes.map(() => null) }), first = await some.open(ref)
    await some.loadHere(first)
    expect((first.topics.raw('small') as TopicPage).resident).toBe(true)
    expect((first.topics.raw('big-1') as TopicPage).resident).toBe(false)
    maker.close(); whole.close(); some.close()
  })

  it('goes on from there: a change writes a few parts, and its root is that of the same state made anew', async () => {
    const kept = store(), maker = new DomainTree(key), topics = topicsOf(6)
    const { ref, nodes } = maker.save(rowsOf(topics, { small: 4 }))
    kept.keep(nodes)
    const reader = new DomainTree(key, kept), opened = await reader.open(ref)
    await (opened.topics.raw('big-0') as TopicPage).hydrate()
    await (opened.results.get('small') as TopicPage).hydrate()
    const state = opened.topics.snapshot(), changed = { ...topics['big-0'] as object, 't0-5': { text: 'other', n: -1 } }
    state.set('big-0', changed)
    const after = { ...opened, topics: state, results: new Map(rowsOf(topics, { small: 5 }).results) }
    const next = reader.save(after)
    expect(next.nodes.length).toBeLessThan(8)
    kept.keep(next.nodes)
    const anew = new DomainTree(key)
    expect(bytesToHex(anew.root(rowsOf({ ...topics, 'big-0': changed }, { small: 5 })))).toBe(next.ref.root)

    // What nobody loaded yet is found from the later state, though the parts of the one before are gone
    const later = new DomainTree(key, kept), again = await later.open(next.ref)
    expect(reader.topicRoot(after, 'big-0')).toBe(later.topicRoot(again, 'big-0'))
    expect(reader.topicRoot(after, 'big-0')).not.toBe(maker.topicRoot(rowsOf(topics, { small: 4 }), 'big-0'))
    kept.nodes.delete(ref.hash)
    await (opened.topics.raw('big-5') as TopicPage).hydrate()
    expect(after.topics.get('big-5')).toEqual(topics['big-5'])
    for (const tree of [maker, reader, anew, later]) tree.close()
  })

  it('refuses a part that is another, and takes the right one after it', async () => {
    const kept = store(), maker = new DomainTree(key), topics = topicsOf(3)
    const { ref, nodes } = maker.save(rowsOf(topics))
    kept.keep(nodes)
    let wrong = true
    const reader = new DomainTree(key, { ...kept, all: async hashes => (await kept.all(hashes)).map(node => (wrong && hashes[0] !== ref.hash ? kept.nodes.get(ref.hash)! : node)) })
    const opened = await reader.open(ref), page = opened.topics.raw('big-1') as TopicPage
    await expect(page.hydrate()).rejects.toThrow()
    wrong = false
    await page.hydrate()
    expect(opened.topics.get('big-1')).toEqual(topics['big-1'])
    maker.close(); reader.close()
  })

  it('keeps on a device what its states name, and hands out again what was thrown away', async () => {
    let last = Promise.resolve()
    const bytes = new MemoryBytesStore(), parts = new KeptParts(bytes, id(1), 'app', { write: op => { last = last.then(op) }, written: () => last })
    const tree = new DomainTree(key), topics = topicsOf(4)
    const before = rowsOf(topics), { ref: old, nodes } = tree.save(before)
    parts.put(nodes)
    const after = { ...before, topics: before.topics.snapshot() }
    after.topics.set('big-1', { n: 1 })
    const saved = tree.save(after)
    parts.put(saved.nodes)
    expect(parts.size.since).toBeGreaterThan(0)
    const stayed = tree.onlyKept(after)
    parts.keep([saved.ref.hash], async () => [], stayed)
    const read = async (hashes: readonly string[]) => (await parts.read(hashes)).map(node => { if (node === null) throw new Error('gone'); return node })
    const opened = await new DomainTree(key, { all: read, here: parts.read.bind(parts), bad: parts.bad.bind(parts) }).open(saved.ref)
    await Promise.all([...opened.topics.keys()].map(topic => (opened.topics.raw(topic) as TopicPage).hydrate()))
    expect(Object.fromEntries(opened.topics)).toEqual(Object.fromEntries(after.topics))
    expect(await parts.read([old.hash])).toEqual([null])
    expect(parts.size).toEqual({ needed: expect.any(Number) as number, since: 0 })
    // Back to the state before: its parts come once more
    parts.put(tree.save(before).nodes)
    const back = await new DomainTree(key, { all: read, here: parts.read.bind(parts), bad: parts.bad.bind(parts) }).open(old)
    await (back.topics.raw('big-1') as TopicPage).hydrate()
    expect(back.topics.get('big-1')).toEqual(topics['big-1'])
  })
})

it.each([['public', undefined], ['private', stateKeyOf(new Uint8Array(32).fill(7), 3, id(1), 'app')]] as const)('a %s state that was opened and changed, topics gone with it, is saved as the same state made anew', async (_name, key) => {
  let seed = 7
  const random = (n: number): number => { seed = (seed + 0x6D2B79F5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return Math.floor(((t ^ (t >>> 14)) >>> 0) / 2 ** 32 * n) }
  for (let round = 0; round < 100; round++) {
    const topics: Record<string, unknown> = Object.fromEntries(Array.from({ length: 1 + random(60) }, (_, t) => {
      const size = [20, 200, 900, 1_300][random(4)]!
      return [`topic-${t}`, Object.fromEntries(Array.from({ length: random(random(4) === 0 ? 60 : 6) }, (_, i) => [`k${i}`, random(2) === 0 ? 'x'.repeat(random(size)) : { text: 'y'.repeat(random(size)), tags: { a: i } }]))]
    }))
    const kept = store(), maker = new DomainTree(key), made = maker.save(rowsOf(topics))
    kept.keep(made.nodes)
    const tree = new DomainTree(key, kept)
    let rows = await tree.open(made.ref)
    for (let step = 0; step < 4; step++) {
      const names = [...rows.topics.keys()], changed = names[random(names.length)], many = random(3) === 0
      const next = { ...rows, topics: new TopicState(), programs: new Map(rows.programs), writes: new Map(rows.writes) }
      for (const name of names) {
        if (many && random(10) < 8) { next.programs.delete(name); next.writes.delete(name); delete topics[name] }
        else if (name !== changed) next.topics.set(name, rows.topics.raw(name))
        else {
          const page = rows.topics.raw(name)
          if (page instanceof TopicPage) await page.hydrate()
          next.topics.set(name, topics[name] = Object.fromEntries(Object.entries(stateOf(rows, name) as object).filter(() => random(10) < 2)))
        }
      }
      rows = next
      const saved = tree.save(rows), anew = new DomainTree(key), all = anew.save({ ...rows, topics: rowsOf(topics).topics })
      kept.keep(saved.nodes)
      expect(saved.ref).toEqual(all.ref)
      // Every part of it was handed out at some time
      const reached = new Set<string>(), way = [saved.ref.hash]
      for (let hash = way.pop(); hash !== undefined; hash = way.pop()) if (!reached.has(hash)) { reached.add(hash); way.push(...kept.nodes.get(hash)!.links) }
      expect(reached).toEqual(new Set(all.nodes.map(node => node.hash)))
      anew.close()
    }
    maker.close(); tree.close()
  }
})

it('a private state has another root under each key, and none without its key', async () => {
  const [one, two] = [3, 4].map(epoch => stateKeyOf(new Uint8Array(32).fill(epoch), epoch, id(1), 'app')) as [ReturnType<typeof stateKeyOf>, ReturnType<typeof stateKeyOf>]
  const rows = rowsOf({ small: { n: 1 } }), kept = store(), tree = new DomainTree(one), { ref, nodes } = tree.save(rows)
  kept.keep(nodes)
  expect(bytesToHex(new DomainTree(two).root(rows))).not.toBe(ref.root)
  expect(bytesToHex(new DomainTree().root(rows))).not.toBe(ref.root)
  await expect(new DomainTree(two, kept).open(ref)).rejects.toThrow()
  await expect(new DomainTree(undefined, kept).open(ref)).rejects.toThrow()
})
