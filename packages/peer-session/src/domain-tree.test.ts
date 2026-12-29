import { bytesToHex, perfCounters, sha256Sync, utf8 } from '@chronolog/canonical'
import { EntryHistory, noRows, residentValue, SharedMap, SharedSet, TopicPage, TopicState, type DomainRows } from '@chronolog/kernel'
import { decodeStateNode, encodeStateNode } from '@chronolog/materializer'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { ContentPlaceMissing, DomainTree, stateKeyOf, type StateNode } from './domain-tree.js'
import { KeptParts } from './kept-parts.js'
import { ContentPlaces } from './log-sealed-content.js'
import { DomainStates } from './log-session-states.js'

const id = (n: number): string => n.toString(16).padStart(64, '0')
const AUTHOR = id(0xa)
const stateOf = (rows: DomainRows, topic: string): unknown => rows.states.get(topic)

/** A state with a few topics, `big` of them with 400 entries each. */
function rowsOf(topics: Record<string, unknown>, results: Record<string, number> = {}): DomainRows {
  const states = new TopicState()
  for (const [topic, value] of Object.entries(topics)) states.set(topic, value)
  return {
    ...noRows(), topics: new SharedSet(Object.keys(topics)), states, programs: new SharedMap(Object.keys(topics).map(t => [t, id(1)])), writes: new SharedMap(Object.keys(topics).map((t, i) => [t, id(100 + i)])),
    results: new SharedMap(Object.entries(results).map(([topic, first]) => [topic, { first, kept: [0, 1].map(i => ({ factId: id(first + i), operationId: `op-${first + i}`, authorHex: 'ab'.repeat(8), timeMs: 5, result: { n: first + i } })) }])),
    authors: new SharedMap([[AUTHOR, { opId: id(7), authorTimestampMs: 9 }]]), imported: new SharedSet([id(3)]),
  }
}
/** `history`, and `n` entries more. */
function longer(history: EntryHistory, n: number): EntryHistory {
  const next = history.copy()
  for (let i = 0; i < n; i++) next.add({ id: id(next.count + 1), seed: new Uint8Array(32).fill(next.count % 251), parts: [next.count % 7 === 0 ? { refused: 'full' } : { answer: { n: next.count } }] })
  return next
}
const big = (of: string): Record<string, unknown> => Object.fromEntries(Array.from({ length: 400 }, (_, i) => [`${of}-${i}`, { text: `${of} says ${i}`.repeat(3), n: i }]))
const topicsOf = (n: number): Record<string, unknown> => ({ small: { n: 1 }, ...Object.fromEntries(Array.from({ length: n }, (_, i) => [`big-${i}`, big(`t${i}`)])) })

it('goes through and writes what changed alone, however many topics there are', () => {
  const work = (many: number) => {
    const tree = new DomainTree(), rows = rowsOf(Object.fromEntries(Array.from({ length: many }, (_, i) => [`account/${String(i).padStart(6, '0')}`, { i }])))
    tree.save(rows)
    const roots = tree.topicRoots(rows), topic = `account/${String(many / 2).padStart(6, '0')}`
    const next = { ...rows, states: rows.states.snapshot(), writes: rows.writes.copy() }
    next.states.set(topic, { i: -1 })
    next.writes.set(topic, id(5))
    const before = perfCounters()['kernel.shared-map.visited'] ?? 0
    const { nodes } = tree.save(next), after = tree.topicRoots(next)
    expect([...after.changedSince(roots)]).toEqual([topic])
    const visited = (perfCounters()['kernel.shared-map.visited'] ?? 0) - before
    tree.close()
    return { parts: nodes.length, visited }
  }
  const few = work(100), many = work(10_000)
  expect(many.visited).toBe(few.visited)
  // One part more for each level of the tree
  expect(many.parts).toBeLessThan(few.parts + 8)
})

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

    const reader = new DomainTree(key, kept), opened = (await reader.open(ref)).rows
    const first = kept.read.length
    expect(first).toBeLessThan(nodes.length / 4)
    expect([...opened.topics.keys()].sort()).toEqual([...rows.topics.keys()].sort())
    expect([opened.programs, opened.writes, opened.authors, opened.imported]).toEqual([rows.programs, rows.writes, rows.authors, rows.imported])
    // The root of a state nobody looked into needs none of it
    expect(bytesToHex(reader.root(opened))).toBe(ref.root)
    expect(kept.read.length).toBe(first)

    await (opened.states.raw('big-3') as TopicPage).hydrate()
    expect(stateOf(opened, 'big-3')).toEqual(rows.states.get('big-3'))
    await (opened.results.get('big-2') as TopicPage).hydrate()
    expect(residentValue(opened.results.get('big-2')!)).toEqual(rows.results.get('big-2'))
    expect((opened.states.raw('big-4') as TopicPage).resident).toBe(false)
    expect(new Set(kept.read).size).toBe(kept.read.length)
    maker.close(); reader.close()
  })

  it('loads what is here, and asks nobody for the rest', async () => {
    const kept = store(), maker = new DomainTree(key), rows = rowsOf(topicsOf(4), { small: 4 }), { ref, nodes } = maker.save(rows)
    kept.keep(nodes)
    const whole = new DomainTree(key, kept), all = (await whole.open(ref)).rows, asked = kept.read.length
    await whole.loadHere(all)
    expect(DomainTree.whole(all)).toBe(true)
    expect(Object.fromEntries(all.states)).toEqual(Object.fromEntries(rows.states))
    expect(kept.read.length).toBe(asked)
    const some = new DomainTree(key, { ...kept, here: async hashes => hashes.map(() => null) }), first = (await some.open(ref)).rows
    await some.loadHere(first)
    expect((first.states.raw('small') as TopicPage).resident).toBe(true)
    expect((first.states.raw('big-1') as TopicPage).resident).toBe(false)
    maker.close(); whole.close(); some.close()
  })

  it('goes on from there: a change writes a few parts, and its root is that of the same state made anew', async () => {
    const kept = store(), maker = new DomainTree(key), topics = topicsOf(6)
    const { ref, nodes } = maker.save(rowsOf(topics, { small: 4 }))
    kept.keep(nodes)
    const reader = new DomainTree(key, kept), opened = (await reader.open(ref)).rows
    await (opened.states.raw('big-0') as TopicPage).hydrate()
    await (opened.results.get('small') as TopicPage).hydrate()
    const guests = opened.guests.copy(), row = (n: number) => new Uint8Array(32).fill(n)
    for (const [who, n] of [['all', 1], ['key:a', 2]] as const) guests.set(who, row(n))
    const state = opened.states.snapshot(), changed = { ...topics['big-0'] as object, 't0-5': { text: 'other', n: -1 } }
    state.set('big-0', changed)
    const after = { ...opened, states: state, guests, results: rowsOf(topics, { small: 5 }).results }
    const next = reader.save(after)
    expect(next.nodes.length).toBeLessThan(8)
    kept.keep(next.nodes)
    const anew = new DomainTree(key)
    expect(bytesToHex(anew.root({ ...rowsOf({ ...topics, 'big-0': changed }, { small: 5 }), guests }))).toBe(next.ref.root)

    // What nobody loaded yet is found from the later state, though the parts of the one before are gone
    const later = new DomainTree(key, kept), again = (await later.open(next.ref)).rows
    expect([...again.guests]).toEqual([['all', row(1)], ['key:a', row(2)]])
    expect(reader.topicRoots(after).get('big-0')).toBe(later.topicRoots(again).get('big-0'))
    expect(reader.topicRoots(after).get('big-0')).not.toBe(maker.topicRoots(rowsOf(topics, { small: 4 })).get('big-0'))
    kept.nodes.delete(ref.hash)
    await (opened.states.raw('big-5') as TopicPage).hydrate()
    expect(after.states.get('big-5')).toEqual(topics['big-5'])
    for (const tree of [maker, reader, anew, later]) tree.close()
  })

  it('goes on with the list of what came of the entries, without any of them', async () => {
    const kept = store(), rows = rowsOf({ small: 1 }), at = (n: number): DomainRows => ({ ...rows, history: longer(EntryHistory.none(), n) })
    const maker = new DomainTree(key), anew = new DomainTree(key), begun = maker.save(at(0))
    kept.keep([...begun.nodes, ...maker.save(at(300)).nodes])
    const { ref } = maker.save(at(300)), reader = new DomainTree(key, kept), opened = (await reader.open(ref)).rows
    expect([opened.history.count, (await reader.open(begun.ref)).rows.history.count]).toEqual([300, 0])
    const next = reader.save({ ...opened, history: longer(opened.history, 45) })
    expect(next.ref.root).toBe(bytesToHex(anew.root(at(345))))
    expect(new Set([begun.ref.root, ref.root, next.ref.root, bytesToHex(anew.root(at(344)))]).size).toBe(4)
    // It stands in the part on top
    expect(next.nodes.length).toBeLessThan(3)
    kept.keep(next.nodes)
    const later = new DomainTree(key, kept)
    expect((await later.open(next.ref)).rows.history.count).toBe(345)
    for (const tree of [maker, anew, reader, later]) tree.close()
  })

  it('refuses a part that is another, and takes the right one after it', async () => {
    const kept = store(), maker = new DomainTree(key), topics = topicsOf(3)
    const { ref, nodes } = maker.save(rowsOf(topics))
    kept.keep(nodes)
    let wrong = false
    const reader = new DomainTree(key, { ...kept, all: async hashes => (await kept.all(hashes)).map(node => (wrong ? kept.nodes.get(ref.hash)! : node)) })
    const opened = (await reader.open(ref)).rows, page = opened.states.raw('big-1') as TopicPage
    wrong = true
    await expect(page.hydrate()).rejects.toThrow()
    wrong = false
    await page.hydrate()
    expect(opened.states.get('big-1')).toEqual(topics['big-1'])
    maker.close(); reader.close()
  })

  it('keeps on a device what its states name, and hands out again what was thrown away', async () => {
    let last = Promise.resolve()
    const bytes = new MemoryBytesStore(), parts = new KeptParts(bytes, id(1), 'app', { write: op => { last = last.then(op) }, written: () => last })
    const tree = new DomainTree(key), topics = topicsOf(4)
    const before = rowsOf(topics), { ref: old, nodes } = tree.save(before)
    parts.put(nodes)
    const after = { ...before, states: before.states.snapshot() }
    after.states.set('big-1', { n: 1 })
    const saved = tree.save(after)
    parts.put(saved.nodes)
    expect(parts.size.since).toBeGreaterThan(0)
    const stayed = tree.onlyKept([saved.ref.hash])
    parts.keep([saved.ref.hash], async () => [], stayed)
    const read = async (hashes: readonly string[]) => (await parts.read(hashes)).map(node => { if (node === null) throw new Error('gone'); return node })
    const { rows: opened } = await new DomainTree(key, { all: read, here: parts.read.bind(parts), bad: parts.bad.bind(parts) }).open(saved.ref)
    await Promise.all([...opened.states.keys()].map(topic => (opened.states.raw(topic) as TopicPage).hydrate()))
    expect(Object.fromEntries(opened.states)).toEqual(Object.fromEntries(after.states))
    expect(await parts.read([old.hash])).toEqual([null])
    expect(parts.size).toEqual({ needed: expect.any(Number) as number, since: 0 })
    // Back to the state before: its parts come once more
    parts.put(tree.save(before).nodes)
    const { rows: back } = await new DomainTree(key, { all: read, here: parts.read.bind(parts), bad: parts.bad.bind(parts) }).open(old)
    await (back.states.raw('big-1') as TopicPage).hydrate()
    expect(back.states.get('big-1')).toEqual(topics['big-1'])
  })

  it('writes a topic again that a sweep took and that comes back as it was, though this device only loaded it', async () => {
    let last = Promise.resolve()
    const bytes = new MemoryBytesStore(), parts = new KeptParts(bytes, id(1), 'app', { write: op => { last = last.then(op) }, written: () => last })
    const read = async (hashes: readonly string[]) => (await parts.read(hashes)).map(node => { if (node === null) throw new Error('gone'); return node })
    const from = { all: read, here: parts.read.bind(parts), bad: parts.bad.bind(parts) }
    const topics = topicsOf(3), maker = new DomainTree(key), first = maker.save(rowsOf(topics))
    parts.put(first.nodes)
    // A page that opens what is there, as after a reload: it reads the topics and makes none of their parts
    const tree = new DomainTree(key, from), opened = (await tree.open(first.ref)).rows
    for (const topic of opened.states.keys()) await (opened.states.raw(topic) as TopicPage).hydrate()
    const gone = { ...opened, states: opened.states.snapshot() }
    gone.states.set('big-1', { n: 1 })
    const without = tree.save(gone)
    parts.put(without.nodes)
    parts.keep([without.ref.hash], async () => [], tree.onlyKept([without.ref.hash]))
    const back = { ...gone, states: gone.states.snapshot() }
    back.states.set('big-1', structuredClone(topics['big-1']))
    const saved = tree.save(back)
    parts.put(saved.nodes)
    const cold = (await new DomainTree(key, from).open(saved.ref)).rows
    await (cold.states.raw('big-1') as TopicPage).hydrate()
    expect(cold.states.get('big-1')).toEqual(topics['big-1'])
    maker.close(); tree.close()
  })

  it.each(['made here', 'opened from the store'])('goes on over many sweeps with saves before they are done, and the store has all of it: %s', async how => {
    for (let seed = 1; seed <= 6; seed++) {
      let last = Promise.resolve(), n = seed
      const random = (below: number): number => { n = (n * 48_271) % 0x7fffffff; return n % below }
      const bytes = new MemoryBytesStore(), parts = new KeptParts(bytes, id(1), 'app', { write: op => { last = last.then(op) }, written: () => last })
      const read = async (hashes: readonly string[]) => (await parts.read(hashes)).map(node => { if (node === null) throw new Error('gone'); return node })
      const nodes = { all: read, here: parts.read.bind(parts), bad: parts.bad.bind(parts) }
      let tree = new DomainTree(key, nodes), rows = rowsOf(topicsOf(4)), saved = tree.save(rows)
      parts.put(saved.nodes)
      for (let step = 0; step < 30; step++) {
        if (how !== 'made here' && step % 10 === 0) { tree = new DomainTree(key, nodes); rows = (await tree.open(saved.ref)).rows }
        const topic = `big-${random(4)}`, row = `t${topic.slice(4)}-${random(400)}`, page = rows.states.raw(topic)
        if (page instanceof TopicPage) await page.hydrate()
        const next = { ...rows, states: rows.states.snapshot(), history: longer(rows.history, random(3)) }
        // Now and then a row is again what it was at first, so parts come back that a sweep took
        next.states.set(topic, { ...stateOf(rows, topic) as object, [row]: random(2) === 0 ? (big(`t${topic.slice(4)}`))[row] : { n: step } })
        rows = next
        saved = tree.save(rows)
        parts.put(saved.nodes)
        // Nobody waits for the sweep
        if (random(3) === 0) parts.keep([saved.ref.hash], async () => [], tree.onlyKept([saved.ref.hash]))
      }
      const opened = (await new DomainTree(key, nodes).open(saved.ref)).rows, whole = async (of: DomainRows) => {
        for (const topic of of.states.keys()) { const page = of.states.raw(topic); if (page instanceof TopicPage) await page.hydrate() }
        return Object.fromEntries(of.states)
      }
      expect(await whole(opened)).toEqual(await whole(rows))
      expect(opened.history.count).toBe(rows.history.count)
    }
  })

  it('forgets where content lies with the copies, but not what it was told since', () => {
    const places = new ContentPlaces(), content = id(0xc0), sealed = id(0xc1)
    places.tell([[content, sealed]])
    const stayed = places.onlyKept()
    places.tell([[content, sealed]])
    stayed(new Set())
    expect(places.find(content)).toBe(sealed)
    places.onlyKept()(new Set())
    expect(places.find(content)).toBeUndefined()
    // Whoever wrote it may still name it so
    expect(places.before(content)).toBe(sealed)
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
    let rows = (await tree.open(made.ref)).rows
    for (let step = 0; step < 4; step++) {
      const names = [...rows.states.keys()], changed = names[random(names.length)], many = random(3) === 0
      const next = { ...rows, topics: new SharedSet(), states: new TopicState(), programs: rows.programs.copy(), writes: rows.writes.copy() }
      for (const name of names) {
        if (many && random(10) < 8) { next.programs.delete(name); next.writes.delete(name); delete topics[name] }
        else if (name !== changed) next.states.set(name, rows.states.raw(name))
        else {
          const page = rows.states.raw(name)
          if (page instanceof TopicPage) await page.hydrate()
          next.states.set(name, topics[name] = Object.fromEntries(Object.entries(stateOf(rows, name) as object).filter(() => random(10) < 2)))
        }
      }
      rows = next
      const saved = tree.save(rows), anew = new DomainTree(key), all = anew.save({ ...rows, states: rowsOf(topics).states })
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

describe.each([['public', undefined], ['private', stateKeyOf(new Uint8Array(32).fill(7), 3, id(1), 'app')]] as const)('the content that a %s state names', (_name, key) => {
  const file = (n: number): string => `cas:sha256-${id(0xf000 + n)}`, sealedAt = (hash: string): string => bytesToHex(sha256Sync(utf8(`sealed ${hash}`)))
  const own = { profile: 'authored-content-v1', applicationId: id(5), id: id(0xe000), epoch: 1, bytes: 3, mediaType: 'text/plain' }
  const rows = rowsOf({ files: { list: Array.from({ length: 300 }, (_, i) => ({ name: `file ${i}`, at: file(i), says: 'x'.repeat(i) })), own }, other: { again: file(3), text: `see ${file(400)}` } })
  const names = Array.from({ length: 300 }, (_, i) => id(0xf000 + i))
  const made = (): { readonly tree: DomainTree; readonly saved: ReturnType<DomainTree['save']> } => {
    const tree = new DomainTree(key)
    if (key === undefined) return { tree, saved: tree.save(rows) }
    let lacking: readonly string[] = []
    try { tree.save(rows) } catch (error) { if (!(error instanceof ContentPlaceMissing)) throw error; lacking = error.hashes }
    expect([...lacking].sort()).toEqual(names)
    expect(tree.owes).toBe(true)
    // One of them lies open for anyone
    tree.places.tell(lacking.map(hash => [hash, hash === names[7] ? hash : sealedAt(hash)]))
    return { tree, saved: tree.save(rows) }
  }
  const places = [...names.map(hash => key === undefined || hash === names[7] ? hash : sealedAt(hash)), own.id].sort()

  it('is what its parts lead to, and nothing else is', () => {
    const { tree, saved: { nodes } } = made()
    expect([...new Set(nodes.flatMap(node => decodeStateNode(node)!.content))].sort()).toEqual(places)
    for (const node of nodes) expect(decodeStateNode(node)!.links.length + decodeStateNode(node)!.content.length).toBeGreaterThanOrEqual(node.links.length)
    expect(tree.owes).toBe(false)
    tree.close()
  })

  it('is found again by a device that opens the state, once it has read who names it', async () => {
    const kept = store(), { tree, saved: { ref, nodes } } = made(), reader = new DomainTree(key, kept)
    kept.keep(nodes)
    const opened = (await reader.open(ref)).rows
    await (opened.states.raw('files') as TopicPage).hydrate()
    if (key !== undefined) for (const hash of names) expect(reader.places.sure(hash)).toBe(hash === names[7] ? hash : sealedAt(hash))
    // It goes on without asking where they lie
    const topics = opened.states.snapshot()
    topics.set('files', { ...opened.states.get('files') as object, more: file(12) })
    const next = reader.save({ ...opened, states: topics })
    expect(next.nodes.length).toBeGreaterThan(0)
    tree.close(); reader.close()
  })

  it('has to be named: a copy that leads to more, to less or to other content is a wrong one', async () => {
    const { tree, saved: { ref, nodes } } = made()
    const at = nodes.findIndex(node => decodeStateNode(node)!.content.length > 1), right = nodes[at]!, part = decodeStateNode(right)!
    for (const content of [[...part.content, id(0xabc)].sort(), part.content.slice(1), [id(0xabc), ...part.content.slice(1)].sort(), []]) {
      const kept = store(), wrong = encodeStateNode({ ...part, content })
      kept.keep(nodes)
      kept.nodes.set(right.hash, { hash: right.hash, bytes: wrong.bytes, links: wrong.links })
      const reader = new DomainTree(key, kept), opened = await reader.open(ref).then(o => o.rows, (error: unknown) => error as Error)
      if (!(opened instanceof Error)) await expect((opened.states.raw('files') as TopicPage).hydrate()).rejects.toThrow('DOMAIN_STATE_INVALID')
      else expect(opened.message).toContain('DOMAIN_STATE_INVALID')
      reader.close()
    }
    tree.close()
  })
})

it('a private part is sealed under another key when its content lies elsewhere', () => {
  const key = stateKeyOf(new Uint8Array(32).fill(7), 3, id(1), 'app'), rows = rowsOf({ files: { at: `cas:sha256-${id(0xf000)}`, says: 'x'.repeat(200) } })
  const sealed = [id(0xf000), id(0xf001)].map(at => {
    const tree = new DomainTree(key)
    tree.places.tell([[id(0xf000), at]])
    const node = tree.save(rows).nodes.find(node => decodeStateNode(node)!.content.length > 0)!
    tree.close()
    return decodeStateNode(node)!.bytes
  })
  // Under one key the two would differ only where the content does
  expect(sealed[0]!.length).toBe(sealed[1]!.length)
  expect(sealed[0]!.filter((byte, i) => byte === sealed[1]![i]).length).toBeLessThan(sealed[0]!.length / 8)
})

it('a state is still written under the key before, after two newer ones', () => {
  const states = new DomainStates({ logId: () => id(1), domains: () => [], entries: () => [], labelOf: () => undefined, bindings: () => [], keptParts: () => undefined, epochAt: (_domain, atMs) => atMs, epochs: () => new Map([1, 2, 3].map(epoch => [`epoch ${epoch}`, epoch])), epochKey: (_domain, epoch) => new Uint8Array(32).fill(epoch), fetchNodes: async () => { throw new Error('nobody has it') }, cas: () => undefined, hostHolds: () => false, fetchContent: async () => {}, fetchOpen: async () => {}, openStates: () => [] })
  const final = rowsOf({ small: { n: 1 } }), shown = rowsOf({ small: { n: 2 } })
  const refs = [1, 2, 3].map(epoch => states.save('app', final, epoch))
  states.save('app', shown, 3)
  for (const epoch of [1, 2, 3, 1]) expect(states.save('app', final, epoch).root).toBe(refs[epoch - 1]!.root)
  expect(new Set(refs.map(ref => ref.root)).size).toBe(3)
  states.close()
})
