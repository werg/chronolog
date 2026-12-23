import { bytesToHex, equalBytes, hexToBytes } from '@chronolog/canonical'
import type { TopicPage} from '@chronolog/kernel';
import { noRows, SharedMap, SharedSet, TopicState, TopicTree, type DomainRows, type TreeState } from '@chronolog/kernel'
import { encodeStateNode, type StatePart } from '@chronolog/materializer'
import type { BatchNode } from '@chronolog/materializer/batch-program'
import { MemoryBytesStore } from '@chronolog/records'
import { check, stateParts, Tree, type PartLink, type PartsTree, type StateParts } from '@chronolog/state-tree'
import { expect, it } from 'vitest'
import { DomainTree, type StateNode } from './domain-tree.js'
import { KeptParts } from './kept-parts.js'
import { TopicNodes } from './topic-nodes.js'

const id = (n: number): string => n.toString(16).padStart(64, '0')

/** Makes states of topics as a batch program does: a tree of its own for each, and with a change only its new nodes. */
class Maker {
  readonly #parts: StateParts = stateParts()
  readonly #links = new Map<string, readonly StatePart[]>()
  readonly #tops = new Map<string, StatePart>()
  constructor(readonly nodes: TopicNodes) {}
  begin(value: unknown): [PartsTree, TreeState] { const tree = this.#parts.of(value); return [tree, this.#state(tree)] }
  change(tree: PartsTree, key: string, value: unknown): [PartsTree, TreeState] {
    this.#parts.begin(tree)
    const next = this.#parts.with(tree, [{ path: [key], value }]) as PartsTree
    return [next, this.#state(next)]
  }
  #state(tree: PartsTree): TreeState {
    const made: StatePart[] = [], nodes: BatchNode[] = [], parts = this.#parts.write(tree)
    if ('found' in parts) throw new Error('lacking')
    for (const { digest, bytes, links, near } of parts) {
      const at = links.map((link: PartLink) => 'made' in link ? made[link.made]! : 'node' in link ? this.#links.get(bytesToHex(link.node))![link.at]! : this.#tops.get(bytesToHex(link.digest))!)
      const node = encodeStateNode({ bytes, links: at, content: [] }), level = at.reduce((most, part) => Math.max(most, part.level + 1), 0)
      made.push({ hash: node.prepared.hash, level, near })
      nodes.push({ ...node, topic: 't', level, near })
      this.#links.set(bytesToHex(digest), at)
    }
    if (made.length > 0) this.#tops.set(bytesToHex(tree.root), made.at(-1)!)
    return this.nodes.made(nodes)({ root: tree.root, top: this.#tops.get(bytesToHex(tree.root))! })
  }
}
const many = (n: number, says = 'x'): Record<string, unknown> => Object.fromEntries(Array.from({ length: n }, (_, i) => [`k${i}`, { text: says.repeat(200), n: i }]))
/** Like the name of content. A topic's own module says which content it names. */
const NAME = `cas:sha256-${id(0xf00)}`

function rowsOf(topics: Record<string, unknown>): DomainRows {
  const states = new TopicState(), own = Object.keys(topics).filter(t => !(topics[t] instanceof TopicTree))
  for (const [topic, value] of Object.entries(topics)) states.set(topic, value)
  return { ...noRows(), topics: new SharedSet(own), states, programs: new SharedMap([...own.map((t): [string, string] => [t, id(1)]), ['account/*', id(2)]]), writes: new SharedMap(Object.keys(topics).map((t, i) => [t, id(100 + i)])) }
}
const withTopic = (rows: DomainRows, topic: string, value: unknown): DomainRows => { const states = rows.states.snapshot(); states.set(topic, value); return { ...rows, states } }
const seen = (rows: DomainRows, topic: string): unknown => {
  const held = rows.states.raw(topic)
  return held instanceof TopicTree ? { root: held.digest, waiting: held.waiting } : held
}

function device() {
  let last = Promise.resolve()
  const parts = new KeptParts(new MemoryBytesStore(), id(1), 'app', { write: op => { last = last.then(op) }, written: () => last })
  const nodes = new TopicNodes()
  const read = async (hashes: readonly string[]) => (await parts.read(hashes)).map((node, i) => { if (node === null) throw new Error(`gone ${hashes[i]!}`); return node })
  const tree = () => new DomainTree(undefined, { all: read, here: hashes => parts.read(hashes), bad: hash => { parts.bad(hash) } }, nodes)
  /** All under `hash`, or the first that is missing. */
  const under = async (hash: string): Promise<Set<string>> => {
    const out = new Set<string>(), way = [hash]
    for (let at = way.pop(); at !== undefined; at = way.pop()) if (!out.has(at)) { out.add(at); way.push(...(await read([at]))[0]!.links.filter(link => link !== id(0xf00))) }
    return out
  }
  return { parts, nodes, tree, read, under }
}

it('a batch program\'s topic stands under a member of its own, and what waits beside it', async () => {
  const { nodes, tree: make, parts, under } = device(), maker = new Maker(nodes), tree = make()
  const [, state] = maker.begin({ ...many(100), name: NAME }), add = new Uint8Array([7]), other = new Uint8Array([8])
  const rows = rowsOf({ page: { n: 1 }, 'account/1': new TopicTree(state, [add, other]), 'account/2': new TopicTree(state), 'account/3': new TopicTree(null, [add]) })
  const { ref, nodes: written } = tree.save(rows)
  // The lower ones come first, and nothing of it twice
  const there = new Set<string>()
  for (const node of written) { for (const link of node.links) if (link !== id(0xf00)) expect(there.has(link)).toBe(true); expect(there.has(node.hash)).toBe(false); there.add(node.hash) }
  parts.put(written)
  expect(await under(ref.hash)).toEqual(there)
  // Another device finds it all again
  const elsewhere = new TopicNodes(), reader = new DomainTree(undefined, { all: async hashes => (await parts.read(hashes)).map(node => node!), here: hashes => parts.read(hashes), bad: () => undefined }, elsewhere)
  const opened = await reader.open(ref)
  for (const topic of ['account/1', 'account/2', 'account/3']) expect(seen(opened, topic)).toEqual(seen(rows, topic))
  expect([...opened.states.keys()].sort()).toEqual([...rows.states.keys()].sort())
  expect([...opened.topics.keys()]).toEqual(['page'])
  expect((opened.states.raw('account/1') as TopicTree).state!.top).toMatchObject({ hash: (state.top as StatePart).hash, level: (state.top as StatePart).level, near: (state.top as StatePart).near })
  expect(bytesToHex(reader.root(opened))).toBe(ref.root)
  expect(DomainTree.whole(withTopic(opened, 'page', 1))).toBe(true)
})

it('gives a witness for a row in a batch program\'s topic, with only the parts on the way', async () => {
  const { nodes, tree: make, parts, read, under } = device(), maker = new Maker(nodes), writer = make()
  const [, state] = maker.begin({ rows: { ...many(500), name: NAME } }), [, small] = maker.begin({ n: 1 })
  const { ref, nodes: written } = writer.save(rowsOf({ page: { n: 1 }, 'account/1': new TopicTree(state), 'account/2': new TopicTree(small) }))
  parts.put(written)
  let loaded = 0
  const reader = new DomainTree(undefined, { all: hashes => { loaded += hashes.length; return read(hashes) }, here: hashes => parts.read(hashes), bad: () => undefined }, nodes, true)
  const row = ['account/1', 'rows', 'k7', 'n'], { root, witness } = await reader.proveTopics(ref, row)
  expect(check(root, row, witness!)).toMatchObject({ found: 'value', value: 7 })
  expect(loaded).toBeLessThan((await under(ref.hash)).size / 4)
  // What stands at `tree` is a state of its own
  const alone = Tree.of({}).with([{ path: ['account/1'], known: state.root, private: false }, { path: ['account/2'], known: small.root, private: false }]) as Tree
  expect(bytesToHex(root)).toBe(bytesToHex(alone.root))
  for (const gap of [['account/1', 'rows', 'none'], ['account/3'], ['account/3', 'rows', 'k7']]) expect(check(root, gap, (await reader.proveTopics(ref, gap)).witness!)).toEqual({ found: false })
  expect(check(root, ['account/2', 'n'], (await reader.proveTopics(ref, ['account/2', 'n'])).witness!)).toMatchObject({ value: 1 })
})

it('each member has its place in the root', () => {
  const { nodes, tree: make } = device(), [, state] = new Maker(nodes).begin({ n: 1 })
  const root = (topics: Record<string, unknown>) => bytesToHex(make().root(rowsOf(topics)))
  expect({ topic: root({ page: { n: 1 } }), tree: root({ 'account/1': new TopicTree(state) }), waiting: root({ 'account/1': new TopicTree(null, [new Uint8Array([7])]) }) }).toMatchInlineSnapshot(`
    {
      "topic": "27e57c04aa7210c650dc48cc21ab5db4ccab8af48b325c438eb812679a6029f3",
      "tree": "849bddd0907a95183afaab97d2adbf4308994a2ded9ee21522dfe37628b0dfc3",
      "waiting": "8fce8b2c32adf403ad347e1b738be38df5c731231b4e4352c3d4515d6d4053b2",
    }
  `)
  expect(root({ 'account/1': new TopicTree(state, [new Uint8Array([7])]) })).not.toBe(root({ 'account/1': new TopicTree(state) }))
})

it('the digest over all topics of batch programs is the root of a tree with these topics alone', () => {
  const alone = stateParts(), whole = stateParts(), known = [id(5), id(6), id(7)].map(hexToBytes)
  const names = ['account/1', 'account/2', 'supply/x'], under = (path: readonly string[]) => names.map((name, i) => ({ path: [...path, name], known: known[i]!, private: false }))
  const one = alone.with(alone.of({}), under([])) as PartsTree, all = whole.with(whole.of({ topic: {}, tree: {} }), under(['tree'])) as PartsTree
  expect(equalBytes(whole.digest(all, ['tree']) as Uint8Array, one.root)).toBe(true)
})

it('a topic that changes its kind leaves the one member in the step that puts it into the other', async () => {
  const { nodes, tree: make, parts } = device(), [, state] = new Maker(nodes).begin({ n: 1 }), tree = make()
  const plain = rowsOf({ 'account/1': { n: 1 }, page: 1 }), batch = withTopic({ ...plain, topics: new SharedSet(['page']) }, 'account/1', new TopicTree(state, [new Uint8Array([1])]))
  const roots = [plain, batch, plain, withTopic(batch, 'account/1', new TopicTree(state)), withTopic(batch, 'account/1', new TopicTree(null, [new Uint8Array([1])])), batch].map(rows => {
    const saved = tree.save(rows)
    parts.put(saved.nodes)
    expect(saved.ref.root).toBe(bytesToHex(make().root(rows)))
    return saved.ref
  })
  expect(new Set(roots.map(ref => ref.root)).size).toBe(4)
  for (const [i, rows] of [[0, plain], [1, batch]] as const) {
    const opened = await make().open(roots[i]!)
    if (i === 0) await (opened.states.raw('account/1') as TopicPage).hydrate()
    expect(opened.states.raw('account/1') instanceof TopicTree).toBe(i === 1)
    expect([...opened.states.keys()].sort()).toEqual([...rows.states.keys()].sort())
  }
})

it('a state with one topic under two members is a damaged one', async () => {
  for (const extra of [{ tree: { page: { n: 2 } } }, { waiting: { page: [new Uint8Array([1])] } }, { waiting: { other: [] } }, { waiting: { other: ['text'] } }]) {
    const all = stateParts(), tree = all.of({ topic: { page: { n: 1 } }, tree: {}, waiting: {}, program: {}, write: {}, results: {}, last: {}, imported: {}, ...extra }), kept = new Map<string, StateNode>(), made: StatePart[] = []
    for (const { bytes, links, near } of all.write(tree) as Exclude<ReturnType<StateParts['write']>, { found: string }> & readonly { bytes: Uint8Array; links: readonly PartLink[]; near: number }[]) {
      const at = links.map(link => made[(link as { made: number }).made]!), node = encodeStateNode({ bytes, links: at, content: [] })
      made.push({ hash: node.prepared.hash, level: at.reduce((most, p) => Math.max(most, p.level + 1), 0), near })
      kept.set(node.prepared.hash, { ...node, hash: node.prepared.hash })
    }
    const read = async (hashes: readonly string[]) => hashes.map(hash => kept.get(hash)!)
    await expect(new DomainTree(undefined, { all: read, here: read, bad: () => undefined }).open({ root: bytesToHex(tree.root), ...made.at(-1)! })).rejects.toThrow('DOMAIN_STATE_INVALID')
  }
})

it('writes what a kept state needs and nothing of those in between, and throws away only what no state here leads to', async () => {
  const { nodes, tree: make, parts, under } = device(), maker = new Maker(nodes), tree = make()
  let [own, state] = maker.begin(many(400))
  const first = rowsOf({ 'account/1': new TopicTree(state) }), begun = tree.save(first)
  parts.put(begun.nodes)
  for (let i = 0; i < 50; i++) [own, state] = maker.change(own, `k${i}`, 'changed')
  const rows = withTopic(first, 'account/1', new TopicTree(state)), saved = tree.save(rows)
  parts.put(saved.nodes)
  // A way down for each change at most, however many states there were
  expect(saved.nodes.length).toBeLessThan(begun.nodes.length)
  await under(saved.ref.hash)
  // Nobody wrote this one, and it needs parts of the first
  const [, unwritten] = maker.change(own, 'k399', 'only in memory')
  const stayed = tree.onlyKept(rows)
  parts.keep([saved.ref.hash], async () => nodes.needed(), stayed)
  await under(saved.ref.hash)
  const later = withTopic(rows, 'account/1', new TopicTree(unwritten)), next = tree.save(later)
  expect(next.nodes.length).toBeLessThan(10)
  parts.put(next.nodes)
  await under(next.ref.hash)
  expect(seen(await make().open(next.ref), 'account/1')).toEqual(seen(later, 'account/1'))
  // The first one lives as long as somebody has it, so its parts are there too
  expect(first.states.raw('account/1')).toBeInstanceOf(TopicTree)
  await under(((first.states.raw('account/1') as TopicTree).state!.top as StatePart).hash)
})
