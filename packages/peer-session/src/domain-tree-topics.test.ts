import { bytesToHex, equalBytes, hexToBytes } from '@chronolog/canonical'
import type { TopicPage} from '@chronolog/kernel';
import { noRows, SharedMap, SharedSet, TopicState, TopicTree, type DomainRows, type TreeState } from '@chronolog/kernel'
import { encodeStateNode, type StatePart } from '@chronolog/materializer'
import type { BatchNode } from '@chronolog/materializer/batch-program'
import { MemoryBytesStore } from '@chronolog/records'
import { check, stateParts, Tree, type PartLink, type PartsTree, type StateParts } from '@chronolog/state-tree'
import { expect, it } from 'vitest'
import { ContentPlaceMissing, DomainTree, stateKeyOf, topicPathInTree, treeTopicPath, treeTopicSkeleton, type StateKey, type StateNode } from './domain-tree.js'
import { KeptParts } from './kept-parts.js'
import { TopicNodes } from './topic-nodes.js'

const storeOf = (nodes: TopicNodes) => ({ places: nodes.places, nodes, ready: () => Promise.resolve() })

const id = (n: number): string => n.toString(16).padStart(64, '0')

/** Makes states of topics as a batch program does: a tree of its own for each, and with a change only its new nodes. */
class Maker {
  readonly #parts: StateParts
  readonly #links = new Map<string, readonly StatePart[]>()
  readonly #tops = new Map<string, StatePart>()
  readonly #bytes = new Map<string, Uint8Array>()
  /** `keys`: of a private topic, the last one to write with. */
  constructor(readonly nodes: TopicNodes, readonly keys?: readonly StateKey[], readonly content: readonly string[] = []) {
    this.#parts = keys === undefined ? stateParts() : stateParts({ all: new Map(keys.map(k => [k.epoch, k])), write: keys.at(-1)!.epoch })
  }
  /** What the last maker made, for one with more keys. */
  after(last: Maker, { root }: PartsTree): PartsTree {
    const tree = this.#parts.open(root)
    for (const [name, links] of last.#links) this.#links.set(name, links)
    for (const [name, top] of last.#tops) this.#tops.set(name, top)
    for (;;) {
      const answer = this.#parts.whole(tree, [])
      if (answer.found !== 'lacking') return tree
      for (const digest of answer.digests) this.#parts.load(digest, last.#bytes.get(bytesToHex(digest))!)
    }
  }
  begin(value: unknown): [PartsTree, TreeState] { const tree = this.#parts.of(value); return [tree, this.#state(tree)] }
  change(tree: PartsTree, key: string, value: unknown): [PartsTree, TreeState] {
    this.#parts.keep([tree.root])
    const next = this.#parts.with(tree, [{ path: [key], value }]) as PartsTree
    return [next, this.#state(next)]
  }
  #state(tree: PartsTree): TreeState {
    const made: StatePart[] = [], nodes: BatchNode[] = [], parts = this.#parts.write(tree)
    if ('found' in parts) throw new Error('lacking')
    for (const { digest, bytes, links, near } of parts) {
      const at = links.map((link: PartLink) => 'made' in link ? made[link.made]! : 'node' in link ? this.#links.get(bytesToHex(link.node))![link.at]! : this.#tops.get(bytesToHex(link.digest))!)
      const node = encodeStateNode({ bytes, links: at, content: links.length === 0 ? this.content : [] }), level = at.reduce((most, part) => Math.max(most, part.level + 1), 0)
      this.#bytes.set(bytesToHex(digest), bytes)
      made.push({ hash: node.prepared.hash, level, near })
      nodes.push({ ...node, topic: 't', level, near })
      this.#links.set(bytesToHex(digest), at)
    }
    if (made.length > 0) this.#tops.set(bytesToHex(tree.root), made.at(-1)!)
    return this.nodes.made(nodes, this.keys?.at(-1)!.epoch)({ root: tree.root, top: this.#tops.get(bytesToHex(tree.root))! })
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
  return held instanceof TopicTree ? { root: held.digest } : held
}

function device() {
  let last = Promise.resolve()
  const parts = new KeptParts(new MemoryBytesStore(), id(1), 'app', { write: op => { last = last.then(op) }, written: () => last })
  const nodes = new TopicNodes()
  const read = async (hashes: readonly string[]) => (await parts.read(hashes)).map((node, i) => { if (node === null) throw new Error(`gone ${hashes[i]!}`); return node })
  const tree = () => new DomainTree(undefined, { all: read, here: hashes => parts.read(hashes), bad: hash => { parts.bad(hash) } }, storeOf(nodes))
  /** All under `hash`, or the first that is missing. */
  const under = async (hash: string): Promise<Set<string>> => {
    const out = new Set<string>(), way = [hash]
    for (let at = way.pop(); at !== undefined; at = way.pop()) if (!out.has(at)) { out.add(at); way.push(...(await read([at]))[0]!.links.filter(link => link !== id(0xf00))) }
    return out
  }
  return { parts, nodes, tree, read, under }
}

it('a batch program\'s topic stands under a member of its own', async () => {
  const { nodes, tree: make, parts, under } = device(), maker = new Maker(nodes), tree = make()
  const [, state] = maker.begin({ ...many(100), name: NAME })
  const rows = rowsOf({ page: { n: 1 }, 'account/1': new TopicTree(state), 'account/2': new TopicTree(state) })
  const { ref, nodes: written } = tree.save(rows)
  // The lower ones come first, and nothing of it twice
  const there = new Set<string>()
  for (const node of written) { for (const link of node.links) if (link !== id(0xf00)) expect(there.has(link)).toBe(true); expect(there.has(node.hash)).toBe(false); there.add(node.hash) }
  parts.put(written)
  expect(await under(ref.hash)).toEqual(there)
  // Another device finds it all again
  const elsewhere = new TopicNodes(), reader = new DomainTree(undefined, { all: async hashes => (await parts.read(hashes)).map(node => node!), here: hashes => parts.read(hashes), bad: () => undefined }, storeOf(elsewhere))
  const opened = (await reader.open(ref)).rows
  for (const topic of ['account/1', 'account/2']) expect(seen(opened, topic)).toEqual(seen(rows, topic))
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
  const reader = new DomainTree(undefined, { all: hashes => { loaded += hashes.length; return read(hashes) }, here: hashes => parts.read(hashes), bad: () => undefined }, storeOf(nodes), [])
  const row = ['account/1', 'rows', 'k7', 'n'], { root, witness, path: proved } = await reader.proveTopics(ref, row)
  expect(proved).toEqual(topicPathInTree('account/1', 'rows', 'k7', 'n'))
  expect(check(root, proved!, witness!)).toMatchObject({ found: 'value', value: 7 })
  expect(loaded).toBeLessThan((await under(ref.hash)).size / 4)
  // What stands at `tree` is a hierarchical tree by `/`-segments with each topic's state at `''` (C2)
  const alone = Tree.of({ account: { '1': {}, '2': {} } }).with([
    { path: ['account', '1', ''], known: state.root, private: false }, { path: ['account', '2', ''], known: small.root, private: false },
  ]) as Tree
  expect(bytesToHex(root)).toBe(bytesToHex(alone.root))
  for (const gap of [['account/1', 'rows', 'none'], ['account/3'], ['account/3', 'rows', 'k7']]) {
    const res = await reader.proveTopics(ref, gap)
    expect(check(root, res.path!, res.witness!)).toEqual({ found: false })
  }
  const res2 = await reader.proveTopics(ref, ['account/2', 'n'])
  expect(check(root, res2.path!, res2.witness!)).toMatchObject({ value: 1 })
})

it('gives one branch root for a topic and everything below it, untouched by siblings (C2)', async () => {
  const { nodes, tree: make, parts, read } = device(), maker = new Maker(nodes), writer = make()
  const [, bookState] = maker.begin({ meta: 'book' }), [, acc1] = maker.begin({ bal: 100 }), [, frozen1] = maker.begin({ held: 1 }), [, frozen2] = maker.begin({ held: 2 })
  const rows1 = rowsOf({
    'book': new TopicTree(bookState),
    'book/account/1': new TopicTree(acc1),
    'frozen/1': new TopicTree(frozen1),
  })
  const saved1 = writer.save(rows1)
  parts.put(saved1.nodes)
  // Changing a sibling (`frozen/1`) changes the domain root but NOT the branch root of `book`
  const rows2 = withTopic(rows1, 'frozen/1', new TopicTree(frozen2))
  const saved2 = writer.save(rows2)
  parts.put(saved2.nodes)
  expect(saved2.ref.root).not.toBe(saved1.ref.root)
  expect(bytesToHex(writer.branchRoot(rows2, 'book')!)).toBe(bytesToHex(writer.branchRoot(rows1, 'book')!))

  const reader = new DomainTree(undefined, { all: read, here: hashes => parts.read(hashes), bad: () => undefined }, storeOf(nodes), [])
  // Prove `book` branch root inside the domain state root
  const br = await reader.proveBranch(saved2.ref, 'book', null)
  expect(bytesToHex(br.branchRoot!)).toBe(bytesToHex(writer.branchRoot(rows1, 'book')!))
  expect(check(br.domainRoot, br.path, br.witness)).toMatchObject({ found: 'map' })
  // Prove a row inside `book/account/1` directly against `branchRoot` (no rules/frozen nodes needed)
  const inBook = await reader.proveBranch(saved2.ref, 'book', ['account/1', 'bal'])
  expect(bytesToHex(inBook.branchRoot!)).toBe(bytesToHex(br.branchRoot!))
  expect(check(inBook.branchRoot!, inBook.path, inBook.witness)).toMatchObject({ found: 'value', value: 100 })
  // Prove `book`'s own row directly against `branchRoot`
  const ownBook = await reader.proveBranch(saved2.ref, 'book', ['', 'meta'])
  expect(check(ownBook.branchRoot!, ownBook.path, ownBook.witness)).toMatchObject({ found: 'value', value: 'book' })
  // Removing all topics under `frozen` prunes `frozen` canonically so root matches a tree that never had `frozen`
  const states3 = rows1.states.snapshot(); states3.delete('frozen/1')
  const writes3 = rows1.writes.copy(); writes3.delete('frozen/1')
  const withoutFrozen = { ...rows1, states: states3, writes: writes3 }
  const freshWithout = rowsOf({ 'book': new TopicTree(bookState), 'book/account/1': new TopicTree(acc1) })
  expect(bytesToHex(make().root(withoutFrozen))).toBe(bytesToHex(make().root(freshWithout)))
})

it('each member has its place in the root', () => {
  const { nodes, tree: make } = device(), [, state] = new Maker(nodes).begin({ n: 1 })
  const root = (topics: Record<string, unknown>) => bytesToHex(make().root(rowsOf(topics)))
  expect(root({ page: { n: 1 } })).not.toBe(root({ 'account/1': new TopicTree(state) }))
  expect(root({ 'account/1': new TopicTree(state) })).toBe(root({ 'account/1': new TopicTree(state) }))
})

it('the digest over all topics of batch programs is the root of a tree with these topics alone', () => {
  const alone = stateParts(), whole = stateParts(), known = [id(5), id(6), id(7)].map(hexToBytes)
  const names = ['account/1', 'account/2', 'supply/x'], skel = { account: { '1': {}, '2': {} }, supply: { x: {} } }
  const under = (path: readonly string[]) => names.map((name, i) => ({ path: [...path, ...name.split('/'), ''], known: known[i]!, private: false }))
  const one = alone.with(alone.of(skel), under([])) as PartsTree, all = whole.with(whole.of({ topic: {}, tree: skel }), under(['tree'])) as PartsTree
  expect(equalBytes(whole.digest(all, ['tree']) as Uint8Array, one.root)).toBe(true)
})

it('a topic that changes its kind leaves the one member in the step that puts it into the other', async () => {
  const { nodes, tree: make, parts } = device(), [, state] = new Maker(nodes).begin({ n: 1 }), tree = make()
  const plain = rowsOf({ 'account/1': { n: 1 }, page: 1 }), batch = withTopic({ ...plain, topics: new SharedSet(['page']) }, 'account/1', new TopicTree(state))
  const roots = [plain, batch, plain, batch].map(rows => {
    const saved = tree.save(rows)
    parts.put(saved.nodes)
    expect(saved.ref.root).toBe(bytesToHex(make().root(rows)))
    return saved.ref
  })
  expect(new Set(roots.map(ref => ref.root)).size).toBe(2)
  for (const [i, rows] of [[0, plain], [1, batch]] as const) {
    const opened = (await make().open(roots[i]!)).rows
    if (i === 0) await (opened.states.raw('account/1') as TopicPage).hydrate()
    expect(opened.states.raw('account/1') instanceof TopicTree).toBe(i === 1)
    expect([...opened.states.keys()].sort()).toEqual([...rows.states.keys()].sort())
  }
})

it('a state with one topic under two members is a damaged one', async () => {
  const all = stateParts(), tree = all.of({ topic: { page: { n: 1 } }, tree: { page: { '': { n: 2 } } }, program: {}, write: {}, results: {}, last: {}, imported: {} }), kept = new Map<string, StateNode>(), made: StatePart[] = []
  for (const { bytes, links, near } of all.write(tree) as Exclude<ReturnType<StateParts['write']>, { found: string }> & readonly { bytes: Uint8Array; links: readonly PartLink[]; near: number }[]) {
    const at = links.map(link => made[(link as { made: number }).made]!), node = encodeStateNode({ bytes, links: at, content: [] })
    made.push({ hash: node.prepared.hash, level: at.reduce((most, p) => Math.max(most, p.level + 1), 0), near })
    kept.set(node.prepared.hash, { ...node, hash: node.prepared.hash })
  }
  const read = async (hashes: readonly string[]) => hashes.map(hash => kept.get(hash)!)
  await expect(new DomainTree(undefined, { all: read, here: read, bad: () => undefined }).open({ root: bytesToHex(tree.root), ...made.at(-1)! })).rejects.toThrow('DOMAIN_STATE_INVALID')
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
  const stayed = tree.onlyKept([saved.ref.hash])
  parts.keep([saved.ref.hash], async () => nodes.needed(), stayed)
  await under(saved.ref.hash)
  const later = withTopic(rows, 'account/1', new TopicTree(unwritten)), next = tree.save(later)
  expect(next.nodes.length).toBeLessThan(10)
  parts.put(next.nodes)
  await under(next.ref.hash)
  expect(seen((await make().open(next.ref)).rows, 'account/1')).toEqual(seen(later, 'account/1'))
  // The first one lives as long as somebody has it, so its parts are there too
  expect(first.states.raw('account/1')).toBeInstanceOf(TopicTree)
  await under(((first.states.raw('account/1') as TopicTree).state!.top as StatePart).hash)
})

it('in a private domain a topic lies sealed, with places from several epochs, and gives its witnesses all the same', async () => {
  const { parts, read } = device(), keys = [1, 2, 3].map(epoch => stateKeyOf(new Uint8Array(32).fill(epoch), epoch, id(1), 'app')), had = (until: number) => {
    const of = (epoch: number): StateKey => {
      if (epoch > until) throw new Error(`no key ${epoch}`)
      return keys[epoch - 1]!
    }
    return { of, named: (name: string) => of(keys.findIndex(key => key.name === name) + 1) }
  }
  const own = (topic: string, until: number): StateKey[] => { const t = Tree.of(treeTopicSkeleton(topic), keys.slice(0, until)); try { return t.keysAt(treeTopicPath(topic)).map((key, i) => ({ ...keys[i]!, ...key })) } finally { t.release() } }
  const nodes = new TopicNodes(had(2)), tree = (epoch: number, of = nodes, proofs: false | readonly StateKey[] = false) => new DomainTree(keys[epoch - 1], { all: read, here: hashes => parts.read(hashes), bad: () => undefined }, storeOf(of), proofs)
  // Two names of one content: its own hash, and that of the copy sealed for the readers
  const file = id(0xf01), copy = id(0xf02), before = new Maker(nodes, own('account/1', 1), [file, copy]), after = new Maker(nodes, own('account/1', 2))
  const [was, first] = before.begin({ rows: many(500) }), one = tree(1), two = tree(2)
  const rows = rowsOf({ page: { n: 1 }, 'account/1': new TopicTree(first) })
  expect(() => one.save(rows)).toThrow(ContentPlaceMissing)
  nodes.places.tell([[file, copy], [copy, copy]])
  const begun = one.save(rows)
  parts.put(begun.nodes)
  const [, second] = after.change(after.after(before, was), 'more', { n: 7 }), next = withTopic(rows, 'account/1', new TopicTree(second)), saved = two.save(next)
  parts.put(saved.nodes)
  for (const node of [...begun.nodes, ...saved.nodes]) for (const said of [new Uint8Array(20).fill(120), hexToBytes(file)]) expect(Buffer.from(node.bytes).includes(Buffer.from(said))).toBe(false)
  // Of the topic, only what changed was written anew
  expect(saved.nodes.length).toBeLessThan(begun.nodes.length / 2)
  // Somebody who came later has all keys, and learns from the nodes where the file lies
  const elsewhere = new TopicNodes(had(2)), reader = tree(2, elsewhere, keys.slice(0, 2))
  for (const [path, value] of [[['account/1', 'rows', 'k7', 'n'], 7], [['account/1', 'more', 'n'], 7]] as const) {
    const { root, witness, path: proved } = await reader.proveTopics(saved.ref, path)
    expect(check(root, proved!, witness!)).toMatchObject({ found: 'value', value })
  }
  await expect(reader.proveTopics(saved.ref, ['account/1', 'none'])).rejects.toThrow('STATE_TREE_NEIGHBOUR')
  const none = await reader.proveTopics(saved.ref, ['account/1', 'none'], { neighbours: true })
  expect(check(none.root, none.path!, none.witness!)).toEqual({ found: false })
  expect([elsewhere.places.sure(file), elsewhere.places.sure(copy)]).toEqual([copy, copy])
  // One who left before the second epoch reads the first state, and nothing of the second
  const left = new TopicNodes(had(1))
  expect((await tree(1, left, keys.slice(0, 1)).proveTopics(begun.ref, ['account/1', 'rows', 'k7', 'n'])).witness).not.toBeNull()
  await expect(tree(1, left, keys.slice(0, 1)).proveTopics(saved.ref, ['account/1'])).rejects.toThrow('DOMAIN_STATE_INVALID')
  await expect(left.read([saved.nodes[0]!.hash], read)).rejects.toThrow('no key 2')
})

it('saves a hydrated or replaced plain topic after opening a checkpoint whose prior topic page was not resident', async () => {
  const { parts, tree: make } = device()
  const initial = rowsOf({ 'agent/message': { seq: 1, text: 'hi' }, other: { keep: true } })
  const first = make().save(initial)
  parts.put(first.nodes)

  // Reopen as a reader: plain topics start as non-resident TopicPages.
  const reader = make()
  const opened = (await reader.open(first.ref)).rows
  const page = opened.states.raw('agent/message') as TopicPage<unknown>
  expect(page.resident).toBe(false)

  // Update the topic on a snapshot without mutating the opened point's unloaded TopicPage, then save.
  const updated = withTopic(opened, 'agent/message', { seq: 2, text: 'hello' })
  const saved = reader.save(updated)
  parts.put(saved.nodes)

  // Reopening the saved checkpoint must preserve both the updated topic and untouched non-resident topics,
  // and match the state root of a fresh full save from scratch.
  const fresh = make().save(rowsOf({ 'agent/message': { seq: 2, text: 'hello' }, other: { keep: true } }))
  expect(saved.ref.root).toBe(fresh.ref.root)
  const reopened = (await make().open(saved.ref)).rows
  const msgPage = reopened.states.raw('agent/message') as TopicPage<unknown>
  const otherPage = reopened.states.raw('other') as TopicPage<unknown>
  await Promise.all([msgPage.hydrate(), otherPage.hydrate()])
  expect(msgPage.read()).toEqual({ seq: 2, text: 'hello' })
  expect(otherPage.read()).toEqual({ keep: true })
})
