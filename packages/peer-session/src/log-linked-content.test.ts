import { describe, expect, it, onTestFinished } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { contentInStore } from './content-host.js'
import { LogApplicationSession } from './log-application.js'
import type { PutContentRequest } from './log-session-types.js'
import { createLog, createLogIdentity, LogService } from './log-session.js'

const utf8 = (text: string) => new TextEncoder().encode(text)

/**
 * A page of a host that shares an image of `files` files, and a write that puts links to all of
 * them in a directory. The writer holds none of the files, as `pip` holds none of a package it
 * links from the image. `whole` says which nodes the host's shared store vouches for.
 */
async function linkImage(files: number, whole: (image: { readonly root: string; readonly files: readonly string[] }) => (hash: string) => boolean,
  before?: (image: { readonly files: readonly string[]; readonly store: MemoryBytesStore }) => Promise<void>) {
  const store = new MemoryBytesStore(), shared = new ContentAddressedStore({ store })
  const hashes: string[] = []
  for (let i = 0; i < files; i++) hashes.push(await shared.put(utf8(`file ${i} of the image`), [], 'public'))
  const root = await shared.put(utf8('the image'), hashes, 'public')
  const holds = whole({ root, files: hashes })
  await before?.({ files: hashes, store })
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), content: [contentInStore({ store, whole: async hashes => hashes.map(holds) })] })
  const identity = createLogIdentity()
  const genesis = await createLog(host, { finality: 'none', creator: identity,
    domains: [{ domain: 'notes', privacy: { content: 'public' }, isDefaultDomain: true, topics: ['notes'] }] })
  const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  try {
    await app.sync()
    const module = 'cas:sha256-' + await app.cas.put(utf8('export default { reduce(state, tx) { return { ok: true, state: tx.payload } }, query(state) { return state } }'), [], 'public')
    expect((await app.session.bindTopic({ domain: 'notes', topic: 'notes', module })).ok).toBe(true)
    const directory = await app.cas.put(utf8('site-packages'), hashes, 'public')
    const write = await app.submit({ operationId: 'install', updates: [{ topic: 'notes', input: 'installed' }], content: [directory] })
    expect(await write.materialized()).toMatchObject({ outcome: 'accepted' })
    await app.sync()
    const { outcome, rejectionCode } = await write.materialized()
    const reason = app.session.refusalOf(write.id)?.reason
    return { outcome, rejectionCode, ...(reason === undefined ? {} : { reason }), kept: await app.query('notes', null), held: (await host.holdsContent(genesis.logId, [directory])).held.length === 1 }
  } finally { await app.close() }
}

const KEPT = { outcome: 'accepted', rejectionCode: null, kept: 'installed', held: true }

describe('a write that links files of the image its writer does not hold', () => {
  // The writer asks the host about at most 256 nodes in a request (LOG_SERVICE_HOLDS_CONTENT_HASHES)
  it.each([1, 200, 257, 1_106])('is kept with %i files the host holds whole', async files => {
    expect(await linkImage(files, ({ root, files }) => hash => hash === root || files.includes(hash))).toEqual(KEPT)
  }, 60_000)

  it('is refused by name while the host has one of the files nowhere, and nobody is left to send it', async () => {
    const lost: string[] = []
    const { kept: _, ...refused } = await linkImage(3, ({ files }) => hash => files.slice(0, 2).includes(hash), async ({ files, store }) => { lost.push(files[2]!); await store.delete(`cas/pub/${files[2]!}`) })
    expect(refused).toEqual({ outcome: 'rejected', rejectionCode: 'CONTENT_UNAVAILABLE', held: false, reason: expect.stringContaining(lost[0]!) })
  }, 60_000)

  it('is kept when the shared store vouches for the root of the image alone', async () => {
    expect(await linkImage(3, ({ root }) => hash => hash === root)).toEqual(KEPT)
  }, 60_000)

  it('is kept while the image is still being put there: the host has the files, and vouches for nothing', async () => {
    expect(await linkImage(300, () => () => false)).toEqual(KEPT)
  }, 60_000)
})

/** A service, with what its shared store has and vouches for, and a device that has a tree: a root over two branches of three leaves each. */
async function setting(vouched: (tree: Tree) => readonly string[], put: (tree: Tree) => readonly string[]) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const leaves = await Promise.all(Array.from({ length: 6 }, (_, i) => cas.put(utf8(`leaf ${i}`), [], 'public')))
  const branches = [await cas.put(utf8('left'), leaves.slice(0, 3), 'public'), await cas.put(utf8('right'), leaves.slice(3), 'public')]
  const tree: Tree = { root: await cas.put(utf8('tree'), branches, 'public'), branches, leaves }
  const store = new MemoryBytesStore(), shared = new ContentAddressedStore({ store })
  for (const hash of put(tree)) { const node = (await cas.get(hash, 'public'))!; await shared.put(node.bytes, node.links, 'public') }
  const vouches = new Set(vouched(tree))
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), content: [contentInStore({ store, whole: async hashes => hashes.map(hash => vouches.has(hash)) })] })
  const identity = createLogIdentity()
  const genesis = await createLog(host, { finality: 'none', creator: identity,
    domains: [{ domain: 'notes', privacy: { content: 'public' }, isDefaultDomain: true, topics: ['notes'] }] })
  const calls: string[] = []
  const sent = new Set<string>()
  const watched = new Proxy(host, { get(target, name) {
    const value = Reflect.get(target, name, target) as unknown
    if (typeof value !== 'function') return value
    return (...args: unknown[]) => {
      if (['putContent', 'holdsContent', 'submitEntries', 'getContent'].includes(String(name))) calls.push(String(name))
      const nodes = name === 'putContent' ? (args[0] as PutContentRequest).body.nodes : name === 'submitEntries' ? (args[1] as { content?: PutContentRequest }).content?.body.nodes ?? [] : []
      for (const { hash } of nodes) sent.add(hash)
      return (value as (...a: unknown[]) => unknown).apply(target, args)
    }
  } })
  const app = await LogApplicationSession.open({ genesis, identity, host: watched, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  onTestFinished(() => app.close())
  await app.sync()
  const module = 'cas:sha256-' + await app.cas.put(utf8('export default { reduce(state, tx) { return { ok: true, state: tx.payload } }, query(state) { return state } }'), [], 'public')
  expect((await app.session.bindTopic({ domain: 'notes', topic: 'notes', module })).ok).toBe(true)
  await app.sync()
  calls.length = 0
  sent.clear()
  const have = async (hashes: readonly string[]) => { for (const hash of hashes) { const node = (await cas.get(hash, 'public'))!; await app.cas.put(node.bytes, node.links, 'public') } }
  let writes = 0
  const reasons: (string | undefined)[] = []
  const write = async (content: readonly string[]) => {
    const op = await app.submit({ operationId: `write.${++writes}`, updates: [{ topic: 'notes', input: 'written' }], content: [...content] })
    await app.sync()
    reasons.push(app.session.refusalOf(op.id)?.reason)
    return (await op.materialized()).outcome
  }
  const lacking = async () => (await host.getContent(genesis.logId, [tree.root, ...branches, ...leaves])).absent
  return { app, host, genesis, tree, vouches, calls, sent, have, write, lacking, reasons }
}
interface Tree { readonly root: string; readonly branches: readonly string[]; readonly leaves: readonly string[] }
const allOf = ({ root, branches, leaves }: Tree) => [root, ...branches, ...leaves]

describe('what the host has of a tree', () => {
  it('while the tree is filling a node it served says nothing of the links: the device sends what is named, and fetches first what it lacks', async () => {
    const t = await setting(() => [], tree => [tree.root, tree.branches[0]!, ...tree.leaves.slice(0, 3)])
    // The device got the root from the host, and has the right branch from elsewhere
    await t.app.session.fetchContent([t.tree.root], undefined, { links: false })
    await t.have([t.tree.branches[1]!, ...t.tree.leaves.slice(3)])
    const over = await t.app.cas.put(utf8('over it'), [t.tree.root], 'public')
    expect(await t.write([over])).toBe('accepted')
    expect(await t.lacking()).toEqual([])
    expect(t.sent).toEqual(new Set([over, ...allOf(t.tree)]))
  }, 60_000)

  it('a device that only knows the link is refused, and names what is missing', async () => {
    const t = await setting(() => [], tree => [tree.root, tree.branches[0]!, ...tree.leaves.slice(0, 3)])
    await t.app.session.fetchContent([t.tree.root], undefined, { links: false })
    t.calls.length = 0
    const over = await t.app.cas.put(utf8('over it'), [t.tree.root], 'public')
    expect(await t.write([over])).toBe('rejected')
    // The refusal says which node, of what, where it was looked for, and that this device can't help
    const [left, right] = t.tree.branches as [string, string], rest = `linked by ${t.tree.root} under ${over}, is missing \\(in the log: never stored; in shared content:`
    expect(t.reasons.at(-1)).toMatch(new RegExp(`declares content ${over}: (?:${left}, ${rest} there, but not vouched for with all it links|${right}, ${rest} not there)\\), and \\d more; this device lacks ${right} too, and found it nowhere$`, 'u'))
    // Nothing of it is asked for or sent again
    expect(t.calls.filter(name => name === 'submitEntries').length).toBeLessThanOrEqual(3)
  }, 60_000)

  it('one write whose content is nowhere takes no other with it that waits for a node this device has', async () => {
    const t = await setting(() => [], tree => [tree.root])
    await t.app.session.fetchContent([t.tree.root], undefined, { links: false })
    await t.have([...t.tree.branches, ...t.tree.leaves])
    // The session takes both roots for held, as if the host had served them
    const nowhere = 'e'.repeat(64), lost = await t.app.cas.put(utf8('lost'), [nowhere], 'public')
    t.app.session.noteHostHolds([lost])
    const submit = (name: string, root: string) => t.app.submit({ operationId: name, updates: [{ topic: 'notes', input: name }], content: [root] })
    const bad = await submit('bad', lost), good = await submit('good', t.tree.root)
    await t.app.sync()
    expect([(await bad.materialized()).outcome, (await good.materialized()).outcome]).toEqual(['rejected', 'accepted'])
    expect(await t.lacking()).toEqual([])
  }, 60_000)

  it('of a tree that its shared store has whole and vouches for in part, the device brings the other part alone', async () => {
    const t = await setting(tree => [tree.branches[0]!, ...tree.leaves.slice(0, 3)], allOf)
    const over = await t.app.cas.put(utf8('over it'), [t.tree.root], 'public')
    expect(await t.write([over])).toBe('accepted')
    expect(t.sent).toEqual(new Set([over, t.tree.root, t.tree.branches[1]!, ...t.tree.leaves.slice(3)]))
    expect((await t.host.holdsContent(t.genesis.logId, [over, t.tree.root])).held).toEqual([over, t.tree.root])
  }, 60_000)

  it('a shared store that vouches for a tree with a gap: once a read finds the gap its word counts no longer, and the next write that names the tree brings the node', async () => {
    const t = await setting(allOf, tree => allOf(tree).filter(hash => hash !== tree.leaves[4]))
    await t.have(allOf(t.tree))
    // It was told that the host has it all, as a large tree is asked about first
    t.app.session.noteHostHolds([t.tree.root])
    expect(await t.write([t.tree.root])).toBe('accepted')
    expect(await t.lacking()).toEqual([t.tree.leaves[4]])
    expect((await t.host.holdsContent(t.genesis.logId, [t.tree.root])).held).toEqual([])
    // The device took the tree for held
    const over = await t.app.cas.put(utf8('over it'), [t.tree.root], 'public')
    expect(await t.write([over])).toBe('accepted')
    expect(await t.lacking()).toEqual([])
    expect((await t.host.holdsContent(t.genesis.logId, [over, t.tree.root])).held).toEqual([over, t.tree.root])
  }, 60_000)

  it('a host that goes on naming nodes gets each node of the entry\'s content once more, and nothing else', async () => {
    const t = await setting(() => [], () => [])
    const many = await Promise.all(Array.from({ length: 40 }, (_, i) => t.app.cas.put(utf8(`node ${i}`), [], 'public')))
    const top = await t.app.cas.put(utf8('top'), many, 'public'), other = await t.app.cas.put(utf8('of something else'), [], 'public')
    const names = async (missing: (n: number) => string, content: readonly string[]) => {
      let named = 0
      t.host.submitEntries = async (_log, { items }) => { const hash = missing(named++); return items.map(() => ({ ok: false, code: 'CONTENT_UNAVAILABLE', missing: [hash], reason: 'so it says' })) }
      t.sent.clear()
      expect(await t.write(content)).toBe('rejected')
      return { named, reason: t.reasons.at(-1) }
    }
    expect(await names(n => many[n % 40]!, [top])).toEqual({ named: 41, reason: `so it says; this device sent ${many[0]!} and it is named again` })
    expect(await names(() => other, [top, many[0]!])).toEqual({ named: 1, reason: `so it says; ${other} does not lie under what was declared` })
    expect(t.sent.has(other)).toBe(false)
  }, 60_000)

  it('5,000 nodes that the host has and vouches for none of land in one write', async () => {
    expect(await linkImage(5_000, () => () => false)).toEqual(KEPT)
  }, 120_000)
})
