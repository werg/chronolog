import { handIn, said, written, sealed } from './entries.fixture.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { createAuthorityEntry, type AuthoredEntry } from './authority-fold.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { describe, expect, it } from 'vitest'
import { DatabaseSync } from 'node:sqlite'
import { encodeStateNode } from '@chronolog/materializer'
import { computeCasHash, encodeCasNode, MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { createLog, createLogIdentity, generateEpochKey, groupEpoch, sealGroupLockbox, type LogPrincipalIdentity } from './log-session.js'
import { offerSaid, saidBy } from './checkpoint-state-fixture.js'
import { NO_LOG_ROWS } from './log-rows.js'
import { baseOf } from './log-session-checkpoint-format.js'
import type { LogCheckpoint } from './log-session-types.js'
import { createSqlLogStorage, LOG_STORAGE_SCHEMA_SQL, openLogServiceHost, signHostRequest, type LogServiceHost } from './log-service.js'
import { clearObjectStoreCaches, ObjectLog, type ObjectStorageBucket } from './object-bytes-store.js'
import { LogApplicationSession } from './log-application.js'
import { LogStoreKeys } from './log-session-storage.js'
import { createMemoryBucket } from './memory-bucket.fixture.js'
import { publicNames } from './public-name.js'
import type { DomainLogGenesis, JointEntry } from './log-session-types.js'
import { epochKeyCommitment } from '@chronolog/crypto'
import { admitAs } from './authority-page.fixture.js'

const DAY = 86_400_000
/** The least history a log may ask its service to keep. */
const MIN_ENTRIES = 1_000
const DAY_MS = 86_400_000

function sqlStore(): BytesStore {
  const db = new DatabaseSync(':memory:')
  db.exec(LOG_STORAGE_SCHEMA_SQL)
  return createSqlLogStorage({
    all: (sql, params) => db.prepare(sql).all(...params),
    run: (sql, params) => { db.prepare(sql).run(...params) },
    transaction: fn => { db.exec('BEGIN'); try { const out = fn(); db.exec('COMMIT'); return out } catch (err) { db.exec('ROLLBACK'); throw err } },
  })
}
const STORES: Record<string, () => BytesStore> = {
  memory: () => new MemoryBytesStore(),
  sql: sqlStore,
  bucket: () => { clearObjectStoreCaches(); return new ObjectLog(createMemoryBucket().bucket, 'p').store },
}

type Node = { readonly hash: string; readonly encoded: Uint8Array; readonly partition: 'public' }
let serial = 0
const node = (links: readonly Node[] = [], bytes = new TextEncoder().encode(`node ${serial++}`)): Node => {
  const hashes = links.map(l => l.hash).sort()
  return { hash: computeCasHash(bytes, hashes), encoded: encodeCasNode(bytes, hashes), partition: 'public' }
}

/** A part of a state that leads to these parts and names this content. */
const part = (content: readonly Node[], below: readonly Node[] = []): Node => {
  const { bytes, links, prepared } = encodeStateNode({ bytes: new TextEncoder().encode(`part ${serial++}`), links: below.map(({ hash }) => ({ hash, level: 0, near: 0 })), content: content.map(n => n.hash).sort() })
  return { hash: prepared.hash, encoded: encodeCasNode(bytes, links), partition: 'public' }
}

/** Two logs of one owner in one store, on a clock of the test's. */
async function setup(store: BytesStore, logs = 1) {
  const clock = { ms: Date.UTC(2026, 0, 1) }
  const owner = createLogIdentity(), identity = createLogIdentity()
  const open = (): LogServiceHost => openLogServiceHost({ identity, store, now: () => clock.ms, autoVote: false })
  const host = open()
  const genesis: DomainLogGenesis[] = []
  for (let i = 0; i < logs; i++) genesis.push(await createLog(host, { creator: owner }))
  const ids = genesis.map(g => g.logId)
  const put = (nodes: readonly Node[], roots: readonly Node[], logId = ids[0]!, signer: LogPrincipalIdentity = owner) =>
    signHostRequest({ to: host.address, action: 'put_content', logId, signer, issuedAtMs: clock.ms, body: { nodes, roots: roots.map(r => r.hash) } })
  const naming = (roots: readonly Node[], logId = ids[0]!, signer: LogPrincipalIdentity = owner): AuthoredEntry => {
    clock.ms++
    return written(signer, { logId, domain: '/', at: clock.ms, commands: [{ topic: 'book', command: 'add', input: { n: serial++ } }], content: roots.map(r => r.hash) })
  }
  const write = async (roots: readonly Node[], logId = ids[0]!) => {
    const publicFact = naming(roots, logId)
    expect(await handIn(host, logId, { domain: '/', ...publicFact })).toMatchObject({ ok: true })
    return publicFact.said.id
  }
  const withdraw = async (factIds: readonly string[], logId = ids[0]!) => {
    clock.ms++
    expect(await handIn(host, logId, { domain: 'authority', ...createAuthorityEntry({ logId, author: owner, authorTimeMs: clock.ms, assertions: [{ relation: 'withdraw', domain: '/', factIds: [...factIds] }] }) })).toMatchObject({ ok: true })
  }
  /** Which of `nodes` the service gives out: this one and one opened again say the same. */
  const served = async (nodes: readonly Node[], logId = ids[0]!) => {
    const hashes = nodes.map(n => n.hash)
    const { absent } = await host.getContent(logId, publicNames(hashes))
    expect((await open().getContent(logId, publicNames(hashes))).absent).toEqual(absent)
    return nodes.map(n => !absent.includes(n.hash))
  }
  const stored = (nodes: readonly Node[]) => Promise.all(nodes.map(async n => (await store.get(`cas/pub/${n.hash}`)) !== null))
  return { clock, owner, identity, genesis, host, open, ids, put, naming, write, withdraw, served, stored }
}

/** The owner's word for a state, whatever is in it. */
async function offer(t: Awaited<ReturnType<typeof setup>>, logId: string, stateRoot: string, hash: string, bundle?: LogCheckpoint['bundle']) {
  const base = baseOf(logId, '/', { stateRoot, cut: { throughMs: t.clock.ms, authorityMs: t.clock.ms } }, { log: NO_LOG_ROWS, before: [], state: { root: stateRoot, hash, level: 0, near: 0 } })
  return offerSaid(t.host, base, { ...await saidBy(t.owner, base), ...(bundle !== undefined ? { bundle } : {}) }, t.owner, t.clock.ms)
}

describe.each(Object.keys(STORES))('content goes with the entries that name it (%s)', kind => {
  it('with the last one withdrawn it is refused at once and gone from the store', async () => {
    const t = await setup(STORES[kind]!())
    const shared = node(), own = node(), middle = node([own, shared]), root = node([middle]), other = node([shared])
    const all = [shared, own, middle, root, other]
    await t.host.putContent(t.put(all, [root, other]))
    const first = await t.write([root]), second = await t.write([root]), third = await t.write([other])
    expect(await t.served(all)).toEqual([true, true, true, true, true])
    await t.withdraw([first])
    expect(await t.served(all)).toEqual([true, true, true, true, true])
    await t.withdraw([second])
    // What only the withdrawn root reached is gone, at every depth; what another root reaches stays
    expect(await t.served(all)).toEqual([true, false, false, false, true])
    expect(await t.stored(all)).toEqual([true, false, false, false, true])
    expect(await t.host.holdsContent(t.ids[0]!, publicNames(all.map(n => n.hash)))).toEqual({ held: [shared.hash, other.hash] })
    // It can be sent and named again; until then an entry naming it is refused
    expect(await handIn(t.host, t.ids[0]!, { domain: '/', ...t.naming([root]) })).toMatchObject({ ok: false, code: 'CONTENT_UNAVAILABLE' })
    await t.host.putContent(t.put([own, middle, root], [root]))
    const again = await t.write([root])
    expect(await t.served(all)).toEqual([true, true, true, true, true])
    await t.withdraw([again, third])
    expect(await t.stored(all)).toEqual([false, false, false, false, false])
  })

  it('a node the store lost is asked for again, and who names what stays as it was', async () => {
    const store = STORES[kind]!(), t = await setup(store), logId = t.ids[0]!
    const lost = node(), leaf = node(), middle = node([lost, leaf]), root = node([middle]), all = [lost, leaf, middle, root]
    await t.host.putContent(t.put(all, [root]))
    const first = await t.write([root]), held = async (host = t.host) => (await host.holdsContent(logId, publicNames(all.map(n => n.hash)))).held
    expect(await held()).toHaveLength(4)
    const get = store.get.bind(store)
    // A store that fails says nothing about what it holds
    store.get = key => (key === `cas/pub/${lost.hash}` ? Promise.reject(new Error('unavailable')) : get(key))
    await t.open().getContent(logId, publicNames([lost.hash])).catch(() => undefined)
    store.get = get
    expect(await held(t.open())).toHaveLength(4)

    await store.delete!(`cas/pub/${lost.hash}`)
    clearObjectStoreCaches()
    const host = t.open()
    expect((await host.getContent(logId, publicNames(all.map(n => n.hash)))).absent).toEqual([lost.hash])
    // A device asks from the top down what it need not send
    for (const h of [host, t.open()]) expect(await held(h)).toEqual([leaf.hash])
    await expect(host.putContent(t.put([], [root]))).rejects.toThrow(`CONTENT_UNAVAILABLE:${lost.hash}`)
    await host.putContent(t.put([lost, middle, root], [root]))
    for (const h of [host, t.open()]) expect(await held(h)).toHaveLength(4)
    expect((await t.open().getContent(logId, publicNames(all.map(n => n.hash)))).absent).toEqual([])
    // Withdrawn, it all goes: nothing was counted twice
    t.clock.ms++
    expect(await handIn(host, logId, { domain: 'authority', ...createAuthorityEntry({ logId, author: t.owner, authorTimeMs: t.clock.ms, assertions: [{ relation: 'withdraw', domain: '/', factIds: [first] }] }) })).toMatchObject({ ok: true })
    expect(await t.stored(all)).toEqual([false, false, false, false])
    expect(await store.get(LogStoreKeys.lostContent(logId))).toBeNull()
  })

  it('takes no entry whose content lacks a single node, and keeps what an entry it took names, whatever goes beside it and however late', async () => {
    const t = await setup(STORES[kind]!()), deep = node(), near = node(), middle = node([deep]), root = node([middle, near]), beside = node([near])
    const refused = async () => { expect(await handIn(t.host, t.ids[0]!, { domain: '/', ...t.naming([root]) })).toMatchObject({ ok: false, code: 'CONTENT_UNAVAILABLE' }) }
    await expect(t.host.putContent(t.put([near, middle, root], [root]))).rejects.toThrow(`CONTENT_UNAVAILABLE:${deep.hash}`)
    await refused()
    await t.host.putContent(t.put([near, beside], [beside]))
    const other = await t.write([beside])
    await refused()
    await t.host.putContent(t.put([deep, near, middle, root], [root]))
    await t.write([root])
    await t.withdraw([other])
    t.clock.ms += 30 * 86_400_000
    await t.host.service.sweepContent()
    expect(await t.served([root, middle, deep, near, beside])).toEqual([true, true, true, true, false])
  })

  it('another log of the store keeps its own, whichever goes first', async () => {
    const t = await setup(STORES[kind]!(), 2)
    const [a, b] = t.ids as [string, string]
    const leaf = node(), root = node([leaf]), nodes = [leaf, root]
    for (const logId of [a, b]) await t.host.putContent(t.put(nodes, [root], logId))
    const inA = await t.write([root], a)
    await t.write([root], b)
    await t.withdraw([inA], a)
    expect(await t.served(nodes, a)).toEqual([false, false])
    expect(await t.served(nodes, b)).toEqual([true, true])
    const drop = (logId: string) => t.host.deleteLog(signHostRequest({ to: t.host.address, action: 'delete_log', logId, signer: t.owner, issuedAtMs: t.clock.ms, body: {} }))
    expect(await drop(a)).toEqual({ deletedLogId: a, deletedNodes: 0, sharedNodes: 0 })
    expect(await t.served(nodes, b)).toEqual([true, true])
    expect(await drop(b)).toEqual({ deletedLogId: b, deletedNodes: 2, sharedNodes: 0 })
    expect(await t.stored(nodes)).toEqual([false, false])
  })

  it('earlier checkpoints go with a withdrawal, the current one\'s bundle once the next is there', async () => {
    const t = await setup(STORES[kind]!())
    const logId = t.ids[0]!
    const publish = async (bundle: Node, content: readonly Node[] = []) => {
      t.clock.ms++
      // Each in a part of its own, and one part beside them that names nothing
      const parts = [...content.map(one => part([one])), part([])], top = part([], parts)
      await t.host.putContent(t.put([bundle, ...parts, top], [bundle, top]))
      await offer(t, logId, bundle.hash, top.hash, { refs: [bundle.hash], roots: [bundle.hash] })
      return [top, ...parts]
    }
    const [first, current, next, last, picture, kept] = [node(), node(), node(), node(), node(), node()] as const
    await t.host.putContent(t.put([picture, kept], [picture, kept]))
    const entry = await t.write([picture])
    await t.write([kept])
    await publish(first, [picture, kept])
    const state = await publish(current, [picture, kept])
    expect(await t.served([first, current, picture, kept])).toEqual([true, true, true, true])
    await t.withdraw([entry])
    // The state of the current one names the picture, and nobody starts from it any more: what leads there goes, and the rest waits for the next
    expect(await t.served([first, current, picture, kept])).toEqual([false, true, false, true])
    expect(await t.served(state)).toEqual([false, false, true, true])
    await expect(offer(t, logId, next.hash, state[0]!.hash)).rejects.toThrow('CHECKPOINT_STATE_UNKNOWN')
    await publish(next, [kept])
    await publish(last, [kept])
    expect(await t.served([current, next, last, kept])).toEqual([false, true, true, true])
    expect(await t.stored([first, current, picture, next, last, kept, ...state])).toEqual([false, false, false, true, true, true, false, false, false, false])
  })

  it('an upload broken off is swept after a day, one taken in by a root is not', async () => {
    const t = await setup(STORES[kind]!())
    const broken = [node(), node()], leaves = [node(), node()], root = node(leaves)
    await t.host.putContent(t.put(broken, []))
    await t.host.putContent(t.put(leaves, []))
    await t.host.putContent(t.put([root], [root]))
    expect(await t.host.service.sweepContent()).toEqual({ deleted: 0 })
    t.clock.ms += DAY + 1
    expect(await t.host.service.sweepContent()).toEqual({ deleted: 2 })
    expect(await t.served([...broken, ...leaves, root])).toEqual([false, false, true, true, true])
    expect(await t.host.service.sweepContent()).toEqual({ deleted: 0 })
  })

  it('content sent again while its last entry is withdrawn is there for the entry that comes with it', async () => {
    const t = await setup(STORES[kind]!())
    const logId = t.ids[0]!
    for (const first of ['withdrawal', 'upload'] as const) {
      const leaf = node(), root = node([leaf]), nodes = [leaf, root]
      await t.host.putContent(t.put(nodes, [root]))
      const old = await t.write([root])
      const publicFact = t.naming([root])
      const again = () => t.host.submitTogether(logId, { entries: [{ domain: '/', ...publicFact }], content: t.put(nodes, [root]) })
      const calls = first === 'upload' ? [again(), t.withdraw([old])] : [t.withdraw([old]), again()]
      const done = await Promise.all(calls)
      expect(done[first === 'upload' ? 0 : 1]).toMatchObject({ ok: true })
      expect(await t.served(nodes)).toEqual([true, true])
      expect(await t.stored(nodes)).toEqual([true, true])
      await t.withdraw([publicFact.said.id])
      expect(await t.stored(nodes)).toEqual([false, false])
    }
  })

  it('a device whose content went before its entry came sends it again by itself', async () => {
    const store = STORES[kind]!(), t = await setup(store)
    const genesis = t.genesis[0]!, { logId } = genesis
    let between = async (): Promise<void> => {}
    const link = new Proxy(t.host, { get: (target, name) => name !== 'submitEntries' ? Reflect.get(target, name) as unknown : async (...args: Parameters<LogServiceHost['submitEntries']>) => {
      const run = between
      between = async () => {}
      await run()
      return target.submitEntries(...args)
    } })
    const app = await LogApplicationSession.open({ genesis, identity: t.owner, host: link, store: new MemoryBytesStore(), syncIntervalMs: 0, now: () => t.clock.ms })
    const module = `cas:sha256-${await app.cas.put(new TextEncoder().encode('export default { reduce(s) { return { ok: true, state: s } } }'), [], 'public')}`
    await app.bindTopic({ topic: 'book', module, initialState: null })
    await app.sync()
    const picture = await app.cas.put(new TextEncoder().encode(`picture ${kind}`), [], 'public')
    const ref = { resource: `cas:sha256-${picture}` }
    const first = await app.write('book', 'add', ref)
    await app.sync()
    expect((await t.host.getContent(logId, publicNames([picture]))).absent).toEqual([])
    t.clock.ms++
    // The device knows that the service has the picture; the only entry naming it is withdrawn on the way
    between = () => t.withdraw([first.id])
    const second = await app.write('book', 'add', ref)
    await app.sync()
    await app.sync()
    expect(app.session.refusalOf(second.id)).toBeUndefined()
    expect(app.status.pendingOperations).toBe(0)
    expect((await t.host.pullAfter(logId, '/', '')).entries.filter(e => said(e.entry) !== undefined).map(e => e.id)).toEqual([second.id])
    expect((await t.host.getContent(logId, publicNames([picture]))).absent).toEqual([])
    await app.close()
  })

  it('serves exactly what live entries reach, and stores nothing else', async () => {
    const t = await setup(STORES[kind]!(), 2)
    const rnd = (n: number) => Math.floor(random() * n)
    let seed = 7
    const random = () => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return seed / 2 ** 32 }
    const nodes: Node[] = [], links = new Map<string, readonly Node[]>()
    for (let i = 0; i < 24; i++) {
      const under = [...new Set(Array.from({ length: i < 6 ? 0 : 1 + rnd(3) }, () => nodes[rnd(i)]!))]
      const made = node(under)
      nodes.push(made)
      links.set(made.hash, under)
    }
    const closure = (roots: Iterable<Node>) => {
      const seen = new Set<Node>(), todo = [...roots]
      for (let n = todo.pop(); n !== undefined; n = todo.pop()) if (!seen.has(n)) { seen.add(n); todo.push(...links.get(n.hash)!) }
      return seen
    }
    const live = t.ids.map(() => new Map<string, Node[]>())
    for (let step = 0; step < (kind === 'bucket' ? 40 : 90); step++) {
      const l = rnd(2), logId = t.ids[l]!
      if (rnd(5) < 3 || live[l]!.size === 0) {
        const roots = [...new Set([nodes[rnd(24)]!, nodes[rnd(24)]!])]
        // Leaves first or everything at once; now and then with what the log has already
        const whole = [...closure(roots)], batches = rnd(2) ? [whole] : [whole.filter(n => links.get(n.hash)!.length === 0), whole.filter(n => links.get(n.hash)!.length > 0)]
        for (const [i, batch] of batches.entries()) if (batch.length > 0 || i > 0) await t.host.putContent(t.put(batch, i === batches.length - 1 ? roots : [], logId))
        live[l]!.set(await t.write(roots, logId), roots)
      } else {
        const [id] = [...live[l]!][rnd(live[l]!.size)]!
        live[l]!.delete(id)
        await t.withdraw([id], logId)
      }
      const held = live.map(entries => closure([...entries.values()].flat()))
      for (const [i, id] of t.ids.entries()) expect(await t.served(nodes, id)).toEqual(nodes.map(n => held[i]!.has(n)))
      expect(await t.stored(nodes)).toEqual(nodes.map(n => held.some(h => h.has(n))))
    }
  }, 60_000)

  it('entries of several domains are stored together or not at all', async () => {
    const store = STORES[kind]!()
    const t = await setup(store)
    const group = 'a'.repeat(64), key = generateEpochKey(), clock = t.clock
    const { logId } = await createLog(t.host, { creator: t.owner, settings: { note: { readers: { group } } } })
    const epochs = async (host: LogServiceHost) => (await host.standing(logId, signHostRequest({ to: host.address, action: 'standing', logId, body: {}, issuedAtMs: clock.ms, signer: t.owner }))).epochs
    const starts = (epochKey: Uint8Array, author = t.owner): AuthoredEntry => {
      clock.ms++
      return createAuthorityEntry({ logId, author, authorTimeMs: clock.ms, assertions: [{ relation: 'group_epoch', ...groupEpoch(group, epochKey) }] })
    }
    const box = (epochKey: Uint8Array) => sealGroupLockbox({ logId, group, epochKey, recipientHex: t.owner.id, recipientWrapPublicKey: t.owner.wrapPublicKey })
    const inner = async (epochKey: Uint8Array): Promise<JointEntry> => {
      clock.ms++
      const fact = written(t.owner, { logId, domain: 'note', at: clock.ms, commands: [{ topic: 'note', command: 'add', input: { n: 1 } }] })
      return { domain: 'note', ...await sealed(fact, t.owner, { group, key: epochKey }) }
    }
    const file = node(), start = starts(key)
    const entries: JointEntry[] = [
      { domain: AUTHORITY_DOMAIN, ...start, lockboxes: [await box(key)] },
      await inner(key),
      { domain: '/', ...t.naming([file], logId) },
    ]
    const stranger = createLogIdentity()
    const bad: JointEntry = { domain: '/', ...t.naming([], logId, stranger) }
    const rows = async () => { const out: string[] = []; for await (const e of store.iteratePrefix!('')) if (!/^(nonce|__)/u.test(e.key)) out.push(e.key); return out }
    const before = await rows()
    // One bad entry among good ones: it is named, and nothing of the others is there
    for (const at of [0, 1, 2, 3]) {
      const content = t.put([file], [file], logId)
      expect(await t.host.submitTogether(logId, { entries: entries.toSpliced(at, 0, bad), content })).toMatchObject({ ok: false, index: at, refusal: { code: 'UNAUTHORIZED' } })
      expect(await rows()).toEqual(before)
      expect(await epochs(t.host)).toEqual({})
    }
    // Sealed ahead of its key: refused, since each is judged after the ones before it
    expect(await t.host.submitTogether(logId, { entries: [entries[1]!, entries[0]!] })).toMatchObject({ ok: false, index: 0 })
    const done = await t.host.submitTogether(logId, { entries, content: t.put([file], [file], logId) })
    expect(done).toMatchObject({ ok: true, entries: [{ id: start.said.id }, { id: expect.any(String) }, { id: expect.any(String) }] })
    // Asked again (its answer was lost), it answers the same and stores nothing twice
    const after = await rows()
    expect(await t.host.submitTogether(logId, { entries })).toEqual(done)
    expect(await rows()).toEqual(after)
    for (const domain of ['/', 'note']) expect((await t.open().entriesNamed(logId, domain, [], domain === '/' ? undefined : {
      reader: signHostRequest({ to: t.host.address, action: 'read', logId, signer: t.owner, issuedAtMs: clock.ms, body: null }) }))).toBeDefined()
    expect(await epochs(t.open())).toEqual({ [group]: epochKeyCommitment(key) })
  })
})

describe('two processes on one bucket', () => {
  it.each(['withdrawal', 'upload'] as const)('the same content is withdrawn and sent again at once: what is named is there (the %s loses the race)', async loses => {
    const memory = createMemoryBucket()
    clearObjectStoreCaches()
    const t = await setup(new ObjectLog(memory.bucket, 'p').store)
    const logId = t.ids[0]!, leaf = node(), root = node([leaf]), nodes = [leaf, root]
    await t.host.putContent(t.put(nodes, [root]))
    const old = await t.write([root]), publicFact = t.naming([root])
    t.clock.ms++
    const withdrawal = createAuthorityEntry({ logId, author: t.owner, authorTimeMs: t.clock.ms, assertions: [{ relation: 'withdraw', domain: '/', factIds: [old] }] })
    const calls = {
      withdrawal: (host: LogServiceHost): Promise<unknown> => handIn(host, logId, { domain: 'authority', ...withdrawal }),
      upload: (host: LogServiceHost): Promise<unknown> => host.submitTogether(logId, { entries: [{ domain: '/', ...publicFact }], content: t.put(nodes, [root]) }),
    }
    let tries = 0
    const request = (bucket: ObjectStorageBucket, call: keyof typeof calls) => new ObjectLog(bucket, 'p').transact(snapshot => {
      if (call === loses) tries++
      return calls[call](openLogServiceHost({ identity: t.identity, store: snapshot.store, now: () => t.clock.ms, autoVote: false }))
    })
    // The other's whole request comes between what the loser read and its commit
    const slow = memory.process(), put = slow.put.bind(slow)
    let met = false
    slow.put = async (key, value, options) => {
      if (options?.onlyIf !== undefined && !met) {
        met = true
        expect(await request(memory.process(), loses === 'upload' ? 'withdrawal' : 'upload')).toMatchObject({ ok: true })
      }
      return put(key, value, options)
    }
    expect(await request(slow, loses)).toMatchObject({ ok: true })
    expect([met, tries]).toEqual([true, 2])
    const fresh = openLogServiceHost({ identity: t.identity, store: new ObjectLog(memory.process(), 'p').store, now: () => t.clock.ms, autoVote: false })
    const { nodes: got, absent } = await fresh.getContent(logId, publicNames(nodes.map(n => n.hash)))
    expect(absent).toEqual([])
    expect(got.map(n => n.hash).sort()).toEqual(nodes.map(n => n.hash).sort())
    expect((await fresh.pullAfter(logId, '/', '')).entries.map(e => said(e.entry) !== undefined)).toEqual([false, true])
  })
})

it('a withdrawal takes no content of entries whose bodies the history let go', async () => {
  const t = await setup(new MemoryBytesStore())
  const logId = t.ids[0]!
  const authority = async (assertion: AuthorityAssertion) => {
    t.clock.ms++
    expect(await handIn(t.host, logId, { domain: 'authority', ...createAuthorityEntry({ logId, author: t.owner, authorTimeMs: t.clock.ms, assertions: [assertion] }) })).toMatchObject({ ok: true })
  }
  const publish = async (content: readonly Node[]) => {
    t.clock.ms++
    const bundle = node(), parts = content.map(one => part([one])), top = part([], parts)
    await t.host.putContent(t.put([bundle, ...parts, top], [bundle, top]))
    await offer(t, logId, bundle.hash, top.hash, { refs: [bundle.hash], roots: [bundle.hash] })
  }
  await authority({ relation: 'history_retention', at: '/', retention: { keep: 'auto', minEntries: MIN_ENTRIES, minAgeMs: DAY_MS } })
  const [mine, theirs] = [node(), node()] as const
  await t.host.putContent(t.put([mine, theirs], [mine, theirs]))
  const entry = await t.write([mine])
  await t.write([theirs])
  for (let i = 0; i < MIN_ENTRIES; i++) await t.write([])
  t.clock.ms += 2 * DAY_MS
  await publish([mine, theirs])
  await publish([mine, theirs])
  await publish([mine, theirs])
  const held = (await t.host.pullAfter(logId, '/', '', { limit: 2 })).entries
  expect(held.map(e => said(e.entry))).toEqual([undefined, undefined])
  expect(await t.served([mine, theirs])).toEqual([true, true])
  await t.withdraw([entry])
  expect(await t.served([mine, theirs])).toEqual([false, true])
  await publish([theirs])
  expect(await t.served([mine, theirs])).toEqual([false, true])
  expect(await t.stored([mine, theirs])).toEqual([false, true])
}, 120_000)

describe('a joint write on a store that fails', () => {
  it('leaves nothing if the store refuses it, everything if it fails after storing it', async () => {
    const store = new MemoryBytesStore()
    const t = await setup(store)
    const logId = t.ids[0]!, file = node()
    const entries: JointEntry[] = [{ domain: '/', ...t.naming([file]) }, { domain: '/', ...t.naming([]) }]
    const commit = store.conditionalBatch.bind(store)
    const before = await store.keys('log/')
    let mode: 'before' | 'after' | 'ok' = 'before'
    store.conditionalBatch = async (condition, changes) => {
      if (mode === 'before') throw new Error('STORE_DOWN')
      const out = await commit(condition, changes)
      if (mode === 'after') throw new Error('STORE_DOWN')
      return out
    }
    await expect(t.host.submitTogether(logId, { entries, content: t.put([file], [file]) })).rejects.toThrow('STORE_DOWN')
    mode = 'ok'
    expect(await store.keys('log/')).toEqual(before)
    expect(await t.served([file])).toEqual([false])
    mode = 'after'
    await expect(t.host.submitTogether(logId, { entries, content: t.put([file], [file]) })).rejects.toThrow('STORE_DOWN')
    mode = 'ok'
    expect(await t.host.submitTogether(logId, { entries })).toMatchObject({ ok: true })
    expect((await t.open().pullAfter(logId, '/', '')).entries.map(e => e.id)).toEqual(entries.map(e => said(e.entry).id))
    expect(await t.served([file])).toEqual([true])
  })

  it('two owners at once: both are stored, each whole', async () => {
    const t = await setup(new MemoryBytesStore())
    const logId = t.ids[0]!, second = createLogIdentity()
    t.clock.ms++
    expect(await t.host.submitTogether(logId, { entries: [{ domain: AUTHORITY_DOMAIN, ...createAuthorityEntry({ logId, author: t.owner, authorTimeMs: t.clock.ms,
      assertions: admitAs(second.publicKeyHex, 'owner') }) }] })).toMatchObject({ ok: true })
    const joint = (signer: LogPrincipalIdentity): JointEntry[] => {
      t.clock.ms++
      const publicFact = createAuthorityEntry({ logId, author: signer, authorTimeMs: t.clock.ms, assertions: admitAs(createLogIdentity().publicKeyHex, 'writer') })
      return [{ domain: AUTHORITY_DOMAIN, ...publicFact }, { domain: '/', ...t.naming([], logId, signer) }]
    }
    const both = [joint(t.owner), joint(second)]
    for (const res of await Promise.all(both.map(entries => t.host.submitTogether(logId, { entries })))) expect(res).toMatchObject({ ok: true })
    expect((await t.host.pullAfter(logId, '/', '')).entries.map(e => e.id)).toEqual(both.map(e => said(e[1]!.entry).id))
  })
})
