import { admitAs, AUTHORITY_DOMAIN, createAuthorityFact } from './datalog-authority.js'
import { describe, expect, it } from 'vitest'
import { DatabaseSync } from 'node:sqlite'
import { computeFactId, signFact, type SignedFact } from '@chronolog/kernel'
import { computeCasHash, encodeCasNode, MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { createLog, createLogIdentity, encryptFactForGroup, generateEpochKey, groupEpoch, sealGroupLockbox, type LogPrincipalIdentity } from './log-session.js'
import { createSqlLogStorage, LOG_STORAGE_SCHEMA_SQL, openLogServiceHost, publishCheckpointClaim, signHostRequest, type LogServiceHost } from './log-service.js'
import { clearObjectStoreCaches, ObjectLog } from './object-bytes-store.js'
import { createMemoryBucket } from './memory-bucket.fixture.js'
import type { JointEntry } from './log-session-types.js'

const DAY = 86_400_000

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

/** Two logs of one owner in one store, on a clock of the test's. */
async function setup(store: BytesStore, logs = 1) {
  const clock = { ms: Date.UTC(2026, 0, 1) }
  const owner = createLogIdentity(), identity = createLogIdentity()
  const open = (): LogServiceHost => openLogServiceHost({ identity, store, now: () => clock.ms, autoAnchor: false })
  const host = open()
  const ids: string[] = []
  for (let i = 0; i < logs; i++) ids.push((await createLog(host, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['book'] }] })).logId)
  const put = (nodes: readonly Node[], roots: readonly Node[], logId = ids[0]!, signer: LogPrincipalIdentity = owner) =>
    signHostRequest({ action: 'put_content', logId, signer, issuedAtMs: clock.ms, body: { nodes, roots: roots.map(r => r.hash) } })
  const naming = (roots: readonly Node[], logId = ids[0]!, signer: LogPrincipalIdentity = owner): SignedFact => {
    clock.ms++
    return signFact({ v: 1, author: signer.publicKey, authorTime: clock.ms, target: { kind: 'log', logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'book', command: 'add', input: { n: serial++ } }], content: roots.map(r => r.hash).sort() }, signer.signingSeed)
  }
  const write = async (roots: readonly Node[], logId = ids[0]!) => {
    const publicFact = naming(roots, logId)
    expect(await host.submitEntry(logId, { domain: 'app', publicFact })).toMatchObject({ ok: true })
    return computeFactId(publicFact)
  }
  const withdraw = async (factIds: readonly string[], logId = ids[0]!) => {
    clock.ms++
    expect(await host.submitAuthorityFact(logId, createAuthorityFact({ logId, author: owner, authorTimeMs: clock.ms, assertions: [{ relation: 'withdraw', factIds: [...factIds] }] }))).toMatchObject({ ok: true })
  }
  /** Which of `nodes` the service gives out: this one and one opened again say the same. */
  const served = async (nodes: readonly Node[], logId = ids[0]!) => {
    const hashes = nodes.map(n => n.hash)
    const { absent } = await host.getContent(logId, hashes)
    expect((await open().getContent(logId, hashes)).absent).toEqual(absent)
    return nodes.map(n => !absent.includes(n.hash))
  }
  const stored = (nodes: readonly Node[]) => Promise.all(nodes.map(async n => (await store.get(`cas/pub/${n.hash}`)) !== null))
  return { clock, owner, host, open, ids, put, naming, write, withdraw, served, stored }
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
    expect(await t.host.holdsContent(t.ids[0]!, all.map(n => n.hash))).toEqual({ held: [shared.hash, other.hash] })
    // It can be sent and named again; until then an entry naming it is refused
    expect(await t.host.submitEntry(t.ids[0]!, { domain: 'app', publicFact: t.naming([root]) })).toMatchObject({ ok: false, code: 'CONTENT_UNAVAILABLE' })
    await t.host.putContent(t.put([own, middle, root], [root]))
    const again = await t.write([root])
    expect(await t.served(all)).toEqual([true, true, true, true, true])
    await t.withdraw([again, third])
    expect(await t.stored(all)).toEqual([false, false, false, false, false])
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
    const drop = (logId: string) => t.host.deleteLog(signHostRequest({ action: 'delete_log', logId, signer: t.owner, issuedAtMs: t.clock.ms, body: {} }))
    expect(await drop(a)).toEqual({ deletedLogId: a, deletedNodes: 0, sharedNodes: 0 })
    expect(await t.served(nodes, b)).toEqual([true, true])
    expect(await drop(b)).toEqual({ deletedLogId: b, deletedNodes: 2, sharedNodes: 0 })
    expect(await t.stored(nodes)).toEqual([false, false])
  })

  it('a checkpoint\'s bundle goes once an entry behind its cut is withdrawn and a newer one is there', async () => {
    const t = await setup(STORES[kind]!())
    const logId = t.ids[0]!
    const publish = async (bundle: Node) => {
      t.clock.ms++
      await t.host.putContent(t.put([bundle], [bundle]))
      await publishCheckpointClaim(t.host, logId, { domain: 'app', throughMs: t.clock.ms, stateRoot: bundle.hash, signer: t.owner, bundle: { refs: [bundle.hash], roots: [bundle.hash] } })
    }
    const [before, older, current, next, last] = [node(), node(), node(), node(), node()] as const
    await publish(before)
    const entry = await t.write([])
    await publish(older)
    await publish(current)
    await t.withdraw([entry])
    // The oldest never saw the entry; new readers still start from the current one
    expect(await t.served([before, older, current])).toEqual([true, false, true])
    await publish(next)
    await publish(last)
    expect(await t.served([before, older, current, next, last])).toEqual([true, false, false, true, true])
    expect(await t.stored([before, older, current, next, last])).toEqual([true, false, false, true, true])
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
    const { logId } = await createLog(t.host, { creator: t.owner, domains: [
      { domain: 'app', isDefaultDomain: true, topics: ['book'] }, { domain: 'inner', privacy: { content: { group } }, topics: ['note'] }] })
    const starts = (epochKey: Uint8Array, author = t.owner): SignedFact => {
      clock.ms++
      return createAuthorityFact({ logId, author, authorTimeMs: clock.ms, assertions: [{ relation: 'group_epoch', ...groupEpoch(group, epochKey) }] })
    }
    const box = (epochKey: Uint8Array) => sealGroupLockbox({ logId, group, epoch: 1, epochKey, recipientPublicKeyHex: t.owner.publicKeyHex, recipientWrapPublicKey: t.owner.wrapPublicKey })
    const sealed = async (epochKey: Uint8Array): Promise<JointEntry> => {
      clock.ms++
      const fact = signFact({ v: 1, author: t.owner.publicKey, authorTime: clock.ms, target: { kind: 'log', logId }, label: group, epoch: 1,
        parts: [{ kind: 'command', topic: 'note', command: 'add', input: { n: 1 } }] }, t.owner.signingSeed)
      return { domain: 'inner', encryptedEnvelope: await encryptFactForGroup({ fact, authorSigningSeed: t.owner.signingSeed, groupKey: epochKey, epoch: 1 }) }
    }
    const file = node(), start = starts(key)
    const entries: JointEntry[] = [
      { domain: AUTHORITY_DOMAIN, publicFact: start, lockboxes: [await box(key)] },
      await sealed(key),
      { domain: 'app', publicFact: t.naming([file], logId) },
    ]
    const stranger = createLogIdentity()
    const bad: JointEntry = { domain: 'app', publicFact: t.naming([], logId, stranger) }
    const rows = async () => { const out: string[] = []; for await (const e of store.iteratePrefix!('')) if (!/^(nonce|__)/u.test(e.key)) out.push(e.key); return out }
    const before = await rows()
    // One bad entry among good ones: it is named, and nothing of the others is there
    for (const at of [0, 1, 2, 3]) {
      const content = t.put([file], [file], logId)
      expect(await t.host.submitTogether(logId, { entries: entries.toSpliced(at, 0, bad), content })).toMatchObject({ ok: false, index: at, refusal: { code: 'UNAUTHORIZED' } })
      expect(await rows()).toEqual(before)
      expect((await t.host.getGroupEpochInfo(logId, group)).currentEpoch).toBe(0)
    }
    // Sealed ahead of its key: refused, since each is judged after the ones before it
    expect(await t.host.submitTogether(logId, { entries: [entries[1]!, entries[0]!] })).toMatchObject({ ok: false, index: 0 })
    const done = await t.host.submitTogether(logId, { entries, content: t.put([file], [file], logId) })
    expect(done).toMatchObject({ ok: true, entries: [{ domain: AUTHORITY_DOMAIN }, { domain: 'inner' }, { domain: 'app' }] })
    // Asked again (its answer was lost), it answers the same and stores nothing twice
    const after = await rows()
    expect(await t.host.submitTogether(logId, { entries })).toEqual(done)
    expect(await rows()).toEqual(after)
    for (const domain of ['app', 'inner']) expect((await t.open().getEntriesByFactIds(logId, domain, [], domain === 'app' ? undefined : {
      reader: signHostRequest({ action: 'pull', logId, signer: t.owner, issuedAtMs: clock.ms, body: { domain } }) }))).toBeDefined()
    expect(await t.open().getGroupEpochInfo(logId, group)).toMatchObject({ currentEpoch: 1 })
  })
})

describe('a joint write on a store that fails', () => {
  it('leaves nothing if the store refuses it, everything if it fails after storing it', async () => {
    const store = new MemoryBytesStore()
    const t = await setup(store)
    const logId = t.ids[0]!, file = node()
    const entries: JointEntry[] = [{ domain: 'app', publicFact: t.naming([file]) }, { domain: 'app', publicFact: t.naming([]) }]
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
    expect((await t.open().pullAfter(logId, 'app', '')).entries.map(e => e.factId)).toEqual(entries.map(e => computeFactId(e.publicFact!)))
    expect(await t.served([file])).toEqual([true])
  })

  it('two owners at once: both are stored, each whole', async () => {
    const t = await setup(new MemoryBytesStore())
    const logId = t.ids[0]!, second = createLogIdentity()
    t.clock.ms++
    expect(await t.host.submitTogether(logId, { entries: [{ domain: AUTHORITY_DOMAIN, publicFact: createAuthorityFact({ logId, author: t.owner, authorTimeMs: t.clock.ms,
      assertions: admitAs(second.publicKeyHex, 'owner') }) }] })).toMatchObject({ ok: true })
    const joint = (signer: LogPrincipalIdentity): JointEntry[] => {
      t.clock.ms++
      const publicFact = createAuthorityFact({ logId, author: signer, authorTimeMs: t.clock.ms, assertions: admitAs(createLogIdentity().publicKeyHex, 'writer') })
      return [{ domain: AUTHORITY_DOMAIN, publicFact }, { domain: 'app', publicFact: t.naming([], logId, signer) }]
    }
    const both = [joint(t.owner), joint(second)]
    for (const res of await Promise.all(both.map(entries => t.host.submitTogether(logId, { entries })))) expect(res).toMatchObject({ ok: true })
    expect((await t.host.pullAfter(logId, 'app', '')).entries.map(e => e.factId)).toEqual(both.map(e => computeFactId(e[1]!.publicFact!)))
  })
})
