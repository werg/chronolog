// docs/BATCH_PROGRAMS.md: a session with a batch program. Whatever reached a device, in whatever order and in however many folds, its live and its final state are
// those of a device that folds what it holds from the start; and a part of the state that can't be read is never an outcome.
import { readFileSync } from 'node:fs'
import { bytesToHex, encodeCanonicalCbor, hexToBytes, utf8 } from '@chronolog/canonical'
import { judgeMessage } from '../../materializer/src/batch-messages.js'
import { config, fact, genesis as rows, get, give, judged, many, pay, put } from '../../materializer/src/batch-program.test-support.js'
import { QuickJsSandbox } from '@chronolog/materializer'
import {
  admitAs, batchConfig, buildLogGenesis, createLog, createLogIdentity, LogApplicationSession, LogService, LogSession, notaryPolicy, putGenesis, reconcilePeerSessions, stateRootOf, type DomainLogGenesis, type LogPrincipalIdentity, type LogSessionSnapshot, type StateRef,
} from '@chronolog/peer-session'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { check } from '../../state-tree/src/index.js'
import { afterAll, describe, expect, it } from 'vitest'

const DOMAIN = 'bank', AUTHORITY = 'authority', SLACK = 200, TOPICS = ['t0', 't1', 't2'], READ = 'fixture/read/1'
const WASM = new Uint8Array(readFileSync(new URL('../../materializer/src/fixtures/batch-program/program.wasm', import.meta.url)))
const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox = new QuickJsSandbox()
afterAll(() => { sandbox.dispose() })
const owner = createLogIdentity(), writer = createLogIdentity()

const amountOf = (bytes: Uint8Array): number => bytes.length === 0 ? 0 : Number(new DataView(bytes.buffer, bytes.byteOffset, 8).getBigUint64(0, true))
const amount = (n: number): Uint8Array => { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, BigInt(n), true); return out }
const PEOPLE = Array.from({ length: 12 }, (_, i) => `p${i}`)

/** Everybody has 1,000. */
const bindingOf = async (people: readonly string[]) => ({
  interpreter: 'batch', config: batchConfig(config({ split: BigInt(TOPICS.length) })), initialState: await putGenesis(cas, rows(people.map(p => [utf8(p), amount(1_000)] as const))),
})

/** A device's store that counts the parts of states it is asked for, and doesn't give the one that `lose` says: once, or until `found`. */
class Shelf extends MemoryBytesStore {
  asked = 0
  lose = -1
  found = true
  #lost = ''
  override async get(key: string): Promise<Uint8Array | null> {
    if (key.startsWith('state-parts/') && this.asked++ === this.lose) { this.#lost = key; return null }
    if (key === this.#lost && !this.found) return null
    return super.get(key)
  }
}

async function setUp(people: readonly string[] = PEOPLE, store?: MemoryBytesStore, bind = true) {
  const clock = { t: 1_000_000 }
  const { genesis, facts } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: { signers: { roles: ['owner'] }, slackMs: SLACK, intervalMs: 0 },
    domains: [{ domain: DOMAIN, isDefaultDomain: true, topics: TOPICS, factFuel: 10_000_000 }],
    initialAuthority: [...admitAs(writer.publicKeyHex, 'writer')],
  })
  const module = `cas:sha256-${await cas.put(WASM, [], 'public')}`
  const open = (identity: LogPrincipalIdentity, store?: MemoryBytesStore, log: DomainLogGenesis = genesis) =>
    new LogSession({ logId: log.logId, genesis: log, identity, domains: log.domains, modules: { cas, sandbox }, now: () => clock.t, ...(store === undefined ? {} : { store }) })
  const a = open(owner, store)
  await a.ingestPeerFacts(AUTHORITY, facts)
  clock.t += 1
  if (bind) expect(await a.bindTopic({ domain: DOMAIN, topic: TOPICS, module, ...await bindingOf(people) })).toMatchObject({ ok: true })
  const reopen = (identity: LogPrincipalIdentity, store: MemoryBytesStore) =>
    LogSession.open({ logId: genesis.logId, genesis, identity, domains: genesis.domains, modules: { cas, sandbox }, now: () => clock.t, store })
  return { clock, open, reopen, a, module, facts }
}
const send = async (s: LogSession, input: Uint8Array, authorTimeMs?: number) => {
  const bound = await s.boundOf(DOMAIN, 't0', input)
  return s.authorCommand({ domain: DOMAIN, topic: bound!.topics[0]!.name, command: 'entry', input, ...(authorTimeMs === undefined ? {} : { authorTimeMs }) })
}
const balance = async (s: LogSession, name: string): Promise<number> => amountOf(await s.query(DOMAIN, 't0', { name: READ, ask: utf8(name) }) as Uint8Array)

describe('a session with a batch program', () => {
  it('folds a payment, answers what is asked, and tells what changed', async () => {
    const { a, clock } = await setUp()
    expect(await balance(a, 'p1')).toBe(1_000)
    const before = a.captureSnapshot()
    clock.t += 10
    await send(a, pay('p1', 'p2', 30))
    expect([await balance(a, 'p1'), await balance(a, 'p2')]).toEqual([970, 1_030])
    const { factId } = await send(a, give('p1', 'p3', 5))
    expect([await balance(a, 'p1'), await balance(a, 'p3')]).toEqual([965, 1_005])
    const after = a.captureSnapshot(), ask = { name: READ, ask: utf8('p1') }
    expect(amountOf(await a.queryAtSnapshot(before, DOMAIN, 't0', ask) as Uint8Array)).toBe(1_000)
    expect(amountOf(await a.queryAtSnapshot(after, DOMAIN, 't0', ask) as Uint8Array)).toBe(965)
    expect(a.requestOf(DOMAIN, factId)).toMatch(/^[0-9a-f]{64}$/u)
    expect(await a.batchTopics(DOMAIN, 't0')).toEqual(['t0'])
    await expect(a.query(DOMAIN, 't0', { name: 'none/1', ask: utf8('p1') })).rejects.toMatchObject({ code: 'BATCH_INTERFACE_UNKNOWN', asked: 'none/1', offers: expect.arrayContaining([READ]) })
    await a.close()
  })

  it('goes on where it stopped, and reads only the parts that it needs', async () => {
    const shelf = new Shelf(), crowd = Array.from({ length: 3_000 }, (_, i) => `p${i}`), { a, clock, reopen } = await setUp(crowd, shelf)
    for (let i = 0; i < 40; i++) { clock.t += 10; await send(a, give(`p${i}`, `p${i + 1}`, 7)) }
    await a.publishAnchors()
    await a.flush()
    const was = stateRootOf(a.getEngine(DOMAIN))
    await a.close()
    const states = async (lose: number) => {
      const store = new Shelf()
      for (const key of await shelf.keys('')) await store.put(key, (await shelf.get(key))!)
      const s = await reopen(owner, store)
      expect(stateRootOf(s.getEngine(DOMAIN))).toBe(was)
      const opening = store.asked
      store.asked = 0
      store.lose = lose
      return { s, store, opening }
    }
    const at = clock.t + 10, input = pay('p100', 'p200', 9)
    clock.t = at + 1
    const whole = await states(-1)
    const first = await send(whole.s, input, at)
    const { asked } = whole.store, one = stateRootOf(whole.s.getEngine(DOMAIN))
    const second = await send(whole.s, put('n', 'x'), at + 1), two = stateRootOf(whole.s.getEngine(DOMAIN))
    // 3,000 rows lie in some hundred parts
    expect([whole.opening, asked].every(n => n > 0 && n < 12)).toBe(true)
    expect(await balance(whole.s, 'p200')).toBe(1_009)
    for (let lose = 0; lose < asked; lose++) for (const once of [true, false]) {
      const { s, store } = await states(lose)
      store.found = once
      await s.ingestPeerFacts(DOMAIN, [first.fact])
      expect(store.asked).toBeGreaterThan(lose)
      if (once) expect(stateRootOf(s.getEngine(DOMAIN)), `read ${lose}`).toBe(one)
      else {
        // The payment has no outcome, and the state is the one before it
        expect(s.interruptedFolds.get(DOMAIN), `read ${lose}`).toMatchObject({ reason: 'missing-content' })
        expect(s.provisionalCommands(DOMAIN).map(c => c.factId)).not.toContain(first.factId)
        expect(stateRootOf(s.getEngine(DOMAIN))).toBe(was)
        store.found = true
      }
      await s.ingestPeerFacts(DOMAIN, [second.fact])
      expect(s.interruptedFolds.size).toBe(0)
      expect(stateRootOf(s.getEngine(DOMAIN)), `read ${lose}`).toBe(two)
      await s.close()
    }
    await whole.s.close()
  }, 120_000)

  it('is started by others from a checkpoint, and by a service that has the module from the log', async () => {
    const identity = createLogIdentity(), clock = { offsetMs: 0 }, now = () => Date.now() + clock.offsetMs
    const host = new LogService({ identity, store: new MemoryBytesStore(), now, autoAnchor: false })
    const log = await createLog(host, {
      creator: owner, finality: notaryPolicy(identity.publicKeyHex, { slackMs: SLACK, intervalMs: 0 }), domains: [{ domain: DOMAIN, isDefaultDomain: true, topics: TOPICS }],
    })
    const setup = new LogSession({ logId: log.logId, identity: owner, host, domains: log.domains, modules: { cas, sandbox }, now })
    await setup.bootFromHost()
    expect((await setup.bindTopic({ domain: DOMAIN, topic: TOPICS, module: `cas:sha256-${await cas.put(WASM, [], 'public')}`, ...await bindingOf(Array.from({ length: 500 }, (_, i) => `p${i}`)) })).ok).toBe(true)
    await setup.close()
    const apps: LogApplicationSession[] = []
    const open = async (trust: 'admins' | 'none', who = createLogIdentity(), store = new MemoryBytesStore()) => {
      const app = await LogApplicationSession.open({ genesis: log, identity: who, host, store, syncIntervalMs: 0, now, checkpoints: { trust, publishEvery: 0 } })
      apps.push(app)
      await app.caughtUp()
      return app
    }
    try {
      const publisher = await open('admins', owner)
      const settle = async () => { await publisher.sync(); await host.anchor(); clock.offsetMs += SLACK + 1; await host.anchor(); await publisher.sync(); await publisher.sync() }
      const say = async (input: Uint8Array) => publisher.write((await publisher.session.boundOf(DOMAIN, 't0', input))!.topics[0]!.name, 'entry', input)
      for (let i = 1; i <= 12; i++) await say(i % 2 === 0 ? pay('p0', `p${i}`, i) : give('p0', `p${i}`, i))
      await settle()
      const final = await publisher.session.queryFinal(DOMAIN, 't0', { name: READ, ask: utf8('p0') })
      expect(final.kind === 'final' && amountOf(final.value as Uint8Array)).toBe(1_000 - 78)
      await publisher.publishCheckpoint(DOMAIN)
      await say(pay('p0', 'p1', 100))
      await settle()
      const root = stateRootOf(publisher.session.getEngine(DOMAIN)), store = new MemoryBytesStore(), reader = createLogIdentity()
      const cold = await open('admins', reader, store), replayed = await open('none')
      expect([cold, replayed].map(a => a.session.checkpointBaseOf(DOMAIN) !== undefined)).toEqual([true, false])
      const same = async (app: LogApplicationSession) => {
        expect(stateRootOf(app.session.getEngine(DOMAIN))).toBe(root)
        expect([await balance(app.session, 'p0'), await balance(app.session, 'p1')]).toEqual([822, 1_101])
      }
      for (const app of [cold, replayed]) await same(app)
      await cold.close()
      await same(await open('admins', reader, store))
    } finally { for (const app of apps) await app.close().catch(() => undefined) }
  }, 120_000)

  it('proves what a final state has and has not, and tells what changed between two that were written down', async () => {
    const shelf = new MemoryBytesStore(), { a, clock, reopen } = await setUp(Array.from({ length: 800 }, (_, i) => `p${i}`), shelf)
    await expect(a.finalState(DOMAIN)).rejects.toThrow('SESSION_NOT_FINAL')
    const settle = async () => { clock.t += SLACK + 1; await a.publishAnchors() }
    clock.t += 10
    await send(a, pay('p1', 'p2', 30))
    await settle()
    const one = await a.finalState(DOMAIN), rowsOf = async (s: LogSession, from: StateRef | null, to: StateRef) => {
      const rows: [string, string, number][] = []
      await s.changes(DOMAIN, 't0', 'fixture/rows/1', from, to, (topic, part) => { for (const { key, value } of part.rows) if (value?.length === 8) rows.push([topic, new TextDecoder().decode(key), amountOf(value)]) })
      return rows
    }
    expect(one.binding.interpreter).toBe('batch')
    const none = await a.prove(DOMAIN, ['t9', 'x'], 'final')
    expect(check(one.topicsRoot, ['t9', 'x'], none.witness)).toEqual({ found: false })
    expect([none.root, none.cut]).toEqual([one.topicsRoot, one.cut])
    // The program of the tests has trees of another kind (domain-tree-topics.test.ts has a witness for a row), and nothing is thrown away for that
    await expect(a.prove(DOMAIN, ['t0', 'x'], one.state)).rejects.toThrow('BATCH_PROOF_FORMAT')
    await send(a, give('p1', 'p3', 5))
    await settle()
    const two = await a.finalState(DOMAIN)
    expect(two.topicsRoot).not.toEqual(one.topicsRoot)
    const changed = await rowsOf(a, one.state, two.state)
    expect(changed.filter(([, key]) => /^p\d+$/u.test(key)).map(([, key, n]) => [key, n]).sort()).toEqual([['p1', 965], ['p3', 1_005]])
    await a.flush()
    await a.close()
    const again = await reopen(owner, shelf)
    expect(await rowsOf(again, one.state, two.state)).toEqual(changed)
    expect((await rowsOf(again, null, two.state)).filter(([, key]) => /^p\d+$/u.test(key))).toHaveLength(800)
    expect((await again.finalState(DOMAIN)).topicsRoot).toEqual(two.topicsRoot)
    await expect(again.prove(DOMAIN, ['t0'], { ...one.state, hash: '00'.repeat(32), root: '11'.repeat(32) })).rejects.toThrow('MISSING')
    await again.close()
  })

  it('asks another module for a fact that declares it, and is held up by none that nobody has', async () => {
    const { a, module } = await setUp(), hash = module.slice('cas:sha256-'.length), nobody = 'c3'.repeat(32), none = await cas.put(utf8('no program'), [], 'public')
    const home = (await a.boundOf(DOMAIN, 't0', get(utf8('p1'))))!.topics[0]!.name, place = { log: hexToBytes(a.logId), domain: DOMAIN, creator: owner.publicKey }
    const ask = (of: string, content: readonly string[]) => a.authorCommand({
      domain: DOMAIN, topic: home, command: 'entry', content,
      input: judged(hexToBytes(of), judgeMessage(of, { config: config(), place }, { topics: [], fact: fact(1, utf8('x')), evidence: encodeCanonicalCbor([]) }), 'p1'),
    })
    await ask(nobody, [])
    await ask(hash, [])
    await ask(none, [none])
    await ask(hash, [hash])
    expect(a.interruptedFolds.size).toBe(0)
    expect(a.provisionalCommands(DOMAIN).map(c => c.parts[0]!.reason ?? 'accepted').sort()).toEqual(['accepted', 'no_verdict', 'no_verdict', 'no_verdict'])
    await a.close()
  })

  it.each([
    ['its module is none', async () => ({ module: `cas:sha256-${await cas.put(utf8('export default {}'), [], 'public')}` })],
    ['it takes no such config', async () => ({ config: { program: 'zz', limits: {} } })],
    ['its own bytes are none it knows', async () => ({ config: batchConfig(new Uint8Array([1])) })],
  ])('refuses each command where %s, and the log goes on', async (_, wrong) => {
    const { clock, open, module, facts } = await setUp(PEOPLE, undefined, false), s = open(owner)
    await s.ingestPeerFacts(AUTHORITY, facts)
    clock.t += 1
    expect((await s.bindTopic({ domain: DOMAIN, topic: TOPICS, module, ...await bindingOf(PEOPLE), ...await wrong() })).ok).toBe(true)
    expect(await s.boundOf(DOMAIN, 't0', pay('p1', 'p2', 1))).toBeNull()
    const { factId } = await s.authorCommand({ domain: DOMAIN, topic: 't0', command: 'entry', input: pay('p1', 'p2', 1) }).catch((e: unknown) => ({ factId: String(e) }))
    expect(s.interruptedFolds.size).toBe(0)
    expect(s.provisionalCommands(DOMAIN).map(c => [c.factId, c.parts.map(p => p.reason)])).toEqual([[factId, ['program:work_limit']]])
    await s.close()
  })

  it('has the state of one that folds from the start, whatever came late, in however many folds', async () => {
    const did = { late: 0, refused: 0, final: 0, changed: 0, checkpoints: 0 }
    for (let seed = 1; seed <= 6; seed++) {
      const random = generator(seed), pick = <T>(of: readonly T[]): T => of[random(of.length)]!
      const { a, clock, open } = await setUp(), w = open(writer), r = open(createLogIdentity()), all = [a, w, r]
      const gossip = async (...sessions: LogSession[]) => {
        for (let i = 0; i < sessions.length; i++) for (let j = i + 1; j < sessions.length; j++) await reconcilePeerSessions(sessions[i]!, sessions[j]!)
      }
      await gossip(...all)
      // What somebody keeps who follows each device's tables
      const kept = all.map(() => ({ rows: new Map<string, string>(), at: null as LogSessionSnapshot | null }))
      for (let step = 0; step < 40; step++) {
        clock.t += 5 + random(40)
        const [from, to] = [pick(PEOPLE), pick(PEOPLE)], kind = random(10), late = random(3) === 0
        const input = kind < 4 ? give(from, to, 1 + random(400)) : kind < 7 ? pay(from, to, 1 + random(400)) : kind === 7 ? many(from, 1 + random(20)) : kind === 8 ? put(from, to) : get(utf8(from))
        const at = Math.max(clock.t - random(SLACK * 0.8), 1_000_010)
        if (await send(pick([a, w]), input, late ? at : undefined).then(() => true, () => false)) { if (late) did.late++ } else did.refused++
        const near = all.filter(() => random(10) < 7)
        await gossip(...near)
        if (random(2) === 0) { await a.publishAnchors(); await gossip(...near) }
        const follower = random(3)
        await follow(all[follower]!, kept[follower]!)
        if (step % 8 !== 7) continue
        for (const [i, s] of all.entries()) {
          const cold = open(createLogIdentity())
          await cold.ingestPeerFacts(AUTHORITY, s.heldFacts(AUTHORITY)!)
          await cold.ingestAnchors(s.anchorStatements(AUTHORITY))
          await cold.ingestPeerFacts(DOMAIN, s.heldFacts(DOMAIN)!)
          await cold.ingestAnchors(s.anchorStatements(DOMAIN))
          const now = await seen(s)
          expect(now, `seed ${seed}, step ${step}, device ${i}`).toEqual(await seen(cold))
          did.final += now.final.length
          if (now.checkpoint !== null) did.checkpoints++
          await follow(s, kept[i]!)
          const afresh = { rows: new Map<string, string>(), at: null }
          await follow(cold, afresh)
          expect(sorted(kept[i]!.rows)).toEqual(sorted(afresh.rows))
          did.changed += afresh.rows.size
          await cold.close()
        }
      }
      for (const s of all) await s.close()
    }
    expect(did.late).toBeGreaterThan(20)
    expect(did.final).toBeGreaterThan(300)
    expect(did.checkpoints).toBeGreaterThan(20)
    expect(did.changed).toBeGreaterThan(500)
  }, 600_000)
})

const generator = (seed: number) => (below: number): number => {
  seed = (Math.imul(seed, 1_664_525) + 1_013_904_223) >>> 0
  return Math.floor(seed / 2 ** 32 * below)
}
const sorted = (rows: ReadonlyMap<string, string>) => [...rows].sort(([a], [b]) => a < b ? -1 : 1)
async function follow(s: LogSession, kept: { readonly rows: Map<string, string>; at: LogSessionSnapshot | null }): Promise<void> {
  const to = s.captureSnapshot()
  await s.changes(DOMAIN, 't0', 'fixture/rows/1', kept.at, to, (topic, part) => {
    for (const table of part.emptied) for (const name of [...kept.rows.keys()]) if (name.startsWith(`${topic} ${table} `)) kept.rows.delete(name)
    for (const { table, key, value } of part.rows) {
      const name = `${topic} ${table} ${bytesToHex(key)}`
      if (value === undefined) kept.rows.delete(name)
      else kept.rows.set(name, bytesToHex(value))
    }
  })
  kept.at = to
}
/** All that has to be the same on two devices that hold the same. */
async function seen(s: LogSession) {
  const final = s.finalCommands(DOMAIN, { limit: 1_000 }).map(c => [c.factId, c.parts]), checkpoint = final.length === 0 ? null : await s.exportCheckpoint(DOMAIN)
  return {
    live: stateRootOf(s.getEngine(DOMAIN)), final,
    outcomes: s.provisionalCommands(DOMAIN).map(c => [c.factId, c.parts]),
    balances: await Promise.all(PEOPLE.map(p => balance(s, p))),
    checkpoint: checkpoint === null ? null : [checkpoint.header.throughMs, checkpoint.stateRoot],
  }
}
