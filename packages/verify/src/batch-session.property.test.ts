// docs/BATCH_PROGRAMS.md: a session with a batch program. Whatever reached a device, in whatever order and in however many folds, its live and its final state are
// those of a device that folds what it holds from the start; and a part of the state that can't be read is never an outcome.
import { readFileSync } from 'node:fs'
import { amount as whereAmount, bytesToHex, encodeCanonicalCbor, hexToBytes, KEY_SCHEME, type Path, utf8 } from '@chronolog/canonical'
import { signMLDSA65Sync } from '@chronolog/crypto'
import { judgeMessage } from '../../materializer/src/batch-messages.js'
import { bad, config, del, fact, genesis as rows, get, give, judged, many, pay, put, set, signed } from '../../materializer/src/batch-program.test-support.js'
import { batchConfig, buildLogGenesis, createAuthorityEntry, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogApplicationSession, LogService, LogSession, notaryPolicy, putGenesis, reconcilePeerSessions, sequencerPolicy, stateRootOf, type BatchChanges, type DomainLogGenesis, type LogPrincipalIdentity, type LogSessionSnapshot, type StateRef } from '@chronolog/peer-session'
import { decodeAnyEntry } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag, readBlobDag } from '@chronolog/records'
import { check } from '../../state-tree/src/index.js'
import { afterAll, describe, expect, it, vi, onTestFinished } from 'vitest'
import { give as giveTo, handIn, held, sealed as sealedBy, written } from '../../peer-session/src/entries.fixture.js'
import { BatchModules } from '../../peer-session/src/batch-binding.js'
import { topicPathInTree } from '../../peer-session/src/domain-tree.js'
import { MAX_WAITING, outerEntry } from '../../peer-session/src/entry-log.js'
import type { AuthoredEntry } from '../../peer-session/src/authority-fold.js'
import { ruleStatement } from '../../peer-session/src/log-session-rules.js'
import { epochKeyCommitment } from '@chronolog/crypto'
import { createInProcessSandbox } from '@chronolog/materializer'
import { admitAs } from '../../peer-session/src/authority-page.fixture.js'

const DOMAIN = '/', AUTHORITY = 'authority', SLACK = 200, TOPICS = ['t0', 't1', 't2'], READ = 'fixture/read/1'
const WASM = new Uint8Array(readFileSync(new URL('../../materializer/src/fixtures/batch-program/program.wasm', import.meta.url)))
const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox = createInProcessSandbox()
afterAll(() => { sandbox.dispose() })
const owner = createLogIdentity(), writer = createLogIdentity(), reader = createLogIdentity(), other = createLogIdentity()

const amountOf = (bytes: Uint8Array): number => bytes.length === 0 ? 0 : Number(new DataView(bytes.buffer, bytes.byteOffset, 8).getBigUint64(0, true))
const amount = (n: number): Uint8Array => { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, BigInt(n), true); return out }
const PEOPLE = Array.from({ length: 12 }, (_, i) => `p${i}`)

/** Of a private domain: the group that reads it, and its keys by epoch. */
const GROUP = 'a1'.repeat(32), KEYS = Array.from({ length: 12 }, () => generateEpochKey())
const giveKeys = (s: LogSession, epochs = 1): LogSession => { KEYS.slice(0, epochs).forEach(key => { s.setGroupKey(GROUP, key) }); return s }
const rootOf = (sealed: boolean) => ({ limits: { fuel: 10_000_000 }, ...(sealed ? { readers: { group: GROUP } } : {}) })
const groupsOf = (sealed: boolean) => sealed ? { initialGroups: [groupEpoch(GROUP, KEYS[0]!)] } : {}
/** Somebody left the group: from here on the domain is written under another key. */
async function rotate(s: LogSession, epoch: number): Promise<void> {
  const key = KEYS[epoch - 1]!
  expect(await s.submitAuthority([{ relation: 'group_epoch', ...groupEpoch(GROUP, key) }], { epochKeys: [{ group: GROUP, key }] })).toMatchObject({ ok: true })
}

/** Everybody has 1,000. */
const bindingOf = async (people: readonly string[]) => ({
  interpreter: 'batch', config: batchConfig(config({ split: BigInt(TOPICS.length) })), initialState: await putGenesis(cas, rows(people.map(p => [utf8(p), amount(1_000)] as const))),
})

/** A device's store that counts the parts of states it is asked for, and doesn't give the one that `lose` says: once, or until `found`. */
class Shelf extends MemoryBytesStore {
  asked = 0
  /** Which ones, each once. */
  readonly seen = new Set<string>()
  /** How often one had to wait for some, asked for side by side. */
  rounds = 0
  #round = false
  lose = -1
  found = true
  #lost = ''
  override async get(key: string): Promise<Uint8Array | null> {
    if (key.startsWith('state-parts/')) {
      this.seen.add(key)
      if (!this.#round) { this.#round = true; this.rounds++; queueMicrotask(() => { this.#round = false }) }
      if (this.asked++ === this.lose) { this.#lost = key; return null }
    }
    if (key === this.#lost && !this.found) return null
    return super.get(key)
  }
}

/** `orderer`: the owner's device orders the domain with this key. */
async function setUp(sealed: boolean, people: readonly string[] = PEOPLE, store?: MemoryBytesStore, bind = true, orderer?: LogPrincipalIdentity) {
  const clock = { t: 1_000_000 }
  const { genesis, entries: facts } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: { signers: { holders: ['govern'] }, quietMs: SLACK, intervalMs: 0 },
    settings: { [DOMAIN]: { ...rootOf(sealed), ...(orderer === undefined ? {} : { order: sequencerPolicy(orderer.publicKeyHex, { windowMs: 10_000, intervalMs: 0 }) }) } }, ...groupsOf(sealed),
    initialAuthority: [...admitAs(writer.publicKeyHex, 'writer'), ...[reader, other].flatMap(r => admitAs(r.publicKeyHex, 'reader'))],
  })
  const module = `cas:sha256-${await cas.put(WASM, [], 'public')}`
  const open = (identity: LogPrincipalIdentity, store?: MemoryBytesStore, log: DomainLogGenesis = genesis) =>
    giveKeys(new LogSession({ logId: log.logId, genesis: log, identity, modules: { cas, sandbox }, now: () => clock.t, ...(orderer !== undefined && identity === owner ? { orderingKey: orderer } : {}), ...(store === undefined ? {} : { store }) }))
  const a = open(owner, store)
  await giveTo(a, AUTHORITY, facts)
  clock.t += 1
  if (bind) expect(await a.bindTopic({ topic: TOPICS, module, ...await bindingOf(people) })).toMatchObject({ ok: true })
  const reopen = (identity: LogPrincipalIdentity, store: MemoryBytesStore) =>
    LogSession.open({ logId: genesis.logId, genesis, identity, modules: { cas, sandbox }, now: () => clock.t, store })
  return { clock, open, reopen, a, module, facts, genesis }
}
const send = async (s: LogSession, input: Uint8Array, authorTimeMs?: number) => {
  const bound = await s.boundOf('t0', input)
  return s.authorCommand({ topic: bound!.topics[0]!.name, command: 'entry', input, ...(authorTimeMs === undefined ? {} : { authorTimeMs }) })
}
const balance = async (s: LogSession, name: string): Promise<number> => amountOf(await s.query('t0', { name: READ, ask: utf8(name) }) as Uint8Array)

/** The next version of the tests' program: it takes over from these modules, with the state as it is or after converting it. */
async function nextVersion(converts: string | null, same: string | null = null): Promise<string> {
  const bytes = WASM.slice(), at = bytes.findIndex((_, i) => bytes[i] === 0x11 && bytes.subarray(i, i + 32).every(b => b === 0x11) && bytes.subarray(i + 32, i + 64).every(b => b === 0x22))
  const hash = (module: string | null) => module === null ? new Uint8Array(32) : hexToBytes(module.slice('cas:sha256-'.length))
  bytes.set([...hash(same), ...hash(converts)], at)
  expect(at).toBeGreaterThan(0)
  return `cas:sha256-${await cas.put(bytes, [], 'public')}`
}
const program = (module: string, own: Uint8Array = config({ split: BigInt(TOPICS.length) })) => ({ topic: TOPICS, interpreter: 'batch', module, config: batchConfig(own) })
/** Binds it although this device sees that it can't follow, or can't begin, as somebody could who doesn't look. */
async function bindAnyway(s: LogSession, nowMs: number, { topic: topics, ...rest }: ReturnType<typeof program> & { readonly initialState?: string }, host?: LogService): Promise<void> {
  const bound = s.bindings().find(b => b.topics.includes('t0')), own = { topics, exportName: 'default', imports: {}, builtins: {}, ...rest }
  const assertion = bound === undefined ? { relation: 'bind' as const, initialState: null, ...own }
    : { relation: 'rebind' as const, ...own, from: { programHash: bound.programHash, revision: bound.revision } }
  const written = createAuthorityEntry({ logId: s.logId, author: owner, authorTimeMs: nowMs, assertions: [assertion] })
  if (host === undefined) await giveTo(s, AUTHORITY, [written])
  else expect(await handIn(host, s.logId, { domain: 'authority', ...written })).toMatchObject({ ok: true })
}
/** Gives these facts to `to` as its peers do: in a private domain sealed, by their writers and under the last key. */
async function hand(entries: readonly AuthoredEntry[], to: LogSession, epoch = 1): Promise<void> {
  if (to.peerDomain(DOMAIN)!.privacy.content === 'public') { await giveTo(to, DOMAIN, entries); return }
  await giveTo(to, DOMAIN, await Promise.all(entries.map(async e => 'sealing' in decodeAnyEntry(e.entry) ? e : sealedBy(e, [owner, writer].find(w => w.id === e.said.by)!, { group: GROUP, key: KEYS[epoch - 1]! }))))
}
/** A device that has just heard of all that `s` holds. */
async function coldCopy(s: LogSession, open: (identity: LogPrincipalIdentity) => LogSession, epochs = 1): Promise<LogSession> {
  const cold = giveKeys(open(other), epochs)
  // The same copies, since votes are on those
  await reconcilePeerSessions(s, cold)
  await cold.foldsHeld()
  return cold
}

it('a key that the log has never seen enters a payment, and so does one that it removed: only the program says who may', async () => {
  const clock = { t: 1_000_000 }, now = () => clock.t, host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
  const log = await createLog(host, { creator: owner, createdAtMs: clock.t, settings: { [DOMAIN]: rootOf(false), note: { readers: 'public' } }, initialAuthority: admitAs(writer.id, 'writer') })
  const open = async (identity: LogPrincipalIdentity) => {
    const s = new LogSession({ logId: log.logId, genesis: log, identity, host, modules: { cas, sandbox }, now })
    await s.bootFromHost()
    await s.syncWithHost()
    return s
  }
  const mine = await open(owner), module = `cas:sha256-${await cas.put(WASM, [], 'public')}`
  clock.t += 1
  expect(await mine.bindTopic({ topic: TOPICS, module, ...await bindingOf(PEOPLE) })).toMatchObject({ ok: true })
  const stranger = await open(createLogIdentity()), removed = await open(writer), submitted = vi.spyOn(host, 'submitEntries')
  clock.t += 1
  expect(await mine.submitAuthority([{ relation: 'revoke_device', principalHex: writer.id }])).toMatchObject({ ok: true })
  for (const [i, s] of [stranger, removed].entries()) {
    submitted.mockClear()
    clock.t += 1
    const paid = await send(s, pay('p1', 'p2', 30)), note = await s.authorCommand({ topic: 'note', command: 'add', input: 1 })
    await s.syncWithHost()
    expect([s.refusalOf(paid.factId), s.refusalOf(note.factId)?.code]).toEqual([undefined, 'UNAUTHORIZED'])
    // At once: nobody has to ask first whose key it is. The service can't judge it, and nobody listens there who could
    const given = submitted.mock.calls.flatMap(([, { domain }], i) => (domain === DOMAIN ? [submitted.mock.results[i]!.value as ReturnType<typeof host.submitEntries>] : []))
    expect(await Promise.all(given)).toEqual([[expect.objectContaining({ code: 'VOTERS_JUDGE', voters: 0 })]])
    await reconcilePeerSessions(s, mine)
    expect([await balance(mine, 'p1'), await balance(mine, 'p2')]).toEqual([1_000 - 30 * (i + 1), 1_000 + 30 * (i + 1)])
    expect(mine.knownFact('notes', note.factId)).toBeUndefined()
  }
  // Over a link too, with no service
  const far = await open(createLogIdentity())
  clock.t += 1
  await send(stranger, pay('p1', 'p3', 5))
  await reconcilePeerSessions(stranger, far)
  await far.foldsHeld()
  expect(await balance(far, 'p3')).toBe(1_005)
  for (const s of [mine, stranger, removed, far]) await s.close()
}, 60_000)

it('a program that stands below a name comes to the same as at the root, beside it there or in a domain of its own', async () => {
  const clock = { t: 1_000_000 }, module = `cas:sha256-${await cas.put(WASM, [], 'public')}`, { config: own, ...binding } = await bindingOf(PEOPLE)
  const { genesis, entries } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: 'none', settings: { [DOMAIN]: rootOf(false), bank: { readers: 'public' } } })
  const s = new LogSession({ logId: genesis.logId, genesis, identity: owner, modules: { cas, sandbox }, now: () => clock.t })
  onTestFinished(() => s.close())
  await giveTo(s, AUTHORITY, entries)
  const places = ['', 'shop/', 'bank/']
  const bind = (prefix: string, below: string | undefined, topics = TOPICS) => s.bindTopic({ topic: topics.map(t => prefix + t), module, ...binding, config: { ...own, ...(below === undefined ? {} : { below }) } })
  clock.t += 1
  // It would name topics that it isn't bound to. What is refused leaves nothing behind for the same program with the right ones
  for (const [prefix, below] of [['', 'shop'], ['shop/', 'shop/t0'], ['shop/', '/shop'], ['shop/', 'shop/']] as const) expect(await bind(prefix, below)).toMatchObject({ ok: false, code: 'BATCH_GENESIS_REFUSED' })
  for (const prefix of places) expect(await bind(prefix, prefix === '' ? undefined : prefix.slice(0, -1))).toMatchObject({ ok: true })
  const seen = []
  for (const prefix of places) {
    const told: string[] = [], domain = s.domainOf(prefix + 't0'), stop = s.onChange(() => { told.push('changed') })
    for (const input of [pay('p1', 'p2', 30), give('p1', 'p3', 5), pay('p1', 'p2', 100_000)]) {
      const bound = (await s.boundOf(`${prefix}t0`, input))!
      expect(bound.topics.every(({ name }) => name.startsWith(prefix))).toBe(true)
      clock.t += 1
      const { factId } = await s.authorCommand({ topic: bound.topics[0]!.name, command: 'entry', input }), outcome = s.getEngine(domain).getOutcome(factId, 0)!
      told.push(...bound.topics.map(({ name }) => name.slice(prefix.length)), outcome.status, outcome.reason ?? '')
    }
    stop()
    const ask = async (name: string) => amountOf(await s.query(`${prefix}t0`, { name: READ, ask: utf8(name) }) as Uint8Array)
    seen.push({ told, people: await Promise.all(PEOPLE.map(ask)), topics: (await s.batchTopics(`${prefix}t0`)).map(t => t.slice(prefix.length)) })
    // It has no name for a topic beside it
    if (prefix !== '') await expect(s.query(`${prefix}t0`, { name: READ, ask: utf8('p1'), topics: ['t0'] })).rejects.toThrow('BATCH_QUERY_INVALID')
  }
  expect(seen[0]!.people.slice(0, 4)).toEqual([1_000, 964, 1_030, 1_005])
  for (const other of seen.slice(1)) expect(other).toEqual(seen[0])
  // It stays below that name for as long as it is bound
  expect(await s.rebindTopic({ topic: TOPICS.map(t => `shop/${t}`), module, interpreter: 'batch', config: own })).toMatchObject({ ok: false })
}, 60_000)

it('an orderer takes in what such a key pays, once it is final what program runs there', async () => {
  const { a, clock, open, module } = await setUp(false, PEOPLE, undefined, false, createLogIdentity()), stranger = open(createLogIdentity())
  onTestFinished(async () => { await a.close(); await stranger.close() })
  // The authority is final up to before the program is bound
  clock.t += SLACK + 10
  await a.publishVotes()
  clock.t += 1
  expect(await a.bindTopic({ topic: TOPICS, module, ...await bindingOf(PEOPLE) })).toMatchObject({ ok: true })
  await reconcilePeerSessions(a, stranger)
  clock.t += 1
  const paid = await send(stranger, pay('p1', 'p2', 30))
  await reconcilePeerSessions(a, stranger)
  // Nobody votes for longer than batches are held back for the authority: they go on without the payment
  for (let round = 0; round < 4; round++) {
    clock.t += SLACK + 10
    await a.publishBatches()
  }
  expect(a.factStatus(DOMAIN, paid.factId)).not.toBe('final')
  for (let round = 0; round < 4; round++) {
    clock.t += SLACK + 10
    await a.publishBatches()
    await a.publishVotes()
  }
  await reconcilePeerSessions(a, stranger)
  await stranger.foldsHeld()
  for (const s of [a, stranger]) expect([s.factStatus(DOMAIN, paid.factId), await balance(s, 'p2')]).toEqual(['final', 1_030])
}, 60_000)

it('a payment counts at the time of its batch: one dated before those of the batch before it stops nobody who folds both batches at once', async () => {
  const { a, clock, open } = await setUp(false, PEOPLE, undefined, true, createLogIdentity()), far = open(writer)
  onTestFinished(async () => { await a.close(); await far.close() })
  const settles = async () => { for (let round = 0; round < 3; round++) { clock.t += SLACK + 10; await a.publishBatches(); await a.publishVotes() } }
  await settles()
  await reconcilePeerSessions(a, far)
  // Written first, on a device that is away
  const y = await send(far, pay('p1', 'p2', 1_000), clock.t)
  clock.t += 50
  const x = await send(a, pay('p1', 'p3', 600), clock.t)
  await settles()
  await reconcilePeerSessions(a, far)
  await settles()
  const placed = a.sequenceCertificates(DOMAIN).filter(c => c.batch.ids.length > 0).map(c => c.batch.ids)
  expect(placed).toEqual([[x.factId], [y.factId]])
  const cold = await coldCopy(a, open)
  onTestFinished(() => cold.close())
  for (const s of [a, cold]) {
    expect([x, y].map(({ factId }) => s.factStatus(DOMAIN, factId))).toEqual(['final', 'final'])
    // What was ordered first has the money, whatever its date. The other one costs its payer a unit
    expect([await balance(s, 'p1'), await balance(s, 'p2'), await balance(s, 'p3')]).toEqual([399, 1_000, 1_600])
  }
}, 60_000)

describe.each([['public', false], ['private', true]])('a session with a batch program in a %s domain', (_, sealed) => {
  it('folds a payment, answers what is asked, and tells what changed', async () => {
    const { a, clock } = await setUp(sealed)
    expect(await balance(a, 'p1')).toBe(1_000)
    const before = a.captureSnapshot()
    clock.t += 10
    await send(a, pay('p1', 'p2', 30))
    expect([await balance(a, 'p1'), await balance(a, 'p2')]).toEqual([970, 1_030])
    await send(a, give('p1', 'p3', 5))
    expect([await balance(a, 'p1'), await balance(a, 'p3')]).toEqual([965, 1_005])
    const after = a.captureSnapshot(), ask = { name: READ, ask: utf8('p1') }
    expect(amountOf(await a.queryAtSnapshot(before, 't0', ask) as Uint8Array)).toBe(1_000)
    expect(amountOf(await a.queryAtSnapshot(after, 't0', ask) as Uint8Array)).toBe(965)
    expect(await a.batchTopics('t0')).toEqual(['t0'])
    // A program that breaks the interface: whoever writes hears of it at once
    await expect(a.boundOf('t0', bad('bound', 'garbage'))).rejects.toThrow('BATCH_PROGRAM_FAULT: message')
    await expect(a.query('t0', { name: 'none/1', ask: utf8('p1') })).rejects.toMatchObject({ code: 'BATCH_INTERFACE_UNKNOWN', asked: 'none/1', offers: expect.arrayContaining([READ]) })
    await a.close()
  })

  it('goes on where it stopped, and reads only the parts that it needs', async () => {
    const shelf = new Shelf(), crowd = Array.from({ length: 3_000 }, (_, i) => `p${i}`), { a, clock, reopen } = await setUp(sealed, crowd, shelf)
    for (let i = 0; i < 40; i++) { clock.t += 10; await send(a, give(`p${i}`, `p${i + 1}`, 7)) }
    await a.publishVotes()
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
      store.seen.clear()
      store.rounds = 0
      store.lose = lose
      return { s, store, opening }
    }
    const at = clock.t + 10, input = pay('p100', 'p200', 9)
    clock.t = at + 1
    const whole = await states(-1)
    const first = await send(whole.s, input, at)
    const { asked, rounds, seen: { size: parts } } = whole.store, one = stateRootOf(whole.s.getEngine(DOMAIN))
    const second = await send(whole.s, put('n', 'x'), at + 1), two = stateRootOf(whole.s.getEngine(DOMAIN))
    const told = `${whole.opening} to open, ${asked} for the payment in ${rounds} rounds, ${parts} of them different`
    expect(whole.opening, told).toBeGreaterThan(0)
    expect(whole.opening, told).toBeLessThanOrEqual(4)
    // The tops of the two topics, and below them the part with each of the four rows: two balances, the receipt and the mark
    expect(asked, told).toBeGreaterThan(0)
    expect(asked, told).toBeLessThanOrEqual(6)
    expect(parts, told).toBe(asked)
    // One trip over the network for each level, however many rows
    expect(rounds, told).toBeLessThanOrEqual(2)
    expect(await balance(whole.s, 'p200')).toBe(1_009)
    for (let lose = 0; lose < asked; lose++) for (const once of [true, false]) {
      const { s, store } = await states(lose)
      store.found = once
      await hand([held(whole.s, DOMAIN, first.factId)!], s)
      expect(store.asked).toBeGreaterThan(lose)
      if (once) expect(stateRootOf(s.getEngine(DOMAIN)), `read ${lose}`).toBe(one)
      else {
        // The payment has no outcome, and the state is the one before it
        expect(s.interruptedFolds.get(DOMAIN), `read ${lose}`).toMatchObject({ reason: 'missing-content' })
        expect(s.provisionalCommands(DOMAIN).map(c => c.factId)).not.toContain(first.factId)
        expect(stateRootOf(s.getEngine(DOMAIN))).toBe(was)
        store.found = true
      }
      await hand([held(whole.s, DOMAIN, second.factId)!], s)
      expect(s.interruptedFolds.size).toBe(0)
      expect(stateRootOf(s.getEngine(DOMAIN)), `read ${lose}`).toBe(two)
      await s.close()
    }
    await whole.s.close()
  }, 120_000)

  it('is started by others from a checkpoint, and by a service that has the module from the log', async () => {
    const identity = createLogIdentity(), clock = { offsetMs: 0 }, now = () => Date.now() + clock.offsetMs
    const shop = new MemoryBytesStore(), host = new LogService({ identity, store: shop, now, autoVote: false })
    const log = await createLog(host, {
      creator: owner, finality: notaryPolicy(identity.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }), settings: { [DOMAIN]: rootOf(sealed) }, ...groupsOf(sealed),
      initialAuthority: admitAs(writer.publicKeyHex, 'writer'),
    })
    const binding = async (bind: (s: LogSession) => Promise<unknown>) => {
      const s = giveKeys(new LogSession({ logId: log.logId, identity: owner, host, genesis: log, modules: { cas, sandbox }, now }))
      await s.bootFromHost()
      await bind(s)
      await s.close()
    }
    const module = `cas:sha256-${await cas.put(WASM, [], 'public')}`
    await binding(async s => { expect(await s.bindTopic({ topic: TOPICS, module, ...await bindingOf(Array.from({ length: 500 }, (_, i) => `p${i}`)) })).toMatchObject({ ok: true }) })
    const apps: LogApplicationSession[] = []
    const open = async (trust: 'admins' | 'none', who = sealed ? writer : createLogIdentity(), store = new MemoryBytesStore()) => {
      // What lies in a checkpoint of a private domain, only its readers can open
      if (sealed) {
        const s = await LogSession.open({ logId: log.logId, genesis: log, identity: who, modules: { cas, sandbox }, now, store })
        giveKeys(s)
        await s.flush()
        await s.close()
      }
      const app = await LogApplicationSession.open({ genesis: log, identity: who, host, store, syncIntervalMs: 0, now, checkpoints: { trust, publishEvery: 0 } })
      apps.push(app)
      await app.caughtUp()
      return app
    }
    try {
      const publisher = await open('admins', owner)
      // Nothing is written yet, and what is final is what the program begins with
      expect(await publisher.session.queryFinal('t0', { name: READ, ask: utf8('p0') }).then(f => f.kind === 'final' ? amountOf(f.value as Uint8Array) : f.reason)).toBe(await publisher.session.finalState(DOMAIN).then(() => 1_000, (e: unknown) => (e as Error).message.split(':')[2]))
      const settle = async () => { await publisher.sync(); await host.vote(); clock.offsetMs += SLACK + 1; await host.vote(); await publisher.sync(); await publisher.sync() }
      const say = async (input: Uint8Array) => publisher.write((await publisher.session.boundOf('t0', input))!.topics[0]!.name, 'entry', input)
      for (let i = 1; i <= 12; i++) await say(i % 2 === 0 ? pay('p0', `p${i}`, i) : give('p0', `p${i}`, i))
      // A row that names a file, whose writer declares it
      const text = utf8(`what the file says ${'x'.repeat(300_000)}`), { hash: file } = await putBlobDag(publisher.cas, text), row = utf8('the name of the row')
      await publisher.submit({ updates: [{ topic: (await publisher.session.boundOf('t0', set(row, utf8('x'))))!.topics[0]!.name, command: 'entry', input: set(row, new Uint8Array([0xc0, ...hexToBytes(file)])) }], content: [file] })
      await settle()
      const final = await publisher.session.queryFinal('t0', { name: READ, ask: utf8('p0') })
      expect(final.kind === 'final' && amountOf(final.value as Uint8Array)).toBe(1_000 - 78)
      await publisher.publishCheckpoint(DOMAIN)
      await say(pay('p0', 'p1', 100))
      await settle()
      const root = stateRootOf(publisher.session.getEngine(DOMAIN)), store = new MemoryBytesStore(), reader = sealed ? writer : createLogIdentity()
      const cold = await open('admins', reader, store), replayed = await open('none')
      expect([cold, replayed].map(a => a.session.checkpointBaseOf(DOMAIN) !== undefined)).toEqual([true, false])
      const same = async (app: LogApplicationSession) => {
        expect(stateRootOf(app.session.getEngine(DOMAIN))).toBe(root)
        expect([await balance(app.session, 'p0'), await balance(app.session, 'p1')]).toEqual([822, 1_101])
      }
      for (const app of [cold, replayed]) {
        await same(app)
        // Whoever reads the row learns where its file lies
        const topic = (await app.session.boundOf('t0', set(row, utf8('x'))))!.topics[0]!.name
        const named = await app.session.query('t0', { name: READ, ask: row, topics: [topic] }) as Uint8Array
        expect(new TextDecoder().decode(named)).toBe(`cas:sha256-${file}`)
        await app.session.fetchContent([file])
        expect(await readBlobDag(app.cas, file)).toEqual(text)
      }
      // The service has it all, and in a private domain can read none of it
      const seenBy = async (what: Uint8Array) => { for (const key of await shop.keys('')) if (Buffer.from((await shop.get(key))!).includes(Buffer.from(what)) || key.includes(bytesToHex(what))) return true; return false }
      for (const what of [row, hexToBytes(file)]) expect(await seenBy(what)).toBe(!sealed)
      const since = cold.session.checkpointBaseOf(DOMAIN)!.throughMs
      await cold.close()
      const reopened = await open('admins', reader, store)
      await same(reopened)
      // A change after the last fact, then a checkpoint: it says what became of the change, whether the program took over or not
      const two = await nextVersion(module), three = await nextVersion(two)
      for (const [next, refused] of [[two, 0], [three, 1]] as const) {
        if (refused === 1) await say(set(utf8('no'), utf8('x')))
        await settle()
        await binding(async s => { await s.publishContent([next.slice('cas:sha256-'.length)]); await bindAnyway(s, now(), program(next), host) })
        await settle()
        expect(await publisher.publishCheckpoint(DOMAIN)).toBeTruthy()
        // Without that row it could, but it was tried already
        if (refused === 1) await say(del(utf8('no')))
        await say(pay('p0', 'p1', 1))
        await settle()
        await reopened.sync()
        const fromCheckpoint = await open('admins'), fromStart = await open('none')
        expect(fromCheckpoint.session.checkpointBaseOf(DOMAIN)!.throughMs).toBeGreaterThan(since)
        for (const app of [publisher, reopened, fromCheckpoint, fromStart]) {
          expect(app.session.refusedPrograms(DOMAIN)).toHaveLength(refused)
          expect(stateRootOf(app.session.getEngine(DOMAIN))).toBe(stateRootOf(publisher.session.getEngine(DOMAIN)))
          expect((await app.session.finalState(DOMAIN)).binding.module).toBe(two)
        }
      }
    } finally { for (const app of apps) await app.close().catch(() => undefined) }
  }, 120_000)

  it('proves what a final state has and has not, and tells what changed between two that were written down', async () => {
    const shelf = new MemoryBytesStore(), { a, clock, reopen } = await setUp(sealed, Array.from({ length: 800 }, (_, i) => `p${i}`), shelf)
    await expect(a.finalState(DOMAIN)).rejects.toThrow('SESSION_NOT_FINAL')
    const settle = async () => { clock.t += SLACK + 1; await a.publishVotes() }
    clock.t += 10
    await send(a, pay('p1', 'p2', 30))
    await settle()
    const one = await a.finalState(DOMAIN), rowsOf = async (s: LogSession, from: StateRef | null, to: StateRef) => {
      const rows: [string, string, number][] = []
      await s.changes('t0', 'fixture/rows/1', from, to, (topic, part) => { for (const { key, value } of part.rows) if (value?.length === 8) rows.push([topic, new TextDecoder().decode(key), amountOf(value)]) })
      return rows
    }
    expect(one.binding.interpreter).toBe('batch')
    // From a place in a private state anyone can try out what the key is
    if (sealed) await expect(a.prove(DOMAIN, ['t9', 'x'], 'final')).rejects.toThrow('STATE_TREE_NEIGHBOUR')
    const none = await a.prove(DOMAIN, ['t9', 'x'], 'final', { neighbours: sealed })
    expect(check(one.topicsRoot, topicPathInTree('t9', 'x'), none.witness)).toEqual({ found: false })
    expect([none.root, none.cut]).toEqual([one.topicsRoot, one.cut])
    // So has every topic of the program, down to its rows
    const paid: Path = [(await a.boundOf('t0', get(utf8('p1'))))!.topics[0]!.name, ...whereAmount('money', utf8('p1'))], row = await a.prove(DOMAIN, paid, one.state, { neighbours: sealed })
    expect(check(one.topicsRoot, topicPathInTree(paid[0] as string, ...paid.slice(1)), row.witness)).toMatchObject({ found: 'value', value: 970 })
    if (sealed) await expect(a.prove(DOMAIN, ['t0', 'x'], one.state)).rejects.toThrow('STATE_TREE_NEIGHBOUR')
    expect(check(one.topicsRoot, topicPathInTree('t0', 'x'), (await a.prove(DOMAIN, ['t0', 'x'], one.state, { neighbours: sealed })).witness)).toEqual({ found: false })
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

  it('names whose signatures only its program checks, and their keys go with it', async () => {
    const { a, clock, open } = await setUp(sealed), co = createLogIdentity(), yes = utf8('yes')
    const input = signed(hexToBytes(co.id), yes, signMLDSA65Sync(co.signingSeed, yes), 'p1')
    clock.t += 10
    // Nobody could take it without the key, so it isn't written
    await expect(send(a, input)).rejects.toThrow(`ENTRY_KEY_UNKNOWN:${co.id}`)
    expect(a.heldEntries(DOMAIN)).toEqual([])
    a.passKeys([[KEY_SCHEME, co.publicKey]])
    const { factId } = await send(a, input), cold = await coldCopy(a, open)
    for (const s of [a, cold]) {
      expect(s.provisionalCommands(DOMAIN).map(c => [c.factId, c.parts[0]!.reason ?? 'accepted'])).toEqual([[factId, 'accepted']])
      expect(held(s, DOMAIN, factId)!.said.signers).toEqual([hexToBytes(co.id)])
      expect(s.keyOf(co.id)).toEqual(co.publicKey)
    }
    expect(stateRootOf(cold.getEngine(DOMAIN))).toBe(stateRootOf(a.getEngine(DOMAIN)))
    for (const s of [a, cold]) await s.close()
  })

  it('tries a command that somebody else has to sign with their name on it, and writes nothing', async () => {
    const { a } = await setUp(sealed), co = createLogIdentity(), yes = utf8('yes')
    const input = signed(hexToBytes(co.id), yes, signMLDSA65Sync(co.signingSeed, yes), 'p1'), topic = (await a.boundOf('t0', input))!.topics[0]!.name
    const candidate = await a.openCandidate(), tryIt = () => candidate.simulate([{ topic, command: 'entry', input }])
    // As a write: nobody could take it without the key
    await expect(tryIt()).rejects.toThrow(`ENTRY_KEY_UNKNOWN:${co.id}`)
    a.passKeys([[KEY_SCHEME, co.publicKey]])
    const tried = await tryIt()
    expect(tried.outcomes).toMatchObject([{ status: 'accepted' }])
    expect(a.heldEntries(DOMAIN)).toEqual([])
    await a.close()
  })

  it('is refused before it runs where it holds a signature of somebody it does not name, on every device alike', async () => {
    const { a, clock, open } = await setUp(sealed), co = createLogIdentity(), yes = utf8('yes'), key = [KEY_SCHEME, co.publicKey] as const
    const input = signed(hexToBytes(co.id), yes, signMLDSA65Sync(co.signingSeed, yes), 'p1'), topic = (await a.boundOf('t0', input))!.topics[0]!.name
    const by = (signers: readonly Uint8Array[]) => written(owner, { logId: a.logId, domain: DOMAIN, at: clock.t += 10, commands: [{ topic, command: 'entry', input }], ...(signers.length === 0 ? {} : { signers }) })
    const silent = by([]), says = by([hexToBytes(co.id)]), named = { ...says, keys: [...says.keys, key] }
    const early = open(other)
    await giveTo(early, AUTHORITY, a.heldEntries(AUTHORITY)!)
    // One device hears of the silent one before it knows the key, the other one after
    a.takeKeys([key])
    await hand([silent], early)
    await hand([named, silent], a)
    await hand([named], early)
    for (const s of [a, early, await coldCopy(a, open)]) {
      expect(s.provisionalCommands(DOMAIN).map(c => [c.factId, c.parts[0]!.reason ?? 'accepted'])).toEqual([[silent.said.id, `ENTRY_NEEDS_KEY:${topic}`], [named.said.id, 'accepted']])
      await s.close()
    }
  })

  it('takes nobody with it when its author invented a signer', async () => {
    const { a, clock, facts, open, genesis } = await setUp(sealed), ghost = createLogIdentity(), w = open(writer), told: string[][] = []
    await reconcilePeerSessions(a, w)
    // It votes without the group's key, so it can't look inside what it puts in order. It has the program that is bound: nobody signs for content that they lack
    const voter = new LogSession({ logId: genesis.logId, genesis, identity: owner, modules: { cas, sandbox }, now: () => clock.t })
    await giveTo(voter, AUTHORITY, facts)
    await giveTo(voter, AUTHORITY, a.heldEntries(AUTHORITY)!)
    const reader = open(other), input = pay('p1', 'p2', 1), topic = (await a.boundOf('t0', input))!.topics[0]!.name
    await reconcilePeerSessions(a, reader)
    reader.askForKeys(ids => { told.push([...ids]) })
    clock.t += 10
    const commands = [{ topic, command: 'entry', input }], bad = written(writer, { logId: a.logId, domain: DOMAIN, at: clock.t, commands, signers: [hexToBytes(ghost.id)] })
    const seal = (entry: typeof bad) => sealedBy(entry, writer, { group: GROUP, key: KEYS[0]!, inside: [] }), sent = sealed ? await seal(bad) : bad
    if (sealed) {
      // Nor does one of a family that this log isn't of, which nobody without the key can tell either
      const odd = await seal(written(writer, { logId: a.logId, domain: DOMAIN, at: clock.t, commands, family: 'fa'.repeat(32) }))
      expect(await reader.ingestPeerEntries(DOMAIN, [odd.entry], { keys: odd.keys })).toMatchObject({ rejected: 1, broken: 1 })
      expect(await voter.ingestPeerEntries(DOMAIN, [odd.entry], { keys: odd.keys })).toMatchObject({ rejected: 0 })
    }
    // Sealed, it is no entry for whoever can read it. In clear it waits, since the key may come
    expect(await reader.ingestPeerEntries(DOMAIN, [sent.entry], { keys: sent.keys })).toMatchObject({ rejected: sealed ? 1 : 0 })
    expect(told).toEqual(sealed ? [] : [[writer.id, ghost.id]])
    await voter.ingestPeerEntries(DOMAIN, [sent.entry], { keys: sent.keys })
    clock.t += 10
    const { factId } = await send(w, pay('p1', 'p3', 5))
    await reconcilePeerSessions(w, voter)
    for (let i = 0; i < 3; i++) { clock.t += SLACK + 1; await voter.publishVotes() }
    await reconcilePeerSessions(voter, reader)
    expect(reader.finalCommands(DOMAIN, { limit: 10 }).map(c => [c.factId, c.parts[0]!.reason ?? 'accepted'])).toEqual([[factId, 'accepted']])
    expect(reader.knownFact(DOMAIN, bad.said.id)).toBeUndefined()
    if (!sealed) {
      // Another key under that id is none, and the right one is all it lacked
      await reader.ingestPeerEntries(DOMAIN, [sent.entry], { keys: [[KEY_SCHEME, createLogIdentity().publicKey]] })
      expect(reader.knownFact(DOMAIN, bad.said.id)).toBeUndefined()
      reader.takeKeys([[KEY_SCHEME, ghost.publicKey]])
      await expect.poll(() => reader.knownFact(DOMAIN, bad.said.id)).toBeDefined()
    }
    for (const s of [a, w, voter, reader]) await s.close()
  })

  it('asks another module for a fact that declares it, and is held up by none that nobody has', async () => {
    const { a, module } = await setUp(sealed), hash = module.slice('cas:sha256-'.length), nobody = 'c3'.repeat(32), none = await cas.put(utf8('no program'), [], 'public')
    const home = (await a.boundOf('t0', get(utf8('p1'))))!.topics[0]!.name, place = { log: hexToBytes(a.logId), domain: DOMAIN, creator: hexToBytes(owner.id) }
    const ask = (of: string, content: readonly string[]) => a.authorCommand({
      topic: home, command: 'entry', content,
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

  it('asks another module only where the author agreed to the command', async () => {
    // The program of the tests, but one that wants to have its commands approved
    const load = Reflect.get(BatchModules.prototype, 'load'), spy = vi.spyOn(BatchModules.prototype, 'load').mockImplementation(async function (this: BatchModules, ...args) {
      const program = await load.apply(this, args)
      if (program !== null) Object.assign(program, { about: { ...program.about, approves: true } })
      return program
    })
    onTestFinished(() => { spy.mockRestore() })
    const { a, clock, module, open } = await setUp(sealed), hash = module.slice('cas:sha256-'.length)
    const topic = (await a.boundOf('t0', get(utf8('p1'))))!.topics[0]!.name, place = { log: hexToBytes(a.logId), domain: DOMAIN, creator: hexToBytes(owner.id) }
    const input = judged(hexToBytes(hash), judgeMessage(hash, { config: config(), place }, { topics: [], fact: fact(1, utf8('x')), evidence: encodeCanonicalCbor([]) }), 'p1')
    const ask = (approved: boolean) => {
      clock.t += 10
      return a.authorCommand({ topic, command: 'entry', content: [hash], input, approved })
    }
    await expect(ask(false)).rejects.toThrow('ENTRY_NEEDS_APPROVAL:')
    await ask(true)
    expect(a.provisionalCommands(DOMAIN).map(c => c.parts[0]!.outcome)).toEqual(['accepted'])
    const cold = await coldCopy(a, open)
    expect(stateRootOf(cold.getEngine(DOMAIN))).toBe(stateRootOf(a.getEngine(DOMAIN)))
    for (const s of [a, cold]) await s.close()
  })

  it('gives a fact that waited its verdict and its outcome, although its log has gone on to another program meanwhile', async () => {
    const { a, clock, open, module } = await setUp(sealed), hash = module.slice('cas:sha256-'.length), w = open(writer)
    await reconcilePeerSessions(a, w)
    const home = (await a.boundOf('t0', get(utf8('p1'))))!.topics[0]!.name, place = { log: hexToBytes(a.logId), domain: DOMAIN, creator: hexToBytes(owner.id) }
    const inner = judgeMessage(hash, { config: config(), place }, { topics: [], fact: fact(1, utf8('x')), evidence: encodeCanonicalCbor([]) })
    // One dated before the change and one after it, and the log hears of both later. They ask the module that ran when they were written
    const asks = async () => (await w.authorCommand({ topic: home, command: 'entry', content: [hash], input: judged(hexToBytes(hash), inner, 'p1') })).factId
    clock.t += 10
    const early = await asks()
    clock.t += 10
    expect(await a.rebindTopic(program(await nextVersion(module)))).toMatchObject({ ok: true })
    clock.t += 10
    const late = await asks()
    await send(w, pay('p1', 'p2', 30))
    await reconcilePeerSessions(a, w)
    const cold = await coldCopy(a, open)
    const all = [a, w, cold], root = stateRootOf(a.getEngine(DOMAIN))
    for (const s of all) {
      expect(s.provisionalCommands(DOMAIN).filter(c => [early, late].includes(c.factId)).map(c => c.parts[0]!.reason ?? 'accepted')).toEqual(['accepted', 'accepted'])
      expect([await balance(s, 'p1'), stateRootOf(s.getEngine(DOMAIN))]).toEqual([970, root])
    }
    for (const s of all) await s.close()
  })

  it.each([
    ['its module is none', async () => ({ module: `cas:sha256-${await cas.put(utf8('export default {}'), [], 'public')}` })],
    ['it takes no such config', async () => ({ config: { program: 'zz', limits: {} } })],
    ['its own bytes are none it knows', async () => ({ config: batchConfig(new Uint8Array([1])) })],
  ])('refuses each command where %s, and the log goes on', async (_why, wrong) => {
    const { clock, open, module, facts } = await setUp(sealed, PEOPLE, undefined, false), s = open(owner)
    await giveTo(s, AUTHORITY, facts)
    clock.t += 1
    const binding = { topic: TOPICS, module, ...await bindingOf(PEOPLE), ...await wrong() }
    expect(await s.bindTopic({ ...binding })).toMatchObject({ ok: false, code: 'BATCH_GENESIS_REFUSED' })
    await bindAnyway(s, clock.t, binding as ReturnType<typeof program>)
    expect(await s.boundOf('t0', pay('p1', 'p2', 1))).toBeNull()
    const { factId } = await s.authorCommand({ topic: 't0', command: 'entry', input: pay('p1', 'p2', 1) }).catch((e: unknown) => ({ factId: String(e) }))
    expect(s.interruptedFolds.size).toBe(0)
    expect(s.provisionalCommands(DOMAIN).map(c => [c.factId, c.parts.map(p => p.reason)])).toEqual([[factId, ['program:work_limit']]])
    await s.close()
  })

  it('goes on with the next program from the state of the last, on every device alike', async () => {
    const { a, clock, open, module } = await setUp(sealed), roots: string[] = []
    clock.t += 10
    await send(a, pay('p1', 'p2', 30))
    const before = a.captureSnapshot(), two = await nextVersion(module), three = await nextVersion(two), four = await nextVersion(null, three)
    // Nobody writes between the second and the third: one that comes later goes through both all the same, since the third follows no other
    for (const next of [two, three, four]) {
      clock.t += 10
      expect(await a.rebindTopic(program(next))).toMatchObject({ ok: true, submitted: true })
      expect(a.refusedPrograms(DOMAIN)).toEqual([])
      expect([await balance(a, 'p1'), await balance(a, 'p2')]).toEqual([970, 1_030])
      const cold = await coldCopy(a, open)
      roots.push(stateRootOf(a.getEngine(DOMAIN)))
      expect(stateRootOf(cold.getEngine(DOMAIN))).toBe(roots.at(-1))
      await cold.close()
    }
    expect(new Set(roots).size).toBe(3)
    await expect(a.changes('t0', 'fixture/rows/1', before, a.captureSnapshot(), () => undefined)).rejects.toThrow('BATCH_CHANGES_OTHER_PROGRAM')
    clock.t += 10
    await send(a, give('p1', 'p3', 5))
    expect([await balance(a, 'p1'), await balance(a, 'p3')]).toEqual([965, 1_005])
    const cold = await coldCopy(a, open)
    expect(stateRootOf(cold.getEngine(DOMAIN))).toBe(stateRootOf(a.getEngine(DOMAIN)))
    await cold.close()
    await a.close()
  })

  it('takes over all topics of a template at once, or none, and those that come later are there too', async () => {
    const clock = { t: 1_000_000 }, crowd = Array.from({ length: 200 }, (_, i) => `p${i}`), own = config({ split: 2n ** 63n + 60n })
    const { genesis, entries: facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: { signers: { holders: ['govern'] }, quietMs: SLACK, intervalMs: 0 },
      settings: { [DOMAIN]: rootOf(sealed) }, ...groupsOf(sealed), initialAuthority: [...admitAs(writer.publicKeyHex, 'writer'), ...admitAs(other.publicKeyHex, 'reader')],
    })
    const open = (identity: LogPrincipalIdentity) => giveKeys(new LogSession({ logId: genesis.logId, genesis, identity, modules: { cas, sandbox }, now: () => clock.t }))
    const a = open(owner), module = `cas:sha256-${await cas.put(WASM, [], 'public')}`, bound = (next: string) => ({ ...program(next, own), topic: 'row/*' })
    await giveTo(a, AUTHORITY, facts)
    clock.t += 1
    expect(await a.bindTopic({ topic: 'row/*', module, ...await bindingOf(crowd), config: batchConfig(own) })).toMatchObject({ ok: true })
    const write = async (input: Uint8Array) => { clock.t += 10; return a.authorCommand({ topic: (await a.boundOf('row/0', input))!.topics[0]!.name, command: 'entry', input }) }
    const has = async (s: LogSession, name: string) => {
      const topic = (await s.boundOf('row/0', set(utf8(name), utf8('x'))))!.topics[0]!.name
      return amountOf(await s.query(topic, { name: READ, ask: utf8(name), topics: [topic] }) as Uint8Array)
    }
    const same = async () => {
      const cold = await coldCopy(a, open)
      expect(stateRootOf(cold.getEngine(DOMAIN))).toBe(stateRootOf(a.getEngine(DOMAIN)))
      expect(await cold.batchTopics('row/*')).toEqual(await a.batchTopics('row/*'))
      await cold.close()
    }
    await write(pay('p1', 'p2', 30))
    const topics = await a.batchTopics('row/*'), before = stateRootOf(a.getEngine(DOMAIN))
    expect(topics.length).toBeGreaterThan(40)
    expect(topics.every(t => t.startsWith('row/'))).toBe(true)
    // One topic with a row that the next program refuses, and none goes over
    const two = await nextVersion(module)
    await write(set(utf8('no'), utf8('x')))
    clock.t += 10
    expect(await a.rebindTopic(bound(two))).toMatchObject({ ok: false, code: 'BATCH_PROGRAM_NOT_FOLLOWED' })
    await write(del(utf8('no')))
    expect(stateRootOf(a.getEngine(DOMAIN))).not.toBe(before)
    clock.t += 10
    expect(await a.rebindTopic(bound(two))).toMatchObject({ ok: true })
    expect(a.refusedPrograms(DOMAIN)).toEqual([])
    expect([await has(a, 'p1'), await has(a, 'p2'), await has(a, 'p150')]).toEqual([970, 1_030, 1_000])
    await same()
    // Topics that had nothing in them when it took over
    for (let i = 0; i < 20; i++) await write(set(utf8(`new${i}`), amount(i)))
    await write(give('p1', 'p3', 5))
    expect([await has(a, 'p1'), await has(a, 'p3'), await has(a, 'new7')]).toEqual([965, 1_005, 7])
    expect((await a.batchTopics('row/*')).length).toBeGreaterThanOrEqual(topics.length)
    await same()
    await a.close()
  }, 60_000)

  it('stays with the program it has where the next one can not follow, and tries that once', async () => {
    const { a, clock, open, module } = await setUp(sealed), stranger = await nextVersion(null), two = await nextVersion(module)
    clock.t += 10
    // The program of the tests converts no topic with this row
    await send(a, set(utf8('no'), utf8('x')))
    const root = stateRootOf(a.getEngine(DOMAIN))
    for (const [next, reason] of [[stranger, 'module'], [two, 'row']] as const) {
      expect(await a.rebindTopic(program(next))).toMatchObject({ ok: false, code: 'BATCH_PROGRAM_NOT_FOLLOWED', reason: expect.stringContaining(reason) })
      clock.t += 10
      await bindAnyway(a, clock.t, program(next))
      expect(a.refusedPrograms(DOMAIN)).toMatchObject([{ binding: { module: next }, reason }])
      expect(await balance(a, 'p1')).toBe(1_000)
    }
    clock.t += 10
    await send(a, pay('p1', 'p2', 30))
    // Now it could, but its turn is over
    expect(await balance(a, 'p1')).toBe(970)
    const cold = await coldCopy(a, open)
    expect(cold.refusedPrograms(DOMAIN)).toMatchObject([{ reason: 'row' }])
    expect(stateRootOf(cold.getEngine(DOMAIN))).toBe(stateRootOf(a.getEngine(DOMAIN)))
    expect(stateRootOf(cold.getEngine(DOMAIN))).not.toBe(root)
    // One in JavaScript keeps no trees
    expect(await a.rebindTopic({ topic: TOPICS, module: `cas:sha256-${await cas.put(utf8('export default {}'), [], 'public')}` })).toMatchObject({ ok: false, code: 'BATCH_PROGRAM_NOT_FOLLOWED' })
    for (const s of [a, cold]) await s.close()
  })

  it('shows what a change would do before anybody carries it out, and changes nothing by that', async () => {
    const { a, clock, module } = await setUp(sealed), two = await nextVersion(module), split = config({ split: BigInt(TOPICS.length) })
    clock.t += 10
    await send(a, pay('p1', 'p2', 30))
    const bound = a.bindings().find(b => b.topics.includes('t0'))!, root = stateRootOf(a.getEngine(DOMAIN))
    const rebind = (next: string, own = split) => ({ relation: 'rebind' as const, topics: TOPICS, interpreter: 'batch', module: next, exportName: 'default', imports: {}, builtins: {}, config: batchConfig(own), from: { programHash: bound.programHash, revision: bound.revision } })
    const has = async (at: { query(topic: string, input: unknown): Promise<unknown> }, name: string) => amountOf(await at.query('t0', { name: READ, ask: utf8(name) }) as Uint8Array)
    // What else is decided with it says nothing about the programs
    const next = await a.openCandidate(DOMAIN, { after: [{ relation: 'revoke_device', principalHex: writer.id }, rebind(two)] })
    expect([await has(next, 'p1'), await has(next, 'p2')]).toEqual([970, 1_030])
    const input = pay('p1', 'p2', 70), then = await next.simulate([{ topic: (await a.boundOf('t0', input))!.topics[0]!.name, command: 'entry', input }])
    expect(then.outcomes).toMatchObject([{ status: 'accepted' }])
    expect([await has(then, 'p1'), await has(next, 'p1'), await balance(a, 'p1')]).toEqual([900, 970, 970])
    expect([stateRootOf(a.getEngine(DOMAIN)), a.bindings().find(b => b.topics.includes('t0'))!.programHash]).toEqual([root, bound.programHash])
    // It says so where the program can't take over. In the log this one would go on
    await expect(a.openCandidate(DOMAIN, { after: [rebind(await nextVersion(null))] })).rejects.toMatchObject({ code: 'CANDIDATE_BIND_REFUSED' })
    // Carried out it is what was shown
    clock.t += 10
    expect(await a.rebindTopic(program(two))).toMatchObject({ ok: true })
    clock.t += 10
    await send(a, input)
    expect(await balance(a, 'p1')).toBe(900)
    await a.close()
  })

  if (sealed) it('stops where it lacks a key, and goes on when it has it', async () => {
    const { a, clock, open, module } = await setUp(sealed)
    clock.t += 10
    await send(a, pay('p1', 'p2', 30))
    clock.t += 10
    await rotate(a, 2)
    clock.t += 10
    // The next program converts the topics, and writes them with the new key
    expect(await a.rebindTopic(program(await nextVersion(module)))).toMatchObject({ ok: true })
    clock.t += 10
    const root = stateRootOf(a.getEngine(DOMAIN)), { factId } = await send(a, give('p1', 'p3', 5)), cold = open(createLogIdentity())
    await giveTo(cold, AUTHORITY, a.heldEntries(AUTHORITY)!)
    const [first] = a.heldEntries(DOMAIN)!
    await hand([first!], cold, 1)
    expect(cold.interruptedFolds.get(DOMAIN)).toMatchObject({ reason: 'key-missing' })
    giveKeys(cold, 2)
    await hand([first!], cold, 2)
    await hand([held(a, DOMAIN, factId)!], cold, 2)
    expect(cold.interruptedFolds.size).toBe(0)
    expect([await balance(cold, 'p1'), await balance(cold, 'p3')]).toEqual([965, 1_005])
    expect(stateRootOf(cold.getEngine(DOMAIN))).toBe(stateRootOf(a.getEngine(DOMAIN)))
    expect(stateRootOf(cold.getEngine(DOMAIN))).not.toBe(root)
    for (const s of [a, cold]) await s.close()
  })

  it('begins afresh where the program before never began', async () => {
    const { a, clock, open, module } = await setUp(sealed, PEOPLE, undefined, false), { initialState, ...rest } = await bindingOf(PEOPLE)
    const wrong = { topic: TOPICS, module, ...rest, initialState: `cas:sha256-${await cas.put(utf8('nothing it knows'), [], 'public')}` }
    expect(await a.bindTopic({ ...wrong })).toMatchObject({ ok: false, code: 'BATCH_GENESIS_REFUSED' })
    expect(await a.bindTopics([{ ...wrong }])).toMatchObject([{ ok: false, code: 'BATCH_GENESIS_REFUSED' }])
    // An act that says more than that is tried alike
    const { topic: topics, ...own } = wrong, act = { relation: 'bind' as const, topics, exportName: 'default', imports: {}, builtins: {}, ...own }
    expect(await a.submitAuthority([act, ruleStatement({ at: 't9', may: ['bind'], ways: [] })])).toMatchObject({ ok: false, code: 'BATCH_GENESIS_REFUSED' })
    expect(a.bindings()).toEqual([])
    await bindAnyway(a, clock.t, wrong)
    clock.t += 10
    expect(await balance(a, 'p1')).toBe(0)
    // The same program, with what it was meant to begin with
    expect(await a.rebindTopic({ ...program(module), initialState })).toMatchObject({ ok: true, submitted: true })
    expect(await balance(a, 'p1')).toBe(1_000)
    clock.t += 10
    // Once it has begun, that is never looked at again
    expect(await a.rebindTopic({ ...program(module), initialState: (await bindingOf(['p1', 'x'])).initialState })).toMatchObject({ ok: true })
    clock.t += 10
    await send(a, pay('p1', 'p2', 30))
    const cold = await coldCopy(a, open)
    for (const s of [a, cold]) expect([await balance(s, 'p1'), await balance(s, 'x')]).toEqual([970, 0])
    for (const s of [a, cold]) await s.close()
  })

  it.runIf(sealed)('one sealed before a rotation that its writer had not heard of: no link breaks, it counts nowhere, and it counts once its writer sealed it again', async () => {
    const { a, clock, open } = await setUp(true), w = open(writer), r = open(reader), all = [a, w, r]
    for (const s of [w, r]) await reconcilePeerSessions(a, s)
    clock.t += 10
    await rotate(a, 2)
    clock.t += 10
    await send(w, pay('p1', 'p2', 30))
    await reconcilePeerSessions(w, r)
    expect(await balance(r, 'p1')).toBe(970)
    await send(a, give('p3', 'p4', 5))
    // Each has something the other needs: the rotation, and a write under the key before it
    await reconcilePeerSessions(r, a)
    giveKeys(r, 2)
    for (const s of [a, r]) await vi.waitFor(async () => { expect([await balance(s, 'p1'), await balance(s, 'p4')]).toEqual([1_000, 1_005]) })
    await reconcilePeerSessions(a, w)
    giveKeys(w, 2)
    const epochs = (s: LogSession) => s.heldEntries(DOMAIN)!.map(e => { const sent = decodeAnyEntry(e.entry); return 'sealing' in sent ? bytesToHex(sent.sealing.epoch) : null }), second = epochKeyCommitment(KEYS[1]!)
    await vi.waitFor(() => { expect(epochs(w)).toEqual([second, second]) })
    for (const s of [a, r]) { await reconcilePeerSessions(w, s); expect(epochs(s)).toEqual([second, second]) }
    const cold = await coldCopy(r, open, 2)
    for (const s of [...all, cold]) await vi.waitFor(async () => { expect(await balance(s, 'p1')).toBe(970) })
    for (const s of [...all, cold]) expect([await balance(s, 'p1'), stateRootOf(s.getEngine(DOMAIN))]).toEqual([970, stateRootOf(a.getEngine(DOMAIN))])
    for (const s of [...all, cold]) await s.close()
  })

  it.runIf(sealed)('one sealed before a rotation that its signer had not heard of when it listed it counts for everybody', async () => {
    const { a, clock, open } = await setUp(true), w = open(writer)
    await reconcilePeerSessions(a, w)
    clock.t += 10
    const before = clock.t
    clock.t += 10
    await send(w, pay('p1', 'p2', 30))
    await reconcilePeerSessions(w, a)
    expect((await a.publishVotes()).map(v => v.domain)).toContain(DOMAIN)
    // Dated before that write, and here only now
    await giveTo(a, AUTHORITY, [createAuthorityEntry({ logId: a.logId, author: owner, authorTimeMs: before, assertions: [{ relation: 'group_epoch', ...groupEpoch(GROUP, KEYS[1]!) }] })])
    giveKeys(a, 2)
    // A device that only links reach hears of the entry first, and then of the vote
    const cold = await coldCopy(a, open, 2)
    for (const s of [a, cold]) await vi.waitFor(async () => { expect(await balance(s, 'p1')).toBe(970) })
    clock.t += SLACK + 1
    await a.publishVotes()
    await reconcilePeerSessions(a, cold)
    for (const s of [a, cold]) expect(s.finalCommands(DOMAIN, { limit: 10 })).toHaveLength(1)
    for (const s of [a, w, cold]) await s.close()
  })

  it.runIf(sealed)('a link cannot fill a device with copies sealed under a key that is over: the oldest go, and one that a vote lists is asked for again', async () => {
    const { a, clock, open } = await setUp(true), w = open(writer), most = MAX_WAITING.link.entries, link = {}
    await reconcilePeerSessions(a, w)
    clock.t += 10
    const before = clock.t
    clock.t += 10
    const { factId } = await send(w, pay('p1', 'p2', 30)), first = w.heldEntries(DOMAIN)![0]!
    const others = await Promise.all(Array.from({ length: most }, async (_, i) =>
      sealedBy(written(writer, { logId: a.logId, domain: DOMAIN, at: clock.t, commands: first.said.commands, request: { id: `other ${i}` } }), writer, { group: GROUP, key: KEYS[0]! })))
    // The signer lists the first one before the rotation dated before it reaches anybody else
    const signer = open(owner)
    await reconcilePeerSessions(a, signer)
    await giveTo(signer, DOMAIN, [first])
    await signer.publishVotes()
    const rotation = createAuthorityEntry({ logId: a.logId, author: owner, authorTimeMs: before, assertions: [{ relation: 'group_epoch', ...groupEpoch(GROUP, KEYS[1]!) }] })
    const r = open(reader)
    await reconcilePeerSessions(a, r)
    for (const s of [r, signer]) { await giveTo(s, AUTHORITY, [rotation]); giveKeys(s, 2) }
    const taken = await r.ingestPeerEntries(DOMAIN, [first, ...others].map(e => e.entry), { from: link, keys: first.keys })
    expect(taken).toMatchObject({ accepted: [], added: [], rejected: 0 })
    expect(await balance(r, 'p1')).toBe(1_000)
    // Another link's share is its own
    await r.ingestPeerEntries(DOMAIN, [others[0]!.entry], { from: {}, keys: first.keys })
    // With the vote the one that went first comes again, and none of the others
    await reconcilePeerSessions(signer, r)
    expect(r.heldEntries(DOMAIN)!.map(e => bytesToHex(outerEntry(e.entry).id))).toEqual([factId])
    expect(await balance(r, 'p1')).toBe(970)
    for (const s of [a, w, r, signer]) await s.close()
  }, 120_000)

  it('has the state of one that folds from the start, whatever came late, in however many folds', async () => {
    const did = { rotated: 0, late: 0, refused: 0, final: 0, changed: 0, checkpoints: 0, rebound: 0, left: 0 }
    for (let seed = 1; seed <= 6; seed++) {
      const random = generator(seed), pick = <T>(of: readonly T[]): T => of[random(of.length)]!
      const { a, clock, open, module } = await setUp(sealed), versions = [module], w = open(writer), r = open(reader), all = [a, w, r]
      let epoch = 1
      const gossip = async (...sessions: LogSession[]) => {
        for (let i = 0; i < sessions.length; i++) for (let j = i + 1; j < sessions.length; j++) await reconcilePeerSessions(sessions[i]!, sessions[j]!)
        // Each hears of a new key's epoch before it gets the key
        if (sealed) for (const s of sessions) giveKeys(s, epoch)
      }
      await gossip(...all)
      // What somebody keeps who follows each device's tables
      const kept = all.map(() => ({ rows: new Map<string, string>(), at: null as LogSessionSnapshot | null }))
      for (let step = 0; step < 40; step++) {
        clock.t += 5 + random(40)
        // Some follow only the last version, some the one before, and some come to a row they can't convert that this device hadn't heard of
        if (random(6) === 0) {
          const [last, older] = [versions.at(-1)!, versions.at(-2) ?? null], next = random(4) === 0 ? await nextVersion(older) : await nextVersion(last, older)
          await bindAnyway(a, clock.t, program(next))
          versions.push(next)
          did.rebound++
        }
        if (sealed && random(10) === 0 && epoch < KEYS.length) { await rotate(a, ++epoch); did.rotated++ }
        if (random(25) === 0) await send(w, set(utf8(pick(['no', 'yes'])), utf8('x')))
        const [from, to] = [pick(PEOPLE), pick(PEOPLE)], kind = random(10), late = random(3) === 0
        const input = kind < 4 ? give(from, to, 1 + random(400)) : kind < 7 ? pay(from, to, 1 + random(400)) : kind === 7 ? many(from, 1 + random(20)) : kind === 8 ? put(from, to) : get(utf8(from))
        const at = Math.max(clock.t - random(SLACK * 0.8), 1_000_010)
        if (await send(pick([a, w]), input, late ? at : undefined).then(() => true, () => false)) { if (late) did.late++ } else did.refused++
        const near = all.filter(() => random(10) < 7)
        await gossip(...near)
        if (random(2) === 0) { await a.publishVotes(); await gossip(...near) }
        const follower = random(3)
        await follow(all[follower]!, kept[follower]!)
        if (step % 8 !== 7) continue
        for (const [i, s] of all.entries()) {
          const cold = await coldCopy(s, open, epoch)
          const now = await seen(s)
          expect(now, `seed ${seed}, step ${step}, device ${i}`).toEqual(await seen(cold))
          did.final += now.final.length
          did.left += s.refusedPrograms(DOMAIN).length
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
    if (sealed) expect(did.rotated).toBeGreaterThan(15)
    expect(did.rebound).toBeGreaterThan(20)
    expect(did.left).toBeGreaterThan(5)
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
  // A key that came just before still folds
  await s.foldsHeld()
  const to = s.captureSnapshot()
  const take = (topic: string, part: BatchChanges): void => {
    for (const table of part.emptied) for (const name of [...kept.rows.keys()]) if (name.startsWith(`${topic} ${table} `)) kept.rows.delete(name)
    for (const { table, key, value } of part.rows) {
      const name = `${topic} ${table} ${bytesToHex(key)}`
      if (value === undefined) kept.rows.delete(name)
      else kept.rows.set(name, bytesToHex(value))
    }
  }
  try { await s.changes('t0', 'fixture/rows/1', kept.at, to, take) } catch (error) {
    // The next version may write its rows another way: who follows them begins again
    if ((error as Error).message !== 'BATCH_CHANGES_OTHER_PROGRAM') throw error
    kept.rows.clear()
    await s.changes('t0', 'fixture/rows/1', null, to, take)
  }
  kept.at = to
}
/** All that has to be the same on two devices that hold the same. */
async function seen(s: LogSession) {
  const final = s.finalCommands(DOMAIN, { limit: 1_000 }).map(c => [c.factId, c.parts]), checkpoint = final.length === 0 ? null : await s.exportCheckpoint(DOMAIN)
  return {
    live: stateRootOf(s.getEngine(DOMAIN)), final,
    outcomes: s.provisionalCommands(DOMAIN).map(c => [c.factId, c.parts]),
    balances: await Promise.all(PEOPLE.map(p => balance(s, p))),
    checkpoint: checkpoint === null ? null : [checkpoint.base.throughMs, checkpoint.base.stateRoot],
  }
}
