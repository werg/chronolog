import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { stateRootOf } from './domain-tree.js'
import { bindingProgramHash } from './datalog-authority.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { programRef } from './program-bodies.js'
import { sequencerPolicy } from './settled-sequence.js'
import { DEFAULT_INTERPRETER, QUICKJS_INTERPRETER_REF, REDUCER_SANDBOX_PROFILE, STANDARD_USES } from './program-registry.js'
import {
  LogService,
  LogSession,
  admitPrincipal,
  createLog,
  createLogIdentity,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
} from './log-session.js'

async function device(host: LogService, genesis: DomainLogGenesis, who: LogPrincipalIdentity, now?: () => number) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const session = await LogSession.open({ logId: genesis.logId, identity: who, orderingKey: orderingKeyOf(who), host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, ...(now !== undefined ? { now } : {}) })
  await session.bootFromHost()
  await session.syncWithHost()
  return { session, cas }
}

/** A board program that tags each entry with its version, so a fold shows which program ran. */
const version = (v: number) => `export default {
  reduce(state, tx) { const s = Array.isArray(state) ? state : []; return { ok: true, state: [...s, { v: ${v}, text: String(tx.payload.text) }] }; },
  query(state) { return { v: ${v}, size: Array.isArray(state) ? state.length : 0 }; },
};`

async function put(cas: ContentAddressedStore, v: number): Promise<string> {
  return `cas:sha256-${await cas.put(utf8(version(v)), [], 'public')}`
}

async function post(session: LogSession, text: string) {
  const res = await session.authorCommand({ domain: 'board', topic: 'board', command: 'post', input: { text } })
  expect(res.provisionalOutcome?.status).toBe('accepted')
}

const boundHash = (session: LogSession) => session.bindings().find(b => b.topics.includes('board'))?.programHash

describe('rebinding a topic to another pinned program through the authority', () => {
  async function setup() {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const [owner, admin, writer] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'board', isDefaultDomain: true, topics: ['board'] }] })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: admin.publicKeyHex, role: 'admin' })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const a = await device(host, genesis, owner)
    const v1 = await put(a.cas, 1)
    expect((await a.session.bindTopic({ domain: 'board', topic: 'board', module: v1, initialState: [] })).ok).toBe(true)
    await post(a.session, 'one')
    await post(a.session, 'two')
    await a.session.syncWithHost()
    return { host, genesis, owner, admin, writer, a }
  }

  it.each(['single', 'batch'])('publishes the replacement initial state on a %s rebind', async mode => {
    const { host, genesis, a } = await setup()
    const module = await put(a.cas, 2)
    const hash = await a.cas.put(utf8('replacement'), [], 'public')
    const params = { topic: 'board', module, initialState: ['cas:sha256-' + hash] }
    const result = mode === 'single' ? await a.session.rebindTopic(params)
      : (await a.session.bindTopics([{ ...params, domain: 'board' }]))[0]
    expect(result).toMatchObject({ ok: true, submitted: true })
    expect(await host.holdsContent(genesis.logId, [hash])).toEqual({ held: [hash] })
    expect(await a.session.query('board', 'board', null)).toEqual({ v: 2, size: 2 })
  })

  it('keeps the state and initial state, runs the new program from its position, and is a no-op the second time', async () => {
    const { host, genesis, owner, a } = await setup()
    const before = a.session.getEngine('board').getTopicState('board')
    const initialState = a.session.bindings().find(b => b.topics.includes('board'))?.initialState
    const v2 = await put(a.cas, 2)
    const first = await a.session.rebindTopic({ topic: 'board', module: v2 })
    expect(first).toMatchObject({ ok: true, submitted: true, programHash: bindingProgramHash({ module: v2, exportName: 'default', imports: {}, builtins: {}, interpreterRef: QUICKJS_INTERPRETER_REF }) })
    expect(boundHash(a.session)).toBe(first.ok ? first.programHash : null)
    // Same state, same initial state: only the program changed
    expect(a.session.getEngine('board').getTopicState('board')).toEqual(before)
    expect(a.session.bindings().find(b => b.topics.includes('board'))?.initialState).toEqual(initialState)
    await post(a.session, 'three')
    expect(a.session.getEngine('board').getTopicState('board')).toEqual([{ v: 1, text: 'one' }, { v: 1, text: 'two' }, { v: 2, text: 'three' }])
    expect(await a.session.query('board', 'board', {})).toEqual({ v: 2, size: 3 })
    // Idempotent: the topic already runs it, so nothing is submitted
    expect(await a.session.rebindTopic({ topic: 'board', module: v2 })).toMatchObject({ ok: true, submitted: false })
    await a.session.syncWithHost()
    // A cold device folds the rebind at its position: the same entries, the same root
    const cold = await device(host, genesis, owner)
    expect(cold.session.getEngine('board').getTopicState('board')).toEqual(a.session.getEngine('board').getTopicState('board'))
    expect(stateRootOf(cold.session.getEngine('board'))).toBe(stateRootOf(a.session.getEngine('board')))
    expect(boundHash(cold.session)).toBe(boundHash(a.session))
  }, 120_000)

  it('takes effect in an ordered domain between two batches: what a batch settles runs under the programs at its cut', async () => {
    const clock = { t: 1_700_000_000_000 }, now = () => clock.t
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoAnchor: false }), owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner, finality: { signers: { roles: ['owner'] }, slackMs: 200, intervalMs: 0 },
      domains: [{ domain: 'board', isDefaultDomain: true, topics: ['board'], finality: sequencerPolicy(orderingKeyOf(owner).publicKeyHex, { windowMs: 10_000, intervalMs: 0 }) }],
    })
    const a = await device(host, genesis, owner, now), state = (s: LogSession) => s.getEngine('board').getTopicState('board')
    expect((await a.session.bindTopic({ domain: 'board', topic: 'board', module: await put(a.cas, 1), initialState: [] })).ok).toBe(true)
    const settle = async () => { clock.t += 210; await a.session.publishAnchors(); await a.session.publishBatches(); await a.session.syncWithHost() }
    const say = async (text: string) => { clock.t += 1; await post(a.session, text) }
    await say('one')
    await settle()
    await say('two')
    await say('three')
    expect(state(a.session)).toEqual([1, 1, 1].map((v, i) => ({ v, text: ['one', 'two', 'three'][i] })))
    clock.t += 1
    expect(await a.session.rebindTopic({ topic: 'board', module: await put(a.cas, 2) })).toMatchObject({ ok: true, submitted: true })
    await say('four')
    await settle()
    // Two of them were written before the change and settle after it
    const folded = [1, 2, 2, 2].map((v, i) => ({ v, text: ['one', 'two', 'three', 'four'][i] }))
    expect(a.session.sequenceCertificates('board').map(c => c.batch.ids.length)).toEqual([1, 3])
    expect(state(a.session)).toEqual(folded)
    const [before, after] = a.session.sequenceCertificates('board').map(c => c.batch.programs)
    expect(before).not.toBe(after)
    const cold = await device(host, genesis, owner, now)
    expect(state(cold.session)).toEqual(folded)
    expect(stateRootOf(cold.session.getEngine('board'))).toBe(stateRootOf(a.session.getEngine('board')))
  }, 120_000)

  it('converges when two admins race the same rebind, and refuses the loser of a race to different programs', async () => {
    const { host, genesis, admin, a } = await setup()
    const b = await device(host, genesis, admin)
    const [v2, v3, v4] = [await put(a.cas, 2), await put(a.cas, 3), await put(b.cas, 4)]
    await put(b.cas, 2)
    const v1 = boundHash(a.session)!
    // Both saw v1 and rebind to v2 without hearing of each other: the second is a no-op
    expect(await a.session.rebindTopic({ topic: 'board', module: v2 })).toMatchObject({ ok: true, submitted: true })
    expect(await b.session.rebindTopic({ topic: 'board', module: v2 })).toMatchObject({ ok: true, submitted: true })
    for (const s of [a, b, a, b]) await s.session.syncWithHost()
    expect(boundHash(a.session)).toBe(boundHash(b.session))
    expect(boundHash(a.session)).not.toBe(v1)
    const atV2 = boundHash(a.session)
    // Both saw v2 and rebind to different programs: the first wins, the second cannot flip it
    expect(await a.session.rebindTopic({ topic: 'board', module: v3 })).toMatchObject({ ok: true, submitted: true })
    expect(await b.session.rebindTopic({ topic: 'board', module: v4 })).toMatchObject({ ok: false, code: 'AUTHORITY_REBIND_STALE' })
    for (const s of [a, b, a, b]) await s.session.syncWithHost()
    expect(boundHash(b.session)).toBe(boundHash(a.session))
    expect(boundHash(a.session)).not.toBe(atV2)
    await post(b.session, 'after')
    for (const s of [b, a]) await s.session.syncWithHost()
    expect(stateRootOf(a.session.getEngine('board'))).toBe(stateRootOf(b.session.getEngine('board')))
    expect(a.session.getEngine('board').getTopicState('board')).toEqual([{ v: 1, text: 'one' }, { v: 1, text: 'two' }, { v: 3, text: 'after' }])
  }, 120_000)

  it('refuses a writer, an unbound topic and a sealed binding', async () => {
    const { host, genesis, writer, a } = await setup()
    const w = await device(host, genesis, writer)
    const v2 = await put(w.cas, 2)
    await put(a.cas, 2)
    const before = boundHash(a.session)
    expect(await w.session.rebindTopic({ topic: 'board', module: v2 })).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(await a.session.rebindTopic({ topic: 'nowhere', module: v2 })).toMatchObject({ ok: false, code: 'AUTHORITY_REBIND_UNBOUND' })
    // The authority refuses it too, whatever the client checked
    const unbound = await a.session.submitAuthority([{ relation: 'rebind', topics: ['nowhere'], module: v2, exportName: 'default', imports: {}, builtins: {}, from: { programHash: before!, revision: 0 } }])
    expect(unbound).toMatchObject({ ok: false, code: 'AUTHORITY_REBIND_UNBOUND' })
    expect((await a.session.submitAuthority([{ relation: 'seal', action: 'bind', resource: 'board' }])).ok).toBe(true)
    expect(await a.session.rebindTopic({ topic: 'board', module: v2 })).toMatchObject({ ok: false, code: 'AUTHORITY_SEALED' })
    expect(boundHash(a.session)).toBe(before)
  }, 120_000)
})

describe('a rebind names the binding revision it saw', () => {
  it('refuses a rebind authored before the topic went A→B→A (AUTHORITY_REBIND_STALE) and applies a fresh one', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'board', isDefaultDomain: true, topics: ['board'] }] })
    const a = await device(host, genesis, owner)
    const [v1, v2, v3] = [await put(a.cas, 1), await put(a.cas, 2), await put(a.cas, 3)]
    const hash = (module: string) => bindingProgramHash({ module, exportName: 'default', imports: {}, builtins: {}, interpreterRef: QUICKJS_INTERPRETER_REF })
    const revision = () => a.session.bindings().find(b => b.topics.includes('board'))?.revision
    expect((await a.session.bindTopic({ domain: 'board', topic: 'board', module: v1, initialState: [] })).ok).toBe(true)
    expect(revision()).toBe(0)
    expect(await a.session.rebindTopic({ topic: 'board', module: v2 })).toMatchObject({ ok: true, submitted: true })
    expect(await a.session.rebindTopic({ topic: 'board', module: v1 })).toMatchObject({ ok: true, submitted: true })
    // A repeat changes nothing, the revision included
    expect(await a.session.rebindTopic({ topic: 'board', module: v1 })).toMatchObject({ ok: true, submitted: false })
    expect([boundHash(a.session), revision()]).toEqual([hash(v1), 2])
    await a.session.publishContent([v3.slice('cas:sha256-'.length)])
    const rebind = (revision: number) => ({ relation: 'rebind' as const, topics: ['board'], module: v3, exportName: 'default', imports: {}, builtins: {},
      from: { programHash: hash(v1), revision } })
    // Authored when the topic first ran v1: the program matches, the revision does not
    expect(await a.session.submitAuthority([rebind(0)])).toMatchObject({ ok: false, code: 'AUTHORITY_REBIND_STALE' })
    expect([boundHash(a.session), revision()]).toEqual([hash(v1), 2])
    expect((await a.session.submitAuthority([rebind(2)])).ok).toBe(true)
    expect([boundHash(a.session), revision()]).toEqual([hash(v3), 3])
  }, 120_000)
})

describe('bind on a bound topic', () => {
  async function log() {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const [owner, admin] = [createLogIdentity(), createLogIdentity()]
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'board', isDefaultDomain: true, topics: ['board'] }] })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: admin.publicKeyHex, role: 'admin' })
    return { host, genesis, owner, admin }
  }
  const hashOf = (module: string) => bindingProgramHash({ module, exportName: 'default', imports: {}, builtins: {}, interpreterRef: QUICKJS_INTERPRETER_REF })
  const rawBind = (module: string, initialState: unknown) =>
    ({ relation: 'bind' as const, topics: ['board'], domain: 'board', module, exportName: 'default', imports: {}, builtins: {}, initialState })

  it('accepts the same bind as a no-op and refuses a different one, AUTHORITY_BIND_EXISTS', async () => {
    const { host, genesis, owner } = await log()
    const a = await device(host, genesis, owner)
    const [v1, v2] = [await put(a.cas, 1), await put(a.cas, 2)]
    expect((await a.session.bindTopic({ domain: 'board', topic: 'board', module: v1, initialState: [] })).ok).toBe(true)
    await post(a.session, 'one')
    // Raw facts from here on (bindTopic would send a rebind), with their content on the host
    await a.session.publishContent([v2.slice('cas:sha256-'.length)])
    expect((await a.session.submitAuthority([rawBind(v1, [])])).ok).toBe(true)
    expect(await a.session.submitAuthority([rawBind(v2, [])])).toMatchObject({ ok: false, code: 'AUTHORITY_BIND_EXISTS' })
    expect(await a.session.submitAuthority([rawBind(v1, { other: true })])).toMatchObject({ ok: false, code: 'AUTHORITY_BIND_EXISTS' })
    await a.session.syncWithHost()
    expect([boundHash(a.session), a.session.bindings().find(b => b.topics.includes('board'))?.initialState]).toEqual([hashOf(v1), []])
    expect(a.session.getEngine('board').getTopicState('board')).toEqual([{ v: 1, text: 'one' }])
  }, 120_000)

  it('an identical bindTopic is a no-op only where the fold would say so: refused without bind (AUTHORITY_UNAUTHORIZED) and once sealed (AUTHORITY_SEALED)', async () => {
    const { host, genesis, owner } = await log()
    const writer = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const a = await device(host, genesis, owner)
    const v1 = await put(a.cas, 1)
    const bound = await a.session.bindTopic({ domain: 'board', topic: 'board', module: v1, initialState: [] })
    expect(bound.ok).toBe(true)
    const w = await device(host, genesis, writer)
    // The same program again: the owner holds bind, so nothing is submitted
    expect(await a.session.bindTopic({ domain: 'board', topic: 'board', module: v1 })).toMatchObject({ ok: true, submitted: false, programHash: hashOf(v1) })
    // A writer has no bind: the fold checks that before it would call the rebind a no-op
    expect(await w.session.bindTopic({ domain: 'board', topic: 'board', module: v1 })).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(await w.session.rebindTopic({ topic: 'board', module: v1 })).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // Sealed: even the owner's identical bind is refused, as the fold refuses it
    expect((await a.session.submitAuthority([{ relation: 'seal', action: 'bind', resource: 'board' }])).ok).toBe(true)
    expect(await a.session.bindTopic({ domain: 'board', topic: 'board', module: v1 })).toMatchObject({ ok: false, code: 'AUTHORITY_SEALED' })
    expect(boundHash(a.session)).toBe(hashOf(v1))
  }, 120_000)

  it('bindTopic upgrades a bound topic through rebind: keeps the state, refuses a stale twin, submits nothing again', async () => {
    const { host, genesis, owner, admin } = await log()
    const a = await device(host, genesis, owner)
    const [v1, v2, v3] = [await put(a.cas, 1), await put(a.cas, 2), await put(a.cas, 3)]
    expect((await a.session.bindTopic({ domain: 'board', topic: 'board', module: v1, initialState: [] })).ok).toBe(true)
    await post(a.session, 'one')
    await a.session.syncWithHost()
    const b = await device(host, genesis, admin)
    await put(b.cas, 3)
    expect(await a.session.bindTopic({ domain: 'board', topic: 'board', module: v2 })).toMatchObject({ ok: true, submitted: true })
    expect(a.session.getEngine('board').getTopicState('board')).toEqual([{ v: 1, text: 'one' }])
    expect(a.session.bindings().find(x => x.topics.includes('board'))?.initialState).toEqual([])
    // b still sees v1: its upgrade is a rebind from v1, which the log refuses instead of flipping the topic
    expect(await b.session.bindTopic({ domain: 'board', topic: 'board', module: v3 })).toMatchObject({ ok: false, code: 'AUTHORITY_REBIND_STALE' })
    // The same program with the bound initial state: nothing to submit
    expect(await a.session.bindTopic({ domain: 'board', topic: 'board', module: v2, initialState: [] })).toMatchObject({ ok: true, submitted: false })
    for (const s of [a, b]) await s.session.syncWithHost()
    expect(boundHash(b.session)).toBe(boundHash(a.session))
    expect(boundHash(a.session)).toBe(hashOf(v2))
  }, 120_000)

  it('folds a fork copy as before: seed bind, write, the parent program, then its initial state, all keeping the seeded state', async () => {
    const { host, genesis, owner, admin } = await log()
    const a = await device(host, genesis, owner)
    const [seed, parent, program, other] = [await put(a.cas, 1), await put(a.cas, 2), await put(a.cas, 3), await put(a.cas, 4)]
    expect((await a.session.bindTopic({ domain: 'board', topic: 'board', module: seed })).ok).toBe(true)
    await post(a.session, 'seed')
    await a.session.syncWithHost()
    const twin = await device(host, genesis, admin)
    await put(twin.cas, 4)
    // The parent's public binding, no initial state: a rebind
    expect(await a.session.bindTopic({ domain: 'board', topic: 'board', module: parent })).toMatchObject({ ok: true, submitted: true })
    // The parent's program with its initial state: a rebind that records the initial state, nothing re-seeded
    expect(await a.session.bindTopic({ domain: 'board', topic: 'board', module: program, initialState: { reset: true } })).toMatchObject({ ok: true, submitted: true })
    const binding = a.session.bindings().find(x => x.topics.includes('board'))
    expect([binding?.programHash, binding?.initialState]).toEqual([hashOf(program), { reset: true }])
    // A stale twin's initial-state rebind is refused like any other
    expect(await twin.session.bindTopic({ domain: 'board', topic: 'board', module: other, initialState: { stale: true } })).toMatchObject({ ok: false, code: 'AUTHORITY_REBIND_STALE' })
    await post(a.session, 'after')
    expect(a.session.getEngine('board').getTopicState('board')).toEqual([{ v: 1, text: 'seed' }, { v: 3, text: 'after' }])
    await a.session.syncWithHost()
    const cold = await device(host, genesis, owner)
    expect(stateRootOf(cold.session.getEngine('board'))).toBe(stateRootOf(a.session.getEngine('board')))
    expect(cold.session.bindings().find(x => x.topics.includes('board'))?.initialState).toEqual({ reset: true })
  }, 120_000)

  it('hydrates a populated first page and its current programs in one batch, then pulls changes normally', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'board', isDefaultDomain: true, topics: ['board', 'notes'] }] })
    const a = await device(host, genesis, owner)
    const modules = [await put(a.cas, 1), await put(a.cas, 2)]
    await a.session.bindTopics(['board', 'notes'].map((topic, i) => ({ domain: 'board', topic, module: modules[i]!, initialState: [] })))
    await post(a.session, 'first')
    await a.session.syncWithHost()
    const pulls = vi.spyOn(host, 'pullAfter')
    const content = vi.spyOn(host, 'getContent')
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const reader = await LogSession.open({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await reader.bootFromHost()
    expect(stateRootOf(reader.getEngine('board'))).toBe(stateRootOf(a.session.getEngine('board')))
    expect([pulls.mock.calls.length, content.mock.calls.length]).toEqual([0, 1])
    await post(a.session, 'second')
    await a.session.syncWithHost()
    await reader.syncWithHost()
    expect(await reader.query('board', 'board', null)).toEqual({ v: 1, size: 2 })
    expect(stateRootOf(reader.getEngine('board'))).toBe(stateRootOf(a.session.getEngine('board')))
  })

  it('bindTopics publishes content together and groups binds and rebinds in one atomic authority fact', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const [owner, writer] = [createLogIdentity(), createLogIdentity()]
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'board', isDefaultDomain: true, topics: ['board', 'notes', 'tags'] }] })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const a = await device(host, genesis, owner)
    const [v1, v2] = [await put(a.cas, 1), await put(a.cas, 2)]
    expect((await a.session.bindTopic({ domain: 'board', topic: 'board', module: v1, initialState: [] })).ok).toBe(true)
    await post(a.session, 'kept')
    const calls = new Map<string, number>()
    for (const name of ['submitAuthorityFact', 'putContent', 'holdsContent'] as const) {
      const original = host[name].bind(host) as (...args: unknown[]) => unknown
      ;(host as unknown as Record<string, unknown>)[name] = (...args: unknown[]) => { calls.set(name, (calls.get(name) ?? 0) + 1); return original(...args) }
    }
    const results = await a.session.bindTopics([
      { domain: 'board', topic: 'notes', module: v1, initialState: [] },
      { domain: 'board', topic: 'board', module: v2 },
      { domain: 'board', topic: 'tags', module: v2, initialState: [{ v: 0, text: 'seed' }] },
    ])
    expect(results.map(r => r.ok)).toEqual([true, true, true])
    expect(calls.get('submitAuthorityFact')).toBe(1)
    const ids = results.map(result => 'factId' in result ? result.factId : undefined)
    expect(ids[0]).toBeDefined()
    expect(ids).toEqual([ids[0], ids[0], ids[0]])
    expect(calls.get('holdsContent') ?? 0).toBeLessThanOrEqual(2)
    expect(results[0]).toEqual(results[2])
    expect(a.session.bindings().flatMap(b => b.topics).sort()).toEqual(['board', 'notes', 'tags'])
    expect(results[1]).toMatchObject({ ok: true, submitted: true })
    // Each runs: the rebound topic kept its state, the new ones start from theirs
    const res = await a.session.authorCommand({ domain: 'board', topic: 'tags', command: 'post', input: { text: 'more' } })
    expect(res.provisionalOutcome?.status).toBe('accepted')
    await post(a.session, 'after')
    expect(await a.session.query('board', 'board', null)).toEqual({ v: 2, size: 2 })
    expect(await a.session.query('board', 'tags', null)).toEqual({ v: 2, size: 2 })
    // Asked again: nothing new is bound, nothing submitted
    calls.clear()
    const again = await a.session.bindTopics([{ domain: 'board', topic: 'notes', module: v1, initialState: [] }, { domain: 'board', topic: 'board', module: v2 }])
    expect(again.every(r => r.ok)).toBe(true)
    expect(calls.get('submitAuthorityFact') ?? 0).toBe(0)

    // A writer may not bind: the one fact carrying both is refused, and neither is bound
    const w = await device(host, genesis, writer)
    const refused = await w.session.bindTopics([
      { domain: 'board', topic: 'x1', module: v1, initialState: [] },
      { domain: 'board', topic: 'x2', module: v1, initialState: [] },
    ])
    expect(refused.map(r => r.ok)).toEqual([false, false])
    expect(refused[0]).toEqual(refused[1])
    await w.session.syncWithHost()
    expect(w.session.bindings().flatMap(b => b.topics).sort()).toEqual(['board', 'notes', 'tags'])
  })

  it('refuses to open a session on a genesis that is not the log\'s, GENESIS_INVALID', async () => {
    const { genesis, owner } = await log()
    const other = { ...genesis, createdAtMs: genesis.createdAtMs + 1 }
    expect(() => new LogSession({ logId: genesis.logId, identity: owner, domains: genesis.domains, genesis: other })).toThrow(/GENESIS_INVALID/u)
    expect(() => new LogSession({ logId: genesis.logId, identity: owner, domains: genesis.domains, genesis })).not.toThrow()
  })
})

describe('the interpreter a binding runs under', () => {
  it('a topic rebound to another interpreter build has its writes refused as vm:module_rejected; rebound to QuickJS it runs again, and a rotated entry leaves the binding on its ref', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'board', isDefaultDomain: true, topics: ['board'] }] })
    const a = await device(host, genesis, owner)
    const v1 = await put(a.cas, 1)
    const other = programRef(utf8('another reducer runtime build'))
    expect((await a.session.bindTopic({ domain: 'board', topic: 'board', module: v1, initialState: [] })).ok).toBe(true)
    const binding = () => a.session.bindings().find(b => b.topics.includes('board'))
    expect(binding()).toMatchObject({ interpreter: DEFAULT_INTERPRETER, interpreterRef: QUICKJS_INTERPRETER_REF })
    await post(a.session, 'one')
    expect((await a.session.submitAuthority([
      { relation: 'registry_entry', registry: 'interpreter', name: 'other-js', ref: other, profile: REDUCER_SANDBOX_PROFILE },
      { relation: 'domain_uses', domain: 'board', uses: [...STANDARD_USES, 'other-js'].sort() },
    ])).ok).toBe(true)
    // The same module under another interpreter is another program: its writes are refused here
    expect(await a.session.rebindTopic({ topic: 'board', module: v1, interpreter: 'other-js' })).toMatchObject({ ok: true, submitted: true })
    expect(binding()).toMatchObject({ interpreter: 'other-js', interpreterRef: other, revision: 1 })
    const refused = await a.session.authorCommand({ domain: 'board', topic: 'board', command: 'post', input: { text: 'two' } })
    expect(refused.provisionalOutcome).toMatchObject({ status: 'rejected', reason: expect.stringMatching(/^vm:module_rejected: interpreter other-js /u) })
    // The nearest accepted write: back under QuickJS the topic runs, its state kept
    expect(await a.session.rebindTopic({ topic: 'board', module: v1 })).toMatchObject({ ok: true, submitted: true })
    await post(a.session, 'three')
    // Rotating the QuickJS entry moves no binding: the topic keeps the ref it resolved to
    expect((await a.session.submitAuthority([{ relation: 'registry_entry', registry: 'interpreter', name: DEFAULT_INTERPRETER, ref: other, profile: REDUCER_SANDBOX_PROFILE }])).ok).toBe(true)
    await post(a.session, 'four')
    expect(binding()?.interpreterRef).toBe(QUICKJS_INTERPRETER_REF)
    expect(a.session.getEngine('board').getTopicState('board')).toEqual([{ v: 1, text: 'one' }, { v: 1, text: 'three' }, { v: 1, text: 'four' }])
  }, 120_000)
})
