import { handIn, give, given } from './entries.fixture.js'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { admitAs, createAuthorityEntry, domainFactKey, signHostRequest } from './datalog-authority.js'
import { LogApplicationSession } from './log-application.js'
import { LogService, createLog, createLogIdentity, generateEpochKey, groupEpoch, type DomainLogGenesis, type LogPrincipalIdentity, type LogServiceApi } from './log-session.js'
import type { DomainOptions } from './log-session-types.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { sequencerPolicy } from './settled-sequence.js'

/**
 * What a log does with content it no longer wants handed out (docs/FINALITY.md#bans-and-withdrawal):
 * `withdraw` where author times order a domain, `hide` where batches do. Hidden content leaves the
 * service and the links; the fact's id, its place and what it did to the state stay on every device.
 */
// Keeps the length alone, so nothing of an input stays in the state
const LENGTHS = `export default {
  reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload.text.length] } },
  query(state) { return state }
}`
const GROUP = '7'.repeat(64), KEY = generateEpochKey()
const SLACK = 1_000, WINDOW = 1_000
const FINALITY = { signers: { roles: ['owner'] }, quietMs: SLACK, intervalMs: 0 } as const

async function page(domain: Partial<DomainOptions> | 'authored' = {}) {
  const sealed = domain !== 'authored' && domain.privacy !== undefined
  const clock = { ms: 1_700_000_000_000 }, now = () => clock.ms
  const owner = createLogIdentity(), writer = createLogIdentity()
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const genesis: DomainLogGenesis = await createLog(service, {
    creator: owner, creatorAccountId: 'acct:owner', createdAtMs: clock.ms, finality: FINALITY,
    initialAuthority: admitAs(writer.publicKeyHex, 'writer'),
    ...(sealed ? { initialGroups: [groupEpoch(GROUP, KEY)] } : {}),
    domains: [{
      domain: 'notes', isDefaultDomain: true, topics: ['list'],
      ...(domain === 'authored' ? {} : { finality: sequencerPolicy(orderingKeyOf(owner).publicKeyHex, { windowMs: WINDOW, intervalMs: 0 }), ...domain }),
    }],
  })
  const open = async (identity: LogPrincipalIdentity, extra: { host?: LogServiceApi; trust?: 'none' } = {}) => {
    const a = await LogApplicationSession.open({
      genesis, identity, orderingKey: orderingKeyOf(identity), host: extra.host ?? service, store: new MemoryBytesStore(), now, syncIntervalMs: 0,
      ...(extra.trust !== undefined ? { checkpoints: { trust: extra.trust } } : {}),
    })
    if (sealed) a.session.setGroupKey(GROUP, KEY)
    return a
  }
  const app = await open(owner)
  await app.sync()
  const module = `cas:sha256-${await app.cas.put(utf8(LENGTHS), [], 'public')}`
  expect(await app.session.bindTopic({ domain: 'notes', topic: 'list', module, initialState: [] })).toMatchObject({ ok: true })
  /** Let the windows pass, so that what was written settles. */
  const settle = async (...apps: LogApplicationSession[]) => {
    for (let i = 0; i < 3; i++) { clock.ms += WINDOW + 10; for (const a of [app, ...apps]) await a.sync() }
  }
  const write = async (a: LogApplicationSession, text: string, resource?: string) => {
    clock.ms += 10
    const op = await a.write('list', 'add', { text, ...(resource !== undefined ? { resource: `cas:sha256-${resource}` } : {}) })
    await a.sync()
    return op.id
  }
  const state = (a: LogApplicationSession) => a.session.getEngine('notes').getTopicState('list')
  const entries = async () => (await service.pullAfter(genesis.logId, 'notes', '', { limit: 100,
    ...(sealed ? { reader: signHostRequest({ to: service.address, action: 'read', logId: genesis.logId, body: null, issuedAtMs: clock.ms, signer: owner }) } : {}) })).entries
  const stored = async (id: string) => (await entries()).find(e => e.id === id)
  const listed = (a: LogApplicationSession) => a.session.finalCommands('notes', { limit: 100 }).map(c => [c.factId, c.hidden === true, c.parts[0]?.outcome, (c.parts[0] as { input?: { text: string } }).input?.text])
  return { clock, now, owner, writer, service, genesis, open, app, settle, write, state, entries, stored, listed }
}

/** The service's calls that hand out entries. */
const SERVES = new Set(['boot', 'pullAfter', 'entriesNamed'])
/** `answer` without the entry `id`, in whichever of its lists. */
const without = (answer: unknown, id: string): unknown =>
  Array.isArray(answer) ? answer.filter(e => (e as { id?: string } | null)?.id !== id).map(e => without(e, id))
    : answer !== null && typeof answer === 'object' && Object.getPrototypeOf(answer) === Object.prototype ? Object.fromEntries(Object.entries(answer).map(([k, v]) => [k, without(v, id)]))
      : answer

/** `whenFinal` returns, in a test whose clock stands still. */
const isFinal = (a: LogApplicationSession) => a.whenFinal('notes', { signal: AbortSignal.timeout(5_000) })

describe('hidden content', () => {
  it('leaves the service and the links, while the fact keeps its place, its outcome and what it did', async () => {
    const { service, genesis, writer, open, app, settle, write, state, stored, listed } = await page()
    const w = await open(writer)
    await w.sync()
    const blob = await app.cas.put(utf8('an attachment'), [], 'public')
    const x = await write(app, 'x marks it', blob), y = await write(app, 'yy')
    await settle(w)
    expect([state(app), state(w)]).toEqual([[10, 2], [10, 2]])
    expect((await service.getContent(genesis.logId, [blob])).absent).toEqual([])
    const head = app.session.finality('notes').sequence!, count = app.session.finality('notes').finalCount

    await app.hide([x])
    expect((await stored(x))!.entry).toBeUndefined()
    expect((await stored(y))!.entry).toBeDefined()
    expect((await service.getContent(genesis.logId, [blob])).absent).toEqual([blob])
    await w.sync()
    for (const a of [app, w]) {
      expect(listed(a)).toEqual([[x, true, 'accepted', undefined], [y, false, 'accepted', 'yy']])
      expect(state(a)).toEqual([10, 2])
      expect(a.session.finality('notes')).toMatchObject({ finalCount: count, sequence: { height: head.height, head: head.head } })
      expect([a.session.factStatus('notes', x), a.session.unfinalFacts('notes')]).toEqual(['final', 0])
      expect((await given(a.session, 'notes', [x, y])).map(f => f.said.id)).toEqual([y])
      await expect(a.session.exportHistory({ factIds: [x] })).rejects.toThrow(/LOG_HISTORY_NOT_HELD/u)
      const exported = await a.session.exportHistory({ factIds: [y] })
      expect(JSON.stringify(exported, (_k, v: unknown) => v instanceof Uint8Array ? Buffer.from(v).toString('utf8') : typeof v === 'bigint' ? String(v) : v)).not.toContain('x marks it')
    }

    // A new device goes on from the checkpoint past it: the same state, and nothing left to wait for
    const n = await open(createLogIdentity())
    await n.caughtUp()
    expect(state(n)).toEqual([10, 2])
    expect(n.session.checkpointBaseOf('notes')).toMatchObject({ entryCount: 2 })
    expect(n.session.unfinalFacts('notes')).toBe(0)
    await isFinal(n)
    const z = await write(app, 'zzz')
    await settle(w, n)
    expect([state(app), state(w), state(n)]).toEqual([[10, 2, 3], [10, 2, 3], [10, 2, 3]])
    expect(n.session.factStatus('notes', z)).toBe('final')
    await isFinal(n)
    await Promise.all([app.close(), w.close(), n.close()])
  }, 60_000)

  it('is not folded without its body: a device that starts from no checkpoint says what it lacks', async () => {
    const { open, app, settle, write, state } = await page()
    const x = await write(app, 'x')
    await write(app, 'yy')
    await settle()
    await app.hide([x])
    const replaying = await open(createLogIdentity(), { trust: 'none' })
    await replaying.sync().catch(() => undefined)
    expect(state(replaying) ?? []).toEqual([])
    expect(replaying.session.prunedBehind()).toEqual(['notes'])
    expect(replaying.status.syncError).toMatch(/^HISTORY_PRUNED/u)
    await Promise.all([app.close(), replaying.close()])
  }, 60_000)

  it('a device that settled the batch before one of its facts came goes on, whether the fact still comes or its content was hidden', async () => {
    for (const outcome of ['comes', 'hidden'] as const) {
      const { service, open, app, settle, write, state, listed } = await page()
      const x = await write(app, 'x')
      await write(app, 'yy')
      await settle()
      // The device's service keeps `x` back at first
      let kept = true
      const host = new Proxy(service, { get(target, key) {
        const value = Reflect.get(target, key) as unknown
        if (typeof value !== 'function') return value
        return async (...args: unknown[]): Promise<unknown> => {
          const answer = await (value as (...a: unknown[]) => unknown).apply(target, args)
          return kept && SERVES.has(String(key)) ? without(answer, x) : answer
        }
      } }) as unknown as LogServiceApi
      const n = await open(createLogIdentity(), { host, trust: 'none' })
      await n.sync()
      expect(n.session.finality('notes').sequence!.waiting).toMatchObject({ kind: 'facts', missing: [x] })
      expect(n.session.finalCommands('notes')).toEqual([])
      if (outcome === 'hidden') await app.hide([x])
      kept = false
      if (outcome === 'comes') {
        // A peer brings what the service left out
        const facts = await given(app.session, 'notes', [x])
        await give(n.session, 'notes', facts)
        await n.sync()
        expect(state(n)).toEqual([1, 2])
        expect(listed(n)).toEqual(listed(app))
        expect([n.session.factStatus('notes', x), n.session.unfinalFacts('notes')]).toEqual(['final', 0])
        await isFinal(n)
      } else {
        await n.sync().catch(() => undefined)
        expect(n.session.prunedBehind()).toEqual(['notes'])
        expect(state(n)).not.toEqual([1, 2])
        // One that starts from checkpoints is brought past it
        const m = await open(createLogIdentity(), { host })
        await m.caughtUp()
        expect(state(m)).toEqual([1, 2])
        expect(m.session.unfinalFacts('notes')).toBe(0)
        await isFinal(m)
        await m.close()
      }
      await Promise.all([app.close(), n.close()])
    }
  }, 60_000)

  it('keeps nobody\'s write out: a fact is hidden only once a batch settled it, and only where a batch did', async () => {
    const { clock, service, genesis, owner, writer, app, open, settle, write, stored } = await page()
    // The device that orders the domain hears of it over a link, and gives no batch before it syncs
    const w = await open(writer)
    await w.sync()
    const x = await write(w, 'x')
    await give(app.session, 'notes', await given(w.session, 'notes', [x]))
    await expect(app.hide([x])).rejects.toThrow(/HIDE_NOT_SETTLED/u)
    await expect(app.withdraw([x])).rejects.toThrow(/AUTHORITY_WITHDRAW_ORDERED/u)
    // A moderator that names a height that did not settle it takes nothing from the service
    const forced = createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: clock.ms += 1, assertions: [{ relation: 'hide', domain: 'notes', height: 1, factIds: [x] }] })
    expect(await handIn(service, genesis.logId, { domain: 'authority', ...forced })).toMatchObject({ ok: true })
    expect((await stored(x))!.entry).toBeDefined()
    // Once the batch at that height settles it, the content goes
    await settle()
    const height = app.session.settledHeight('notes', [x])
    expect(height).toBe(1)
    expect((await stored(x))!.entry).toBeUndefined()
    await Promise.all([app.close(), w.close()])

    const authored = await page('authored')
    const y = await authored.write(authored.app, 'y')
    await authored.settle()
    await expect(authored.app.hide([y])).rejects.toThrow(/AUTHORITY_HIDE_UNORDERED/u)
    await authored.app.close()
  }, 60_000)

  it('goes from the sealed entries of a private domain too, by the ids the service knows them by', async () => {
    const { writer, open, app, settle, write, state, entries, listed } = await page({ privacy: { content: { group: GROUP } } })
    const w = await open(writer)
    await app.sync()
    await w.sync()
    const x = await write(app, 'x marks it'), y = await write(app, 'yy')
    await settle(w)
    expect([state(app), state(w)]).toEqual([[10, 2], [10, 2]])
    await app.hide([x])
    expect((await entries()).map(e => e.entry !== undefined)).toEqual([false, true])
    await w.sync()
    for (const a of [app, w]) {
      expect(listed(a)).toEqual([[x, true, 'accepted', undefined], [y, false, 'accepted', 'yy']])
      expect(a.session.authority!.latest().registers.hidden.get(domainFactKey('notes', x))).toBe(a.session.settledHeight('notes', [x]))
    }
    await settle(w)
    for (const a of [app, w]) {
      const { hidden, withdrawn } = a.session.takenBack('notes')
      expect([hidden.has(x), hidden.has(y), withdrawn.size]).toEqual([true, false, 0])
    }
    await Promise.all([app.close(), w.close()])
  }, 60_000)

  it('a copy that was away learns from one list which of its rows are to go, once that is final', async () => {
    const { writer, open, app, settle, write, state, listed } = await page('authored')
    const copy = await open(writer)
    const x = await write(app, 'x'), y = await write(app, 'yy')
    await settle(copy)
    expect(listed(copy).map(c => c[0])).toEqual([x, y])
    // While the copy is away: one withdrawn, and more written since
    await app.withdraw([x])
    expect(app.session.takenBack('notes').withdrawn.size).toBe(0)
    const seen: number[] = [], stop = app.session.onChange(() => { seen.push(app.session.takenBack('notes').withdrawn.size) })
    const z = await write(app, 'zzz')
    await settle()
    stop()
    // Whoever asks on each change misses none
    expect(seen.at(-1)).toBe(1)
    await copy.sync()
    // A device that starts from the checkpoint made since never held the withdrawn fact, and names it too
    const fresh = await open(writer)
    await fresh.caughtUp()
    for (const a of [app, copy]) expect(listed(a).map(c => c[0])).toEqual([y, z])
    expect(state(fresh)).toEqual([2, 3])
    for (const a of [app, copy, fresh]) {
      expect([...a.session.takenBack('notes').withdrawn]).toEqual([x])
      expect(a.session.takenBack('notes').hidden.size).toBe(0)
    }
    expect(() => app.session.takenBack('nowhere')).toThrow(/SESSION_UNKNOWN_DOMAIN/u)
    await Promise.all([app.close(), copy.close(), fresh.close()])
  }, 60_000)
})
