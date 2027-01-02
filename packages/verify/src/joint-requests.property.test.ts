/**
 * What a device made without a service goes to it in one request (`LogSession.publishTogether`, and a sync by itself). Over random schedules of
 * changes of the authority, public and private writes, refusals, lost answers, connections that are away and reopened stores, the log ends as it
 * does for a device whose service takes each of them only by itself: a reader who never took part finds every write there once, in the order made.
 */
import { expect, it } from 'vitest'
import * as fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession, LogService, buildLogGenesis, createLog, createLogIdentity, groupEpoch, type LogServiceApi } from '@chronolog/peer-session'

const GROUP = 'c5'.repeat(32), LIST = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
type Answer = 'whole' | 'refuses' | 'lost' | 'away'
type Step =
  | { readonly kind: 'write'; readonly to: 'a' | 'b' }
  | { readonly kind: 'bind' }
  | { readonly kind: 'admit' }
  | { readonly kind: 'sync'; readonly answer: Answer; readonly asked: boolean }
  | { readonly kind: 'reopen' }

const step: fc.Arbitrary<Step> = fc.oneof(
  { weight: 5, arbitrary: fc.record({ kind: fc.constant('write' as const), to: fc.constantFrom<'a' | 'b'>('a', 'b') }) },
  { weight: 2, arbitrary: fc.record({ kind: fc.constant('bind' as const) }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant('admit' as const) }) },
  { weight: 4, arbitrary: fc.record({ kind: fc.constant('sync' as const), answer: fc.constantFrom<Answer>('whole', 'refuses', 'lost', 'away'), asked: fc.boolean() }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant('reopen' as const) }) },
)

/** `together`: whether the service takes several entries of the authority and of domains in one request. */
async function run(steps: readonly Step[], begins: boolean, together: boolean) {
  const clock = { t: 1_000_000 }, now = () => clock.t, key = new Uint8Array(32).fill(5), ann = createLogIdentity(), reader = createLogIdentity()
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now }), taken = { joint: 0 }
  const settings = { creator: ann, createdAtMs: clock.t, initialGroups: [groupEpoch(GROUP, key)], settings: { b: { readers: { group: GROUP } } } }
  const { voterId, issuerPublicKeyHex } = service.info(), first = buildLogGenesis(settings, { voterId, issuerPublicKeyHex })
  const genesis = begins ? first.genesis : await createLog(service, settings)
  let answer: Answer = 'whole'
  const host = new Proxy(service, { get(target, name) {
    const value = Reflect.get(target, name) as unknown
    if (typeof value !== 'function') return value
    const call = (value as (...given: unknown[]) => unknown).bind(target)
    return async (...given: unknown[]) => {
      if (answer === 'away') throw new TypeError('fetch failed')
      const joint = name === 'submitTogether' || (name === 'openLog' && ((given[0] as { entries?: readonly unknown[] }).entries?.length ?? 0) > first.entries.length)
      if (joint && (!together || answer === 'refuses')) throw new Error('FORBIDDEN: each by itself')
      const out = await call(...given)
      if (joint) taken.joint++
      if (answer === 'lost' && (joint || name === 'submitEntries' || name === 'openLog')) throw new TypeError('fetch failed')
      return out
    }
  } }) as unknown as LogServiceApi
  const store = new MemoryBytesStore()
  const module = `cas:sha256-${await new ContentAddressedStore({ store }).put(utf8(LIST), [], 'public')}`
  const open = async () => {
    const app = await LogApplicationSession.open({ genesis, ...(begins ? { begins: first.entries } : {}), identity: ann, host, store, syncIntervalMs: 0, now, deferSync: true, checkpoints: { publishEvery: 0 } })
    app.setOnline(false)
    app.session.setGroupKey(GROUP, key)
    return app
  }
  let app = await open()
  const made: Record<'a' | 'b', string[]> = { a: [], b: [] }, bound: string[] = []
  const bind = async (topic: string) => { expect(await app.session.bindTopic({ topic, module, initialState: [] })).toMatchObject({ ok: true }); bound.push(topic) }
  try {
    for (const topic of ['a', 'b']) await bind(topic)
    await app.admit({ key: reader.id, gives: [{ may: ['role:reader'] }] })
    for (const [i, s] of [...steps, { kind: 'reopen' as const }].entries()) {
      clock.t += 1
      if (s.kind === 'write') { made[s.to].push(`w${i}`); await app.write(s.to, 'add', `w${i}`) }
      else if (s.kind === 'bind') await bind(`more-${i}`)
      else if (s.kind === 'admit') await app.admit({ key: createLogIdentity().id, gives: [{ may: ['role:writer'] }] })
      else if (s.kind === 'reopen') { await app.close(); app = await open() }
      else {
        answer = s.answer
        if (s.asked) { app.session.setOnline(true); await app.session.publishTogether().catch(() => 0) }
        app.setOnline(true)
        await app.sync().catch(() => undefined)
        app.setOnline(false)
        answer = 'whole'
      }
    }
    app.setOnline(true)
    await expect.poll(async () => { await app.sync(); return app.session.pendingCount }, { timeout: 20_000, interval: 5 }).toBe(0)
    const fresh = await LogApplicationSession.open({ genesis, identity: reader, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { trust: 'none', publishEvery: 0 } })
    try {
      fresh.session.setGroupKey(GROUP, key)
      await fresh.caughtUp()
      const topics = [...fresh.session.authority!.latest().registers.bindings.keys()].filter(topic => bound.includes(topic)).sort()
      return { made, seen: { a: await fresh.query<string[]>('a', null), b: await fresh.query<string[]>('b', null) }, topics, bound: [...bound].sort(), people: fresh.members().length, joint: taken.joint }
    } finally { await fresh.close() }
  } finally { await app.close() }
}

it('one request for all that waits leaves the log as one for each does', async () => {
  let joint = 0
  await fc.assert(fc.asyncProperty(fc.array(step, { minLength: 1, maxLength: 9 }), fc.boolean(), async (steps, begins) => {
    const [whole, single] = await Promise.all([run(steps, begins, true), run(steps, begins, false)])
    for (const { made, seen, topics, bound } of [whole, single]) { expect(seen).toEqual(made); expect(topics).toEqual(bound) }
    expect([whole.seen, whole.topics, whole.people]).toEqual([single.seen, single.topics, single.people])
    expect(single.joint).toBe(0)
    joint += whole.joint
  }), { numRuns: 25 })
  expect(joint).toBeGreaterThan(10)
}, 240_000)
