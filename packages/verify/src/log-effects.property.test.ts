/**
 * Layer 3: the page log's effects and binding configs.
 *
 * 1. Exactly once across crash and replay. Random runs of payment requests that count once (some retried under
 *    the same name, so signed again as new writes), release requests (some repeated), syncs,
 *    delivery passes whose sink loses its reply after committing or whose device crashes and
 *    reopens from its store, and replicas that rebuild the log from the service: once every release
 *    is final and delivery runs to quiescence, the sink applied each released request exactly once
 *    (its balance is the sum of the distinct requests' amounts, one receipt per effect), every
 *    effect is released with the same record on every replica, and a retried request never names
 *    a second effect.
 * 2. Config replica parity. A binding's config is part of its program: random JSON configs (key
 *    order aside) give one program hash per distinct value, and a replica that folds the log from
 *    the service binds the same program and reaches the same state as the device that wrote it.
 */
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession, LogService, QUICKJS_INTERPRETER_REF, admitPrincipal, createLog, createLogIdentity, bindingProgramHash, stateRootOf } from '@chronolog/peer-session'
import { bindLogEffects, createTransactionalEffectSink, effectPayloadDigest, type EffectSink } from '@chronolog/peer-session/effects'

const PAYMENTS = `export default {
  reduce(state, tx, ctx) {
    const s = state && state.intentions ? state : { intentions: {} };
    const id = ctx.effectId('pay');
    if (s.intentions[id]) return { ok: true, state: s };
    return { ok: true, state: { intentions: { ...s.intentions, [id]: { id, topic: 'payments', payload: { amount: tx.payload.amount, request: tx.payload.request } } } } };
  },
  query(state, input) {
    if (input && input.query === 'intention') return (state && state.intentions && state.intentions[input.arguments.effectId]) || null;
    return state;
  },
};`

type Intention = { readonly id: string; readonly payload: { readonly amount: number; readonly request: string } }

const step = fc.oneof(
  fc.record({ kind: fc.constant('pay' as const), request: fc.integer({ min: 0, max: 3 }), resign: fc.boolean() }),
  fc.record({ kind: fc.constant('release' as const), request: fc.integer({ min: 0, max: 3 }) }),
  fc.record({ kind: fc.constant('sync' as const) }),
  fc.record({ kind: fc.constant('deliver' as const), fault: fc.constantFrom('none', 'lost-reply', 'crash-before', 'restart') }),
)

describe('page-log effects and binding configs (Layer 3)', () => {
  it('delivers each released request exactly once across lost replies, crashes, retries and replicas', async () => {
    await fc.assert(fc.asyncProperty(fc.array(step, { minLength: 4, maxLength: 12 }), async steps => {
      // The owner anchors the log: its syncs list what it holds, and a write is final once a sync
      // signs past its window (a minute; a whole run advances the clock by far less)
      let ms = Date.now()
      const now = () => ms
      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
      const owner = createLogIdentity()
      const genesis = await createLog(host, { creator: owner, finality: { signers: { roles: ['owner'] }, quietMs: 60_000, intervalMs: 0 }, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['payments'] }] })
      const device = new MemoryBytesStore()
      const open = () => LogApplicationSession.open({ genesis, identity: owner, host, store: device, now, syncIntervalMs: 0 })
      let app = await open()
      await app.sync()
      const module = `cas:sha256-${await app.cas.put(utf8(PAYMENTS), [], 'public')}`
      expect((await app.session.bindTopic({ domain: 'app', topic: 'payments', module, initialState: { intentions: {} } })).ok).toBe(true)
      await bindLogEffects(app, { format: 'chronolog-effect-program/v1', source: { topic: 'payments', query: 'intention' }, capability: 'administrator', destinations: ['ledger'] })
      await app.sync()

      const sinkStore = new MemoryBytesStore()
      const applied = new Map<string, number>()
      const ledger = (session: LogApplicationSession) => createTransactionalEffectSink({ store: sinkStore, session, destination: 'ledger', initialState: 0,
        transition: (state, payload) => {
          const p = payload as { amount: number; request: string }
          applied.set(p.request, (applied.get(p.request) ?? 0) + 1)
          return { state: (state as number) + p.amount, result: null }
        } })
      const intentions = async () => Object.values((await app.query<{ intentions: Record<string, Intention> }>('payments', null)).intentions)
      const paid = new Set<number>()
      const released = new Set<number>()
      let at = 0
      for (const s of steps) {
        ms += 20
        if (s.kind === 'pay') {
          if (s.resign && paid.has(s.request)) {
            // Signed again: a new write of the same request, which the domain counts once
            await app.session.authorCommand({ domain: 'app', topic: 'payments', command: 'pay', input: { amount: s.request + 1, request: `pay-${s.request}` }, request: app.session.requestNamed(`pay-${s.request}`, null), authorTimeMs: app.session.nowMs() + ++at })
          } else {
            await app.write('payments', 'pay', { amount: s.request + 1, request: `pay-${s.request}` }, { once: { name: `pay-${s.request}`, ends: null } })
          }
          paid.add(s.request)
        } else if (s.kind === 'release') {
          const intention = (await intentions()).find(i => i.payload.request === `pay-${s.request}`)
          if (intention === undefined) continue
          await app.effects().request({ effectId: intention.id, payloadDigest: effectPayloadDigest(intention.payload), destination: 'ledger' })
          released.add(s.request)
        } else if (s.kind === 'sync') {
          await app.sync()
        } else {
          const sink = ledger(app)
          let faulty: EffectSink = sink
          if (s.fault === 'lost-reply') {
            faulty = { contract: sink.contract, lookup: r => sink.lookup(r), dispatch: async r => { await sink.dispatch(r); throw new Error('connection reset') } }
          } else if (s.fault === 'crash-before') {
            faulty = { contract: sink.contract, lookup: r => sink.lookup(r), dispatch: () => Promise.reject(new Error('crashed before sending')) }
          }
          await app.deliverEffects({ sink: faulty })
          if (s.fault === 'restart') {
            await app.close()
            app = await open()
          }
        }
      }
      // Quiescence: the owner lists every write inside its window, then signs past the windows, so
      // everything is final; delivery passes until nothing is left
      await app.sync()
      // The window, and the voters' step after it
      ms += 64_000
      await app.sync()
      for (let i = 0; i < 4; i++) await app.deliverEffects({ sink: ledger(app) })
      const all = await intentions()
      expect(new Set(all.map(i => i.payload.request)).size).toBe(all.length)
      expect(all.length).toBe(paid.size)
      const expected = [...released].map(r => `pay-${r}`).sort()
      expect([...applied.keys()].sort()).toEqual(expected)
      for (const count of applied.values()) expect(count).toBe(1)
      expect(await ledger(app).readState()).toBe([...released].reduce((sum, r) => sum + r + 1, 0))

      // A replica from the service releases the same records
      const replica = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), now, syncIntervalMs: 0 })
      await replica.sync()
      const mine = await app.effects().releases({ limit: 256 })
      const theirs = await replica.effects().releases({ limit: 256 })
      expect(mine.kind).toBe('final')
      expect(theirs.kind === 'final' && theirs.releases.map(r => r.id)).toEqual(mine.kind === 'final' && mine.releases.map(r => r.id))
      await replica.close()
      await app.close()
    }), { numRuns: 12 })
  }, 600_000)

  it('a config is part of its program: one hash per value, and replicas bind and fold it alike', async () => {
    const json = fc.letrec(tie => ({
      value: fc.oneof({ depthSize: 'small' }, fc.constant(null), fc.boolean(), fc.integer(), fc.string({ maxLength: 8 }),
        fc.array(tie('value'), { maxLength: 3 }), fc.dictionary(fc.stringMatching(/^[a-z]{1,6}$/u), tie('value'), { maxKeys: 3 })),
    })).value
    const base = { module: `cas:sha256-${'a'.repeat(64)}`, exportName: 'default', imports: {}, builtins: {}, interpreterRef: QUICKJS_INTERPRETER_REF }
    const reorder = (v: unknown): unknown => Array.isArray(v) ? v.map(reorder)
      : v !== null && typeof v === 'object' ? Object.fromEntries(Object.entries(v).reverse().map(([k, x]) => [k, reorder(x)])) : v
    await fc.assert(fc.asyncProperty(json, json, async (a, b) => {
      const ha = bindingProgramHash({ ...base, config: a }), hb = bindingProgramHash({ ...base, config: b })
      expect(bindingProgramHash({ ...base, config: reorder(a) })).toBe(ha)
      expect(ha === hb).toBe(sortedJson(a) === sortedJson(b))
    }), { numRuns: 200 })

    const PROGRAM = `export default {
      reduce(state, tx, ctx) { const s = Array.isArray(state) ? state : []; return { ok: true, state: [...s, { n: tx.payload.n, config: ctx.config }] }; },
      query(state, input, ctx) { return ctx.config; },
    };`
    await fc.assert(fc.asyncProperty(fc.array(json, { minLength: 1, maxLength: 3 }), fc.array(fc.integer({ min: 0, max: 9 }), { minLength: 1, maxLength: 4 }), async (configs, writes) => {
      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const owner = createLogIdentity(), reader = createLogIdentity()
      const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['t'] }] })
      await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: reader.id, role: 'reader' })
      const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      await app.sync()
      const module = `cas:sha256-${await app.cas.put(utf8(PROGRAM), [], 'public')}`
      for (const [i, config] of configs.entries()) {
        expect((await app.session.bindTopic({ domain: 'app', topic: 't', module, initialState: [], config })).ok).toBe(true)
        for (const n of writes) await app.write('t', 'add', { n: n + i * 10 })
        expect(await app.query('t', null)).toEqual(normalize(config))
      }
      await app.sync()
      const replica = await LogApplicationSession.open({ genesis, identity: reader, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      await replica.sync()
      expect(replica.session.programOf('app', 't')!.hash).toBe(app.session.programOf('app', 't')!.hash)
      expect(replica.topic('t')).toEqual(app.topic('t'))
      expect(stateRootOf(replica.session.getEngine('app'))).toBe(stateRootOf(app.session.getEngine('app')))
      await replica.close()
      await app.close()
    }), { numRuns: 5 })
  }, 600_000)
})

/** A config as the program sees it: `null` is no config. */
function normalize(v: unknown): unknown {
  return v === undefined ? null : JSON.parse(JSON.stringify(v)) as unknown
}

/** JSON with object keys sorted: equal values, equal text. */
function sortedJson(v: unknown): string {
  return JSON.stringify(v, (_k, x: unknown) => x !== null && typeof x === 'object' && !Array.isArray(x)
    ? Object.fromEntries(Object.entries(x).sort(([p], [q]) => (p < q ? -1 : p > q ? 1 : 0))) : x)
}
