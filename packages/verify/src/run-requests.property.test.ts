import { afterAll, describe, expect, it, onTestFinished } from 'vitest'
import * as fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { CAS_BUILTIN_ID, createInProcessSandbox, CRYPTO_BUILTIN_ID, QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { admitPrincipal, createLog, createLogIdentity, LogApplicationSession, LogService, LogSession, notaryPolicy, stateRootOf, type LogPrincipalIdentity } from '@chronolog/peer-session'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { runRequestId, type RunRequest } from '../../derivations/src/runs.js'
import type { ReducerOutcome } from '../../materializer/src/reducer-types.js'
import { mayAll } from '../../materializer/src/who-may.fixture.js'

/**
 * Layer 3: runs that somebody else makes, in `chronolog/builders` (docs/DERIVATIONS.md "Runs that somebody else makes"). First the real program in its
 * sandbox against a second writing of what the document says, on random commands with dates in any order. That one shares nothing with
 * packages/derivations/src/execution-rules.ts. Then whole logs: what a voter closed stays closed, and every device comes to the same state.
 */
const MINUTE = 60_000, DAY = 1_440 * MINUTE, START = 1_800_000_000_000, KEY = Buffer.alloc(1_184, 7).toString('base64')
const ref = (c: string) => `cas:sha256-${c.repeat(64)}`
const gave = (n: number, units = 5) => String(n).repeat(64) + units.toString(16).padStart(16, '0')
const requestTo = (executor: string, n: number, work = ref('1')): RunRequest => ({ format: 'chronolog-run-request/v1', run: n.toString(16).padStart(64, '0'), work, sealed: true, maxFuel: 100, runs: { mode: 'trusted', executor } })

// ---------------------------------------------------------------------------
// The second writing
// ---------------------------------------------------------------------------

const PEOPLE = ['ann', 'bob', 'eve', 'fay', 'cas', 'dan', 'gus'] as const
type Who = typeof PEOPLE[number]
const idOf = (who: Who) => (PEOPLE.indexOf(who) + 1).toString(16).repeat(64)
/** Eve and Fay run things. Cas, Dan and Gus verify. Each request is to one of the two. */
const EXECUTORS = ['eve', 'fay'] as const, VERIFIERS: readonly Who[] = ['cas', 'dan', 'gus']
const WINDOW = 2 * MINUTE, REQUESTS = [0, 1, 2], executorOf = (n: number): Who => EXECUTORS[n % 2]!

type Step = { readonly who: Who; readonly n: number; readonly atMs: number } & (
  | { readonly kind: 'request'; readonly forMs: number; readonly fuel: number }
  | { readonly kind: 'claim'; readonly out: number; readonly units: number; readonly mode: string }
  | { readonly kind: 'refuse' | 'missing' | 'show' }
  | { readonly kind: 'challenge' | 'vote'; readonly out: number }
)
interface Told { readonly by: Who; readonly out: string; readonly units: number; readonly atMs: number; until: number; question: 'never' | 'waiting' | 'answered'; dispute: null | { readonly by: Who; readonly out: string; readonly votes: Map<Who, string>; verdict: string | null } }
interface Asked { readonly by: Who; readonly deadline: number; refused: boolean; claim: Told | null }

class Second {
  readonly asked = new Map<number, Asked>()
  readonly bad = new Set<Who>()
  /** The code it is refused with, or null. */
  take(s: Step): string | null {
    const r = this.asked.get(s.n), c = r?.claim ?? null, executor = executorOf(s.n)
    switch (s.kind) {
      case 'request': {
        if (this.bad.has(s.who)) return 'signer_distrusted'
        if (this.bad.has(executor)) return 'executor_distrusted'
        if (s.fuel > 100) return 'fuel_over'
        if (s.forMs <= 0) return 'deadline_passed'
        // What it asked for before is over if it was refused, or if its time is and nobody answered
        if (r !== undefined && !r.refused && (c !== null || s.atMs < r.deadline)) return 'request_exists'
        this.asked.set(s.n, { by: s.who, deadline: s.atMs + s.forMs, refused: false, claim: null })
        return null
      }
      case 'claim': {
        if (this.bad.has(s.who)) return 'signer_distrusted'
        if (r === undefined) return 'request_not_found'
        const out = gave(s.out, s.units)
        if (c !== null && c.by === s.who && c.out === out) return null
        if (s.who !== executor) return 'not_the_executor'
        if (r.refused) return 'request_refused'
        if (c !== null) return 'claimed_already'
        if (s.mode !== 'trusted') return 'other_mode'
        if (s.atMs >= r.deadline) return 'late'
        if (s.units > 100) return 'units_over'
        const atMs = Math.max(s.atMs, ...[...this.asked.values()].map(other => other.claim?.atMs ?? 0))
        r.claim = { by: s.who, out, units: s.units, atMs, until: atMs + WINDOW, question: 'never', dispute: null }
        return null
      }
      case 'refuse':
        if (r === undefined) return 'request_not_found'
        if (s.who !== executor) return 'not_the_executor'
        if (r.refused) return 'request_refused'
        if (c !== null) return 'claimed_already'
        if (s.atMs >= r.deadline) return 'late'
        r.refused = true
        return null
      case 'missing':
        if (r === undefined) return 'request_not_found'
        if (s.who !== r.by) return 'not_a_party'
        if (c === null) return 'not_claimed'
        if (c.question !== 'never') return 'asked_already'
        if (s.atMs >= c.until) return 'late'
        c.question = 'waiting'
        c.until = Math.max(c.until, s.atMs + WINDOW)
        return null
      case 'show':
        if (r === undefined) return 'request_not_found'
        if (s.who !== executor) return 'not_the_executor'
        if (c?.question !== 'waiting') return 'not_asked'
        if (s.atMs >= c.until) return 'late'
        c.question = 'answered'
        c.until = Math.max(c.until, s.atMs + WINDOW)
        return null
      case 'challenge':
        if (this.bad.has(s.who)) return 'challenger_distrusted'
        if (c === null) return 'claim_not_found'
        if (gave(s.out) === c.out) return 'invalid_recomputed_output'
        if (s.who === c.by) return 'self_challenge'
        if (c.dispute !== null) return 'challenge_exists'
        c.dispute = { by: s.who, out: gave(s.out), votes: new Map(), verdict: null }
        return null
      case 'vote': {
        const d = c?.dispute ?? null
        if (c === null || d === null) return 'challenge_not_found'
        if (d.verdict !== null) return 'challenge_resolved'
        if (s.who === c.by || s.who === d.by) return 'party_cannot_verify'
        if (!VERIFIERS.includes(s.who) || this.bad.has(s.who)) return 'verifier_not_eligible'
        if (d.votes.has(s.who)) return 'voted_already'
        d.votes.set(s.who, gave(s.out))
        if ([...d.votes.values()].filter(out => out === gave(s.out)).length < 2) return null
        d.verdict = gave(s.out)
        for (const [who, out] of [[c.by, c.out], [d.by, d.out], ...d.votes] as const) if (out !== d.verdict) this.bad.add(who)
        return null
      }
    }
  }
  /** How it stands for who knows that nothing dated before `atMs` can come any more. */
  stands(n: number, atMs: number): string | null {
    const r = this.asked.get(n)
    if (r === undefined) return null
    if (r.refused) return 'refused'
    if (r.claim === null) return atMs >= r.deadline ? 'late' : 'open'
    const { until, question, dispute, out } = r.claim
    if (dispute !== null && dispute.verdict === null) return 'disputed'
    if (dispute !== null && dispute.verdict !== out) return 'refuted'
    if (atMs >= until && question === 'waiting') return 'withheld'
    return this.bad.has(r.claim.by) ? 'doubted' : atMs < until ? 'claimed' : 'accepted'
  }
}

// Half minutes, so that entries fall on deadlines and ends of windows
const halves = (min: number, max: number) => fc.integer({ min, max }).map(n => n * (MINUTE / 2))
const who = fc.constantFrom(...PEOPLE), out = fc.constantFrom(2, 2, 3)
/** `anybody`: now and then somebody else than the one whose turn it is, so that things come far enough. */
const act = (kind: 'request' | 'claim' | 'refuse' | 'missing' | 'show' | 'challenge' | 'vote') => fc.record({
  kind: fc.constant(kind), anybody: fc.oneof({ weight: 5, arbitrary: fc.constant(null) }, { weight: 1, arbitrary: who }), pick: fc.nat({ max: 5 }), n: fc.constantFrom(0, 0, 0, 1, 2), later: halves(0, 3), back: fc.oneof({ weight: 3, arbitrary: fc.constant(0) }, { weight: 1, arbitrary: halves(0, 6) }),
  forMs: halves(0, 8), fuel: fc.constantFrom(100, 100, 100, 101), out, units: fc.constantFrom(5, 5, 5, 5, 101), mode: fc.constantFrom('trusted', 'trusted', 'trusted', 'trusted', 'split'),
})
const plans = fc.array(fc.oneof(
  { weight: 4, arbitrary: act('request') }, { weight: 5, arbitrary: act('claim') }, { weight: 1, arbitrary: act('refuse') }, { weight: 2, arbitrary: act('missing') }, { weight: 2, arbitrary: act('show') },
  { weight: 3, arbitrary: act('challenge') }, { weight: 6, arbitrary: act('vote') },
), { minLength: 15, maxLength: 50 })
const TURN: Record<Step['kind'], (n: number, pick: number) => Who> = {
  request: () => 'ann', claim: executorOf, refuse: executorOf, missing: () => 'ann', show: executorOf, challenge: (_, pick) => (['ann', 'bob'] as const)[pick % 2]!, vote: (n, pick) => pick === 5 ? executorOf(n) : VERIFIERS[pick % 3]!,
}

const sandbox = new QuickJsSandbox()
afterAll(() => sandbox.dispose())

it('decides as a second writing of the rules does, in any order of commands and dates', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), imports = await seedStandardModules(cas), reached = new Map<string, number>()
  const whoMay = mayAll({ ['0'.repeat(64)]: ['bind', 'write'], ...Object.fromEntries(PEOPLE.map(p => [idOf(p), ['write']])) })
  const ids = REQUESTS.map(n => runRequestId(requestTo(idOf(executorOf(n)), n)))
  await fc.assert(fc.asyncProperty(plans, async plan => {
    let state: JsonValue = null, seq = 0, now = START
    const known = new Set<number>()
    const call = async (method: 'reduce' | 'query', author: string, payload: JsonValue, atMs: number) => {
      const result = await sandbox.invoke({
        imports, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID }, moduleSpecifier: 'chronolog/builders', exportName: 'attestedBuilders', method,
        logId: 'ab'.repeat(32), state, payload, topics: {}, topic: 't', whoMay, cas, casPartition: 'public', readOnly: method === 'query', maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 20_000_000,
        ...(method === 'query' ? {} : { tx: { opId: (++seq).toString(16).padStart(64, '0'), author, authorTimestampMs: atMs, operationId: `op-${seq}` } }),
      })
      if (!result.ok) throw new Error(`${result.code}: ${result.detail ?? ''}`)
      return result
    }
    const send = async (author: string, payload: JsonValue, atMs = now) => {
      const { value, deadlines } = await call('reduce', author, payload, atMs), outcome = value as ReducerOutcome
      if (outcome.ok) {
        // The fold refuses a command that goes by a time which nobody has set: the voters wouldn't close the domain past it
        for (const t of deadlines?.relied ?? []) expect(known.has(t) || deadlines!.set.includes(t)).toBe(true)
        for (const t of deadlines?.set ?? []) known.add(t)
        if (outcome.keep !== true) state = outcome.state
      }
      return outcome
    }
    expect(await send('0'.repeat(64), { action: 'configure', verifiers: VERIFIERS.map(idOf), executionWindowMs: WINDOW })).toMatchObject({ ok: true })
    for (const e of EXECUTORS) expect(await send(idOf(e), { action: 'serve', key: KEY, maxFuel: 100 })).toMatchObject({ ok: true })
    const second = new Second()
    for (const p of plan) {
      now += p.later
      const s: Step = { ...p, who: p.anybody ?? TURN[p.kind](p.n, p.pick), atMs: now - p.back }, id = ids[s.n]!
      const claim = (state as unknown as { requests?: Record<string, { claim?: string }> }).requests?.[id]?.claim ?? 'f'.repeat(64)
      const fields = (): Record<string, JsonValue> => {
        switch (s.kind) {
          // Another limit is another request. It is refused before its id matters
          case 'request': return { request: { ...requestTo(idOf(executorOf(s.n)), s.n), maxFuel: s.fuel } as unknown as JsonValue, deadlineMs: s.atMs + s.forMs }
          case 'claim': return { kind: 'execution', drvRef: id, outputRef: gave(s.out, s.units), mode: s.mode, output: ref('3'), runtime: 'r' }
          case 'refuse': return { request: id, code: 'busy' }
          case 'missing': return { request: id }
          case 'show': return { request: id, output: ref('3') }
          case 'challenge': return { claim, recomputedOutput: gave(s.out) }
          case 'vote': return { challenge: claim, outputRef: gave(s.out), runtime: 'r' }
        }
      }
      const outcome = await send(idOf(s.who), { ...fields(), action: s.kind }, s.atMs), code = second.take(s)
      expect(outcome.ok ? null : outcome.code, `${s.kind} by ${s.who} of ${s.n}`).toBe(code)
      reached.set(`${s.kind} ${code ?? 'counts'}`, (reached.get(`${s.kind} ${code ?? 'counts'}`) ?? 0) + 1)
      for (const atMs of [s.atMs, now + 10 * MINUTE]) for (const n of REQUESTS) {
        const told = (await call('query', idOf('ann'), { kind: 'request', id: ids[n]!, atMs }, 0)).value as { readonly state: string } | null, stands = second.stands(n, atMs)
        expect(told?.state ?? null, `request ${n} after ${s.kind}`).toBe(stands)
        if (stands !== null) reached.set(stands, (reached.get(stands) ?? 0) + 1)
      }
      expect(Object.keys((state as unknown as { distrusted: object }).distrusted).sort()).toEqual([...second.bad].map(idOf).sort())
    }
  // The same histories every time: whether every end is reached must not be a matter of luck
  }), { numRuns: 60, seed: 20270101 })
  // It went to every end, so the agreement is about something
  for (const end of ['open', 'late', 'refused', 'claimed', 'disputed', 'refuted', 'withheld', 'accepted', 'claim late', 'claim claimed_already', 'claim not_the_executor', 'vote party_cannot_verify']) expect(reached.has(end), end).toBe(true)
}, 300_000)

// ---------------------------------------------------------------------------
// Whole logs
// ---------------------------------------------------------------------------

const QUIET = 500, TOPICS = ['home', 'friends'] as const

async function page() {
  const clock = { t: START }, now = () => clock.t, [ann, eve, cas, dan] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(service, { creator: ann, createdAtMs: clock.t, powers: [], finality: notaryPolicy(service.info().voterId, { quietMs: QUIET, intervalMs: 10_000 }) })
  for (const who of [eve, cas, dan]) await admitPrincipal(service, genesis.logId, { admitter: ann, principalHex: who.publicKeyHex, role: 'writer' })
  const store = new ContentAddressedStore({ store: new MemoryBytesStore() }), setup = new LogSession({ logId: genesis.logId, identity: ann, host: service, genesis, modules: { cas: store, sandbox: createInProcessSandbox() }, now })
  await setup.bootFromHost()
  const imports = await seedStandardModules(store)
  for (const topic of TOPICS) expect((await setup.bindTopic({ topic, module: imports['chronolog/builders']!, exportName: 'attestedBuilders', imports })).ok).toBe(true)
  await setup.close()
  clock.t += 100
  const open = async (identity: LogPrincipalIdentity, trust?: 'none') => {
    const app = await LogApplicationSession.open({ genesis, identity, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0, ...(trust === undefined ? {} : { trust }) } })
    onTestFinished(() => app.close())
    await app.caughtUp()
    return app
  }
  /** The service votes whenever it owes something, up to `ms` from now. */
  const wait = async (ms: number) => {
    for (const end = clock.t + ms; ;) {
      const at = await service.nextVoteAt(genesis.logId)
      if (at === null || at > end) { clock.t = end; return }
      clock.t = Math.max(clock.t + 1, at)
      await service.vote(genesis.logId)
    }
  }
  const apps = { ann: await open(ann), eve: await open(eve), cas: await open(cas), dan: await open(dan) }
  const settle = async () => { for (let i = 0; i < 3; i++) { for (const app of Object.values(apps)) await app.sync(); await wait(QUIET + 100) } for (const app of Object.values(apps)) await app.sync() }
  const does = async (who: keyof typeof apps, topic: string, command: string, input: JsonValue, dated: { readonly authorTimeMs?: number } = {}) => {
    const write = await apps[who].write(topic, command, input, dated)
    await settle()
    return write.inspect()
  }
  /** Ann asks Eve, in `topic`, for a run up to `deadlineMs`. */
  const asks = async (topic: string, n: number, deadlineMs: number) => {
    const work = `cas:sha256-${await apps.ann.cas.put(utf8(`work ${n}`), [], 'public')}`, request = requestTo(eve.id, n, work)
    expect(await does('ann', topic, 'request', { request: request as unknown as JsonValue, deadlineMs })).toMatchObject({ materialized: { outcome: 'accepted' } })
    return runRequestId(request)
  }
  const claimOf = async (id: string) => ({ kind: 'execution', drvRef: id, outputRef: gave(2), mode: 'trusted', output: `cas:sha256-${await apps.eve.cas.put(utf8('output'), [], 'public')}`, runtime: 'r' })
  for (const topic of TOPICS) {
    expect(await does('ann', topic, 'configure', { verifiers: [cas.id, dan.id] })).toMatchObject({ materialized: { outcome: 'accepted' } })
    expect(await does('eve', topic, 'serve', { key: KEY, maxFuel: 100 })).toMatchObject({ materialized: { outcome: 'accepted' } })
  }
  const stands = async (app: LogApplicationSession, topic: string, id: string) => (await app.query<{ readonly state: string } | null>(topic, { kind: 'request', id, atMs: app.session.finality().finalThroughMs ?? 0 }))?.state
  return { clock, apps, open, wait, settle, does, asks, claimOf, stands, ann }
}

describe('on a log', () => {
  it('a claim dated back to before the deadline is refused once the voters have closed it, and counts before', async () => {
    const p = await page(), until = p.clock.t + DAY, [late, inTime] = [await p.asks('home', 1, until), await p.asks('home', 2, until)]
    p.clock.t = until - 5 * MINUTE
    expect(await p.does('eve', 'home', 'claim', await p.claimOf(inTime))).toMatchObject({ status: 'final', materialized: { outcome: 'accepted' } })
    await p.wait(2 * DAY)
    await p.settle()
    expect(await p.does('eve', 'home', 'claim', await p.claimOf(late), { authorTimeMs: until - MINUTE })).toMatchObject({ status: 'refused', finalized: true, materialized: { rejectionCode: 'late' } })
    for (const app of Object.values(p.apps)) expect([await p.stands(app, 'home', late), await p.stands(app, 'home', inTime)]).toEqual(['late', 'accepted'])
  }, 120_000)

  it('silence after a question loses the claim on every device, and a late answer is none', async () => {
    const p = await page(), id = await p.asks('home', 1, p.clock.t + DAY)
    await p.does('eve', 'home', 'claim', await p.claimOf(id))
    expect(await p.does('ann', 'home', 'missing', { request: id })).toMatchObject({ materialized: { outcome: 'accepted' } })
    const asked = p.clock.t
    await p.wait(2 * DAY)
    await p.settle()
    expect(await p.does('eve', 'home', 'show', { request: id, output: (await p.claimOf(id)).output }, { authorTimeMs: asked + MINUTE })).toMatchObject({ status: 'refused', materialized: { rejectionCode: 'late' } })
    for (const app of Object.values(p.apps)) expect(await p.stands(app, 'home', id)).toBe('withheld')
  }, 120_000)

  it('devices that folded along, from a checkpoint and all at once come to the same state', async () => {
    const p = await page(), until = p.clock.t + DAY, ids = new Map<string, string>()
    for (const [n, topic] of TOPICS.entries()) ids.set(topic, await p.asks(topic, n, until))
    // Both topics at the same time
    await Promise.all(TOPICS.map(async topic => p.apps.eve.write(topic, 'claim', await p.claimOf(ids.get(topic)!))))
    await p.settle()
    expect(await p.apps.ann.publishCheckpoint('/')).toHaveLength(1)
    const claim = (await p.apps.ann.query<{ readonly claim: string }>('home', { kind: 'request', id: ids.get('home')! })).claim
    await p.does('ann', 'home', 'missing', { request: ids.get('home')! })
    await p.does('eve', 'home', 'show', { request: ids.get('home')!, output: (await p.claimOf(ids.get('home')!)).output })
    await p.does('ann', 'home', 'challenge', { claim, recomputedOutput: 'f'.repeat(80) })
    for (const who of ['cas', 'dan'] as const) await p.does(who, 'home', 'vote', { challenge: claim, outputRef: 'f'.repeat(80), runtime: 'r' })
    await p.wait(3 * DAY)
    await p.settle()
    const fromCheckpoint = await p.open(p.ann), atOnce = await p.open(p.ann, 'none')
    expect([fromCheckpoint.session.checkpointBaseOf('/') !== undefined, atOnce.session.checkpointBaseOf('/') !== undefined]).toEqual([true, false])
    for (const app of [...Object.values(p.apps), fromCheckpoint, atOnce]) {
      expect([await p.stands(app, 'home', ids.get('home')!), await p.stands(app, 'friends', ids.get('friends')!)]).toEqual(['refuted', 'accepted'])
      expect(stateRootOf(app.session.getEngine())).toBe(stateRootOf(p.apps.ann.session.getEngine()))
    }
  }, 180_000)
})
