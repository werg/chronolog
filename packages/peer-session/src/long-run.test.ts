/**
 * An entry goes out before its programs run, so a run may take longer than the voters wait. One that was tried first is dated when it goes out, and the clock its
 * programs saw is a part of its own (docs/ENTRY_FORMAT.md, `clock`). It is made once, unless somebody changed what it read.
 */
import { casRef, MemoryBytesStore, putBlobDag, putPackageDag } from '@chronolog/records'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { expect, it, onTestFinished, vi, type TestContext } from 'vitest'
import * as wasi from '../../materializer/src/wasi-proc-v3.js'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { claimsAbout, handIn, held, written } from './entries.fixture.js'
import { admitPrincipal, createLog, createLogIdentity, LogApplicationSession, LogService, type LogPrincipalIdentity } from './index.js'
import { notaryPolicy } from './log-anchors.js'

const T0 = 1_800_000_000_000, WINDOW = 1_000, HOUR = 3_600_000

/** `run` runs a command on what there is, and tells `bids` of it if asked to. `until` sets a time limit, and `use` counts only before it. Everything else is kept with its date and its clock. */
const PROGRAM = `
import { derive } from 'chronolog:derive';
const row = tx => ({ what: tx.payload, date: tx.authorTimestampMs, clock: tx.clockMs });
export default {
  reduce(state, tx, ctx) {
    const rows = state ?? [];
    if (tx.intent === 'until') return { ok: true, state: [...rows, { what: ctx.deadline(tx.payload) }] };
    if (tx.intent === 'use' && !ctx.before(rows[0].what)) return { ok: false, code: 'TOO_LATE' };
    if (tx.payload?.until <= tx.authorTimestampMs) return { ok: false, code: 'TOO_LATE' };
    if (tx.intent !== 'run') return { ok: true, state: [...rows, row(tx)] };
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: ['echo', String(rows.length), String(tx.payload)], intentId: tx.opId, timeMs: tx.clockMs }, context: null });
    if (out.rejected) return { ok: false, code: String(out.rejected) };
    return { ok: true, state: [...rows, { ...row(tx), out: out.stdout }], ...(tx.payload === 'tell' ? { applies: [{ topic: 'bids', commands: [{ command: 'bid', arguments: {} }] }] } : {}) };
  },
  query(state) { return state ?? []; },
};
`
interface Row { readonly what: unknown; readonly date: number; readonly clock: number; readonly out?: string }

/** Ada and Ben write. The service votes when asked to. `during` is what happens while a command runs on either's device. */
async function page(context: TestContext, limit: { readonly clockBehindMs?: number } = {}) {
  const clock = { t: T0 }, now = () => clock.t, ada = createLogIdentity(), ben = createLogIdentity()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(host, { creator: ada, creatorAccountId: 'ada', createdAtMs: T0, finality: notaryPolicy(host.info().voterId, { quietMs: WINDOW, intervalMs: 0 }) })
  const open = async (identity: LogPrincipalIdentity, runs = false) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 },
      derive: { policy: runs ? { mode: 'execute' } : { mode: 'claims-only', trustedSigners: '*', threshold: 1 } } })
    context.onTestFinished(() => app.close())
    await app.caughtUp()
    return app
  }
  const A = await open(ada, true)
  const wasm = await putBlobDag(A.cas, buildInvocationWasiProcWasm(), 'public')
  const descriptor = await putWasiProcV3Descriptor(A.cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(wasm.hash), maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000 })
  const { ref: module } = await putPackageDag(A.cas, { name: 'test/long-run', version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': PROGRAM }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'] }, 'public')
  for (const [topic, config] of [['proc', { clockBehindMs: HOUR, derive: { descriptors: [descriptor] } }], ['notes', { derive: { descriptors: [descriptor] } }], ['bids', { takesFrom: ['proc'], derive: { descriptors: [descriptor] } }], ['limit', { ...limit, derive: { descriptors: [descriptor] } }]] as const) {
    expect((await A.session.bindTopic({ topic, module, imports: {}, config })).ok).toBe(true)
  }
  await A.caughtUp()
  await admitPrincipal(host, genesis.logId, { admitter: ada, principalHex: ben.id, role: 'writer' })
  await A.caughtUp()
  clock.t += 5
  const run = { count: 0, during: async (): Promise<void> => undefined }, original = wasi.executeWasiProcV3
  const spy = vi.spyOn(wasi, 'executeWasiProcV3').mockImplementation(async (...args) => {
    run.count++
    await run.during()
    return original(...args)
  })
  context.onTestFinished(() => { spy.mockRestore() })
  /** The service's votes over a few windows, taken by all of `apps`, with the claims that each owes by then. */
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (let k = 0; k < 4; k++) {
      for (const app of apps) { await app.session.publishAttestations(); await app.caughtUp() }
      await host.vote(genesis.logId)
      clock.t += WINDOW + 50
    }
    await host.vote(genesis.logId)
    for (const app of apps) await app.caughtUp()
  }
  const rows = async (app: LogApplicationSession, topic = 'proc'): Promise<Row[]> => await app.query(topic, null)
  const entry = (app: LogApplicationSession, id: string) => held(app.session, '/', id)!.said
  return { clock, now, host, genesis, ada, ben, A, open, run, settle, rows, entry }
}

it('a run three times as long as the voters wait is in the log from its start, lands once and ran once', async context => {
  const { clock, A, ben, open, run, settle, rows, entry } = await page(context), B = await open(ben)
  await settle(A, B)
  const began = clock.t
  run.during = async () => {
    // It goes out while this runs. The clock stands until then: voters whose time only this test moves would else close its date before it had a turn to get there
    await vi.waitFor(async () => { await B.caughtUp(); expect(B.session.heldEntries('/')!.some(({ said }) => said.commands.some(c => c.command === 'run'))).toBe(true) })
    // Others go on meanwhile, and the voters close past the date the run began at
    for (let k = 0; k < 3; k++) { await B.write('notes', 'add', k); await settle(B) }
    there = B.session.heldEntries('/')!.filter(({ said }) => said.commands.some(c => c.command === 'run')).length
  }
  let there = 0
  const op = await A.write('proc', 'run', 'make')
  await settle(A, B)
  expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
  expect([run.count, there]).toEqual([1, 1])
  const { head, clock: saw } = entry(A, op.id)
  expect([head.at! >= began, head.at! < began + WINDOW, saw]).toEqual([true, true, null])
  expect(claimsAbout(A.session, '/', op.id)).toHaveLength(1)
  for (const app of [A, B]) expect(await rows(app)).toEqual([{ what: 'make', date: head.at, clock: head.at, out: 'echo\0' + '0\0make\0' }])
  expect(await A.refusals()).toEqual([])
}, 120_000)

it('one that waited offline until its date was closed is written again with what it found, and doesn\'t run again', async context => {
  const { clock, A, ben, open, run, settle, rows, entry } = await page(context), B = await open(ben)
  await settle(A, B)
  A.setOnline(false)
  const op = await A.write('proc', 'run', 'make'), first = entry(A, op.id)
  expect(first.clock).toBeNull()
  clock.t += 20
  await B.write('notes', 'add', 'meanwhile')
  await settle(B)
  A.setOnline(true)
  await settle(A, B)
  const [only, ...more] = await rows(A)
  expect(more).toEqual([])
  expect(only).toMatchObject({ what: 'make', clock: first.head.at })
  expect(only!.date).toBeGreaterThan(first.head.at!)
  expect(await rows(B)).toEqual([only])
  expect(run.count).toBe(1)
  expect(await A.refusals()).toEqual([])
}, 120_000)

it('what somebody writes while it runs comes after it, and it runs again only where it went out too late', async context => {
  const { clock, A, ben, open, run, settle, rows } = await page(context), B = await open(ben)
  await settle(A, B)
  run.during = async () => {
    run.during = async () => undefined
    // It is there before the voters close its date
    await vi.waitFor(async () => { await B.caughtUp(); expect(B.session.heldEntries('/')!.some(({ said }) => said.commands.some(c => c.command === 'run'))).toBe(true) })
    clock.t += 3 * WINDOW
    await B.write('proc', 'note', 'mine')
    await settle(B)
  }
  const op = await A.write('proc', 'run', 'make')
  await settle(A, B)
  expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
  expect(run.count).toBe(1)
  const [made, mine, ...more] = await rows(A)
  expect([made!.what, made!.out, mine!.what, more]).toEqual(['make', 'echo\0' + '0\0make\0', 'mine', []])
  expect(await rows(B)).toEqual([made, mine])

  // This one comes too late, and somebody has changed what it read
  A.setOnline(false)
  await A.write('proc', 'run', 'again')
  clock.t += 20
  await B.write('proc', 'note', 'more')
  await settle(B)
  A.setOnline(true)
  await settle(A, B)
  const last = (await rows(A)).slice(2)
  expect(last.map(r => [r.what, r.out])).toEqual([['more', undefined], ['again', 'echo\0' + '3\0again\0']])
  expect(run.count).toBe(3)
  expect(await rows(B)).toEqual(await rows(A))
}, 120_000)

it('a simulation that is submitted is dated when it goes out, however long the person looked at it, and nothing runs again, also with two of them open', async context => {
  const { clock, A, ben, open, run, settle, rows } = await page(context), B = await open(ben)
  const asked = (input: string) => ({ updates: [{ topic: 'proc', command: 'run', input }] })
  await settle(A, B)
  const one = await A.simulate(asked('one'))
  clock.t += 5
  const two = await A.simulate(asked('two'))
  expect([run.count, one.operationId === two.operationId]).toEqual([2, false])
  clock.t += 60 * WINDOW
  // Somebody writes elsewhere: that is nothing it read
  await B.write('notes', 'add', 'meanwhile')
  await settle(A, B)
  const op = await A.submit({ ...asked('two'), operationId: two.operationId })
  await settle(A, B)
  expect(op.operationId).toBe(two.operationId)
  expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
  expect(run.count).toBe(2)
  const [row] = await rows(A)
  expect(row!.clock).toBe(two.authorTimeMs)
  expect(row!.date - row!.clock).toBeGreaterThanOrEqual(60 * WINDOW)
  // The first one read what the second has changed: it runs once more, by the clock of now
  expect(await (await A.submit({ ...asked('one'), operationId: one.operationId })).materialized()).toMatchObject({ outcome: 'accepted' })
  await settle(A, B)
  expect(run.count).toBe(3)
  expect((await rows(A))[1]).toMatchObject({ what: 'one', out: 'echo\0' + '1\0one\0' })
  expect((await rows(A))[1]!.clock).toBeGreaterThan(one.authorTimeMs)
  expect(await rows(B)).toEqual(await rows(A))
}, 120_000)

it('an entry whose clock is later than its date, or older than a topic it writes allows, is refused everywhere for the same reason', async context => {
  const { clock, A, ada, ben, open, host, genesis, settle, rows } = await page(context), B = await open(ben)
  await settle(A, B)
  const at = clock.t, says = (topic: string, saw: number) => written(ada, { logId: genesis.logId, domain: '/', at, commands: [{ topic, command: 'add', input: saw - at }], clock: saw })
  const cases = [[says('proc', at + 1), 'ENTRY_VALUE_WRONG:clock'], [says('proc', at), 'ENTRY_VALUE_WRONG:clock'], [says('proc', at - HOUR - 1), 'CLOCK_BEHIND:proc'],
    [says('notes', at - 1), null], [says('proc', at - HOUR), null]] as const
  // The first two can be told from the entry alone: no service or device takes them in. The others go by the binding at their place
  for (const [entry, reason] of cases.slice(0, 2)) expect(await handIn(host, genesis.logId, { domain: '/', ...entry })).toMatchObject({ code: 'ENTRY_INVALID', reason })
  const taken = cases.slice(2)
  for (const [entry] of taken) expect(await handIn(host, genesis.logId, { domain: '/', ...entry })).toMatchObject({ ok: true })
  await settle(A, B)
  for (const app of [A, B, await open(createLogIdentity())]) {
    for (const [{ said }, reason] of taken) expect(app.session.getEngine().getOutcome(said.id, 0)).toMatchObject(reason === null ? { status: 'accepted' } : { status: 'rejected', reason })
    // A topic that allows none is given the date
    expect([(await rows(app)).map(r => r.what), await rows(app, 'notes')]).toEqual([[-HOUR], [{ what: -1, date: at, clock: at }]])
  }
}, 120_000)

it('a topic that goes by the date is given no other clock, also by a program that has one', async context => {
  const { A, clock, run, settle, rows } = await page(context)
  await settle(A)
  run.during = async () => { clock.t += 3 * WINDOW }
  const asked = { updates: [{ topic: 'proc', command: 'run', input: 'tell' }] }, op = await A.submit({ ...asked, operationId: (await A.simulate(asked)).operationId })
  await settle(A)
  expect(await op.finalized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
  const [[made], [bid]] = [await rows(A), await rows(A, 'bids')]
  expect(made!.date - made!.clock).toBeGreaterThanOrEqual(3 * WINDOW)
  expect([bid!.date, bid!.clock]).toEqual([made!.date, made!.date])
}, 120_000)

it.each([
  ['a program looks at the date before it runs anything', true, HOUR], ['only a later part goes by the limit', false, HOUR],
  ['a program looks at the date, and the topic of the limit allows no other clock', true, undefined], ['a later part does, and its topic allows no other clock', false, undefined],
] as const)('a limit that passes while it is tried refuses the write with the program\'s own reason: %s', async (_, early, clockBehindMs) => {
  const { clock, A, run, settle, rows, entry } = await page({ onTestFinished } as unknown as TestContext, clockBehindMs === undefined ? {} : { clockBehindMs })
  await settle(A)
  const until = clock.t + 30 * WINDOW, both = async (input: unknown) => {
    const asked = { updates: [{ topic: 'proc', command: 'run', input }, { topic: 'limit', command: 'use', input: 'it' }] }
    return A.submit({ ...asked, operationId: (await A.simulate(asked)).operationId })
  }
  await A.write('limit', 'until', until)
  await settle(A)
  // One that is done before the limit counts, dated when it goes out, and ran once
  run.during = async () => { clock.t += 3 * WINDOW }
  const input = early ? { until } : 'make', first = await both(input)
  await settle(A)
  expect(await first.finalized()).toMatchObject({ outcome: 'accepted' })
  const [[made], [, used]] = [await rows(A), await rows(A, 'limit')]
  expect([made!.date - made!.clock >= 3 * WINDOW, used!.clock]).toEqual([true, clockBehindMs === undefined ? made!.date : made!.clock])
  expect(run.count).toBe(1)
  run.during = async () => { clock.t = until }
  const late = await both(input)
  await settle(A)
  expect(await late.finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'TOO_LATE' })
  expect(entry(A, late.id).head.at).toBeGreaterThanOrEqual(until)
  // Nothing is claimed for a run that nobody asks for any more
  expect(claimsAbout(A.session, '/', late.id)).toHaveLength(early ? 0 : 1)
  expect([run.count, (await rows(A)).length, (await rows(A, 'limit')).length]).toEqual([2, 1, 2])
}, 120_000)

it.each([
  ['somebody changed what it was made for', { expects: [{ topic: 'proc', entry: null }] }, /^ASSUMPTION_FAILED:proc/u],
  ['its author may no longer write', {}, /UNAUTHORIZED|REVOKED|NOT_ADMITTED|ENTRY_AUTHOR/u],
] as const)('where it can\'t count any more its caller hears so, with the reason: %s', async (_, more, reason) => {
  const context = { onTestFinished } as unknown as TestContext, { clock, A, ben, open, run, settle, rows } = await page(context), B = await open(ben, true)
  await settle(A, B)
  B.setOnline(false)
  const op = await B.submit({ updates: [{ topic: 'proc', command: 'run', input: 'make' }], ...more }), said: { readonly status: string; readonly rejectionCode?: string | null }[] = []
  expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
  const until = new AbortController(), heard = (async () => { for await (const now of B.operations.subscribe({ operationId: op.operationId, signal: until.signal })) said.push({ status: now.status, ...now.materialized }) })()
  clock.t += 20
  if ('expects' in more) await A.write('proc', 'note', 'mine')
  else await A.removeDevice(ben.id)
  await settle(A)
  B.setOnline(true)
  for (let i = 0; i < 3; i++) await settle(A, B).catch(() => undefined)
  await expect.poll(() => said.at(-1), { timeout: 10_000 }).toMatchObject({ rejectionCode: expect.stringMatching(reason) as string })
  expect(await op.inspect()).toMatchObject({ materialized: { outcome: 'rejected', rejectionCode: expect.stringMatching(reason) as string } })
  expect((await rows(A)).map(r => r.what)).toEqual('expects' in more ? ['mine'] : [])
  expect(run.count).toBeLessThanOrEqual(2)
  until.abort()
  await heard.catch(() => undefined)
}, 120_000)
