/** What perhaps only reads begins before it goes out: a quick answer stays on the device, and everything else is sent while the same run goes on. */
import { casRef, MemoryBytesStore, putBlobDag, putPackageDag } from '@chronolog/records'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { beforeEach, expect, it, onTestFinished, vi } from 'vitest'
import * as wasi from '../../materializer/src/wasi-proc-v3.js'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { admitPrincipal, createLog, createLogIdentity, LogApplicationSession, LogService, type LogPrincipalIdentity } from './index.js'
import { notaryPolicy } from './log-anchors.js'
import type * as HeadStart from './log-head-start.js'

/** The head start: its real length, or one that a busy machine doesn't exceed. */
const head = vi.hoisted(() => ({ ms: undefined as number | undefined }))
vi.mock('./log-head-start.js', async original => {
  const real = await original<typeof HeadStart>()
  const readOrWrite: typeof real.readOrWrite = options => real.readOrWrite({ ...head.ms === undefined ? {} : { ms: head.ms }, ...options })
  return { ...real, readOrWrite }
})
beforeEach(() => { head.ms = undefined })
const PLENTY_MS = 20_000

/** What the program says to `it`. */
const OUT = 'echo\0it\0'

/** `look` answers what its run prints, `make` keeps it, and `tell` answers it and has it written to the other topic. */
const PROGRAM = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    if (tx.payload.command === 'applyFrom') return { ok: true, state: [...state ?? [], ...tx.payload.arguments.commands.map(given => given.arguments)] };
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: ['echo', tx.payload], intentId: tx.opId, timeMs: tx.clockMs }, context: null }).stdout;
    if (tx.intent === 'make') return { ok: true, state: [...state ?? [], out] };
    return { ok: true, keep: true, result: { out }, ...(tx.intent === 'tell' ? { applies: [{ topic: 'notes', commands: [{ command: 'add', arguments: out }] }] } : {}) };
  },
  query(state) { return state ?? []; },
};
`

async function page() {
  const ada = createLogIdentity(), ben = createLogIdentity(), host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await createLog(host, { creator: ada, creatorAccountId: 'ada', finality: notaryPolicy(host.info().voterId, { quietMs: 1_000, intervalMs: 0 }) })
  await admitPrincipal(host, genesis.logId, { admitter: ada, principalHex: ben.id, role: 'writer' })
  const open = async (identity: LogPrincipalIdentity) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, derive: { policy: { mode: 'execute' } } })
    onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const a = await open(ada), { hash } = await putBlobDag(a.cas, buildInvocationWasiProcWasm(), 'public')
  const descriptor = await putWasiProcV3Descriptor(a.cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(hash), maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000 })
  const { ref: module } = await putPackageDag(a.cas, { name: 'test/looks', version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': PROGRAM }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'] }, 'public')
  for (const topic of ['proc', 'notes']) expect((await a.session.bindTopic({ topic, module, imports: {}, config: { takesFrom: ['proc'], derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  await a.sync()
  const b = await open(ben)
  /** `during` is what happens while the first run goes on. */
  const run = { count: 0, asked: [] as string[], during: async (): Promise<void> => undefined }, original = wasi.executeWasiProcV3
  const spy = vi.spyOn(wasi, 'executeWasiProcV3').mockImplementation(async (...args) => {
    run.asked.push(JSON.stringify(args[0].inputs))
    if (run.count++ === 0) await run.during()
    return original(...args)
  })
  onTestFinished(() => { spy.mockRestore() })
  const ask = (command: string, more: { readonly signal?: AbortSignal } = {}) => a.submit({ updates: [{ topic: 'proc', command, input: 'it' }], mayOnlyRead: true, ...more })
  const written = (app: LogApplicationSession) => app.session.heldEntries('/')!.filter(({ said }) => said.commands.length > 0).length
  return { a, b, ben, run, ask, written }
}

it('a quick look is answered and nobody hears of it', async () => {
  const { a, b, run, ask, written } = await page()
  head.ms = PLENTY_MS
  const answer = await ask('look')
  expect(answer).toMatchObject({ stored: false, outcomes: [{ outcome: 'accepted', result: { out: OUT } }] })
  await a.sync()
  await b.sync()
  expect([run.count, written(a), written(b)]).toEqual([1, 0, 0])
  expect(await a.operations.get(answer.operationId)).toBeNull()
})

it('what changes something goes out, here or in another topic, and ran once', async () => {
  const { a, b, run, ask, written } = await page()
  for (const [i, command] of ['make', 'tell'].entries()) {
    const op = await ask(command)
    expect(op.stored).toBe(true)
    if (op.stored) expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
    expect([run.count, written(a)], run.asked.join('\n')).toEqual([i + 1, i + 1])
  }
  await a.sync()
  await b.sync()
  for (const app of [a, b]) expect([await app.query('proc', null), await app.query('notes', null)]).toEqual([[OUT], [OUT]])
})

it('a look that takes a while goes out while it runs, and doesn\'t begin again', async () => {
  const { a, b, run, ask, written } = await page()
  run.during = async () => { await vi.waitFor(async () => { await b.sync(); expect(written(b)).toBe(1) }, { timeout: 10_000 }) }
  const op = await ask('look')
  expect(op.stored).toBe(true)
  // Once here, and once on the other device
  expect(await a.results('proc')).toMatchObject([{ result: { out: OUT } }])
  await b.sync()
  expect(await b.results('proc')).toMatchObject([{ result: { out: OUT } }])
  expect([run.count, await a.query('proc', null), await b.query('proc', null)]).toEqual([2, [], []])
})

it('a simulation says whether it only read, and what it did is sent without another run', async () => {
  const { a, run, written } = await page(), of = (command: string) => ({ updates: [{ topic: 'proc', command, input: 'it' }] })
  expect(await a.simulate(of('look'))).toMatchObject({ onlyRead: true, outcomes: [{ outcome: 'accepted', result: { out: OUT } }] })
  for (const [i, command] of ['make', 'tell'].entries()) {
    const trial = await a.simulate(of(command))
    expect([trial.onlyRead, run.count, written(a)]).toEqual([false, 2 * i + 2, i])
    const op = await a.submit({ ...of(command), operationId: trial.operationId })
    expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
  }
})

it('one that is stopped before it goes out leaves nothing behind, and one that is out stays', async () => {
  const { a, b, run, ask, written } = await page(), early = new AbortController(), late = new AbortController()
  let end = (): void => undefined
  head.ms = PLENTY_MS
  run.during = async () => { early.abort(new Error('stopped')); await new Promise<void>(resolve => { end = resolve }) }
  await expect(ask('make', { signal: early.signal })).rejects.toThrow('stopped')
  end()
  await a.sync()
  expect(written(a)).toBe(0)
  run.count = 0
  head.ms = undefined
  run.during = async () => { await vi.waitFor(() => { expect(written(a)).toBe(1) }, { timeout: 10_000 }); late.abort(new Error('stopped')) }
  const op = await ask('make', { signal: late.signal })
  if (op.stored) expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
  await a.sync()
  await b.sync()
  expect([op.stored, await b.query('proc', null)]).toEqual([true, [OUT]])
})

it('a look is refused once the right that it takes has run out, though nothing was said in the log since', async () => {
  const { a, b, ben } = await page(), source = `export default { reduce(state, tx, ctx) { ctx.need('moderate'); return { ok: true, keep: true, result: 'seen' } }, query(state) { return state } }`
  const { ref: module } = await putPackageDag(a.cas, { name: 'test/guarded', version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': source }, exports: { '.': 'index.mjs' } }, 'public')
  expect((await a.session.bindTopic({ topic: 'guarded', module, imports: {} })).ok).toBe(true)
  const until = Date.now() + 5_000, look = () => b.simulate({ updates: [{ topic: 'guarded', command: 'look', input: null }] })
  await a.give({ who: `pid:${ben.id}`, may: ['moderate'], at: 'guarded', until })
  await a.sync()
  await b.sync()
  expect(await look()).toMatchObject({ onlyRead: true, outcomes: [{ outcome: 'accepted', result: 'seen' }] })
  await new Promise(done => setTimeout(done, until - Date.now() + 50))
  expect((await look()).outcomes).toMatchObject([{ outcome: 'rejected' }])
}, 60_000)
