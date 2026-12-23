// Whatever text a program makes is recorded: each half of a character (`title.slice(0, 80)` through an
// emoji) as U+FFFD, in state, results and keys alike, and every other character as it is, U+FEFF at the
// start too. So its domain folds on, has checkpoints, and a new device starts from them.
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { expect, it, onTestFinished } from 'vitest'
import { stateRootOf } from './domain-tree.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'

const HALF = 0xd83d, OTHER_HALF = 0xde00, BOM = 0xfeff
/** Texts by their code units (the reducer makes them: a signed input could not carry them), and what is recorded. */
const TEXTS: readonly (readonly [codes: readonly number[], recorded: string])[] = [
  [[], ''], [[0], '\0'], [[0x61, HALF, OTHER_HALF], 'a\u{1f600}'],
  [[0x61, HALF], 'a\ufffd'], [[OTHER_HALF, 0x61], '\ufffda'], [[OTHER_HALF, HALF], '\ufffd\ufffd'], [[HALF, HALF, OTHER_HALF], '\ufffd\u{1f600}'],
  [[BOM], '\ufeff'], [[BOM, 0x61], '\ufeffa'], [[BOM, BOM, 0x61], '\ufeff\ufeffa'], [[0x61, BOM], 'a\ufeff'], [[BOM, HALF], '\ufeff\ufffd'], [[HALF, BOM], '\ufffd\ufeff'],
  [[0xfffe], '\ufffe'], [[0xffff, 0x61], '\uffffa'],
]
const REDUCER = `const text = codes => String.fromCharCode(...codes);
export default {
  reduce(state, tx) {
    const { command, input } = { command: tx.payload.as, input: tx.payload }, n = ((state && state.n) || 0) + 1, t = input.codes && text(input.codes);
    if (command === 'value') return { ok: true, state: { n }, result: t };
    if (command === 'nested') return { ok: true, state: { n }, result: { list: [1, { title: t }] } };
    if (command === 'key') return { ok: true, state: { n }, result: { ['k' + t]: 1, [t + 'k']: 2 } };
    if (command === 'two') return { ok: true, state: { n }, result: { [text(input.a)]: 1, [text(input.b)]: 2 } };
    if (command === 'f64') return { ok: true, state: { n }, result: { $f64: 'x' } };
    if (command === 'refuse') return { ok: false, code: 'app:' + t, detail: t };
    if (command === 'set') return { ok: true, state: { title: t } };
    if (command === 'json') return { ok: true, state: JSON.parse(input.json) };
    if (command === 'twoState') return { ok: true, state: { [text(input.a)]: 1, [text(input.b)]: 2 } };
    if (command === 'state') return { ok: true, state: { n, title: t } };
    return { ok: true, state: { n }, result: input.text };
  },
  query(state) { return state; }
}`

async function setup() {
  const clock = { ms: Date.now() }, now = () => clock.ms
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
  const identity = createLogIdentity()
  const genesis = await createLog(service, {
    creator: identity, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['t', 't2'] }, { domain: 'later', topics: ['u'] }],
    finality: { signers: { roles: ['owner', 'admin'] }, slackMs: 1_000, intervalMs: 0 },
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const sandbox = new QuickJsSandbox()
  onTestFinished(() => { sandbox.dispose() })
  const first = new LogSession({ logId: genesis.logId, identity, host: service, domains: genesis.domains, modules: { cas, sandbox }, now })
  await first.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(REDUCER), [], 'public')}`
  for (const [domain, topic] of [['app', 't'], ['app', 't2'], ['later', 'u']] as const) {
    expect((await first.bindTopic({ domain, topic, module, initialState: { n: 0 } })).ok).toBe(true)
  }
  const open = async (who = createLogIdentity(), store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity: who, host: service, store, syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    onTestFinished(() => app.close())
    return app
  }
  const owner = await open(identity)
  await owner.sync()
  const settle = async () => {
    clock.ms += 3_000
    await owner.sync()
    await owner.sync()
  }
  /** The outcome of one write as the owner folds it. */
  const run = async (topic: string, input: unknown): Promise<{ status: string; code: string | null; result: unknown }> => {
    const op = await owner.write(topic, 'run', input)
    const { outcome, rejectionCode } = await op.materialized()
    return { status: outcome, code: rejectionCode, result: (await owner.results(topic)).find(r => r.operationId === op.operationId || r.factId === op.id)?.result }
  }
  return { owner, open, settle, run }
}

it('whatever text a program answers with is recorded, checkpointed and reloaded, the same on every device', async () => {
  const { owner, open, settle, run } = await setup()
  const other = await open()
  let n = 0
  for (const [codes, recorded] of TEXTS) {
    for (const as of ['value', 'nested', 'key', 'refuse'] as const) {
      const written = await run('t', { as, codes })
      if (as === 'refuse') { expect(written.status).toBe('rejected'); continue }
      n++
      expect(written.status, `${as} ${codes.join()}`).toBe('accepted')
      const { result } = written
      if (as === 'value') expect(result).toBe(recorded)
      if (as === 'nested') expect(result).toEqual({ list: [1, { title: recorded }] })
    }
  }
  // Two keys that become one, in the state or a result, refuse the command
  for (const as of ['two', 'twoState']) {
    expect(await run('t', { as, a: [0x61, HALF], b: [0x61, OTHER_HALF] })).toMatchObject({ status: 'rejected', code: expect.stringMatching(/^vm:invalid_output/u) as string })
  }
  expect(await run('t', { as: 'two', a: [BOM, 0x61], b: [0x61] })).toMatchObject({ status: 'accepted', result: { '\ufeffa': 1, a: 2 } })
  expect(await run('t', { as: 'f64' })).toMatchObject({ status: 'accepted', result: { $f64: 'x' } })
  n += 2
  await settle()
  await other.sync()
  expect(await other.query('t', null)).toEqual({ n })
  const results = await owner.results('t')
  expect(results.length).toBeGreaterThan(5)
  expect(await other.results('t')).toEqual(results)
  expect(other.session.interruptedFolds.size).toBe(0)
  expect(await owner.publishCheckpoint()).toHaveLength(3)

  const who = createLogIdentity(), store = new MemoryBytesStore()
  const reader = await open(who, store)
  await reader.caughtUp()
  expect([...reader.checkpointNotes]).toEqual([])
  expect(reader.session.checkpointBaseOf('app')).toBeDefined()
  expect(await reader.query('t', null)).toEqual({ n })
  expect(await reader.results('t')).toEqual(results)
  await reader.close()
  expect(await (await open(who, store)).query('t', null)).toEqual({ n })
}, 60_000)

it('a state holds each such text the same on every device, and through a checkpoint', async () => {
  const { owner, open, settle } = await setup()
  const other = await open()
  let n = 0
  for (const [codes, title] of TEXTS) {
    await owner.write('t', 'run', { as: 'state', codes })
    await settle()
    await other.sync()
    expect(await owner.query('t', null)).toEqual({ n: ++n, title })
    expect(await owner.publishCheckpoint('app')).toHaveLength(1)
    const fresh = await open()
    await fresh.caughtUp()
    expect(fresh.session.checkpointBaseOf('app')).toBeDefined()
    for (const app of [other, fresh]) {
      expect(await app.query('t', null)).toEqual({ n, title })
      expect(stateRootOf(app.session.getEngine('app'))).toBe(stateRootOf(owner.session.getEngine('app')))
    }
    await fresh.close()
  }
}, 120_000)

it('an object whose only key is $f64 is told from the number written with it, in state and input', async () => {
  const { owner, open, settle, run } = await setup()
  const other = await open()
  const roots: (string | undefined)[] = []
  for (const state of [{ v: { $f64: 'x' } }, { v: 1.5 }, { v: { $f64: '1.5' } }, { v: { $f64: ['1.5'] } }, { w: 1.5, v: { $f64: '1.5' } }, { w: { $f64: '1.5' }, v: { $f64: '1.5' } }, { $f64: 'x' }, { $f64: { $f64: 1.5 } }]) {
    expect(await run('t', { as: 'json', json: JSON.stringify(state) })).toMatchObject({ status: 'accepted' })
    expect(await owner.query('t', null)).toEqual(state)
    roots.push(owner.revision.stateRoot)
    expect(await run('u', { as: 'echo', text: state })).toMatchObject({ status: 'accepted', result: state })
  }
  expect(new Set(roots).size).toBe(roots.length)
  await settle()
  await other.sync()
  expect(other.revision.stateRoot).toBe(owner.revision.stateRoot)
  expect(await owner.publishCheckpoint()).toHaveLength(3)
}, 60_000)

it('a write keeps a byte order mark its text begins with', async () => {
  const { run } = await setup()
  expect(await run('t', { as: 'echo', text: '\ufeff\ufefftitle' })).toMatchObject({ status: 'accepted', result: '\ufeff\ufefftitle' })
})
