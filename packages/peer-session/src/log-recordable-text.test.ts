// Text a program makes that the canonical encoding does not take: half of an emoji
// (`title.slice(0, 80)`), a byte order mark at its start. In a result it is mended, so the write has
// its outcome; in a state it keeps the domain from a checkpoint, which says so.
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { expect, it, onTestFinished } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'

const HALF = 0xd83d, OTHER_HALF = 0xde00, BOM = 0xfeff
/** Texts by their code units (the reducer makes them: a signed input could not carry them), and what is recorded. */
const TEXTS: readonly (readonly [codes: readonly number[], recorded: string])[] = [
  [[], ''], [[0], '\0'], [[0x61, HALF, OTHER_HALF], 'a\u{1f600}'],
  [[0x61, HALF], 'a\ufffd'], [[OTHER_HALF, 0x61], '\ufffda'], [[OTHER_HALF, HALF], '\ufffd\ufffd'], [[HALF, HALF, OTHER_HALF], '\ufffd\u{1f600}'],
  [[BOM], ''], [[BOM, 0x61], 'a'], [[BOM, BOM, 0x61], 'a'], [[0x61, BOM], 'a\ufeff'], [[BOM, HALF], '\ufffd'], [[HALF, BOM], '\ufffd\ufeff'],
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
  const [half, mark] = [[0x61, HALF], [BOM, 0x61]]
  for (const input of [{ as: 'two', a: half, b: [0x61, OTHER_HALF] }, { as: 'two', a: mark, b: [0x61] }, { as: 'f64' }]) {
    expect(await run('t', input)).toMatchObject({ status: 'rejected', code: 'vm:invalid_output: t' })
  }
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

it('a state with such text folds on every device; its domain says why it has no checkpoint, the others have theirs', async () => {
  const { owner, open, settle } = await setup()
  const write = (input: unknown, topic = 't') => owner.write(topic, 'run', input)
  const other = await open()
  let n = 0
  for (const [codes, recorded] of TEXTS) {
    await write({ as: 'state', codes })
    const text = String.fromCharCode(...codes)
    await settle()
    await other.sync()
    expect(await owner.query('t', null)).toEqual({ n: ++n, title: String.fromCharCode(...codes) })
    expect(await other.query('t', null)).toEqual(await owner.query('t', null))
    expect(other.session.interruptedFolds.size).toBe(0)
    if (text === recorded) expect(await owner.session.exportCheckpoint('app')).not.toBeNull()
    else await expect(owner.session.exportCheckpoint('app')).rejects.toThrow(/^CHECKPOINT_STATE_TEXT: app .* the state of t holds, at "\[\\"title\\"\]"/u)
  }
  await write({ as: 'state', codes: [HALF] })
  await write({ as: 'value', codes: [] }, 'u')
  await settle()
  // The other domain's and the authority's
  expect(await owner.publishCheckpoint()).toHaveLength(2)
  expect([...owner.checkpointNotes.keys()]).toEqual(['app'])
  expect(owner.checkpointNotes.get('app')).toMatch(/^CHECKPOINT_STATE_TEXT:/u)
  await write({ as: 'state', codes: [0x61] })
  await settle()
  expect(await owner.publishCheckpoint('app')).toHaveLength(1)
}, 60_000)

it('an application goes on with such a state: each write returns once and is there once, and the root tells states apart', async () => {
  const { owner, open, settle, run } = await setup()
  const store = new MemoryBytesStore(), who = createLogIdentity()
  const other = await open(who, store)
  const roots = new Set<string | undefined>()
  const states: unknown[] = []
  // The same topic, one more of its domain, one of another domain; each time another half
  for (const half of [HALF, HALF + 1, OTHER_HALF, BOM]) {
    expect(await run('t', { as: 'set', codes: [half, 0x61] })).toMatchObject({ status: 'accepted' })
    states.push(await owner.query('t', null))
    roots.add(owner.revision.stateRoot)
  }
  expect(states).toEqual([HALF, HALF + 1, OTHER_HALF, BOM].map(c => ({ title: String.fromCharCode(c, 0x61) })))
  expect(roots.size).toBe(4)
  expect(await run('t', { as: 'state', codes: [HALF] })).toMatchObject({ status: 'accepted' })
  for (const topic of ['t2', 'u']) {
    const before = owner.revision.stateRoot
    expect(await run(topic, { as: 'value', codes: [0x61] })).toMatchObject({ status: 'accepted', result: 'a' })
    expect(owner.revision.stateRoot).not.toBe(before)
    expect(await owner.query(topic, null)).toEqual({ n: 1 })
  }
  const view = await owner.readView()
  expect(await view.query('t', null)).toMatchObject({ title: String.fromCharCode(HALF) })
  expect(view.stateRoot).toBe(owner.revision.stateRoot)
  await settle()
  await other.sync()
  expect(other.revision.stateRoot).toBe(owner.revision.stateRoot)
  await expect(owner.session.exportCheckpoint('app')).rejects.toThrow(/^CHECKPOINT_STATE_TEXT:/u)
  await other.close()
  const reopened = await open(who, store)
  expect(reopened.revision.stateRoot).toBe(owner.revision.stateRoot)
  expect(await reopened.query('t', null)).toEqual(await owner.query('t', null))
}, 60_000)

it('the same for a state with an object whose only key is $f64, which a number is written with', async () => {
  const { owner, open, settle, run } = await setup()
  const store = new MemoryBytesStore(), who = createLogIdentity()
  const other = await open(who, store)
  const roots: (string | undefined)[] = []
  for (const state of [{ v: { $f64: 'x' } }, { v: 1.5 }, { v: { $f64: '1.5' } }, { w: 1.5, v: { $f64: '1.5' } }, { w: { $f64: '1.5' }, v: { $f64: '1.5' } }, { $f64: 'x' }, { $f64: 'y' }]) {
    expect(await run('t', { as: 'json', json: JSON.stringify(state) })).toMatchObject({ status: 'accepted' })
    expect(await owner.query('t', null)).toEqual(state)
    roots.push(owner.revision.stateRoot)
  }
  expect(new Set(roots).size).toBe(roots.length)
  for (const topic of ['t2', 'u']) {
    expect(await run(topic, { as: 'value', codes: [0x61] })).toMatchObject({ status: 'accepted', result: 'a' })
    expect(await owner.query(topic, null)).toEqual({ n: 1 })
  }
  expect((await owner.readView()).stateRoot).toBe(owner.revision.stateRoot)
  await settle()
  await other.sync()
  expect(other.revision.stateRoot).toBe(owner.revision.stateRoot)
  await other.close()
  expect((await open(who, store)).revision.stateRoot).toBe(owner.revision.stateRoot)
  expect(await owner.publishCheckpoint()).toHaveLength(2)
  expect(owner.checkpointNotes.get('app')).toMatch(/^CHECKPOINT_STATE_TEXT: app .* the state of t holds, at "\[\\"\$f64\\"\]", .*\$f64/u)
  await owner.write('t', 'run', { as: 'json', json: '{"v":1.5}' })
  await settle()
  expect(await owner.publishCheckpoint('app')).toHaveLength(1)
}, 60_000)

it('a write whose text begins with a byte order mark is signed without it', async () => {
  const { run } = await setup()
  const written = await run('t', { as: 'echo', text: '\ufeff\ufefftitle' })
  expect(written).toMatchObject({ status: 'accepted', result: 'title' })
})
