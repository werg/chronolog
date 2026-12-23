import { ContentAddressedStore, MemoryBytesStore, putPackageDag } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { describe, expect, it, vi, type TestContext } from 'vitest'
import { stateRootOf } from './domain-tree.js'
import { notaryPolicy } from './log-anchors.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from './log-session.js'

// Topics of one domain that share nothing never wait for each other (docs/PARALLEL_FOLDS.md).

const SOURCE = `export default {
  reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload.n] }; },
  query(state) { return state ?? []; }
};`

async function page(context: TestContext) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const { logId, domains } = await createLog(host, { creator: owner, creatorAccountId: 'owner', finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: 5000, intervalMs: 0 }),
    domains: [{ domain: 'd', isDefaultDomain: true, topics: ['slow', 'quick'] }] })
  const device = async (identity = owner, held = false) => {
    const sandbox = new QuickJsSandbox()
    context.onTestFinished(() => sandbox.dispose())
    const invoke = sandbox.invoke.bind(sandbox)
    let open!: () => void
    let gate: Promise<void> = Promise.resolve()
    const started: string[] = []
    /** Until `release`, every reduce of topic `slow` waits: a long run. */
    const hold = () => { gate = new Promise(r => { open = r }) }
    vi.spyOn(sandbox, 'invoke').mockImplementation(async input => {
      const topic = input.method === 'reduce' ? input.tx?.updates?.[input.tx.updateIndex ?? 0]?.topic : undefined
      if (topic !== undefined) started.push(topic)
      if (topic === 'slow') await gate
      return invoke(input)
    })
    // Held from before the first fold: opening already folds what the service answers
    if (held) hold()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const session = await LogSession.open({ logId, domains, identity, host, modules: { cas, sandbox } })
    const booted = session.bootFromHost()
    if (!held) await booted
    return { session, cas, started, hold, booted, release: () => open() }
  }
  const a = await device()
  const program = await putPackageDag(a.cas, { name: 'test/lanes', version: '1.0.0', runtime: 'esm-quickjs', exports: { '.': 'index.mjs' }, files: { 'index.mjs': SOURCE } }, 'public')
  for (const topic of ['slow', 'quick']) expect((await a.session.bindTopic({ domain: 'd', topic, module: program.ref, imports: {}, config: { topic } })).ok).toBe(true)
  await a.session.syncWithHost()
  const writer = createLogIdentity()
  await admitPrincipal(host, logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
  const write = (s: LogSession, topic: string, n: number) => s.authorCommand({ domain: 'd', topic, command: 'add', input: { n } })
  return { a, device, writer, write }
}

const within = <T>(p: Promise<T>, ms = 2000): Promise<T | 'waited'> => Promise.race([p, new Promise<'waited'>(r => setTimeout(r, ms, 'waited'))])

describe('topics of one domain', () => {
  it('a write does not wait for a write to another topic', async context => {
    const { a, write } = await page(context)
    a.hold()
    const slow = write(a.session, 'slow', 1)
    await vi.waitFor(() => expect(a.started).toContain('slow'))
    const quick = await within(write(a.session, 'quick', 2))
    a.release()
    await slow
    expect(quick).not.toBe('waited')
    expect([await a.session.query('d', 'slow', null), await a.session.query('d', 'quick', null)]).toEqual([[1], [2]])
  }, 30_000)

  it('catching up folds one topic while another still runs, and shows it', async context => {
    const { a, device, writer, write } = await page(context)
    await write(a.session, 'slow', 1)
    await write(a.session, 'quick', 2)
    await a.session.syncWithHost()
    const b = await device(writer, true)
    const synced = b.booted.then(() => b.session.syncWithHost())
    await vi.waitFor(() => expect(b.started).toContain('slow'))
    const shown = await within(vi.waitFor(async () => expect(await b.session.query('d', 'quick', null)).toEqual([2]), { timeout: 1900 }).then(() => 'shown', () => 'not shown'))
    b.release()
    await synced
    expect(shown).toBe('shown')
    expect(await b.session.query('d', 'slow', null)).toEqual([1])
  }, 30_000)

  it('a later update of a write reads what an earlier one answered, and nothing else reads it', async context => {
    const { a } = await page(context)
    const program = await putPackageDag(a.cas, { name: 'test/answers', version: '1.0.0', runtime: 'esm-quickjs', exports: { '.': 'index.mjs' }, files: { 'index.mjs': `export default {
      reduce(state, tx, ctx) {
        if (tx.payload.answer !== undefined) return { ok: true, keep: true, result: { said: tx.payload.answer } };
        return { ok: true, state: [0, 1, 2, 7, -1, 'x'].map(i => ctx.resultOf(i)) };
      },
      query(state, input, ctx) { return input === 'now' ? ctx.resultOf(0) : state; }
    };` } }, 'public')
    for (const topic of ['slow', 'quick']) expect((await a.session.bindTopic({ domain: 'd', topic, module: program.ref, imports: {} })).ok).toBe(true)
    await a.session.authorCommand({ domain: 'd', topic: 'slow', command: 'do', input: { answer: 'one' }, more: [{ topic: 'quick', command: 'do', input: { read: true } }] })
    expect(await a.session.query('d', 'quick', null)).toEqual([{ said: 'one' }, null, null, null, null, null])
    // A write of its own has no earlier update, whatever the topic keeps
    await a.session.authorCommand({ domain: 'd', topic: 'quick', command: 'do', input: { read: true } })
    expect(await a.session.query('d', 'quick', null)).toEqual([null, null, null, null, null, null])
    expect(await a.session.query('d', 'slow', 'now')).toBeNull()
  }, 30_000)

  it('keeps the newest results of a topic with its state: read by any device, and on from a checkpoint or a reopen', async context => {
    const { a, device, writer } = await page(context)
    const program = await putPackageDag(a.cas, { name: 'test/results', version: '1.0.0', runtime: 'esm-quickjs', exports: { '.': 'index.mjs' }, files: { 'index.mjs': `export default {
      reduce(state, tx) { return tx.payload.n === 0 ? { ok: true, state: 'set' } : { ok: true, keep: true, result: { n: tx.payload.n, state } }; },
      query(state, input, ctx) { return input === 'last' ? ctx.results()?.at(-1).result ?? null : input === 'nested' ? ctx.query('answers', 'last') : state; }
    };` } }, 'public')
    expect((await a.session.bindTopic({ domain: 'd', topic: 'answers', module: program.ref, imports: {}, config: { results: 3 } })).ok).toBe(true)
    const run = (n: number) => a.session.authorCommand({ domain: 'd', topic: 'answers', command: 'run', input: { n } })
    const written = []
    for (const n of [0, 1, 2, 3, 4]) written.push(await run(n))
    const kept = [2, 3, 4].map(n => ({ n, state: 'set' }))
    const results = await a.session.results('answers')
    expect(results.map(r => r.result)).toEqual(kept)
    expect(results.at(-1)).toMatchObject({ factId: written[4]!.factId, authorHex: a.session.identity.publicKeyHex })
    expect((await a.session.results('answers', { limit: 1 })).map(r => r.result)).toEqual(kept.slice(-1))
    expect(await a.session.query('d', 'answers', null)).toBe('set')
    // A query an application asks reads them, of the live fold and of a snapshot; what a program asks does not
    expect(await a.session.query('d', 'answers', 'last')).toEqual(kept.at(-1))
    const snapshot = a.session.captureSnapshot()
    expect(await a.session.queryAtSnapshot(snapshot, 'd', 'answers', 'last')).toEqual(kept.at(-1))
    expect(await a.session.query('d', 'answers', 'nested')).toBeNull()
    // A simulation answers with what the command would, and keeps nothing
    const tried = await a.session.simulateCommand({ domain: 'd', parts: [{ topic: 'answers', command: 'run', input: { n: 9 } }] })
    expect(tried.outcomes).toMatchObject([{ status: 'accepted', result: { n: 9, state: 'set' } }])
    expect(await a.session.results('answers')).toEqual(results)
    await a.session.syncWithHost()
    const b = await device(writer)
    await b.session.syncWithHost()
    expect(await b.session.results('answers')).toEqual(results)
    expect(stateRootOf(b.session.getEngine('d'))).toBe(stateRootOf(a.session.getEngine('d')))
  }, 30_000)
})
