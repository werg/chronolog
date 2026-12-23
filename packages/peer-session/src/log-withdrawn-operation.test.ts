// An operation whose fact an administrator withdraws: whoever waits for it is told.
import { afterEach, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { notaryPolicy } from './log-anchors.js'
import { LogService, createLog, createLogIdentity } from './log-session.js'

const cleanup: (() => Promise<unknown>)[] = []
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close() })

const SOON = 3_000
const soon = (work: Promise<unknown>) => Promise.race([work.catch(error => String(error)), new Promise(done => setTimeout(done, SOON, 'still waiting'))])

async function page() {
  const service = createLogIdentity(), owner = createLogIdentity(), clock = { t: Date.now() }, now = () => clock.t
  const host = new LogService({ identity: service, store: new MemoryBytesStore(), now, autoAnchor: false })
  const genesis = await createLog(host, { creator: owner, finality: notaryPolicy(service.publicKeyHex, { slackMs: 1_000, intervalMs: 0 }), domains: [{ domain: 'notes', isDefaultDomain: true, privacy: { content: 'public' }, topics: ['notes'] }] })
  const open = async (at: LogService, store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity: owner, host: at, store, syncIntervalMs: 0, now })
    cleanup.push(() => app.close())
    await app.sync().catch(() => undefined)
    return app
  }
  /** Everything held so far becomes final. */
  const settle = async (...apps: LogApplicationSession[]) => {
    for (let i = 0; i < 2; i++) { await host.anchor(); clock.t += 2_000; await host.anchor() }
    for (const app of apps) await app.sync().catch(() => undefined)
  }
  const app = await open(host), text = new TextEncoder()
  const module = await app.cas.put(text.encode(`import { get } from 'chronolog:cas';
export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), JSON.parse(get(tx.payload)).bytesHex.length] } }, query(state) { return state } }`), [], 'public')
  await app.session.bindTopic({ domain: 'notes', topic: 'notes', module: 'cas:sha256-' + module })
  const note = await app.cas.put(text.encode('a note'), [], 'public')
  await app.session.publishContent([note])
  await app.sync()
  // A device that everything reaches but this note
  const without = new Proxy(host, { get(target, name) {
    const value = Reflect.get(target, name) as unknown
    if (typeof value !== 'function') return value
    return (...args: unknown[]) => JSON.stringify(args).includes(note) && /content|blob/iu.test(String(name)) && !/hold/iu.test(String(name))
      ? Promise.reject(new Error('unreachable')) : (value as (...a: unknown[]) => unknown).apply(target, args)
  } })
  const store = new MemoryBytesStore(), far = await open(without, store)
  return { app, far, settle, reopen: () => open(without, store), write: (at: LogApplicationSession) => at.submit({ updates: [{ topic: 'notes', input: `cas:sha256-${note}` }] }) }
}

it('an operation withdrawn after it was taken answers at once', async () => {
  const { app, write } = await page()
  const op = await write(app)
  expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
  await app.withdraw([op.id])
  await app.sync()
  expect(await soon(op.materialized())).toMatchObject({ outcome: 'rejected', rejectionCode: 'withdrawn' })
  // Withdrawn before it was sent: the service took no write, and the refusal says why
  await app.recheckOwnWrites()
  expect((await app.refusals()).map(r => r.code)).toEqual(['withdrawn'])
}, 30_000)

it('an operation withdrawn while its device waits for content answers at once', async () => {
  const { app, far, write } = await page()
  const op = await write(far)
  expect(await soon(op.materialized())).toBe('still waiting')
  await far.sync().catch(() => undefined)
  expect([...far.session.interruptedFolds.keys()]).toEqual(['notes'])
  await app.sync()
  await app.withdraw([op.id])
  await far.sync()
  expect([...far.session.interruptedFolds.keys()]).toEqual([])
  expect(await soon(op.materialized())).toMatchObject({ outcome: 'rejected', rejectionCode: 'withdrawn' })
}, 30_000)

it('whoever waits already is told when another device withdraws it, and after reopening too', async () => {
  const { app, far, reopen, settle, write } = await page()
  const op = await write(far), local = op.materialized(), final = op.finalized()
  await far.sync().catch(() => undefined)
  await app.sync()
  await app.withdraw([op.id])
  await far.sync().catch(() => undefined)
  expect(await soon(local)).toMatchObject({ outcome: 'rejected', rejectionCode: 'withdrawn' })
  expect(await op.inspect()).toMatchObject({ pending: null, finalized: false, materialized: { outcome: 'rejected', rejectionCode: 'withdrawn' } })
  // Its signers can still refuse the withdrawal: the final answer waits for them
  expect(await soon(final)).toBe('still waiting')
  await settle(app, far)
  expect(await soon(final)).toMatchObject({ outcome: 'rejected', rejectionCode: 'withdrawn' })
  expect(await op.inspect()).toMatchObject({ status: 'refused', finalized: true })
  await far.close()
  const again = await (await reopen()).operations.get(op.operationId)
  for (const answer of [again!.materialized(), again!.finalized()]) expect(await soon(answer)).toMatchObject({ outcome: 'rejected', rejectionCode: 'withdrawn' })
}, 60_000)
