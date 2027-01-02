/**
 * A device that starts a private log's authority from a checkpoint (docs/FINALITY.md "Statements
 * from a checkpoint") goes on as any other where the domain has nothing settled before that cut:
 * it writes, opens again from what it kept and writes again.
 */
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createInProcessSandbox } from '@chronolog/materializer'
import { describe, expect, it, onTestFinished } from 'vitest'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { AuthorityBeforeBaseError } from './log-authority-view.js'
import { LogSession, createLog, createLogIdentity, generateEpochKey, groupEpoch, type LogPrincipalIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'

const APPEND = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload.text] } }, query(state) { return state } }'

/** A private page as a browser makes it: its host votes, and its owner's device publishes the authority's checkpoint. */
async function privatePage() {
  const notary = createLogIdentity(), owner = createLogIdentity(), clock = { t: 1_000_000 }, now = () => clock.t
  const host = new LogService({ identity: notary, store: new MemoryBytesStore(), now, autoVote: false })
  const group = 'd'.repeat(64), key = generateEpochKey()
  const genesis = await createLog(host, { creator: owner, createdAtMs: clock.t, finality: notaryPolicy(notary.publicKeyHex, { quietMs: 500, intervalMs: 0 }),
    settings: { '/': { readers: { group } } }, initialGroups: [groupEpoch(group, key)] })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(APPEND), [], 'public')}`
  await setup.publishContent([module.slice('cas:sha256-'.length)])
  expect((await setup.bindTopic({ topic: 'notes', module, initialState: [] })).ok).toBe(true)
  await setup.close()
  const open = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 }, prefetch: false })
    onTestFinished(() => app.close())
    return app
  }
  const first = await open(owner)
  first.session.setGroupKey(group, key)
  await first.caughtUp()
  const settle = async () => { await first.caughtUp(); await host.vote(); clock.t += 6_000; await host.vote(); await first.caughtUp(); await first.caughtUp() }
  /**
   * Settle, and publish what a new device starts from: the authority alone. An owner's device publishes a domain
   * by itself only once something settled in it, so this is what a page nobody has written to has.
   */
  const checkpoint = async () => { await settle(); expect((await first.publishCheckpoint(AUTHORITY_DOMAIN)).map(c => c.domain)).toEqual([AUTHORITY_DOMAIN]) }
  /** A new device of the log, not yet opened: each `call` opens it from what it kept, and closes it. */
  const device = async (role: 'writer' | 'reader') => {
    const identity = createLogIdentity(), store = new MemoryBytesStore()
    clock.t += 100
    await first.admit({ key: identity.id, gives: [{ may: [`role:${role}`] }] })
    return async <T>(work: (app: LogApplicationSession) => Promise<T>): Promise<T> => {
      const app = await open(identity, store)
      try {
        await app.sync()
        await app.caughtUp()
        expect(app.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeDefined()
        expect(app.session.checkpointBaseOf('/')).toBeUndefined()
        const value = await work(app)
        await app.sync()
        return value
      } finally { await app.close() }
    }
  }
  const add = async (app: LogApplicationSession, text: string) => (await (await app.write('notes', 'add', { text })).materialized()).outcome
  return { owner: first, settle, checkpoint, device, add }
}

describe('a private log started from an authority checkpoint', () => {
  it('opens again and takes writes while the domain has nothing settled', async () => {
    const page = await privatePage()
    await page.checkpoint()
    const call = await page.device('writer')
    // Written before the page key reaches it: kept, and sent once it can be sealed
    expect(await call(app => page.add(app, 'first'))).toBe('accepted')
    await page.checkpoint()

    expect(await call(app => page.add(app, 'second'))).toBe('accepted')
    expect(await call(app => app.query<string[]>('notes', null))).toEqual(['first', 'second'])
    await page.settle()
    expect(page.owner.topic('notes')).toEqual(['first', 'second'])
  })

  it('refuses the write of a reader there, and still answers nothing about the time before the cut', async () => {
    const page = await privatePage()
    await page.checkpoint()
    const call = await page.device('reader')
    await page.settle()

    await call(async app => {
      await expect((async () => page.add(app, 'no'))()).resolves.toBe('rejected')
      const view = app.session.authority!
      expect(() => view.registersAt(view.startsAtMs - 1)).toThrow(AuthorityBeforeBaseError)
    })
    await page.settle()
    expect(page.owner.topic('notes') ?? []).toEqual([])
  })
})
