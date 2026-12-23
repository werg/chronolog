/**
 * What text a reducer may leave behind: any at all. Each unpaired surrogate becomes U+FFFD, in the
 * state, the result and the keys of both, and every other character stays as it is. So whatever a
 * program cuts in half, its domain folds on, is checkpointed, and a new device starts from there.
 */
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import * as fc from 'fast-check'
import { expect, it, onTestFinished } from 'vitest'
import { LogApplicationSession, LogService, LogSession, createLog, createLogIdentity, notaryPolicy, type LogPrincipalIdentity, stateRootOf } from '@chronolog/peer-session'

/** Writes come as code units: a signed write can't hold half a character itself. */
const PROGRAM = `const text = units => String.fromCharCode(...units)
export default {
  reduce(state, tx) {
    const entry = { [text(tx.payload.key)]: text(tx.payload.value) }
    return { ok: true, state: { list: [...(state?.list ?? []), entry, text(tx.payload.value)], last: { ...entry } }, result: { entry, list: [text(tx.payload.value)] } }
  },
  query(state) { return state },
}`
const units = (s: string) => Array.from({ length: s.length }, (_, i) => s.charCodeAt(i))
const NASTY = ['', '\u0000', 'a\u0000b', '\ufeff', '\ufeffa', '\ufeff\ufeff', '\ufffe', '\uffff', '\ufffd', '\ud800', '\udbff', '\udc00', '\udfff', 'x\ud83d', '\ude00x', '\ude00\ud83d', '\ud83d\ud83d\ude00', '😀', '__proto__', '\u2028']

async function log() {
  const service = createLogIdentity(), owner = createLogIdentity(), clock = { t: 1_000_000 }, now = () => clock.t
  const host = new LogService({ identity: service, store: new MemoryBytesStore(), now, autoAnchor: false })
  const genesis = await createLog(host, { creator: owner, createdAtMs: clock.t, finality: notaryPolicy(service.publicKeyHex, { slackMs: 1_000, intervalMs: 0 }), domains: [{ domain: 'app', isDefaultDomain: true, topics: ['t'] }] })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const root = await cas.put(new TextEncoder().encode(PROGRAM), [], 'public')
  await setup.publishContent([root])
  await setup.bindTopic({ domain: 'app', topic: 't', module: `cas:sha256-${root}`, initialState: null })
  await setup.close()
  const open = async (identity: LogPrincipalIdentity = owner, trust?: 'none') => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0, ...(trust !== undefined ? { trust } : {}) } })
    onTestFinished(() => app.close())
    await app.caughtUp()
    return app
  }
  const settle = async (app: LogApplicationSession) => { for (let i = 0; i < 2; i++) { await host.anchor(); clock.t += 2_000; await host.anchor(); await app.caughtUp() } }
  return { open, settle, clock }
}

it('every text a reducer makes is folded, checkpointed, and read back the same by a new device', async () => {
  const any = fc.oneof({ weight: 3, arbitrary: fc.constantFrom(...NASTY) }, { weight: 1, arbitrary: fc.array(fc.integer({ min: 0, max: 0xffff }), { maxLength: 6 }).map(u => String.fromCharCode(...u)) })
  await fc.assert(fc.asyncProperty(fc.array(fc.tuple(any, any), { minLength: 1, maxLength: 8 }), async writes => {
    const l = await log(), app = await l.open()
    for (const [key, value] of writes) { l.clock.t += 5; await app.write('t', 'put', { key: units(key), value: units(value) }) }
    await app.caughtUp()
    await l.settle(app)
    const [key, value] = writes.at(-1)!.map(s => s.toWellFormed()) as [string, string]
    expect(app.topic('t')).toMatchObject({ list: { length: 2 * writes.length } })
    expect(Object.entries((app.topic('t') as { last: object }).last)).toEqual([[key, value]])
    expect(await app.publishCheckpoint('app')).toHaveLength(1)
    const root = stateRootOf(app.session.getEngine('app'))
    for (const other of [await l.open(), await l.open(undefined, 'none')]) {
      expect(stateRootOf(other.session.getEngine('app'))).toBe(root)
      expect(other.topic('t')).toEqual(app.topic('t'))
      await other.close()
    }
    expect((await l.open()).session.checkpointBaseOf('app')).toBeDefined()
  }), { numRuns: 12, examples: [[NASTY.map(s => [s, s] as [string, string])], [[['\ud800', '\ud800']]], [[['\ufeff', '\ufeff']]]] })
}, 240_000)
