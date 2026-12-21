import { describe, expect, it } from 'vitest'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { AUTHORITY_DOMAIN, LogApplicationSession, LogService, LogSession, createLog, createLogIdentity, notaryPolicy } from './index.js'

// A template's instance (`tpl/<id>`) keeps the program it was created with when the template is
// bound again (chronolog-os `upgradeOs` rebinds `proc-tree`). A device that kept running holds
// that program; one that starts from a checkpoint (or a kept fold) imports a state naming it while
// the bindings at the cut name only the new one. It must still run the old instance's commands
// with the old program instead of interrupting the domain's fold (TOPIC_PROGRAM_MISSING).
const counter = (factor: number) => `
export default {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' ? state : { n: 0 }
    return { ok: true, state: { n: (cur.n ?? 0) + (tx.payload?.delta ?? 1) * ${factor} } }
  },
  query(state) { return state },
}
`
const SLACK = 1_000

describe('template instances across a rebind and a checkpoint', () => {
  it('a device starting from a checkpoint runs an instance created before the rebind with its own program, and a new instance with the new one', async context => {
    const notary = createLogIdentity()
    const clock = { offsetMs: 0 }
    const now = () => 1_700_000_000_000 + clock.offsetMs
    const host = new LogService({ identity: notary, store: new MemoryBytesStore(), now, autoAnchor: false })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      finality: notaryPolicy(notary.publicKeyHex, { slackMs: SLACK, intervalMs: 0 }),
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['tpl'] }],
    })
    const settle = async (...apps: readonly LogApplicationSession[]) => {
      for (const app of apps) await app.caughtUp()
      await host.anchor()
      clock.offsetMs += SLACK + 5_000
      await host.anchor()
      for (const app of apps) { await app.caughtUp(); await app.caughtUp() }
    }

    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
    context.onTestFinished(() => setup.close())
    await setup.bootFromHost()
    const bind = async (factor: number, instanceCommands?: readonly string[]) => {
      const module = `cas:sha256-${await cas.put(new TextEncoder().encode(counter(factor)), [], 'public')}`
      return setup.bindTopic({ domain: 'app', topic: 'tpl', module, initialState: { n: 0 }, ...(instanceCommands ? { config: { instanceCommands } } : {}) })
    }
    expect((await bind(1, ['add'])).ok).toBe(true)

    const writer = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false, checkpoints: { publishEvery: 0 }, now })
    context.onTestFinished(() => writer.close())
    await writer.caughtUp()
    clock.offsetMs += 100
    expect((await (await writer.write('tpl/old', 'add', { delta: 1 })).materialized()).outcome).toBe('accepted')

    // The template is bound again: the instance made before keeps the first program
    clock.offsetMs += 100
    await setup.syncWithHost()
    expect((await bind(100)).ok).toBe(true)
    await writer.caughtUp()
    clock.offsetMs += 100
    expect((await (await writer.write('tpl/old', 'add', { delta: 1 })).materialized()).outcome).toBe('accepted')
    expect(writer.topic('tpl/old')).toEqual({ n: 2 })
    await settle(writer)
    const published = await writer.publishCheckpoint('app')
    expect(published.map(cp => cp.claim.domain)).toEqual(['app'])

    // A device of the owner that starts from that checkpoint
    const reader = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false, checkpoints: { publishEvery: 0 }, now })
    context.onTestFinished(() => reader.close())
    await reader.caughtUp()
    expect(reader.session.checkpointBaseOf('app')).toBeDefined()
    expect(reader.topic('tpl/old')).toEqual({ n: 2 })
    clock.offsetMs += 100
    const readerOp = await reader.write('tpl/old', 'add', { delta: 1 })
    expect(reader.session.interruptedFolds.size).toBe(0)
    expect((await readerOp.materialized()).outcome).toBe('accepted')
    // The old program (x1), not the template's current one (x100)
    expect(reader.topic('tpl/old')).toEqual({ n: 3 })
    // The template topic itself runs the current program (x100)
    clock.offsetMs += 100
    expect((await (await reader.write('tpl', 'add', { delta: 1 })).materialized()).outcome).toBe('accepted')
    expect(reader.topic('tpl')).toEqual({ n: 100 })

    // Started from an authority checkpoint as well, the device reads no history before its cut (the
    // first binding): the checkpoint carries the binding of the program the old instance still runs
    await settle(writer, reader)
    expect((await writer.publishCheckpoint()).some(cp => cp.claim.domain === AUTHORITY_DOMAIN)).toBe(true)
    const cold = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false, checkpoints: { publishEvery: 0 }, now })
    context.onTestFinished(() => cold.close())
    await cold.caughtUp()
    expect(cold.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeDefined()
    expect(cold.session.checkpointBaseOf('app')).toBeDefined()
    const before = (cold.topic('tpl/old') as { n: number }).n
    clock.offsetMs += 100
    const coldOp = await cold.write('tpl/old', 'add', { delta: 1 })
    expect(cold.session.interruptedFolds.size).toBe(0)
    expect((await coldOp.materialized()).outcome).toBe('accepted')
    expect(cold.topic('tpl/old')).toEqual({ n: before + 1 })
    await cold.session.authorityCheckpointChecked()
    expect(cold.session.authorityCheckpointWarnings).toEqual([])
  }, 60_000)
})
