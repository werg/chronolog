import { afterEach, describe, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, parseCasRef, putDerivationNode } from '@chronolog/records'
import type { DerivationRunner } from '@chronolog/materializer'
import { deferred } from './content-test-fixture.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { sessionFixture } from './test-fixture.js'

const cleanup: Array<() => Promise<void>> = []
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close() })

describe('session content publication ownership', () => {
  it('keeps content recoverable when a signed write persists but its acknowledgement fails', async () => {
    const fixture = await sessionFixture({ count: 1, privateLog: false })
    const session = await fixture.open(0); cleanup.push(() => session.close())
    const store = fixture.stores[0]!, put = store.put.bind(store)
    const fault = vi.spyOn(store, 'put').mockImplementation(async (key, bytes) => {
      await put(key, bytes)
      if (key.includes('/public-op/')) throw new Error('WRITE_ACK_LOST')
    })
    try {
      await expect(session.installPackage({
        name: 'retained/recovered',
        files: { 'index.js': 'export default { reduce(state, tx) { return { ok: true, state: tx.payload }; } };' },
        exports: { '.': 'index.js' },
      }, { alias: 'app/recovered', topics: { recovered: {} } })).rejects.toThrow('WRITE_ACK_LOST')
    } finally { fault.mockRestore() }
    await session.close()
    await new ContentAddressedStore({ store }).collectGarbage([])
    const reopened = await fixture.open(0); cleanup.push(() => reopened.close())
    const op = await reopened.submit({ visibility: 'public', awaitMaterialized: true, updates: [{ topic: 'recovered', input: 'survived' }] })
    expect((await op.materialized()).outcome).toBe('accepted')
    expect(reopened.topic('recovered')).toBe('survived')
  })

  it('keeps an installed package replayable after its log closes and another session collects garbage', async () => {
    const fixture = await sessionFixture({ count: 1, privateLog: false })
    const session = await fixture.open(0); cleanup.push(() => session.close())
    const installed = await session.installPackage({
      name: 'retained/package',
      files: { 'index.js': 'export default { reduce(state, tx) { return { ok: true, state: tx.payload }; } };' },
      exports: { '.': 'index.js' },
    }, { alias: 'app/retained', topics: { retained: {} } })
    await session.submit({ visibility: 'public', awaitMaterialized: true, updates: [{ topic: 'retained', input: 'first' }] })
    await session.close()
    const collector = new ContentAddressedStore({ store: fixture.stores[0]! })
    await collector.collectGarbage([])
    expect(await collector.get(parseCasRef(installed.pkgRef), 'public')).not.toBeNull()
    const reopened = await fixture.open(0); cleanup.push(() => reopened.close())
    await reopened.submit({ visibility: 'public', awaitMaterialized: true, updates: [{ topic: 'retained', input: 'after-gc' }] })
    expect(reopened.topic('retained')).toBe('after-gc')
  })

  it.each(['wasi-cas-v1', 'wasi-proc-v1', 'wasi-proc-v2'] as const)('holds a running %s derivation, publishes exact memo roots, and releases intermediate nodes', async profile => {
    const fixture = await sessionFixture({ count: 1, privateLog: false })
    const session = await fixture.open(0); cleanup.push(() => session.close())
    const builder = await session.cas.put(utf8('test WASI runner identity'), [], 'public')
    const drv = await putDerivationNode(session.cas, {
      format: 'chronolog-drv/v2', profile, fn: casRef(builder), inputs: [], params: {}, verifiable: true,
      limits: { maxMemoryBytes: 1024 * 1024, maxFuel: 1000 },
    }, 'public')
    const entered = deferred<void>(), resume = deferred<void>()
    let intermediate = '', output = ''
    const runner: DerivationRunner = async (_drv, _inputs, cas, partition) => {
      intermediate = await cas.put(utf8('unreferenced scratch data'), [], partition)
      const leaf = await cas.put(utf8('retained output leaf'), [], partition)
      output = await cas.put(utf8('retained output root'), [leaf], partition)
      entered.resolve(); await resume.promise
      return casRef(output)
    }
    const evaluating = session.evaluateDerivation(drv.ref, { runners: { [profile]: { '*': runner } } })
    await entered.promise
    const collector = new ContentAddressedStore({ store: fixture.stores[0]! })
    try {
      await collector.collectGarbage([])
      expect(await collector.get(intermediate, 'public')).not.toBeNull()
      expect(await collector.get(output, 'public')).not.toBeNull()
    } finally { resume.resolve() }
    const result = await evaluating
    expect(result.fromCache).toBe(false)
    await session.close()
    await collector.collectGarbage([])
    expect(await collector.get(intermediate, 'public')).toBeNull()
    expect(await collector.get(output, 'public')).not.toBeNull()
    const reopened = await fixture.open(0); cleanup.push(() => reopened.close())
    await expect(reopened.evaluateDerivation(drv.ref)).rejects.toThrow(`DERIVATION_RUNNER_MISSING:${profile}`)
    const replayRunner: DerivationRunner = async (_drv, _inputs, cas, partition) => {
      const leaf = await cas.put(utf8('retained output leaf'), [], partition)
      return casRef(await cas.put(utf8('retained output root'), [leaf], partition))
    }
    const replayed = await reopened.evaluateDerivation(drv.ref, { runners: { [profile]: { '*': replayRunner } } })
    expect(replayed.fromCache).toBe(false)
    expect(replayed.outputRef).toBe(result.outputRef)
  })

  it('recomputes a persisted derivation memo independently', async () => {
    const fixture = await sessionFixture({ count: 1, privateLog: false })
    const session = await createApplicationSession({
      device: await openApplicationDevice({ store: fixture.stores[0]!, create: true, managedSigner: fixture.identities[0]!, managedWrapKey: fixture.wrapPairs[0]! }),
      genesis: fixture.genesisBytes,
      casNodes: fixture.casNodes,

    }); cleanup.push(() => session.close())
    const builder = await session.cas.put(utf8('audited WASI runner'), [], 'public')
    const drv = await putDerivationNode(session.cas, {
      format: 'chronolog-drv/v2', profile: 'wasi-cas-v1', fn: casRef(builder), inputs: [], params: {}, verifiable: true,
      limits: { maxMemoryBytes: 1024 * 1024, maxFuel: 1000 },
    }, 'public')
    let runs = 0
    const casRunners = { '*': async (_drv: unknown, _inputs: unknown, cas: ContentAddressedStore) => {
      runs++
      return casRef(await cas.put(utf8('verified output'), [], 'public'))
    } }
    const first = await session.evaluateDerivation(drv.ref, { runners: { 'wasi-cas-v1': casRunners } })
    const second = await session.evaluateDerivation(drv.ref, { runners: { 'wasi-cas-v1': casRunners } })
    expect(runs).toBe(2)
    expect(second.fromCache).toBe(false)
    expect(second.outputRef).toBe(first.outputRef)
  })
})
