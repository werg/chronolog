import { afterEach, describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, parseCasRef, putDerivationNode } from '@chronolog/records'
import { deferred } from './content-test-fixture.js'
import { sessionFixture } from './test-fixture.js'

const cleanup: Array<() => Promise<void>> = []
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close() })

describe('session content publication ownership', () => {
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

  it('holds a running derivation, publishes exact memo roots, and releases unrelated intermediate nodes', async () => {
    const fixture = await sessionFixture({ count: 1, privateLog: false })
    const session = await fixture.open(0); cleanup.push(() => session.close())
    const builder = await session.cas.put(utf8('test WASI runner identity'), [], 'public')
    const drv = await putDerivationNode(session.cas, {
      format: 'chronolog-drv/v1', profile: 'wasi-cas-v1', builder: casRef(builder), inputs: {}, args: {},
      limits: { maxMemoryBytes: 1024 * 1024, maxFuel: 1000 },
    }, 'public')
    const entered = deferred<void>(), resume = deferred<void>()
    let intermediate = '', output = ''
    const evaluating = session.evaluateDerivation(drv.ref, { wasiRunners: { '*': async (_drv, cas, partition) => {
      intermediate = await cas.put(utf8('unreferenced scratch data'), [], partition)
      const leaf = await cas.put(utf8('retained output leaf'), [], partition)
      output = await cas.put(utf8('retained output root'), [leaf], partition)
      entered.resolve(); await resume.promise
      return casRef(output)
    } } })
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
    const cached = await reopened.evaluateDerivation(drv.ref)
    expect(cached.fromCache).toBe(true)
    expect(cached.outputRef).toBe(result.outputRef)
  })
})
