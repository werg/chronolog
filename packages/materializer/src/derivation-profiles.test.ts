import { describe, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putDerivationNode, type DerivationProfile } from '@chronolog/records'
import { evaluateDerivation, type DerivationRunner, type DerivationRunnerRegistry } from './derivation.js'

async function fixture(profile: DerivationProfile = 'wasi-proc-v2') {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const fn = casRef(await cas.put(utf8('pinned program'), [], 'public'))
  const inputRef = casRef(await cas.put(utf8('input bytes'), [], 'public'))
  const drv = await putDerivationNode(cas, {
    format: 'chronolog-drv/v2', profile, fn,
    inputs: [{ name: '__proto__', ref: inputRef }], params: {},
    limits: { maxFuel: 1000, maxMemoryBytes: 65_536 }, verifiable: true,
  })
  return { cas, fn, inputRef, drv }
}

describe('derivation execution profile dispatch', () => {
  it('only executes an explicitly registered Linux machine, even with an inherited exact key', async () => {
    const profile = 'wasm-linux-step-experimental-v1'
    const { cas, fn, drv } = await fixture(profile)
    const wrong = vi.fn<DerivationRunner>()
    const exact = vi.fn<DerivationRunner>(async () => casRef(await cas.put(utf8('step'), [], 'public')))
    const registry: Record<string, DerivationRunner> = Object.assign(Object.create({ [fn]: wrong }) as Record<string, DerivationRunner>, { '*': wrong })
    const options = { cas, drvRefOrHash: drv.ref, runners: { [profile]: registry, 'wasi-proc-v2': { [fn]: wrong } } }
    await expect(evaluateDerivation(options)).rejects.toThrow('DERIVATION_RUNNER_MISSING:' + profile)
    registry[fn] = exact
    await evaluateDerivation(options)
    expect(exact).toHaveBeenCalledOnce()
    expect(wrong).not.toHaveBeenCalled()
  })

  it('dispatches the exact process function without a QuickJS sandbox and preserves named inputs', async () => {
    const { cas, fn, inputRef, drv } = await fixture()
    const runner = vi.fn<DerivationRunner>(async (node, inputs, store, partition) => {
      expect(node.profile).toBe('wasi-proc-v2')
      expect(inputs).toEqual(Object.fromEntries([['__proto__', inputRef]]))
      expect(Object.hasOwn(inputs, '__proto__')).toBe(true)
      expect(store).toBe(cas)
      expect(partition).toBe('public')
      return casRef(await store.put(utf8('result'), [], partition))
    })
    const wildcard = vi.fn<DerivationRunner>()
    const legacy = vi.fn<DerivationRunner>()
    const result = await evaluateDerivation({
      cas, drvRefOrHash: drv.ref,
      runners: { 'wasi-proc-v2': { [fn]: runner, '*': wildcard } },
      wasiRunners: { [fn]: legacy, '*': legacy },
    })
    expect(result.fromCache).toBe(false)
    expect(runner).toHaveBeenCalledOnce()
    expect(wildcard).not.toHaveBeenCalled()
    expect(legacy).not.toHaveBeenCalled()
  })

  it('never applies another profile\'s wildcard or the legacy CAS lane to a process derivation', async () => {
    const { cas, fn, drv } = await fixture()
    const wrong = vi.fn<DerivationRunner>()
    await expect(evaluateDerivation({
      cas, drvRefOrHash: drv.ref,
      runners: { 'wasi-cas-v1': { [fn]: wrong, '*': wrong } },
      wasiRunners: { [fn]: wrong, '*': wrong },
    })).rejects.toThrow('DERIVATION_RUNNER_MISSING:wasi-proc-v2')
    expect(wrong).not.toHaveBeenCalled()
  })

  it('an explicit CAS profile registry replaces its legacy registration map', async () => {
    const { cas, fn, drv } = await fixture('wasi-cas-v1')
    const legacy = vi.fn<DerivationRunner>()
    await expect(evaluateDerivation({
      cas, drvRefOrHash: drv.ref, runners: { 'wasi-cas-v1': {} },
      wasiRunners: { [fn]: legacy, '*': legacy },
    })).rejects.toThrow('DERIVATION_RUNNER_MISSING:wasi-cas-v1')
    expect(legacy).not.toHaveBeenCalled()
  })

  it('memo reuse stays bound to the exact registered implementation and runner availability', async () => {
    const { cas, fn, drv } = await fixture()
    const entries = new Map<string, string>()
    const memo = { get: async (hash: string) => entries.get(hash) ?? null, set: async (hash: string, value: string) => { entries.set(hash, value) } }
    const first = vi.fn<DerivationRunner>(async () => casRef(await cas.put(utf8('first execution'), [], 'public')))
    const replacement = vi.fn<DerivationRunner>(async () => casRef(await cas.put(utf8('new execution'), [], 'public')))
    const registrations = { [fn]: first }
    const runners: DerivationRunnerRegistry = { 'wasi-proc-v2': registrations }
    const options = { cas, drvRefOrHash: drv.ref, runners, memo }
    const a = await evaluateDerivation(options)
    expect((await evaluateDerivation(options)).fromCache).toBe(true)
    registrations[fn] = replacement
    const b = await evaluateDerivation(options)
    expect(b.fromCache).toBe(false)
    expect(b.outputRef).not.toBe(a.outputRef)
    expect(first).toHaveBeenCalledOnce()
    expect(replacement).toHaveBeenCalledOnce()
    await expect(evaluateDerivation({ ...options, runners: {} })).rejects.toThrow('DERIVATION_RUNNER_MISSING:wasi-proc-v2')
  })

  it('requires a sandbox for the built-in QuickJS profile', async () => {
    const { cas, drv } = await fixture('quickjs-inline')
    await expect(evaluateDerivation({ cas, drvRefOrHash: drv.ref })).rejects.toThrow('DERIVATION_SANDBOX_MISSING:quickjs-inline')
  })

  it('rejects missing dependency links before dispatch even when the input graph is warm', async () => {
    const { cas, fn, drv } = await fixture()
    const raw = await cas.get(drv.hash, 'public')
    const forged = await cas.put(raw!.bytes, [], 'public')
    const runner = vi.fn<DerivationRunner>()
    await expect(evaluateDerivation({ cas, drvRefOrHash: forged, runners: { 'wasi-proc-v2': { [fn]: runner } } }))
      .rejects.toThrow('DRV_NODE_LINKS_INVALID')
    expect(runner).not.toHaveBeenCalled()
  })
})
