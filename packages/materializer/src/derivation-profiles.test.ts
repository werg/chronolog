import { describe, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putDerivationNode } from '@chronolog/records'
import { evaluateDerivation, type DerivationRunner, type DerivationRunnerRegistry } from './derivation.js'

async function fixture() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const fn = casRef(await cas.put(utf8('pinned program'), [], 'public'))
  const inputRef = casRef(await cas.put(utf8('input bytes'), [], 'public'))
  const drv = await putDerivationNode(cas, {
    format: 'chronolog-drv/v2', profile: 'wasi-proc-v2', fn,
    inputs: [{ name: '__proto__', ref: inputRef }], params: {},
    limits: { maxFuel: 1000, maxMemoryBytes: 65_536 }, verifiable: true,
  })
  return { cas, fn, drv }
}

describe('derivation execution profile dispatch', () => {

  it('never applies another profile\'s wildcard to a process derivation', async () => {
    const { cas, fn, drv } = await fixture()
    const wrong = vi.fn<DerivationRunner>()
    await expect(evaluateDerivation({
      cas, drvRefOrHash: drv.ref,
      runners: { 'wasi-cas-v1': { [fn]: wrong, '*': wrong } },
    })).rejects.toThrow('DERIVATION_RUNNER_MISSING:wasi-proc-v2')
    expect(wrong).not.toHaveBeenCalled()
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
