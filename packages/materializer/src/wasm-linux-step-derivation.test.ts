import { describe, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, casRef, parseCasRef } from '@chronolog/records'
import type { DerivationRunner } from './derivation.js'
import { DerivationTable } from './derivation-table.js'
import { MissingDependencyError } from './sandbox-errors.js'
import {
  putWasmLinuxStepDescriptor, readWasmLinuxStepDescriptor, validateWasmLinuxStepDescriptor,
  WASM_LINUX_STEP_DESCRIPTOR_FORMAT, WASM_LINUX_STEP_PROFILE,
} from './wasm-linux-step-derivation.js'

const sandbox = { invoke: async (): Promise<never> => { throw new Error('Linux steps must not use the machine host') } }
async function setup() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const program = casRef(await cas.put(utf8('machine'), [], 'public'))
  const state = casRef(await cas.put(utf8('predecessor'), [], 'public'))
  const d = { format: WASM_LINUX_STEP_DESCRIPTOR_FORMAT, profile: WASM_LINUX_STEP_PROFILE, program,
    maxMemoryBytes: 224 * 1024 * 1024, maxFuel: 1_000_000_000 } as const
  const fn = await putWasmLinuxStepDescriptor(cas, d)
  const run = vi.fn<DerivationRunner>(async () => casRef(await cas.put(utf8('successor'), [], 'public')))
  const options = { cas, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' as const }, linuxStepRunners: { [fn]: run } }
  return { cas, d, fn, run, options, request: { fn, inputs: { state }, context: null } }
}

describe('experimental Linux step descriptors', () => {
  it('pins a canonical machine grant under bounded fuel and aggregate stack/image limits', async () => {
    const { cas, d, fn } = await setup()
    expect(await readWasmLinuxStepDescriptor(cas, fn)).toEqual(d)
    for (const change of [
      { profile: 'wasi-proc-v2' }, { program: 'module.wasm' }, { host: {} }, { maxFuel: 0 }, { maxFuel: d.maxFuel + 1 },
      { maxMemoryBytes: 0 }, { maxMemoryBytes: 65_537 }, { maxMemoryBytes: d.maxMemoryBytes + 65_536 },
    ]) expect(() => validateWasmLinuxStepDescriptor({ ...d, ...change })).toThrow('LINUX_STEP_DESCRIPTOR_INVALID')
    const raw = canonicalJson(d)
    const unlinked = casRef(await cas.put(utf8(raw), [], 'public'))
    const padded = casRef(await cas.put(utf8(raw + ' '), [parseCasRef(d.program)], 'public'))
    for (const ref of [unlinked, padded]) {
      await expect(readWasmLinuxStepDescriptor(cas, ref)).rejects.toThrow('LINUX_STEP_DESCRIPTOR_NONCANONICAL')
    }
  })

  it('requires an exact local executor and a public binding, even with a usable attestation', async () => {
    const { cas, d, fn, request, options, run } = await setup()
    const writer = new DerivationTable(options)
    await writer.resolve(request)
    const answer = writer.known(request)!
    const signerHex = 'a'.repeat(64)
    const claims = vi.fn(() => [{ runtime: answer.profile, signerHex, factId: 'b'.repeat(64),
      outputRoot: answer.outputRoot, readsRoot: answer.readsRoot }])
    await cas.put(utf8(canonicalJson(d)), [parseCasRef(d.program)], 'private')
    for (const override of [
      { linuxStepRunners: { '*': run } },
      { linuxStepRunners: Object.create({ [fn]: run }) as Record<string, DerivationRunner> },
      { partition: 'private' as const },
      ...(['trust', 'claims-only'] as const).map(mode => ({ policy: { mode, threshold: 1, trustedSigners: new Set([signerHex]) } })),
    ]) {
      const reader = new DerivationTable({ ...options, ...override, claims })
      await expect(reader.resolve(request)).rejects.toThrow('DERIVE_RUNTIME_UNAVAILABLE:')
      expect(reader.known(request)).toBeUndefined()
    }
    expect(claims).not.toHaveBeenCalled()
    expect(run).toHaveBeenCalledOnce()
    const denied = new DerivationTable({ ...options, allowed: new Set() })
    expect(denied.answer(request)).toEqual({ error: 'DERIVE_FN_NOT_GRANTED' })
    expect(await denied.verifyRequest(request)).toBeUndefined()
  })

  it('refuses request overrides but leaves missing state and local faults retryable', async () => {
    const { fn, options, request, run } = await setup()
    const table = new DerivationTable(options)
    for (const change of [
      { inputs: null }, { inputs: { state: 'raw state' } }, { context: { hidden: true } },
      { inputs: { ...request.inputs, maxFuel: 999 } }, { inputs: { ...request.inputs, program: fn } },
    ]) {
      const malformed = { ...request, ...change }
      await table.resolve(malformed)
      expect(table.answer(malformed)).toEqual({ output: { rejected: 'linux:invalid_input' } })
    }
    const absent = { ...request, inputs: { state: casRef('c'.repeat(64)) } }
    await expect(table.resolve(absent)).rejects.toBeInstanceOf(MissingDependencyError)
    expect(table.known(absent)).toBeUndefined()
    expect(run).not.toHaveBeenCalled()
    const fault = new Error('runner unavailable')
    run.mockRejectedValueOnce(fault)
    await expect(table.resolve(request)).rejects.toBe(fault)
    expect(table.known(request)).toBeUndefined()
    await table.resolve(request)
    expect(table.known(request)?.basis).toBe('executed')
  })
})
