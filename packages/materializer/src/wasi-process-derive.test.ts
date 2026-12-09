import { describe, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, contentResourceHashes, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import { DerivationTable, type DerivationClaim } from './derivation-table.js'
import { createWasiProcessRunner } from './wasi-process-runner.js'
import { evaluateDerivation } from './derivation.js'
import {
  WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE, putWasiProcessDescriptor,
  readWasiProcessDescriptor, type WasiProcessDerivationOutput,
} from './wasi-process-derivation.js'
import { buildInvocationWasiProcWasm, buildManyFilesWasiProcWasm, buildTestWasiProcWasm } from './wasi-process-test-fixture.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { WASM_GROW_REFUSED_GLOBAL_EXPORT } from './wasm-sandbox.js'

const signer = '1'.repeat(64)
const sandbox = { invoke: async (): Promise<never> => { throw new Error('WASI must use the standard runner, not a machine host') } }
const params = { args: ['echo'], env: { LANG: 'C' }, intentId: 'invocation-1', authorTimestampMs: 42, pageRoots: [] }

async function setup(wasm = buildInvocationWasiProcWasm(7), maxFuel = 1_000_000, maxMemoryBytes = 1024 * 1024) {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const program = await putBlobDag(cas, wasm, 'public')
  const fn = await putWasiProcessDescriptor(cas, {
    format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE, program: `cas:sha256-${program.hash}`,
    maxMemoryBytes, maxFuel,
  })
  const stdin = await putBlobDag(cas, utf8('native reducer input'), 'public')
  const request = { fn, inputs: { inputs: { stdin: `cas:sha256-${stdin.hash}` }, params }, context: { version: 1 } }
  const table = new DerivationTable({ cas, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' } })
  return { store, cas, fn, request, table }
}

describe('WASI processes inside the reducer derivation table', () => {
  it('records an oversized guest files tree as a stable output refusal without publishing its files', async () => {
    const env = await setup(buildManyFilesWasiProcWasm(), 10_000_000, 16 * 1024 * 1024)
    const before = new Set(await env.store.keys(''))
    await env.table.resolve(env.request)
    expect(env.table.known(env.request)?.output).toEqual({ rejected: 'wasi:output_limit' })
    // Only the inner invocation and table's outcome/read set are published, never guest artifacts.
    expect((await env.store.keys('')).filter(key => !before.has(key))).toHaveLength(3)
  })

  it('uses the canonical process evaluator, retains complete artifacts and reuses compiled code with fresh instances', async () => {
    const env = await setup()
    const compilation = vi.spyOn(WebAssembly, 'compile')
    try {
      await env.table.resolve(env.request)
      const first = env.table.known(env.request)!
      expect(first.profile).toBe(WASI_PROCESS_PROFILE)
      expect(first.basis).toBe('executed')
      const output = first.output as unknown as WasiProcessDerivationOutput
      expect(output.exitCode).toBe(7)
      expect(new TextDecoder().decode((await readBlobDag(env.cas, parseCasRef(output.stdoutRef)))!)).toBe('echo\0LANG=C\0native reducer input')
      const replay = await evaluateDerivation({ cas: env.cas, drvRefOrHash: output.derivationRef, runners: { 'wasi-proc-v1': { '*': createWasiProcessRunner() } } })
      expect(replay.outputRef).toBe(output.resultRef)
      expect((await env.table.record(env.request)).profile).toBe(WASI_PROCESS_PROFILE)

      const before = compilation.mock.calls.length
      const another = { ...env.request, inputs: { ...env.request.inputs, params: { ...params, args: ['second'] } } }
      await env.table.resolve(another)
      const other = env.table.known(another)!.output as unknown as WasiProcessDerivationOutput
      expect(new TextDecoder().decode((await readBlobDag(env.cas, parseCasRef(other.stderrRef)))!)).toBe('second\0')
      expect(compilation.mock.calls.length).toBe(before)
      expect(other.resultRef).not.toBe(output.resultRef)
      const stored = await env.cas.get(parseCasRef(first.outputRoot), 'public')
      expect(stored!.links).toEqual([...contentResourceHashes([first.output])].sort())
    } finally { compilation.mockRestore() }
  })

  it('accepts only exact-context claims with the right runtime, and independently overturns a forged output', async () => {
    const env = await setup()
    await env.table.resolve(env.request)
    const first = env.table.known(env.request)!
    const honest: DerivationClaim = { runtime: WASI_PROCESS_PROFILE, signerHex: signer, outputRoot: first.outputRoot, readsRoot: first.readsRoot, factId: 'f'.repeat(64) }
    const claiming = (claims: DerivationClaim[]) => new DerivationTable({
      cas: env.cas, sandbox, allowed: new Set([env.fn]), policy: { mode: 'claims-only', trustedSigners: new Set([signer]), threshold: 1 }, claims: () => claims,
    })
    const trusted = claiming([honest])
    await trusted.resolve(env.request)
    expect(trusted.known(env.request)).toMatchObject({ basis: 'claimed', profile: WASI_PROCESS_PROFILE, output: first.output })
    expect(await trusted.verifyClaimed()).toEqual({ verified: 1, overturned: [] })
    for (const runtime of [null, 'riscv-linux-v1', 'wasm-pure']) {
      await expect(claiming([{ ...honest, runtime }]).resolve(env.request)).rejects.toThrow('DERIVATION_AWAITING_ATTESTATION')
    }
    await expect(claiming([honest]).resolve({ ...env.request, context: { version: 2 } })).rejects.toThrow('DERIVATION_AWAITING_ATTESTATION')

    const privateOutput = { ...(first.output as Record<string, JsonValue>), secret: 'private output is not public by hash' }
    const privateRoot = `cas:sha256-${await env.cas.put(utf8(canonicalJson(privateOutput)), contentResourceHashes([privateOutput]), 'private')}`
    await expect(claiming([{ ...honest, outputRoot: privateRoot }]).resolve(env.request)).rejects.toBeInstanceOf(MissingDependencyError)

    const forged = { ...(first.output as Record<string, JsonValue>), exitCode: 0 }
    const forgedRoot = `cas:sha256-${await env.cas.put(utf8(canonicalJson(forged)), contentResourceHashes([forged]), 'public')}`
    const disputed = claiming([{ ...honest, outputRoot: forgedRoot }])
    await disputed.resolve(env.request)
    expect(disputed.hasClaimed).toBe(true)
    expect((await disputed.verifyClaimed()).overturned).toMatchObject([{ claimedOutputRoot: forgedRoot, executedOutputRoot: first.outputRoot }])
    expect(disputed.known(env.request)?.basis).toBe('executed')
    expect(disputed.known(env.request)?.output).toEqual(first.output)
  })

  it.each([['trap', 'wasi:trap'], ['loop', 'wasi:fuel_exhausted']] as const)('records a stable %s refusal without publishing guest pages', async (afterCommit, rejected) => {
    const env = await setup(buildTestWasiProcWasm({ afterCommit }), 10_000)
    const before = new Set(await env.store.keys(''))
    await env.table.resolve(env.request)
    const answer = env.table.known(env.request)!
    expect(answer.output).toEqual({ rejected })
    // Only the inner invocation and table's outcome/read set are published, never staged pages.
    expect((await env.store.keys('')).filter(key => !before.has(key))).toHaveLength(3)
  })

  it('refuses runtime overrides and invalid inputs, while missing content and host failures stay unavailable', async () => {
    const env = await setup()
    const invalid = { ...env.request, inputs: { ...env.request.inputs, maxFuel: 100_000_000 } }
    await env.table.resolve(invalid)
    expect(env.table.known(invalid)?.output).toEqual({ rejected: 'wasi:invalid_input' })
    const runtimeOverride = { ...env.request, inputs: { ...env.request.inputs, params: { ...params, metering: 'none' } } }
    await env.table.resolve(runtimeOverride)
    expect(env.table.known(runtimeOverride)?.output).toEqual({ rejected: 'wasi:invalid_input' })
    const hash = 'a'.repeat(64)
    const missing = { ...env.request, inputs: { ...env.request.inputs, inputs: { stdin: `cas:sha256-${hash}` } } }
    await expect(env.table.resolve(missing)).rejects.toMatchObject({ hash, name: 'MissingDependencyError' })
    expect(env.table.known(missing)).toBeUndefined()

    const unavailable = new DerivationTable({ cas: env.cas, sandbox, allowed: new Set([env.fn]), policy: { mode: 'execute' } })
    const original = env.cas.get.bind(env.cas)
    const failed = vi.spyOn(env.cas, 'get').mockImplementation(async (h, partition) => {
      if (h === parseCasRef(env.request.inputs.inputs.stdin)) throw new Error('WASI_FUEL_EXHAUSTED:storage error must not become an outcome')
      return original(h, partition)
    })
    try {
      await expect(unavailable.resolve(env.request)).rejects.toThrow('storage error must not become an outcome')
      expect(unavailable.known(env.request)).toBeUndefined()
    } finally { failed.mockRestore() }
  })

  it('refuses malformed code and input graphs, but fetches missing graph children and preserves compiler faults', async () => {
    const invalidCode = await setup(Uint8Array.of(0, 1, 2))
    await invalidCode.table.resolve(invalidCode.request)
    expect(invalidCode.table.known(invalidCode.request)?.output).toEqual({ rejected: 'wasi:module_rejected' })
    const env = await setup()
    const badTree = `cas:sha256-${await env.cas.put(utf8('not a file tree'), [], 'public')}`
    const badBlob = `cas:sha256-${await env.cas.put(utf8('not a blob branch'), [parseCasRef(env.request.inputs.inputs.stdin)], 'public')}`
    for (const [inputs, overrides] of [
      [{ files: badTree }, {}], [{ stdin: badBlob }, {}], [{ pages: badTree }, { pageRoots: ['pages'] }],
    ] as const) {
      const request = { ...env.request, inputs: { inputs, params: { ...params, ...overrides } } }
      await env.table.resolve(request)
      expect(env.table.known(request)?.output).toEqual({ rejected: 'wasi:invalid_input' })
    }

    const large = await putBlobDag(env.cas, new Uint8Array(70_000), 'public')
    const root = await env.cas.get(large.hash, 'public')
    const missing = root!.links[0]!
    for (const key of await env.store.keys('')) if (key.endsWith(missing)) await env.store.delete(key)
    const cold = new ContentAddressedStore({ store: env.store })
    const table = new DerivationTable({ cas: cold, sandbox, allowed: new Set([env.fn]), policy: { mode: 'execute' } })
    const request = { ...env.request, inputs: { ...env.request.inputs, inputs: { stdin: `cas:sha256-${large.hash}` } } }
    await expect(table.resolve(request)).rejects.toMatchObject({ name: 'MissingDependencyError', hash: missing })
    expect(table.known(request)).toBeUndefined()

    const compilation = vi.spyOn(WebAssembly, 'compile').mockRejectedValue(new WebAssembly.CompileError('engine unavailable'))
    try {
      await expect(table.resolve(env.request)).rejects.toThrow('engine unavailable')
      expect(table.known(env.request)).toBeUndefined()
    } finally { compilation.mockRestore() }
  })

  it('cannot turn backend exception text into a deterministic image-limit refusal', async () => {
    const env = await setup()
    const get = env.cas.get.bind(env.cas)
    const storage = vi.spyOn(env.cas, 'get').mockImplementation(async (hash, partition) => {
      if (hash === parseCasRef(env.request.inputs.inputs.stdin)) throw new Error('CAS_BLOB_READ_LIMIT_EXCEEDED')
      return get(hash, partition)
    })
    try {
      await expect(env.table.resolve(env.request)).rejects.toMatchObject({ name: 'HostFaultError' })
      expect(env.table.known(env.request)).toBeUndefined()
    } finally { storage.mockRestore() }
  })

  it('checks descriptor grants, canonical links and public partition even when the code is warm', async () => {
    const env = await setup()
    const d = await readWasiProcessDescriptor(env.cas, env.fn)
    expect(d.profile).toBe(WASI_PROCESS_PROFILE)
    const node = await env.cas.get(parseCasRef(env.fn), 'public')
    const broken = `cas:sha256-${await env.cas.put(node!.bytes, [], 'public')}`
    await expect(readWasiProcessDescriptor(env.cas, broken)).rejects.toThrow('WASI_PROCESS_DESCRIPTOR_LINKS_INVALID')
    const refused = new DerivationTable({ cas: env.cas, sandbox, allowed: new Set(), policy: { mode: 'execute' } })
    expect(refused.answer(env.request)).toEqual({ error: 'DERIVE_FN_NOT_GRANTED' })
    await refused.resolve(env.request)
    expect(refused.known(env.request)).toBeUndefined()
    const privateFn = await putWasiProcessDescriptor(env.cas, { ...d, maxFuel: d.maxFuel + 1 }, 'private')
    const privateTable = new DerivationTable({ cas: env.cas, sandbox, allowed: new Set([privateFn]), policy: { mode: 'execute' } })
    await expect(privateTable.resolve({ ...env.request, fn: privateFn })).rejects.toBeInstanceOf(MissingDependencyError)
    const privateBinding = new DerivationTable({ cas: env.cas, sandbox, allowed: new Set([privateFn]), policy: { mode: 'execute' }, refuse: 'DERIVE_PRIVATE_DOMAIN_UNSUPPORTED' })
    expect(privateBinding.answer({ ...env.request, fn: privateFn })).toEqual({ error: 'DERIVE_PRIVATE_DOMAIN_UNSUPPORTED' })
  })

  it('keeps a below-limit host memory failure unavailable instead of accepting a guest outcome', async () => {
    const env = await setup()
    const instantiate = WebAssembly.instantiate.bind(WebAssembly)
    // Simulate the flag the instrumented memory.grow sets when the engine refuses an affordable
    // growth. Its host-dependent result must not become a portable success, exit or trap.
    const refused = vi.spyOn(WebAssembly, 'instantiate').mockImplementation((async (module: WebAssembly.Module, imports?: WebAssembly.Imports) => {
      const instance = await instantiate(module, imports)
      return new Proxy(instance, {
        get(target, key) {
          if (key === 'exports') return { ...target.exports, [WASM_GROW_REFUSED_GLOBAL_EXPORT]: new WebAssembly.Global({ value: 'i32', mutable: true }, 1) }
          return Reflect.get(target, key, target)
        },
      })
    }))
    try {
      await expect(env.table.resolve(env.request)).rejects.toMatchObject({ name: 'HostFaultError' })
      expect(env.table.known(env.request)).toBeUndefined()
    } finally { refused.mockRestore() }
  })
})
