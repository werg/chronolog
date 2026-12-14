import { describe, expect, it, vi } from 'vitest'
import { CanonicalError, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, contentResourceHashes, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import { DerivationTable, type DerivationClaim } from './derivation-table.js'
import { createWasiProcessRunner } from './wasi-process-runner.js'
import { compileWasiProcessModule, runWasiProcess } from './wasi-cas-runner.js'
import { evaluateDerivation } from './derivation.js'
import {
  WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE, putWasiProcessDescriptor,
  readWasiProcessDescriptor, type WasiProcessDerivationOutput,
} from './wasi-process-derivation.js'
import { buildInvocationWasiProcWasm, buildManyFilesWasiProcWasm, buildManyPageHandlesWasiProcWasm, buildTestWasiProcWasm, buildWasiImportCallWasm } from './wasi-process-test-fixture.js'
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
  it('requires a separately pinned runtime for a legacy process descriptor', async () => {
    const env = await setup()
    const descriptor = await readWasiProcessDescriptor(env.cas, env.fn)
    const legacy = { ...descriptor, profile: 'wasi-proc-v1' }
    const fn = `cas:sha256-${await env.cas.put(utf8(canonicalJson(legacy)), [parseCasRef(descriptor.program)], 'public')}`
    const table = new DerivationTable({ cas: env.cas, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' } })
    await expect(table.resolve({ ...env.request, fn })).rejects.toThrow('DERIVE_RUNTIME_UNAVAILABLE:wasi-proc-v1')
    await expect(readWasiProcessDescriptor(env.cas, fn)).rejects.toThrow('WASI_PROCESS_DESCRIPTOR_INVALID')
  })

  it('keeps its execution store and partition when the caller mutates constructor options', async () => {
    const env = await setup()
    const options = { cas: env.cas, sandbox, allowed: new Set([env.fn]), policy: { mode: 'execute' as const }, partition: 'public' as 'public' | 'private' }
    const table = new DerivationTable(options)
    options.cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    options.partition = 'private'
    expect(table.cas).toBe(env.cas)
    expect(table.partition).toBe('public')
    const answer = await table.verifyRequest(env.request)
    expect(answer?.basis).toBe('executed')
    expect(await env.cas.get(parseCasRef(answer!.outputRoot), 'public')).not.toBeNull()
    expect(await options.cas.get(parseCasRef(answer!.outputRoot), 'private')).toBeNull()
  })

  it('preserves reserved-looking environment names through the stored invocation and independent replay', async () => {
    const env = await setup()
    for (const value of ['NaN', '1.25', '']) {
      const request = { ...env.request, inputs: { ...env.request.inputs, params: { ...params, env: { $f: value } } } }
      await env.table.resolve(request)
      const result = env.table.known(request)!.output as unknown as WasiProcessDerivationOutput
      expect(new TextDecoder().decode((await readBlobDag(env.cas, parseCasRef(result.stdoutRef)))!)).toBe(`echo\0$f=${value}\0native reducer input`)
      const cold = new ContentAddressedStore({ store: env.store, maxCacheEntries: 1, maxCacheBytes: 1 })
      const replay = await evaluateDerivation({ cas: cold, drvRefOrHash: result.derivationRef, runners: { 'wasi-proc-v2': { '*': createWasiProcessRunner() } } })
      expect(replay.outputRef).toBe(result.resultRef)
    }
  })

  it('refuses unencodable invocation text before writing any invocation, while preserving valid surrogate pairs', async () => {
    const env = await setup()
    const bad = '\ud800', fields = env.request.inputs
    const before = new Set(await env.store.keys(''))
    for (const inputs of [
      { ...fields, inputs: { [bad]: fields.inputs.stdin } },
      ...[{ args: [bad] }, { env: { [bad]: '1', LANG: 'C' } }, { env: { LANG: '\udfff' } },
        { intentId: bad }, { pageRoots: [bad] }].map(change => ({ ...fields, params: { ...params, ...change } })),
    ]) {
      const answer = await env.table.verifyRequest({ ...env.request, inputs })
      expect(answer?.output).toEqual({ rejected: 'wasi:invalid_input' })
    }
    expect((await env.store.keys('')).filter(key => !before.has(key))).toHaveLength(2) // refusal and read set
    const valid = { ...env.request, inputs: { ...fields, params: { ...params, args: ['\ud83c\udf10'] } } }
    expect((await env.table.verifyRequest(valid))?.output).toMatchObject({ exitCode: 7 })
  })

  it('keeps a backend encoding fault distinct from malformed invocation text', async () => {
    const env = await setup(), fault = new CanonicalError('INVALID_UTF8', 'storage fault')
    const write = vi.spyOn(env.cas, 'put').mockRejectedValueOnce(fault)
    try {
      await expect(env.table.resolve(env.request)).rejects.toBe(fault)
      expect(env.table.known(env.request)).toBeUndefined()
    } finally { write.mockRestore() }
  })

  it('keeps maximum accepted contexts claimable and treats oversized claimed reads as ineligible', async () => {
    const env = await setup()
    let context: JsonValue = null
    for (let i = 0; i < 32; i++) context = [context]
    const request = { ...env.request, context }
    await env.table.resolve(request)
    const expected = env.table.known(request)!
    const honest: DerivationClaim = { runtime: WASI_PROCESS_PROFILE, signerHex: signer, outputRoot: expected.outputRoot, readsRoot: expected.readsRoot, factId: 'f'.repeat(64) }
    const make = (claim: DerivationClaim, mode: 'trust' | 'claims-only') => new DerivationTable({
      cas: env.cas, sandbox, allowed: new Set([env.fn]), policy: { mode, trustedSigners: new Set([signer]), threshold: 1 }, claims: () => [claim],
    })
    const reader = make(honest, 'claims-only')
    await reader.resolve(request)
    expect(reader.known(request)?.outputRoot).toBe(expected.outputRoot)
    expect(await reader.verifyRequest(request)).toBeUndefined()
    expect(reader.known(request)?.basis).toBe('claimed')
    for (const malformed of [{ context: 'x'.repeat(70_000) }, { context: [context] }]) {
      const readsRoot = `cas:sha256-${await env.cas.put(utf8(JSON.stringify(malformed)), [], 'public')}`
      const claim = { ...honest, readsRoot }
      const trusting = make(claim, 'trust')
      await trusting.resolve(request)
      expect(trusting.known(request)).toMatchObject({ basis: 'executed', outputRoot: expected.outputRoot })
      await expect(make(claim, 'claims-only').resolve(request)).rejects.toThrow('DERIVATION_AWAITING_ATTESTATION')
    }
  })

  it('verifies just the requested claimed answer and leaves unrelated claims unexecuted', async () => {
    const env = await setup()
    const other = { ...env.request, inputs: { ...env.request.inputs, params: { ...params, args: ['unrelated'] } } }
    await env.table.resolve(env.request); await env.table.resolve(other)
    const first = env.table.known(env.request)!, second = env.table.known(other)!
    const badOutput = `cas:sha256-${await env.cas.put(utf8('{"rejected":"forged"}'), [], 'public')}`
    const onAnswer = vi.fn(), onOverturn = vi.fn()
    const table = new DerivationTable({ cas: env.cas, sandbox, allowed: new Set([env.fn]),
      policy: { mode: 'trust', trustedSigners: new Set([signer]), threshold: 1 }, onAnswer, onOverturn,
      claims: hash => [{ runtime: WASI_PROCESS_PROFILE, signerHex: signer, outputRoot: badOutput,
        readsRoot: hash === first.keys.drvHash ? first.readsRoot : second.readsRoot, factId: 'f'.repeat(64) }],
    })
    await table.resolve(env.request); await table.resolve(other)
    onAnswer.mockClear()
    expect(await table.verifyRequest(env.request)).toMatchObject({ basis: 'executed', outputRoot: first.outputRoot })
    expect(table.known(other)?.basis).toBe('claimed')
    expect(onOverturn).toHaveBeenCalledTimes(1); expect(onAnswer).toHaveBeenCalledTimes(1)
    await table.verifyRequest(env.request)
    expect(onOverturn).toHaveBeenCalledTimes(1); expect(onAnswer).toHaveBeenCalledTimes(1)
    expect(await table.verifyRequest({ ...env.request, fn: `cas:sha256-${'0'.repeat(64)}` })).toBeUndefined()
  })

  it.each([
    ['args_sizes_get', [65_536, 0]], ['args_get', [65_536, 0]],
    ['environ_sizes_get', [0, 65_536]], ['environ_get', [0, 65_536]],
    ['clock_time_get', [0, 0n, 65_535]], ['clock_res_get', [0, -1]],
    ['random_get', [65_535, 2]], ['fd_read', [0, 0, 0, 65_536]],
    ['fd_write', [1, 0, 0, -1]], ['fd_fdstat_get', [1, 65_520]],
    ['fd_filestat_get', [1, 65_500]], ['fd_readdir', [3, 65_535, 2, 0n, 0]],
    ['path_open', [3, 0, 65_536, 1, 1, 0n, 0n, 0, 32]],
  ] as const)('records invalid guest pointers in %s as deterministic traps', async (name, args) => {
    const env = await setup(buildWasiImportCallWasm(name, args))
    await env.table.resolve(env.request)
    expect(env.table.known(env.request)?.output).toEqual({ rejected: 'wasi:trap' })
  })

  it('refuses clipped iovec and page ranges before they can become successful partial copies', async () => {
    const data = new Uint8Array(8), view = new DataView(data.buffer)
    view.setUint32(0, 65_535, true); view.setUint32(4, 2, true)
    for (const wasm of [
      buildWasiImportCallWasm('fd_write', [1, 0, 1, 16], { data }),
      buildWasiImportCallWasm('fd_read', [0, 0, 1, 16], { data }),
      buildWasiImportCallWasm('read', [1, 0, 65_535, 2], { module: 'chronolog_pages' }),
      buildWasiImportCallWasm('write', [1, 0, 65_535, 2], { module: 'chronolog_pages' }),
      buildWasiImportCallWasm('commit', [1, 65_500], { module: 'chronolog_pages' }),
    ]) {
      const env = await setup(wasm)
      await env.table.resolve(env.request)
      expect(env.table.known(env.request)?.output).toEqual({ rejected: 'wasi:trap' })
    }
  })
  it('bounds the full reducer result before publishing even when all page handles have one root', async () => {
    const env = await setup(buildManyPageHandlesWasiProcWasm(900), 10_000_000)
    const before = new Set(await env.store.keys(''))
    const answer = await env.table.verifyRequest(env.request)
    expect(answer?.output).toEqual({ rejected: 'wasi:output_limit' })
    expect((await env.store.keys('')).filter(key => !before.has(key))).toHaveLength(3)
    const small = await setup(buildManyPageHandlesWasiProcWasm(700), 10_000_000)
    const result = (await small.table.verifyRequest(small.request))!.output as unknown as WasiProcessDerivationOutput
    expect(Object.keys(result.committedPageRoots)).toHaveLength(700)
    expect(new Set(Object.values(result.committedPageRoots)).size).toBe(1)
  })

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
      const replay = await evaluateDerivation({ cas: env.cas, drvRefOrHash: output.derivationRef, runners: { 'wasi-proc-v2': { '*': createWasiProcessRunner() } } })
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
    for (const runtime of [null, 'wasi-proc-v1', 'riscv-linux-v1', 'wasm-pure']) {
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

  it('rejects invalid operand stacks and unsupported imports before linking', async () => {
    const invalidStack = buildWasiImportCallWasm('fd_sync', [])
    // Replace call 0 with two nops. The remaining drop has no operand.
    invalidStack.set([0x01, 0x01], invalidStack.length - 4)
    expect(WebAssembly.validate(invalidStack.slice())).toBe(false)
    const link = vi.spyOn(WebAssembly, 'instantiate')
    try {
      for (const bytes of [
        invalidStack, buildWasiImportCallWasm('not_a_syscall', []), buildWasiImportCallWasm('toString', []),
        buildWasiImportCallWasm('sha256', [], { module: 'chronolog' }),
        buildWasiImportCallWasm('unknown', [], { module: 'chronolog_pages' }),
      ]) {
        const env = await setup(bytes)
        expect((await env.table.verifyRequest(env.request))?.output).toEqual({ rejected: 'wasi:module_rejected' })
      }
      expect(link).not.toHaveBeenCalled()
    } finally { link.mockRestore() }
  })

  it('refuses incorrect guest import signatures before compilation or instantiation', async () => {
    const badResult = buildWasiImportCallWasm('args_sizes_get', [0, 4])
    // The first type declares two i32 arguments. Returning i64 is valid Wasm
    // but would coerce the host errno to a BigInt at the JS boundary.
    expect(badResult[16]).toBe(0x7f)
    badResult[16] = 0x7e
    const precompiledModule = await WebAssembly.compile(badResult.slice())
    const compile = vi.spyOn(WebAssembly, 'compile')
    const link = vi.spyOn(WebAssembly, 'instantiate')
    try {
      for (const wasmBytes of [
        badResult, buildWasiImportCallWasm('clock_time_get', [0, 0, 4]),
        buildWasiImportCallWasm('proc_exit', [0]), buildWasiImportCallWasm('fd_sync', []),
        buildWasiImportCallWasm('write', [1, 0n, 0, 0], { module: 'chronolog_pages' }),
      ]) {
        expect(WebAssembly.validate(wasmBytes.slice())).toBe(true)
        const env = await setup(wasmBytes)
        expect((await env.table.verifyRequest(env.request))?.output).toEqual({ rejected: 'wasi:module_rejected' })
        for (const metering of ['cooperative', 'none'] as const) {
          await expect(compileWasiProcessModule(wasmBytes, { metering, sovereign: false }))
            .rejects.toMatchObject({ rejection: 'wasi:module_rejected' })
        }
      }
      await expect(runWasiProcess({ wasmBytes: badResult, precompiledModule, metering: 'none', sovereign: false,
        intentId: 'precompiled', authorTimestampMs: 0 })).rejects.toMatchObject({ rejection: 'wasi:module_rejected' })
      expect(compile).not.toHaveBeenCalled()
      expect(link).not.toHaveBeenCalled()
    } finally { compile.mockRestore(); link.mockRestore() }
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

    // Compiled modules are kept per thread, across tables: the fault needs a program this thread
    // never compiled. A failed compile is never kept, and another program compiles as usual.
    const uncompiled = await setup(buildInvocationWasiProcWasm(91))
    const compilation = vi.spyOn(WebAssembly, 'compile').mockRejectedValue(new WebAssembly.CompileError('engine unavailable'))
    try {
      await expect(uncompiled.table.resolve(uncompiled.request)).rejects.toThrow('engine unavailable')
      expect(uncompiled.table.known(uncompiled.request)).toBeUndefined()
    } finally { compilation.mockRestore() }
    await uncompiled.table.resolve(uncompiled.request)
    const ran = uncompiled.table.known(uncompiled.request)?.output as { exitCode?: number } | undefined
    expect(ran?.exitCode).toBe(91)
    const link = vi.spyOn(WebAssembly, 'instantiate').mockRejectedValue(new WebAssembly.LinkError('linker unavailable'))
    try {
      await expect(table.resolve(env.request)).rejects.toThrow('linker unavailable')
      expect(table.known(env.request)).toBeUndefined()
    } finally { link.mockRestore() }
  })

  it('tables on one thread share the runner but each reads only its own store', async () => {
    const a = await setup()
    await a.table.resolve(a.request)
    expect(a.table.known(a.request)?.output).toMatchObject({ exitCode: 7 })
    // Another log's store: its input exists only there, so a run that read through the first
    // table's store would miss it
    const b = await setup()
    const stdin = await putBlobDag(b.cas, utf8('only in the second store'), 'public')
    expect(await a.cas.get(stdin.hash, 'public')).toBeNull()
    const request = { ...b.request, inputs: { ...b.request.inputs, inputs: { stdin: `cas:sha256-${stdin.hash}` } } }
    expect(await b.table.resolve(request).then(() => null, (error: unknown) => String(error))).toBeNull()
    expect(b.table.known(request)?.output).toMatchObject({ exitCode: 7 })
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
