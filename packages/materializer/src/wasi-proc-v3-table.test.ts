import { beforeEach, describe, expect, it, vi } from 'vitest'
import { CanonicalError, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, contentResourceHashes, MemoryBytesStore, parseCasRef, putBlobDag } from '@chronolog/records'
import { DerivationTable, type DerivationClaim } from './derivation-table.js'
import { evaluateDerivation } from './derivation.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { putWasiProcV3Derivation } from './wasi-proc-v3-derivation.js'
import { wat } from './wasi-proc-v3-test-fixture.js'
import { clearPureWasiProcV3Memo, putWasiProcV3Descriptor, readWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { buildInvocationWasiProcWasm } from './wasi-process-test-fixture.js'

// What one test ran is no answer for another
beforeEach(clearPureWasiProcV3Memo)

const signer = '1'.repeat(64)
const sandbox = { invoke: async (): Promise<never> => { throw new Error('no reducer runs here') } }

async function setup(wasm = buildInvocationWasiProcWasm(7), maxFuel = 1_000_000) {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const program = await putBlobDag(cas, wasm, 'public')
  const fn = await putWasiProcV3Descriptor(cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(program.hash), maxMemoryBytes: 1024 * 1024, maxFuel })
  const stdinRef = casRef((await putBlobDag(cas, utf8('native reducer input'), 'public')).hash)
  const request = { fn, inputs: { args: ['echo'], env: { LANG: 'C' }, stdinRef, intentId: 'invocation-1', timeMs: 42 }, context: { version: 1 } as JsonValue }
  const table = new DerivationTable({ cas, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' } })
  return { store, cas, fn, request, table }
}

const added = async (store: MemoryBytesStore, before: ReadonlySet<string>) => (await store.keys('')).filter(key => !before.has(key))

describe('programs a reducer runs', () => {
  it('each table reads its own store, though the thread keeps what it compiled', async () => {
    const a = await setup(), b = await setup()
    await a.table.resolve(a.request)
    // Its input exists only in the second store: a run that read through the first would miss it
    const stdin = await putBlobDag(b.cas, utf8('only in the second store'), 'public')
    expect(await a.cas.get(stdin.hash, 'public')).toBeNull()
    const request = { ...b.request, inputs: { ...b.request.inputs, stdinRef: casRef(stdin.hash) } }
    await b.table.resolve(request)
    expect(b.table.known(request)?.output).toMatchObject({ exitCode: 7, stdout: 'echo\0only in the second store', stderr: 'LANG=C\0PWD=/mnt\0' })
  })

  it('keeps its store and partition when the caller changes the options it passed', async () => {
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

  it('gives the program any environment name, in the log and outside of it', async () => {
    const env = await setup()
    for (const [name, value] of [['$f', 'NaN'], ['$f', '1.25'], ['$f', ''], ['__proto__', 'x']] as const) {
      const request = { ...env.request, inputs: { ...env.request.inputs, env: Object.fromEntries([[name, value]]) } }
      await env.table.resolve(request)
      const answer = env.table.known(request)!
      expect((answer.output as { stderr: string }).stderr.split('\0').slice(0, 2).sort()).toEqual([`${name}=${value}`, 'PWD=/mnt'].sort())
      const cold = new ContentAddressedStore({ store: env.store, maxCacheEntries: 1, maxCacheBytes: 1 })
      expect((await evaluateDerivation({ cas: cold, drvRefOrHash: (await putWasiProcV3Derivation(env.cas, request)).ref })).outputRef).toBe(answer.outputRoot)
    }
  })

  it('refuses text that has no UTF-8 and stores nothing of the run, and takes a pair of surrogates', async () => {
    const env = await setup(), bad = '\ud800'
    const before = new Set(await env.store.keys(''))
    for (const change of [{ args: [bad] }, { env: { [bad]: '1' } }, { env: { LANG: '\udfff' } }, { cwd: `/${bad}` }]) {
      const answer = await env.table.verifyRequest({ ...env.request, inputs: { ...env.request.inputs, ...change } })
      expect(answer?.output).toEqual({ rejected: 'wasi:invalid_input' })
    }
    expect(await added(env.store, before)).toHaveLength(2) // the refusal, and that it read nothing
    const valid = { ...env.request, inputs: { ...env.request.inputs, args: ['\ud83c\udf10'] } }
    expect((await env.table.verifyRequest(valid))?.output).toMatchObject({ exitCode: 7, stdout: '\ud83c\udf10\0native reducer input' })
  })

  it('leaves to the device what its store cannot do, whatever words it uses', async () => {
    const env = await setup()
    const get = env.cas.get.bind(env.cas)
    for (const fault of [new Error('CAS_BLOB_READ_LIMIT_EXCEEDED'), new Error('WASI_FUEL_EXHAUSTED'), new CanonicalError('INVALID_UTF8', 'storage fault')]) {
      // The thread keeps what a run without reads came to, also when it can't be stored
      clearPureWasiProcV3Memo()
      const reading = vi.spyOn(env.cas, 'get').mockImplementation(async (hash, partition) => {
        if (hash === parseCasRef(env.request.inputs.stdinRef)) throw fault
        return get(hash, partition)
      })
      try { await expect(env.table.resolve(env.request)).rejects.toThrow(fault.message) } finally { reading.mockRestore() }
      expect(env.table.known(env.request)).toBeUndefined()
      const writing = vi.spyOn(env.cas, 'put').mockRejectedValueOnce(fault)
      try { await expect(env.table.resolve(env.request)).rejects.toThrow(fault.message) } finally { writing.mockRestore() }
      expect(env.table.known(env.request)).toBeUndefined()
    }
    const hash = 'a'.repeat(64)
    const missing = { ...env.request, inputs: { ...env.request.inputs, stdinRef: casRef(hash) } }
    await expect(env.table.resolve(missing)).rejects.toMatchObject({ hash, name: 'MissingDependencyError' })
    expect(env.table.known(missing)).toBeUndefined()
  })

  it.each([['unreachable', '(unreachable)', 'wasi:trapped'], ['endless', '(loop $again (br $again))', 'wasi:fuel_exhausted']])('records an %s run as refused, without what it wrote', async (_name, end, rejected) => {
    const env = await setup(wat(`(module
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1) (data (i32.const 0) "\\10\\00\\00\\00\\02\\00\\00\\00") (data (i32.const 16) "\\ff\\fe")
      (func (export "_start") (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))) ${end}))`), 10_000)
    const before = new Set(await env.store.keys(''))
    await env.table.resolve(env.request)
    expect(env.table.known(env.request)?.output).toEqual({ rejected })
    await env.cas.assertStored() // it is known at once, and stored right after
    expect(await added(env.store, before)).toHaveLength(2) // the refusal and its reads
  })
})

describe('claims about a program run', () => {
  it('takes one over the deepest context a request may have, and none whose reads are over the limits', async () => {
    const env = await setup()
    let context: JsonValue = null
    for (let i = 0; i < 32; i++) context = [context]
    const request = { ...env.request, context }
    await env.table.resolve(request)
    const expected = env.table.known(request)!
    const honest: DerivationClaim = { runtime: WASI_PROC_V3_PROFILE, signerHex: signer, outputRoot: expected.outputRoot, readsRoot: expected.readsRoot, factId: 'f'.repeat(64) }
    const make = (claim: DerivationClaim, mode: 'trust' | 'claims-only') => new DerivationTable({
      cas: env.cas, sandbox, allowed: new Set([env.fn]), policy: { mode, trustedSigners: new Set([signer]), threshold: 1 }, claims: () => [claim],
    })
    const reader = make(honest, 'claims-only')
    await reader.resolve(request)
    expect(reader.known(request)).toMatchObject({ basis: 'claimed', outputRoot: expected.outputRoot })
    expect(await reader.verifyRequest(request)).toBeUndefined()
    expect(reader.known(request)?.basis).toBe('claimed')
    for (const malformed of [{ context: 'x'.repeat(2_000_000) }, 5]) {
      const readsRoot = casRef((await putBlobDag(env.cas, utf8(JSON.stringify(malformed)), 'public')).hash)
      const trusting = make({ ...honest, readsRoot }, 'trust')
      await trusting.resolve(request)
      expect(trusting.known(request)).toMatchObject({ basis: 'executed', outputRoot: expected.outputRoot })
      await expect(make({ ...honest, readsRoot }, 'claims-only').resolve(request)).rejects.toThrow('DERIVATION_AWAITING_ATTESTATION')
    }
  })

  it('checks the requested one alone and runs nothing for the others', async () => {
    const env = await setup()
    const other = { ...env.request, inputs: { ...env.request.inputs, args: ['unrelated'] } }
    await env.table.resolve(env.request); await env.table.resolve(other)
    const first = env.table.known(env.request)!, second = env.table.known(other)!
    const badOutput = casRef(await env.cas.put(utf8('{"rejected":"forged"}'), [], 'public'))
    const onAnswer = vi.fn(), onOverturn = vi.fn()
    const table = new DerivationTable({ cas: env.cas, sandbox, allowed: new Set([env.fn]),
      policy: { mode: 'trust', trustedSigners: new Set([signer]), threshold: 1 }, onAnswer, onOverturn,
      claims: hash => [{ runtime: WASI_PROC_V3_PROFILE, signerHex: signer, outputRoot: badOutput,
        readsRoot: hash === first.keys.drvHash ? first.readsRoot : second.readsRoot, factId: 'f'.repeat(64) }],
    })
    await table.resolve(env.request); await table.resolve(other)
    onAnswer.mockClear()
    for (let i = 0; i < 2; i++) {
      expect(await table.verifyRequest(env.request)).toMatchObject({ basis: 'executed', outputRoot: first.outputRoot })
      expect(table.known(other)?.basis).toBe('claimed')
      expect(onOverturn).toHaveBeenCalledTimes(1); expect(onAnswer).toHaveBeenCalledTimes(1)
    }
    expect(await table.verifyRequest({ ...env.request, fn: casRef('0'.repeat(64)) })).toBeUndefined()
  })

  it('takes none of another runtime or whose output is private here, and overturns a forged one', async () => {
    const env = await setup()
    await env.table.resolve(env.request)
    const first = env.table.known(env.request)!
    const honest: DerivationClaim = { runtime: WASI_PROC_V3_PROFILE, signerHex: signer, outputRoot: first.outputRoot, readsRoot: first.readsRoot, factId: 'f'.repeat(64) }
    const claiming = (claim: DerivationClaim) => new DerivationTable({
      cas: env.cas, sandbox, allowed: new Set([env.fn]), policy: { mode: 'claims-only', trustedSigners: new Set([signer]), threshold: 1 }, claims: () => [claim],
    })
    const trusted = claiming(honest)
    await trusted.resolve(env.request)
    expect(trusted.known(env.request)).toMatchObject({ basis: 'claimed', profile: WASI_PROC_V3_PROFILE, output: first.output })
    expect(await trusted.verifyClaimed()).toEqual({ verified: 1, overturned: [] })
    for (const runtime of ['wasi-cas-v1', 'riscv-linux-v1', 'wasm-pure']) {
      await expect(claiming({ ...honest, runtime }).resolve(env.request)).rejects.toThrow('DERIVATION_AWAITING_ATTESTATION')
    }
    const store = async (output: JsonValue, partition: 'public' | 'private') => casRef(await env.cas.put(utf8(canonicalJson(output)), contentResourceHashes([output]), partition))
    const secret = await store({ ...(first.output as Record<string, JsonValue>), stdout: 'private output is not public by hash' }, 'private')
    await expect(claiming({ ...honest, outputRoot: secret }).resolve(env.request)).rejects.toBeInstanceOf(MissingDependencyError)
    const forged = await store({ ...(first.output as Record<string, JsonValue>), exitCode: 0 }, 'public')
    const disputed = claiming({ ...honest, outputRoot: forged })
    await disputed.resolve(env.request)
    expect(disputed.hasClaimed).toBe(true)
    expect((await disputed.verifyClaimed()).overturned).toMatchObject([{ claimedOutputRoot: forged, executedOutputRoot: first.outputRoot }])
    expect(disputed.known(env.request)).toMatchObject({ basis: 'executed', output: first.output })
  })

  it('needs the grant of the descriptor, and a public one for a public domain, also where the program is compiled already', async () => {
    const env = await setup()
    await env.table.resolve(env.request)
    const refused = new DerivationTable({ cas: env.cas, sandbox, allowed: new Set(), policy: { mode: 'execute' } })
    expect(refused.answer(env.request)).toEqual({ error: 'DERIVE_FN_NOT_GRANTED' })
    await refused.resolve(env.request)
    expect(refused.known(env.request)).toBeUndefined()
    const d = await readWasiProcV3Descriptor(env.cas, env.fn)
    const privateFn = await putWasiProcV3Descriptor(env.cas, { ...d, maxFuel: d.maxFuel + 1 }, 'private')
    const table = new DerivationTable({ cas: env.cas, sandbox, allowed: new Set([privateFn]), policy: { mode: 'execute' } })
    await expect(table.resolve({ ...env.request, fn: privateFn })).rejects.toBeInstanceOf(MissingDependencyError)
  })
})
