// A failure the engine reports is recorded by what it is, never by how the engine words it: V8,
// SpiderMonkey and JavaScriptCore word a trap, a link failure or a host error differently, and an
// outcome carrying those words would hash differently on each, splitting replicas. Each case below
// makes the run throw the same failure in each engine's words and requires one outcome.
import { readFileSync } from 'node:fs'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putPackageDag } from '@chronolog/records'
import { HostFaultError } from './sandbox-errors.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { WasmContinuationFailure } from './wasm-continuation-prototype.js'
import { continuationRejection, putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { QuickJsSandbox, WASM_BUILTIN_ID } from './quickjs-sandbox.js'
import { FuelMeter, WasmSandbox, type WasmCallHostContext } from './wasm-sandbox.js'

/** One failure as each engine words it (V8, SpiderMonkey, JavaScriptCore). */
const named = (ctor: new (message: string) => Error, name: string | undefined, message: string): Error => {
  const error = new ctor(message)
  if (name !== undefined) Object.defineProperty(error, 'name', { value: name })
  return error
}
const WORDINGS = {
  trap: [
    () => new WebAssembly.RuntimeError('unreachable'),
    () => new WebAssembly.RuntimeError('unreachable executed'),
    () => new WebAssembly.RuntimeError('Unreachable code should not be executed (evaluating \'instance.exports.run()\')'),
  ],
  hostError: [
    () => new TypeError('Cannot read properties of undefined (reading \'length\')'),
    () => new TypeError('can\'t access property "length", x is undefined'),
    () => new TypeError('undefined is not an object (evaluating \'x.length\')'),
  ],
  link: [
    () => new WebAssembly.LinkError('WebAssembly.Instance(): Import #0 "env" "f": function import requires a callable'),
    () => new WebAssembly.LinkError('import object field \'f\' is not a Function'),
    () => new WebAssembly.LinkError('imported function env:f must be callable'),
  ],
  stack: [
    () => named(RangeError, undefined, 'Maximum call stack size exceeded'),
    () => named(Error, 'InternalError', 'too much recursion'),
    () => named(RangeError, undefined, 'Maximum call stack size exceeded.'),
  ],
} as const

const digest = (value: JsonValue): string => bytesToHex(sha256Sync(utf8(canonicalJson(value))))

/** Make every instantiation throw `error` while `run` runs. */
async function throwing<T>(error: () => Error, run: () => Promise<T> | T): Promise<T> {
  const spy = vi.spyOn(WebAssembly, 'Instance').mockImplementation(() => { throw error() })
  try { return await run() } finally { spy.mockRestore() }
}

afterEach(() => { vi.restoreAllMocks() })

describe('engine-neutral failure outcomes', () => {
  it('names a continuation run\'s failure by its class or declared code', () => {
    for (const make of WORDINGS.trap) expect(continuationRejection(make())).toBe('wasi:wasm_continuation_guest_trap')
    for (const make of WORDINGS.hostError) expect(continuationRejection(make())).toBe('wasi:run_failed')
    for (const make of WORDINGS.link) expect(continuationRejection(make())).toBe('wasi:module_rejected')
    expect(continuationRejection(new WasmContinuationFailure('WASM_CONTINUATION_CHECKPOINT_LINK'))).toBe('wasi:wasm_continuation_checkpoint_link')
    // Text alone never makes a code: an engine error worded like the runner's own is still a run failure
    expect(continuationRejection(new Error('WASM_CONTINUATION_FUEL_EXHAUSTED'))).toBe('wasi:run_failed')
  })

  it('records one outcome and digest for a continuation step whatever engine words its failure, and leaves the engine\'s stack to the device', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const limits = { maxMemoryBytes: 4 * 1024 * 1024, stackMemoryBytes: 64 * 1024 }
    const main = await compileWasmContinuation(new Uint8Array(readFileSync(new URL('./fixtures/dynamic-linking/main.wasm', import.meta.url))), { ...limits, allowWasi: true })
    const descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: await putWasmContinuationProgram(cas, main, 'public'), maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 20_000_000,
    } as const
    const step = async () => {
      clearPureWasiProcV3Memo()
      return (await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', stdin: 'q' } } })).output
    }
    for (const [kind, rejected] of [['trap', 'wasi:wasm_continuation_guest_trap'], ['hostError', 'wasi:run_failed'], ['link', 'wasi:module_rejected']] as const) {
      const outputs = []
      for (const make of WORDINGS[kind]) outputs.push(await throwing(make, step))
      expect(outputs[0]).toEqual({ rejected })
      expect(new Set(outputs.map(digest)).size).toBe(1)
    }
    // The engine's own stack is the device's: the step stops and runs again, never an outcome
    for (const make of WORDINGS.stack) await expect(throwing(make, step)).rejects.toBeInstanceOf(HostFaultError)
  })

  it('records one outcome for a pure Wasm reducer whatever engine words its failure, and leaves the engine\'s stack to the device', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    // An empty module: the instantiation is what throws
    const hash = await cas.put(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]), [], 'public')
    const sandbox = new WasmSandbox()
    const host = (): WasmCallHostContext => ({
      cas, readPartition: 'any', writePartition: 'private', readOnly: false, maxMemoryBytes: 1 << 20, fuel: new FuelMeter(1_000),
      onMissingCas: h => { throw new Error(`missing ${h}`) },
    })
    const reduce = () => sandbox.invokeReducer({ wasmHash: hash, method: 'reduce', logId: 'ab'.repeat(32), state: null, payload: null, topics: {}, host: host() })
    for (const [kind, detail] of [['trap', 'trap'], ['hostError', 'host_error'], ['link', 'host_error']] as const) {
      const results = []
      for (const make of WORDINGS[kind]) results.push(await throwing(make, reduce))
      // The outcome and the detail a stored row keeps
      expect(results[0]).toEqual({ ok: false, code: 'reducer:crash', detail })
      expect(results[1]).toEqual(results[0])
      expect(results[2]).toEqual(results[0])
    }
    for (const make of WORDINGS.stack) await expect(throwing(make, reduce)).rejects.toBeInstanceOf(HostFaultError)
  })

  it('refuses a Wasm reducer the engine does not compile without the engine\'s words', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const hash = await cas.put(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]), [], 'public')
    const host: WasmCallHostContext = {
      cas, readPartition: 'any', writePartition: 'private', readOnly: false, maxMemoryBytes: 1 << 20, fuel: new FuelMeter(1_000),
      onMissingCas: h => { throw new Error(`missing ${h}`) },
    }
    vi.spyOn(WebAssembly, 'Module').mockImplementation(() => { throw new WebAssembly.CompileError('words of some engine') })
    expect(new WasmSandbox().invokeReducer({ wasmHash: hash, method: 'reduce', logId: 'ab'.repeat(32), state: null, payload: null, topics: {}, host }))
      .toEqual({ ok: false, code: 'vm:module_rejected', detail: 'invalid' })
  })

  it('gives a JavaScript reducer that catches a failed Wasm call the kind of failure, never the engine\'s words, and our own errors as they are', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const hash = await cas.put(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]), [], 'public')
    const reducer = await putPackageDag(cas, { name: 'test/catches', version: '1.0.0', runtime: 'hybrid', builtins: ['chronolog:wasm'],
      files: { 'index.js': `import { invoke } from 'chronolog:wasm';
        export default { reduce() { try { return { ok: true, state: invoke('${casRef(hash)}', 'run', []) } } catch (e) { return { ok: true, state: [e.name, e.message] } } } };` } }, 'public')
    const sandbox = new QuickJsSandbox()
    try {
      const reduce = () => sandbox.invoke({
        imports: { 'app/main': reducer.ref }, builtins: { 'chronolog:wasm': WASM_BUILTIN_ID }, moduleSpecifier: 'app/main', exportName: 'default', method: 'reduce',
        logId: 'ab'.repeat(32), tx: { opId: '0'.repeat(64), author: '1'.repeat(64), operationId: 'run', authorTimestampMs: 1 }, state: null, payload: null,
        topics: {}, cas, casPartition: 'public', readOnly: false, publicOnly: true, executionState: null, maxMemoryBytes: 32 << 20, maxFuel: 500_000,
      })
      expect(await reduce()).toMatchObject({ ok: true, value: { state: ['Error', 'WASM_EXPORT_NOT_FOUND:run'] } })
      for (const [make, state] of [
        [() => new WebAssembly.RuntimeError('words of some engine'), ['RuntimeError', 'WASM_TRAP']],
        [() => new WebAssembly.LinkError('words of some engine'), ['LinkError', 'WASM_MODULE_INVALID']],
        [() => new TypeError('words of some engine'), ['TypeError', 'HOST_CALL_ARGUMENT_INVALID']],
        [() => new SyntaxError('words of some engine'), ['SyntaxError', 'HOST_CALL_SYNTAX_INVALID']],
      ] as const) expect(await throwing(make, reduce)).toMatchObject({ ok: true, value: { state } })
    } finally { sandbox.dispose() }
  })
})
