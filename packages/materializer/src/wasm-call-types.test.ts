// Which calls a program may import is decided by a table before any engine compiles the program
// (wasm-call-types.ts). These tests hold the table against the hosts themselves.
import binaryen from 'binaryen'
import { afterEach, expect, it, vi } from 'vitest'
import { createHash } from 'node:crypto'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { offeredCalls, type CallHost } from './wasm-call-types.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { isContinuationAdmitted } from './wasm-continuation-prototype.js'
import { putWasmContinuationProgram, warmWasiContinuationProgramFromStream } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

afterEach(() => { vi.restoreAllMocks() })

const limits = { maxMemoryBytes: 1 << 20, stackMemoryBytes: 64 * 1024 }
function wasm(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  try {
    module.setFeatures(binaryen.Features.All)
    return module.emitBinary()
  } finally { module.dispose() }
}
/** A program that imports `calls`, each with its type, and makes none. */
const importing = (calls: ReturnType<typeof offeredCalls>): Uint8Array => wasm(`(module ${calls.map(({ module, name, params }) =>
  `(import "${module}" "${name}" (func (param ${[...params].map(p => (p === 'I' ? 'i64' : 'i32')).join(' ')}) ${name === 'proc_exit' ? '' : '(result i32)'}))`).join('\n')}
  (memory (export "memory") 1 1) (func (export "_start")))`)

async function run(bytes: Uint8Array, host: CallHost) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const program = host === 'resident'
    ? await putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, { ...limits, allowWasi: true }), 'public')
    : casRef((await putBlobDag(cas, bytes, 'public')).hash)
  const { output } = await executeWasiProcV3({
    cas, partition: 'public', context: {}, inputs: host === 'resident' ? { quantum: { entry: '_start' } } : {},
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 1_000_000 },
  })
  return output
}

it.each(['one-shot', 'resident'] as const)('a %s run has every call the table offers it', async host => {
  expect(await run(importing(offeredCalls(host)), host)).toMatchObject({ exitCode: 0 })
})

it('the table offers a one-shot run every call it has', async () => {
  const given: WebAssembly.Imports[] = [], Instance = WebAssembly.Instance
  vi.spyOn(WebAssembly, 'Instance').mockImplementation(((module: WebAssembly.Module, imports: WebAssembly.Imports) => {
    given.push(imports)
    return new Instance(module, imports)
  }) as never)
  await run(importing([]), 'one-shot')
  const has = Object.entries(given.at(-1)!).flatMap(([module, calls]) => Object.keys(calls).map(name => `${module}.${name}`))
  expect(has.sort()).toEqual(offeredCalls('one-shot').map(c => `${c.module}.${c.name}`).sort())
})

it('refuses a program with a call of the other kind of run', async () => {
  const only = (host: CallHost, other: CallHost) => offeredCalls(host).filter(c => !offeredCalls(other).some(o => o.module === c.module && o.name === c.name))
  for (const [host, other] of [['one-shot', 'resident'], ['resident', 'one-shot']] as const) {
    const calls = only(host, other)
    expect(calls.length).toBeGreaterThan(0)
    for (const call of calls) expect([call.name, await run(importing([call]), other)]).toEqual([call.name, { rejected: 'wasi:module_rejected' }])
  }
})

it('admits a resident program by its bytes, whoever made it', async () => {
  const made = async (text: string) => (await compileWasmContinuation(wasm(text), { ...limits, allowWasi: true })).bytes
  const start = '(memory (export "memory") 1 1) (func (export "_start"))'
  expect(isContinuationAdmitted(await made(`(module ${start})`))).toBe(true)
  expect(isContinuationAdmitted(await made(`(module (import "wasi_snapshot_preview1" "nothing" (func)) ${start})`))).toBe(false)
  expect(isContinuationAdmitted(await made(`(module (import "wasi_snapshot_preview1" "fd_close" (func (param i64) (result i32))) ${start})`))).toBe(false)
  expect(isContinuationAdmitted(await made(`(module ${start} (data (i32.const 65535) "past"))`))).toBe(false)
})

it('refuses a resident program with a name that is no UTF-8, cold and warmed ahead', async () => {
  const program = await compileWasmContinuation(wasm(`(module (import "wasi_snapshot_preview1" "name?" (func))
    (memory (export "memory") 1 1) (func (export "_start")))`), { ...limits, allowWasi: true })
  const bytes = program.bytes.slice(), at = Buffer.from(bytes).indexOf('name?')
  bytes[at + 4] = 0xff
  const named = { ...program, bytes, moduleHash: createHash('sha256').update(bytes).digest('hex') }
  expect(isContinuationAdmitted(bytes)).toBe(false)
  for (const warmed of [undefined, 'application/wasm', 'application/octet-stream']) {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = await putWasmContinuationProgram(cas, named, 'public')
    if (warmed !== undefined) expect(await warmWasiContinuationProgramFromStream(cas, ref, async () => new Response(bytes, { headers: { 'content-type': warmed } }))).toBe(null)
    const { output } = await executeWasiProcV3({
      cas, partition: 'public', context: {}, inputs: { quantum: { entry: '_start' } },
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: ref, maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 1_000_000 },
    })
    expect([warmed, output]).toEqual([warmed, { rejected: 'wasi:module_rejected' }])
  }
})
