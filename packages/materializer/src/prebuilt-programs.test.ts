// A host that compiles nothing at run time, as a Cloudflare Worker: `WebAssembly.compile` and `new WebAssembly.Module` refuse
// here as V8 does there. Its programs come from `prebuildProgram`, and a run answers what it answers on any other device.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { PrebuiltProgram } from './prebuilt-programs.js'
import { fork, LIMITS, program } from './wasi-job-test-fixture.js'
import { wat } from './wasi-proc-v3-test-fixture.js'

/** Its child writes to a pipe that the parent reads: both stop where they wait, so both go on in their functions' other forms. */
const FORKS = program(`(drop (call $pipe (i32.const 16) (i32.const 0)))
  ${fork(`(drop (call $put (i32.load (i32.const 20)) 'from the child'))`)}
  (drop (call $close (i32.load (i32.const 20)))) (call $wait (local.get $pid) (i32.const 0)) (call $show (i32.load (i32.const 16)))`)
/** Asks for `pages` more, and says what it got. */
const grows = (pages: number): Uint8Array => program(`(call $num (memory.grow (i32.const ${pages})))`)

const { compile, Module } = WebAssembly
/** A new copy of the library in this process, as a host starts with. */
async function fresh() {
  vi.resetModules()
  const [records, wasi, prebuilt, canonical, builds] = await Promise.all([import('@chronolog/records'), import('./wasi-proc-v3.js'), import('./prebuilt-programs.js'), import('@chronolog/canonical'), import('./program-builds.js')])
  return { ...records, ...wasi, ...prebuilt, ...canonical, ...builds }
}
type Library = Awaited<ReturnType<typeof fresh>>

/** `pinned`: a build of the program that its package names. */
async function run({ ContentAddressedStore, MemoryBytesStore, casRef, putBlobDag, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE }: Library, bytes: Uint8Array, pinned?: { readonly key: string; readonly build: Uint8Array }) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const build = pinned && (await putBlobDag(cas, pinned.build, 'public')).hash
  return executeWasiProcV3({
    ...(pinned && { programBuilds: { find: (key: string) => (key === pinned.key ? build : undefined), built: () => {} } }),
    cas, partition: 'public', context: {}, inputs: { args: ['t'] },
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, processes: WASI_PROC_V3_PROCESSES_V1, program: casRef((await putBlobDag(cas, bytes, 'public')).hash), ...LIMITS },
  })
}
/** The library on a host that has only what was made for `programs`. */
async function host(...programs: readonly PrebuiltProgram[]): Promise<Library> {
  const library = await fresh(), made = (bytes: Uint8Array) => new Module(bytes as BufferSource)
  const all = Object.assign({}, library.runtimeModules(), ...programs.map(p => p.modules)) as Record<string, Uint8Array>
  library.providePrebuiltPrograms({
    modules: Object.fromEntries(Object.entries(all).map(([hash, bytes]) => [hash, made(bytes)])),
    // What isn't a module goes there as data
    programs: programs.map(({ key, build, forms }) => ({ key, build: () => build, forms: forms && { ...JSON.parse(JSON.stringify({ ...forms, module: null })) as typeof forms, module: made(forms.module) } })),
  })
  const refuse = (): never => { throw new WebAssembly.CompileError('Wasm code generation disallowed by embedder') }
  WebAssembly.compile = refuse
  WebAssembly.Module = new Proxy(Module, { construct: refuse })
  return library
}

describe('prebuilt programs', () => {
  beforeEach(() => { WebAssembly.compile = compile; WebAssembly.Module = Module })
  afterEach(() => { WebAssembly.compile = compile; WebAssembly.Module = Module; vi.resetModules() })

  it('run where nothing may be compiled, forks and waits included, and answer the same', async () => {
    const library = await fresh(), there = await run(library, FORKS)
    expect(there.output).toMatchObject({ exitCode: 0, stdout: expect.stringContaining('from the child') as string })
    const prebuilt = library.prebuildProgram(FORKS, LIMITS)
    expect(prebuilt.forms).not.toBeNull()
    const here = await host(prebuilt)
    expect(await run(here, FORKS)).toEqual(there)
    // Each run is a new one: nothing of the first is left
    expect(await run(here, FORKS)).toEqual(there)
  })

  it('run also as the first of a run, where a program starts none', async () => {
    const plain = wat(`(module (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1) (data (i32.const 64) "plain\\n")
      (func (export "_start") (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 6))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)
    const library = await fresh(), { output } = await run(library, plain)
    expect(output).toMatchObject({ exitCode: 0, stdout: 'plain\n' })
    const here = await host(library.prebuildProgram(plain, LIMITS))
    expect((await run(here, plain)).output).toMatchObject({ exitCode: 0, stdout: 'plain\n' })
    // Also where its package pins the form for a program that starts none, which nothing here has compiled
    const another = await host(library.prebuildProgram(plain, LIMITS)), options = { ...LIMITS, lowering: 'static' as const }
    const pinned = { key: library.wasiProcV3BuildKey(library.wasiProcV3BuildSource(plain, 'static'), options), build: library.wasiProcV3Build(plain, options) }
    expect((await run(another, plain, pinned)).output).toMatchObject({ exitCode: 0, stdout: 'plain\n' })
  })

  it('that load libraries have the key of the form that a run of them takes', async () => {
    const loads = wat(`(module (import "env" "dlopen" (func $open (param i32 i32) (result i32))) (memory (export "memory") 1) (table (export "__indirect_function_table") 1 funcref)
      (global (export "__stack_pointer") (mut i32) (i32.const 1024))
      (func (export "_start") (drop (call $open (i32.const 0) (i32.const 0)))))`)
    const { prebuildProgram, wasiProcV3BuildKey, wasiProcV3BuildSource } = await fresh()
    expect(prebuildProgram(loads, LIMITS).key).toBe(wasiProcV3BuildKey(wasiProcV3BuildSource(loads, 'main'), { ...LIMITS, lowering: 'main' }))
  })

  it('leave any other program refused there, and it is the host that fails', async () => {
    const here = await host((await fresh()).prebuildProgram(FORKS, LIMITS))
    await expect(run(here, grows(1))).rejects.toThrow('Wasm code generation disallowed')
  })

  it('may have less memory than the program is allowed: what fits answers the same, and more is the host\'s failure', async () => {
    const PAGE = 65_536, library = await fresh(), hostMemoryBytes = 4 * PAGE
    const fits = grows(2), more = grows(8), never = grows(LIMITS.maxMemoryBytes / PAGE)
    const answers = [await run(library, fits), await run(library, never)], fine = await run(library, more)
    expect(fine.output).toMatchObject({ exitCode: 0 })
    const here = await host(...[fits, more, never].map(bytes => library.prebuildProgram(bytes, { ...LIMITS, hostMemoryBytes })))
    expect([await run(here, fits), await run(here, never)]).toEqual(answers)
    await expect(run(here, more)).rejects.toSatisfy(error => error instanceof here.HostFaultError)
    expect(() => library.prebuildProgram(fits, { ...LIMITS, hostMemoryBytes: PAGE })).toThrow('PREBUILT_MEMORY_TOO_SMALL')
  })
})
