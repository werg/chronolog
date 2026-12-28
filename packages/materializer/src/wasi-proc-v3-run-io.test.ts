import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { describe, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly/sync'
import type { JsonValue } from '@chronolog/protocol'
import {
  casRef, computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, MerklePageFile, putBlobDag, putPackageDag, putTreeDag,
} from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import {
  clearPureWasiProcV3Memo, executeWasiProcV3, validateWasiProcV3Descriptor, validateWasiProcV3Reads, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
  type WasiProcV3Descriptor,
} from './wasi-proc-v3.js'

// How a WASI run reaches what it reads and runs: paths outside the drive, cold package and drive
// trees, package names with `+`, and programs started by their path. Each case runs in a one-shot
// run and, where it applies, in a resumable (proc-tree) process, which must answer the same.

function wasm(wat: string): Uint8Array {
  const module = binaryen.parseText(wat)
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

/** A guest that prints each call's errno as two digits and a space. */
const printer = `
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (func $num (param $n i32)
    (i32.store8 (i32.const 512) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 513) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 514) (i32.const 32))
    (i32.store (i32.const 0) (i32.const 512)) (i32.store (i32.const 4) (i32.const 3))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))`

/** String data at 1024, 1152, ...: one segment per path, and the offset and length of each. */
function strings(values: readonly string[]): { readonly data: string; readonly at: (i: number) => string } {
  return {
    data: values.map((v, i) => `(data (i32.const ${1024 + i * 128}) "${v}")`).join('\n'),
    at: i => `(i32.const ${1024 + i * 128}) (i32.const ${utf8(values[i]!).length})`,
  }
}

const MEMORY = 4 * 1024 * 1024

function drive(cas: ContentAddressedStore, files: Readonly<Record<string, Uint8Array>>, dirs: readonly string[] = [], mode?: number) {
  const entries: Record<string, JsonValue>[] = [{ path: '/', kind: 'dir', ...(mode === undefined ? {} : { mode }) }, ...dirs.map(path => ({ path, kind: 'dir' }))]
  for (const [path, bytes] of Object.entries(files)) {
    const file = new MerklePageFile({
      dbRoot: null, cas, partition: 'public', pageSize: 4096, onMissingCas: hash => { throw new MissingDependencyError(hash, 'cas') },
    })
    file.writeFrom(0, bytes)
    entries.push({ path, kind: 'file', size: bytes.byteLength, pageRoot: casRef(file.commit()) })
  }
  const empty = createEmptyProllyTreeSync(cas, { partition: 'public', keyMode: 'order-keyed' })
  const root = mutateProllyTreeSync(cas, empty, entries.map(entry => ({
    type: 'set' as const, key: utf8(entry.path as string), value: utf8(JSON.stringify(entry)),
  })), { partition: 'public' })
  return { treeRoot: casRef(root) }
}

/** A program run both ways: once (`oneShot`) and as a resident process run to its exit (`quantum`). */
async function both(cas: ContentAddressedStore, bytes: Uint8Array, packages?: Readonly<Record<string, string>>) {
  const oneShot = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef((await putBlobDag(cas, bytes, 'public')).hash),
    maxMemoryBytes: MEMORY, maxFuel: 100_000_000, ...(packages === undefined ? {} : { packages }),
  } as WasiProcV3Descriptor
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, {
    allowWasi: true, maxMemoryBytes: MEMORY, stackMemoryBytes: 64 * 1024,
  }), 'public')
  const resident = { ...oneShot, program }
  const context = (treeRoot?: { treeRoot: string }) => treeRoot === undefined ? {} : { drive: treeRoot }
  return {
    /** `drvHash`: the name of this run, under which its result may be kept. */
    once: (mounted?: { treeRoot: string }, drvHash?: string) =>
      executeWasiProcV3({ cas, descriptor: oneShot, partition: 'public', context: context(mounted), inputs: { args: ['parent'] }, ...(drvHash === undefined ? {} : { drvHash }) }),
    resident: (mounted?: { treeRoot: string }, quantum: Record<string, JsonValue> = {}) =>
      executeWasiProcV3({ cas, descriptor: resident, partition: 'public', context: context(mounted), inputs: { quantum: { entry: '_start', ...quantum } } }),
  }
}

describe('a one-shot run that goes to the drive\'s root', () => {
  it('is reused where that root is the same, on whatever else the drive holds, and not where it is not', async () => {
    const paths = strings(['/mnt'])
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const run = await both(cas, wasm(`(module
      (import "wasi_ext" "proc_chdir" (func $chdir (param i32 i32 i32) (result i32)))
      ${printer}
      (memory (export "memory") 1)
      ${paths.data}
      (func (export "_start") (call $num (call $chdir (i32.const -100) ${paths.at(0)}))))`))
    clearPureWasiProcV3Memo()
    const first = await run.once(drive(cas, {}, []), 'there')
    expect(first.output).toMatchObject({ exitCode: 0, stdout: '00 ' })
    // It did read the root, and says so
    expect(Object.keys(first.reads.entries)).toEqual(['/'])
    expect(await run.once(drive(cas, { '/other': utf8('x') }, []), 'there')).toBe(first)
    const changed = drive(cas, {}, [], 0o700)
    const there = await run.once(changed, 'there')
    expect(there).not.toBe(first)
    expect(there.reads.entries['/']).not.toBe(first.reads.entries['/'])
  })
})

describe('paths outside the drive', () => {
  it('answers ENOENT for a missing path a program probes, EROFS only for a create, in both hosts', async () => {
    const paths = strings(['/opt/lib/python3.13/os.py', '/opt', '/'])
    const open = (i: number, oflags: number) =>
      `(call $num (call $open (i32.const 3) (i32.const 0) ${paths.at(i)} (i32.const ${oflags}) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 16)))`
    const stat = (i: number) => `(call $num (call $stat (i32.const 3) (i32.const 0) ${paths.at(i)} (i32.const 256)))`
    const bytes = wasm(`(module
      (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
      ${printer}
      (memory (export "memory") 1)
      ${paths.data}
      (func (export "_start")
        ${open(0, 0)} ${open(0, 1)} ${stat(0)} ${stat(1)} ${stat(2)} ${open(2, 2)} ${open(2, 1)}))`)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const run = await both(cas, bytes)
    // A plain open and a stat of a missing path: ENOENT, in both hosts. The root is a directory
    // and opens as one, but not to be made (EISDIR). A create of a missing path is refused: EROFS.
    const expected = '44 69 44 44 00 00 31 '
    expect((await run.once()).output).toMatchObject({ exitCode: 0, stdout: expected })
    expect((await run.resident()).output).toMatchObject({ status: 'exited', stdout: expected })
    // A narrowed drive scope does not turn paths outside the drive into ENOTCAPABLE.
    const scoped = await run.resident(undefined, { vfsAllow: ['/mnt/work'] })
    expect(scoped.output).toMatchObject({ status: 'exited', stdout: expected })
    expect(scoped.reads).toEqual({ entries: {}, dirs: {}, log: [], pure: true })
  })

  it('makes, deletes and moves nothing there, and says which names cannot be one, in both hosts', async () => {
    // The program of the process proofs, which says what each number is
    const bytes = new Uint8Array(readFileSync(new URL('../../../proofs/system/fixtures/posix-v1/paths-outside.wasm', import.meta.url)))
    const run = await both(new ContentAddressedStore({ store: new MemoryBytesStore() }), bytes)
    const there = '44 69 44 69 69 69 ', expected = `${there}${there}69 37 37 28 00 `
    expect((await run.once()).output).toMatchObject({ exitCode: 0, stdout: expected })
    expect((await run.resident()).output).toMatchObject({ status: 'exited', stdout: expected })
  })

  it('reads no file through a descriptor that is open to write only, and says what each is open for, in both hosts', async () => {
    const bytes = new Uint8Array(readFileSync(new URL('../../../proofs/system/fixtures/posix-v1/access.wasm', import.meta.url)))
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), mounted = drive(cas, { '/f': utf8('hello') })
    const run = await both(cas, bytes), expected = '00 64 08 00 08 02 00 00 66 00 74 00 00 00 00 02 00 74 00 00 08 '
    const once = await run.once(mounted), resident = await run.resident(mounted)
    expect(once.output).toMatchObject({ exitCode: 0, stdout: expected })
    expect(resident.output).toMatchObject({ status: 'exited', stdout: expected })
    // Opened without rights it was read, too
    expect(Object.keys(resident.reads.entries)).toEqual(['/f'])
  })

  it('opens a folder to read its names only: not to make, empty or read as a file, in both hosts', async () => {
    const paths = strings(['/tmp', '/mnt/bin', '/mnt/bin/hello'])
    const open = (i: number, oflags: number) =>
      `(call $num (call $open (i32.const 3) (i32.const 0) ${paths.at(i)} (i32.const ${oflags}) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 16)))`
    const read = '(i32.store (i32.const 20) (i32.const 512)) (i32.store (i32.const 24) (i32.const 1)) (call $num (call $read (i32.load (i32.const 16)) (i32.const 20) (i32.const 1) (i32.const 28)))'
    const bytes = wasm(`(module
      (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
      ${printer}
      (memory (export "memory") 1)
      ${paths.data}
      (func (export "_start")
        ${[0, 1].map(i => `${open(i, 1)} ${open(i, 8)} ${open(i, 9)} ${open(i, 0)} ${read}`).join(' ')} ${open(2, 0)} ${read}))`)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const mounted = drive(cas, { '/bin/hello': utf8('hello') }, ['/bin'])
    const run = await both(cas, bytes)
    const expected = '31 31 31 00 31 31 31 31 00 31 00 00 '
    expect((await run.once(mounted)).output).toMatchObject({ exitCode: 0, stdout: expected })
    expect((await run.resident(mounted)).output).toMatchObject({ status: 'exited', stdout: expected })
  })
})

describe('programs started by their path', () => {
  const child = (text: string) => wasm(`(module
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 16) "${text}\\n")
    (func (export "_start")
      (i32.store (i32.const 0) (i32.const 16)) (i32.store (i32.const 4) (i32.const ${text.length + 1}))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)
  const targets = ['/mnt/bin/hello', '/pkg/c++', '/pkg/clang++/bin/hello.wasm', '/mnt/missing', '/mnt/notes.txt', '/mnt/bin', 'bin/hello']
  const paths = strings(targets)
  const spawns = targets.map((_, i) => `
    (local.set $rc (call $spawn ${paths.at(i)} (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))
    (call $num (local.get $rc))
    (if (i32.eqz (local.get $rc)) (then
      (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
      (call $num (i32.shr_u (i32.load (i32.const 36)) (i32.const 8)))))`).join('\n')
  const parent = wasm(`(module
    (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
    ${printer}
    (memory (export "memory") 1)
    ${paths.data}
    (func (export "_start") (local $rc i32) ${spawns}))`)

  async function setup() {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const hello = child('hi')
    const pkg = await putPackageDag(cas, {
      name: 'clang', runtime: 'wasi-proc-v3', files: { 'bin/hello.wasm': hello },
      tool: { bin: { 'clang++': 'bin/hello.wasm', 'c++': 'bin/hello.wasm' } },
    }, 'public')
    const packages = { 'c++': pkg.ref, 'clang++': pkg.ref }
    const run = await both(cas, parent, packages)
    const mounted = (program: Uint8Array) => drive(cas, { '/bin/hello': program, '/notes.txt': utf8('plain text') }, ['/bin'])
    return { cas, run, mounted, hello }
  }

  // The drive program, a package command named with `+`, and a package file by its path run;
  // a missing path is ENOENT, a file that is not Wasm ENOEXEC, a directory EACCES, and a
  // relative path (the caller resolves it against its own directory) ENOENT.
  const expected = 'hi\n00 00 hi\n00 00 hi\n00 00 44 45 02 44 '

  it('runs a drive file, a package command and a package file in a one-shot run, bound to the file\'s content', async () => {
    const { cas, run, mounted, hello } = await setup()
    const drive1 = mounted(hello)
    const result = await run.once(drive1)
    expect(result.output).toMatchObject({ exitCode: 0, stdout: expected })
    // The read set binds the program file by its content: a trusting replica refuses the answer
    // on a drive where the same path holds another program.
    expect(result.reads.entries['/bin/hello']).toMatch(/^[0-9a-f]{64}$/u)
    expect(result.reads.entries['/missing']).toBeNull()
    expect(await validateWasiProcV3Reads(cas, 'public', { drive: drive1 }, result.reads as unknown as JsonValue)).toBe(true)
    const drive2 = mounted(child('yo'))
    expect(await validateWasiProcV3Reads(cas, 'public', { drive: drive2 }, result.reads as unknown as JsonValue)).toBe(false)
    expect((await run.once(drive2)).output).toMatchObject({ exitCode: 0, stdout: expected.replace('hi', 'yo') })
  })

  it('runs the same programs in a resident process, and refuses a drive file outside its scope', async () => {
    const { run, mounted, hello } = await setup()
    const drive1 = mounted(hello)
    const result = await run.resident(drive1)
    // A job's processes have modes: who may not run a file does not hear that it is no program (EACCES, not ENOEXEC)
    expect(result.output).toMatchObject({ status: 'exited', stdout: expected.replace('44 45', '44 02') })
    expect(result.reads.entries['/bin/hello']).toMatch(/^[0-9a-f]{64}$/u)
    // Starting a program needs the authority to read it: outside `vfsAllow` the drive answers
    // ENOTCAPABLE (76) and records no read, while packages stay reachable.
    const scoped = await run.resident(drive1, { vfsAllow: ['/mnt/other'] })
    expect(scoped.output).toMatchObject({ status: 'exited', stdout: '76 hi\n00 00 hi\n00 00 76 76 76 44 ' })
    expect(scoped.reads.entries).toEqual({})
  })

  it('refuses a package name outside the name grammar', () => {
    const ref = `cas:sha256-${'a'.repeat(64)}`
    expect(() => validateWasiProcV3Descriptor({ format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: ref, maxMemoryBytes: MEMORY, maxFuel: 1, packages: { 'g/+': ref } }))
      .toThrow('WASI_PROC_V3_DESCRIPTOR_PACKAGES_INVALID')
  })
})

describe('cold package and drive trees', () => {
  const tool = new Uint8Array(readFileSync(new URL('../../../proofs/system/fixtures/tool.wasm', import.meta.url)))

  /** Deterministic printable text of exactly `n` bytes. */
  function text(n: number, seed: number): string {
    let x = seed >>> 0
    let out = ''
    while (out.length < n) {
      x = (Math.imul(x, 1664525) + 1013904223) >>> 0
      out += String.fromCharCode(x % 64 === 0 ? 10 : 32 + (x >>> 8) % 95)
    }
    return out
  }

  it('loads a package and a drive file larger than the cache in batches, and a package past the retained bound file by file, with the warm run\'s output and reads', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    // 400 package files (1.2 MB) and a 1 MiB drive file, read through a 256 KiB cache.
    const files: Record<string, string> = {}
    for (let i = 0; i < 400; i++) files[`lib/m${String(i).padStart(3, '0')}.py`] = text(3000, i + 1)
    const data = await putTreeDag(cas, files, 'public')
    const big = text(1024 * 1024, 7)
    const mounted = drive(cas, { '/big.txt': utf8(big) })
    await cas.looseSettled
    const descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef((await putBlobDag(cas, tool, 'public')).hash),
      maxMemoryBytes: 16 * 1024 * 1024, maxFuel: 4_000_000_000, packages: { data: data.ref },
    } as WasiProcV3Descriptor
    const args = ['tool', 'cat', ...Object.keys(files).map(path => `/pkg/data/${path}`), '/mnt/big.txt']
    const run = (executionCas: ContentAddressedStore) => executeWasiProcV3({
      cas: executionCas, descriptor, partition: 'public', context: { drive: mounted }, inputs: { args },
    })
    const warm = await run(cas)
    const stdout = utf8(Object.values(files).join('') + big)
    expect(warm.output).toMatchObject({ exitCode: 0, stdout: '', stdoutRef: casRef(computeBlobDagHash(stdout)) })

    const cold = new ContentAddressedStore({ store, maxCacheBytes: 256 * 1024 })
    const faults = vi.spyOn(cold, 'ensureLoaded')
    // A run that restarts once per node runs out of attempts: assert it finishes.
    await expect(run(cold)).resolves.toEqual(warm)
    // One restart per tree (the program, the package, the drive's directory nodes, the file),
    // not one per node: 400 package files alone would exceed the 256-attempt bound.
    expect(faults.mock.calls.length).toBeLessThanOrEqual(8)

    // A package past what the store retains for a run is not held whole: a run that reads part
    // of it loads what it faults on, as before, with the same output and reads as a warm run. (A
    // run whose reads alone exceed the bound and the cache cannot finish, and fails the same way.)
    const some = args.slice(0, 2 + 60)
    const part = (executionCas: ContentAddressedStore) => executeWasiProcV3({
      cas: executionCas, descriptor, partition: 'public', context: { drive: mounted }, inputs: { args: some },
    })
    const partWarm = await part(cas)
    const bounded = new ContentAddressedStore({ store, maxCacheBytes: 256 * 1024, maxRetainedBytes: 512 * 1024 })
    const boundedFaults = vi.spyOn(bounded, 'ensureLoaded')
    await expect(part(bounded)).resolves.toEqual(partWarm)
    expect(boundedFaults.mock.calls.length).toBeLessThanOrEqual(60)

    // The same files as a package's library, where a fault on one file reads ahead in the library.
    // The 50 read here come last in it and are more than the cache holds: the run finishes only
    // while read-ahead leaves them room in the retained bound.
    const lib = await putTreeDag(cas, Object.fromEntries(Object.entries(files).map(([path, content]) => [path.slice('lib/'.length), content])), 'public')
    const library = { ...descriptor, packages: { data: (await putPackageDag(cas, { runtime: 'wasi-proc-v3', files: { 'readme': 'r' }, tool: { libRoot: lib.ref } }, 'public')).ref } }
    const last = new Set((await cas.get(lib.hash, 'public'))!.links.slice(-50).map(casRef))
    const lastPaths = Object.entries(lib.tree.entries).filter(([, ref]) => last.has(ref)).map(([path]) => `/pkg/data/lib/${path}`)
    expect(lastPaths).toHaveLength(50)
    await cas.looseSettled
    const ofLibrary = (executionCas: ContentAddressedStore) => executeWasiProcV3({
      cas: executionCas, descriptor: library, partition: 'public', context: { drive: mounted }, inputs: { args: ['tool', 'cat', ...lastPaths] },
    })
    const libraryWarm = await ofLibrary(cas)
    expect(libraryWarm.output).toMatchObject({ exitCode: 0 })
    const narrow = new ContentAddressedStore({ store, maxCacheBytes: 64 * 1024, maxRetainedBytes: 512 * 1024 })
    const libraryFaults = vi.spyOn(narrow, 'ensureLoaded')
    await expect(ofLibrary(narrow)).resolves.toEqual(libraryWarm)
    expect(libraryFaults.mock.calls.length).toBeLessThanOrEqual(60)
  }, 120_000)
})

describe('cold side modules', () => {
  const fixture = (name: string): Uint8Array =>
    new Uint8Array(readFileSync(new URL(`./fixtures/dynamic-linking/${name}`, import.meta.url)))

  it('loads a resident process\'s side modules from a cold store with the warm run\'s output and reads', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const limits = { maxMemoryBytes: 4 * 1024 * 1024, stackMemoryBytes: 64 * 1024 }
    const names = ['liba.so', 'libb.so', 'libthrow.so', 'libunresolved.so']
    const lib = (await putTreeDag(cas, Object.fromEntries(names.map(n => [n, fixture(n)])), 'public')).ref
    const descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages: { lib },
      program: await putWasmContinuationProgram(cas, await compileWasmContinuation(fixture('main.wasm'), { ...limits, allowWasi: true }), 'public'),
      maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 20_000_000,
    } as WasiProcV3Descriptor
    await cas.looseSettled
    const run = (executionCas: ContentAddressedStore) => executeWasiProcV3({
      cas: executionCas, descriptor, partition: 'public', context: {},
      inputs: { quantum: { entry: '_start', tty: { raw: true }, env: { LD_LIBRARY_PATH: '/pkg/lib' }, stdin: 'abXtsq' } },
    })
    const warm = await run(cas)
    expect(warm.output).toMatchObject({ status: 'exited', exitCode: 0 })
    const cold = new ContentAddressedStore({ store, maxCacheBytes: 64 * 1024 })
    const faults = vi.spyOn(cold, 'ensureLoaded')
    expect(await run(cold)).toEqual(warm)
    // Two restarts, however many files dlopen loads: one for the mounted packages' roots, read alone
    // (a run may only stat a package), and one for the library package's files, loaded whole.
    expect(faults.mock.calls.length).toBeLessThanOrEqual(2)
  })
})
