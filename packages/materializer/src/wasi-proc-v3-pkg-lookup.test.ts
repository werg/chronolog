import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { CAS_BLOB_CHUNK_BYTES, casRef, ContentAddressedStore, MemoryBytesStore, putPackageDag, putTreeDag, type BytesStore } from '@chronolog/records'
import { prefetchStartFiles } from './wasi-proc-v3-vfs.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

// A lookup in a mounted package loads what the lookup needs (docs/WASI_PROCESSES.md): CPython
// resolves `sys.executable` (a stat of /pkg/python3/bin/python3.wasm) before it imports a line of
// its library, and that stat once loaded the whole python3 package (its 9 MB executable, its C
// headers and its library) on a cold device. Now it loads the executable's root node, a read of a
// file of the library loads that file, and nothing else of the package is fetched.

const BIG = CAS_BLOB_CHUNK_BYTES * 4 + 123

/** Stats /pkg/tool/bin/big.wasm (prints `size-ok` when its size is BIG), then prints /pkg/tool/lib/x.py. */
const PROGRAM = (() => {
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 100) "pkg/tool/bin/big.wasm")
    (data (i32.const 140) "pkg/tool/lib/x.py")
    (data (i32.const 180) "size-ok|")
    (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
    (func $print (param $ptr i32) (param $len i32)
      (i32.store (i32.const 8) (local.get $ptr)) (i32.store (i32.const 12) (local.get $len))
      (call $ok (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16))))
    (func (export "_start")
      (call $ok (call $stat (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 21) (i32.const 256)))
      (if (i64.eq (i64.load (i32.const 288)) (i64.const ${BIG})) (then (call $print (i32.const 180) (i32.const 8))))
      (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 140) (i32.const 17) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)))
      (i32.store (i32.const 8) (i32.const 512)) (i32.store (i32.const 12) (i32.const 64))
      (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 16)))
      (call $print (i32.const 512) (i32.load (i32.const 16)))))`)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
})()

/** A store that counts the nodes and bytes read from it (what a device fetches from its host). */
function countingStore(inner: BytesStore): { store: BytesStore; reads: Map<string, number> } {
  const reads = new Map<string, number>()
  const seen = (key: string, value: Uint8Array | null) => {
    if (value !== null) reads.set(key.slice(-64), (reads.get(key.slice(-64)) ?? 0) + value.byteLength)
    return value
  }
  const store: BytesStore = {
    get: async key => seen(key, await inner.get(key)),
    getMany: async keys => Promise.all(keys.map(async key => seen(key, await inner.get(key)))),
    put: (key, value) => inner.put(key, value),
  }
  return { store, reads }
}

describe('wasi-proc-v3: a lookup in a mounted package', () => {
  it('stats a package file by its root node alone and reads a file of the library, never the rest of the package', async () => {
    clearPureWasiProcV3Memo()
    const backing = new MemoryBytesStore()
    const writer = new ContentAddressedStore({ store: backing, compression: 'none' })
    const big = new Uint8Array(BIG).map((_, i) => (Math.imul(i, 2654435761) >>> 24) ^ (i >>> 16))
    const lib = await putTreeDag(writer, { 'x.py': utf8('print("hi")\n'), 'data/icu.dat': big.slice(1) }, 'public')
    const icu = lib.tree.entries['data/icu.dat']!.slice('cas:sha256-'.length), unread = await writer.reachable([icu])
    const pkg = await putPackageDag(writer, {
      runtime: 'wasi-proc-v3',
      files: { 'bin/big.wasm': big, 'include/a.h': utf8('#define A 1\n'.repeat(400)) },
      tool: { libRoot: lib.ref },
    })
    const bigRoot = pkg.manifest.files['bin/big.wasm']!.slice('cas:sha256-'.length)
    const header = pkg.manifest.files['include/a.h']!.slice('cas:sha256-'.length)
    const bigNodes = await writer.reachable([bigRoot])
    expect(bigNodes.size).toBeGreaterThan(4)
    const program = casRef(await writer.put(PROGRAM, [], 'public'))
    const packageNodes = await writer.reachable([pkg.hash])

    const { store, reads } = countingStore(backing)
    const cas = new ContentAddressedStore({ store, maxCacheEntries: 32 })
    cas.markPartial()
    const result = await executeWasiProcV3({
      cas, partition: 'public', inputs: {}, context: {},
      descriptor: {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program,
        packages: { tool: pkg.ref }, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 10_000_000,
      },
    })
    expect(result.output).toMatchObject({ stdout: 'size-ok|print("hi")\n', exitCode: 0 })
    const fetched = [...reads].filter(([hash]) => packageNodes.has(hash))
    // The package's root, the executable's root, the library's index and x.py: nothing more
    expect(fetched.map(([hash]) => hash).sort()).toEqual([pkg.hash, bigRoot, lib.hash, ...[...packageNodes].filter(h =>
      h !== pkg.hash && h !== lib.hash && !bigNodes.has(h) && !unread.has(h) && h !== header)].sort())
    expect([...unread].filter(hash => reads.has(hash))).toEqual([])
    expect(reads.has(header)).toBe(false)
    expect([...bigNodes].filter(hash => hash !== bigRoot && reads.has(hash))).toEqual([])
    expect(fetched.reduce((n, [, bytes]) => n + bytes, 0)).toBeLessThan(CAS_BLOB_CHUNK_BYTES / 4)
  })

  it('runs a package\'s command without loading its library, and ends as on a device that holds everything', async () => {
    const module = binaryen.parseText(`(module
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 100) "ran")
      (func (export "_start")
        (i32.store (i32.const 8) (i32.const 100)) (i32.store (i32.const 12) (i32.const 3))
        (drop (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16)))))`)
    const wasm = module.emitBinary()
    module.dispose()
    const backing = new MemoryBytesStore()
    const writer = new ContentAddressedStore({ store: backing, compression: 'none' })
    const lib = await putTreeDag(writer, { 'a.py': utf8('a = 1\n'), 'b.py': utf8('b = 2\n') }, 'public')
    const pkg = await putPackageDag(writer, {
      runtime: 'wasi-proc-v3', files: { 'bin/tool.wasm': wasm }, tool: { bin: { tool: 'bin/tool.wasm' }, libRoot: lib.ref },
    })
    const run = (cas: ContentAddressedStore) => {
      clearPureWasiProcV3Memo()
      return executeWasiProcV3({
        cas, partition: 'public', inputs: {}, context: {},
        descriptor: {
          format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: pkg.ref,
          packages: { tool: pkg.ref }, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 10_000_000,
        },
      })
    }
    const { store, reads } = countingStore(backing)
    const cold = new ContentAddressedStore({ store, maxCacheEntries: 32 })
    cold.markPartial()
    const result = await run(cold)
    expect(result.output).toMatchObject({ stdout: 'ran', exitCode: 0 })
    expect([...await writer.reachable([lib.hash])].filter(hash => reads.has(hash))).toEqual([])
    expect(result).toEqual(await run(writer))
  })

  it('brings the library files that a start reads together and alone, and the whole library for any other', async () => {
    /** Writes the first 8 bytes of each of `paths`, and of the last page of a long one. */
    const reads = (paths: readonly string[]): Uint8Array => {
      const module = binaryen.parseText(`(module
        (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
        (import "wasi_snapshot_preview1" "fd_pread" (func $read (param i32 i32 i32 i64 i32) (result i32)))
        (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        ${paths.map((path, i) => `(data (i32.const ${1000 + i * 100}) "${path}")`).join('\n')}
        (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
        (func $first (param $path i32) (param $len i32) (param $at i64)
          (call $ok (call $open (i32.const 3) (i32.const 0) (local.get $path) (local.get $len) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)))
          (i32.store (i32.const 8) (i32.const 512)) (i32.store (i32.const 12) (i32.const 8))
          (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (local.get $at) (i32.const 16)))
          (i32.store (i32.const 12) (i32.load (i32.const 16)))
          (call $ok (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16))))
        (func (export "_start")
          ${paths.map((path, i) => `(call $first (i32.const ${1000 + i * 100}) (i32.const ${path.length}) (i64.const ${path.endsWith('long.py') ? CAS_BLOB_CHUNK_BYTES * 2 : 0}))`).join('\n')}))`)
      const bytes = module.emitBinary()
      module.dispose()
      return bytes
    }
    const files = Object.fromEntries(Array.from({ length: 40 }, (_, i) => [`m${i}.py`, utf8(`module${String(i).padStart(2, '0')}`)]))
    files['long.py'] = new Uint8Array(CAS_BLOB_CHUNK_BYTES * 2 + 8).map((_, i) => 97 + (i >>> 16))
    const start = ['m3.py', 'long.py', 'm7.py', 'm9.py'], of = (path: string) => `pkg/tool/lib/${path}`
    const run = async (list: string | null, paths: readonly string[], cold: boolean) => {
      clearPureWasiProcV3Memo()
      const backing = new MemoryBytesStore(), writer = new ContentAddressedStore({ store: backing, compression: 'none' })
      const lib = await putTreeDag(writer, files, 'public'), tree = await writer.get(lib.hash, 'public')
      const pkg = await putPackageDag(writer, { runtime: 'wasi-proc-v3', files: { 'manifest.json': utf8('{}'), ...(list === null ? {} : { 'start-files': utf8(list) }) }, tool: { libRoot: lib.ref } })
      const program = casRef(await writer.put(reads(paths.map(of)), [], 'public'))
      const inner = countingStore(backing), cas = cold ? new ContentAddressedStore({ store: inner.store }) : writer
      if (cold) cas.markPartial()
      const said = await executeWasiProcV3({
        cas, partition: 'public', inputs: {}, context: {},
        descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, packages: { tool: pkg.ref }, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 10_000_000 },
      })
      return { said, brought: tree!.links.filter(hash => inner.reads.has(hash)).length }
    }
    const list = start.join('\n'), listed = ['m3.py', 'long.py'], other = ['m3.py', 'm20.py'], all = Object.keys(files).length
    const warm = await run(list, listed, false), cold = await run(list, listed, true)
    expect(warm.said.output).toMatchObject({ stdout: 'module03cccccccc', exitCode: 0 })
    expect(cold).toEqual({ said: warm.said, brought: start.length })
    expect((await run(list, other, true)).brought).toBe(all)
    // It is only advice: with none, or one that is wrong, the run says the same
    for (const wrong of [null, 'not there\n../../etc/passwd\n\n', 'm1.py']) {
      const at = await run(wrong, listed, true)
      expect(at.brought).toBe(all)
      expect(at.said.output).toEqual(warm.said.output)
    }

    // Brought before the run, in three requests, the run asks for nothing: only by the package whose program it is
    const full = new ContentAddressedStore({ store: new MemoryBytesStore() }), lib = await putTreeDag(full, files, 'public')
    const tool = await putPackageDag(full, { runtime: 'wasi-proc-v3', files: { 'bin/tool.wasm': reads(listed.map(of)), 'start-files': utf8(list) }, tool: { bin: { tool: 'bin/tool.wasm' }, libRoot: lib.ref } })
    const stranger = await putPackageDag(full, { runtime: 'wasi-proc-v3', files: { 'start-files': utf8('m1.py') }, tool: { libRoot: lib.ref } })
    const here = new ContentAddressedStore({ store: new MemoryBytesStore() }), asked: number[] = []
    const bring = async (hashes: readonly string[]) => {
      asked.push(hashes.length)
      for (const hash of hashes) { const node = (await full.get(hash, 'public'))!; await here.put(node.bytes, node.links, 'public') }
    }
    here.markPartial()
    await bring([tool.hash, stranger.hash, ...await full.reachable([tool.manifest.files['bin/tool.wasm']!.slice(-64)])])
    for (let again = 0; again < 2; again++) await prefetchStartFiles(here, tool.ref, [stranger.ref, tool.ref], bring)
    expect(asked.slice(1)).toEqual([2, start.length, 3])
    // Every start of a program looks at its packages: what they say is decoded once while the store holds them
    resetPerfCounters()
    await prefetchStartFiles(here, tool.ref, [stranger.ref, tool.ref], bring)
    expect(perfCounters()['cbor.decode.bytes'] ?? 0).toBe(0)
    clearPureWasiProcV3Memo()
    const ran = await executeWasiProcV3({
      cas: here, partition: 'public', inputs: {}, context: {}, fetchMissing: async () => { throw new Error('asked for more') },
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: tool.ref, packages: { tool: tool.ref }, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 10_000_000 },
    })
    expect(ran.output).toMatchObject({ stdout: 'module03cccccccc', exitCode: 0 })
  })
})
