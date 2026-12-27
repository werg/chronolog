import { describe, expect, it } from 'vitest'
import { bytesToHex, perfCounters, resetPerfCounters, resetWasmCompileCounters, setSyncWasmCompiles, sha256Sync, utf8, WASM_SYNC_COMPILE_LIMIT, wasmCompileCounters } from '@chronolog/canonical'
import { auditSampled, JetRegistry, ZERO_USAGE } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly/sync'
import { CAS_BLOB_CHUNK_BYTES, CAS_BLOB_FANOUT, casRef, ContentAddressedStore, MemoryBytesStore, MerklePageFile, parseCasRef, putPackageDag, putTreeDag, sha1Hex } from '@chronolog/records'
import { MissingDependencyError } from './sandbox-errors.js'
import {
  clearCompiledWasiProcV3Modules,
  clearPureWasiProcV3Memo,
  executeWasiProcV3,
  lookupPureWasiProcV3Memo,
  putWasiImage,
  putWasiProcV3Descriptor,
  readWasiImage,
  readWasiProcV3Descriptor,
  validateWasiProcV3Reads,
  validateWasiProcV3Descriptor,
  wasiProcV3Needs,
  WASI_PROC_V3_DESCRIPTOR_FORMAT,
  WASI_PROC_V3_PROCESSES_V1,
  WASI_PROC_V3_PROFILE,
  type WasiProcV3Descriptor,
  type WasiProcV3JetInput,
  type WasiProcV3Output,
} from './wasi-proc-v3.js'
import { DerivationTable } from './derivation-table.js'
import { lowerWasmExceptions } from './wasm-exception-lowering.js'
import { instrumentWasmModule, WasmModuleRejectedError } from './wasm-instrumentation.js'
import { wat } from './wasi-proc-v3-test-fixture.js'

// Tiny hand-assembled WASM binary helpers (no external compiler needed for unit tests)
function uleb(n: number): number[] {
  const out: number[] = []
  let v = n >>> 0
  do {
    let b = v & 0x7f
    v >>>= 7
    if (v !== 0) b |= 0x80
    out.push(b)
  } while (v !== 0)
  return out
}
function str(s: string): number[] {
  const b = utf8(s)
  return [...uleb(b.byteLength), ...b]
}
function section(id: number, body: number[]): number[] {
  return [id, ...uleb(body.length), ...body]
}
function i32Const(n: number): number[] {
  const out: number[] = [0x41]
  let v = n | 0
  let more = true
  while (more) {
    let b = v & 0x7f
    v >>= 7
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) more = false
    else b |= 0x80
    out.push(b)
  }
  return out
}

// Catch at the block end, bypassing the unreachable on the normal path.
const caughtThrow = [0x02, 0x40, 0x1f, 0x40, 1, 0, 0, 0, 0x08, 0, 0x0b, 0x00, 0x0b]

function expectValidEhWasm(source: Uint8Array<ArrayBuffer>): void {
  expect(WebAssembly.validate(source)).toBe(true)
  expect(WebAssembly.validate(instrumentWasmModule(lowerWasmExceptions(source), {
    allowWasiImports: true, allowProcImports: true,
  }).bytes)).toBe(true)
}

/**
 * Build a minimal WASI module that writes a fixed UTF-8 string to stdout via `fd_write(1, ...)`
 * and exits 0. Used to test pure derivation memoization, `spawn`, and `JetRegistry`.
 */
function buildHelloWasm(message: string, exceptions = false, padding = 0): Uint8Array<ArrayBuffer> {
  const msgBytes = utf8(message)
  // Memory layout: 0..7 iov { ptr=16, len=msgBytes.length }, 8..11 nwritten, 16.. msgBytes, then
  // `padding` zero bytes (a larger module that behaves the same)
  const data = new Uint8Array(16 + msgBytes.byteLength + padding)
  const pages = Math.max(1, Math.ceil(data.byteLength / 65536))
  const dv = new DataView(data.buffer)
  dv.setUint32(0, 16, true)
  dv.setUint32(4, msgBytes.byteLength, true)
  data.set(msgBytes, 16)

  const funcBody = [
    0, // 0 locals
    ...(exceptions ? caughtThrow : []),
    ...i32Const(1), ...i32Const(0), ...i32Const(1), ...i32Const(8),
    0x10, 0x00, // call fd_write
    0x1a, // drop
    0x0b, // end
  ]
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    // Type 0: (i32,i32,i32,i32)->i32, Type 1: ()->()
    ...section(1, [2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0]),
    // Import 0: wasi_snapshot_preview1.fd_write : type 0
    ...section(2, [1, ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0x00, 0]),
    // Function 1 (_start): type 1
    ...section(3, [1, 1]),
    // Memory: 1..2 pages (more with padding)
    ...section(5, [1, 0x01, pages, pages + 1]),
    ...(exceptions ? section(13, [1, 0, 1]) : []),
    // Exports: memory, _start
    ...section(7, [2, ...str('memory'), 0x02, 0, ...str('_start'), 0x00, 1]),
    // Code
    ...section(10, [1, ...uleb(funcBody.length), ...funcBody]),
    // Data segment at offset 0
    ...section(11, [1, 0x00, ...i32Const(0), 0x0b, ...uleb(data.byteLength), ...data]),
  ])
}

/**
 * Build a `wasi-proc-v3` module that exercises:
 * - `chronolog_proc.sha1` + `chronolog_proc.deflate_raw` + `chronolog_proc.inflate_raw`
 * - `chronolog_proc.log_query` + `chronolog_proc.source_push` + `chronolog_proc.spawn`
 * - `wasi_snapshot_preview1.path_open` + `fd_read` + `fd_write` on `/mnt/...` and `/pkg/...`
 * Writes the JSON/text results to stdout!
 */
function buildProcHostTestWasm(options: {
  readonly readPath: string
  readonly writePath: string
  readonly writeContent: string
  readonly queryTopic: string
  readonly queryJson: string
  readonly spawnJson: string
  readonly hashInput: string
  readonly exceptions?: boolean
}): Uint8Array<ArrayBuffer> {
  // Static data buffer laid out starting at offset 64
  let cursor = 64
  const alloc = (s: string): { ptr: number; len: number } => {
    const b = utf8(s)
    const ptr = cursor
    cursor += b.byteLength + 1
    return { ptr, len: b.byteLength }
  }
  const readP = alloc(options.readPath)
  const writeP = alloc(options.writePath)
  const writeC = alloc(options.writeContent)
  const qTopic = alloc(options.queryTopic)
  const qJson = alloc(options.queryJson)
  const spJson = alloc(options.spawnJson)
  const hIn = alloc(options.hashInput)
  const nl = alloc('\n')
  const data = new Uint8Array(cursor)
  const place = (loc: { ptr: number }, s: string) => data.set(utf8(s), loc.ptr)
  place(readP, options.readPath)
  place(writeP, options.writePath)
  place(writeC, options.writeContent)
  place(qTopic, options.queryTopic)
  place(qJson, options.queryJson)
  place(spJson, options.spawnJson)
  place(hIn, options.hashInput)
  place(nl, '\n')

  // Scratch slots in memory:
  // 0..7: iov, 8..11: nread/nwritten, 12..15: fd_out, 2048..4095: read/host output buffer
  const IOV = 0
  const NIO = 8
  const FDOUT = 12
  const BUF = 2048

  // Emit helper to write (ptr, len) to stdout followed by '\n'
  const emitStdout = (ptrOps: number[], lenOps: number[]): number[] => [
    ...i32Const(IOV), ...ptrOps, 0x36, 2, 0, // i32.store iov.ptr
    ...i32Const(IOV + 4), ...lenOps, 0x36, 2, 0, // i32.store iov.len
    ...i32Const(1), ...i32Const(IOV), ...i32Const(1), ...i32Const(NIO),
    0x10, 0x00, 0x1a, // fd_write(1, ...)
    ...i32Const(IOV), ...i32Const(nl.ptr), 0x36, 2, 0,
    ...i32Const(IOV + 4), ...i32Const(1), 0x36, 2, 0,
    ...i32Const(1), ...i32Const(IOV), ...i32Const(1), ...i32Const(NIO),
    0x10, 0x00, 0x1a,
  ]

  // Imports:
  // 0: wasi.fd_write(i32,i32,i32,i32)->i32       (type 0)
  // 1: wasi.fd_read(i32,i32,i32,i32)->i32        (type 0)
  // 2: wasi.path_open(i32,i32,i32,i32,i32,i64,i64,i32,i32)->i32 (type 2)
  // 3: wasi.fd_close(i32)->i32                   (type 3)
  // 4: chronolog_proc.sha1(i32,i32,i32)->i32     (type 4)
  // 5: chronolog_proc.log_query(i32,i32,i32,i32,i32,i32)->i32 (type 5)
  // 6: chronolog_proc.spawn(i32,i32,i32,i32)->i32 (type 0)
  // 7: chronolog_proc.deflate_raw(i32,i32,i32,i32)->i32 (type 0)
  // 8: chronolog_proc.inflate_raw(i32,i32,i32,i32)->i32 (type 0)
  const body: number[] = [
    1, 2, 0x7f, // 2 i32 locals: local 0 = tmp len, local 1 = tmp len2
    ...(options.exceptions ? caughtThrow : []),
    // 1) Open & read options.readPath via preopen fd 3
    ...i32Const(3), ...i32Const(0), ...i32Const(readP.ptr), ...i32Const(readP.len),
    ...i32Const(0), 0x42, 0, 0x42, 0, ...i32Const(0), ...i32Const(FDOUT),
    0x10, 0x02, 0x1a, // path_open
    ...i32Const(IOV), ...i32Const(BUF), 0x36, 2, 0,
    ...i32Const(IOV + 4), ...i32Const(512), 0x36, 2, 0,
    ...i32Const(FDOUT), 0x28, 2, 0, ...i32Const(IOV), ...i32Const(1), ...i32Const(NIO),
    0x10, 0x01, 0x1a, // fd_read
    ...i32Const(FDOUT), 0x28, 2, 0, 0x10, 0x03, 0x1a, // fd_close
    ...emitStdout(i32Const(BUF), [...i32Const(NIO), 0x28, 2, 0]),

    // 2) Create & write options.writePath with options.writeContent
    ...i32Const(3), ...i32Const(0), ...i32Const(writeP.ptr), ...i32Const(writeP.len),
    ...i32Const(9), 0x42, 0, 0x42, 0, ...i32Const(0), ...i32Const(FDOUT), // O_CREAT|O_TRUNC = 9
    0x10, 0x02, 0x1a,
    ...i32Const(IOV), ...i32Const(writeC.ptr), 0x36, 2, 0,
    ...i32Const(IOV + 4), ...i32Const(writeC.len), 0x36, 2, 0,
    ...i32Const(FDOUT), 0x28, 2, 0, ...i32Const(IOV), ...i32Const(1), ...i32Const(NIO),
    0x10, 0x00, 0x1a,
    ...i32Const(FDOUT), 0x28, 2, 0, 0x10, 0x03, 0x1a,

    // 3) sha1(hashInput) -> stdout
    ...i32Const(hIn.ptr), ...i32Const(hIn.len), ...i32Const(BUF),
    0x10, 0x04, 0x21, 0x00, // local.set 0
    ...emitStdout(i32Const(BUF), [0x20, 0x00]),

    // 4) deflate_raw -> inflate_raw round trip -> stdout
    ...i32Const(hIn.ptr), ...i32Const(hIn.len), ...i32Const(BUF), ...i32Const(512),
    0x10, 0x07, 0x21, 0x00, // local 0 = compressed len
    ...i32Const(BUF), 0x20, 0x00, ...i32Const(BUF + 512), ...i32Const(512),
    0x10, 0x08, 0x21, 0x01, // local 1 = inflated len
    ...emitStdout(i32Const(BUF + 512), [0x20, 0x01]),

    // Cover host suspension and child failure with a guest catch_all.
    ...(options.exceptions ? [0x1f, 0x40, 1, 2, 0] : []),
    // 5) log_query(queryTopic, queryJson) -> stdout
    ...i32Const(qTopic.ptr), ...i32Const(qTopic.len), ...i32Const(qJson.ptr), ...i32Const(qJson.len),
    ...i32Const(BUF), ...i32Const(1024),
    0x10, 0x05, 0x21, 0x00,
    ...emitStdout(i32Const(BUF), [0x20, 0x00]),

    // 6) spawn(spawnJson) -> stdout
    ...i32Const(spJson.ptr), ...i32Const(spJson.len), ...i32Const(BUF), ...i32Const(1024),
    0x10, 0x06, 0x21, 0x00,
    ...emitStdout(i32Const(BUF), [0x20, 0x00]),
    ...(options.exceptions ? [0x0b] : []),
    0x0b,
  ]

  const types = [
    6,
    0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, // 0
    0x60, 0, 0, // 1
    0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f, // 2: path_open
    0x60, 1, 0x7f, 1, 0x7f, // 3: fd_close
    0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f, // 4: sha1
    0x60, 6, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, // 5: log_query
  ]
  const imports = [
    9,
    ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0x00, 0,
    ...str('wasi_snapshot_preview1'), ...str('fd_read'), 0x00, 0,
    ...str('wasi_snapshot_preview1'), ...str('path_open'), 0x00, 2,
    ...str('wasi_snapshot_preview1'), ...str('fd_close'), 0x00, 3,
    ...str('chronolog_proc'), ...str('sha1'), 0x00, 4,
    ...str('chronolog_proc'), ...str('log_query'), 0x00, 5,
    ...str('chronolog_proc'), ...str('spawn'), 0x00, 0,
    ...str('chronolog_proc'), ...str('deflate_raw'), 0x00, 0,
    ...str('chronolog_proc'), ...str('inflate_raw'), 0x00, 0,
  ]

  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, types),
    ...section(2, imports),
    ...section(3, [1, 1]),
    ...section(5, [1, 0x01, 1, 4]),
    ...(options.exceptions ? section(13, [1, 0, 1]) : []),
    ...section(7, [2, ...str('memory'), 0x02, 0, ...str('_start'), 0x00, 9]),
    ...section(10, [1, ...uleb(body.length), ...body]),
    ...section(11, [1, 0x00, ...i32Const(0), 0x0b, ...uleb(data.byteLength), ...data]),
  ])
}

async function seedVfsTree(cas: ContentAddressedStore, files: Record<string, string>): Promise<{ format: string; treeRoot: string }> {
  const onMissing = (h: string): never => { throw new Error(`missing:${h}`) }
  let root = createEmptyProllyTreeSync(cas, { keyMode: 'order-keyed', domain: 'chronolog/vfs/dentry/v1', partition: 'public' })
  const ops: { type: 'set'; key: Uint8Array; value: Uint8Array }[] = [
    { type: 'set', key: utf8('/'), value: utf8(JSON.stringify({ kind: 'dir', ino: 1, path: '/', mode: 0o755, version: 1, updatedAtMs: 0 })) },
  ]
  let ino = 2
  for (const [path, text] of Object.entries(files)) {
    const bytes = utf8(text)
    const pf = new MerklePageFile({ dbRoot: null, cas, partition: 'public', pageSize: 4096, onMissingCas: onMissing })
    pf.writeFrom(0, bytes)
    const pageRoot = casRef(pf.commit())
    ops.push({
      type: 'set',
      key: utf8(path),
      value: utf8(JSON.stringify({ kind: 'file', ino: ino++, path, mode: 0o644, version: 1, size: bytes.byteLength, pageRoot, pageSize: 4096, updatedAtMs: 100 })),
    })
  }
  root = mutateProllyTreeSync(cas, root, ops, { partition: 'public', readPartition: 'public', onMissingCas: onMissing })
  return { format: 'chronolog-vfs/v2', treeRoot: casRef(root) }
}

describe('wasi-proc-v3: demand-paged VFS, direct host imports, /pkg store, spawn, pure memo & jets', () => {
  it('loads a cold executable\'s blob whole in one restart without loading unrelated package files', async () => {
    // A blob with a second tree level and more chunks than one branch: the first fault in it loads
    // the whole blob, and nothing else in the package.
    const store = new MemoryBytesStore()
    const writer = new ContentAddressedStore({ store, compression: 'none' })
    const hello = buildHelloWasm('branch')
    const padding = CAS_BLOB_CHUNK_BYTES * (CAS_BLOB_FANOUT + 3)
    const header = new Uint8Array([...hello, 0, ...uleb(padding), ...str('padding')])
    const wasm = new Uint8Array(hello.length + 1 + uleb(padding).length + padding)
    wasm.set(header)
    for (let i = 1; i * CAS_BLOB_CHUNK_BYTES < wasm.length; i++) wasm[i * CAS_BLOB_CHUNK_BYTES] = i
    const lib = await writer.put(utf8('unrelated library'), [], 'public')
    for (const form of ['package', 'blob'] as const) {
      // Another program each time: one this process compiled needs no blob
      wasm[wasm.length - 1] = form.length
      const pkg = await putPackageDag(writer, {
        runtime: 'wasi-proc-v3',
        wasm: { entry: 'bin/main.wasm', abi: 'wasi-proc-v3' },
        files: { 'bin/main.wasm': wasm },
        fileRefs: { 'lib/data': casRef(lib) },
      })
      const program = form === 'package' ? pkg.ref : pkg.manifest.files['bin/main.wasm']!
      const cas = new ContentAddressedStore({ store, maxCacheEntries: 32 })
      cas.markPartial()
      const ensureLoaded = cas.ensureLoaded.bind(cas)
      let faults = 0
      cas.ensureLoaded = async (hash, partition, options) => {
        faults++
        return ensureLoaded(hash, partition, options)
      }
      const result = await executeWasiProcV3({
        cas, partition: 'public', inputs: {}, context: {},
        descriptor: {
          format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program,
          maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 1_000_000,
        },
      })
      expect(result.output).toMatchObject({ stdout: 'branch', exitCode: 0 })
      expect(cas.hasLoadedSync(lib, 'public')).toBe(false)
      expect(faults).toBe(1)
    }
  })

  it('runs a program it compiled for a private domain in a public one only where that domain holds it', async () => {
    clearPureWasiProcV3Memo()
    const wasm = buildHelloWasm('private')
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const own = await putPackageDag(cas, { runtime: 'wasi-proc-v3', wasm: { entry: 'bin/main.wasm', abi: 'wasi-proc-v3' }, files: { 'bin/main.wasm': wasm } }, 'private')
    const run = (partition: 'public' | 'private') => executeWasiProcV3({ cas, partition, inputs: {}, context: {},
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: own.ref, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 1_000_000 } })
    expect((await run('private')).output).toMatchObject({ stdout: 'private', exitCode: 0 })
    // A public package may name any hash
    const node = (await cas.get(parseCasRef(own.ref), 'private'))!
    await cas.put(node.bytes, node.links, 'public')
    await expect(run('public')).rejects.toBeInstanceOf(MissingDependencyError)
    await cas.put(wasm, [], 'public')
    expect((await run('public')).output).toMatchObject({ stdout: 'private', exitCode: 0 })
  })

  it('executes host imports and a /pkg child, the guest catching exceptions', async () => {
    clearPureWasiProcV3Memo()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const childWasm = buildHelloWasm('hello-from-child-pkg', true)
    const childRef = casRef(await cas.put(childWasm, [], 'public'))
    const pkgTreeRef = (await putTreeDag(cas, { 'info.txt': utf8('immutable-pkg-data') }, 'public')).ref

    const mainWasm = buildProcHostTestWasm({
      readPath: '/mnt/hello.txt',
      writePath: '/mnt/out.txt',
      writeContent: 'written-from-wasm-v3',
      queryTopic: 'meta',
      queryJson: JSON.stringify({ key: 'version' }),
      spawnJson: JSON.stringify({ package: 'child', args: ['child'] }),
      hashInput: 'chronolog-native-v3',
      exceptions: true,
    })
    expectValidEhWasm(mainWasm)
    expectValidEhWasm(childWasm)
    const mainRef = casRef(await cas.put(mainWasm, [], 'public'))
    const descRef = await putWasiProcV3Descriptor(cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      program: mainRef,
      packages: { child: childRef, data: pkgTreeRef },
      queriesLog: true,
      maxMemoryBytes: 4 * 1024 * 1024,
      maxFuel: 10_000_000,
    })
    const desc = await readWasiProcV3Descriptor(cas, descRef)

    const drive1 = await seedVfsTree(cas, { '/hello.txt': 'from-prolly-vfs', '/unrelated.txt': 'v1' })
    let metaValue = 42
    const queryTopic = async (topic: string, q: JsonValue) => ({ value: { topic, q, val: metaValue } as JsonValue })

    const res = await executeWasiProcV3({
      cas,
      descriptor: desc,
      inputs: { args: ['main'], timeMs: 1_700_000_000_000, intentId: '1'.repeat(64) },
      context: { drive: drive1 },
      partition: 'public',
      queryTopic,
    })

    const out = res.output as unknown as WasiProcV3Output
    expect(out.exitCode).toBe(0)
    const lines = out.stdout.trim().split('\n')
    expect(lines[0]).toBe('from-prolly-vfs')
    expect(lines[1]).toBe(sha1Hex(utf8('chronolog-native-v3')))
    expect(lines[2]).toBe('chronolog-native-v3')
    expect(JSON.parse(lines[3]!)).toEqual({ ok: true, value: { topic: 'meta', q: { key: 'version' }, val: 42 } })
    const spawned = JSON.parse(lines[4]!) as { ok: boolean; exitCode: number; stdoutBase64: string }
    expect(spawned.ok).toBe(true)
    expect(spawned.exitCode).toBe(0)
    expect(Buffer.from(spawned.stdoutBase64, 'base64').toString('utf8')).toBe('hello-from-child-pkg')

    // What the run writes, ready to be sent to the drive (`applies`)
    expect(out.commands).toEqual([
      { command: 'writeFile', arguments: { path: '/out.txt', base64: Buffer.from('written-from-wasm-v3').toString('base64'), mode: 0o644 } },
    ])
    expect(res.reads.pure).toBe(false)
    expect(Object.keys(res.reads.entries)).toContain('/hello.txt')
    expect(res.reads.log).toHaveLength(1)

    const childTrap = buildEhWasi([0x08, 0])
    expectValidEhWasm(childTrap)
    const child = casRef(await cas.put(childTrap, [], 'public'))
    const trapped = await executeWasiProcV3({
      cas, descriptor: { ...desc, packages: { ...desc.packages, child } },
      inputs: {}, context: { drive: drive1 }, partition: 'public', queryTopic,
    })
    expect(trapped.output).toEqual({ rejected: 'wasi:trapped' })

    // The alternate engine shares the host on every synchronous restart and
    // every child. A byte-for-byte audit also checks the full UsageVector.
    const registry = new JetRegistry({ auditSampleRate: 1 })
    const hashes = new Set<string>()
    let lastResult
    registry.register<WasiProcV3JetInput, undefined, unknown>({
      jetId: 'v3-engine', version: '1', profileId: WASI_PROC_V3_PROFILE,
      programHash: mainRef.slice('cas:sha256-'.length),
      async invoke({ runWithEngine }) {
        const value = await runWithEngine((bytes, imports, hash) => {
          hashes.add(hash)
          expect(bytesToHex(sha256Sync(bytes))).toBe(hash)
          const module = new WebAssembly.Module(bytes.slice())
          bytes.fill(0)
          return new WebAssembly.Instance(module, imports)
        })
        lastResult = value
        return { value, usage: (value.output as unknown as WasiProcV3Output).usage, maxCallDepth: 0 }
      },
    })
    const viaEngine = await executeWasiProcV3({
      cas, descriptor: desc, inputs: { args: ['main'], timeMs: 1_700_000_000_000, intentId: '1'.repeat(64) },
      context: { drive: drive1 }, partition: 'public', queryTopic, jetRegistry: registry,
    })
    expect(hashes.size).toBe(2)
    expect(viaEngine).toEqual(res)
    expect(lastResult).toEqual(res)
    expect(registry.diagnostics()).toMatchObject({ audits: 1, quarantined: [] })

    // Fine-grained readsHold: unrelated VFS file edit keeps claim VALID!
    const driveUnrelatedEdit = await seedVfsTree(cas, { '/hello.txt': 'from-prolly-vfs', '/unrelated.txt': 'v2-changed' })
    expect(await validateWasiProcV3Reads(cas, 'public', { drive: driveUnrelatedEdit }, res.reads as never, queryTopic)).toBe(true)

    // Editing the actually-read file INVALIDATES the claim!
    const driveReadEdit = await seedVfsTree(cas, { '/hello.txt': 'changed!', '/unrelated.txt': 'v2-changed' })
    expect(await validateWasiProcV3Reads(cas, 'public', { drive: driveReadEdit }, res.reads as never, queryTopic)).toBe(false)

    // Changing the queried log topic INVALIDATES the claim!
    metaValue = 99
    expect(await validateWasiProcV3Reads(cas, 'public', { drive: driveUnrelatedEdit }, res.reads as never, queryTopic)).toBe(false)
  })

  it('mounts an image\'s packages under the descriptor\'s own, reading the image node alone and no package the run does not use', async () => {
    clearPureWasiProcV3Memo()
    const source = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const child = casRef(await source.put(buildHelloWasm('hello-from-image'), [], 'public'))
    const data = (await putTreeDag(source, { 'info.txt': utf8('image-data') }, 'public')).ref
    const unused = (await putTreeDag(source, { 'big.bin': new Uint8Array(4096).fill(7) }, 'public')).ref
    const main = casRef(await source.put(buildProcHostTestWasm({
      readPath: '/mnt/hello.txt', writePath: '/mnt/out.txt', writeContent: 'w', queryTopic: 'meta',
      queryJson: JSON.stringify({ key: 'version' }), spawnJson: JSON.stringify({ package: 'child', args: ['child'] }), hashInput: 'x',
    }), [], 'public'))
    const image = await putWasiImage(source, { child, data, unused })
    expect(await readWasiImage(source, image)).toEqual({ child, data, unused })
    const limits = { maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 10_000_000 }
    const base = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: main, queriesLog: true, ...limits } as const
    // The descriptor names the image and links only its program: its closure stays small
    const viaImage = await putWasiProcV3Descriptor(source, { ...base, image })
    expect((await source.get(viaImage.slice('cas:sha256-'.length), 'public'))!.links).toEqual([main.slice('cas:sha256-'.length)])
    const inline = await putWasiProcV3Descriptor(source, { ...base, packages: { child, data, unused } })
    const drive = await seedVfsTree(source, { '/hello.txt': 'from-prolly-vfs' })
    const queryTopic = async (topic: string, q: JsonValue) => ({ value: { topic, q } as JsonValue })
    const run = async (cas: ContentAddressedStore, ref: string) => executeWasiProcV3({
      cas, descriptor: await readWasiProcV3Descriptor(source, ref), inputs: { args: ['main'], timeMs: 1_700_000_000_000, intentId: '1'.repeat(64) },
      context: { drive }, partition: 'public', queryTopic,
    })
    const expected = await run(source, inline)

    // A device holding the program, the drive, the image node and the package it spawns, never `unused`
    const lean = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const copy = async (ref: string, whole = true) => {
      for (const hash of whole ? await source.reachable([ref.slice('cas:sha256-'.length)]) : [ref.slice('cas:sha256-'.length)]) {
        await lean.putManyVerified([{ hash, bytes: (await source.getRaw(hash, 'public'))!, partition: 'public' }])
      }
    }
    await copy(main); await copy(child); await copy(data); await copy(drive.treeRoot); await copy(viaImage, false)
    // Without the image node: the run asks for that node and nothing else
    await expect(run(lean, viaImage)).rejects.toMatchObject({ code: 'MISSING_DEPENDENCY', hash: image.slice('cas:sha256-'.length) })
    await copy(image, false)
    clearPureWasiProcV3Memo()
    const lazy = await run(lean, viaImage)
    expect(lazy.output).toEqual(expected.output)
    expect(await lean.get(unused.slice('cas:sha256-'.length), 'public')).toBeNull()

    // The descriptor's own packages win on a name
    const other = casRef(await source.put(buildHelloWasm('hello-from-descriptor'), [], 'public'))
    clearPureWasiProcV3Memo()
    const own = await run(source, await putWasiProcV3Descriptor(source, { ...base, image, packages: { child: other } }))
    expect((own.output as unknown as WasiProcV3Output).stdout).toContain(Buffer.from('hello-from-descriptor').toString('base64'))

    // An image node is checked: its links must be exactly its packages
    const forged = casRef(await source.put(utf8(JSON.stringify({ format: 'chronolog-wasi-image/v1', packages: { child } })), [], 'public'))
    await expect(readWasiImage(source, forged)).rejects.toThrow('WASI_IMAGE_LINKS_INVALID')
    expect(() => validateWasiProcV3Descriptor({ ...base, image: 'not-a-ref' })).toThrow('WASI_PROC_V3_DESCRIPTOR_IMAGE_INVALID')
  })

  it('says all the content a program needs: what its descriptor links, and what it only names', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const blob = async (text: string) => casRef(await cas.put(utf8(text), [], 'public'))
    const [program, own, tool] = [await blob('program'), await blob('a package of its own'), await blob('a package of the image')]
    const image = await putWasiImage(cas, { tool })
    // Every field: a new one has to be added here, and what it holds is then asked for below
    const descriptor: Required<WasiProcV3Descriptor> = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, packages: { own, again: program }, image,
      queriesLog: true, processes: WASI_PROC_V3_PROCESSES_V1, maxMemoryBytes: 65_536, maxFuel: 1,
    }
    const needs = wasiProcV3Needs(descriptor)
    expect(needs).toEqual({ linked: [program, own].map(parseCasRef).sort(), named: [parseCasRef(image)] })
    const written = new Set(JSON.stringify(descriptor).match(/(?<=cas:sha256-)[0-9a-f]{64}/gu))
    expect(new Set([...needs.linked, ...needs.named])).toEqual(written)

    const ref = parseCasRef(await putWasiProcV3Descriptor(cas, descriptor))
    expect((await cas.get(ref, 'public'))?.links).toEqual(needs.linked)
    // Along the links alone the image and its packages are missing
    expect(await cas.reachable([ref])).not.toContain(parseCasRef(tool))
    expect(await cas.reachable([ref, ...needs.named])).toContain(parseCasRef(tool))
    // Without an image nothing is only named
    const { image: _image, ...bare } = descriptor
    expect(wasiProcV3Needs(bare)).toEqual({ linked: needs.linked, named: [] })
  })

  it('runs a step once: a drive changed only where the run did not read reuses its answer, a changed read runs it again', async () => {
    // docs/PARALLEL_FOLDS.md: a run is its derivation and its read set, so a write folded again on
    // another drive (a rebase, a stale parallel trial, a submit after its simulation) runs once
    clearPureWasiProcV3Memo()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const mainWasm = buildProcHostTestWasm({
      readPath: '/mnt/hello.txt', writePath: '/mnt/out.txt', writeContent: 'written-from-wasm-v3',
      queryTopic: 'meta', queryJson: JSON.stringify({ key: 'version' }),
      spawnJson: JSON.stringify({ package: 'child', args: ['child'] }), hashInput: 'chronolog-native-v3', exceptions: false,
    })
    const fn = await putWasiProcV3Descriptor(cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: casRef(await cas.put(mainWasm, [], 'public')),
      packages: { child: casRef(await cas.put(buildHelloWasm('hello-from-child-pkg'), [], 'public')) },
      queriesLog: true, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 10_000_000,
    })
    let runs = 0
    const table = new DerivationTable({ cas, sandbox: { invoke: () => Promise.reject(new Error('unexpected reducer')) }, allowed: new Set([fn]),
      policy: { mode: 'execute' }, partition: 'public', logId: 'a'.repeat(64), onRun: () => { runs++ } })
    const view = { topics: { meta: 42 }, imports: {} }
    const ask = async (files: Record<string, string>) => {
      const request = { fn, inputs: { args: ['main'], timeMs: 1_700_000_000_000, intentId: '7'.repeat(64) }, context: { drive: await seedVfsTree(cas, files) } }
      await table.resolve(request, view)
      return table.known(request)!
    }
    const first = await ask({ '/hello.txt': 'from-prolly-vfs', '/unrelated.txt': 'v1' })
    expect(runs).toBe(1)
    expect((first.output as unknown as WasiProcV3Output).stdout.split('\n')[0]).toBe('from-prolly-vfs')
    const unrelated = await ask({ '/hello.txt': 'from-prolly-vfs', '/unrelated.txt': 'v2-changed' })
    expect(runs).toBe(1)
    expect(unrelated.keys.execKey).not.toBe(first.keys.execKey)
    expect(unrelated.output).toEqual(first.output)
    expect(unrelated.readsRoot).toBe(first.readsRoot)
    expect(unrelated.outputRoot).toBe(first.outputRoot)
    // What it read changed: another run
    const changed = await ask({ '/hello.txt': 'changed!', '/unrelated.txt': 'v2-changed' })
    expect(runs).toBe(2)
    expect((changed.output as unknown as WasiProcV3Output).stdout.split('\n')[0]).toBe('changed!')
    expect(changed.readsRoot).not.toBe(first.readsRoot)
  })

  it('memoizes pure tool invocations globally across logs (Fix 2) and dispatches/quarantines jets', async () => {
    clearPureWasiProcV3Memo()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const wasm = buildHelloWasm('pure-result')
    const progRef = casRef(await cas.put(wasm, [], 'public'))
    const descRef = await putWasiProcV3Descriptor(cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      program: progRef,
      maxMemoryBytes: 2 * 1024 * 1024,
      maxFuel: 1_000_000,
    })
    const desc = await readWasiProcV3Descriptor(cas, descRef)
    const drvHash = 'a'.repeat(64)

    const first = await executeWasiProcV3({
      cas, descriptor: desc, inputs: { args: ['pure'], timeMs: 1, intentId: '2'.repeat(64) }, context: {}, partition: 'public', drvHash,
    })
    expect(first.reads.pure).toBe(true)
    expect((first.output as unknown as WasiProcV3Output).stdout).toBe('pure-result')
    expect(lookupPureWasiProcV3Memo(drvHash)).toBeDefined()

    // JetRegistry with auditSampleRate: 1 catches a buggy jet, quarantines it, and returns canonical oracle
    clearPureWasiProcV3Memo()
    const divergences: unknown[] = []
    const registry = new JetRegistry({ auditSampleRate: 1, onDivergence: d => divergences.push(d) })
    registry.register<WasiProcV3JetInput, undefined, unknown>({
      jetId: 'buggy-pure-jet',
      version: '1.0.0',
      programHash: progRef.replace(/^cas:sha256-/u, ''),
      profileId: WASI_PROC_V3_PROFILE,
      invoke() {
        return {
          value: { output: { exitCode: 0, stdout: 'WRONG-JET-OUTPUT', stderr: '', commands: [], writes: {}, usage: ZERO_USAGE }, reads: { entries: {}, dirs: {}, log: [], pure: true } },
          usage: ZERO_USAGE,
          maxCallDepth: 0,
        }
      },
    })
    const audited = await executeWasiProcV3({
      cas, descriptor: desc, inputs: { args: ['pure'], timeMs: 1, intentId: '2'.repeat(64) }, context: {}, partition: 'public', jetRegistry: registry,
    })
    expect((audited.output as unknown as WasiProcV3Output).stdout).toBe('pure-result')
    expect(divergences).toHaveLength(1)
    expect(registry.isQuarantined('buggy-pure-jet')).toBe(true)
  })

  it('a sampled audit compares short runs before they are answered, and leaves out those the caller would wait for', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const programRef = casRef(await cas.put(buildHelloWasm('right'), [], 'public'))
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: programRef, packages: {}, maxMemoryBytes: 2 * 65536, maxFuel: 100_000_000 } as const
    // Of the keys, the first is one this rate samples
    const auditSampleRate = 0.5
    const intentId = Array.from({ length: 64 }, (_, i) => i.toString(16).padStart(64, '0')).find(key => auditSampled(auditSampleRate, key))!
    const run = async (output: Record<string, JsonValue>, rate = auditSampleRate) => {
      const registry = new JetRegistry({ auditSampleRate: rate, onDivergence: () => {} })
      registry.register<WasiProcV3JetInput, undefined, unknown>({
        jetId: 'wrong', version: '1', profileId: WASI_PROC_V3_PROFILE, programHash: programRef.slice('cas:sha256-'.length),
        invoke: () => ({ value: { output, reads: { entries: {}, dirs: {}, log: [], pure: true } }, usage: ZERO_USAGE, maxCallDepth: 0 }),
      })
      const { output: answer } = await executeWasiProcV3({ cas, descriptor, inputs: { args: ['p'], timeMs: 1, intentId }, context: {}, partition: 'public', jetRegistry: registry })
      return { stdout: (answer as { stdout?: string }).stdout, audits: registry.diagnostics().audits, quarantined: registry.isQuarantined('wrong') }
    }
    const wrong = (wasmOps: number) => ({ exitCode: 0, stdout: 'wrong', stderr: '', commands: [], writes: {}, usage: { ...ZERO_USAGE, wasmOps } })
    const caught = { stdout: 'right', audits: 1, quarantined: true }
    expect(await run(wrong(50_000_000))).toEqual(caught)
    expect(await run(wrong(50_000_001))).toEqual({ stdout: 'wrong', audits: 0, quarantined: false })
    expect(await run({ rejected: 'wasi:fuel_exhausted' })).toEqual({ stdout: undefined, audits: 0, quarantined: false })
    expect(await run(wrong(50_000_001), 1)).toEqual(caught)
  })

  it('never records what an engine refuses as the result: the canonical run answers, and the engine is named', async () => {
    clearPureWasiProcV3Memo()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const refusing = (divergences: unknown[], programRef: string) => {
      const registry = new JetRegistry({ auditSampleRate: 0, onDivergence: d => divergences.push(d) })
      registry.register<WasiProcV3JetInput, undefined, unknown>({
        jetId: 'refusing', version: '1', profileId: WASI_PROC_V3_PROFILE, programHash: programRef.slice('cas:sha256-'.length),
        async invoke({ runWithEngine }) {
          const value = await runWithEngine(() => { throw new WasmModuleRejectedError('an engine of this device') })
          expect(value.output).toEqual({ rejected: 'wasi:module_rejected' })
          return { value, usage: ZERO_USAGE, maxCallDepth: 0 }
        },
      })
      return registry
    }
    const run = async (program: string, jetRegistry?: JetRegistry) => {
      clearPureWasiProcV3Memo()
      const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, packages: {}, maxMemoryBytes: 2 * 65536, maxFuel: 1_000_000 } as const
      return executeWasiProcV3({ cas, descriptor, inputs: { args: ['p'], timeMs: 1, intentId: '3'.repeat(64) }, context: {}, partition: 'public', ...(jetRegistry ? { jetRegistry } : {}) })
    }
    const valid = casRef(await cas.put(buildHelloWasm('ran'), [], 'public'))
    const divergences: unknown[] = []
    const registry = refusing(divergences, valid)
    const plain = await run(valid)
    expect((plain.output as unknown as WasiProcV3Output).stdout).toBe('ran')
    // The same output, reads and fuel as without the engine
    expect(await run(valid, registry)).toEqual(plain)
    expect(divergences).toHaveLength(1)
    expect(registry.isQuarantined('refusing')).toBe(true)

    // A program the canonical run refuses too is refused, and that is no fault of the engine
    const noStart = Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0, ...section(5, [1, 1, 1, 1]), ...section(7, [1, ...str('memory'), 2, 0]))
    const invalid = casRef(await cas.put(noStart, [], 'public')), agreed: unknown[] = []
    const agreeing = refusing(agreed, invalid)
    const refusedPlain = await run(invalid)
    expect(refusedPlain.output).toEqual({ rejected: 'wasi:module_rejected' })
    expect(await run(invalid, agreeing)).toEqual(refusedPlain)
    expect(agreed).toEqual([])
    expect(agreeing.isQuarantined('refusing')).toBe(false)
  })
})

function buildEhWasi(code: number[], { recursive = false, importName }: {
  recursive?: boolean; importName?: 'proc_exit' | 'random_get'
} = {}): Uint8Array<ArrayBuffer> {
  const hasImport = importName !== undefined
  const types = [0x60, 0, 0]
  if (importName === 'proc_exit') types.push(0x60, 1, 0x7f, 0)
  if (importName === 'random_get') types.push(0x60, 2, 0x7f, 0x7f, 1, 0x7f)
  const body = [0, ...code, 0x0b]
  return Uint8Array.of(
    0, 97, 115, 109, 1, 0, 0, 0,
    ...section(1, [hasImport ? 2 : 1, ...types]),
    ...(hasImport ? section(2, [1, ...str('wasi_snapshot_preview1'), ...str(importName), 0, 1]) : []),
    ...section(3, recursive ? [2, 0, 0] : [1, 0]),
    ...section(5, [1, 1, 1, 1]),
    ...section(13, [1, 0, 0]),
    ...section(7, [2, ...str('memory'), 2, 0, ...str('_start'), 0, Number(hasImport)]),
    ...section(10, [recursive ? 2 : 1, ...uleb(body.length), ...body,
      ...(recursive ? [4, 0, 0x10, Number(hasImport) + 1, 0x0b] : [])]),
  )
}

async function runEhWasi(source: Uint8Array<ArrayBuffer>, maxFuel: number) {
  expectValidEhWasm(source)
  return runWasi(source, maxFuel)
}

async function runWasi(source: Uint8Array, maxFuel: number) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const descriptor = validateWasiProcV3Descriptor({
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program: casRef(await cas.put(source, [], 'public')),
    maxMemoryBytes: 65_536, maxFuel,
  })
  return executeWasiProcV3({ cas, descriptor, inputs: {}, context: {}, partition: 'public' })
}

describe('wasi-proc-v3 exception isolation', () => {
  const catchAll = [0x1f, 0x40, 1, 2, 0]
  it.each([
    ['fuel_exhausted', buildEhWasi([...catchAll, 0x03, 0x40, 0x0c, 0, 0x0b, 0x0b]), 30],
    ['stack_exhausted', buildEhWasi([...catchAll, 0x10, 1, 0x0b], { recursive: true }), 10_000_000],
    ['fuel_exhausted', buildEhWasi([...catchAll, 0x41, 0, 0x41, 10, 0x10, 0, 0x1a, 0x0b], { importName: 'random_get' }), 6],
    ['trapped', buildEhWasi([0x08, 0]), 20],
  ] as const)('reports wasi:%s for an uncatchable failure (%#)', async (reason, source, fuel) => {
    expect(await runEhWasi(source, fuel)).toEqual({
      output: { rejected: `wasi:${reason}` }, reads: { entries: {}, dirs: {}, log: [], pure: true },
    })
  })

  it('calls a trap with exactly no fuel left fuel_exhausted, whether or not the program has exceptions', async () => {
    const plain = wat('(module (memory (export "memory") 1 1) (func (export "_start") (drop (i32.const 1)) (unreachable)))')
    for (const [program, cost] of [[plain, 3], [buildEhWasi([...catchAll, 0x00, 0x0b]), 2]] as const) {
      const rejected = async (fuel: number) => ((await runWasi(program, fuel)).output as { rejected?: string }).rejected
      expect([await rejected(cost - 1), await rejected(cost), await rejected(cost + 1)]).toEqual(['wasi:fuel_exhausted', 'wasi:fuel_exhausted', 'wasi:trapped'])
    }
  })

  it('keeps proc_exit outside guest exception handling', async () => {
    const source = buildEhWasi([...catchAll, 0x41, 7, 0x10, 0, 0x0b], { importName: 'proc_exit' })
    expect((await runEhWasi(source, 100)).output).toMatchObject({ exitCode: 7 })
  })
})

function buildUserLookupWasm(name: string, uid: number): Uint8Array<ArrayBuffer> {
  const bytes = utf8(name)
  const type = (n: number) => [0x60, n, ...Array<number>(n).fill(0x7f), 1, 0x7f]
  const body = [0,
    ...i32Const(64), ...i32Const(bytes.length), ...i32Const(uid), ...i32Const(0), ...i32Const(0), 0x10, 0, 0x1a,
    ...i32Const(0), ...i32Const(1024), 0x36, 2, 0, // struct iovec.buf
    ...i32Const(0), 0x10, 1, 0x36, 2, 4, // struct iovec.buf_len = last_out_len()
    ...i32Const(1024), 0x10, 1, 0x10, 2, 0x1a, // read_last_out(buf, len)
    ...i32Const(1), ...i32Const(0), ...i32Const(1), ...i32Const(8), 0x10, 3, 0x1a, 0x0b,
  ]
  return new Uint8Array([
    0, 97, 115, 109, 1, 0, 0, 0,
    ...section(1, [5, ...type(5), ...type(0), ...type(2), ...type(4), 0x60, 0, 0]),
    ...section(2, [4, ...str('chronolog_proc'), ...str('user_lookup'), 0, 0,
      ...str('chronolog_proc'), ...str('last_out_len'), 0, 1,
      ...str('chronolog_proc'), ...str('read_last_out'), 0, 2,
      ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0, 3]),
    ...section(3, [1, 4]), ...section(5, [1, 1, 1, 1]),
    ...section(7, [2, ...str('memory'), 2, 0, ...str('_start'), 0, 4]),
    ...section(10, [1, ...uleb(body.length), ...body]),
    ...section(11, [1, 0, ...i32Const(64), 0x0b, ...uleb(bytes.length), ...bytes]),
  ])
}

it('pins only the WASI user lookups that were actually observed, including misses and enumeration', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const alice = { user: 'alice', uid: 1000 }
  const zoe = { user: 'zoe', uid: 1001 }
  const original = { accounts: { a: alice } }
  const larger = { accounts: { z: zoe, differentPrincipal: alice } }
  const results = [
    { name: 'alice', uid: -1, key: 'user:name:alice', answer: alice, holdsAfterJoin: true },
    { name: '', uid: 1000, key: 'user:uid:1000', answer: alice, holdsAfterJoin: true },
    { name: 'zoe', uid: 1000, key: 'user:name:zoe', answer: null, holdsAfterJoin: false },
    { name: '', uid: -1, key: 'user:*', answer: [alice], holdsAfterJoin: false },
  ]
  for (const [i, { name, uid, key, answer, holdsAfterJoin }] of results.entries()) {
    const program = casRef(await cas.put(buildUserLookupWasm(name, uid), [], 'public'))
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program, maxMemoryBytes: 65_536, maxFuel: 100_000 } as const
    const drvHash = (i + 1).toString().repeat(64)
    const run = (context: JsonValue) => executeWasiProcV3({ cas, descriptor, inputs: {}, context, partition: 'public', drvHash })
    const first = await run(original)
    expect(JSON.parse((first.output as unknown as WasiProcV3Output).stdout)).toEqual({ ok: true, value: answer })
    expect(Object.keys(first.reads.users ?? {})).toEqual([key])
    expect(first.reads.pure).toBe(false)
    expect(lookupPureWasiProcV3Memo(drvHash)).toBeUndefined()
    const holds = (context: JsonValue) => validateWasiProcV3Reads(cas, 'public', context, first.reads as never)
    expect(await holds(larger)).toBe(holdsAfterJoin)
    const second = await run(larger)
    if (holdsAfterJoin) {
      expect(second).toEqual(first)
      expect(await holds({ accounts: { a: { user: 'renamed', uid: 1002 } } })).toBe(false)
    } else {
      expect(second.reads).not.toEqual(first.reads)
      if (key === 'user:*') expect(JSON.parse((second.output as unknown as WasiProcV3Output).stdout)).toEqual({ ok: true, value: [alice, zoe] })
    }
  }
})

function buildTopicWriteWasm(topic: string, request: string): Uint8Array<ArrayBuffer> {
  const t = utf8(topic), r = utf8(request)
  const body = [0, ...i32Const(0), ...i32Const(t.length), ...i32Const(t.length), ...i32Const(r.length), 0x10, 0, 0x10, 1, 0x0b]
  return new Uint8Array([
    0, 97, 115, 109, 1, 0, 0, 0,
    ...section(1, [3, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 1, 0x7f, 0, 0x60, 0, 0]),
    ...section(2, [2, ...str('chronolog_proc'), ...str('topic_write'), 0, 0, ...str('wasi_snapshot_preview1'), ...str('proc_exit'), 0, 1]),
    ...section(3, [1, 2]), ...section(5, [1, 1, 1, 1]),
    ...section(7, [2, ...str('memory'), 2, 0, ...str('_start'), 0, 2]),
    ...section(10, [1, ...uleb(body.length), ...body]),
    ...section(11, [1, 0, ...i32Const(0), 0x0b, ...uleb(t.length + r.length), ...t, ...r]),
  ])
}

it('admits only exact wasi_ext signatures, unused duplicates included', () => {
  const imports = (name: string, params: number[]) => Uint8Array.from([0, 97, 115, 109, 1, 0, 0, 0,
    ...section(1, [2, 0x60, 2, 0x7f, 0x7f, 1, 0x7f, 0x60, params.length, ...params, 1, 0x7f]),
    ...section(2, [2, ...str('wasi_ext'), ...str('pipe'), 0, 0, ...str('wasi_ext'), ...str(name), 0, 1])])
  expect(WebAssembly.validate(instrumentWasmModule(imports('pipe', [0x7f, 0x7f]), { allowProcImports: true }).bytes)).toBe(true)
  for (const invalid of [imports('unknown', [0x7f]), imports('pipe', [0x7f]), imports('pipe', [0x7f, 0x7e])]) {
    expect(() => instrumentWasmModule(invalid, { allowProcImports: true })).toThrow(/wasi_ext/)
  }
})

it('stages only declared WASI topic writes and refuses malformed request envelopes', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const run = async (request: string, allowed: string[], maxFuel = 100_000) => {
    const program = casRef(await cas.put(buildTopicWriteWasm('mail', request), [], 'public'))
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program, maxMemoryBytes: 65_536, maxFuel } as const
    return (await executeWasiProcV3({ cas, descriptor, inputs: { writes: allowed }, context: {}, partition: 'public' })).output
  }
  const cmd = { command: 'send', arguments: { body: 'hello' } }
  expect(await run(JSON.stringify(cmd), ['mail'])).toMatchObject({ exitCode: 0, writes: { mail: [cmd] } })
  expect(await run(JSON.stringify(cmd), ['mail/archive'])).toMatchObject({ exitCode: -3, writes: {} })
  expect(await run(JSON.stringify({ command: 'send' }), ['mail'])).toMatchObject({ exitCode: -2, writes: {} })
  expect(await run('not JSON', ['mail'])).toMatchObject({ exitCode: -2, writes: {} })
  expect(await run(JSON.stringify(cmd), ['mail'], 5)).toMatchObject({ rejected: 'wasi:fuel_exhausted' })
})

it('bounds pipe slots and refuses bad pointers and invalid dup2 without leaking descriptors', async () => {
  const check = (args: number[], fn: number, errno: number) => [
    ...args.flatMap(i32Const), 0x10, fn, ...i32Const(errno), 0x47, 0x04, 0x40, 0x00, 0x0b,
  ]
  const body = [0, ...check([65532, 0], 0, 21), ...check([0, 1], 0, 28), ...check([1, 1024, 0], 1, 8), ...check([4, 1, 0], 1, 8),
    ...Array.from({ length: 510 }, () => check([0, 0], 0, 0)).flat(), ...check([0, 0], 0, 33), 0x0b]
  const module = Uint8Array.from([
    0, 97, 115, 109, 1, 0, 0, 0,
    ...section(1, [3, 0x60, 2, 0x7f, 0x7f, 1, 0x7f, 0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0]),
    ...section(2, [2, ...str('wasi_ext'), ...str('pipe'), 0, 0, ...str('wasi_ext'), ...str('dup2'), 0, 1]),
    ...section(3, [1, 2]), ...section(5, [1, 1, 1, 1]),
    ...section(7, [2, ...str('memory'), 2, 0, ...str('_start'), 0, 2]),
    ...section(10, [1, ...uleb(body.length), ...body]),
  ])
  expect((await runEhWasi(module, 100_000)).output).toMatchObject({ exitCode: 0 })
  expect((await runEhWasi(module, 16)).output).toEqual({ rejected: 'wasi:fuel_exhausted' })
})

describe('wasi-proc-v3: a large module compiles asynchronously, never synchronously mid-run', () => {
  it('a large /pkg child stops the run to compile asynchronously, then runs; output, fuel and reads match the sync-only path', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const childWasm = buildHelloWasm('hello-from-a-large-child', false, 70_000)
    expect(childWasm.byteLength).toBeGreaterThan(WASM_SYNC_COMPILE_LIMIT)
    const mainWasm = buildProcHostTestWasm({
      readPath: '/mnt/hello.txt',
      writePath: '/mnt/out.txt',
      writeContent: 'written-from-wasm-v3',
      queryTopic: 'meta',
      queryJson: JSON.stringify({ key: 'version' }),
      spawnJson: JSON.stringify({ package: 'child', args: ['child'] }),
      hashInput: 'chronolog-native-v3',
      exceptions: false,
    })
    const descriptor = await readWasiProcV3Descriptor(cas, await putWasiProcV3Descriptor(cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      program: casRef(await cas.put(mainWasm, [], 'public')),
      packages: { child: casRef(await cas.put(childWasm, [], 'public')) },
      queriesLog: true,
      maxMemoryBytes: 4 * 1024 * 1024,
      maxFuel: 10_000_000,
    }))
    const drive = await seedVfsTree(cas, { '/hello.txt': 'from-prolly-vfs' })
    const run = async () => {
      clearPureWasiProcV3Memo()
      clearCompiledWasiProcV3Modules()
      resetWasmCompileCounters()
      resetPerfCounters()
      const res = await executeWasiProcV3({
        cas, descriptor, partition: 'public', context: { drive },
        inputs: { args: ['main'], timeMs: 1_700_000_000_000, intentId: '2'.repeat(64) },
        queryTopic: async (topic: string, q: JsonValue) => ({ value: { topic, q } as JsonValue }),
      })
      return { output: res.output, reads: res.reads, counters: { ...wasmCompileCounters }, restarts: perfCounters()['wasi-proc-v3.compile-restart'] ?? 0 }
    }
    const prepared = await run()
    // The root compiled before the run, the child by one restart
    expect(prepared.restarts).toBe(1)
    const out = prepared.output as unknown as WasiProcV3Output
    const spawned = JSON.parse(out.stdout.trim().split('\n')[4]!) as { ok: boolean; stdoutBase64: string }
    expect(Buffer.from(spawned.stdoutBase64, 'base64').toString('utf8')).toBe('hello-from-a-large-child')
    // The small main program and the large child, both compiled asynchronously
    expect(prepared.counters).toMatchObject({ sync: 0, syncLarge: 0 })
    expect(prepared.counters.async).toBe(2)
    setSyncWasmCompiles(true)
    let syncOnly: Awaited<ReturnType<typeof run>>
    try { syncOnly = await run() } finally { setSyncWasmCompiles(false) }
    expect(syncOnly.counters).toMatchObject({ async: 0, sync: 2, syncLarge: 1 })
    expect(syncOnly.restarts).toBe(0)
    // Tier-1: the same output (stdout, writes, usage) and reads either way
    expect(syncOnly.output).toEqual(prepared.output)
    expect(syncOnly.reads).toEqual(prepared.reads)
    expect(out.usage).toBeDefined()
  })
})

/** `_start`: `chronolog_proc.log_query(topic, query)` once, its answer to stdout. Reads nothing else. */
function buildLogQueryWasm(topic: string, query: JsonValue): Uint8Array<ArrayBuffer> {
  const t = utf8(topic), q = utf8(JSON.stringify(query))
  const body = [1, 1, 0x7f,
    ...i32Const(64), ...i32Const(t.length), ...i32Const(64 + t.length), ...i32Const(q.length), ...i32Const(1024), ...i32Const(4096),
    0x10, 0, 0x21, 0, // local 0 = answer length
    ...i32Const(0), ...i32Const(1024), 0x36, 2, 0, // iovec.buf
    ...i32Const(0), 0x20, 0, 0x36, 2, 4, // iovec.buf_len
    ...i32Const(1), ...i32Const(0), ...i32Const(1), ...i32Const(8), 0x10, 1, 0x1a, 0x0b,
  ]
  return new Uint8Array([
    0, 97, 115, 109, 1, 0, 0, 0,
    ...section(1, [3, 0x60, 6, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0]),
    ...section(2, [2, ...str('chronolog_proc'), ...str('log_query'), 0, 0, ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0, 1]),
    ...section(3, [1, 2]), ...section(5, [1, 1, 1, 1]),
    ...section(7, [2, ...str('memory'), 2, 0, ...str('_start'), 0, 2]),
    ...section(10, [1, ...uleb(body.length), ...body]),
    ...section(11, [1, 0, ...i32Const(64), 0x0b, ...uleb(t.length + q.length), ...t, ...q]),
  ])
}

describe('wasi-proc-v3: private-domain $content bridge and private memo scope', () => {
  const descriptorFor = async (cas: ContentAddressedStore, wasm: Uint8Array, queriesLog = true) => ({
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program: casRef(await cas.put(wasm, [], 'public')), ...(queriesLog ? { queriesLog: true } : {}), maxMemoryBytes: 65_536, maxFuel: 200_000,
  } as const)

  it('a program asks $content itself only in a public domain, where it is a topic like any other', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const query = { action: 'get', ref: { id: 'ab'.repeat(32) } }
    const descriptor = await descriptorFor(cas, buildLogQueryWasm('$content', query))
    const run = (partition: 'public' | 'private') => executeWasiProcV3({ cas, descriptor, inputs: {}, context: {}, partition, queryTopic: async () => ({ value: 'c2VjcmV0' }) })
    const [inPublic, inPrivate] = [await run('public'), await run('private')]
    expect((inPublic.output as unknown as WasiProcV3Output).stdout).toBe(JSON.stringify({ ok: true, value: 'c2VjcmV0' }))
    expect(inPublic.reads).toMatchObject({ pure: false, log: [{ topic: '$content', query }] })
    expect((inPrivate.output as unknown as WasiProcV3Output).stdout).toBe(JSON.stringify({ ok: false, error: 'content:unavailable' }))
  })

  it('keys a private pure memo by log: another log with the same group id runs again, the same log reuses it', async () => {
    clearPureWasiProcV3Memo()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const fn = await putWasiProcV3Descriptor(cas, await descriptorFor(cas, buildHelloWasm('private-pure'), false), 'public')
    const sandbox = { invoke: () => Promise.reject(new Error('unexpected reducer')) }
    const table = (logId: string) => new DerivationTable({ cas, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' },
      partition: 'private', memoScope: 'default', logId })
    const request = { fn, inputs: { args: ['pure'], timeMs: 1, intentId: '3'.repeat(64) }, context: {} }
    const runIn = async (logId: string) => {
      resetPerfCounters()
      const t = table(logId)
      await t.resolve(request)
      return { answer: t.known(request)!, hits: perfCounters()['wasi-proc-v3.memo-hit'] ?? 0 }
    }
    const a = await runIn('a'.repeat(64))
    expect((a.answer.output as unknown as WasiProcV3Output).stdout).toBe('private-pure')
    expect(a.hits).toBe(0)
    // Same log, same group: the RAM memo answers (warm reuse kept)
    const again = await runIn('a'.repeat(64))
    expect(again.hits).toBe(1)
    expect(again.answer.outputRoot).toBe(a.answer.outputRoot)
    // Another log whose private group is also `default`: no hit across logs
    const other = await runIn('b'.repeat(64))
    expect(other.hits).toBe(0)
    expect(other.answer.outputRoot).toBe(a.answer.outputRoot)
  })

  const privateTable = (cas: ContentAddressedStore, fn: string, privateContent: ConstructorParameters<typeof DerivationTable>[0]['privateContent'], extra: Partial<ConstructorParameters<typeof DerivationTable>[0]> = {}) =>
    new DerivationTable({ cas, sandbox: { invoke: () => Promise.reject(new Error('unexpected reducer')) }, allowed: new Set([fn]),
      policy: { mode: 'execute' }, partition: 'private', memoScope: 'default', logId: 'a'.repeat(64), ...(privateContent === undefined ? {} : { privateContent }), ...extra })

  it('of a private domain, asks for the sealed copies that counted signers claim, and for no others', async () => {
    clearPureWasiProcV3Memo()
    const source = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const descriptor = await descriptorFor(source, buildHelloWasm('claimed-private'), false)
    const fn = await putWasiProcV3Descriptor(source, descriptor, 'public')
    const request = { fn, inputs: { args: ['x'], timeMs: 1, intentId: '8'.repeat(64) }, context: {} }
    const writer = privateTable(source, fn, undefined)
    await writer.resolve(request)
    const ran = writer.known(request)!
    const claim = (signerHex: string, output: string, reads: string) => ({ runtime: WASI_PROC_V3_PROFILE, signerHex, outputRoot: ran.outputRoot, readsRoot: ran.readsRoot, factId: signerHex, sealed: [output, reads] as const })
    const [trusted, alsoTrusted, stranger] = ['a1'.repeat(32), 'b2'.repeat(32), 'c3'.repeat(32)]
    const claims = [claim(stranger, 'wrong', 'wrong'), claim(alsoTrusted, 'absent', 'absent'), claim(trusted, 'good-out', 'good-reads')]
    const hashOf = (ref: string) => ref.slice('cas:sha256-'.length), asked: (readonly [string, string])[] = []
    const cold = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await putWasiProcV3Descriptor(cold, descriptor, 'public')
    await cold.put(buildHelloWasm('claimed-private'), [], 'public')
    const taker = privateTable(cold, fn, undefined, {
      policy: { mode: 'trust', trustedSigners: new Set([trusted, alsoTrusted]), threshold: 1 }, claims: () => claims, logId: 'b'.repeat(64),
      fetchClaimNodes: async (_hashes, sealed = []) => {
        asked.push(...sealed)
        for (const [hash, at] of sealed) if (at.startsWith('good')) await cold.put((await source.get(hash, 'private'))!.bytes, [], 'private')
      },
    })
    await taker.resolve(request)
    const taken = taker.known(request)!
    expect(taken.basis).toBe('claimed')
    expect(taken.outputRoot).toBe(ran.outputRoot)
    expect(taken.output).toEqual(ran.output)
    expect(asked).toEqual([[hashOf(ran.readsRoot), 'absent'], [hashOf(ran.readsRoot), 'good-reads'], [hashOf(ran.outputRoot), 'absent'], [hashOf(ran.outputRoot), 'good-out']])
  })
})
