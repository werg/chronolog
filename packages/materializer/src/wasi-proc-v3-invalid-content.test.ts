// Content that is held and contradicts itself: a chunk that is not as long as its file says, a page
// tree with a node that is none, a drive entry that gives its file another size. Whoever writes to a
// page can make one. To a run it is no program, and a file that cannot be read (EIO), the same on
// every device; the run goes on. A part that is not held is waited for.
import { expect, it } from 'vitest'
import { encodeCanonicalCbor, hexToBytes, utf8, type CborValue } from '@chronolog/canonical'
import { createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import { decodeProllyNode, encodeProllyLeafNode, encodeProllyRootHeader } from '@chronolog/prolly'
import { getProllyRootInfoSync } from '@chronolog/prolly/sync'
import type { JsonValue } from '@chronolog/protocol'
import { CAS_BLOB_CHUNK_BYTES, casRef, type ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { MissingDependencyError } from './sandbox-errors.js'
import { seedStandardModules } from './std-modules.js'
import { executeWasiProcV3, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { device, wat } from './wasi-proc-v3-test-fixture.js'

const CHUNK = CAS_BLOB_CHUNK_BYTES, EIO = 29, ENOENT = 44, NOEXEC = 45
const HEAD = `(import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_filestat_set_size" (func $size (param i32 i64) (result i32)))
  (import "wasi_snapshot_preview1" "path_rename" (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 64 64) (data (i32.const 0) "\\00\\01\\00\\00\\00\\00\\20\\00") (data (i32.const 200) "x\\00")`
/** Opens `path` and reads up to 2 MiB of it at once: exits with the errno of the call that failed. */
const read = (path: string): Uint8Array => wat(`(module ${HEAD} (data (i32.const 64) "${path}") (func (export "_start") (local $e i32)
  (if (local.tee $e (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const ${path.length}) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 8))) (then (call $exit (local.get $e))))
  (call $exit (call $read (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12)))))`)
/** Starts `path`: exits with the errno. */
const start = (path: string): Uint8Array => wat(`(module ${HEAD} (data (i32.const 64) "${path}") (func (export "_start")
  (call $exit (call $spawn (i32.const 64) (i32.const ${path.length}) (i32.const 200) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 1024)))))`)

type Device = Awaited<ReturnType<typeof device>>
type Store = { readonly cas: ContentAddressedStore }
/** A chunked blob as its author wrote it: `bytes` in all, each chunk with the length it is said to have. */
async function blob({ cas }: Store, bytes: number, chunks: readonly (readonly [Uint8Array, number])[]): Promise<string> {
  const children: [string, bigint][] = []
  for (const [chunk, said] of chunks) children.push([await cas.put(chunk, [], 'public'), BigInt(said)])
  const node = encodeCanonicalCbor(new Map<string, string | bigint | [string, bigint][]>([['bytes', BigInt(bytes)], ['children', children], ['format', 'chronolog-blob/v1']]))
  return casRef(await cas.put(node, [...new Set(children.map(([hash]) => hash))].sort(), 'public'))
}
async function run({ cas }: Device, program: string, packages: Readonly<Record<string, string>> = {}, context: JsonValue = {}) {
  const { output } = await executeWasiProcV3({ cas, partition: 'public', context, inputs: {}, descriptor: {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 4 << 20, maxFuel: 1_000_000_000, program, packages } })
  const { rejected, exitCode } = output as { rejected?: string; exitCode?: number }
  return rejected ?? exitCode
}
const put = async ({ cas }: Device, bytes: Uint8Array) => casRef(await cas.put(bytes, [], 'public'))
const full = new Uint8Array(CHUNK).fill(0x61), ten = utf8('0123456789')

it.each<[string, number, Uint8Array, number, number]>([
  // Only what is looked at counts: its first bytes are there, and none of a program's
  ['a chunk shorter than said', CHUNK + 10, utf8('01234'), 10, NOEXEC],
  ['a total its chunks do not make', CHUNK + 99, ten, 10, EIO],
  ['a total no device can allocate', 2 ** 52, ten, 10, EIO],
])('%s: no program, and a file that cannot be read', async (_, bytes, last, said, starts) => {
  const d = await device()
  const bad = await blob(d, bytes, [[full, CHUNK], [last, said]]), good = await blob(d, CHUNK + 10, [[full, CHUNK], [ten, 10]])
  const tree = async (ref: string) => casRef(await d.cas.put(encodeCanonicalCbor(new Map<string, string | Map<string, string>>([['entries', new Map([['f', ref]])], ['format', 'chronolog-tree/v1']])), [parseCasRef(ref)], 'public'))
  expect(await run(d, bad)).toBe('wasi:module_rejected')
  expect(await run(d, await put(d, start('/pkg/p')), { p: bad })).toBe(NOEXEC)
  for (const [ref, readable, startable] of [[bad, EIO, starts], [good, 0, NOEXEC]] as const) {
    const drive = await d.drive({ '/f': { ref, size: CHUNK + 10 } }), packages = { t: await tree(ref) }
    expect(await run(d, await put(d, read('/mnt/f')), {}, drive)).toBe(readable)
    expect(await run(d, await put(d, start('/mnt/f')), {}, drive)).toBe(startable)
    expect(await run(d, await put(d, read('/pkg/t/f')), packages)).toBe(readable)
  }
})

it('a drive entry that names no blob, or gives it another size, cannot be read', async () => {
  const d = await device(), ref = await put(d, ten), program = await put(d, read('/mnt/f'))
  for (const [entry, errno] of [[{ ref, size: 7 }, EIO], [{ ref: 'elsewhere', size: 10 }, EIO], [{ ref, size: 10 }, 0]] as const) {
    expect(await run(d, program, {}, await d.drive({ '/f': entry }))).toBe(errno)
  }
})

it('a page tree with a node that is none cannot be read', async () => {
  const d = await device(), program = await put(d, read('/mnt/f'))
  const pages = async (page: Uint8Array, links?: string[]) => {
    const treeRoot = await d.cas.put(page, [], 'public')
    return casRef(await d.cas.put(utf8(JSON.stringify({ byteLength: 10, depth: 0, pageSize: 4096, treeRoot, v: 1 })), links ?? [treeRoot], 'public'))
  }
  const errno = async (pageRoot: string) => run(d, program, {}, await d.drive({ '/f': { pageRoot, size: 10 } }))
  expect(await errno(await pages(utf8('no page')))).toBe(EIO)
  expect(await errno(await pages(new Uint8Array(4096), []))).toBe(EIO)
  expect(await errno(await pages(new Uint8Array(4096)))).toBe(0)
})

it('content that names what its links leave out is none, and is not waited for', async () => {
  const d = await device(), away = 'a'.repeat(64), program = await put(d, read('/mnt/f'))
  const node = async (fields: Record<string, CborValue>, links: string[]) => casRef(await d.cas.put(encodeCanonicalCbor(new Map(Object.entries(fields))), links, 'public'))
  const chunk = await d.cas.put(full, [], 'public')
  const chunks = await node({ bytes: BigInt(CHUNK + 10), children: [[chunk, BigInt(CHUNK)], [away, 10n]], format: 'chronolog-blob/v1' }, [chunk])
  const tree = await node({ entries: new Map([['f', casRef(away)]]), format: 'chronolog-tree/v1' }, [])
  const manifest = { builtins: [], dependencies: new Map(), exports: new Map([['.', 'p.wasm']]), files: new Map([['p.wasm', casRef(away)]]), format: 'chronolog-pkg/v1', runtime: 'wasi-proc-v3' }
  for (const ref of [chunks, await node(manifest, [])]) {
    expect(await run(d, ref)).toBe('wasi:module_rejected')
    expect(await run(d, await put(d, start('/pkg/p')), { p: ref })).toBe(NOEXEC)
  }
  expect(await both(d, read('/mnt/f'), await d.drive({ '/f': { ref: chunks, size: CHUNK + 10 } }))).toEqual([EIO, EIO])
  expect(await run(d, await put(d, read('/pkg/t/f')), { t: tree })).toBe(ENOENT)
  // The same with its links is content that is not here yet
  await expect(run(d, await node(manifest, [away]))).rejects.toBeInstanceOf(MissingDependencyError)
  expect(await run(d, program, {}, await d.drive({ '/f': ten }))).toBe(0)
})

/** The context of a drive with one file, `part` of its tree stored with other `links`. */
async function brokenDrive(d: Device, part: 'root' | 'leaf' | 'entry', links: (own: readonly string[]) => readonly string[]): Promise<JsonValue> {
  const { cas } = d, context = await d.drive({ '/f': ten }) as { drive: { format: string; treeRoot: string } }
  const header = getProllyRootInfoSync(cas, parseCasRef(context.drive.treeRoot), { partition: 'public' })
  let node = (await cas.get(header.nodeCasHash, 'public'))!
  if (part === 'entry') {
    const leaf = decodeProllyNode(node.bytes)
    if (leaf.kind !== 'leaf') throw new Error('one leaf expected')
    node = { ...node, ...encodeProllyLeafNode(await Promise.all(leaf.entries.map(async entry => {
      const value = (await cas.get(entry.valueHash, 'public'))!
      return { ...entry, valueHash: await cas.put(value.bytes, links(value.links), 'public') }
    }))) }
  }
  const nodeCasHash = await cas.put(node.bytes, part === 'leaf' ? links(node.links) : node.links, 'public')
  const root = encodeProllyRootHeader({ ...header, nodeCasHash })
  return { drive: { ...context.drive, treeRoot: casRef(await cas.put(root.bytes, part === 'root' ? links(root.links) : root.links, 'public')) } }
}

it.each(['root', 'leaf', 'entry'] as const)('a drive whose %s names what its links leave out cannot be read, and that holds for that drive alone', async part => {
  const d = await device(), bytes = read('/mnt/f')
  const [broken, whole] = [await brokenDrive(d, part, () => []), await brokenDrive(d, part, own => own)]
  expect(await both(d, bytes, broken)).toEqual([EIO, EIO])
  expect(await both(d, bytes, whole)).toEqual([0, 0])
  const fn = await d.describeProgram(bytes), found = await d.table(fn)(broken), claims = [await d.claim(found.known.output, found.known.reads)]
  expect(found).toMatchObject({ outcome: EIO, ran: true })
  expect(await d.table(fn, claims)(broken)).toMatchObject({ outcome: EIO, ran: false })
  expect(await d.table(fn, claims)(whole)).toMatchObject({ outcome: 0, ran: true })
})

it('a chunk that is not here is waited for, also where a later one contradicts the file', async () => {
  const d = await device()
  const bad = await blob(d, CHUNK + 10, [[full, CHUNK], [utf8('01234'), 10]])
  const root = (await d.cas.get(parseCasRef(bad), 'public'))!, missing = root.links
  const cold = await device()
  await cold.cas.put(root.bytes, root.links, 'public')
  const context = await cold.drive({ '/f': { ref: bad, size: CHUNK + 10 } })
  const asFile = await put(cold, read('/mnt/f'))
  for (const hash of missing) {
    await expect(run(cold, bad)).rejects.toBeInstanceOf(MissingDependencyError)
    await expect(run(cold, asFile, {}, context)).rejects.toBeInstanceOf(MissingDependencyError)
    const node = (await d.cas.get(hash, 'public'))!
    await cold.cas.put(node.bytes, node.links, 'public')
  }
  expect(await run(cold, bad)).toBe('wasi:module_rejected')
  expect(await run(cold, asFile, {}, context)).toBe(EIO)
})

it('an unreadable file is recorded for the drive that has it: cold, warm and trusted alike', async () => {
  const d = await device(), fn = await d.describeProgram(read('/mnt/f')), ref = await put(d, ten)
  const [bad, good] = [await d.drive({ '/f': { ref, size: 7 } }), await d.drive({ '/f': { ref, size: 10 } })]
  const warm = d.table(fn), found = await warm(bad)
  expect(found).toMatchObject({ outcome: EIO, ran: true })
  expect(await warm(good)).toMatchObject({ outcome: 0, ran: true })
  const claims = [await d.claim(found.known.output, found.known.reads)]
  expect(await d.table(fn, claims)(bad)).toMatchObject({ outcome: EIO, ran: false })
  expect(await d.table(fn, claims)(good)).toMatchObject({ outcome: 0, ran: true })
})

it('a read that fails costs what the same read costs of a file that is whole', async () => {
  const d = await device(), program = await put(d, read('/mnt/f'))
  const usage = async (last: Uint8Array) => {
    const ref = await blob(d, CHUNK + 10, [[full, CHUNK], [last, 10]])
    const { output } = await executeWasiProcV3({ cas: d.cas, partition: 'public', inputs: {}, context: await d.drive({ '/f': { ref, size: CHUNK + 10 } }), descriptor: {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 4 << 20, maxFuel: 1_000_000_000, program } })
    return output as { exitCode?: number; usage?: JsonValue }
  }
  const [failed, whole] = [await usage(utf8('01234')), await usage(ten)]
  expect([failed.exitCode, whole.exitCode]).toEqual([EIO, 0])
  expect(failed.usage).toEqual(whole.usage)
})

const CHANGES = {
  'written to at its end': '(call $write (local.get $fd) (i32.const 24) (i32.const 1) (i32.const 12))',
  'made longer': '(call $size (local.get $fd) (i64.const 41943040))',
  'made shorter': '(call $size (local.get $fd) (i64.const 6))',
  'read': '(call $read (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 12))',
} as const
/** Opens `/mnt/f` for appending, makes the change, and exits with its errno. */
const change = (call: string): Uint8Array => wat(`(module ${HEAD} (data (i32.const 24) "\\00\\01\\00\\00\\05\\00\\00\\00") (data (i32.const 64) "/mnt/f")
  (func (export "_start") (local $fd i32)
    (if (local.tee $fd (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 6) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 1) (i32.const 8))) (then (call $exit (local.get $fd))))
    (local.set $fd (i32.load (i32.const 8)))
    (call $exit ${call})))`)
const RENAME = wat(`(module ${HEAD} (data (i32.const 64) "/mnt/f") (data (i32.const 80) "/mnt/g")
  (func (export "_start") (call $exit (call $rename (i32.const 3) (i32.const 64) (i32.const 6) (i32.const 3) (i32.const 80) (i32.const 6)))))`)
const LIMITS = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 4 << 20, maxFuel: 1_000_000_000 } as const
const resident = async (cas: ContentAddressedStore, bytes: Uint8Array) =>
  putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, { maxMemoryBytes: 4 << 20, stackMemoryBytes: 65536, allowWasi: true }), 'public')
/** What the program exits with in a one-shot run and in a resident process's step. */
async function both(d: Device, bytes: Uint8Array, context: JsonValue) {
  const codes: unknown[] = []
  for (const [program, inputs] of [[await put(d, bytes), {}], [await resident(d.cas, bytes), { quantum: { entry: '_start' } }]] as const) {
    const { output } = await executeWasiProcV3({ cas: d.cas, partition: 'public', context, inputs, descriptor: { ...LIMITS, program } })
    const { rejected, exitCode } = output as { rejected?: string; exitCode?: number }
    codes.push(rejected ?? exitCode)
  }
  return codes
}

const PAGE = 65536, SIZE = 320 * PAGE
/** A page tree of 20 MiB, all zeros but its first and last page, with `wrong` in place of one part. */
async function pageTree(cas: ContentAddressedStore, wrong: Partial<Record<'root' | 'last' | 'page', Uint8Array>> & { unlinked?: true } = {}): Promise<string> {
  const put = (bytes: Uint8Array, links: string[] = []) => cas.put(bytes, [...new Set(links)].sort(), 'public')
  const interior = async (children: Record<number, string>) => {
    const bytes = new Uint8Array(2048)
    for (const [slot, hash] of Object.entries(children)) bytes.set(hexToBytes(hash), Number(slot) * 32)
    return put(bytes, Object.values(children))
  }
  const page = await put(new Uint8Array(PAGE).fill(7)), first = await interior({ 0: page })
  const last = wrong.last ? await put(wrong.last) : await interior({ 63: wrong.page ? await put(wrong.page) : page })
  let treeRoot = wrong.root ? await put(wrong.root) : await interior({ 0: first, 4: last })
  if (wrong.unlinked) {
    const bytes = (await cas.get(treeRoot, 'public'))!.bytes.slice()
    bytes.fill(9, 64, 96)
    treeRoot = await put(bytes, [first, last])
  }
  return casRef(await put(utf8(JSON.stringify({ byteLength: SIZE, depth: 2, pageSize: PAGE, treeRoot, v: 1 })), [treeRoot]))
}

it('a file whose content contradicts itself cannot be changed either, and is renamed unread', async () => {
  const d = await device()
  const files: Record<string, readonly [entry: Record<string, JsonValue>, errno: number, except?: string]> = {
    'a whole blob': [{ ref: await blob(d, CHUNK + 10, [[full, CHUNK], [ten, 10]]), size: CHUNK + 10 }, 0],
    'a blob with a short chunk': [{ ref: await blob(d, CHUNK + 10, [[full, CHUNK], [utf8('01234'), 10]]), size: CHUNK + 10 }, EIO, 'made shorter'],
    'another size than said': [{ ref: await put(d, ten), size: 7 }, EIO],
    'a whole page tree': [{ pageRoot: await pageTree(d.cas), size: SIZE }, 0],
    'a page tree whose root is none': [{ pageRoot: await pageTree(d.cas, { root: utf8('no node') }), size: SIZE }, EIO],
    'a page tree that leaves out a child it names': [{ pageRoot: await pageTree(d.cas, { unlinked: true }), size: SIZE }, EIO],
  }
  // The end of the file is not read where it is cut off, nor by a read of the start
  for (const [name, wrong] of Object.entries({ last: { last: utf8('no node') }, page: { page: utf8('no page') } })) {
    const entry = { pageRoot: await pageTree(d.cas, wrong), size: SIZE }
    for (const [what, errno] of [['written to at its end', EIO], ['made longer', EIO], ['made shorter', 0], ['read', 0]] as const) {
      expect([name, what, ...await both(d, change(CHANGES[what]), await d.drive({ '/f': entry }))]).toEqual([name, what, errno, errno])
    }
  }
  for (const [name, [entry, errno, except]] of Object.entries(files)) {
    const drive = await d.drive({ '/f': entry })
    for (const [what, call] of Object.entries(CHANGES)) {
      const expected = what === except ? 0 : errno
      expect([name, what, ...await both(d, change(call), drive)]).toEqual([name, what, expected, expected])
    }
    expect([name, ...await both(d, RENAME, drive)]).toEqual([name, 0, 0])
  }
}, 120_000)

it('a process that meets such a file ends with its errno, and its page goes on', async () => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), identity = createLogIdentity()
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: 2_500, intervalMs: 0 }), creator: identity, creatorAccountId: 'disk' })
  const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, derive: { policy: { mode: 'execute' }, attest: false } })
  try {
    await app.sync()
    const std = await seedStandardModules(app.cas)
    const descriptor = await putWasiProcV3Descriptor(app.cas, { ...LIMITS, program: await resident(app.cas, change(CHANGES['written to at its end'])) })
    await app.session.bindTopic({ topic: 'vfs', module: std['chronolog/vfs']!, imports: std, config: { takesFrom: ['procs'] } })
    await app.session.bindTopic({ topic: 'procs', module: std['chronolog/proc-tree']!, imports: std, config: { derive: { descriptors: [descriptor] } } })
    await app.sync()
    const send = async (topic: string, command: string, args: JsonValue) => {
      const op = await app.submit({ attest: true, updates: [{ topic, input: { command, arguments: args } }] })
      await app.sync()
      expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
    }
    const contents = [
      { casRef: await blob(app, CHUNK + 10, [[full, CHUNK], [utf8('01234'), 10]]) },
      { pageRoot: await pageTree(app.cas, { unlinked: true }) }, { pageRoot: await pageTree(app.cas, { last: utf8('no node') }) },
    ]
    for (const [pid, content] of contents.entries()) {
      await send('vfs', 'writeFile', { path: '/f', mode: 0o644, ...content })
      await send('procs', 'spawn', { pid: `p${pid}`, capabilities: { vfsAllow: ['/mnt'] }, spec: { format: 'chronolog-proc-spec/v1', program: { descriptor, entry: '_start' } }, halt: { mode: 'runToCompletion', maxFuel: 50_000_000 } })
      expect(await app.query('procs', { query: 'get', arguments: { pid: `p${pid}` } })).toMatchObject({ exitCode: EIO })
    }
  } finally { await app.close() }
}, 60_000)
