// Content that is held and contradicts itself: a chunk that is not as long as its file says, a page
// tree with a node that is none, a drive entry that gives its file another size. Whoever writes to a
// page can make one. To a run it is no program, and a file that cannot be read (EIO), the same on
// every device; the run goes on. A part that is not held is waited for.
import { expect, it } from 'vitest'
import { encodeCanonicalCbor, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { CAS_BLOB_CHUNK_BYTES, casRef, parseCasRef } from '@chronolog/records'
import { MissingDependencyError } from './sandbox-errors.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { device, wat } from './wasi-proc-v3-test-fixture.js'

const CHUNK = CAS_BLOB_CHUNK_BYTES, EIO = 29, NOEXEC = 45
const HEAD = `(import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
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
/** A chunked blob as its author wrote it: `bytes` in all, each chunk with the length it is said to have. */
async function blob({ cas }: Device, bytes: number, chunks: readonly (readonly [Uint8Array, number])[]): Promise<string> {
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

it.each<[string, number, Uint8Array, number]>([
  ['a chunk shorter than said', CHUNK + 10, utf8('01234'), 10],
  ['a chunk longer than said', CHUNK + 10, utf8('0123456789012345'), 10],
  ['a total its chunks do not make', CHUNK + 99, ten, 10],
  ['a total no device can allocate', 2 ** 52, ten, 10],
])('%s: no program, and a file that cannot be read', async (_, bytes, last, said) => {
  const d = await device()
  const bad = await blob(d, bytes, [[full, CHUNK], [last, said]]), good = await blob(d, CHUNK + 10, [[full, CHUNK], [ten, 10]])
  const tree = async (ref: string) => casRef(await d.cas.put(encodeCanonicalCbor(new Map<string, string | Map<string, string>>([['entries', new Map([['f', ref]])], ['format', 'chronolog-tree/v1']])), [parseCasRef(ref)], 'public'))
  expect(await run(d, bad)).toBe('wasi:module_rejected')
  expect(await run(d, await put(d, start('/pkg/p')), { p: bad })).toBe(NOEXEC)
  for (const [ref, readable, startable] of [[bad, EIO, EIO], [good, 0, NOEXEC]] as const) {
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
  const pages = async (page: Uint8Array) => casRef(await d.cas.put(utf8(JSON.stringify({ byteLength: 10, depth: 0, pageSize: 4096, treeRoot: await d.cas.put(page, [], 'public'), v: 1 })), [], 'public'))
  const errno = async (pageRoot: string) => run(d, program, {}, await d.drive({ '/f': { pageRoot, size: 10 } }))
  expect(await errno(await pages(utf8('no page')))).toBe(EIO)
  expect(await errno(await pages(new Uint8Array(4096)))).toBe(0)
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
