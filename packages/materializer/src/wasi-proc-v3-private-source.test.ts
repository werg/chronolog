// `/src` from sealed content (a private domain) and from blobs (a public one): content that is not
// here yet stops a run until it comes, content that is here and contradicts itself is an answer.
import { describe, expect, it } from 'vitest'
import { bytesToHex, decodeUtf8, sha256Sync, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, computeBlobDagHash, putBlobDag, readBlobDag } from '@chronolog/records'
import { DerivationTable } from './derivation-table.js'
import type { DeriveView } from './derive-bridge.js'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { device, wat } from './wasi-proc-v3-test-fixture.js'

type Ref = { readonly profile: string; readonly id?: string; readonly hash?: string; readonly bytes: number; readonly mediaType: string }
type Entry = [name: string, mode: string, sha: string, ref: JsonValue]
type Tree = { readonly [name: string]: string | Uint8Array | Tree }
interface Way { readonly resident?: boolean; readonly public?: boolean }

const HEAD = '1'.repeat(40)
const idOf = (ref: Ref): string => (ref.id ?? ref.hash)!
const isTree = (value: string | Uint8Array | Tree): value is Tree => typeof value !== 'string' && !(value instanceof Uint8Array)

/** The content of a repository: `held` is what there is of it anywhere. */
function repository(way: Way) {
  const held = new Map<string, Uint8Array>()
  const seal = (bytes: Uint8Array, mediaType: string): Ref => {
    const id = way.public === true ? computeBlobDagHash(bytes) : bytesToHex(sha256Sync(bytes))
    held.set(id, bytes)
    return { ...(way.public === true ? { profile: 'chronolog-blob-v2', visibility: 'public', hash: id } : { profile: 'authored-content-v1', id, epoch: 2 }), bytes: bytes.byteLength, mediaType }
  }
  const sha = (text: string) => bytesToHex(sha256Sync(utf8(text))).slice(0, 40)
  /** A `Uint8Array` stands for the directory whose content it is. */
  const tree = (files: Tree): Ref => seal(utf8(JSON.stringify({
    format: 'chronolog-source-tree/v1',
    entries: Object.entries(files).sort(([a], [b]) => (a < b ? -1 : 1)).map(([name, value]): Entry => typeof value === 'string' ? [name, '100644', sha(value), seal(utf8(value), 'application/octet-stream') as unknown as JsonValue]
      : [name, '40000', sha(name), (isTree(value) ? tree(value) : seal(value, 'application/vnd.chronolog.source-tree+json')) as unknown as JsonValue]),
  })), 'application/vnd.chronolog.source-tree+json')
  const entries = (ref: Ref): Entry[] => (JSON.parse(decodeUtf8(held.get(idOf(ref))!)) as { entries: Entry[] }).entries
  const paths = (ref: Ref, prefix = ''): string[] => entries(ref)
    .flatMap(([name, mode, , child]) => mode === '40000' ? paths(child as unknown as Ref, `${prefix}${name}/`) : [prefix + name])
  return { held, seal, tree, entries, paths }
}

/** Writes the file `path`: ends with the errno of its first call that fails. */
const writes = (path: string) => wat(`(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1 64) (data (i32.const 64) "${path}")
  (func $must (param i32) (if (local.get 0) (then (call $exit (local.get 0)))))
  (func (export "_start")
    (call $must (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const ${path.length}) (i32.const 1) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8)))
    (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 3))
    (call $must (call $write (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12)))
    (call $must (call $close (i32.load (i32.const 8))))))`)

async function page(program: Uint8Array, given: Tree | ((log: ReturnType<typeof repository>) => Tree), way: Way = {}, maxFuel = 50_000_000) {
  const d = await device(), log = repository(way), files = typeof given === 'function' ? given(log) : given, root = log.tree(files), partition = way.public === true ? 'public' : 'private'
  const limits = { maxMemoryBytes: 4 << 20, stackMemoryBytes: 64 * 1024 }
  const fn = await putWasiProcV3Descriptor(d.cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxFuel, maxMemoryBytes: limits.maxMemoryBytes, queriesLog: true,
    program: way.resident === true ? await putWasmContinuationProgram(d.cas, await compileWasmContinuation(program, { ...limits, allowWasi: true }), 'public')
      : casRef((await putBlobDag(d.cas, program, 'public')).hash),
  })
  const count = (tree: Tree): number => Object.values(tree).reduce<number>((n, v) => n + (isTree(v) ? count(v) : typeof v === 'string' ? 1 : 0), 0)
  const answers = (query: JsonValue): JsonValue => (query as { kind?: string }).kind === 'summary' ? { defaultBranch: 'main', head: HEAD }
    : { commits: [{ sha: HEAD, treeRef: root as unknown as JsonValue, files: count(files), bytes: 0 }] }
  const view = { topics: { source: {} }, imports: {}, topicBindings: { source: { module: 'source' } } } as unknown as DeriveView
  /** A run on this device, which gets content with `get`. */
  const run = async (get: (id: string) => Uint8Array | null | Promise<Uint8Array | null> = id => log.held.get(id) ?? null, { seal }: { readonly seal?: (epoch: number | undefined) => void } = {}) => {
    if (way.public === true) for (const [id, bytes] of log.held) if (await get(id) !== null) await putBlobDag(d.cas, bytes, 'public')
    const table = new DerivationTable({
      cas: d.cas, allowed: new Set([fn]), policy: { mode: 'execute' }, partition, memoScope: 'default', logId: 'a'.repeat(64), epochForFact: () => 3,
      sandbox: { invoke: ({ payload }: { payload: JsonValue }) => Promise.resolve({ ok: true, value: answers(payload) }) } as never,
      ...(way.public === true ? {} : { privateContent: {
        get: async (ref: JsonValue) => get(idOf(ref as unknown as Ref)), seal: async (bytes: Uint8Array, mediaType: string, epoch: number | undefined) => { seal?.(epoch); return log.seal(bytes, mediaType) },
      } }),
    })
    const request = { fn, inputs: way.resident === true ? { quantum: { entry: '_start', topicWrites: ['source'] } } : { intentId: '4'.repeat(64), writes: ['source'] }, context: {} }
    await table.resolve(request, view)
    const output = table.known(request)!.output as { rejected?: string; exitCode?: number; writes?: { source?: { arguments: { commits: [{ treeRef: Ref; files: number }] } }[] } }
    const commit = output.writes?.source?.[0]?.arguments.commits[0]
    if (commit === undefined) return { outcome: output.rejected ?? output.exitCode }
    if (way.public === true) {
      const load = async (ref: Ref): Promise<void> => {
        const bytes = await readBlobDag(d.cas, idOf(ref), 'public')
        if (bytes === null) return
        log.held.set(idOf(ref), bytes)
        for (const [, mode, , child] of log.entries(ref)) if (mode === '40000') await load(child as unknown as Ref)
      }
      await load(commit.treeRef)
    }
    return { outcome: output.rejected ?? output.exitCode, files: commit.files, paths: log.paths(commit.treeRef) }
  }
  const id = (path: string): string => {
    let ref = root
    for (const name of path.split('/')) ref = log.entries(ref).find(([entry]) => entry === name)![3] as unknown as Ref
    return idOf(ref)
  }
  return { ...log, root, run, id }
}

const FILES: Tree = { 'a.txt': 'a', lib: { 'x.txt': 'x', 'y.txt': 'y' }, 'z.txt': 'z' }
const WAYS: [string, Way][] = [['one-shot, private', {}], ['resident, private', { resident: true }], ['one-shot, public', { public: true }], ['resident, public', { resident: true, public: true }]]
const interrupted = (error: unknown): unknown => (error as { code?: unknown }).code
const NOT_JSON = utf8('no tree'), DEEP = utf8(`{"format":"chronolog-source-tree/v1","entries":${'['.repeat(100_000)}${']'.repeat(100_000)}}`)

describe.each(WAYS)('/src of a %s run', (_what, way) => {
  it('waits for a directory that is not here, and then commits all files', async () => {
    const p = await page(writes('/src/lib/new'), FILES, way), lib = p.id('lib')
    await expect(p.run(id => id === lib ? null : p.held.get(id) ?? null).catch(error => { throw new Error(String(interrupted(error))) }))
      .rejects.toThrow(way.public === true ? 'MISSING_DEPENDENCY' : 'FOLD_INTERRUPTED')
    expect(await p.run()).toEqual({ outcome: 0, files: 5, paths: ['a.txt', 'lib/new', 'lib/x.txt', 'lib/y.txt', 'z.txt'] })
  })

  it('needs no directory it does not change, and keeps its files', async () => {
    const p = await page(writes('/src/new'), FILES, way), lib = p.id('lib')
    expect(await p.run(id => id === lib ? null : p.held.get(id) ?? null)).toEqual({ outcome: 0, files: 5, paths: ['a.txt', 'lib/x.txt', 'lib/y.txt', 'new', 'z.txt'] })
  })

  it.each([['is no tree', NOT_JSON], ['is too deep', DEEP]])('fails to write into a directory whose content is here and %s, and writes nothing', async (_why, lib) => {
    expect(await (await page(writes('/src/lib/new'), { ...FILES, lib }, way)).run()).toEqual({ outcome: 29 })
  })
})

describe('sealed content', () => {
  it.each([
    ['a connection that fails', new TypeError('fetch failed'), 'host-fault'],
    ['a manifest that has not come', new Error('CONTENT_MANIFEST_MISSING'), 'missing-content'],
    ['a chunk that has not come', new Error('CONTENT_CHUNK_MISSING'), 'missing-content'],
    ['an epoch key this device lacks', new Error('CONTENT_KEY_MISSING'), 'key-missing'],
  ])('%s interrupts the fold', async (_what, error, reason) => {
    const p = await page(writes('/src/lib/new'), FILES), lib = p.id('lib')
    await expect(p.run(id => { if (id === lib) throw error; return p.held.get(id) ?? null })).rejects.toMatchObject({ code: 'FOLD_INTERRUPTED', reason })
  })

  it('names the key it waits for', async () => {
    const p = await page(writes('/src/lib/new'), { ...FILES, lib: { f: 'f' } })
    await expect(p.run(() => { throw Object.assign(new Error('CONTENT_KEY_MISSING'), { code: 'CONTENT_KEY_MISSING' }) })).rejects.toMatchObject({ reason: 'key-missing', key: { group: 'default', epoch: 2 } })
  })

  it('of another group is an answer, and never read', async () => {
    const p = await page(writes('/src/lib/new'), log => ({ lib: utf8(JSON.stringify({ format: 'chronolog-source-tree/v1', entries: [['new', '40000', '0'.repeat(40), { ...log.tree({}), group: 'other' }]] })) }))
    const asked: string[] = []
    expect(await p.run(id => { asked.push(id); return p.held.get(id) ?? null })).toEqual({ outcome: 31 })
    const other = await page(writes('/src/lib/new/f'), log => ({ lib: utf8(JSON.stringify({ format: 'chronolog-source-tree/v1', entries: [['new', '40000', '0'.repeat(40), { ...log.tree({}), group: 'other' }]] })) }))
    expect(await other.run()).toEqual({ outcome: 29 })
    expect(asked).toHaveLength(2)
  })

  it('is sealed under the epoch of the fact; a device that cannot seal has no outcome', async () => {
    const p = await page(writes('/src/new'), FILES), epochs: (number | undefined)[] = []
    expect(await p.run(undefined, { seal: epoch => { epochs.push(epoch) } })).toMatchObject({ outcome: 0 })
    expect(new Set(epochs)).toEqual(new Set([3]))
    await expect(p.run(undefined, { seal: () => { throw new Error('CONTENT_KEY_MISSING') } })).rejects.toMatchObject({ reason: 'key-missing', key: { group: 'default', epoch: 3 } })
    await expect(p.run(undefined, { seal: () => { throw new TypeError('fetch failed') } })).rejects.toMatchObject({ reason: 'host-fault' })
  })

  it('that contradicts itself is an answer: EIO', async () => {
    const p = await page(writes('/src/lib/new'), FILES), lib = p.id('lib')
    expect(await p.run(id => { if (id === lib) throw Object.assign(new Error('CONTENT_BROKEN'), { code: 'CONTENT_BROKEN' }); return p.held.get(id) ?? null })).toEqual({ outcome: 29 })
  })

  /** Uses `fuel`, then opens `/src/<path>` with each of `count` numbers for its digits `0000`. */
  const opens = (path: string, count = 1, fuel = 0) => wat(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (memory (export "memory") 1 64) (data (i32.const 64) "/src/${path}")
    (func (export "_start") (local $i i32) (local $e i32)
      (local.set $i (i32.const ${Math.floor(fuel / 8)}))
      (if (local.get $i) (then (loop $burn (br_if $burn (local.tee $i (i32.sub (local.get $i) (i32.const 1)))))))
      (loop $l
        ${[0, 1, 2, 3].map(d => count === 1 ? '' : `(i32.store8 (i32.const ${64 + 5 + path.indexOf('0000') + 3 - d}) (i32.add (i32.const 48) (i32.rem_u (i32.div_u (local.get $i) (i32.const ${10 ** d})) (i32.const 10))))`).join(' ')}
        (if (local.tee $e (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const ${path.length + 5}) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 8))) (then (call $exit (local.get $e))))
        (drop (call $close (i32.load (i32.const 8))))
        (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${count}))))))`)

  it.each([{}, { resident: true }])('of 2,000 files comes eight at a time (%o)', async way => {
    const files = Object.fromEntries(Array.from({ length: 2000 }, (_, i) => [`f${String(i).padStart(4, '0')}`, `file ${i}`]))
    const p = await page(opens('lib/f0000', 2000, 1_000_000), { lib: files }, way)
    let rounds = 0, now = 0
    const got = await p.run(async id => {
      // Asked for at the same time: one round trip
      if (now++ === 0) { rounds++; setTimeout(() => { now = 0 }, 0) }
      await new Promise(resolve => setTimeout(resolve, 1))
      return p.held.get(id) ?? null
    })
    expect(got).toEqual({ outcome: 0 })
    expect(rounds).toBeLessThan(300)
  }, 60_000)

  const chain = (levels: number) => (log: ReturnType<typeof repository>): Tree => {
    let tree: Tree = { f: 'f' }
    for (let i = 1; i < levels; i++) tree = { d: log.held.get(idOf(log.tree(tree)))! }
    return tree
  }
  const down = (levels: number) => 'd/'.repeat(levels - 1) + 'f'

  it.each([{}, { resident: true }])('named by content, in turn named by content, counts as the work it repeats (%o)', async way => {
    expect(await (await page(opens(down(1000)), chain(1000), way)).run()).toEqual({ outcome: 0 })
    expect(await (await page(opens(down(3000)), chain(3000), way)).run()).toEqual({ outcome: 'wasi:too_many_queries' })
  }, 60_000)

  it('as deep is refused sooner in a run that has used much', async () => {
    const [levels, maxFuel] = [300, 4_000_000_000]
    expect(await (await page(opens(down(levels)), chain(levels), {}, maxFuel)).run()).toEqual({ outcome: 0 })
    expect(await (await page(opens(down(levels), 1, 2_000_000_000), chain(levels), {}, maxFuel)).run()).toEqual({ outcome: 'wasi:too_many_queries' })
  }, 60_000)
})
