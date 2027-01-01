import { describe, expect, it } from 'vitest'
import { base64ToBytes, bytesToBase64, equalBytes, utf8 } from '@chronolog/canonical'
import { computeTotalFuel, DEFAULT_COST_SCHEDULE } from '@chronolog/kernel'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { buildProllyTree, getProllyValueHash } from '@chronolog/prolly'
import { casRef, ContentAddressedStore, contentListNodes, MemoryBytesStore, parseCasRef, putBlobDag } from '@chronolog/records'
import { HostFaultError, MissingDependencyError, QuickJsSandbox } from './quickjs-sandbox.js'
import { contentResourceHashes } from '@chronolog/records'
import { seedStandardModules } from './std-modules.js'
import { mayAll } from './who-may.fixture.js'
import { deriveReadEntry } from './wasi-proc-v3.js'
import { describeWasiProcV3Writes } from './wasi-proc-v3-writes.js'
import { DRIVE_PATH_LIST_FORMAT, driveFileList, getCommittedVfsEntry, loadWasiFault, prefetchVfsDrive } from './wasi-proc-v3-vfs.js'

const LOG = 'a'.repeat(64)

type Files = readonly (readonly [string, string, number])[]
/** The content list a `writeTree` names, which links the files of `linked`. */
async function putFileList(cas: ContentAddressedStore, files: Files, linked = files, text = driveFileList(files)): Promise<string> {
  const { root, nodes } = contentListNodes(casRef((await putBlobDag(cas, text, 'public')).hash), linked)
  for (const node of nodes) await cas.put(node.bytes, node.links, 'public')
  return casRef(root)
}

/** A `chronolog/vfs` topic driven straight through the sandbox, one invocation per command. */
async function vfsHarness(options: { readonly maxFuel?: number; readonly cas?: ContentAddressedStore; readonly state?: JsonValue; readonly policy?: JsonValue; readonly topics?: Record<string, JsonValue>; readonly binds?: boolean; readonly words?: readonly string[] } = {}) {
  const cas = options.cas ?? new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas, ['chronolog/vfs'])
  const moduleRoots = Object.values(imports).map(ref => ref.slice('cas:sha256-'.length))
  const sandbox = new QuickJsSandbox()
  let state: JsonValue = options.state ?? null
  let seq = 0, nodesRead = 0
  const reads = new Set<string>()
  const base = {
    imports,
    builtins: DEFAULT_RUNTIME_MANIFEST.builtins,
    moduleSpecifier: 'chronolog/vfs',
    exportName: 'default',
    logId: LOG,
    topics: options.topics ?? {},
    config: options.policy === undefined ? {} : { policy: options.policy },
    topic: 'drive',
    // Somebody else has the word, so that the log knows it
    whoMay: mayAll({ ['d'.repeat(64)]: ['drive.keeper'], ['c'.repeat(64)]: ['write', ...(options.binds === true ? ['bind'] : []), ...options.words ?? []] }),
    cas,
    casPartition: 'public' as const,
    maxMemoryBytes: 256 * 1024 * 1024,
    maxFuel: options.maxFuel ?? 200_000,
    reportUsage: true,
    onCasRead: (hash: string) => { reads.add(hash) },
  }
  const run = async (command: string, args: Record<string, unknown>, account?: string, as?: number, clockMs?: number) => {
    seq = as ?? seq + 1
    const opId = seq.toString(16).padStart(64, '0')
    const batch = cas.beginBatch()
    const res = await sandbox.invoke({
      ...base,
      method: 'reduce',
      state,
      payload: { command, arguments: args } as JsonValue,
      tx: { logId: LOG, opId, author: 'c'.repeat(64), authorTimestampMs: 1_700_000_000_000 + seq, ...(clockMs === undefined ? {} : { clockMs }), operationId: opId, ...(account === undefined ? {} : { account }) },
      readOnly: false,
    })
    await cas.flushBatch(batch)
    if (!res.ok) return { ok: false as const, code: res.code, usage: res.usage }
    const out = res.value as { ok: boolean; code?: string; state?: JsonValue }
    if (out.ok === true) state = out.state ?? null
    return { ok: out.ok, code: out.code, usage: res.usage }
  }
  /** `ownRead`: only this device goes by the answer, as with a session's query. */
  const query = async <T>(name: string, args: Record<string, unknown> = {}, ownRead = false): Promise<T> => {
    const res = await sandbox.invoke({ ...base, method: 'query', state, payload: { query: name, arguments: args } as JsonValue, readOnly: true, ...(ownRead ? { ownRead } : {}) })
    nodesRead = res.usage?.pageReads ?? 0
    if (!res.ok) throw new Error(`${res.code}:${'detail' in res ? String(res.detail) : ''}`)
    return res.value as T
  }
  const readFile = async (path: string): Promise<Uint8Array | null> => {
    const out = await query<{ base64?: string } | null>('readRange', { path })
    return out === null || out.base64 === undefined ? null : base64ToBytes(out.base64)
  }
  return { cas, sandbox, moduleRoots, run, query, readFile, reads, state: () => state, /** By the last query. */ nodesRead: () => nodesRead }
}

describe('chronolog/vfs over chronolog:prolly + chronolog:pages', () => {
  it('prefetches only index and direct directory metadata and reuses warm index reads', async () => {
    const source = await vfsHarness()
    expect((await source.run('writeFile', { path: '/dir/file', text: 'data' })).ok).toBe(true)
    const root = (source.state() as { treeRoot: string }).treeRoot.slice('cas:sha256-'.length)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const requests: string[][] = []
    const fetch = async (hashes: readonly string[], options?: { readonly links?: false }) => {
      expect(options?.links).toBe(false)
      requests.push([...hashes])
      for (const hash of hashes) {
        const node = await source.cas.get(hash, 'public')
        expect(await cas.put(node!.bytes, node!.links, 'public')).toBe(hash)
      }
    }
    await prefetchVfsDrive(cas, root, ['/'], fetch)
    expect(requests[0]).toEqual([root])
    const count = requests.length
    await prefetchVfsDrive(cas, root, ['/dir'], fetch)
    expect(requests).toHaveLength(count + 1)
    expect(requests[count]).toHaveLength(1)
    await prefetchVfsDrive(cas, root, ['/dir'], fetch)
    expect(requests).toHaveLength(count + 1)
    const invalid = await cas.put(utf8('invalid index'), [], 'public')
    await expect(prefetchVfsDrive(cas, invalid, ['/'], fetch)).rejects.toThrow()
  })

  it('keeps the directory tree and every file body reachable from the state roots through GC', async () => {
    const h = await vfsHarness()
    expect((await h.run('writeFile', { path: '/a/one.txt', text: 'first version' })).ok).toBe(true)
    expect((await h.run('writeFile', { path: '/a/one.txt', text: 'second version' })).ok).toBe(true)
    expect((await h.run('writeFile', { path: '/a/b/two.bin', base64: bytesToBase64(new Uint8Array([0, 1, 2, 255])) })).ok).toBe(true)
    expect((await h.run('writeRange', { path: '/a/b/two.bin', offset: 9000, bytes: [7, 8, 9] })).ok).toBe(true)
    expect((await h.run('mkdir', { path: '/empty' })).ok).toBe(true)

    const state = h.state() as { treeRoot: string }
    expect(state.treeRoot).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
    const roots = [...contentResourceHashes([state]), ...h.moduleRoots]
    const gc = await h.cas.collectGarbage(roots)
    expect(gc.deleted).toBeGreaterThan(0)

    expect(new TextDecoder().decode((await h.readFile('/a/one.txt'))!)).toBe('second version')
    const two = (await h.readFile('/a/b/two.bin'))!
    expect(two.byteLength).toBe(9003)
    expect([...two.subarray(0, 4)]).toEqual([0, 1, 2, 255])
    expect([...two.subarray(9000)]).toEqual([7, 8, 9])
    const listing = await h.query<{ path: string }[]>('readdir', { path: '/' })
    expect(listing.map(e => e.path)).toEqual(['/a', '/empty'])
  })

  it('refuses to orphan directory contents with symlink or move', async () => {
    const h = await vfsHarness()
    await h.run('writeFile', { path: '/dir/child.txt', text: 'x' })
    await h.run('writeFile', { path: '/src/file.txt', text: 'y' })
    await h.run('mkdir', { path: '/hollow' })
    expect(await h.run('symlink', { path: '/dir', target: '/elsewhere' })).toMatchObject({ ok: false, code: 'vfs:path_is_dir' })
    expect(await h.run('move', { from: '/src', to: '/dir', overwrite: true })).toMatchObject({ ok: false, code: 'vfs:destination_not_empty' })
    // An empty destination directory is replaced
    expect((await h.run('move', { from: '/src', to: '/hollow', overwrite: true })).ok).toBe(true)
    expect(await h.query<{ path: string }[]>('readdir', { path: '/hollow' })).toMatchObject([{ path: '/hollow/file.txt' }])
    expect(await h.query('stat', { path: '/dir/child.txt' })).toMatchObject({ kind: 'file' })
  })

  it('copies a file by reference to its pages: the copy reads the same bytes and writes none of them again', async () => {
    const h = await vfsHarness()
    const body = new Uint8Array(70_000).map((_, i) => (i * 31) % 251)
    const first = await h.run('writeFile', { path: '/proj/data.bin', base64: bytesToBase64(body), pageSize: 65536, mode: 0o755 })
    expect(first.ok).toBe(true)
    expect(first.usage!.casBytes).toBeGreaterThan(70_000)
    const old = await h.query<{ pageRoot: string; size: number; version: number }>('stat', { path: '/proj/data.bin' })
    expect((await h.run('writeFile', { path: '/proj/data.bin', text: 'changed' })).ok).toBe(true)
    // The restore names the old pages, and so does a second copy: each writes only its directory entries
    for (const args of [{ path: '/proj/data.bin', pageRoot: old.pageRoot }, { path: '/backup/data.bin', pageRoot: old.pageRoot, mode: 0o755 }]) {
      const copy = await h.run('writeFile', args)
      expect(copy.ok).toBe(true)
      expect(copy.usage!.casBytes).toBeLessThan(4096)
    }
    for (const path of ['/proj/data.bin', '/backup/data.bin']) {
      expect(await h.query('stat', { path })).toMatchObject({ pageRoot: old.pageRoot, size: 70_000, pageSize: 65536 })
      expect(equalBytes((await h.readFile(path))!, body)).toBe(true)
    }
    expect(await h.query('stat', { path: '/proj/data.bin' })).toMatchObject({ version: old.version + 2 })
    // Only a whole-file write can take another file's pages, and only alone; a root names its own page size
    expect(await h.run('writeFile', { path: '/c', pageRoot: old.pageRoot, text: 'a' })).toMatchObject({ ok: false, code: 'vfs:invalid_ref' })
    expect(await h.run('append', { path: '/proj/data.bin', pageRoot: old.pageRoot })).toMatchObject({ ok: false, code: 'vfs:invalid_ref' })
    expect(await h.run('writeFile', { path: '/c', pageRoot: old.pageRoot, replace: false })).toMatchObject({ ok: false, code: 'vfs:invalid_ref' })
    expect(await h.run('writeFile', { path: '/c', pageRoot: 'sha256-x' })).toMatchObject({ ok: false, code: 'vfs:invalid_ref' })
    expect(await h.run('writeFile', { path: '/c', pageRoot: old.pageRoot, pageSize: 4096 })).toMatchObject({ ok: false, code: 'vfs:page_size_mismatch' })
    expect(await h.query('stat', { path: '/c' })).toBeNull()
    // A binding's byte limit holds for a copy as for any write
    const limited = await vfsHarness({ policy: { maxFileBytes: 69_999 }, cas: h.cas })
    expect(await limited.run('writeFile', { path: '/c', pageRoot: old.pageRoot })).toMatchObject({ ok: false, code: 'vfs:file_too_large' })
    expect(await limited.query('stat', { path: '/c' })).toBeNull()
  })

  it('reports only roots that did not come from the state as CAS inputs', async () => {
    const h = await vfsHarness()
    await h.run('writeFile', { path: '/f.txt', text: 'state-derived' })
    await h.run('writeFile', { path: '/f.txt', text: 'still state-derived' })
    await h.query('readRange', { path: '/f.txt' })
    expect(h.reads.size).toBe(0)
  })

  it('charges prolly and page walks per CAS node, so an unbounded scan runs out of fuel', async () => {
    const h = await vfsHarness()
    const files: Record<string, string> = {}
    for (let i = 0; i < 300; i++) files[`/many/f${String(i).padStart(4, '0')}.txt`] = `file ${i}`
    for (const [path, text] of Object.entries(files)) await h.run('writeFile', { path, text })
    // Same tree, tiny budget: the 300-entry readdir is charged per leaf and value it visits
    const small = await vfsHarness({ cas: h.cas, state: h.state(), maxFuel: 40 })
    await expect(small.query('readdir', { path: '/many' })).rejects.toThrow('vm:fuel_exhausted')
    const full = await h.query<unknown[]>('readdir', { path: '/many' })
    expect(full).toHaveLength(300)
  })
})

it('gives a file the time its author\'s clock said, and one that replaces another at least that one\'s', async () => {
  const h = await vfsHarness(), time = async (path: string) => (await h.query<{ updatedAtMs: number }>('stat', { path })).updatedAtMs
  await h.run('writeFile', { path: '/a', text: 'a' }, undefined, undefined, 5_000)
  expect(await time('/a')).toBe(5_000)
  // By somebody whose clock is behind: `make` takes an older file for one that hasn't changed
  await h.run('writeFile', { path: '/a', text: 'b' }, undefined, undefined, 3_000)
  expect(await time('/a')).toBe(5_000)
  await h.run('writeFile', { path: '/b', text: 'c' }, undefined, undefined, 4_000)
  await h.run('move', { from: '/b', to: '/a', overwrite: true }, undefined, undefined, 4_500)
  expect(await time('/a')).toBe(5_000)
  await h.run('writeFile', { path: '/a', text: 'd' }, undefined, undefined, 6_000)
  expect(await time('/a')).toBe(6_000)
})

it('keeps a modification time a program set until the file is written again, and refuses one it cannot record', async () => {
  const h = await vfsHarness()
  await h.run('writeFile', { path: '/a', text: 'a' })
  expect(await h.run('utimes', { times: { '/a': '5000000007' } })).toMatchObject({ ok: true })
  expect(await h.query('stat', { path: '/a' })).toMatchObject({ mtimeNs: '5000000007', size: 1 })
  expect(await h.run('utimes', { times: { '/a': '1', '/none': '1' } })).toMatchObject({ code: 'vfs:not_found' })
  expect(await h.query('stat', { path: '/a' })).toMatchObject({ mtimeNs: '5000000007' })
  expect(await h.run('utimes', { times: { '/a': '-1' } })).toMatchObject({ code: 'vfs:invalid_time' })
  await h.run('writeFile', { path: '/a', text: 'b' })
  expect(await h.query('stat', { path: '/a' })).not.toHaveProperty('mtimeNs')
})

const vfsPolicy = {
  accountsTopic: 'accounts', homePrefix: '/home', adminPaths: ['/system', '/public/protected'],
  lockedPaths: [{ prefix: '/demo', topic: 'wm', flag: 'demoLock' }], maxFileBytes: 4,
}
const vfsTopics = { accounts: { accounts: { 'acct-alice': { user: 'alice', uid: 1000 } } }, wm: { demoLock: true } }

it('enforces VFS ACLs on signed principals, normalized paths, conflict siblings and subtrees', async () => {
  const h = await vfsHarness({ policy: vfsPolicy, topics: vfsTopics })
  const run = (command: string, args: Record<string, unknown>) => h.run(command, args, 'acct-alice')
  expect(await run('mkdir', { path: '/home' })).toMatchObject({ ok: true })
  expect(await run('writeFile', { path: '//home/alice/note/', text: 'a' })).toMatchObject({ ok: true })
  expect(await run('writeFile', { path: '/home/alice/../bob/note', text: 'b' })).toMatchObject({ code: 'vfs:invalid_path' })
  expect(await run('writeFile', { path: '/home/alice-x/note', text: 'b' })).toMatchObject({ code: 'vfs:home_denied' })
  expect(await h.run('writeFile', { path: '/home/alice/note', account: 'acct-alice', text: 'b' })).toMatchObject({ code: 'vfs:home_denied' })
  expect(await run('move', { from: '/home/alice/note', to: '/system/note' })).toMatchObject({ code: 'vfs:admin_only' })
  expect(await run('chmod', { path: '/demo/note', mode: 0o777 })).toMatchObject({ code: 'vfs:path_locked' })
  expect(await run('mkdir', { path: '/public' })).toMatchObject({ ok: true })
  expect(await run('delete', { path: '/public' })).toMatchObject({ code: 'vfs:admin_only' })
  expect(await run('move', { from: '/public', to: '/unprotected' })).toMatchObject({ code: 'vfs:admin_only' })
  expect(await run('writeFile', { path: '/systematic', text: 'a' })).toMatchObject({ ok: true })
  expect(await run('move', { from: '/home/alice/note', to: '/home/bob/note' })).toMatchObject({ code: 'vfs:home_denied' })
  expect(await run('writeFile', { path: '/home/alice', text: 'a', expectedVersion: 0 })).toMatchObject({ code: 'vfs:path_is_dir' })
})

it('enforces VFS byte limits for UTF-8, decoded base64, growth, and CAS references', async () => {
  const h = await vfsHarness({ policy: vfsPolicy })
  expect(await h.run('writeFile', { path: '/utf8', text: '😀' })).toMatchObject({ ok: true })
  expect(await h.run('writeFile', { path: '/utf8', text: '😀a' })).toMatchObject({ code: 'vfs:file_too_large' })
  expect(await h.run('writeFile', { path: '/base64', base64: 'AQIDBA==' })).toMatchObject({ ok: true })
  expect(await h.run('writeFile', { path: '/base64', base64: 'AQIDBAU=' })).toMatchObject({ code: 'vfs:file_too_large' })
  expect(await h.run('append', { path: '/base64', bytes: [5] })).toMatchObject({ code: 'vfs:file_too_large' })
  expect(await h.run('writeRange', { path: '/utf8', bytes: [1], offset: 4 })).toMatchObject({ code: 'vfs:file_too_large' })
  expect(await h.run('truncate', { path: '/utf8', size: 5 })).toMatchObject({ code: 'vfs:file_too_large' })
  const casRef = await putBlobDag(h.cas, utf8('elephant'), 'public').then(x => `cas:sha256-${x.hash}`)
  expect(await h.run('writeFile', { path: '/external', casRef, size: 1 })).toMatchObject({ code: 'vfs:file_too_large' })
  expect(await h.run('writeFile', { path: '/external', ref: casRef, text: 'a' })).toMatchObject({ code: 'vfs:invalid_ref' })
  const bigRoot = await putBlobDag(h.cas, new Uint8Array(70_000), 'public').then(x => `cas:sha256-${x.hash}`)
  expect(await h.run('writeFile', { path: '/external', ref: bigRoot })).toMatchObject({ code: 'vfs:file_too_large' })
  expect(await h.query('stat', { path: '/external' })).toBeNull()
})

it('enforces VFS ACLs on applyFrom atomically using the writing principal', async () => {
  const drive = (command: string, args: JsonValue) => ({ commands: [
    { command: 'writeFile', arguments: { path: '/home/alice/allowed', text: 'yes' } },
    { command, arguments: args },
  ] })
  for (const [command, args, code] of [
    ['writeFile', { path: '/home/alice/../allowed', text: 'x' }, 'vfs:invalid_path'],
    ['writeFile', { path: '/demo/locked', text: 'x' }, 'vfs:path_locked'],
    ['writeFile', { path: '/system/denied', text: 'x' }, 'vfs:admin_only'],
    ['writeFile', { path: '/home/bob/denied', text: 'x' }, 'vfs:home_denied'],
    ['writeFile', { path: '/home/alice/oversize', text: '😀a' }, 'vfs:file_too_large'],
  ] as const) {
    const h = await vfsHarness({ policy: vfsPolicy, topics: vfsTopics })
    expect(await h.run('applyFrom', drive(command, args), 'acct-alice')).toMatchObject({ code })
    expect(await h.query('stat', { path: '/home/alice/allowed' })).toBeNull()
  }
  const h = await vfsHarness({ policy: vfsPolicy, topics: vfsTopics })
  expect(await h.run('applyFrom', drive('writeFile', { path: '/home/alice/ok', text: 'x' }), 'acct-alice')).toMatchObject({ ok: true })
  expect(await h.query('stat', { path: '/home/alice/ok' })).toMatchObject({ size: 1 })
})

it('protects generated VFS conflict targets and lets whoever may bind, or holds the policy\'s word, write above its paths', async () => {
  const policy = { ...vfsPolicy, adminPaths: ['/system', '/file (conflict-cccccccc-000000)'] }
  const h = await vfsHarness({ policy, topics: vfsTopics })
  expect(await h.run('writeFile', { path: '/file', text: '1' })).toMatchObject({ ok: true })
  expect(await h.run('writeFile', { path: '/file', expectedVersion: 0, text: '2' })).toMatchObject({ code: 'vfs:admin_only' })
  for (const above of [{ binds: true }, { words: ['drive.keeper'], policy: { ...policy, word: 'drive.keeper' } }]) {
    const keeper = await vfsHarness({ policy, topics: vfsTopics, ...above })
    for (const path of ['/home/other/p', '/system/p', '/demo/p']) {
      expect(await keeper.run('writeFile', { path, text: 'yes' })).toMatchObject({ ok: true })
      expect(await keeper.run('append', { path, text: '!!' })).toMatchObject({ code: 'vfs:file_too_large' })
    }
  }
  // The word counts only where the policy names it
  const other = await vfsHarness({ policy, topics: vfsTopics, words: ['drive.keeper'] })
  expect(await other.run('writeFile', { path: '/system/p', text: 'yes' })).toMatchObject({ code: 'vfs:admin_only' })
  // and then it takes the place of `bind`
  const binder = await vfsHarness({ policy: { ...policy, word: 'drive.keeper' }, topics: vfsTopics, binds: true })
  expect(await binder.run('writeFile', { path: '/system/p', text: 'yes' })).toMatchObject({ code: 'vfs:admin_only' })
  const unlocked = await vfsHarness({ policy, topics: { ...vfsTopics, wm: { demoLock: false } } })
  expect(await unlocked.run('writeFile', { path: '/demo/p', text: 'yes' })).toMatchObject({ ok: true })
})

it('writes a tree of files by reference in one command, replacing what stands at its paths', async () => {
  const h = await vfsHarness({ maxFuel: 2_000_000 })
  const blob = async (text: string) => casRef((await putBlobDag(h.cas, utf8(text), 'public')).hash)
  const list = (files: Files, linked = files) => putFileList(h.cas, files, linked)
  const alpha = await blob('alpha'), beta = await blob('beta')
  expect(await h.run('writeFile', { path: '/venv/pkg/__init__.py', text: 'old' })).toMatchObject({ ok: true })
  expect(await h.run('mkdir', { path: '/venv/pkg/sub.py/deep' })).toMatchObject({ ok: true })
  expect(await h.run('writeFile', { path: '/venv/lib', text: 'a file where a directory goes' })).toMatchObject({ ok: true })
  const before = await h.query<{ ino: number }>('stat', { path: '/venv/pkg/__init__.py' })
  const tree = await list([['lib/x.py', alpha, 5], ['pkg/__init__.py', beta, 4], ['pkg/sub.py', alpha, 5], ['pkg/\u00e9t\u00e9.py', beta, 4]])
  expect(await h.run('writeTree', { path: '/venv', tree })).toMatchObject({ ok: true })
  expect(await h.query('stat', { path: '/venv/pkg/\u00e9t\u00e9.py' })).toMatchObject({ kind: 'file', ref: beta, size: 4 })
  expect(await h.query('stat', { path: '/venv/pkg/__init__.py' })).toMatchObject({ kind: 'file', ino: before.ino, ref: beta, size: 4, pageRoot: null, version: 2 })
  expect(await h.query('stat', { path: '/venv/pkg/sub.py' })).toMatchObject({ kind: 'file', ref: alpha, size: 5 })
  expect(await h.query('stat', { path: '/venv/pkg/sub.py/deep' })).toBeNull()
  expect(await h.query('stat', { path: '/venv/lib' })).toMatchObject({ kind: 'dir' })
  expect(await h.query('stat', { path: '/venv/lib/x.py' })).toMatchObject({ kind: 'file', ref: alpha, size: 5 })

  // Names an object has fields of its own for
  expect(await h.run('writeTree', { path: '/odd', tree: await list([['__proto__', alpha, 5], ['constructor/__proto__', beta, 4]]) })).toMatchObject({ ok: true })
  expect(await h.query('stat', { path: '/odd/__proto__' })).toMatchObject({ kind: 'file', ref: alpha, size: 5 })
  expect(await h.query('stat', { path: '/odd/constructor/__proto__' })).toMatchObject({ kind: 'file', ref: beta, size: 4 })
  expect(await h.query('stat', { path: '/odd/toString' })).toBeNull()

  // Nearest refusals: a list out of order, with a file that is another's directory, not ASCII,
  // or not a list at all; and, under a size policy, a file over it. Nothing is written.
  const state = h.state()
  for (const files of [[['b', alpha, 5], ['a', alpha, 5]], [['a', alpha, 5], ['a/b', alpha, 5]], [['../up', alpha, 5]]] as const) {
    expect(await h.run('writeTree', { path: '/venv', tree: await list(files) }), JSON.stringify(files)).toMatchObject({ ok: false, code: 'vfs:invalid_tree' })
  }
  const raw = await putFileList(h.cas, [['\u00e9', alpha, 5]], undefined, utf8(JSON.stringify({ format: 'chronolog-file-list/v1', files: [['\u00e9', alpha, 5]] })))
  expect(await h.run('writeTree', { path: '/venv', tree: raw })).toMatchObject({ ok: false, code: 'vfs:invalid_tree' })
  // A file the list does not link, and the text of a list without its node
  expect(await h.run('writeTree', { path: '/venv', tree: await list([['a', alpha, 5], ['b', beta, 4]], [['a', alpha, 5]]) })).toMatchObject({ ok: false, code: 'vfs:invalid_tree' })
  expect(await h.run('writeTree', { path: '/venv', tree: casRef((await putBlobDag(h.cas, driveFileList([['a', alpha, 5]]), 'public')).hash) })).toMatchObject({ ok: false, code: 'vfs:invalid_tree' })
  expect(await h.run('writeTree', { path: '/venv', tree: alpha })).toMatchObject({ ok: false, code: 'vfs:invalid_tree' })
  expect(h.state()).toEqual(state)
  const bounded = await vfsHarness({ policy: vfsPolicy, topics: vfsTopics, cas: h.cas })
  expect(await bounded.run('writeTree', { path: '/v', tree: await list([['a', beta, 4], ['b', alpha, 5]]) })).toMatchObject({ ok: false, code: 'vfs:file_too_large' })
  expect(await bounded.run('writeTree', { path: '/v', tree: await list([['a', beta, 5]]) })).toMatchObject({ ok: false, code: 'vfs:file_too_large' })
  expect(await bounded.query('stat', { path: '/v' })).toBeNull()
  expect(await bounded.run('writeTree', { path: '/system', tree: await list([['a', beta, 4]]) })).toMatchObject({ ok: false, code: 'vfs:admin_only' })
  expect(await bounded.run('writeTree', { path: '/v', tree: await list([['a', beta, 4]]) })).toMatchObject({ ok: true })
  // Subtree policy beneath `path` must still be enforced per file.
  const nestedPolicy = { ...vfsPolicy, adminPaths: ['/v/protected'] }
  const sub = await vfsHarness({ policy: nestedPolicy, topics: vfsTopics, cas: h.cas })
  expect(await sub.run('writeTree', { path: '/v', tree: await list([['ok.txt', beta, 4], ['protected/secret.txt', beta, 4]]) })).toMatchObject({ ok: false, code: 'vfs:admin_only' })
  expect(await sub.query('stat', { path: '/v/ok.txt' })).toBeNull()
})

it('writes a tree at the root by the rules of single writes, all of it or nothing', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const blob = async (text: string) => casRef((await putBlobDag(cas, utf8(text), 'public')).hash)
  const list = async (files: readonly (readonly [string, string, number])[]) => putFileList(cas, files)
  const alpha = await blob('alpha'), beta = await blob('beta')
  type Entry = Record<string, JsonValue>
  const entries = async (h: Awaited<ReturnType<typeof vfsHarness>>, paths: readonly string[]) =>
    Promise.all(paths.map(path => h.query<Entry | null>('stat', { path })))

  // The same entries, numbers and versions as `spliceTree` gives them in a directory.
  const files = [['a.txt', alpha, 5], ['b', beta, 4], ['dir/x', beta, 4], ['new/deep/y', alpha, 5], ['z', alpha, 5],
    // The tree sorts by UTF-8, a list by UTF-16
    ['\u{1f600}', beta, 4], ['\uff01', beta, 4]] as const
  const seed = async (at: string) => {
    const h = await vfsHarness({ maxFuel: 2_000_000, cas })
    if (at !== '') expect(await h.run('mkdir', { path: at })).toMatchObject({ ok: true })
    for (const [path, text] of [['/a.txt', 'old'], ['/b/below/c', 'x'], ['/dir', 'a file where a directory goes'], ['/kept', 'k'], ['/\u{1f600}', 'old'], ['/\uff01', 'old']] as const) {
      expect(await h.run('writeFile', { path: at + path, text })).toMatchObject({ ok: true })
    }
    expect(await h.run('writeTree', { path: at === '' ? '/' : at, tree: await list(files) })).toMatchObject({ ok: true })
    const found = await entries(h, ['/a.txt', '/b', '/b/below', '/b/below/c', '/dir', '/dir/x', '/new', '/new/deep', '/new/deep/y', '/z', '/kept', '/\u{1f600}', '/\uff01'].map(path => at + path))
    // Below a directory of its own everything is one inode and one write later.
    return found.map(e => {
      if (e === null) return null
      const { path, ino, opId: _op, createdAtMs: _c, updatedAtMs: _u, ...rest } = e
      return { ...rest, path: (path as string).slice(at.length), ino: (ino as number) - (at === '' ? 0 : 1) }
    })
  }
  const root = await seed('')
  expect(root[1]).toMatchObject({ kind: 'file', ref: beta, size: 4, version: 1 })
  expect(root[2]).toBeNull()
  expect(root).toEqual(await seed('/sub'))

  // Refused where the first single write would be, with its code; then nothing is written.
  const rules = { ...vfsPolicy, adminPaths: ['/system', '/locked-too/admin'] }
  const open = (binds = false) => vfsHarness({ maxFuel: 2_000_000, cas, policy: rules, topics: vfsTopics, binds })
  for (const paths of [['a', 'system/x'], ['a', 'demo/x', 'system/x'], ['demo'], ['home/alice/x', 'home/bob/x'], ['home/alice/x', 'z'], ['home'], ['homes', 'systems'], ['locked-too/admin']]) {
    const singles = await open(), tree = await open()
    let code: string | undefined
    for (const path of paths) code ??= (await singles.run('writeFile', { path: '/' + path, casRef: beta }, 'acct-alice')).code
    const out = await tree.run('writeTree', { path: '/', tree: await list(paths.map(path => [path, beta, 4])) }, 'acct-alice')
    expect([paths, out.ok, out.code]).toEqual([paths, code === undefined, code])
    if (code !== undefined) expect((await entries(tree, paths.map(path => '/' + path))).every(e => e === null), String(paths)).toBe(true)
    expect(await (await open(true)).run('writeTree', { path: '/', tree: await list(paths.map(path => [path, beta, 4])) }), String(paths)).toMatchObject({ ok: true })
  }
  // A directory above a protected one is not replaced by a file, as it could not be deleted.
  const admin = await open(true)
  expect(await admin.run('writeFile', { path: '/locked-too/admin/x', text: 'x' })).toMatchObject({ ok: true })
  const member = await vfsHarness({ maxFuel: 2_000_000, cas, policy: rules, topics: vfsTopics, state: admin.state() })
  expect(await member.run('writeTree', { path: '/', tree: await list([['locked-too', beta, 4]]) })).toMatchObject({ ok: false, code: 'vfs:admin_only' })
  // Too large, or not the size it says; and lists that are none.
  const plain = await open()
  for (const bad of [['a', alpha, 5], ['a', beta, 3]] as const) {
    expect(await plain.run('writeTree', { path: '/', tree: await list([bad]) })).toMatchObject({ ok: false, code: 'vfs:file_too_large' })
  }
  for (const bad of [[['b', beta, 4], ['a', beta, 4]], [['a', beta, 4], ['a/b', beta, 4]], [['../up', beta, 4]], [['', beta, 4]], [['a//b', beta, 4]], [['a', beta, -1]]] as const) {
    expect(await plain.run('writeTree', { path: '/', tree: await list(bad) }), JSON.stringify(bad)).toMatchObject({ ok: false, code: 'vfs:invalid_tree' })
  }
  expect(await plain.run('writeTree', { path: '/', tree: beta })).toMatchObject({ ok: false, code: 'vfs:invalid_tree' })
  expect(await plain.query('stat', { path: '/a' })).toBeNull()
})

it('writes 3,000 new files at the root within the fuel a fact has by default', async () => {
  const h = await vfsHarness({ maxFuel: 1_000_000 })
  try {
    const blob = casRef((await putBlobDag(h.cas, utf8('payload'), 'public')).hash)
    // What stands between and around them costs nothing.
    for (const path of ['/a', '/n-0500/x', '/n-0500.', '/zz/\u00e9t\u00e9']) expect(await h.run('writeFile', { path, text: 'x' })).toMatchObject({ ok: true })
    const files = Array.from({ length: 3000 }, (_, i) => [`n-${String(i).padStart(4, '0')}`, blob, 7] as const)
    const out = await h.run('writeTree', { path: '/', tree: await putFileList(h.cas, files) })
    expect(out).toMatchObject({ ok: true })
    // One lookup where nothing stood, not one a file
    expect(out.usage!.pageReads).toBeLessThan(100)
    expect(await h.query('stat', { path: '/n-2999' })).toMatchObject({ kind: 'file', ref: blob, size: 7 })
  } finally { h.sandbox.dispose() }
})

it('reads a few nodes for each directory a file replaces, not all beside them', async () => {
  const h = await vfsHarness({ maxFuel: 2_000_000 })
  try {
    const blob = casRef((await putBlobDag(h.cas, utf8('payload'), 'public')).hash)
    const list = async (names: readonly string[]) => putFileList(h.cas, names.map(name => [name, blob, 7] as const))
    const names = Array.from({ length: 60 }, (_, i) => `d-${String(i).padStart(2, '0')}`)
    expect(await h.run('writeTree', { path: '/at', tree: await list(names.map(name => name + '/x')) })).toMatchObject({ ok: true })
    const out = await h.run('writeTree', { path: '/at', tree: await list(names) })
    expect(out).toMatchObject({ ok: true })
    expect(out.usage!.pageReads).toBeLessThan(300)
    expect(await h.query('stat', { path: '/at/d-59' })).toMatchObject({ kind: 'file', ref: blob })
    expect(await h.query('stat', { path: '/at/d-59/x' })).toBeNull()
  } finally { h.sandbox.dispose() }
})

it('reads of a directory what is on the way to the files written, however much it holds', async () => {
  const reads = async (held: number) => {
    const h = await vfsHarness({ maxFuel: 16_000_000 })
    try {
      const blob = casRef((await putBlobDag(h.cas, utf8('payload'), 'public')).hash)
      const list = async (names: readonly string[]) => putFileList(h.cas, names.map(name => [name, blob, 7] as const))
      expect(await h.run('writeTree', { path: '/at', tree: await list(Array.from({ length: held }, (_, i) => `f-${String(i).padStart(4, '0')}`)) })).toMatchObject({ ok: true })
      const before = await h.query<Record<string, JsonValue>>('stat', { path: '/at/f-0100' })
      const out = await h.run('writeTree', { path: '/at', tree: await list(['f-0100', 'f-0100.new', 'sub/x']) })
      expect(out).toMatchObject({ ok: true })
      // The entry there keeps its number, and what stands beside it stays
      expect(await h.query('stat', { path: '/at/f-0100' })).toMatchObject({ kind: 'file', ino: before['ino'], version: 2 })
      expect(await h.query('stat', { path: '/at/f-0101' })).toMatchObject({ version: 1 })
      expect(await h.query('stat', { path: '/at/sub/x' })).toMatchObject({ kind: 'file' })
      return out.usage!.pageReads
    } finally { h.sandbox.dispose() }
  }
  expect(await reads(200)).toBeLessThan(60)
  expect(await reads(3000)).toBeLessThan(60)
})

it('writes into a directory of many files a replica has only in storage, without starting over for each', async () => {
  const store = new MemoryBytesStore()
  const warm = await vfsHarness({ cas: new ContentAddressedStore({ store }), maxFuel: 4_000_000 })
  const held: Files = await Promise.all(Array.from({ length: 1500 }, async (_, i) => {
    const text = `held ${i}`
    return [`held/${String(i).padStart(4, '0')}`, casRef(await warm.cas.put(utf8(text), [], 'public')), text.length] as const
  }))
  expect((await warm.run('writeTree', { path: '/app', tree: await putFileList(warm.cas, held) })).ok).toBe(true)
  const added: Files = [['new', casRef(await warm.cas.put(utf8('new'), [], 'public')), 3]]
  const tree = await putFileList(warm.cas, added)

  const cold = await vfsHarness({ cas: new ContentAddressedStore({ store }), maxFuel: 4_000_000, state: warm.state() })
  cold.cas.markPartial() // as a session that opens its store again
  let loads = 0
  const one = cold.cas.ensureLoaded.bind(cold.cas), many = cold.cas.ensureLoadedMany.bind(cold.cas)
  cold.cas.ensureLoaded = (...args) => { loads++; return one(...args) }
  cold.cas.ensureLoadedMany = (...args) => { loads++; return many(...args) }
  const there = await cold.run('writeTree', { path: '/app', tree }, undefined, 2)
  const here = await warm.run('writeTree', { path: '/app', tree }, undefined, 2)
  expect(there).toEqual(here)
  expect(there.ok).toBe(true)
  expect(cold.state()).toEqual(warm.state())
  expect(loads).toBeLessThan(30)
})

/** Reads ranges of a tree of `values` on replicas that have it only in storage, but for `lost`. */
async function rangeReader(values: readonly string[], lost?: number) {
  const full = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const key = (i: number) => `k${String(i).padStart(3, '0')}`
  const root = await buildProllyTree(full, values.map((value, i) => ({ key: utf8(key(i)), value: utf8(value) })), { keyMode: 'order-keyed' })
  const hashes = await Promise.all(values.map(async (_, i) => (await getProllyValueHash(full, root, utf8(key(i))))!))
  const reducer = casRef(await full.put(utf8(`
    import { range } from 'chronolog:prolly'
    export default { query(_state, payload) { return range(payload.root, payload.options).map(e => e.key) } }
  `), [], 'public'))
  const nodes = await full.collectSubgraph([root, parseCasRef(reducer)], { maxNodes: 1000 })
  const invoke = (cas: ContentAddressedStore, options: JsonValue): Promise<unknown> => new QuickJsSandbox().invoke({
    imports: { r: reducer }, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'r', exportName: 'default', logId: LOG, topics: {}, config: {},
    cas, casPartition: 'public', maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 10_000_000, reportUsage: true,
    method: 'query', state: casRef(root), payload: { root: casRef(root), options }, readOnly: true,
  }).catch((error: unknown) => error)
  const read = async (options: JsonValue, maxCacheBytes?: number) => {
    const held = new MemoryBytesStore()
    await new ContentAddressedStore({ store: held }).putManyVerified(nodes.filter(node => lost === undefined || node.hash !== hashes[lost]))
    // Not declared partial, it reads nothing ahead: every load is one the read asked for
    const cold = new ContentAddressedStore({ store: held, ...(maxCacheBytes === undefined ? {} : { maxCacheBytes }) })
    const siblingsOf: string[] = [], requests: { readonly asked: readonly string[]; readonly slices: number[] }[] = []
    const one = cold.ensureLoaded.bind(cold), many = cold.ensureLoadedMany.bind(cold), get = cold.getMany.bind(cold)
    cold.ensureLoaded = (hash, partition, options) => { if (options?.siblingsOf !== undefined) siblingsOf.push(options.siblingsOf); return one(hash, partition, options) }
    cold.ensureLoadedMany = (asked, ...rest) => { requests.push({ asked, slices: [] }); return many(asked, ...rest) }
    cold.getMany = async (...args) => {
      const out = await get(...args)
      requests.at(-1)?.slices.push(out.reduce((sum, node) => sum + (node?.bytes.byteLength ?? 0), 0))
      return out
    }
    return { result: await invoke(cold, options), requests, siblingsOf }
  }
  return { key, hashes, read, warm: (options: JsonValue) => invoke(full, options) }
}

it('ends a range read at a value no store holds, naming that value, and with a limit asks for nothing past it', async () => {
  const { key, hashes, read } = await rangeReader(Array.from({ length: 300 }, (_, i) => `value ${i}`), 150)
  const whole = await read({})
  expect(whole.result).toBeInstanceOf(MissingDependencyError)
  expect(whole.result).toMatchObject({ hash: hashes[150] })
  const first = await read({ limit: 5 })
  expect(first.result).toMatchObject({ ok: true, value: [0, 1, 2, 3, 4].map(key) })
  expect([...new Set(first.requests.flatMap(request => request.asked))].sort()).toEqual(hashes.slice(0, 5).sort())
  expect(first.siblingsOf).toEqual([])
})

it('reads a range of large values in requests of bounded size, and refuses one no device memory holds as the failure of the device', async () => {
  const { read, warm } = await rangeReader(Array.from({ length: 100 }, (_, i) => String(i).padStart(20_000, 'v')))
  const limit = 1024 * 1024, there = await read({}, 4 * limit)
  expect(there.result).toMatchObject({ ok: true })
  expect(there.result).toEqual(await warm({}))
  expect(there.requests.length).toBeGreaterThan(1)
  for (const { slices } of there.requests) expect(slices.reduce((sum, n) => sum + n, 0)).toBeLessThanOrEqual(limit + Math.max(...slices))
  const small = await read({}, 256 * 1024)
  expect(small.result).toBeInstanceOf(HostFaultError)
  expect(String(small.result)).toContain('maxCacheBytes 262144')
  expect(small.requests.length).toBeLessThan(50)
})

it('takes as many scattered changes as a step may send, on a large drive, within the default fuel', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), full = await vfsHarness({ cas, maxFuel: 100_000_000 })
  const blob = casRef((await putBlobDag(cas, utf8('payload'), 'public')).hash)
  const name = (i: number) => `d${String(i % 150).padStart(3, '0')}/f${String(i).padStart(5, '0')}`
  for (let at = 0; at < 20_000; at += 5000) {
    expect(await full.run('writeTree', { path: '/', tree: await putFileList(cas, Array.from({ length: 5000 }, (_, i) => [name(at + i), blob, 7] as const).sort(([a], [b]) => (a < b ? -1 : 1))) })).toMatchObject({ ok: true })
  }
  const most = 1_000_000 / 200, scattered = Array.from({ length: most }, (_, i) => name(i * 4))
  const spent = async (commands: readonly { readonly command: string; readonly arguments: Record<string, JsonValue> }[]) => {
    const h = await vfsHarness({ cas, state: full.state() })
    try {
      const out = await h.run('applyFrom', { commands: [...commands] })
      expect(out).toMatchObject({ ok: true })
      return computeTotalFuel(out.usage!, DEFAULT_COST_SCHEDULE)
    } finally { h.sandbox.dispose() }
  }
  expect(await spent([{ command: 'writeTree', arguments: { path: '/', tree: await putFileList(cas, scattered.map(path => [path, blob, 7] as const).sort(([a], [b]) => (a < b ? -1 : 1))) } }])).toBeLessThan(1_000_000)
  expect(await spent(scattered.map(path => ({ command: 'delete', arguments: { path: '/' + path } })))).toBeLessThan(1_000_000)
  // A move changes two paths
  expect(await spent(scattered.slice(0, most / 2).map(path => ({ command: 'move', arguments: { from: '/' + path, to: `/${path}.moved` } })))).toBeLessThan(1_000_000)
}, 60_000)

it('deletes what a list names below a path, all of it or nothing', async () => {
  const h = await vfsHarness()
  try {
    for (const path of ['/a/one', '/a/two', '/a/dir/x', '/a/dir/y/z', '/a/dir.kept', '/b', '/system/f']) expect(await h.run('writeFile', { path, text: 'x' })).toMatchObject({ ok: true })
    const blob = async (text: string) => casRef((await putBlobDag(h.cas, utf8(text), 'public')).hash)
    const list = async (paths: readonly unknown[], more: object = {}) => blob(JSON.stringify({ format: 'chronolog-path-list/v1', paths, ...more }))
    const before = h.state()
    for (const paths of [['two', 'one'], ['one', 'one'], [], ['/one'], ['../b'], ['./one'], ['dir/'], [1]]) {
      expect(await h.run('delete', { path: '/a', paths: await list(paths) }), JSON.stringify(paths)).toMatchObject({ ok: false, code: 'vfs:invalid_list' })
    }
    for (const paths of [await blob('no list'), await blob('null'), await blob('{"format":"other","paths":["one"]}'), 'one', null]) {
      expect(await h.run('delete', { path: '/a', paths }), String(paths)).toMatchObject({ ok: false, code: 'vfs:invalid_list' })
    }
    expect(await h.run('delete', { path: '/a', paths: await list(['none', 'one']) })).toMatchObject({ ok: false, code: 'vfs:not_found' })
    expect(await h.run('delete', { path: '/' })).toMatchObject({ ok: false, code: 'vfs:invalid_path' })
    expect(h.state()).toEqual(before)
    expect(await h.run('delete', { path: '/a', paths: await list(['dir', 'dir/x', 'one']) })).toMatchObject({ ok: true })
    for (const path of ['/a/one', '/a/dir', '/a/dir/x', '/a/dir/y/z']) expect(await h.query('stat', { path }), path).toBeNull()
    for (const path of ['/a', '/a/two', '/a/dir.kept', '/b']) expect(await h.query('stat', { path }), path).not.toBeNull()
    expect(await h.run('delete', { path: '/', paths: await list(['a/two', 'b']) })).toMatchObject({ ok: true })
    expect(await h.query('stat', { path: '/b' })).toBeNull()
    // Each path has to pass the drive's rules, not only the one they are below
    const member = await vfsHarness({ cas: h.cas, state: h.state(), policy: { adminPaths: ['/system'] } })
    try {
      expect(await member.run('delete', { path: '/', paths: await list(['a/dir.kept', 'system/f']) })).toMatchObject({ ok: false, code: 'vfs:admin_only' })
      expect(await member.run('delete', { path: '/', paths: await list(['a/dir.kept']) })).toMatchObject({ ok: true })
    } finally { member.sandbox.dispose() }
  } finally { h.sandbox.dispose() }
})

it('gives the files of a list their modes and times, and what a list of times names those, all of it or nothing', async () => {
  const h = await vfsHarness()
  try {
    const blob = async (text: string) => casRef((await putBlobDag(h.cas, utf8(text), 'public')).hash), x = await blob('x')
    const tree = (...file: unknown[]) => putFileList(h.cas, [['a', x, 1], ['b', x, 1, ...file]] as unknown as Files)
    expect(await h.run('writeTree', { path: '/d', tree: await tree(0o755, '5000000007') })).toMatchObject({ ok: true })
    expect(await h.query('stat', { path: '/d/b' })).toMatchObject({ mode: 0o755, mtimeNs: '5000000007' })
    expect(await h.query('stat', { path: '/d/a' })).not.toHaveProperty('mtimeNs')
    // An inode that a run chose, in a list and in single writes; the drive counts on for the others
    const inode = async (path: string) => (await h.query<{ ino: number }>('stat', { path })).ino, counted = await inode('/d/b'), ino = 2 ** 48 + 7
    expect(await h.run('writeTree', { path: '/d', tree: await tree(null, null, ino) })).toMatchObject({ ok: true })
    expect([await inode('/d/b'), await inode('/d/a')]).toEqual([ino, counted - 1])
    expect(await h.query('stat', { path: '/d/b' })).toMatchObject({ mode: 0o755 })
    expect(await h.run('writeFile', { path: '/d/c', text: 'x', ino: ino + 1 })).toMatchObject({ ok: true })
    expect(await h.run('writeFile', { path: '/d/c', text: 'y' })).toMatchObject({ ok: true })
    expect(await h.run('mkdir', { path: '/d/e', ino: ino + 2 })).toMatchObject({ ok: true })
    expect(await h.run('symlink', { path: '/d/l', target: 'c', ino: ino + 3 })).toMatchObject({ ok: true })
    expect(await h.run('mkdir', { path: '/d/n' })).toMatchObject({ ok: true })
    expect(await Promise.all(['/d/c', '/d/e', '/d/l', '/d/n'].map(inode))).toEqual([ino + 1, ino + 2, ino + 3, counted + 1])
    for (const wrong of [0, 1, -5, 1.5, 2 ** 53, '7']) {
      expect(await h.run('writeFile', { path: '/d/w', text: 'x', ino: wrong }), String(wrong)).toMatchObject({ ok: false, code: 'vfs:invalid_inode' })
      expect(await h.run('writeTree', { path: '/d', tree: await tree(null, null, wrong) }), String(wrong)).toMatchObject({ ok: false, code: 'vfs:invalid_tree' })
    }
    const before = h.state()
    for (const file of [['755'], [1.5], [0o644, 7], [0o644, '-7'], [0o644, '7', 1], [null], [0o644, null], [0o644, '7', null], [0o644, '7', 9, 9]]) {
      expect(await h.run('writeTree', { path: '/d', tree: await tree(...file) }), JSON.stringify(file)).toMatchObject({ ok: false, code: 'vfs:invalid_tree' })
    }
    const list = (times: readonly unknown[]) => blob(JSON.stringify({ format: 'chronolog-time-list/v1', times }))
    for (const times of [[], ['a'], [['a']], [['a', '1', '2']], [['b', '1'], ['a', '1']], [['../d', '1']]]) {
      expect(await h.run('utimes', { path: '/d', list: await list(times) }), JSON.stringify(times)).toMatchObject({ ok: false, code: 'vfs:invalid_list' })
    }
    expect(await h.run('utimes', { path: '/d', list: await list([['a', '1'], ['none', '1']]) })).toMatchObject({ ok: false, code: 'vfs:not_found' })
    expect(await h.run('utimes', { path: '/d', list: await list([['a', '-1']]) })).toMatchObject({ ok: false, code: 'vfs:invalid_time' })
    expect(await h.run('utimes', { list: await list([['a', '1']]) })).toMatchObject({ ok: false, code: 'vfs:invalid_path' })
    expect(h.state()).toEqual(before)
    // Written again without a mode the file keeps its own, and has the operation's time
    expect(await h.run('writeTree', { path: '/d', tree: await tree() })).toMatchObject({ ok: true })
    expect(await h.query('stat', { path: '/d/b' })).toMatchObject({ mode: 0o755 })
    expect(await h.query('stat', { path: '/d/b' })).not.toHaveProperty('mtimeNs')
    expect(await h.run('utimes', { path: '/', list: await list([['d', '9'], ['d/a', '8']]) })).toMatchObject({ ok: true })
    expect([await h.query('stat', { path: '/d' }), await h.query('stat', { path: '/d/a' })]).toMatchObject([{ mtimeNs: '9' }, { mtimeNs: '8' }])
    const member = await vfsHarness({ cas: h.cas, state: h.state(), policy: { adminPaths: ['/d/a'] } })
    try {
      expect(await member.run('utimes', { path: '/', list: await list([['d/a', '8']]) })).toMatchObject({ ok: false, code: 'vfs:admin_only' })
    } finally { member.sandbox.dispose() }
  } finally { h.sandbox.dispose() }
})

it('deletes 5,000 files a list names within the default fuel', async () => {
  const h = await vfsHarness({ maxFuel: 1_000_000 })
  try {
    const blob = casRef((await putBlobDag(h.cas, utf8('payload'), 'public')).hash)
    const names = Array.from({ length: 5000 }, (_, i) => `f${String(i).padStart(4, '0')}`)
    expect(await h.run('writeTree', { path: '/many', tree: await putFileList(h.cas, [...names.map(name => [name, blob, 7] as const), ['kept', blob, 7]]) })).toMatchObject({ ok: true })
    const paths = casRef((await putBlobDag(h.cas, utf8(JSON.stringify({ format: 'chronolog-path-list/v1', paths: names })), 'public')).hash)
    const out = await h.run('applyFrom', { commands: [{ command: 'delete', arguments: { path: '/many', paths } }] })
    expect(out).toMatchObject({ ok: true })
    expect(computeTotalFuel(out.usage!, DEFAULT_COST_SCHEDULE)).toBeLessThan(1_000_000)
    expect(await h.query('stat', { path: '/many/f4999' })).toBeNull()
    expect(await h.query('stat', { path: '/many/kept' })).not.toBeNull()
  } finally { h.sandbox.dispose() }
})

it('writes 10,000 files of different content within the default fuel', async () => {
  const h = await vfsHarness({ maxFuel: 1_000_000 })
  try {
    const files: [string, string, number][] = []
    for (let i = 0; i < 10_000; i++) files.push([`f${String(i).padStart(4, '0')}`, casRef((await putBlobDag(h.cas, utf8(String(i)), 'public')).hash), String(i).length])
    const written = await h.run('writeTree', { path: '/many', tree: await putFileList(h.cas, files) })
    expect(written).toMatchObject({ ok: true })
    expect(computeTotalFuel(written.usage!, DEFAULT_COST_SCHEDULE)).toBeLessThan(850_000)
    expect(await h.query('stat', { path: '/many/f9999' })).toMatchObject({ kind: 'file', ref: files[9999]![1], size: 4 })
  } finally { h.sandbox.dispose() }
})

describe('files stored by reference keep their bytes when changed in place', () => {
  /** Deterministic bytes, over two copy chunks. */
  const body = new Uint8Array(2_500_000).map((_, i) => (i * 31 + (i >> 9)) & 0xff)
  const run = async () => {
    const h = await vfsHarness({ maxFuel: 2_000_000 })
    const big = casRef((await putBlobDag(h.cas, body, 'public')).hash)
    const small = casRef((await putBlobDag(h.cas, utf8('elephant'), 'public')).hash)
    const usage = []
    for (const [command, args] of [
      ['writeFile', { path: '/big', casRef: big }], ['append', { path: '/big', text: '!' }],
      ['writeFile', { path: '/mid', casRef: small }], ['writeRange', { path: '/mid', offset: 2, text: 'EP' }],
      ['writeFile', { path: '/cut', casRef: small }], ['truncate', { path: '/cut', size: 3 }],
    ] as const) {
      const out = await h.run(command, args)
      expect(out, `${command} ${args.path}`).toMatchObject({ ok: true })
      usage.push(out.usage)
    }
    return { h, usage }
  }

  it('starts an append, an offset write or a truncate from the blob, the same on every replica', async () => {
    const { h, usage } = await run()
    const expected = new Uint8Array(body.length + 1)
    expected.set(body)
    expected[body.length] = '!'.charCodeAt(0)
    expect(equalBytes((await h.readFile('/big'))!, expected)).toBe(true)
    expect(new TextDecoder().decode((await h.readFile('/mid'))!)).toBe('elEPhant')
    expect(new TextDecoder().decode((await h.readFile('/cut'))!)).toBe('ele')
    // The changed file now lives in pages.
    expect(await h.query('stat', { path: '/big' })).toMatchObject({ size: body.length + 1, pageRoot: expect.stringMatching(/^cas:sha256-/u) })
    expect(await h.query('stat', { path: '/big' })).not.toHaveProperty('ref')
    const again = await run()
    expect(again.h.state()).toEqual(h.state())
    expect(again.usage).toEqual(usage)
  }, 120_000)

  it('refuses a change to a file whose blob is another size, unreadable or missing, leaving it as it was', async () => {
    const h = await vfsHarness()
    const elephant = casRef((await putBlobDag(h.cas, utf8('elephant'), 'public')).hash)
    expect(await h.run('writeFile', { path: '/liar', ref: elephant, size: 5 })).toMatchObject({ ok: true })
    expect(await h.run('append', { path: '/liar', text: '!' })).toMatchObject({ ok: false, code: 'vfs:ref_size_mismatch' })
    expect(await h.query('stat', { path: '/liar' })).toMatchObject({ ref: elephant, size: 5, pageRoot: null })
    expect(await h.run('writeFile', { path: '/far', ref: 'https://example.invalid/far', size: 3 })).toMatchObject({ ok: true })
    expect(await h.run('truncate', { path: '/far', size: 1 })).toMatchObject({ ok: false, code: 'vfs:ref_unreadable' })
    // A blob this replica lacks interrupts the change until it is fetched; nothing is written.
    const absent = casRef('ab'.repeat(32))
    expect(await h.run('writeFile', { path: '/absent', ref: absent, size: 4 })).toMatchObject({ ok: true })
    const before = h.state()
    await expect(h.run('append', { path: '/absent', text: '!' })).rejects.toThrow(`MISSING_DEPENDENCY:cas/${'ab'.repeat(32)}`)
    expect(h.state()).toEqual(before)
    expect(await h.query('stat', { path: '/absent' })).toMatchObject({ ref: absent, size: 4, pageRoot: null })
  })
})

it('serves chronolog:blob with read', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const source = "import * as blob from 'chronolog:blob';\nexport default { reduce(state, tx) { const ref = tx.payload.ref; return { ok: true, state: { size: blob.size(ref), read: Array.from(blob.read(ref, 2, 3)) } }; } };"
  const module = casRef(await cas.put(utf8(source), [], 'public'))
  const ref = casRef((await putBlobDag(cas, utf8('elephant'), 'public')).hash)
  const sandbox = new QuickJsSandbox()
  const reduce = async (builtins: Record<string, string>) => {
    const res = await sandbox.invoke({
      imports: { 'test/blob': module }, builtins, moduleSpecifier: 'test/blob', exportName: 'default', logId: LOG, topics: {}, config: {},
      cas, casPartition: 'public', maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 10_000,
      method: 'reduce', state: null, payload: { ref }, readOnly: false,
      tx: { logId: LOG, opId: '1'.padStart(64, '0'), author: 'c'.repeat(64), authorTimestampMs: 1, operationId: '1'.padStart(64, '0') },
    })
    return res.ok ? (res.value as { state: unknown }).state : res
  }
  expect(await reduce(DEFAULT_RUNTIME_MANIFEST.builtins)).toEqual({ size: 8, read: [...utf8('eph')] })
  expect(await reduce({ ...DEFAULT_RUNTIME_MANIFEST.builtins, 'chronolog:blob': 'blob@0' })).toMatchObject({ ok: false })
  sandbox.dispose()
})

it('asserts only the named VFS paths without initializing or changing the filesystem', async () => {
  const h = await vfsHarness()
  try {
    expect(await h.query('describe')).toMatchObject({ supportsAssertReads: true })
    const guard = (basedOnReads: Record<string, unknown>) => h.run('assertReads', { basedOnReads })
    expect(await guard({ '/': 1, '/missing': null })).toMatchObject({ ok: true })
    expect(h.state()).toBeNull()
    expect(await guard({ '/': null })).toMatchObject({ ok: false, code: 'vfs:stale_read' })
    expect((await h.run('writeFile', { path: '/note', text: 'one' })).ok).toBe(true)
    const { version, pageRoot, opId } = await h.query<{ version: number; pageRoot: string; opId: string }>('stat', { path: '/note' })
    expect((await h.run('writeFile', { path: '/unrelated', text: 'two' })).ok).toBe(true)
    const before = h.state()
    for (const token of [version, pageRoot, opId, { version, pageRoot, opId }]) {
      expect(await guard({ '/note': token, '/missing': null })).toMatchObject({ ok: true })
      expect(h.state()).toEqual(before)
    }
    for (const token of [null, version + 1, { version, opId: 'other' }]) {
      expect(await guard({ '/note': token })).toMatchObject({ ok: false, code: 'vfs:stale_read' })
    }
    expect(await guard({ '/missing': 1 })).toMatchObject({ ok: false, code: 'vfs:stale_read' })
    expect(h.state()).toEqual(before)
    expect((await h.run('delete', { path: '/note' })).ok).toBe(true)
    expect((await h.run('writeFile', { path: '/note', text: 'one' })).ok).toBe(true)
    expect(await guard({ '/note': { version, pageRoot, opId } })).toMatchObject({ ok: false, code: 'vfs:stale_read' })
    expect((await guard({ '/note': version })).ok).toBe(true)
  } finally { h.sandbox.dispose() }
})

it('rejects malformed path assertions rather than accepting an empty precondition', async () => {
  const h = await vfsHarness()
  try {
    for (const basedOnReads of [null, {}, [], true, { relative: null }, { '//a': null }, { '/..': null },
      { '/a': {} }, { '/a': [] }, { '/a': true }, { '/a': 0 }, { '/a': { version: 1, typo: 2 } }, { '/a': { opId: 2 } }]) {
      expect(await h.run('assertReads', { basedOnReads })).toMatchObject({ ok: false, code: 'vfs:invalid_read_set' })
    }
    expect(h.state()).toBeNull()
  } finally { h.sandbox.dispose() }
})

/** Run `commands` as what one operation sends the drive: in one `applyFrom`, or each in its own as the same operation. */
const applySent = (h: Awaited<ReturnType<typeof vfsHarness>>, commands: readonly JsonValue[], as: number) => h.run('applyFrom', { commands: [...commands] }, undefined, as)

it('applyFrom leaves the drive its writes leave one at a time, refusals included, for generated sequences', async () => {
  let seed = 20261223
  const pick = (n: number) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return (seed >>> 8) % n }
  const paths = ['/a', '/a/b', '/a/b/c', '/a/d', '/e', '/e/f', '/g']
  const path = () => pick(12) === 0 ? '/locked/x' : paths[pick(paths.length)]!
  const step = (): JsonValue => {
    const at = path()
    switch (pick(11)) {
      case 0: case 1: case 2: return { command: 'writeFile', arguments: { path: at, text: `v${pick(4)}` } }
      case 3: return { command: 'mkdir', arguments: { path: at } }
      case 4: return { command: 'append', arguments: { path: at, text: '+' } }
      case 5: return { command: 'move', arguments: { from: at, to: path(), overwrite: pick(2) === 0 } }
      case 6: return { command: 'delete', arguments: { path: at } }
      case 7: return { command: 'chmod', arguments: { path: at, mode: 0o600 + pick(8) } }
      case 8: return { command: 'symlink', arguments: { path: at, target: 'b' } }
      case 9: return { command: 'utimes', arguments: { times: { [at]: String(pick(1000)), ...(pick(2) === 0 ? { [path()]: '7' } : {}) } } }
      default: return { command: 'writeFile', arguments: { path: at, text: 'x', expectedVersion: pick(3), onConflict: 'reject' } }
    }
  }
  const policy = { adminPaths: ['/locked'] }
  const outcomes = { accepted: 0, refused: 0 }
  const together = await vfsHarness({ policy, topics: {} })
  const a = await vfsHarness({ policy, topics: {}, cas: together.cas })
  for (let round = 1; round <= 250; round++) {
    const before = a.state()
    const commands = Array.from({ length: 1 + pick(5) }, step)
    const b = await vfsHarness({ policy, topics: {}, cas: together.cas, state: before })
    try {
      let single: { ok: boolean; code?: string | undefined } = { ok: true }
      for (const command of commands) {
        single = await applySent(b, [command], round)
        if (!single.ok) break
      }
      const batch = await applySent(a, commands, round)
      expect({ ok: batch.ok, code: batch.code }, JSON.stringify(commands)).toEqual({ ok: single.ok, code: single.code })
      expect(a.state(), JSON.stringify(commands)).toEqual(single.ok ? b.state() : before)
      outcomes[single.ok ? 'accepted' : 'refused']++
    } finally { b.sandbox.dispose() }
  }
  expect(outcomes.accepted).toBeGreaterThan(20)
  expect(outcomes.refused).toBeGreaterThan(20)
  a.sandbox.dispose()
  together.sandbox.dispose()
})

it('one command that writes many files fits in the fuel of one fact', async () => {
  const h = await vfsHarness({ topics: {}, maxFuel: 1_000_000 })
  const commands = Array.from({ length: 1000 }, (_, i) => ({ command: 'writeFile', arguments: { path: `/tree/d${i % 20}/f${i}`, base64: bytesToBase64(utf8(`file ${i}\n`)) } }))
  expect(await applySent(h, commands, 1)).toMatchObject({ ok: true })
  expect(await h.query<unknown[]>('readdir', { path: '/tree/d7' })).toHaveLength(50)
  h.sandbox.dispose()
})

describe('what a run left on the drive, worked out from its commands (`describeWasiProcV3Writes`)', () => {
  const dirs = ['/a', '/a/b', '/c', '/c/b'], files = dirs.flatMap(d => [`${d}/x`, `${d}/y`]), all = ['/', '/new', ...dirs, ...files]
  type Command = { readonly command: string; readonly arguments: Record<string, JsonValue> }

  /** The drive a topic holds at `context`, asked for each path. */
  async function drive(cas: ContentAddressedStore, context: { readonly drive: JsonValue }) {
    const { treeRoot } = context.drive as { treeRoot: string }, hydrated = new Set<string>(), found: Record<string, unknown> = {}
    for (const path of all) for (;;) {
      try {
        found[path] = deriveReadEntry(getCommittedVfsEntry(cas, parseCasRef(treeRoot), path, 'any', hash => { throw new MissingDependencyError(hash, 'cas') }))
        break
      } catch (error) {
        if (!(error instanceof MissingDependencyError) || !await loadWasiFault(cas, error, 'any', hydrated)) throw error
      }
    }
    return { ...found, '/': { kind: 'dir', contentRef: null, size: 0 } }
  }

  it.each(Array.from({ length: 12 }, (_, i) => i + 1))('is what the drive then holds, for commands picked at random (seed %i)', async seed => {
    let at = seed * 7919
    const pick = <T>(from: readonly T[]): T => { at = (at * 48271) % 2147483647; return from[at % from.length]! }
    const h = await vfsHarness({ maxFuel: 10_000_000 })
    const inline = (path: string, more = {}): Command => ({ command: 'writeFile', arguments: { path, base64: bytesToBase64(utf8('w'.repeat(pick([0, 1, 5000, 9000])) + pick(['p', 'q']))), ...more } })
    for (const { command, arguments: args } of [inline('/a/x', { pageSize: 16384 }), inline('/a/b/y'), inline('/c/x')]) expect((await h.run(command, args)).ok).toBe(true)
    const stored = async () => { const bytes = utf8(pick(['one', 'two, longer'])); return [casRef((await putBlobDag(h.cas, bytes, 'public')).hash), bytes.length] as const }
    const make: (() => Promise<Command> | Command)[] = [
      () => inline(pick(files)),
      async () => ({ command: 'writeFile', arguments: { path: pick(files), casRef: (await stored())[0] } }),
      () => ({ command: 'move', arguments: { from: pick(all.slice(2)), to: pick(all.slice(1)), ...pick([{}, { overwrite: true }]) } }),
      () => ({ command: 'delete', arguments: { path: pick(all.slice(2)) } }),
      async () => ({ command: 'delete', arguments: { path: '/', paths: casRef((await putBlobDag(h.cas, utf8(JSON.stringify({ format: DRIVE_PATH_LIST_FORMAT, paths: ['a/x', 'c/b'] })), 'public')).hash) } }),
      () => ({ command: 'mkdir', arguments: { path: pick(['/new', ...dirs]) } }),
      () => ({ command: 'symlink', arguments: { path: pick(files), target: pick(['../x', '/c']) } }),
      async () => { const dir = pick(dirs); return { command: 'writeTree', arguments: { path: dir, tree: await putFileList(h.cas, [['x', ...await stored()], ['z/y', ...await stored()]]) } } },
      () => ({ command: 'chmod', arguments: { path: pick(files), mode: 0o755 } }),
    ]
    for (let round = 0; round < 4; round++) {
      const context = { drive: h.state()! }, commands: Command[] = []
      while (commands.length < 12) {
        const next = await pick(make)()
        // What the drive refuses is no part of a run that applied
        if ((await h.run(next.command, next.arguments)).ok) commands.push(next)
      }
      expect(await describeWasiProcV3Writes(h.cas, 'any', context, { commands }, all), JSON.stringify(commands)).toEqual(await drive(h.cas, { drive: h.state()! }))
    }
  }, 60_000)

  it('names content that is missing, and refuses a command it does not know', async () => {
    const h = await vfsHarness(), nowhere = casRef('d'.repeat(64)), written = (args: Record<string, JsonValue>, command = 'writeFile') =>
      describeWasiProcV3Writes(h.cas, 'any', { drive: null }, { commands: [{ command, arguments: { path: '/x', ...args } }] }, ['/x'])
    await expect(written({ casRef: nowhere })).rejects.toMatchObject({ hash: 'd'.repeat(64) })
    await expect(written({ pageRoot: nowhere })).rejects.toMatchObject({ hash: 'd'.repeat(64) })
    await expect(written({}, 'append')).rejects.toMatchObject({ code: 'WASI_PROC_V3_WRITES_INVALID' })
    await expect(written({})).rejects.toMatchObject({ code: 'WASI_PROC_V3_WRITES_INVALID' })
  })
})

describe('what has changed on a drive since it had another tree (`changed`)', () => {
  interface Changed { readonly treeRoot: string | null; readonly changed: readonly string[] | null; readonly more: boolean }
  const list = (files: readonly string[], content: string, ref: string): Files => files.map(path => [path, ref, content.length])

  it('names the paths below a directory, or itself and what is in it, up to a limit', async () => {
    const h = await vfsHarness(), root = () => h.query<string>('treeRoot'), changed = async (since: string | null, paths: readonly string[], limit?: number) => h.query<Changed>('changed', { since, paths, ...(limit === undefined ? {} : { limit }) })
    expect(await changed(null, ['/'])).toEqual({ treeRoot: null, changed: [], more: false })
    for (const path of ['/a/f', '/a/s/g', '/a-b', '/b/f', '/a/s/t/h']) expect((await h.run('writeFile', { path, text: 'x' })).ok).toBe(true)
    const from = await root()
    expect(await changed(from, ['/'])).toEqual({ treeRoot: from, changed: [], more: false })
    expect((await changed(null, ['/a'])).changed).toEqual(['/a', '/a/f', '/a/s'])
    expect((await changed(null, [''])).changed).toEqual(['/', '/a', '/a-b', '/b'])
    expect((await changed(null, ['/a/', '/b/'])).changed).toEqual(['/a', '/a/f', '/a/s', '/a/s/g', '/a/s/t', '/a/s/t/h', '/b', '/b/f'])

    await h.run('writeFile', { path: '/a/s/g', text: 'y' })
    await h.run('delete', { path: '/a/s/t' })
    await h.run('writeFile', { path: '/a-b', text: 'y' })
    await h.run('chmod', { path: '/b/f', mode: 0o600 })
    const now = await root()
    expect(await changed(from, ['/a/'])).toEqual({ treeRoot: now, changed: ['/a/s/g', '/a/s/t', '/a/s/t/h'], more: false })
    expect((await changed(from, ['/a'])).changed).toEqual([])
    expect((await changed(from, ['/a/s'])).changed).toEqual(['/a/s/g', '/a/s/t'])
    expect((await changed(from, ['/b', '/a/s/', '/a'])).changed).toEqual(['/b/f', '/a/s/g', '/a/s/t', '/a/s/t/h'])
    expect(await changed(from, ['/a/'], 1)).toEqual({ treeRoot: now, changed: ['/a/s/g'], more: true })
    expect(await changed(from, ['/a/', '/a/s'], 3)).toEqual({ treeRoot: now, changed: ['/a/s/g', '/a/s/t', '/a/s/t/h'], more: false })
    // What is asked in no such form
    for (const bad of [{ since: from }, { since: from, paths: ['a'] }, { since: 'x', paths: ['/a'] }]) expect(await h.query('changed', bad)).toBeNull()
  })

  it('reads the nodes that differ, and passes over what changed further below', async () => {
    const h = await vfsHarness(), content = 'x', files = Array.from({ length: 20_000 }, (_, i) => `d${String(i % 200).padStart(3, '0')}/s/f${String(i).padStart(5, '0')}`).sort()
    const blob = (text: string) => putBlobDag(h.cas, utf8(text), 'public').then(({ hash }) => casRef(hash))
    expect((await h.run('writeTree', { path: '/a', tree: await putFileList(h.cas, list(files, content, await blob(content))) })).ok).toBe(true)
    const from = await h.query<string>('treeRoot')
    await h.run('writeFile', { path: '/elsewhere', text: 'y' })
    const cost = async (paths: readonly string[], limit = 64) => ({ ...await h.query<Changed>('changed', { since: from, paths, limit }), nodes: h.nodesRead() })
    const beside = await cost(['/a/'])
    expect(beside.changed).toEqual([])
    expect(beside.nodes).toBeLessThan(30)
    await h.run('writeTree', { path: '/a', tree: await putFileList(h.cas, list(files, 'yy', await blob('yy'))) })
    await h.run('writeFile', { path: '/a/z', text: 'z' })
    expect(await cost(['/a/'], 1)).toMatchObject({ changed: ['/a/d000/s/f00000'], more: true })
    expect((await cost(['/a/'], 1)).nodes).toBeLessThan(40)
    // Each of the 200 directories has another content, and is the same as it was
    expect((await cost(['/a'])).changed).toEqual(['/a/z'])
  })

  it('says to who asks this device that the older tree is gone, and to a program that it is missing', async () => {
    const h = await vfsHarness()
    await h.run('writeFile', { path: '/a', text: 'x' })
    const treeRoot = await h.query<string>('treeRoot'), since = casRef('ab'.repeat(32))
    expect(await h.query('changed', { since, paths: ['/'] }, true)).toEqual({ treeRoot, changed: null, more: false })
    await expect(h.query('changed', { since, paths: ['/'] })).rejects.toMatchObject({ hash: 'ab'.repeat(32) })
  })
})
