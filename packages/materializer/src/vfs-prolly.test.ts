import { describe, expect, it } from 'vitest'
import { base64ToBytes, bytesToBase64, equalBytes, utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { PAGES_BUILTIN_ID, PROLLY_BUILTIN_ID } from './pages-bridge.js'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { contentResourceHashes } from '@chronolog/records'
import { STANDARD_MODULE_SOURCES } from './std-modules.js'

const LOG = 'a'.repeat(64)

/** A `chronolog/vfs` topic driven straight through the sandbox, one invocation per command. */
async function vfsHarness(options: { readonly maxFuel?: number; readonly cas?: ContentAddressedStore; readonly state?: JsonValue } = {}) {
  const cas = options.cas ?? new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports: Record<string, string> = {}
  for (const name of ['chronolog/vfs', 'chronolog/reducer', 'chronolog/schema']) {
    imports[name] = casRef(await cas.put(utf8(STANDARD_MODULE_SOURCES[name]!), [], 'public'))
  }
  const moduleRoots = Object.values(imports).map(ref => ref.slice('cas:sha256-'.length))
  const sandbox = new QuickJsSandbox()
  let state: JsonValue = options.state ?? null
  let seq = 0
  const reads = new Set<string>()
  const base = {
    imports,
    builtins: DEFAULT_RUNTIME_MANIFEST.builtins,
    moduleSpecifier: 'chronolog/vfs',
    exportName: 'default',
    logId: LOG,
    topics: {},
    config: { allowPublicWrite: true },
    executionState: null,
    publicOnly: true,
    cas,
    casPartition: 'public' as const,
    maxMemoryBytes: 256 * 1024 * 1024,
    maxFuel: options.maxFuel ?? 200_000,
    reportUsage: true,
    onCasRead: (hash: string) => { reads.add(hash) },
  }
  const run = async (command: string, args: Record<string, unknown>) => {
    seq++
    const opId = seq.toString(16).padStart(64, '0')
    const batch = cas.beginBatch()
    const res = await sandbox.invoke({
      ...base,
      method: 'reduce',
      state,
      payload: { command, arguments: args } as JsonValue,
      tx: { logId: LOG, opId, author: 'c'.repeat(64), authorTimestampMs: 1_700_000_000_000 + seq, operationId: opId },
      readOnly: false,
    })
    await cas.flushBatch(batch)
    if (!res.ok) return { ok: false as const, code: res.code, usage: res.usage }
    const out = res.value as { ok: boolean; code?: string; state?: JsonValue }
    if (out.ok === true) state = out.state ?? null
    return { ok: out.ok, code: out.code, usage: res.usage }
  }
  const query = async <T>(name: string, args: Record<string, unknown> = {}): Promise<T> => {
    const res = await sandbox.invoke({ ...base, method: 'query', state, payload: { query: name, arguments: args } as JsonValue, readOnly: true })
    if (!res.ok) throw new Error(`${res.code}:${'detail' in res ? String(res.detail) : ''}`)
    return res.value as T
  }
  const readFile = async (path: string): Promise<Uint8Array | null> => {
    const out = await query<{ base64?: string } | null>('readRange', { path })
    return out === null || out.base64 === undefined ? null : base64ToBytes(out.base64)
  }
  return { cas, sandbox, moduleRoots, run, query, readFile, reads, state: () => state }
}

describe('chronolog/vfs over chronolog:prolly + chronolog:pages', () => {
  it('pins pages@1 and prolly@1 by descriptor hash', () => {
    expect(DEFAULT_RUNTIME_MANIFEST.builtins['chronolog:pages']).toBe(PAGES_BUILTIN_ID)
    expect(DEFAULT_RUNTIME_MANIFEST.builtins['chronolog:prolly']).toBe(PROLLY_BUILTIN_ID)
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

  it('round-trips a 4 MB file through writeFile and readRange', async () => {
    const h = await vfsHarness()
    const big = new Uint8Array(4 * 1024 * 1024)
    for (let i = 0; i < big.length; i++) big[i] = (i * 31 + (i >>> 12)) & 0xff
    const write = await h.run('writeFile', { path: '/big.bin', base64: bytesToBase64(big) })
    expect(write.ok).toBe(true)
    const back = (await h.readFile('/big.bin'))!
    expect(back.byteLength).toBe(big.byteLength)
    expect(equalBytes(back, big)).toBe(true)
    const text = await h.query<{ text: string; length: number }>('readRange', { path: '/big.bin', offset: 10, length: 0, encoding: 'utf8' })
    expect(text).toMatchObject({ text: '', length: 0 })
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

  it('reopens a 64 KiB-page file without naming its page size', async () => {
    const h = await vfsHarness()
    expect((await h.run('writeFile', { path: '/wide.bin', text: 'head', pageSize: 65536 })).ok).toBe(true)
    expect((await h.run('append', { path: '/wide.bin', text: '-tail' })).ok).toBe(true)
    expect(await h.query('stat', { path: '/wide.bin' })).toMatchObject({ pageSize: 65536, size: 9 })
    expect(await h.query('readRange', { path: '/wide.bin', encoding: 'utf8' })).toMatchObject({ text: 'head-tail' })
    expect(await h.run('writeRange', { path: '/wide.bin', text: 'x', pageSize: 4096 })).toMatchObject({ ok: false, code: 'vfs:page_size_mismatch' })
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
