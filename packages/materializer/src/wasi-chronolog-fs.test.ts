import { describe, expect, it } from 'vitest'
import { base64ToBytes, decodeUtf8, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import {
  CasContentInvalidError, casRef, ContentAddressedStore, contentListNodes, contentListText, parseCasRef, encodeTreeNode, MemoryBytesStore, MerklePageFile, putBlobDag, readBlobDag,
} from '@chronolog/records'
import { parseJson } from './guest-memory.js'
import { chronologDeviceWrite, type ChronologDeviceFd } from './wasi-chronolog-device.js'
import { putStagedContent, type StagedContent } from './paged-file.js'
import { ChronologFs } from './wasi-chronolog-fs.js'
import { executeWasiProcV3, validateWasiProcV3Reads, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor } from './wasi-proc-v3.js'

function createMemoryCas(): ContentAddressedStore {
  return new ContentAddressedStore({ store: new MemoryBytesStore() })
}

const publicRef = async (cas: ContentAddressedStore, bytes: Uint8Array): Promise<JsonValue> =>
  ({ profile: 'chronolog-blob-v2', visibility: 'public', hash: (await putBlobDag(cas, bytes, 'public')).hash, bytes: bytes.byteLength, mediaType: 'x/y' })
/** The directory with the content `text`, which links what `value` names. */
const putDirectory = async (cas: ContentAddressedStore, text: string, value: unknown = null): Promise<string> => {
  const { root, nodes } = contentListNodes(await publicRef(cas, utf8(text)), value)
  await putStagedContent(cas, nodes, 'public')
  return casRef(root)
}
const putTree = async (cas: ContentAddressedStore, entries: readonly JsonValue[]): Promise<string> => putDirectory(cas, JSON.stringify({ format: 'chronolog-source-tree/v2', entries }), entries)
const readDirectory = async (cas: ContentAddressedStore, ref: string): Promise<{ format: string; entries: [name: string, mode: string, sha: string, ref: JsonValue][] }> => {
  const text = contentListText((await cas.get(parseCasRef(ref), 'public'))!) as { hash: string }
  return JSON.parse(decodeUtf8((await readBlobDag(cas, text.hash, 'public'))!)) as never
}

describe('ChronologFs unified POSIX / Plan 9 namespace', () => {
  it('mounts /src read-write and flushes deterministic Git commits compatible with chronolog/source', async () => {
    const cas = createMemoryCas()
    const helloBytes = utf8('console.log("v1")\n')
    const root = await putTree(cas, [['index.mjs', '100644', 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391', await publicRef(cas, helloBytes)]])
    const headSha = '1'.repeat(40)

    const staged: Record<string, { command: string; arguments: JsonValue }[]> = {}
    const fs = new ChronologFs({
      cas,
      partition: 'public',
      timeMs: 1_700_000_000_000,
      queriesLog: true,
      askTopic(topic, query) {
        if (topic === '$topics') return { value: ['source', 'vfs'] }
        if (topic === 'source') {
          const q = query as Record<string, JsonValue>
          if (q?.kind === 'summary') return { value: { defaultBranch: 'main', head: headSha, refCount: 1, commitCount: 1 } }
          if (q?.kind === 'refs') return { value: { defaultBranch: 'main', refs: [{ name: 'refs/heads/main', sha: headSha, opId: 'op1' }] } }
          if (q?.kind === 'commits') {
            return {
              value: {
                commits: [{
                  sha: headSha,
                  files: 1,
                  bytes: helloBytes.byteLength,
                  treeRef: root,
                }],
              },
            }
          }
        }
        return { value: null }
      },
      canWrite: t => t === 'source',
      stageWrite: (topic, command, args) => { (staged[topic] ??= []).push({ command, arguments: args }); return true },
      charge: () => {},
      isAdmittedCas: () => false,
    })

    // Read existing /src tree, file, .meta.json, and .branches/main
    const rootList = fs.readdir('/src')
    expect(rootList?.map(e => e.name)).toEqual(['.branches', '.meta.json', 'index.mjs'])
    const st = fs.stat('/src/index.mjs')
    expect(st?.kind).toBe('file')
    expect(st?.size).toBe(helloBytes.byteLength)
    const buf = new Uint8Array(st!.size)
    st!.reader!.readInto(0, buf)
    expect(decodeUtf8(buf)).toBe('console.log("v1")\n')
    expect(fs.readdir('/src/.branches')?.map(e => e.name)).toEqual(['main'])
    expect(fs.stat('/src/.branches/main/index.mjs')?.size).toBe(helloBytes.byteLength)

    // Edit existing file + create new file in a subdirectory
    expect(fs.mkdir('/src/lib')).toBe(0)
    expect(fs.writeFile('/src/lib/util.mjs', utf8('export const x = 42;\n'))).toBe(0)
    expect(fs.writeFile('/src/index.mjs', utf8('import { x } from "./lib/util.mjs"; console.log(x);\n'))).toBe(0)

    const blobs: StagedContent[] = []
    await fs.flushWrites(blobs)
    expect(staged['source']?.length).toBe(1)
    const push = staged['source']![0]!
    expect(push.command).toBe('push')
    const pushArgs = push.arguments as Record<string, unknown>
    expect(pushArgs.ref).toBe('refs/heads/main')
    expect(pushArgs.expectedOldSha).toBe(headSha)
    const commits = pushArgs.commits as Array<Record<string, unknown>>
    expect(commits.length).toBe(1)
    expect(commits[0]!.files).toBe(2)
    expect(decodeUtf8(base64ToBytes(commits[0]!.raw as string))).toContain(`parent ${headSha}\n`)
    // Store emitted blobs into CAS and verify the new root tree decodes cleanly
    for (const b of blobs) await putStagedContent(cas, b, 'public')
    const newRoot = await readDirectory(cas, commits[0]!.treeRef as string)
    expect(newRoot.format).toBe('chronolog-source-tree/v2')
    expect(newRoot.entries.map((e: unknown[]) => e[0])).toEqual(['index.mjs', 'lib'])
  })

  it('mounts /db with zero-copy MerklePageFile SQLite, JSONL/CSV table views, and writable /db/exec', async () => {
    const cas = createMemoryCas()
    // Build a real 4 KiB MerklePageFile with SQLite magic header
    const pageFile = new MerklePageFile({
      dbRoot: null, cas, partition: 'public', pageSize: 4096,
      onMissingCas: (h) => { throw new Error(`missing:${h}`) },
    })
    const header = new Uint8Array(4096)
    header.set(utf8('SQLite format 3\0'), 0)
    header[18] = 1
    header[19] = 1
    pageFile.writeFrom(0, header)
    const dbRootHash = pageFile.commit()
    const dbRootRef = casRef(dbRootHash)

    const staged: Record<string, { command: string; arguments: JsonValue }[]> = {}
    const fs = new ChronologFs({
      cas,
      partition: 'public',
      timeMs: 1_700_000_000_000,
      queriesLog: true,
      askTopic(topic, query) {
        if (topic === '$topics') return { value: ['db', 'wm'] }
        if (topic === 'db') {
          const q = query as Record<string, JsonValue>
          if (q?.query === 'schema') {
            return {
              value: {
                dbRoot: dbRootRef,
                schemaVersion: 1,
                policies: {},
                tables: [{ name: 'tasks', type: 'table', columns: ['id', 'title'] }],
                objects: [{ type: 'table', name: 'tasks', sql: 'CREATE TABLE tasks (id INT, title TEXT)' }],
              },
            }
          }
          if (q?.query === 'sql') {
            return {
              value: {
                columns: ['id', 'title'],
                rows: [[1, 'Unify Chronolog'], [2, 'Ship Plan 9 FS']],
              },
            }
          }
          if (q?.query === 'audit') return { value: { entries: [{ op: 'op1', table: 'tasks' }] } }
          if (q?.query === 'conflicts') return { value: { conflicts: [] } }
        }
        return { value: null }
      },
      canWrite: t => t === 'db',
      stageWrite: (topic, command, args) => { (staged[topic] ??= []).push({ command, arguments: args }); return true },
      charge: () => {},
      isAdmittedCas: () => false,
    })

    // Root /db listing includes main.sqlite, db.sqlite, db/, exec
    expect(fs.readdir('/db')?.map(e => e.name)).toEqual(['db', 'db.sqlite', 'exec', 'main.sqlite'])

    // Demand-paged MerklePageFile read at /db/main.sqlite
    const dbStat = fs.stat('/db/main.sqlite')
    expect(dbStat?.kind).toBe('file')
    expect(dbStat?.size).toBe(4096)
    const magic = new Uint8Array(16)
    dbStat!.reader!.readInto(0, magic)
    expect(decodeUtf8(magic)).toBe('SQLite format 3\0')

    // Schema SQL, JSONL, CSV views
    expect(decodeUtf8(fs.stat('/db/db/schema.sql')!.bytes!)).toContain('CREATE TABLE tasks')
    expect(fs.readdir('/db/db/tables')?.map(e => e.name)).toEqual(['tasks.csv', 'tasks.jsonl'])
    expect(decodeUtf8(fs.stat('/db/db/tables/tasks.jsonl')!.bytes!)).toBe(
      '{"id":1,"title":"Unify Chronolog"}\n{"id":2,"title":"Ship Plan 9 FS"}\n',
    )
    expect(decodeUtf8(fs.stat('/db/db/tables/tasks.csv')!.bytes!)).toBe(
      'id,title\n1,Unify Chronolog\n2,Ship Plan 9 FS\n',
    )

    // Writable Plan 9 /db/exec stages atomic SQL statements
    expect(fs.writeFile('/db/exec', utf8('INSERT INTO tasks VALUES (3, "Done"); UPDATE tasks SET title = "Shipped" WHERE id = 3;'))).toBe(0)
    expect(staged['db']).toEqual([{
      command: 'exec',
      arguments: {
        statements: [
          { sql: 'INSERT INTO tasks VALUES (3, "Done")', params: [] },
          { sql: 'UPDATE tasks SET title = "Shipped" WHERE id = 3', params: [] },
        ],
      },
    }])
  })

  it('mounts /www, /proc, and /sys (topics + writable ctl + admitted CAS)', async () => {
    const cas = createMemoryCas()
    const htmlBytes = utf8('<!doctype html><title>Live</title>')
    const htmlBlob = await putBlobDag(cas, htmlBytes, 'public')
    const treeNode = encodeTreeNode({ format: 'chronolog-tree/v1', entries: { 'index.html': casRef(htmlBlob.hash) } })
    const treeHash = await cas.put(treeNode.bytes, treeNode.links, 'public')
    const secretBlob = await putBlobDag(cas, utf8('secret-bytes'), 'public')

    const staged: Record<string, { command: string; arguments: JsonValue }[]> = {}
    const admitted = new Set<string>([htmlBlob.hash])
    const fs = new ChronologFs({
      cas,
      partition: 'public',
      timeMs: 1_700_000_000_000,
      queriesLog: true,
      askTopic(topic, _query) {
        if (topic === '$topics') return { value: ['$publications', 'os/desktop', 'proc-tree', 'wm'] }
        if (topic === '$publications') {
          return {
            value: {
              defaultBranch: 'main',
              branches: [{ name: 'main', revision: 7, current: { treeRoot: casRef(treeHash), entry: 'index.html' } }],
            },
          }
        }
        if (topic === 'proc-tree') {
          return { value: { procs: { p1: { pid: 'p1', status: 'running', args: ['python3', '-i'], stdout: '>>> ' } } } }
        }
        if (topic === 'wm') return { value: { windows: { w1: { id: 'w1', kind: 'terminal' } } } }
        if (topic === 'os/desktop') return { value: { commands: 5 } }
        return { value: null }
      },
      canWrite: t => t === 'wm',
      stageWrite: (topic, command, args) => { (staged[topic] ??= []).push({ command, arguments: args }); return true },
      charge: () => {},
      isAdmittedCas: h => admitted.has(h),
    })

    // /www
    expect(fs.readdir('/www')?.map(e => e.name)).toEqual(['.branches', '.meta.json', 'index.html'])
    const idxStat = fs.stat('/www/index.html')
    const idxBuf = new Uint8Array(idxStat!.size)
    idxStat!.reader!.readInto(0, idxBuf)
    expect(decodeUtf8(idxBuf)).toBe('<!doctype html><title>Live</title>')

    // /proc
    expect(fs.readdir('/proc')?.map(e => e.name)).toEqual(['self', 'p1'])
    expect(decodeUtf8(fs.stat('/proc/p1/cmdline')!.bytes!)).toBe('python3 -i\n')
    expect(decodeUtf8(fs.stat('/proc/p1/stdout')!.bytes!)).toBe('>>> ')

    // /sys/topics + /sys/topics/wm/ctl + /sys/cas admission guard
    expect(JSON.parse(decodeUtf8(fs.stat('/sys/topics/wm.json')!.bytes!))).toEqual({ windows: { w1: { id: 'w1', kind: 'terminal' } } })
    expect(JSON.parse(decodeUtf8(fs.stat('/sys/topics/os/desktop/state.json')!.bytes!))).toEqual({ commands: 5 })
    expect(fs.writeFile('/sys/topics/wm/ctl', utf8('{"command":"setDesktopMeta","arguments":{"name":"Plan 9"}}\n'))).toBe(0)
    expect(staged['wm']).toEqual([{ command: 'setDesktopMeta', arguments: { name: 'Plan 9' } }])
    // Unauthorized topic ctl refuses with EACCES (2)
    expect(fs.writeFile('/sys/topics/os/desktop/ctl', utf8('{"command":"run","arguments":{}}\n'))).toBe(2)

    // Admitted CAS readable, unadmitted CAS hidden
    const casStat = fs.stat(`/sys/cas/${htmlBlob.hash}`)
    expect(casStat?.size).toBe(htmlBytes.byteLength)
    expect(fs.stat(`/sys/cas/${secretBlob.hash}`)).toBeNull()
  })

  it('integrates into executeWasiProcV3 with full validateWasiProcV3Reads parity', async () => {
    const cas = createMemoryCas()
    // Minimal WASI module that opens `/sys/topics/wm.json` via path_open and exits with its byte length (low byte)
    // Using Wat-free tiny hand-encoded WASI binary that calls path_filestat_get(3, 0, "/sys/topics/wm.json", 19, 256)
    // and writes its size to stdout (fd 1) — let's test via `DemandVfs` + `validateWasiProcV3Reads` using a tiny WASI module.
    const pathStr = '/sys/topics/wm.json'
    const strBytes = utf8(pathStr)
    const str = (s: string) => [...utf8(s)]
    const uleb = (n: number) => {
      const out: number[] = []
      do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; out.push(b) } while (n)
      return out
    }
    const sec = (id: number, body: number[]) => [id, ...uleb(body.length), ...body]
    const vec = (items: number[][]) => [...uleb(items.length), ...items.flat()]
    // Imports:
    // 0: wasi_snapshot_preview1.path_filestat_get(i32, i32, i32, i32, i32) -> i32
    // 1: wasi_snapshot_preview1.proc_exit(i32) -> ()
    // Export: memory, _start
    // _start: rc = path_filestat_get(3, 0, 1024, strBytes.length, 2048); if rc != 0 proc_exit(rc); proc_exit(i32.load(2048 + 32))
    const codeBody = [
      0x00, // 0 locals
      0x41, 0x03, // dirfd = 3 ('/')
      0x41, 0x00, // flags = 0
      0x41, ...uleb(1024), // pathPtr
      0x41, ...uleb(strBytes.length), // pathLen
      0x41, ...uleb(2048), // outPtr
      0x10, 0x00, // call path_filestat_get
      0x04, 0x40, // if rc != 0
      0x41, 0x7f, // exit 127
      0x10, 0x01,
      0x0b, // end
      0x41, ...uleb(2048 + 32), // filestat.size offset (u64 low u32)
      0x28, 0x02, 0x00, // i32.load
      0x10, 0x01, // proc_exit(size)
      0x0b, // end func
    ]
    const wasm = new Uint8Array([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      ...sec(1, vec([
        [0x60, 5, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f], // type 0: path_filestat_get
        [0x60, 1, 0x7f, 0], // type 1: proc_exit
        [0x60, 0, 0], // type 2: _start
      ])),
      ...sec(2, vec([
        [...uleb(22), ...str('wasi_snapshot_preview1'), ...uleb(17), ...str('path_filestat_get'), 0x00, 0],
        [...uleb(22), ...str('wasi_snapshot_preview1'), ...uleb(9), ...str('proc_exit'), 0x00, 1],
      ])),
      ...sec(3, vec([[2]])), // func 2 -> type 2
      ...sec(5, vec([[0x00, 0x01]])), // 1 memory page
      ...sec(7, vec([
        [...uleb(6), ...str('memory'), 0x02, 0],
        [...uleb(6), ...str('_start'), 0x00, 2],
      ])),
      ...sec(10, vec([[...uleb(codeBody.length), ...codeBody]])),
      ...sec(11, vec([[0x00, 0x41, ...uleb(1024), 0x0b, ...uleb(strBytes.length), ...strBytes]])),
    ])

    const prog = await putBlobDag(cas, wasm, 'public')
    const descriptor: WasiProcV3Descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      program: casRef(prog.hash),
      queriesLog: true,
      maxMemoryBytes: 16 * 1024 * 1024,
      maxFuel: 10_000_000,
    }
    let wmState: JsonValue = { name: 'Alpha' }
    const queryTopic = async (topic: string, _query: JsonValue) => {
      if (topic === '$topics') return { value: ['wm'] as JsonValue }
      if (topic === 'wm') return { value: wmState }
      return { value: null }
    }
    const res = await executeWasiProcV3({
      cas,
      descriptor,
      inputs: { args: ['probe'], cwd: '/', timeMs: 1000, intentId: 'a'.repeat(64) },
      context: {},
      partition: 'public',
      queryTopic,
    })
    const expectedLen = utf8(JSON.stringify(wmState, null, 2) + '\n').byteLength
    expect((res.output as { exitCode: number }).exitCode).toBe(expectedLen)
    expect(res.reads.pure).toBe(false)
    expect(res.reads.log.some(r => r.topic === 'wm')).toBe(true)

    // Parity: read-set validates true while wmState unchanged, false after wmState mutates!
    expect(await validateWasiProcV3Reads(cas, 'public', {}, res.reads as unknown as JsonValue, queryTopic)).toBe(true)
    wmState = { name: 'Beta-Changed' }
    expect(await validateWasiProcV3Reads(cas, 'public', {}, res.reads as unknown as JsonValue, queryTopic)).toBe(false)

    // Large topic state (> 64 KiB MAX_EVENT_BYTES, e.g. wm with multiple windows/keys) must not fault with "JSON payload is too large".
    wmState = { name: 'LargeWM', blob: 'x'.repeat(80_000) }
    const largeRes = await executeWasiProcV3({
      cas,
      descriptor,
      inputs: { args: ['probe'], cwd: '/', timeMs: 1001, intentId: 'b'.repeat(64) },
      context: {},
      partition: 'public',
      queryTopic,
    })
    const expectedLargeLen = utf8(JSON.stringify(wmState, null, 2) + '\n').byteLength
    expect((largeRes.output as { exitCode: number }).exitCode).toBe(expectedLargeLen)
    expect(await validateWasiProcV3Reads(cas, 'public', {}, largeRes.reads as unknown as JsonValue, queryTopic)).toBe(true)
    wmState = { name: 'LargeWM', blob: 'y'.repeat(80_000) }
    expect(await validateWasiProcV3Reads(cas, 'public', {}, largeRes.reads as unknown as JsonValue, queryTopic)).toBe(false)
  })

  it('treats same-path rename as a POSIX no-op and skips no-op /src flush commits', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const helloBytes = utf8('hello world\n')
    const treeRef = await putTree(cas, [['hello.txt', '100644', '3b18e512dba79e4c8300dd08aeb37f8e728b8dad', await publicRef(cas, helloBytes)]])
    const headSha = '1'.repeat(40)
    const staged: { topic: string; command: string; args: JsonValue }[] = []
    const fs = new ChronologFs({
      cas,
      partition: 'public',
      timeMs: 1700000000000,
      queriesLog: true,
      askTopic: (topic, query) => {
        if (topic === '$topics') return { value: ['source'] }
        const q = query as { kind?: string }
        if (topic === 'source' && q?.kind === 'summary') return { value: { defaultBranch: 'main', head: headSha } }
        if (topic === 'source' && q?.kind === 'commits') return { value: { commits: [{ sha: headSha, treeRef }] } }
        return { value: null }
      },
      canWrite: topic => topic === 'source',
      stageWrite: (topic, command, args) => { staged.push({ topic, command, args }); return true },
      charge: () => {},
      isAdmittedCas: () => false,
    })

    // Same-path rename must preserve file and not delete it
    expect(fs.rename('/src/hello.txt', '/src/hello.txt')).toBe(0)
    expect(fs.stat('/src/hello.txt')?.kind).toBe('file')

    // Create + unlink temporary file leaves tree identical to base -> flushWrites skips no-op commit
    expect(fs.writeFile('/src/temp.txt', utf8('scratch'))).toBe(0)
    expect(fs.unlink('/src/temp.txt')).toBe(0)
    const blobs: StagedContent[] = []
    await fs.flushWrites(blobs)
    expect(staged).toHaveLength(0)
    expect(blobs).toHaveLength(0)
  })
})

describe('a repository in /src', () => {
  const HEAD = '1'.repeat(40)
  type Entry = [name: string, mode: string, sha: string, ref: JsonValue]
  const open = async (make: (put: (bytes: Uint8Array) => Promise<JsonValue>, tree: (entries: Entry[]) => Promise<JsonValue>, dir: (text: string, value?: unknown) => Promise<JsonValue>) => Promise<JsonValue>, files = 0) => {
    const cas = createMemoryCas()
    const treeRef = await make(bytes => publicRef(cas, bytes), entries => putTree(cas, entries), (text, value) => putDirectory(cas, text, value))
    const pushes: { commits: [{ treeRef: string; files: number; bytes: number }] }[] = []
    let charged = 0
    const fs = new ChronologFs({
      cas, partition: 'public', timeMs: 0, queriesLog: true, charge: bytes => { charged += bytes }, canWrite: () => true, isAdmittedCas: () => false,
      askTopic: (topic, query) => ({ value: topic === '$topics' ? ['source'] : (query as { kind: string }).kind === 'summary' ? { defaultBranch: 'main', head: HEAD } : { commits: [{ sha: HEAD, treeRef, files, bytes: 10 }] } }),
      stageWrite: (_topic, _command, args) => { pushes.push(args as never); return true },
    })
    /** The commit of what was written: its totals, and the entries of each of its directories that is a tree. */
    const commit = async () => {
      const blobs: StagedContent[] = []
      await fs.flushWrites(blobs)
      for (const blob of blobs) await putStagedContent(cas, blob, 'public')
      const made = pushes.pop()?.commits[0]
      if (made === undefined) return undefined
      const dirs: Record<string, Entry[]> = {}
      const walk = async (ref: string, path: string): Promise<void> => {
        dirs[path] = (await readDirectory(cas, ref)).entries
        for (const [name, mode, , child] of dirs[path]) if (mode === '40000') await walk(child as string, `${path}${name}/`)
      }
      await walk(made.treeRef, '/')
      return { files: made.files, bytes: made.bytes, dirs, stored: blobs.length }
    }
    return { fs, commit, charged: () => charged }
  }
  const SHA = 'a'.repeat(40)

  it('writes directories as Git does, keeps a submodule, and counts its files', async () => {
    const { fs, commit } = await open(async (put, tree) => tree([
      ['a', '40000', SHA, await tree([['one', '100644', SHA, await put(utf8('1234'))], ['two', '100755', SHA, await put(utf8('123456'))]])], ['sub', '160000', SHA, null],
    ]), 2)
    expect(fs.readdir('/src/sub')).toEqual([])
    expect(fs.writeFile('/src/a.x', utf8('xyz'))).toBe(0)
    expect(fs.mkdir('/src/new')).toBe(0)
    expect(fs.writeFile('/src/new/f', utf8('f'))).toBe(0)
    expect(fs.unlink('/src/a/one')).toBe(0)
    const made = (await commit())!
    // `a` sorts as `a/`, after `a.x`
    expect(made.dirs['/']!.map(([name, mode]) => [name, mode])).toEqual([['a.x', '100644'], ['a', '40000'], ['new', '40000'], ['sub', '160000']])
    expect(made.dirs['/']![3]).toEqual(['sub', '160000', SHA, null])
    expect(made.dirs['/a/']!.map(([name]) => name)).toEqual(['two'])
    expect(made).toMatchObject({ files: 3, bytes: 10 - 4 + 3 + 1 })
  })

  it('files and directories may have any name an object has a field of its own for', async () => {
    const { fs, commit } = await open(async (put, tree) => tree([
      ['__proto__', '100644', SHA, await put(utf8('old'))], ['constructor', '40000', SHA, await tree([['prototype', '100644', SHA, await put(utf8('kept'))]])],
    ]), 2)
    expect(fs.readdir('/src')!.map(({ name }) => name).filter(name => !name.startsWith('.'))).toEqual(['__proto__', 'constructor'])
    expect(fs.stat('/src/hasOwnProperty')).toBeNull()
    expect([fs.mkdir('/src/toString'), fs.writeFile('/src/__proto__', utf8('new text')), fs.writeFile('/src/toString/__proto__', utf8('x')), fs.writeFile('/src/constructor/valueOf', utf8('y'))]).toEqual([0, 0, 0, 0])
    const made = (await commit())!
    const names = Object.entries(made.dirs).map(([dir, entries]) => [dir, entries.map(([name]) => name)])
    expect(names).toEqual([['/', ['__proto__', 'constructor', 'toString']], ['/constructor/', ['prototype', 'valueOf']], ['/toString/', ['__proto__']]])
    expect(made.files).toBe(4)
  })

  it('stores only the directories on the way to a change, and nothing for none', async () => {
    const { fs, commit, charged } = await open(async (put, tree) => tree(await Promise.all(Array.from({ length: 50 }, async (_, i): Promise<Entry> =>
      [`d${i}`, '40000', SHA, await tree([['deep', '40000', SHA, await tree([['f', '100644', SHA, await put(utf8(`${i}`))]])]])]))), 50)
    expect(fs.writeFile('/src/d7/deep/tmp', utf8('t'))).toBe(0)
    expect(fs.unlink('/src/d7/deep/tmp')).toBe(0)
    expect(await commit()).toBeUndefined()
    const read = charged()
    expect(fs.writeFile('/src/d7/deep/g', utf8('g'))).toBe(0)
    const made = (await commit())!
    // The file, and the text and the node of /, /d7 and /d7/deep
    expect([made.files, made.stored, charged()]).toEqual([51, 7, read])
  })

  it('a directory that contradicts itself fails to be read, and can be removed and made again', async () => {
    for (const bad of ['no tree', '{"format":"other"}', `{"format":"chronolog-source-tree/v2","entries":[["..","100644","${SHA}",{"hash":"${'0'.repeat(64)}"}]]}`,
      `{"format":"chronolog-source-tree/v2","entries":[["a","100644","${SHA}",null]]}`, `{"format":"chronolog-source-tree/v2","entries":[["a","40000","${SHA}",{"hash":"${'0'.repeat(64)}"}]]}`, `{"format":"chronolog-source-tree/v2","entries":[["a","100644","${SHA}",{"hash":"${'0'.repeat(64)}"}]]}`,
      `{"format":"chronolog-source-tree/v2","entries":[["a","100644","${SHA}",{"profile":"chronolog-blob-v2","hash":"${'0'.repeat(64)}"}]]}`]) {
      const { fs, commit } = await open(async (put, tree, dir) => tree([['bad', '40000', SHA, await dir(bad)], ['good', '100644', SHA, await put(utf8('ok'))]]), 1)
      expect(() => fs.readdir('/src/bad')).toThrow(CasContentInvalidError)
      expect(() => fs.stat('/src/bad/a')).toThrow(CasContentInvalidError)
      expect(fs.readdir('/src')!.map(e => e.name)).toContain('good')
      expect(fs.rmdir('/src/bad')).toBe(0)
      expect(fs.mkdir('/src/bad')).toBe(0)
      expect(fs.writeFile('/src/bad/again', utf8('now'))).toBe(0)
      const { dirs } = (await commit())!
      expect(Object.entries(dirs).map(([dir, entries]) => [dir, entries.map(([name, mode]) => `${mode} ${name}`)])).toEqual([['/', ['40000 bad', '100644 good']], ['/bad/', ['100644 again']]])
    }
  })

  it('a directory of many files is read and changed as one of a few', async () => {
    const names = Array.from({ length: 300 }, (_, i) => `f${i}`)
    const { fs, commit } = await open(async (put, tree) => tree(await Promise.all(names.map(async (name): Promise<Entry> => [name, '100644', SHA, await put(utf8(name))]))), 300)
    expect(fs.readdir('/src')!.filter(e => e.name.startsWith('f'))).toHaveLength(300)
    expect(fs.writeFile('/src/new', utf8('new'))).toBe(0)
    const { dirs, files } = (await commit())!
    expect([files, dirs['/']!.length]).toEqual([301, 301])
  })

  it('a directory with a file it does not link cannot be read, however many it links', async () => {
    for (const more of [0, 300]) {
      const { fs } = await open(async (put, tree, dir) => {
        const entries = await Promise.all(Array.from({ length: more }, async (_, i): Promise<Entry> => [`f${i}`, '100644', SHA, await put(utf8(`${i}`))]))
        return tree([['lib', '40000', SHA, await dir(JSON.stringify({ format: 'chronolog-source-tree/v2', entries: [...entries, ['lost', '100644', SHA, await put(utf8('lost'))]] }), entries)]])
      }, more + 1)
      expect(fs.readdir('/src')!.map(e => e.name)).toContain('lib')
      expect(() => fs.readdir('/src/lib')).toThrow(CasContentInvalidError)
    }
  })

  it('a repository that answers with an error is no empty one', async () => {
    const pushed: JsonValue[] = []
    const fs = new ChronologFs({
      cas: createMemoryCas(), partition: 'public', timeMs: 0, queriesLog: true, charge: () => {}, canWrite: () => true, isAdmittedCas: () => false,
      askTopic: topic => topic === '$topics' ? { value: ['source'] } : { error: 'vm:fuel_exhausted' }, stageWrite: (_topic, _command, args) => { pushed.push(args); return true },
    })
    expect(fs.stat('/src')?.kind).toBe('dir')
    expect(() => fs.readdir('/src')).toThrow(CasContentInvalidError)
    expect(() => fs.writeFile('/src/new', utf8('x'))).toThrow(CasContentInvalidError)
    await fs.flushWrites([])
    expect(pushed).toEqual([])
  })

  it('a commit the log names and does not have is no empty repository', async () => {
    const { fs } = await open(() => Promise.resolve(null))
    expect(() => fs.writeFile('/src/new', utf8('x'))).toThrow(CasContentInvalidError)
  })
})

it('JSON of 100,000 levels is JSON no program passes, wherever it is written', () => {
  const deep = '['.repeat(100_000) + ']'.repeat(100_000)
  expect(() => parseJson(deep)).toThrow(SyntaxError)
  expect(parseJson('['.repeat(33) + ']'.repeat(33))).toHaveLength(1)
  expect(() => parseJson('['.repeat(34) + ']'.repeat(34))).toThrow(SyntaxError)
  expect(parseJson(JSON.stringify({ a: '['.repeat(100), b: '\\"[[' }))).toEqual({ a: '['.repeat(100), b: '\\"[[' })
  const fs = new ChronologFs({
    cas: createMemoryCas(), partition: 'public', timeMs: 0, queriesLog: true, charge: () => {}, canWrite: () => true, isAdmittedCas: () => false,
    askTopic: () => ({ value: ['db', 'wm'] }), stageWrite: () => { throw new Error('nothing to write') },
  })
  expect(fs.writeFile('/sys/topics/wm/ctl', utf8(`{"command":"set","arguments":${deep}}`))).toBe(28)
  expect(fs.writeFile('/db/db/exec', utf8(`{"statements":${deep}}`))).toBe(28)
  const fd: ChronologDeviceFd = { data: new Uint8Array(0), offset: 0 }
  chronologDeviceWrite(fd, utf8(`{"call":"log_query","topic":"wm","request":${'['.repeat(20_000)}${']'.repeat(20_000)}}\n`), () => { throw new Error('nothing to ask') })
  expect(decodeUtf8(fd.data)).toBe('{"error":"chronolog:invalid_request"}\n')
})
