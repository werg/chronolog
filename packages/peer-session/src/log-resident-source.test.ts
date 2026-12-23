// A resident process that writes `/src` over several steps: what it wrote is one state of the
// repository, which it reads on in the next step and which lands when it ends.
import { afterEach, expect, it } from 'vitest'
import { compileWasmContinuation, putWasiProcV3Descriptor, putWasmContinuationProgram, seedStandardModules, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { bytesToBase64, utf8 } from '@chronolog/canonical'
import { casRef, contentListNodes, contentListText, encodeGitCommitPayload, MemoryBytesStore, parseCasRef, putBlobDag, sha1Hex } from '@chronolog/records'
import { wat } from '../../materializer/src/wasi-proc-v3-test-fixture.js'
import type { BlobReference } from './content-bytes.js'
import { LogApplicationSession } from './log-application.js'
import { LogService, createLog, createLogIdentity, generateEpochKey, groupEpoch } from './log-session.js'

const cleanup: (() => Promise<unknown>)[] = []
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close() })

/**
 * Reads a character at a time. `0` to `9` write the file of that name in `/src/lib`, `s` inserts a row
 * into the topic `db`, `q` ends the program, and any other prints whether `/src/lib/1` is there (`+` or `-`).
 */
const EDITOR = wat(`(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 64) (data (i32.const 64) "/src/lib/?") (data (i32.const 80) "/src/lib/1")
  (data (i32.const 256) "/db/db/exec") (data (i32.const 272) "INSERT INTO t VALUES (1);")
  (func $must (param i32) (if (local.get 0) (then (unreachable))))
  (func (export "_start")
    (drop (call $mkdir (i32.const 3) (i32.const 64) (i32.const 8)))
    (loop $next
      (i32.store (i32.const 0) (i32.const 73)) (i32.store (i32.const 4) (i32.const 1))
      (call $must (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 12)))
      (br_if $next (i32.eqz (i32.load (i32.const 12))))
      (if (i32.eq (i32.load8_u (i32.const 73)) (i32.const 113)) (then (return)))
      (if (i32.eq (i32.load8_u (i32.const 73)) (i32.const 115))
        (then
          (call $must (call $open (i32.const 3) (i32.const 0) (i32.const 256) (i32.const 11) (i32.const 0) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8)))
          (i32.store (i32.const 0) (i32.const 272)) (i32.store (i32.const 4) (i32.const 25))
          (call $must (call $write (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12)))
          (call $must (call $close (i32.load (i32.const 8))))
          (br $next)))
      (if (i32.le_u (i32.sub (i32.load8_u (i32.const 73)) (i32.const 48)) (i32.const 9))
        (then
          (call $must (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 10) (i32.const 9) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8)))
          (call $must (call $write (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12)))
          (call $must (call $close (i32.load (i32.const 8)))))
        (else
          (i32.store8 (i32.const 73) (select (i32.const 45) (i32.const 43) (call $stat (i32.const 3) (i32.const 0) (i32.const 80) (i32.const 10) (i32.const 128))))
          (call $must (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 12)))))
      (br $next))))`)

interface Commit { readonly sha: string; readonly parents: readonly string[]; readonly treeRef: string; readonly files: number }

async function page(sealed = false) {
  const group = 'a1'.repeat(32), key = generateEpochKey()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'os', isDefaultDomain: true, topics: ['proc', 'source', 'db'], ...(sealed ? { privacy: { content: { group } } } : {}) }],
    ...(sealed ? { initialGroups: [groupEpoch(group, key)] } : {}) })
  const open = async () => {
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    cleanup.push(() => app.close())
    if (sealed) app.session.setGroupKey(group, 1, key)
    await app.sync()
    return app
  }
  const app = await open(), std = await seedStandardModules(app.cas)
  const limits = { maxMemoryBytes: 4 << 20, stackMemoryBytes: 64 * 1024 }
  const program = await compileWasmContinuation(EDITOR, { ...limits, allowWasi: true })
  const descriptor = await putWasiProcV3Descriptor(app.cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxFuel: 50_000_000, maxMemoryBytes: limits.maxMemoryBytes, queriesLog: true,
    program: await putWasmContinuationProgram(app.cas, program, 'public'),
  })
  await app.session.publishContent([descriptor.slice(11)])
  const bind = (topic: string, name: string, more: object) => app.session.bindTopic({ domain: 'os', topic, module: std[`chronolog/${name}`]!, imports: std, ...more })
  expect(await bind('source', 'source', { exportName: 'sourceRepo' })).toMatchObject({ ok: true })
  expect(await bind('db', 'sql', {})).toMatchObject({ ok: true })
  expect(await bind('proc', 'proc-tree', { config: { derive: { descriptors: [descriptor] } } })).toMatchObject({ ok: true })
  await app.sync()
  const blob = async (bytes: Uint8Array) => sealed ? await app.content.put(bytes, { visibility: 'private', group, deduplicate: true, mediaType: 'application/octet-stream' }) : ({ profile: 'chronolog-blob-v2', visibility: 'public', hash: (await putBlobDag(app.cas, bytes, 'public')).hash, bytes: bytes.byteLength, mediaType: 'application/octet-stream' })
  /** A commit of `old/<name>` for each name. */
  const push = async (names: readonly string[], parent: string | null) => {
    const sha = (text: string) => sha1Hex(utf8(text)), text = names.join()
    const tree = async (entries: unknown) => {
      const { root, nodes } = contentListNodes(await blob(utf8(JSON.stringify({ format: 'chronolog-source-tree/v2', entries }))), entries)
      for (const node of nodes) await app.cas.put(node.bytes, node.links, 'public')
      return casRef(root)
    }
    const files = await Promise.all(names.map(async name => [name, '100644', sha(name), await blob(utf8(name))]))
    const old = await tree(files), root = await tree([['old', '40000', sha(text), old]])
    const who = { name: 'Dev', email: 'dev@example.com', timestampSec: 1_700_000_000 + (parent === null ? 0 : 100), tzOffset: '+0000' }
    const raw = encodeGitCommitPayload({ treeSha: sha(text), parents: parent === null ? [] : [parent], author: who, committer: who, message: text })
    const newSha = sha1Hex(new Uint8Array([...utf8(`commit ${raw.byteLength}\0`), ...raw]))
    await app.session.publishContent([parseCasRef(root)])
    const op = await app.submit({ updates: [{ topic: 'source', input: { action: 'push', ref: 'refs/heads/main', expectedOldSha: parent, newSha,
      commits: [{ sha: newSha, raw: bytesToBase64(raw), treeRef: root, files: names.length, bytes: 2 }] } }], ...(sealed ? { content: [parseCasRef(root)] } : {}) })
    expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
    return newSha
  }
  const base = await push(['a', 'b'], null)
  const commitBeside = () => push(['a'], base)
  expect(await (await app.write('db', 'migrate', { command: 'migrate', arguments: { statements: ['CREATE TABLE t (v INTEGER)'] } })).materialized()).toMatchObject({ outcome: 'accepted' })
  const rows = async (at = app) => (await at.query<{ rows: number[][] }>('db', { query: 'sql', arguments: { sql: 'SELECT v FROM t' } })).rows.length
  const step = async (command: string, input: object, at = app) => {
    await at.sync()
    const op = await at.submit({ updates: [
      { topic: 'proc', command, input: { command, arguments: { pid: 'editor', ...input } } },
    ] })
    expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
  }
  const start = () => step('spawn', { step: true, capabilities: { topicWrites: ['source', 'db'] } })
  const type = (data: string, at = app) => step('deliver', { data, step: true }, at)
  const commits = async (at = app, ref = 'refs/heads/main'): Promise<Commit[]> => (await at.query<{ commits: Commit[] }>('source', { kind: 'log', limit: 50, ref })).commits
  const textOf = async (ref: string, at: LogApplicationSession) => {
    const node = parseCasRef(ref)
    if (await at.cas.get(node) === null) await at.session.fetchContent([node], undefined, { links: false })
    return contentListText((await at.cas.get(node))!) as BlobReference
  }
  const files = async (commit: Commit, at = app): Promise<string[]> => {
    const list = async (ref: string, prefix: string): Promise<string[]> => {
      const { entries } = JSON.parse(new TextDecoder().decode((await at.content.get(await textOf(ref, at)))!)) as { entries: [string, string, string, string][] }
      return (await Promise.all(entries.map(async ([name, mode, , child]) => mode === '40000' ? list(child, `${prefix}${name}/`) : [prefix + name]))).flat()
    }
    return list(commit.treeRef, '')
  }
  const refs = async () => (await app.query<{ refs: { name: string }[] }>('source', { kind: 'refs' })).refs.map(ref => ref.name)
  const process = (at = app) => at.query<{ stdout: string; checkpointRoot: string }>('proc', { query: 'get', arguments: { pid: 'editor' } })
  return { app, open, commitBeside, step, rows, start, type, commits, files, refs, process }
}

it.each([['public', false], ['private', true]])('commits what every step wrote, and reads in one what an earlier one wrote (%s)', async (_what, sealed) => {
  const p = await page(sealed)
  await p.start()
  await p.type('1')
  await p.type('?')
  await p.type('2')
  await p.type('3')
  expect(await p.commits()).toHaveLength(1)
  await p.type('q')
  const [last, first, ...none] = await p.commits()
  expect(none).toEqual([])
  expect(last!.parents).toEqual([first!.sha])
  expect(await p.refs()).toEqual(['refs/heads/main'])
  expect(await p.files(last!)).toEqual(['lib/1', 'lib/2', 'lib/3', 'old/a', 'old/b'])
  expect((await p.process()).stdout).toBe('+')
  // Another device makes the same of it
  await p.app.sync()
  const other = await p.open(), [same] = await p.commits(other)
  expect(same).toEqual(last)
  expect(await p.files(same!, other)).toEqual(await p.files(last!))
}, 20_000)

it('goes on from what an earlier step wrote on a device that ran none of them', async () => {
  const p = await page()
  await p.start()
  await p.type('1')
  await p.type('2')
  // The checkpoint links all it needs, the files of `/src` among it
  await p.app.session.publishContent([(await p.process()).checkpointRoot.slice(11)])
  await p.app.sync()
  const other = await p.open()
  await p.type('?', other)
  await p.type('q', other)
  const [last] = await p.commits(other)
  expect(await p.files(last!, other)).toEqual(['lib/1', 'lib/2', 'old/a', 'old/b'])
  expect((await p.process(other)).stdout).toBe('+')
}, 20_000)

it('keeps its commit beside the branch when somebody else has moved that meanwhile', async () => {
  const p = await page()
  await p.start()
  await p.type('1')
  await p.commitBeside()
  await p.type('2')
  await p.type('q')
  const refs = await p.refs()
  expect(refs).toEqual([expect.stringMatching(/^refs\/conflicts\/main\//u), 'refs/heads/main'])
  expect(await p.files((await p.commits(p.app, refs[0]))[0]!)).toEqual(['lib/1', 'lib/2', 'old/a', 'old/b'])
  expect(await p.files((await p.commits())[0]!)).toEqual(['old/a'])
}, 20_000)

it('sends rows with the step that wrote them, and commits /src once, when it ends', async () => {
  const p = await page()
  await p.start()
  for (const [data, rows] of [['s', 1], ['1', 1], ['s', 2], ['2', 2]] as const) {
    await p.type(data)
    expect([await p.rows(), (await p.commits()).length]).toEqual([rows, 1])
  }
  // A fork sees what was changed, and leaves it to the process to commit
  await p.step('fork', { childPid: 'fork' })
  await p.step('deliver', { pid: 'fork', data: '?q', step: true })
  expect(await p.app.query('proc', { query: 'get', arguments: { pid: 'fork' } })).toMatchObject({ status: 'exited', exitCode: 0, stdout: '+' })
  expect([await p.rows(), (await p.commits()).length]).toEqual([2, 1])
  await p.type('sq')
  expect([await p.rows(), (await p.commits()).length]).toEqual([3, 2])
  expect(await p.files((await p.commits())[0]!)).toEqual(['lib/1', 'lib/2', 'old/a', 'old/b'])
  expect(await p.refs()).toEqual(['refs/heads/main'])
}, 20_000)

it('keeps the rows its steps sent when it is killed, and commits none of its /src', async () => {
  const p = await page()
  await p.start()
  await p.type('s')
  await p.type('1')
  await p.step('signal', { signal: 'SIGKILL' })
  expect(await p.process()).toMatchObject({ status: 'killed' })
  expect([await p.rows(), (await p.commits()).length, await p.refs()]).toEqual([1, 1, ['refs/heads/main']])
  expect(await p.rows(await p.open())).toBe(1)
}, 20_000)
