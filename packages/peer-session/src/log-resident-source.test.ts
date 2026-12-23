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
 * Reads a character at a time. `0` to `9` write the file of that name in `/src/lib`, `x` writes itself to
 * `/src/lib/1` and `d` deletes that, `s` inserts a row into the topic `db`, `q` ends the program, and any other prints whether `/src/lib/1` is there (`+` or `-`).
 */
const EDITOR = wat(`(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_unlink_file" (func $unlink (param i32 i32 i32) (result i32)))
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
      (if (i32.eq (i32.load8_u (i32.const 73)) (i32.const 100))
        (then (call $must (call $unlink (i32.const 3) (i32.const 80) (i32.const 10))) (br $next)))
      (if (i32.eq (i32.load8_u (i32.const 73)) (i32.const 120))
        (then
          (call $must (call $open (i32.const 3) (i32.const 0) (i32.const 80) (i32.const 10) (i32.const 9) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8)))
          (call $must (call $write (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12)))
          (call $must (call $close (i32.load (i32.const 8))))
          (br $next)))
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
  const blob = async (bytes: Uint8Array, at: LogApplicationSession) => sealed ? await at.content.put(bytes, { visibility: 'private', group, deduplicate: true, mediaType: 'application/octet-stream' }) : ({ profile: 'chronolog-blob-v2', visibility: 'public', hash: (await putBlobDag(at.cas, bytes, 'public')).hash, bytes: bytes.byteLength, mediaType: 'application/octet-stream' })
  /** A commit with the text of each path, one ending in `*` an executable one. */
  const push = async (files: Readonly<Record<string, string>>, parent: string | null, at = app) => {
    const tree = async (dir: string): Promise<{ readonly sha: string; readonly root: string }> => {
      const names = [...new Set(Object.keys(files).filter(path => path.startsWith(dir)).map(path => path.slice(dir.length).split('/')[0]!))].sort()
      const entries = await Promise.all(names.map(async name => {
        const text = files[dir + name]
        if (text === undefined) { const child = await tree(`${dir}${name}/`); return [name, '40000', child.sha, child.root] }
        return [name.replace('*', ''), name.endsWith('*') ? '100755' : '100644', sha1Hex(utf8(`blob ${text.length}\0${text}`)), await blob(utf8(text), at)]
      }))
      const { root, nodes } = contentListNodes(await blob(utf8(JSON.stringify({ format: 'chronolog-source-tree/v2', entries })), at), entries)
      for (const node of nodes) await at.cas.put(node.bytes, node.links, 'public')
      return { sha: sha1Hex(utf8(JSON.stringify(entries.map(entry => entry.slice(0, 3))))), root: casRef(root) }
    }
    const { sha: treeSha, root } = await tree('')
    const who = { name: 'Dev', email: 'dev@example.com', timestampSec: 1_700_000_000 + (parent === null ? 0 : 100), tzOffset: '+0000' }
    const raw = encodeGitCommitPayload({ treeSha, parents: parent === null ? [] : [parent], author: who, committer: who, message: Object.keys(files).join() })
    const newSha = sha1Hex(new Uint8Array([...utf8(`commit ${raw.byteLength}\0`), ...raw]))
    await at.session.publishContent([parseCasRef(root)])
    const op = await at.submit({ updates: [{ topic: 'source', input: { action: 'push', ref: 'refs/heads/main', expectedOldSha: parent, newSha,
      commits: [{ sha: newSha, raw: bytesToBase64(raw), treeRef: root, files: Object.keys(files).length, bytes: 2 }] } }], ...(sealed ? { content: [parseCasRef(root)] } : {}) })
    expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
    return newSha
  }
  const base = await push({ 'old/a': 'a', 'old/b': 'b' }, null)
  expect(await (await app.write('db', 'migrate', { command: 'migrate', arguments: { statements: ['CREATE TABLE t (v INTEGER)'] } })).materialized()).toMatchObject({ outcome: 'accepted' })
  const rows = async (at = app) => (await at.query<{ rows: number[][] }>('db', { query: 'sql', arguments: { sql: 'SELECT v FROM t' } })).rows.length
  const step = async (command: string, input: object, at = app, synced = true) => {
    if (synced) await at.sync()
    const op = await at.submit({ updates: [
      { topic: 'proc', command, input: { command, arguments: { pid: 'editor', ...input } } },
    ] })
    expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
  }
  const start = () => step('spawn', { step: true, capabilities: { topicWrites: ['source', 'db'] } })
  const type = (data: string, at = app, synced = true) => step('deliver', { data, step: true }, at, synced)
  /** The commits of a branch, the newest first. */
  const commits = async (at = app, ref = 'refs/heads/main'): Promise<Commit[]> => {
    const log = await at.query<{ head: string; commits: Commit[] }>('source', { kind: 'log', limit: 50, ref }), line: Commit[] = []
    for (let next = log.commits.find(commit => commit.sha === log.head); next !== undefined; next = log.commits.find(commit => commit.sha === line.at(-1)!.parents[0])) line.push(next)
    return line
  }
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
  return { app, open, base, push, step, rows, start, type, commits, files, refs, process }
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

it('commits on what somebody else has changed meanwhile, and gives every device the same', async () => {
  const p = await page(), other = await p.open()
  await p.start()
  await p.type('1')
  await other.sync()
  const theirs = await p.push({ 'old/a': 'a' }, p.base, other)
  // This device has not heard of that when it ends the process
  await p.type('2q', p.app, false)
  expect((await p.commits()).map(commit => commit.parents)).toEqual([[p.base], []])
  for (const at of [other, p.app]) await at.sync()
  const commits = await p.commits()
  expect(commits.map(commit => commit.parents)).toEqual([[theirs], [p.base], []])
  expect(await p.files(commits[0]!)).toEqual(['lib/1', 'lib/2', 'old/a'])
  expect(await p.refs()).toEqual(['refs/heads/main'])
  await other.sync()
  for (const at of [other, await p.open()]) expect(await p.commits(at)).toEqual(commits)
}, 20_000)

const BEFORE = { 'lib/1': '1', 'old/a': 'a' }
it.each([
  ['a file each changed differently', 'x', { 'lib/1': 'y' }],
  ['one deleted here and changed there', 'd', { 'lib/1': 'y' }],
  ['one changed here and deleted there', 'x', {}],
  ['one whose mode changed there', 'x', { 'lib/1*': '1' }],
  ['one where the other side has a folder', '2', { 'lib/1': '1', 'lib/2/f': 'f' }],
  ['one of several files', '23x', { 'lib/1': 'y' }],
])('keeps the whole commit beside the branch for a conflict: %s', async (_what, typed, theirs) => {
  const p = await page(), before = await p.push(BEFORE, p.base)
  await p.start()
  await p.type(typed)
  const head = await p.push({ 'old/a': 'a', ...theirs }, before)
  await p.type('q')
  const refs = await p.refs(), [beside] = await p.commits(p.app, refs[0])
  expect(refs).toEqual([expect.stringMatching(/^refs\/conflicts\/main\//u), 'refs/heads/main'])
  expect((await p.commits())[0]!.sha).toBe(head)
  expect(beside!.parents).toEqual([before])
  expect(await p.files(beside!)).toEqual([...(typed === 'd' ? [] : ['lib/1']), ...[...typed].filter(c => c === '2' || c === '3').map(c => `lib/${c}`), 'old/a'])
}, 20_000)

it.each([
  ['the same content', 'x2', { 'lib/1': 'x' }, ['lib/1', 'lib/2', 'old/a']],
  ['the same file deleted', 'd2', {}, ['lib/2', 'old/a']],
  ['nothing else', 'd', {}, null],
])('takes what both sides changed alike for no conflict: %s', async (_what, typed, theirs, files) => {
  const p = await page(), before = await p.push(BEFORE, p.base)
  await p.start()
  await p.type(typed)
  const head = await p.push({ 'old/a': 'a', ...theirs }, before)
  await p.type('q')
  const [last] = await p.commits()
  expect(await p.refs()).toEqual(['refs/heads/main'])
  if (files === null) expect(last!.sha).toBe(head)
  else expect([last!.parents, await p.files(last!)]).toEqual([[head], files])
}, 20_000)

/** The process writes 1 and forks, then each types its own. */
async function forked(its: string, own: string) {
  const p = await page()
  await p.start()
  await p.type('1')
  await p.step('fork', { childPid: 'fork' })
  await p.step('deliver', { pid: 'fork', data: its, step: true })
  await p.type(own)
  return { ...p, end: (who: 'fork' | 'editor') => p.step('deliver', { pid: who, data: 'q', step: true }) }
}

it.each([['fork', 'editor', 'lib/2'], ['editor', 'fork', 'lib/3']] as const)('commits what a process and its fork changed, once each: %s ends before %s', async (first, second, its) => {
  const p = await forked('2', '3')
  await p.end(first)
  await p.end(second)
  const commits = await p.commits()
  expect(await p.refs()).toEqual(['refs/heads/main'])
  expect(commits.map(commit => commit.parents)).toEqual([[commits[1]!.sha], [p.base], []])
  expect(await p.files(commits[1]!)).toEqual(['lib/1', its, 'old/a', 'old/b'])
  expect(await p.files(commits[0]!)).toEqual(['lib/1', 'lib/2', 'lib/3', 'old/a', 'old/b'])
  await p.app.sync()
  expect(await p.commits(await p.open())).toEqual(commits)
}, 20_000)

it('shows a conflict between a process and its fork', async () => {
  const p = await forked('x', '3')
  await p.end('fork')
  await p.end('editor')
  const refs = await p.refs()
  expect(refs).toEqual([expect.stringMatching(/^refs\/conflicts\/main\//u), 'refs/heads/main'])
  expect(await p.files((await p.commits())[0]!)).toEqual(['lib/1', 'old/a', 'old/b'])
  expect(await p.files((await p.commits(p.app, refs[0]))[0]!)).toEqual(['lib/1', 'lib/3', 'old/a', 'old/b'])
}, 20_000)

it('keeps what a fork committed when the process it was forked from is killed', async () => {
  const p = await forked('2', '3')
  await p.end('fork')
  await p.step('signal', { signal: 'SIGKILL' })
  const commits = await p.commits()
  expect(commits).toHaveLength(2)
  expect(await p.files(commits[0]!)).toEqual(['lib/1', 'lib/2', 'old/a', 'old/b'])
  expect(await p.refs()).toEqual(['refs/heads/main'])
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
