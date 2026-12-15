import binaryen from 'binaryen'
import { expect, it } from 'vitest'
import { createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import type { JsonValue, TopicUpdate } from '@chronolog/protocol'
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly'
import { casRef, ContentAddressedStore, MemoryBytesStore, MerklePageFile } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { seedStandardModules } from './std-modules.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

// A resident process renames directories, and files already on the drive, by reference: each
// rename stages the commands for what the step did before it, then a `move`
// (docs/WASI_PROCESSES.md#renaming-and-removing-directories-in-a-resident-process).

const SLACK_MS = 2_500
const MEMORY = 256 * 1024
const PATHS = {
  d: '/mnt/note/d', df: '/mnt/note/d/f', e: '/mnt/note/e', a: '/mnt/note/a', ea: '/mnt/note/e/a', eg: '/mnt/note/e/g',
  da: '/mnt/note/d/a', x: 'X', bar: '|', full: '/mnt/note/full', fullx: '/mnt/note/full/x', ed: '/mnt/note/e/d',
  df2: '/mnt/note/d/f', dg: '/mnt/note/d/g',
} as const
type Name = keyof typeof PATHS
const AT = Object.fromEntries(Object.keys(PATHS).map((name, i) => [name, 100 + 32 * i])) as Record<Name, number>
const ptr = (name: Name) => `(i32.const ${AT[name]}) (i32.const ${PATHS[name].length})`
const rename = (from: Name, to: Name) => `(call $rename (i32.const 3) ${ptr(from)} (i32.const 3) ${ptr(to)})`
const rmdir = (name: Name) => `(call $rmdir (i32.const 3) ${ptr(name)})`
const mkdir = (name: Name) => `(call $mkdir (i32.const 3) ${ptr(name)})`
const stat = (name: Name) => `(call $stat (i32.const 3) (i32.const 0) ${ptr(name)} (i32.const 2048))`
const open = (name: Name, oflags: number) =>
  `(call $open (i32.const 3) (i32.const 0) ${ptr(name)} (i32.const ${oflags}) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0))`
/** Make the file `name` holding "X". */
const make = (name: Name) => `(call $ok ${open(name, 9)})
  (i32.store (i32.const 8) (i32.const ${AT.x})) (i32.store (i32.const 12) (i32.const 1))
  (call $ok (call $write (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 16)))
  (call $ok (call $close (i32.load (i32.const 0))))`
/** Print the file `name`. */
const cat = (name: Name) => `(call $ok ${open(name, 0)})
  (i32.store (i32.const 8) (i32.const 4096)) (i32.store (i32.const 12) (i32.const 64))
  (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 16)))
  (call $print (i32.const 4096) (i32.load (i32.const 16)))`
const code = (call: string) => `(call $code ${call})`

/**
 * Makes d with the file f, renames d to e (a directory made in the step), the committed file a
 * into it, writes e/g, renames e back to d, and d/f over d/g; between them the nearest refusals: a
 * stat of the moved-away a, an rmdir of e, a directory onto a non-empty one, into itself and onto a
 * file.
 * Prints each errno as a byte, then `|`, the moved file, `|` and d's entries; waits; prints the
 * moved file again, read from the drive the step's commands made.
 */
const GUEST = (() => {
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_readdir" (func $dir (param i32 i32 i32 i64 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_rename" (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_remove_directory" (func $rmdir (param i32 i32 i32) (result i32)))
    (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (memory (export "memory") 1)
    ${(Object.keys(PATHS) as Name[]).map(name => `(data (i32.const ${AT[name]}) "${PATHS[name]}")`).join('\n    ')}
    (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
    (func $print (param $ptr i32) (param $len i32)
      (i32.store (i32.const 8) (local.get $ptr)) (i32.store (i32.const 12) (local.get $len))
      (call $ok (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16))))
    (func $code (param $rc i32) (i32.store8 (i32.const 40) (local.get $rc)) (call $print (i32.const 40) (i32.const 1)))
    (func (export "_start")
      (call $ok ${mkdir('d')})
      ${make('df')}
      (call $ok ${mkdir('full')})
      ${make('fullx')}
      ${code(rename('d', 'e'))}
      ${code(rename('a', 'ea'))}
      ${code(stat('a'))}
      ${code(rmdir('e'))}
      ${code(rename('e', 'full'))}
      ${code(rename('e', 'ed'))}
      ${code(rename('e', 'fullx'))}
      ${make('eg')}
      ${code(rename('e', 'd'))}
      ${code(rename('df2', 'dg'))}
      (call $print ${ptr('bar')})
      ${cat('da')}
      (call $print ${ptr('bar')})
      (call $ok ${open('d', 2)})
      (call $ok (call $dir (i32.load (i32.const 0)) (i32.const 8192) (i32.const 512) (i64.const 0) (i32.const 20)))
      (call $print (i32.const 8192) (i32.load (i32.const 20)))
      (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))
      (call $print ${ptr('bar')})
      ${cat('da')}))`)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
})()
// 0 ok, 28 EINVAL, 44 ENOENT, 54 ENOTDIR, 55 ENOTEMPTY
const CODES = [0, 0, 44, 55, 55, 28, 54, 0, 0]
const STAGED = [
  { command: 'mkdir', arguments: { path: '/note/d' } },
  { command: 'mkdir', arguments: { path: '/note/full' } },
  { command: 'writeFile', arguments: { path: '/note/d/f', base64: 'WA==', mode: 0o644 } },
  { command: 'writeFile', arguments: { path: '/note/full/x', base64: 'WA==', mode: 0o644 } },
  { command: 'move', arguments: { from: '/note/d', to: '/note/e' } },
  { command: 'move', arguments: { from: '/note/a', to: '/note/e/a' } },
  { command: 'writeFile', arguments: { path: '/note/e/g', base64: 'WA==', mode: 0o644 } },
  { command: 'move', arguments: { from: '/note/e', to: '/note/d' } },
  // A file a sealed phase wrote is on the drive: it moves too, over the file it replaces
  { command: 'move', arguments: { from: '/note/d/f', to: '/note/d/g', overwrite: true } },
]

/** The names in a buffer of WASI dirents. */
function direntNames(bytes: Uint8Array): string[] {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const names: string[] = []
  for (let at = 0; at + 24 <= bytes.byteLength;) {
    const length = view.getUint32(at + 16, true)
    names.push(decodeUtf8(bytes.subarray(at + 24, at + 24 + length)))
    at += 24 + length
  }
  return names
}

async function descriptor(cas: ContentAddressedStore) {
  return {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxFuel: 200_000, maxMemoryBytes: MEMORY,
    program: await putWasmContinuationProgram(cas, await compileWasmContinuation(GUEST, {
      allowWasi: true, maxMemoryBytes: MEMORY, stackMemoryBytes: 64 * 1024,
    }), 'public'),
  } as const
}

/** A drive holding /note and the file /note/a ("A", in pages). */
function drive(cas: ContentAddressedStore) {
  const file = new MerklePageFile({ dbRoot: null, cas, partition: 'public', pageSize: 4096, onMissingCas: hash => { throw new MissingDependencyError(hash, 'cas') } })
  file.writeFrom(0, utf8('A'))
  const pageRoot = casRef(file.commit())
  const entries = [{ path: '/', kind: 'dir' }, { path: '/note', kind: 'dir' }, { path: '/note/a', kind: 'file', size: 1, pageRoot }]
  const empty = createEmptyProllyTreeSync(cas, { partition: 'public', keyMode: 'order-keyed' })
  const treeRoot = mutateProllyTreeSync(cas, empty, entries.map(entry => ({ type: 'set' as const, key: utf8(entry.path), value: utf8(JSON.stringify(entry)) })), { partition: 'public' })
  return { treeRoot: casRef(treeRoot) }
}

it('stages the commands before each rename, then a move, and sees the moved entries where they went', async () => {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const d = await descriptor(cas)
  const mounted = drive(cas)
  const run = (on: ContentAddressedStore) => executeWasiProcV3({
    cas: on, descriptor: d, partition: 'public', context: { drive: mounted },
    inputs: { quantum: { entry: '_start', quantumFuel: 200_000, vfsAllow: ['/mnt/note'] } },
  })
  const result = await run(cas)
  const output = result.output as { status?: string; stdout?: string; commands?: unknown[] }
  expect(output.status).toBe('suspended')
  const [codes, moved, listing] = output.stdout!.split('|')
  expect([...utf8(codes!)]).toEqual(CODES)
  // The committed file read where the moves took it, and the moved directory lists it
  expect(moved).toBe('A')
  expect(direntNames(utf8(listing!))).toEqual(['a', 'g'])
  expect(output.commands).toEqual(STAGED)
  // Its bytes were never read (no read of its pages), only its entry, where it stood
  expect(result.reads.entries).toHaveProperty('/note/a')
  expect(result.reads.entries).not.toHaveProperty('/note/e/a')
  // A restored replica stages the same
  clearPureWasiProcV3Memo()
  expect(await run(new ContentAddressedStore({ store }))).toEqual(result)
})

it('replays the moves on a fresh peer, which reaches the same drive with the moved file\'s pages', async context => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const identity = createLogIdentity({ accountId: 'mover' })
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
    creator: identity, domains: [{ domain: 'os', isDefaultDomain: true, topics: ['procs', 'vfs'] }],
  })
  const open = async (who: typeof identity, trust = false) => {
    const app = await LogApplicationSession.open({
      genesis, identity: who, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: trust ? { policy: { mode: 'trust', trustedSigners: new Set([identity.publicKeyHex]), threshold: 1 } } : { policy: { mode: 'execute' }, attest: false },
    })
    context.onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const app = await open(identity)
  const descriptorRef = await putWasiProcV3Descriptor(app.cas, await descriptor(app.cas))
  const std = await seedStandardModules(app.cas)
  expect((await app.session.bindTopic({ domain: 'os', topic: 'vfs', module: std['chronolog/vfs']!, imports: std })).ok).toBe(true)
  expect((await app.session.bindTopic({
    domain: 'os', topic: 'procs', module: std['chronolog/proc-tree']!, imports: std,
    config: { derive: { descriptors: [descriptorRef] } },
  })).ok).toBe(true)
  await app.sync()
  const update = (topic: string, command: string, args: JsonValue): TopicUpdate => ({ topic, input: { command, arguments: args } })
  const submit = async (...updates: TopicUpdate[]) => {
    const op = await app.submit({ updates, attest: true })
    await app.sync()
    return op.finalized()
  }
  expect((await submit(update('vfs', 'mkdir', { path: '/note' }), update('vfs', 'writeFile', { path: '/note/a', text: 'A' }))).outcome).toBe('accepted')
  const stat = (on: LogApplicationSession, path: string) => on.query('vfs', { query: 'stat', arguments: { path } })
  const before = await stat(app, '/note/a') as { pageRoot?: string; ref?: string; size?: number }
  const spawn = update('procs', 'spawn', {
    pid: 'mover', capabilities: { vfsAllow: ['/mnt/note'] }, spec: {
      format: 'chronolog-proc-spec/v1', program: { descriptor: descriptorRef, entry: '_start' },
      halt: { mode: 'quantum', quantumFuel: 200_000, awaitInput: true },
    },
  })
  expect((await submit(spawn, update('vfs', 'applyFrom', { topic: 'procs' }))).outcome).toBe('accepted')
  // The moved file keeps its pages: the drive moved its entry
  expect(await stat(app, '/note/d/a')).toMatchObject({ kind: 'file', size: 1, ...(before.pageRoot !== undefined ? { pageRoot: before.pageRoot } : { ref: before.ref }) })
  expect(await stat(app, '/note/a')).toBeNull()
  expect(await stat(app, '/note/e')).toBeNull()
  expect(await stat(app, '/note/d/g')).toMatchObject({ kind: 'file', size: 1 })
  expect(await stat(app, '/note/d/f')).toBeNull()
  // The next step reads it from that drive
  expect((await submit(update('procs', 'deliver', { pid: 'mover', kind: 'message', data: 'go', step: true }))).outcome).toBe('accepted')
  const done = await app.query('procs', { query: 'get', arguments: { pid: 'mover' } })
  expect(done).toMatchObject({ status: 'exited', stdout: expect.stringMatching(/\|A$/u) })
  // A fresh peer that executes each step, and one that takes the attested answers, replay the log
  // to the same drive and process
  for (const peer of [await open(createLogIdentity({ accountId: 'fresh' })), await open(createLogIdentity({ accountId: 'trusting' }), true)]) {
    for (const path of ['/note/a', '/note/e', '/note/d/a', '/note/d/f', '/note/d/g', '/note/full/x']) {
      expect(await stat(peer, path), path).toEqual(await stat(app, path))
    }
    expect(await peer.query('procs', { query: 'get', arguments: { pid: 'mover' } })).toEqual(done)
  }
})
