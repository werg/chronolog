import binaryen from 'binaryen'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { expect, it, vi } from 'vitest'
import { createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import type { JsonValue, TopicUpdate } from '@chronolog/protocol'
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly/sync'
import { casRef, ContentAddressedStore, MemoryBytesStore, MerklePageFile } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { seedStandardModules } from './std-modules.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { clearPureWasiProcV3Memo, DemandVfs, executeWasiProcV3, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { getCommittedVfsChildren, getCommittedVfsEntry, loadWasiFault } from './wasi-proc-v3-vfs.js'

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
const guest = (resident: boolean) => {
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
    ${resident ? '(import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))' : ''}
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
      ;; Without the inodes of its two entries, whose names have one letter
      (i64.store (i32.const 8200) (i64.const 0)) (i64.store (i32.const 8225) (i64.const 0))
      (call $print (i32.const 8192) (i32.load (i32.const 20)))
      ${resident ? `(loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))
      (call $print ${ptr('bar')})
      ${cat('da')}` : ''}))`)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}
const GUEST = guest(true)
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
  // What it made has inodes that the step chose, but for what it made last and nobody has asked about
  expect(output.commands).toEqual(STAGED.map(({ command, arguments: args }) => ({ command, arguments: command === 'move' ? args : { ...args, ino: expect.any(Number) } })))
  // Its bytes were never read (no read of its pages), only its entry, where it stood
  expect(result.reads.entries).toHaveProperty('/note/a')
  expect(result.reads.entries).not.toHaveProperty('/note/e/a')
  // A restored replica stages the same
  clearPureWasiProcV3Memo()
  expect(await run(new ContentAddressedStore({ store }))).toEqual(result)
})

it('replays the moves on a fresh peer, which reaches the same drive with the moved file\'s pages', async context => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const identity = createLogIdentity()
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK_MS, intervalMs: 0 }),
    creator: identity, creatorAccountId: 'mover',
  })
  const open = async (who: typeof identity, trust = false) => {
    const app = await LogApplicationSession.open({
      genesis, identity: who, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: trust ? { policy: { mode: 'trust', trustedSigners: new Set([identity.id]), threshold: 1 } } : { policy: { mode: 'execute' } },
    })
    context.onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const app = await open(identity)
  const descriptorRef = await putWasiProcV3Descriptor(app.cas, await descriptor(app.cas))
  const std = await seedStandardModules(app.cas)
  expect((await app.session.bindTopic({ topic: 'vfs', module: std['chronolog/vfs']!, imports: std, config: { takesFrom: ['procs'] } })).ok).toBe(true)
  expect((await app.session.bindTopic({
    topic: 'procs', module: std['chronolog/proc-tree']!, imports: std,
    config: { derive: { descriptors: [descriptorRef] } },
  })).ok).toBe(true)
  await app.sync()
  const update = (topic: string, command: string, args: JsonValue): TopicUpdate => ({ topic, input: { command, arguments: args } })
  const submit = async (...updates: TopicUpdate[]) => {
    const op = await app.submit({ updates })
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
  expect((await submit(spawn)).outcome).toBe('accepted')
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
  await app.session.publishAttestations()
  // A fresh peer that executes each step, and one that takes the attested answers, replay the log
  // to the same drive and process
  for (const peer of [await open(createLogIdentity()), await open(createLogIdentity(), true)]) {
    for (const path of ['/note/a', '/note/e', '/note/d/a', '/note/d/f', '/note/d/g', '/note/full/x']) {
      expect(await stat(peer, path), path).toEqual(await stat(app, path))
    }
    expect(await peer.query('procs', { query: 'get', arguments: { pid: 'mover' } })).toEqual(done)
  }
})

// --- One-shot runs (`DemandVfs`) and the posix/v1 proof host (proofs/system/core/src/vfs.rs) ---

it('a one-shot run moves as a resident step does: the same answers, the same commands (its mkdir names the mode) and the same reads', async () => {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const mounted = drive(cas)
  const resident = await executeWasiProcV3({
    cas, descriptor: await descriptor(cas), partition: 'public', context: { drive: mounted },
    inputs: { quantum: { entry: '_start', quantumFuel: 200_000, vfsAllow: ['/mnt/note'] } },
  })
  const oneShot = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxFuel: 200_000, maxMemoryBytes: 65_536,
    program: casRef(await cas.put(guest(false), [], 'public')),
  } as const
  const run = (on: ContentAddressedStore) => executeWasiProcV3({ cas: on, descriptor: oneShot, partition: 'public', context: { drive: mounted }, inputs: {} })
    // A guest that traps (an answer it did not expect) is a result to compare, not a crash
    .catch((error: Error) => ({ output: { threw: error.message }, reads: { entries: {}, dirs: {}, log: [], pure: false } }))
  const once = await run(cas)
  const output = once.output as { exitCode?: number; stdout?: string; commands?: unknown[] }
  expect(output.exitCode).toBe(0)
  const [codes, moved, listing] = output.stdout!.split('|')
  expect([...utf8(codes!)]).toEqual(CODES)
  expect(moved).toBe('A')
  expect(direntNames(utf8(listing!))).toEqual(['a', 'g'])
  // A one-shot run says besides when it changed what it leaves behind, on its own clock
  expect(output.commands).toEqual([
    ...STAGED.map(c => c.command === 'mkdir' ? { ...c, arguments: { ...c.arguments, mode: 0o755 } } : c),
    { command: 'utimes', arguments: { times: { '/note/d': '151', '/note/d/a': '0', '/note/d/g': '158' } } },
  ])
  expect(once.reads.entries).toEqual(resident.reads.entries)
  expect(once.reads.dirs).toEqual(resident.reads.dirs)
  // A restored replica runs it alike
  clearPureWasiProcV3Memo()
  expect(await run(new ContentAddressedStore({ store }))).toEqual(once)
})

type VectorOp = readonly [string, ...string[]]
interface VectorCase { readonly name: string; readonly drive: readonly Record<string, JsonValue>[] | null; readonly ops: readonly VectorOp[]; readonly expect?: JsonValue }
const VECTOR = resolve(import.meta.dirname, '../../../proofs/system/fixtures/vfs-moves.json')

/** Run one case of the shared vector on the one-shot namespace: each op's answer, the staged commands, the reads and the committed entries and listings the run looked at. */
function runVectorCase(c: VectorCase) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const onMissing = (hash: string): never => { throw new MissingDependencyError(hash, 'cas') }
  let treeRoot: string | null = null
  if (c.drive !== null) {
    const empty = createEmptyProllyTreeSync(cas, { partition: 'public', keyMode: 'order-keyed' })
    treeRoot = mutateProllyTreeSync(cas, empty, c.drive.map(entry => ({ type: 'set' as const, key: utf8(entry.path as string), value: utf8(JSON.stringify(entry)) })), { partition: 'public' })
  }
  const vfs = new DemandVfs({ cas, partition: 'public', treeRoot, packages: {}, timeMs: 0, onMissing })
  // A fault is an answer too: the proof host stops where this runtime throws
  const answer = (op: string, a?: string, b?: string): JsonValue => {
    try {
      return opAnswer(op, a, b)
    } catch (error) {
      return `threw ${(error as Error).name}`
    }
  }
  const results = c.ops.map(([op, a, b]) => answer(op, a, b))
  function opAnswer(op: string, a?: string, b?: string): JsonValue {
    switch (op) {
      case 'mkdir': return vfs.mkdir(a!)
      case 'write': return vfs.writeFile(a!, vfs.file(utf8(b!)))
      case 'rename': return vfs.rename(a!, b!)
      case 'unlink': return vfs.unlink(a!, false)
      case 'rmdir': return vfs.unlink(a!, true)
      case 'stat': return vfs.stat(a!)?.kind ?? null
      case 'readdir': return vfs.readdir(a!)?.map(item => item.name) ?? null
      default: throw new Error(`unknown op ${op}`)
    }
  }
  const commands = vfs.stagedVfsCommands([]) as unknown as JsonValue
  const reads = vfs.snapshotReads()
  const witness = treeRoot === null ? { entries: {}, dirs: {} } : {
    entries: Object.fromEntries(Object.keys(reads.entries).map(path => {
      const entry = getCommittedVfsEntry(cas, treeRoot, path, 'public', onMissing)
      if (entry === null) return [path, null]
      const { path: _path, ...rest } = entry as unknown as Record<string, JsonValue>
      return [path, rest]
    })),
    dirs: Object.fromEntries(Object.keys(reads.dirs).map(path => [path, getCommittedVfsChildren(cas, treeRoot, path, 'public', onMissing)])),
  }
  return JSON.parse(JSON.stringify({ results, commands, reads, witness })) as JsonValue
}

/**
 * Opens d/f, renames d into itself (refused), writes "X" through the descriptor, renames d to e,
 * writes "Y" through the same descriptor and closes it; prints both rename codes.
 */
const FOLLOWER = (() => {
  const text = { d: '/mnt/note/d', df: '/mnt/note/d/f', dd: '/mnt/note/d/d', e: '/mnt/note/e', x: 'X', y: 'Y' }
  const at = Object.fromEntries(Object.keys(text).map((name, i) => [name, 100 + 32 * i])) as Record<keyof typeof text, number>
  const p = (name: keyof typeof text) => `(i32.const ${at[name]}) (i32.const ${text[name].length})`
  const write = (name: 'x' | 'y') => `(i32.store (i32.const 8) (i32.const ${at[name]})) (i32.store (i32.const 12) (i32.const 1))
      (call $ok (call $write (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 16)))`
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_rename" (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    ${(Object.keys(text) as (keyof typeof text)[]).map(name => `(data (i32.const ${at[name]}) "${text[name]}")`).join('\n    ')}
    (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
    (func $code (param $rc i32) (i32.store8 (i32.const 40) (local.get $rc))
      (i32.store (i32.const 8) (i32.const 40)) (i32.store (i32.const 12) (i32.const 1))
      (call $ok (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16))))
    (func (export "_start")
      (call $ok (call $mkdir (i32.const 3) ${p('d')}))
      (call $ok (call $open (i32.const 3) (i32.const 0) ${p('df')} (i32.const 9) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)))
      (call $code (call $rename (i32.const 3) ${p('d')} (i32.const 3) ${p('dd')}))
      ${write('x')}
      (call $code (call $rename (i32.const 3) ${p('d')} (i32.const 3) ${p('e')}))
      ${write('y')}
      (call $ok (call $close (i32.load (i32.const 0))))))`)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
})()

it('a one-shot descriptor goes with what a rename moves, and stays where it was when the rename is refused', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxFuel: 200_000, maxMemoryBytes: 65_536,
    program: casRef(await cas.put(FOLLOWER, [], 'public')),
  } as const
  const { output } = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: { drive: drive(cas) }, inputs: {} })
    .catch((error: Error) => ({ output: { threw: error.message } }))
  expect(output).toMatchObject({ exitCode: 0 })
  // Into itself: EINVAL, and the first write lands where the file was; after the move, the second lands where it went
  expect([...utf8((output as { stdout: string }).stdout)]).toEqual([28, 0])
  expect((output as { commands: unknown[] }).commands).toEqual([
    { command: 'mkdir', arguments: { path: '/note/d', mode: 0o755 } },
    { command: 'writeFile', arguments: { path: '/note/d/f', base64: 'WA==', mode: 0o644 } },
    { command: 'move', arguments: { from: '/note/d', to: '/note/e' } },
    { command: 'writeFile', arguments: { path: '/note/e/f', base64: 'WFk=', mode: 0o644 } },
    { command: 'utimes', arguments: { times: { '/note/e': '42' } } },
  ])
})

it('a one-shot run and the proof host answer the shared vector of drive moves alike: each answer, the staged commands, the reads and what they look at', () => {
  const vector = JSON.parse(readFileSync(VECTOR, 'utf8')) as { cases: VectorCase[] }
  expect(vector.cases.length).toBeGreaterThan(1)
  // proofs/system/core/tests/vfs_moves.rs runs the same ops on the proof host and expects these
  for (const c of vector.cases) expect(runVectorCase(c), c.name).toEqual(c.expect)
})

it('lists directory names without loading a value per descendant on a cold drive', async () => {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const batch = cas.beginBatch()
  const empty = createEmptyProllyTreeSync(cas, { partition: 'public', keyMode: 'order-keyed' })
  const paths = ['/lib2/other', '/lib/version', ...Array.from({ length: 950 }, (_, i) => `/lib/python/${i}.py`)]
  const root = mutateProllyTreeSync(cas, empty, paths.map(path => ({
    type: 'set' as const, key: utf8(path), value: utf8(JSON.stringify({ kind: 'file', path })),
  })), { partition: 'public' })
  await cas.flushBatch(batch)
  const reads = vi.spyOn(cas, 'getSync')
  const missing = (hash: string): never => { throw new MissingDependencyError(hash, 'cas') }
  expect(getCommittedVfsChildren(cas, root, '/lib', 'public', missing)).toEqual(['python', 'version'])
  // A quantum can restart at most 256 times for missing nodes.
  expect(new Set(reads.mock.calls.map(([hash]) => hash)).size).toBeLessThan(256)
  // A directory scan can leave the index warm but every file detail cold.
  const cold = new ContentAddressedStore({ store })
  cold.markPartial()
  for (const [hash] of reads.mock.calls) await cold.ensureLoaded(hash, 'public', { prefetch: false })
  const miss = (hash: string, parent?: string): never => { throw new MissingDependencyError(hash, 'cas', parent) }
  let faults = 0
  for (const path of paths.slice(2)) {
    try {
      expect(getCommittedVfsEntry(cold, root, path, 'public', miss)?.path).toBe(path)
    } catch (error) {
      if (!(error instanceof MissingDependencyError)) throw error
      faults++
      expect(await loadWasiFault(cold, error, 'public', new Set())).toBe(true)
      expect(getCommittedVfsEntry(cold, root, path, 'public', miss)?.path).toBe(path)
    }
  }
  expect(faults).toBeLessThan(256)
  expect(getCommittedVfsEntry(cas, root, '/lib/version', 'public', missing)?.path).toBe('/lib/version')
  expect(() => getCommittedVfsChildren(cas, 'f'.repeat(64), '/lib', 'public', missing)).toThrow(MissingDependencyError)
})
