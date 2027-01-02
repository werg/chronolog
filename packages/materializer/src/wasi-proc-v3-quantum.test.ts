import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { expect, it } from 'vitest'
import { createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import { canonicalJson, type JsonValue, type TopicUpdate } from '@chronolog/protocol'
import { bytesToBase64, decodeUtf8, perfCounters, resetPerfCounters, resetWasmCompileCounters, setSyncWasmCompiles, utf8, WASM_SYNC_COMPILE_LIMIT, wasmCompileCounters } from '@chronolog/canonical'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly/sync'
import { casRef, computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, MerklePageFile, openContentList, parseCasRef, putTreeDag, readBlobDag, readBlobDagSync } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { seedStandardModules } from './std-modules.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { digestStr, driveTreeCommands, driveTreeFile, type DriveCommand, type DriveTree } from './wasi-proc-v3-vfs.js'
import { HOST_CALL_FUEL, hostBytesFuel } from './fuel.js'
import { clearSideBuilds, clearWarmContinuationInstances, putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { wat } from './wasi-proc-v3-test-fixture.js'
import {
  clearCompiledWasiProcV3Modules, clearPureWasiProcV3Memo, executeWasiProcV3, putWasiProcV3Descriptor, validateWasiProcV3Reads,
  WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
} from './wasi-proc-v3.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

const open = (path: number, length: number, flags = 0) =>
  `(call $open (i32.const 3) (i32.const 0) (i32.const ${path}) (i32.const ${length}) (i32.const ${flags}) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 0))`
const fd = '(i32.load (i32.const 0))'
/** The command that puts `files` below `/note/site`. */
const writeTree = (files: DriveTree['files']) => driveTreeCommands([{ path: '/note/site', files }], [])[0]!
/** `commands` without the inodes that the step chose, in the list of a `writeTree` too: what the drive counts for itself where nobody has looked. */
const withoutInodes = (cas: ContentAddressedStore, commands: unknown) => (commands as DriveCommand[]).flatMap(({ command, arguments: { ino: _, ...args } }) => {
  if (command !== 'writeTree') return [{ command, arguments: args }]
  const held = (hash: string) => cas.getSyncView(hash, 'public')!
  const list = openContentList(parseCasRef(args.tree as string), hashes => hashes.map(held))
  const { files } = JSON.parse(decodeUtf8(readBlobDagSync(cas, parseCasRef(list.text as string), 'public', hash => { throw new Error(`missing:${hash}`) }))) as { files: DriveTree['files'] }
  return driveTreeCommands([{ path: args.path as string, files: files.map(([path, ref, size, mode, mtimeNs]) => driveTreeFile(path, ref, size, mode ?? undefined, mtimeNs ?? undefined)) }], [])
})
const check = (call: string, errno = 0) => `(if (i32.ne ${call} (i32.const ${errno})) (then (unreachable)))`
const wait = '(loop $wait (br_if $wait (i32.eqz (call $wait (i32.const 0)))))'
const read = `${check(open(64, 11))}
  (i32.store (i32.const 8) (i32.const 512))
  (i32.store (i32.const 12) (i32.const 1))
  ${check(`(call $read ${fd} (i32.const 8) (i32.const 1) (i32.const 16))`)}
  ${check('(call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16))')}
  ${check(`(call $close ${fd})`)}`

async function fixture(body: string, partition: 'public' | 'private' = 'public', appCas?: ContentAddressedStore) {
  const wasm = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_sync" (func $sync (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_readdir" (func $dir (param i32 i32 i32 i64 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_unlink_file" (func $unlink (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_rename" (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_remove_directory" (func $rmdir (param i32 i32 i32) (result i32)))
    (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (import "chronolog_proc" "user_lookup" (func $user (param i32 i32 i32 i32 i32) (result i32)))
    (import "chronolog_proc" "last_out_len" (func $last_len (result i32)))
    (import "chronolog_proc" "read_last_out" (func $last_read (param i32 i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 64) "/mnt/note/a")
    (data (i32.const 80) "/mnt/note/new")
    (data (i32.const 96) "/mnt/note/b")
    (data (i32.const 112) "/mnt/note")
    (func (export "_start") ${body})
  )`)
  const bytes = wasm.emitBinary()
  wasm.dispose()
  const store = new MemoryBytesStore()
  const cas = appCas ?? new ContentAddressedStore({ store })
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, {
    allowWasi: true, maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024,
  }), partition)
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 256 * 1024, maxFuel: 100_000 }
  const drive = (value: string) => {
    const file = new MerklePageFile({
      dbRoot: null, cas, partition, pageSize: 4096,
      onMissingCas: hash => { throw new MissingDependencyError(hash, 'cas') },
    })
    file.writeFrom(0, utf8(value))
    const pageRoot = file.commit()
    const empty = createEmptyProllyTreeSync(cas, { partition, keyMode: 'order-keyed' })
    const entries = [
      { path: '/', kind: 'dir' }, { path: '/note', kind: 'dir' },
      { path: '/note/a', kind: 'file', size: value.length, pageRoot: casRef(pageRoot) },
    ]
    const treeRoot = mutateProllyTreeSync(cas, empty, entries.map(entry => ({
      type: 'set' as const, key: utf8(entry.path), value: utf8(JSON.stringify(entry)),
    })), { partition })
    return { treeRoot: casRef(treeRoot) }
  }
  return { cas, store, descriptor, drive, run: (driveState: ReturnType<typeof drive>, quantum = {}, executionCas = cas) =>
    executeWasiProcV3({ cas: executionCas, descriptor, partition, context: { drive: driveState },
      inputs: { quantum: { entry: '_start', quantumFuel: 50_000, ...quantum } },
    }) }
}

it('reads committed private files in a suspended quantum and reopens against the next tree', async () => {
  const { drive, run } = await fixture(`${read} ${wait} ${read}`, 'private')
  const first = await run(drive('A'))
  expect(first.output).toMatchObject({ status: 'suspended', stdout: 'A' })
  expect(first.reads).toEqual({ entries: { '/note/a': expect.stringMatching(/^[a-f0-9]{64}$/u) }, dirs: {}, log: [], pure: false })
  const second = await run(drive('B'), {
    checkpointRoot: (first.output as { checkpointRoot: string }).checkpointRoot,
    deliveries: [{ kind: 'message', data: 'go' }],
  })
  expect(second.output).toMatchObject({ status: 'exited', stdout: 'AB', commands: [] })
})

it('goes on once nothing came in time, and waits no more while it works', async () => {
  // Waits 1 s, works for longer than a step, waits again, and says how that went
  const { cas, descriptor } = await fixture(`(local $n i32) (local $got i32)
    (local.set $got (call $wait (i32.const 1000)))
    (local.set $n (i32.const 2000))
    (loop $work (br_if $work (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
    (local.set $got (i32.add (local.get $got) (i32.mul (call $wait (i32.const 500)) (i32.const 2))))
    (i32.store8 (i32.const 512) (i32.add (i32.const 48) (local.get $got)))
    (i32.store (i32.const 8) (i32.const 512)) (i32.store (i32.const 12) (i32.const 1))
    ${check('(call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16))')}`)
  type Output = { status: string; waitReason?: string; waitTimeoutMs?: number | null; checkpointRoot?: string; stdout: string }
  const step = async (elapsedMs: number, checkpointRoot?: string, deliveries: JsonValue[] = []): Promise<Output> => {
    const quantum = { entry: '_start', quantumFuel: 1_000, ...(checkpointRoot === undefined ? {} : { checkpointRoot, deliveries }) }
    return (await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { timeMs: 5_000 + elapsedMs, elapsedMs, quantum } })).output as unknown as Output
  }
  let last = await step(0)
  expect(last).toMatchObject({ status: 'suspended', waitTimeoutMs: 1000 })
  expect(last.waitReason).not.toBe('quantum')
  // It works now: each step ends with its fuel, until it waits anew for the whole time
  last = await step(1000, last.checkpointRoot)
  let worked = 0
  for (; last.waitReason === 'quantum' && worked < 100; worked++) last = await step(1000, last.checkpointRoot)
  expect(worked).toBeGreaterThan(1)
  expect(last).toMatchObject({ status: 'suspended', waitTimeoutMs: 500 })
  // What comes in time is its answer
  expect(await step(1100, last.checkpointRoot, [{ kind: 'message', data: 'go' }])).toMatchObject({ status: 'exited', stdout: '2' })
  expect(await step(1500, last.checkpointRoot)).toMatchObject({ status: 'exited', stdout: '0' })
})

it('restores a large open file from a linked checkpoint after the drive changes', async () => {
  const { cas, drive, run } = await fixture(`${check(open(64, 11))} ${wait} ${read.slice(read.indexOf('(i32.store'))}`)
  const initial = drive('A'.repeat(100_000))
  const env = { NOTE: 'n'.repeat(70_000) }
  const first = await run(initial, { env })
  expect(first.output).toMatchObject({ status: 'suspended' })
  const { checkpointRoot } = first.output as { checkpointRoot: string }
  const node = (await cas.get(checkpointRoot.slice('cas:sha256-'.length), 'public'))!
  const checkpoint = JSON.parse(decodeUtf8(node.bytes))
  expect(node.bytes.length).toBeLessThan(65_536)
  expect(node.links).toContain(checkpoint.wasiStateRoot.slice('cas:sha256-'.length))
  expect(await run(initial, { env })).toEqual(first)
  const resume = { checkpointRoot, deliveries: [{ kind: 'message', data: 'go' }] }
  const changed = drive('B')
  const second = await run(changed, resume)
  expect(second.output).toMatchObject({ status: 'exited', stdout: 'A', commands: [] })
  // One that does not link the state, the memory or the stack it names, or the open file's content, is refused
  const state = JSON.parse(decodeUtf8((await readBlobDag(cas, parseCasRef(checkpoint.wasiStateRoot), 'public'))!))
  const content = parseCasRef(state.openFds.find((fd: { path: string }) => fd.path === '/mnt/note/a').content.pageRoot)
  expect(node.links).toContain(content)
  for (const [bytes, links] of [
    [utf8(JSON.stringify({ ...checkpoint, wasiStateRoot: 'bad' })), node.links],
    ...[content, parseCasRef(checkpoint.memoryRoot), parseCasRef(checkpoint.stackRoot)].map(left => [node.bytes, node.links.filter(link => link !== left)] as const),
  ] as const) {
    const bad = await cas.put(bytes, links, 'public')
    expect((await run(changed, { ...resume, checkpointRoot: casRef(bad) })).output).toMatchObject({ rejected: 'wasi:invalid_checkpoint' })
  }
})

it('does not reuse a drive-less pure memo for a mounted quantum with the same derivation hash', async () => {
  const { cas, descriptor, drive } = await fixture(read)
  const run = (context: JsonValue) => executeWasiProcV3({
    cas, descriptor, partition: 'public', context, drvHash: 'b'.repeat(64),
    inputs: { quantum: { entry: '_start' } },
  })
  expect(await run({})).toMatchObject({ output: { rejected: 'wasi:wasm_continuation_guest_trap' }, reads: { pure: true } })
  expect(await run({ drive: drive('A') })).toMatchObject({ output: { status: 'exited', stdout: 'A' }, reads: { pure: false } })
})

it('faults in cold VFS nodes, and surfaces an unavailable tree as a dependency', async () => {
  const { drive, run, store } = await fixture(read)
  const mounted = drive('A')
  const cold = new ContentAddressedStore({ store })
  const recovered = await run(mounted, {}, cold)
  expect(recovered.output).toMatchObject({ status: 'exited', stdout: 'A' })
  const unavailable = 'f'.repeat(64)
  await expect(run({ treeRoot: casRef(unavailable) }, {}, cold))
    .rejects.toMatchObject({ name: MissingDependencyError.name, hash: unavailable })
})

const write = `${check(open(64, 11, 9))}
  (i32.store8 (i32.const 512) (i32.const 88))
  (i32.store (i32.const 8) (i32.const 512))
  (i32.store (i32.const 12) (i32.const 1))
  ${check(`(call $write ${fd} (i32.const 8) (i32.const 1) (i32.const 16))`)}`

it('flushes at sync during suspension and flushes open dirty descriptors on exit', async () => {
  const { drive, run } = await fixture(`${write} ${check(`(call $sync ${fd})`)} ${wait} ${write}`)
  const commands = [{ command: 'writeFile', arguments: { path: '/note/a', base64: 'WA==', mode: 0o644 } }]
  const first = await run(drive('A'))
  expect(first.output).toMatchObject({ status: 'suspended', commands })
  const second = await run(drive('B'), {
    checkpointRoot: (first.output as { checkpointRoot: string }).checkpointRoot,
    deliveries: [{ kind: 'message', data: 'go' }],
  })
  expect(second.output).toMatchObject({ status: 'exited', commands })
})

it('stages many written files as one writeTree of the directory they share, and no mkdir it makes', async () => {
  const paths = ['/mnt/note/site', '/mnt/note/site/pkg', '/mnt/note/site/pkg/a', '/mnt/note/site/pkg/b', '/mnt/note/site/z']
  const at = (i: number) => 100 + 40 * i
  const wasm = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    ${paths.map((p, i) => `(data (i32.const ${at(i)}) "${p}")`).join('\n    ')}
    (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
    (func $file (param $path i32) (param $len i32) (param $fill i32)
      (memory.fill (i32.const 1024) (local.get $fill) (i32.const 10000))
      (call $ok (call $open (i32.const 3) (i32.const 0) (local.get $path) (local.get $len) (i32.const 9) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)))
      (i32.store (i32.const 8) (i32.const 1024)) (i32.store (i32.const 12) (i32.const 10000))
      (call $ok (call $write (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 16)))
      (call $ok (call $close (i32.load (i32.const 0)))))
    (func (export "_start")
      (call $ok (call $mkdir (i32.const 3) (i32.const ${at(0)}) (i32.const ${paths[0]!.length})))
      (call $ok (call $mkdir (i32.const 3) (i32.const ${at(1)}) (i32.const ${paths[1]!.length})))
      ${[2, 3, 4].map(i => `(call $file (i32.const ${at(i)}) (i32.const ${paths[i]!.length}) (i32.const ${i}))`).join(' ')}))`)
  const bytes = wasm.emitBinary()
  wasm.dispose()
  const { cas, drive } = await fixture('')
  const d = await deviceDescriptors(cas, bytes)
  const file = (fill: number) => new Uint8Array(10_000).fill(fill)
  const list = writeTree([['pkg/b', casRef(computeBlobDagHash(file(3))), 10_000], ['z', casRef(computeBlobDagHash(file(4))), 10_000]])
  const expected = [
    list,
    { command: 'writeFile', arguments: { path: '/note/site/pkg/a', base64: bytesToBase64(file(2)), mode: 0o644 } },
  ]
  for (const vfsAllow of [undefined, ['/mnt/note']]) {
    const out = (await executeWasiProcV3({
      cas, descriptor: d.resident, context: { drive: drive('A') }, partition: 'public',
      inputs: { quantum: { entry: '_start', quantumFuel: 50_000, ...(vfsAllow === undefined ? {} : { vfsAllow }) } },
    })).output
    expect(out).toMatchObject({ status: 'exited', exitCode: 0 })
    expect((out as { commands: unknown }).commands).toEqual(expected)
  }
  // A one-shot run stages the same.
  const once = (await executeWasiProcV3({ cas, descriptor: d.oneShot, inputs: {}, context: { drive: drive('A') }, partition: 'public' })).output
  expect(once).toMatchObject({ exitCode: 0 })
  expect((once as { commands: unknown }).commands).toEqual(expected)
  expect(await cas.get(parseCasRef(list.arguments.tree as string), 'public')).not.toBeNull()
  expect(await cas.get(computeBlobDagHash(file(4)), 'public')).not.toBeNull()
})

it('rejects disallowed path operations in a quantum', async () => {
  const { drive, run } = await fixture(`
    ${check(open(64, 11), 76)}
    ${check(open(64, 11, 9), 76)}
    ${check('(call $stat (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 11) (i32.const 256))', 76)}
    ${check('(call $dir (i32.const 3) (i32.const 256) (i32.const 64) (i64.const 0) (i32.const 16))', 76)}
    ${check('(call $mkdir (i32.const 3) (i32.const 80) (i32.const 13))', 76)}
    ${check('(call $unlink (i32.const 3) (i32.const 64) (i32.const 11))', 76)}
    ${check('(call $rename (i32.const 3) (i32.const 64) (i32.const 11) (i32.const 3) (i32.const 80) (i32.const 13))', 76)}
    ${check('(call $rmdir (i32.const 3) (i32.const 112) (i32.const 9))', 76)}
    ${wait}
  `)
  const result = await run(drive('A'), { vfsAllow: ['/mnt/allowed'] })
  expect(result.output).toMatchObject({ status: 'suspended' })
  expect((result.output as { commands?: unknown[] }).commands ?? []).toEqual([])
  expect(result.reads).toEqual({ entries: {}, dirs: {}, log: [], pure: true })
})

it('returns stat and dirent metadata, stages mkdir and unlink, and hides deleted files immediately', async () => {
  const stat = '(call $stat (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 11) (i32.const 256))'
  const { cas, drive, run } = await fixture(`
    ${check(stat)}
    (if (i64.ne (i64.load (i32.const 288)) (i64.const 1)) (then (unreachable)))
    (if (i32.ne (i32.load8_u (i32.const 272)) (i32.const 4)) (then (unreachable)))
    ${check(open(64, 9, 2))}
    ${check(`(call $dir ${fd} (i32.const 256) (i32.const 25) (i64.const 0) (i32.const 16))`)}
    (if (i32.ne (i32.load (i32.const 16)) (i32.const 25)) (then (unreachable)))
    (if (i32.ne (i32.load8_u (i32.const 280)) (i32.const 97)) (then (unreachable)))
    ${check('(call $mkdir (i32.const 3) (i32.const 80) (i32.const 13))')}
    ${check('(call $unlink (i32.const 3) (i32.const 64) (i32.const 11))')}
    ${check(stat, 44)}
    ${wait}
  `)
  const mounted = drive('A')
  const result = await run(mounted, { vfsAllow: ['/mnt/note'] })
  expect(result.output).toMatchObject({ status: 'suspended', commands: [
    { command: 'delete', arguments: { path: '/note/a' } },
    { command: 'mkdir', arguments: { path: '/note/new' } },
  ] })
  expect(result.reads).toMatchObject({ entries: { '/note/new': null }, dirs: { '/note': expect.any(String) }, pure: false })
  expect(await validateWasiProcV3Reads(cas, 'public', { drive: mounted }, result.reads as unknown as JsonValue)).toBe(true)
  expect(await validateWasiProcV3Reads(cas, 'public', { drive: drive('B') }, result.reads as unknown as JsonValue)).toBe(false)
})

it('deletes a directory before it writes a file of its name, and a file before it makes a directory', async () => {
  const unlink = check('(call $unlink (i32.const 3) (i32.const 64) (i32.const 11))')
  // /mnt/note was a directory, and is now a file
  const file = await fixture(`${unlink} ${check('(call $rmdir (i32.const 3) (i32.const 112) (i32.const 9))')}
    ${write.replace(open(64, 11, 9), open(112, 9, 9))} ${check(`(call $close ${fd})`)} ${wait}`)
  expect((await file.run(file.drive('A'), { vfsAllow: ['/mnt/note'] })).output).toMatchObject({ status: 'suspended', commands: [
    { command: 'delete', arguments: { path: '/note/a' } },
    { command: 'delete', arguments: { path: '/note' } },
    { command: 'writeFile', arguments: { path: '/note', base64: 'WA==' } },
  ] })
  const directory = await fixture(`${unlink} ${check('(call $mkdir (i32.const 3) (i32.const 64) (i32.const 11))')} ${wait}`)
  expect((await directory.run(directory.drive('A'), { vfsAllow: ['/mnt/note'] })).output).toMatchObject({ status: 'suspended', commands: [
    { command: 'delete', arguments: { path: '/note/a' } }, { command: 'mkdir', arguments: { path: '/note/a' } },
  ] })
  // A file is written over a file: nothing is deleted
  const again = await fixture(`${unlink} ${write} ${check(`(call $close ${fd})`)} ${wait}`)
  const output = (await again.run(again.drive('A'), { vfsAllow: ['/mnt/note'] })).output as { commands: { command: string }[] }
  expect(output.commands.map(c => c.command)).toEqual(['writeFile'])
})

it('moves a committed drive file by reference, and removes a directory only once it is empty', async () => {
  const rename = (from: number, to: number) => `(call $rename (i32.const 3) (i32.const ${from}) (i32.const 11) (i32.const 3) (i32.const ${to}) (i32.const 11))`
  const rmdir = '(call $rmdir (i32.const 3) (i32.const 112) (i32.const 9))'
  const { drive, run } = await fixture(`
    ${check(rmdir, 55)}
    ${check(rename(64, 96))}
    ${check('(call $stat (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 11) (i32.const 256))', 44)}
    ${check(rename(64, 96), 44)}
    ${check(rmdir, 55)}
    ${check('(call $rename (i32.const 3) (i32.const 112) (i32.const 9) (i32.const 3) (i32.const 80) (i32.const 13))', 28)}
    ${wait}
  `)
  const result = await run(drive('A'), { vfsAllow: ['/mnt/note'] })
  // Its bytes are never read: the drive moves the entry, with its pages
  expect(result.output).toMatchObject({ status: 'suspended', commands: [{ command: 'move', arguments: { from: '/note/a', to: '/note/b' } }] })
  expect(Object.keys(result.reads.entries)).toEqual(['/note', '/note/a', '/note/b', '/note/new'])
  // Emptied, the committed directory is removed: its delete is staged after its file's, which a
  // delete of the directory first would leave missing
  const emptied = await fixture(`
    ${check('(call $unlink (i32.const 3) (i32.const 64) (i32.const 11))')}
    ${check(rmdir)}
    ${check('(call $stat (i32.const 3) (i32.const 0) (i32.const 112) (i32.const 9) (i32.const 256))', 44)}
    ${check(rmdir, 44)}
    ${wait}
  `)
  expect((await emptied.run(emptied.drive('A'), { vfsAllow: ['/mnt/note'] })).output).toMatchObject({ status: 'suspended', commands: [
    { command: 'delete', arguments: { path: '/note/a' } },
    { command: 'delete', arguments: { path: '/note' } },
  ] })
  // A file removed before a rename is off the drive the next phase starts on: made and removed
  // again after it, it stages nothing more
  const unlinkA = '(call $unlink (i32.const 3) (i32.const 64) (i32.const 11))'
  const again = await fixture(`
    ${check(unlinkA)}
    ${check('(call $mkdir (i32.const 3) (i32.const 80) (i32.const 13))')}
    ${check('(call $rename (i32.const 3) (i32.const 80) (i32.const 13) (i32.const 3) (i32.const 96) (i32.const 11))')}
    ${write} ${check(`(call $close ${fd})`)}
    ${check(unlinkA)}
    ${wait}
  `)
  expect((await again.run(again.drive('A'), { vfsAllow: ['/mnt/note'] })).output).toMatchObject({ status: 'suspended', commands: [
    { command: 'delete', arguments: { path: '/note/a' } },
    { command: 'mkdir', arguments: { path: '/note/new' } },
    { command: 'move', arguments: { from: '/note/new', to: '/note/b' } },
  ] })
})

it('commits a suspended save and reopens the externally edited file', async context => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const identity = createLogIdentity()
  // The service signs the anchors: writes are final SLACK_MS after their author time
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK_MS, intervalMs: 0 }),
    creator: identity, creatorAccountId: 'editor',
  })
  const app = await LogApplicationSession.open({
    genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, derive: { policy: { mode: 'execute' } },
  })
  context.onTestFinished(() => app.close())
  await app.sync()
  const { descriptor } = await fixture(`${write} ${check(`(call $close ${fd})`)} ${wait} ${read}`, 'public', app.cas)
  const descriptorRef = await putWasiProcV3Descriptor(app.cas, descriptor)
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
  const proc = () => app.query('procs', { query: 'get', arguments: { pid: 'editor' } })
  const file = () => app.query('vfs', { query: 'readRange', arguments: { path: '/note/a', encoding: 'utf8' } })
  expect((await submit(update('vfs', 'writeFile', { path: '/note/a', text: 'A' }))).outcome).toBe('accepted')
  const spawn = update('procs', 'spawn', {
    pid: 'editor', spec: {
      format: 'chronolog-proc-spec/v1', program: { descriptor: descriptorRef, entry: '_start' },
      halt: { mode: 'quantum', quantumFuel: 50_000, awaitInput: true },
    },
  })
  expect((await submit(spawn, update('vfs', 'delete', { path: '/missing' }))).outcome).toBe('rejected')
  expect(await file()).toMatchObject({ text: 'A' })
  expect((await submit(spawn)).outcome).toBe('accepted')
  expect(await proc()).toMatchObject({ status: 'waiting' })
  expect(await file()).toMatchObject({ text: 'X' })
  expect((await submit(update('vfs', 'writeFile', { path: '/note/a', text: 'B' }))).outcome).toBe('accepted')
  expect((await submit(update('procs', 'deliver', { pid: 'editor', kind: 'message', data: 'go', step: true }))).outcome).toBe('accepted')
  expect(await proc()).toMatchObject({ status: 'exited', stdout: 'B' })
  expect(await file()).toMatchObject({ text: 'B' })
})

it('pins only the selected account and restores the user lookup output buffer across a quantum', async () => {
  const { cas, descriptor } = await fixture(`
    (drop (call $user (i32.const 0) (i32.const 0) (i32.const 1000) (i32.const 0) (i32.const 0)))
    ${wait}
    (i32.store (i32.const 8) (i32.const 512))
    (i32.store (i32.const 12) (call $last_len))
    (drop (call $last_read (i32.const 512) (call $last_len)))
    ${check('(call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16))')}
  `)
  const run = (context: JsonValue, quantum = {}) => executeWasiProcV3({ cas, descriptor, partition: 'public', context,
    inputs: { quantum: { entry: '_start', quantumFuel: 50_000, ...quantum } },
  })
  const alice = { user: 'alice', uid: 1000 }
  const first = await run({ accounts: [alice] })
  expect(first.output).toMatchObject({ status: 'suspended' })
  expect(first.reads).toEqual({ entries: {}, dirs: {}, log: [], users: { 'user:uid:1000': expect.any(String) }, pure: false })
  const next = { accounts: [alice, { user: 'bob', uid: 1001 }] }
  expect(await validateWasiProcV3Reads(cas, 'public', next, first.reads as never)).toBe(true)
  expect(await validateWasiProcV3Reads(cas, 'public', { accounts: [] }, first.reads as never)).toBe(false)
  const second = await run(next, {
    checkpointRoot: (first.output as { checkpointRoot: string }).checkpointRoot,
    deliveries: [{ kind: 'message', data: 'go' }],
  })
  expect(second.output).toMatchObject({ status: 'exited', stdout: JSON.stringify({ ok: true, value: alice }) })
  expect(second.reads).toEqual({ entries: {}, dirs: {}, log: [], pure: true })
})

// A resident process mounts the same read-only, content-addressed `/pkg` view as a one-shot run.
async function guest(cas: ContentAddressedStore, body: string, data: string) {
  const wasm = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_readdir" (func $dir (param i32 i32 i32 i64 i32) (result i32)))
    (import "wasi_snapshot_preview1" "clock_time_get" (func $clock (param i32 i64 i32) (result i32)))
    (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (memory (export "memory") 1)
    ${data}
    (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
    (func $is (param $ok i32) (if (i32.eqz (local.get $ok)) (then (unreachable))))
    (func $now (param $id i32) (result i64)
      (call $ok (call $clock (local.get $id) (i64.const 0) (i32.const 40)))
      (i64.load (i32.const 40)))
    (func $print (param $ptr i32) (param $len i32)
      (i32.store (i32.const 8) (local.get $ptr)) (i32.store (i32.const 12) (local.get $len))
      (call $ok (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16))))
    (func (export "_start") (local $r i64) (local $c i64) (local $m i64) (local $end i64) ${body})
  )`)
  const bytes = wasm.emitBinary()
  wasm.dispose()
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, {
    allowWasi: true, maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024,
  }), 'public')
  return { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 256 * 1024, maxFuel: 100_000 } as const
}

const openAt = (path: number, length: number, oflags: number, out: number) =>
  `(call $open (i32.const 3) (i32.const 0) (i32.const ${path}) (i32.const ${length}) (i32.const ${oflags}) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const ${out}))`
const pkgReader = `
  ;; Read "hello" from the package file, then try to write, create and truncate in /pkg.
  (call $ok ${openAt(100, 22, 0, 0)})
  (i32.store (i32.const 8) (i32.const 512)) (i32.store (i32.const 12) (i32.const 5))
  (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 16)))
  (call $print (i32.const 512) (i32.load (i32.const 16)))
  (call $is (i32.eq ${openAt(100, 22, 9, 4)} (i32.const 69)))
  (call $is (i32.eq ${openAt(140, 20, 0, 4)} (i32.const 44)))
  (call $is (i32.eq ${openAt(140, 20, 1, 4)} (i32.const 69)))
  (i32.store (i32.const 8) (i32.const 512)) (i32.store (i32.const 12) (i32.const 1))
  (call $is (i32.eq (call $write (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 16)) (i32.const 8)))
  ;; Its size, and the package directory's first entry.
  (call $ok (call $stat (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 22) (i32.const 256)))
  (call $is (i64.eq (i64.load (i32.const 288)) (i64.const 9)))
  (call $ok ${openAt(180, 8, 2, 4)})
  (call $ok (call $dir (i32.load (i32.const 4)) (i32.const 320) (i32.const 64) (i64.const 0) (i32.const 20)))
  (call $is (i32.eq (i32.load (i32.const 336)) (i32.const 3)))
  (call $is (i32.eq (i32.load8_u (i32.const 344)) (i32.const 108)))
  ;; Suspend with the file open, then read the rest from where it stopped.
  (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))
  (i32.store (i32.const 8) (i32.const 512)) (i32.store (i32.const 12) (i32.const 64))
  (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 16)))
  (call $print (i32.const 512) (i32.load (i32.const 16)))`
const pkgPaths = `(data (i32.const 100) "pkg/data/lib/hello.txt") (data (i32.const 140) "pkg/data/lib/missing") (data (i32.const 180) "pkg/data")`

it('mounts input packages read-only at /pkg in a resident process, outside its drive reads and checkpoint', async () => {
  const { cas, drive } = await fixture('')
  const descriptor = await guest(cas, pkgReader, pkgPaths)
  const content = utf8('hello pkg')
  const packages = { data: (await putTreeDag(cas, { 'lib/hello.txt': content }, 'public')).ref }
  const run = (quantum: Record<string, unknown>, inputPackages: Record<string, string> = packages) => executeWasiProcV3({
    cas, descriptor, partition: 'public', context: { drive: drive('A') },
    inputs: { packages: inputPackages, quantum: { entry: '_start', quantumFuel: 50_000, vfsAllow: ['/mnt/allowed'], ...quantum } },
  })
  const first = await run({})
  // A drive narrowed to /mnt/allowed still sees /pkg, and reading it is no drive read.
  expect(first.output).toMatchObject({ status: 'suspended', stdout: 'hello' })
  expect(first.reads).toEqual({ entries: {}, dirs: {}, log: [], pure: true })
  const checkpointRoot = (first.output as { checkpointRoot: string }).checkpointRoot
  // The open package file is reopened from the package on resume, never copied into the checkpoint.
  const stored = decodeUtf8((await cas.get(checkpointRoot.slice('cas:sha256-'.length), 'public'))!.bytes)
  expect(stored).toContain('"/pkg/data/lib/hello.txt"')
  expect(stored).not.toContain(bytesToBase64(content))
  expect((await run({})).output).toEqual(first.output)
  const second = await run({ checkpointRoot, deliveries: [{ kind: 'message', data: 'go' }] })
  expect(second.output).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'hello pkg', commands: [] })
  expect(second.reads).toEqual({ entries: {}, dirs: {}, log: [], pure: true })
  // Nearest refusal: without the package the open fails and the guest traps.
  expect((await run({}, {})).output).toEqual({ rejected: 'wasi:wasm_continuation_guest_trap' })
})

// CLOCK_REALTIME (0) is the operation's time, the CPU clock (2) the work done, 1,500 units of fuel a
// microsecond, and CLOCK_MONOTONIC (1) the time since the job started, plus the CPU clock.
const clockSpin = `
  (local.set $r (call $now (i32.const 0)))
  (local.set $c (call $now (i32.const 2)))
  (local.set $m (call $now (i32.const 1)))
  (call $is (i64.ge_u (local.get $m) (local.get $c)))
  (call $is (i64.lt_u (i64.sub (local.get $m) (local.get $c)) (i64.const 1000)))
  ;; Wait 5 us by spinning on the monotonic clock: it advances with the work done.
  (local.set $end (i64.add (local.get $m) (i64.const 5000)))
  (loop $spin (br_if $spin (i64.lt_u (call $now (i32.const 1)) (local.get $end))))
  (call $print (i32.const 600) (i32.const 5))
  (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))
  ;; Resumed: the clock went on by as much as the operation's time.
  (local.set $c (call $now (i32.const 2)))
  (local.set $m (call $now (i32.const 1)))
  (call $is (i64.ge_u (local.get $m) (local.get $end)))
  (local.set $r (i64.sub (call $now (i32.const 0)) (local.get $r)))
  (call $is (i64.ge_u (i64.sub (local.get $m) (local.get $c)) (local.get $r)))
  (call $is (i64.lt_u (i64.sub (local.get $m) (local.get $c)) (i64.add (local.get $r) (i64.const 1000))))
  (call $print (i32.const 606) (i32.const 3))`

it('advances the monotonic clock with fuel across steps and forks, identically on replay', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const descriptor = await guest(cas, clockSpin, '(data (i32.const 600) "spun\\n") (data (i32.const 606) "ok\\n")')
  const step = async (timeMs: number, quantum: Record<string, unknown>) => (await executeWasiProcV3({
    cas, descriptor, partition: 'public', context: {},
    inputs: { timeMs, elapsedMs: timeMs - T, intentId: 'a'.repeat(64), quantum: { entry: '_start', quantumFuel: 50_000, ...quantum } },
  })).output as { status: string; stdout?: string; checkpointRoot: string; cumulativeFuelUsed: string; rejected?: string }
  const T = 1_700_000_000_000
  const first = await step(T, {})
  expect(first).toMatchObject({ status: 'suspended', stdout: 'spun\n' })
  // The spin's 5 µs are 7,500 units of fuel.
  expect(Number(first.cumulativeFuelUsed)).toBeGreaterThan(7_500)
  expect(Number(first.cumulativeFuelUsed)).toBeLessThan(10_000)
  expect(await step(T, {})).toEqual(first)
  const resume = (timeMs: number) => step(timeMs, { checkpointRoot: first.checkpointRoot, deliveries: [{ kind: 'message', data: 'go' }] })
  // Forks of one checkpoint resumed at once and later both continue its clock.
  for (const at of [T, T + 60_000]) expect(await resume(at)).toMatchObject({ status: 'exited', stdout: 'spun\nok\n' })
  // Retained and restored: a spin interrupted every 1,000 units of fuel reaches the same end.
  let cut = await step(T, { quantumFuel: 1_000 })
  for (let i = 0; cut.status === 'suspended' && cut.stdout === '' && i < 64; i++) {
    cut = await step(T, { quantumFuel: 1_000, checkpointRoot: cut.checkpointRoot })
  }
  expect(cut).toMatchObject({ status: 'suspended', stdout: 'spun\n', cumulativeFuelUsed: first.cumulativeFuelUsed })
  // Nearest refusal: a 5 µs wait cannot fit in less fuel than it takes.
  expect(await step(T, { maxFuel: 4_000, quantumFuel: 4_000 })).toEqual({ rejected: 'wasi:wasm_continuation_fuel_exhausted' })
})

it('resumes a process with a 30 MiB memory image from a cold store', async () => {
  const pages = 30 * 16 // 64 KiB Wasm pages
  // Each 4 KiB checkpoint page holds its own index, so no two pages share a node. After the
  // resume the guest checks every page.
  const wasm = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (memory (export "memory") ${pages})
    (data (i32.const 16) "ok\\n")
    (func (export "_start") (local $p i32)
      (local.set $p (i32.const 4096))
      (loop $fill
        (i32.store (local.get $p) (local.get $p))
        (local.set $p (i32.add (local.get $p) (i32.const 4096)))
        (br_if $fill (i32.lt_u (local.get $p) (i32.const ${pages * 65536}))))
      (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))
      (local.set $p (i32.const 4096))
      (loop $check
        (if (i32.ne (i32.load (local.get $p)) (local.get $p)) (then (unreachable)))
        (local.set $p (i32.add (local.get $p) (i32.const 4096)))
        (br_if $check (i32.lt_u (local.get $p) (i32.const ${pages * 65536}))))
      (i32.store (i32.const 0) (i32.const 16)) (i32.store (i32.const 4) (i32.const 3))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  )`)
  const bytes = wasm.emitBinary()
  wasm.dispose()
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const maxMemoryBytes = 32 * 1024 * 1024
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, {
    allowWasi: true, maxMemoryBytes, stackMemoryBytes: 64 * 1024,
  }), 'public')
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes, maxFuel: 1_000_000 }
  const run = (executionCas: ContentAddressedStore, quantum: Record<string, unknown>) => executeWasiProcV3({
    cas: executionCas, descriptor, partition: 'public', context: {},
    inputs: { quantum: { entry: '_start', quantumFuel: 500_000, ...quantum } },
  })
  const first = (await run(cas, {})).output as { status: string; checkpointRoot: string }
  expect(first.status).toBe('suspended')
  // Another process resumes it: no instance parked here, and a cold store, which holds the image
  // but has none of its 7,680 pages in memory.
  await cas.stored()
  clearWarmContinuationInstances()
  const cold = new ContentAddressedStore({ store })
  // A failed resume is an outcome the assertion sees, not an error that ends the test.
  const resumed = await run(cold, { checkpointRoot: first.checkpointRoot, deliveries: [{ kind: 'message', data: 'go' }] })
    .then(res => res.output, (error: unknown) => ({ failed: error instanceof Error ? error.message : String(error) }))
  expect(resumed).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'ok\n' })
}, 120_000)

it('takes a stored program as it is at every step, without a copy', async () => {
  const module = binaryen.parseText(`(module (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (memory (export "memory") 1) (func (export "_start") (loop $l (drop (call $wait (i32.const 0))) (br $l))))`)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), maxMemoryBytes = 1 << 20
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(module.emitBinary(), { allowWasi: true, maxMemoryBytes }), 'public')
  module.dispose()
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes, maxFuel: 1_000_000 }
  const before = perfCounters()
  let at: { checkpointRoot?: string } = {}
  for (let i = 0; i < 4; i++) {
    at = (await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', quantumFuel: 100_000, ...at } } })).output as typeof at
    expect(at.checkpointRoot).toBeDefined()
    at = { checkpointRoot: at.checkpointRoot! }
  }
  const more = (name: string) => (perfCounters()[name] ?? 0) - (before[name] ?? 0)
  // Its module and its source are each checked once
  expect({ copies: more('wasm-continuation.program-copy'), checks: more('wasm-continuation.program-hash') }).toEqual({ copies: 0, checks: 2 })
})

// `/dev/chronolog`: a program writes one JSON request (here in two pieces), reads the whole answer,
// and finds end of file after it. `pause` waits for input between the write and the read, so a
// resident process holds the answer across a checkpoint.
function deviceGuest(request: string, options: { readonly repeat?: number; readonly pause?: boolean } = {}): Uint8Array {
  const bytes = utf8(request)
  const wat = Array.from(bytes, b => `\\${b.toString(16).padStart(2, '0')}`).join('')
  const wasm = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    ${options.pause === true ? '(import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))' : ''}
    (memory (export "memory") 1)
    (data (i32.const 100) "dev/chronolog")
    (data (i32.const 1024) "${wat}")
    (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
    (func (export "_start") (local $i i32) (local $n i32)
      (call $ok ${openAt(100, 13, 0, 0)})
      (loop $again
        (i32.store (i32.const 8) (i32.const 1024)) (i32.store (i32.const 12) (i32.const 10))
        (i32.store (i32.const 16) (i32.const 1034)) (i32.store (i32.const 20) (i32.const ${bytes.byteLength - 10}))
        (call $ok (call $write (i32.load (i32.const 0)) (i32.const 8) (i32.const 2) (i32.const 24)))
        ${options.pause === true ? '(loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))' : ''}
        (i32.store (i32.const 8) (i32.const 4096)) (i32.store (i32.const 12) (i32.const 2048))
        (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 24)))
        (local.set $n (i32.load (i32.const 24)))
        (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 24)))
        (if (i32.load (i32.const 24)) (then (unreachable)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $again (i32.lt_u (local.get $i) (i32.const ${options.repeat ?? 1}))))
      (i32.store (i32.const 8) (i32.const 4096)) (i32.store (i32.const 12) (local.get $n))
      (call $ok (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 24))))
  )`)
  const out = wasm.emitBinary()
  wasm.dispose()
  return out
}

async function deviceDescriptors(cas: ContentAddressedStore, guestBytes: Uint8Array, extra: { readonly queriesLog?: true; readonly maxFuel?: number } = {}) {
  const base = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxFuel: 100_000, ...extra } as const
  return {
    oneShot: { ...base, program: casRef(await cas.put(guestBytes, [], 'public')), maxMemoryBytes: 65_536 },
    resident: {
      ...base, maxMemoryBytes: 256 * 1024,
      program: await putWasmContinuationProgram(cas, await compileWasmContinuation(guestBytes, {
        allowWasi: true, maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024,
      }), 'public'),
    },
  }
}

const sqlRequest = `${JSON.stringify({ call: 'sql_query', topic: 'db', request: { sql: 'select 42 as n' } })}\n`
const sqlQuery = { query: 'sql', arguments: { sql: 'select 42 as n', params: [] } }

it('answers a query through /dev/chronolog in a one-shot run and a resident process, as a trusting replica and a replay read it', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const asked: JsonValue[] = []
  const view = (n: number) => async (topic: string, query: JsonValue) => {
    asked.push([topic, query])
    return { value: [{ n }] as JsonValue }
  }
  const answer = `${JSON.stringify({ value: [{ n: 42 }] })}\n`
  const logRead = { topic: 'db', query: sqlQuery, answer: digestStr(canonicalJson({ value: [{ n: 42 }] })) }

  const once = await deviceDescriptors(cas, deviceGuest(sqlRequest), { queriesLog: true })
  const oneShot = () => executeWasiProcV3({ cas, descriptor: once.oneShot, inputs: {}, context: {}, partition: 'public', queryTopic: view(42) })
  const first = await oneShot()
  expect(first.output).toMatchObject({ exitCode: 0, stdout: answer })
  expect(first.reads).toEqual({ entries: {}, dirs: {}, log: [logRead], pure: false })
  expect(asked).toEqual([['db', sqlQuery]])
  // A trusting replica holds the run in the same view and refuses it in a view that answers otherwise.
  expect(await validateWasiProcV3Reads(cas, 'public', {}, first.reads as never, view(42))).toBe(true)
  expect(await validateWasiProcV3Reads(cas, 'public', {}, first.reads as never, view(43))).toBe(false)
  expect(await oneShot()).toEqual(first)

  // A resident process: the answer waits in the descriptor across the checkpoint.
  const paused = await deviceDescriptors(cas, deviceGuest(sqlRequest, { pause: true }), { queriesLog: true })
  const step = (quantum: Record<string, unknown>, queryTopic = view(42)) => executeWasiProcV3({
    cas, descriptor: paused.resident, context: {}, partition: 'public', queryTopic,
    inputs: { quantum: { entry: '_start', quantumFuel: 50_000, ...quantum } },
  })
  const asks = asked.length
  const written = await step({})
  expect(written.output).toMatchObject({ status: 'suspended', stdout: '' })
  expect(written.reads).toEqual({ entries: {}, dirs: {}, log: [logRead], pure: false })
  expect(asked.length).toBe(asks + 1)
  expect(await validateWasiProcV3Reads(cas, 'public', {}, written.reads as never, view(42))).toBe(true)
  expect(await validateWasiProcV3Reads(cas, 'public', {}, written.reads as never, view(43))).toBe(false)
  // Replayed, the step makes the same checkpoint.
  expect((await step({})).output).toEqual(written.output)
  const checkpointRoot = (written.output as { checkpointRoot: string }).checkpointRoot
  // Resumed in a view that would answer otherwise, it reads the answer its own step recorded.
  const read = await step({ checkpointRoot, deliveries: [{ kind: 'message', data: 'go' }] }, view(43))
  expect(read.output).toMatchObject({ status: 'exited', exitCode: 0, stdout: answer })
  expect(read.reads).toEqual({ entries: {}, dirs: {}, log: [], pure: true })
  // Nearest interruption: a step with nothing to answer the query cannot run.
  await expect(executeWasiProcV3({
    cas, descriptor: paused.resident, context: {}, partition: 'public', inputs: { quantum: { entry: '_start', quantumFuel: 50_000 } },
  })).rejects.toThrow('PROC_TOPIC_QUERY_UNAVAILABLE:db')
})

it('refuses /dev/chronolog calls a program may not make, and charges each request as its import', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const unauthorized = `${JSON.stringify({ error: 'chronolog:unauthorized' })}\n`
  // A view that would answer: a refused call never asks it.
  const asked: JsonValue[] = []
  const queryTopic = async (topic: string, query: JsonValue) => {
    asked.push([topic, query])
    return { value: 'answered' as JsonValue }
  }
  const refused = await deviceDescriptors(cas, deviceGuest(sqlRequest))
  const once = await executeWasiProcV3({ cas, descriptor: refused.oneShot, inputs: {}, context: {}, partition: 'public', queryTopic })
  expect(once.output).toMatchObject({ exitCode: 0, stdout: unauthorized })
  expect(once.reads.log).toEqual([])
  const resident = await executeWasiProcV3({
    cas, descriptor: refused.resident, context: {}, partition: 'public', queryTopic,
    inputs: { quantum: { entry: '_start', quantumFuel: 50_000 } },
  })
  expect(resident.output).toMatchObject({ status: 'exited', stdout: unauthorized })
  expect(resident.reads.log).toEqual([])
  expect(asked).toEqual([])

  // In a private domain nothing reaches `$content`, also not to store nodes in clear; in a public one it is a topic like any other.
  const list = { action: 'list', nodes: [{ base64: 'e30=', links: [] }] }
  const stores = await deviceDescriptors(cas, deviceGuest(`${JSON.stringify({ call: 'log_query', topic: '$content', request: list })}\n`), { queriesLog: true })
  for (const [partition, stdout, reached] of [['private', '{"error":"content:unavailable"}\n', []], ['public', '{"value":"answered"}\n', [['$content', list]]]] as const) {
    for (const [descriptor, inputs] of [[stores.oneShot, {}], [stores.resident, { quantum: { entry: '_start', quantumFuel: 50_000 } }]] as const) {
      expect((await executeWasiProcV3({ cas, descriptor, inputs, context: {}, partition, queryTopic })).output).toMatchObject({ stdout })
      expect(asked.splice(0)).toEqual(reached)
    }
  }

  // A SQL write is staged only on a topic the run may write.
  const exec = { call: 'sql_exec', request: { sql: 'insert into t values (1)' } }
  const execs = await deviceDescriptors(cas, deviceGuest(`${JSON.stringify(exec)}\n`))
  const write = (writes: string[]) => executeWasiProcV3({ cas, descriptor: execs.oneShot, inputs: { writes }, context: {}, partition: 'public' })
  expect((await write(['db'])).output).toMatchObject({ stdout: '{"value":null}\n', writes: { db: [{ command: 'exec', arguments: exec.request }] } })
  expect((await write(['db/other'])).output).toMatchObject({ stdout: unauthorized, writes: {} })
  const stage = (topicWrites: string[]) => executeWasiProcV3({
    cas, descriptor: execs.resident, context: {}, partition: 'public',
    inputs: { quantum: { entry: '_start', quantumFuel: 50_000, topicWrites } },
  })
  expect((await stage(['db'])).output).toMatchObject({ stdout: '{"value":null}\n', writes: { db: [{ command: 'exec', arguments: exec.request }] } })
  expect((await stage([])).output).toMatchObject({ stdout: unauthorized })
  // HTTP moved to `/dev/http`, so `/dev/chronolog` rejects `call: 'http'` as an unknown call.
  const http = await deviceDescriptors(cas, deviceGuest(`${JSON.stringify({ call: 'http', request: { url: 'https://example.org/', method: 'GET' } })}\n`))
  expect((await executeWasiProcV3({ cas, descriptor: http.oneShot, inputs: {}, context: {}, partition: 'public' })).output)
    .toMatchObject({ exitCode: 0, stdout: `${JSON.stringify({ error: 'chronolog:unknown_call' })}\n` })
  expect((await executeWasiProcV3({ cas, descriptor: http.resident, inputs: { quantum: { entry: '_start', quantumFuel: 50_000 } }, context: {}, partition: 'public' })).output)
    .toMatchObject({ exitCode: 0, stdout: `${JSON.stringify({ error: 'chronolog:unknown_call' })}\n` })

  // A request costs one host call and its bytes, refused or not; one that is no request costs
  // nothing. Two programs that differ only in that each make 200 requests of the same length.
  const garbled = `[${sqlRequest.slice(1, -2)}]\n`
  expect(garbled.length).toBe(sqlRequest.length)
  const costs = async (request: string, maxFuel: number) => {
    const d = await deviceDescriptors(cas, deviceGuest(request, { repeat: 200 }), { maxFuel })
    const one = (await executeWasiProcV3({ cas, descriptor: d.oneShot, inputs: {}, context: {}, partition: 'public' })).output
    const res = (await executeWasiProcV3({
      cas, descriptor: d.resident, context: {}, partition: 'public', inputs: { quantum: { entry: '_start', quantumFuel: maxFuel } },
    })).output as { cumulativeFuelUsed?: string; rejected?: string }
    return { one, resident: res }
  }
  const charged = await costs(sqlRequest, 100_000)
  const free = await costs(garbled, 100_000)
  expect(free.one).toMatchObject({ stdout: `${JSON.stringify({ error: 'chronolog:invalid_request' })}\n` })
  expect(BigInt(charged.resident.cumulativeFuelUsed!) - BigInt(free.resident.cumulativeFuelUsed!))
    .toBe(BigInt(200 * (HOST_CALL_FUEL + hostBytesFuel(sqlRequest.length - 1))))
})

// A `link` request, its answer on stdout, then (with `readBack`) the bytes of a linked file read
// back, and a wait, so the step ends suspended with what it staged. With `later`, the file is read
// after the wait, in the next step, from the drive the first step's writes made.
// `extra` adds data, and calls before the request and after the read back.
function linkGuest(request: string, readBack: string | null, later = false,
  extra: { data?: string; before?: string; after?: string } = {}): Uint8Array {
  const bytes = utf8(request)
  const hex = (b: Uint8Array) => Array.from(b, x => `\\${x.toString(16).padStart(2, '0')}`).join('')
  const back = readBack === null ? '' : `
      (call $ok ${openAt(200, utf8(readBack).byteLength, 0, 4)})
      (i32.store (i32.const 8) (i32.add (i32.const 4096) (local.get $n))) (i32.store (i32.const 12) (i32.const 1024))
      (call $ok (call $read (i32.load (i32.const 4)) (i32.const 8) (i32.const 1) (i32.const 24)))
      (local.set $n (i32.add (local.get $n) (i32.load (i32.const 24))))`
  const wasm = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_unlink_file" (func $unlink (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_rename" (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_remove_directory" (func $rmdir (param i32 i32 i32) (result i32)))
    (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 100) "dev/chronolog")
    (data (i32.const 200) "${hex(utf8(readBack ?? ''))}")
    (data (i32.const 1024) "${hex(bytes)}")
    ${extra.data ?? ''}
    (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
    (func $is (param $rc i32) (param $want i32) (if (i32.ne (local.get $rc) (local.get $want)) (then (unreachable))))
    (func (export "_start") (local $n i32)
      ${extra.before ?? ''}
      (call $ok ${openAt(100, 13, 0, 0)})
      (i32.store (i32.const 8) (i32.const 1024)) (i32.store (i32.const 12) (i32.const ${bytes.byteLength}))
      (call $ok (call $write (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 24)))
      (i32.store (i32.const 8) (i32.const 4096)) (i32.store (i32.const 12) (i32.const 1024))
      (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 24)))
      (local.set $n (i32.load (i32.const 24)))
      ${later ? '(loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))' : ''}${back}
      ${extra.after ?? ''}
      (i32.store (i32.const 8) (i32.const 4096)) (i32.store (i32.const 12) (local.get $n))
      (call $ok (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 24)))
      ${later ? '' : '(loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))'})
  )`)
  const out = wasm.emitBinary()
  wasm.dispose()
  return out
}

it('links a package directory onto the drive by reference: readable at once, staged as one writeTree', async () => {
  const { cas, drive } = await fixture('')
  const big = new Uint8Array(20_000).map((_, i) => i & 0xff)
  const tree = await putTreeDag(cas, { 'pkg/a.py': utf8('print(1)'), 'pkg/sub/b.so': big, 'other.txt': utf8('no') }, 'public')
  const link = (from: string, to: string, skip?: number) => `${JSON.stringify({ call: 'link', request: { from, to, ...(skip === undefined ? {} : { skip }) } })}\n`
  const step = async (request: string, readBack: string | null, vfsAllow?: string[], paths?: number) => {
    const d = await deviceDescriptors(cas, linkGuest(request, readBack))
    return (await executeWasiProcV3({
      cas, descriptor: { ...d.resident, packages: { wheels: tree.ref } }, context: { drive: drive('A') }, partition: 'public',
      inputs: { quantum: { entry: '_start', quantumFuel: 50_000, ...(vfsAllow === undefined ? {} : { vfsAllow }), ...(paths === undefined ? {} : { paths }) } },
    })).output as { status?: string; stdout?: string; commands?: unknown[] }
  }
  const command = writeTree([['a.py', casRef(computeBlobDagHash(utf8('print(1)'))), 8], ['sub/b.so', casRef(computeBlobDagHash(big)), 20_000]])
  const linked = await step(link('/pkg/wheels/pkg', '/mnt/note/site'), '/mnt/note/site/a.py', ['/mnt/note'])
  expect(linked).toMatchObject({ status: 'suspended', stdout: '{"value":{"files":2}}\nprint(1)',
    commands: [command] })
  // The library among them is named for whoever builds it ahead (`BuildsAhead`), outside the output.
  const d = await deviceDescriptors(cas, linkGuest(link('/pkg/wheels/pkg', '/mnt/note/site'), null))
  expect((await executeWasiProcV3({
    cas, descriptor: { ...d.resident, packages: { wheels: tree.ref } }, context: { drive: drive('A') }, partition: 'public',
    inputs: { quantum: { entry: '_start', quantumFuel: 50_000 } },
  })).libraries).toEqual([casRef(computeBlobDagHash(big))])
  // The list the command names is stored with the answer, and a replay stages the same.
  expect(await cas.get(parseCasRef(command.arguments.tree as string), 'public')).not.toBeNull()
  expect(await step(link('/pkg/wheels/pkg', '/mnt/note/site'), '/mnt/note/site/a.py', ['/mnt/note'])).toEqual(linked)

  // One of more files than the step may change links as many, and the step ends. The next says how many are left
  const some = async (skip: number) => {
    const d = await deviceDescriptors(cas, linkGuest(link('/pkg/wheels/pkg', '/mnt/note/site', skip), null)), steps: { checkpointRoot?: string; stdoutDelta?: string; commands?: unknown[] }[] = []
    do {
      const from = steps.at(-1)?.checkpointRoot
      steps.push((await executeWasiProcV3({
        cas, descriptor: { ...d.resident, packages: { wheels: tree.ref } }, context: { drive: drive('A') }, partition: 'public',
        inputs: { quantum: { entry: '_start', quantumFuel: 50_000, paths: 1, ...(from === undefined ? {} : { checkpointRoot: from }) } },
      })).output as typeof steps[number])
    } while (steps.length < 2)
    return [steps[0]!.commands, steps[1]!.commands, steps.map(step => step.stdoutDelta ?? '').join('')]
  }
  expect(await some(0)).toEqual([[writeTree([['a.py', casRef(computeBlobDagHash(utf8('print(1)'))), 8]])], undefined, '{"value":{"files":1,"left":1}}\n'])
  expect(await some(1)).toEqual([[writeTree([['sub/b.so', casRef(computeBlobDagHash(big)), 20_000]])], undefined, '{"value":{"files":1}}\n'])

  // Nearest refusals stage nothing: a target outside the process's scope, a source that is no
  // package directory, a target below a file, and a one-shot run, whose output names each write.
  const refused = async (request: string, error: string, vfsAllow?: string[]) => {
    expect(await step(request, null, vfsAllow), error).toMatchObject({ status: 'suspended', stdout: `${JSON.stringify({ error })}\n` })
    expect((await step(request, null, vfsAllow)).commands ?? []).toEqual([])
  }
  await refused(link('/pkg/wheels/pkg', '/mnt/elsewhere'), 'chronolog:unauthorized', ['/mnt/note'])
  await refused(link('/pkg/wheels/other.txt', '/mnt/note/site'), 'link:no_source')
  await refused(link('/pkg/wheels/missing', '/mnt/note/site'), 'link:no_source')
  await refused(link('/pkg/wheels/pkg', '/mnt/note/site', -1), 'chronolog:invalid_request')
  await refused(link('/pkg/wheels/pkg', '/mnt/note/a/site'), 'link:not_a_directory')
  const once = await deviceDescriptors(cas, deviceGuest(link('/pkg/wheels/pkg', '/mnt/note/site')))
  expect((await executeWasiProcV3({ cas, descriptor: { ...once.oneShot, packages: { wheels: tree.ref } }, inputs: {}, context: { drive: drive('A') }, partition: 'public' })).output)
    .toMatchObject({ exitCode: 0, stdout: `${JSON.stringify({ error: 'chronolog:unavailable' })}\n` })
})

it('a link starts its step again as often for a hundred directories as for one', async () => {
  const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
  const { drive } = await fixture('', 'public', cas)
  const { resident } = await deviceDescriptors(cas, linkGuest(`${JSON.stringify({ call: 'link', request: { from: '/pkg/wheels/pkg', to: '/mnt/note/site' } })}\n`, null), { maxFuel: 10_000_000 })
  const link = async (directories: number) => {
    const files = Object.fromEntries(Array.from({ length: directories }, (_, i) => [`pkg/${i}/f`, utf8(`${directories}:${i}`)]))
    const packages = { wheels: (await putTreeDag(cas, files, 'public')).ref }
    resetPerfCounters()
    const { output } = await executeWasiProcV3({
      cas: new ContentAddressedStore({ store }), descriptor: { ...resident, packages }, context: { drive: drive('A') }, partition: 'public',
      inputs: { quantum: { entry: '_start', quantumFuel: 5_000_000 } },
    })
    expect(output).toMatchObject({ status: 'suspended', stdout: `{"value":{"files":${directories}}}\n` })
    return perfCounters()['wasi-proc-v3.fault-restart']
  }
  expect(await link(100)).toBe(await link(1))
})

it('renames a linked file, counts linked files as a directory\'s entries, and links into a directory removed in the step', async () => {
  // pip's atomic install (a temporary name renamed over a file in a directory a link made) and its
  // rmtree, removedirs and rollback, on files linked in the same step
  const { cas, drive } = await fixture('')
  const big = new Uint8Array(20_000).map((_, i) => i & 0xff)
  const tree = await putTreeDag(cas, { 'pkg/a.py': utf8('print(1)'), 'pkg/sub/b.so': big }, 'public')
  const request = `${JSON.stringify({ call: 'link', request: { from: '/pkg/wheels/pkg', to: '/mnt/note/site' } })}\n`
  const step = async (extra: Parameters<typeof linkGuest>[3], paths?: number) => {
    const d = await deviceDescriptors(cas, linkGuest(request, null, false, extra))
    const { output } = await executeWasiProcV3({
      cas, descriptor: { ...d.resident, packages: { wheels: tree.ref } }, context: { drive: drive('A') }, partition: 'public',
      inputs: { quantum: { entry: '_start', quantumFuel: 50_000, vfsAllow: ['/mnt/note'], ...(paths === undefined ? {} : { paths }) } },
    })
    const { commands, ...rest } = output as { status?: string; stdout?: string; commands?: unknown[] }
    return { ...rest, ...(commands === undefined ? {} : { commands: withoutInodes(cas, commands) }) }
  }
  const data = `(data (i32.const 300) "mnt/note/site/a.py") (data (i32.const 330) "mnt/note/site/RECORD")
    (data (i32.const 360) "mnt/note/site/sub") (data (i32.const 380) "mnt/note/a") (data (i32.const 400) "mnt/note")
    (data (i32.const 420) "mnt/note/site/sub2")`
  const rename = '(call $rename (i32.const 3) (i32.const 300) (i32.const 18) (i32.const 3) (i32.const 330) (i32.const 20))'
  const rmdir = (at: number, length: number) => `(call $rmdir (i32.const 3) (i32.const ${at}) (i32.const ${length}))`
  const stat = (at: number, length: number) => `(call $stat (i32.const 3) (i32.const 0) (i32.const ${at}) (i32.const ${length}) (i32.const 512))`
  // The renamed file leaves the link's tree; the directory holding only a linked file is not empty.
  // A directory's rename then stages the link before it, once
  const command = writeTree([['sub/b.so', casRef(computeBlobDagHash(big)), 20_000]])
  const moveSub = '(call $rename (i32.const 3) (i32.const 360) (i32.const 17) (i32.const 3) (i32.const 420) (i32.const 18))'
  expect(await step({ data, after: `(call $ok ${rename}) (call $is ${rmdir(360, 17)} (i32.const 55)) (call $is ${stat(300, 18)} (i32.const 44)) (call $ok ${moveSub})` }))
    .toMatchObject({ status: 'suspended', commands: [
      // Made by the link, with inodes that the program may still ask for
      ...['/note/site', '/note/site/sub'].map(path => ({ command: 'mkdir', arguments: { path } })),
      command,
      { command: 'writeFile', arguments: { path: '/note/site/RECORD', base64: bytesToBase64(utf8('print(1)')), mode: 0o644 } },
      { command: 'move', arguments: { from: '/note/site/sub', to: '/note/site/sub2' } },
    ] })
  // A directory that holds more than one step may change is not moved (EXDEV): `mv` then copies it file by file
  expect(await step({ data, after: `(call $is ${moveSub} (i32.const 75))` }, 3)).toMatchObject({ status: 'suspended' })
  // A link into a directory removed earlier in the step makes it again
  expect(await step({ data, before: `(call $ok (call $unlink (i32.const 3) (i32.const 380) (i32.const 10))) (call $ok ${rmdir(400, 8)})`, after: `(call $ok ${stat(400, 8)})` }))
    .toMatchObject({ status: 'suspended', commands: [
      { command: 'delete', arguments: { path: '/note/a' } },
      { command: 'delete', arguments: { path: '/note' } },
      // The program has seen its inode
      { command: 'mkdir', arguments: { path: '/note' } },
      { command: 'writeTree', arguments: { path: '/note/site', tree: expect.any(String) } },
    ] })
})

it('applies a link with the step that made it, and the next step reads the files from the drive', async context => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const identity = createLogIdentity()
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK_MS, intervalMs: 0 }),
    creator: identity, creatorAccountId: 'installer',
  })
  const app = await LogApplicationSession.open({
    genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, derive: { policy: { mode: 'execute' } },
  })
  context.onTestFinished(() => app.close())
  await app.sync()
  const tree = await putTreeDag(app.cas, { 'pkg/a.py': utf8('print(1)'), 'pkg/sub/b.py': utf8('print(2)') }, 'public')
  const request = `${JSON.stringify({ call: 'link', request: { from: '/pkg/wheels/pkg', to: '/mnt/note/site' } })}\n`
  const d = await deviceDescriptors(app.cas, linkGuest(request, '/mnt/note/site/sub/b.py', true))
  const descriptorRef = await putWasiProcV3Descriptor(app.cas, { ...d.resident, packages: { wheels: tree.ref } })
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
  expect((await submit(update('vfs', 'writeFile', { path: '/note/a', text: 'A' }))).outcome).toBe('accepted')
  const spawn = update('procs', 'spawn', {
    pid: 'installer', spec: {
      format: 'chronolog-proc-spec/v1', program: { descriptor: descriptorRef, entry: '_start' },
      halt: { mode: 'quantum', quantumFuel: 50_000, awaitInput: true },
    },
  })
  expect((await submit(spawn)).outcome).toBe('accepted')
  const stat = (path: string) => app.query('vfs', { query: 'stat', arguments: { path } })
  expect(await stat('/note/site/a.py')).toMatchObject({ kind: 'file', size: 8, ref: casRef(computeBlobDagHash(utf8('print(1)'))) })
  expect(await stat('/note/site/sub')).toMatchObject({ kind: 'dir' })
  expect((await submit(update('procs', 'deliver', { pid: 'installer', kind: 'message', data: 'go', step: true }))).outcome).toBe('accepted')
  expect(await app.query('procs', { query: 'get', arguments: { pid: 'installer' } }))
    .toMatchObject({ status: 'exited', stdout: '{"value":{"files":2}}\nprint(2)' })
})

it('gives a process that sets no budget more than 20 steps, and one with a budget of its own no more than that', async context => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), identity = createLogIdentity()
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK_MS, intervalMs: 0 }),
    creator: identity, creatorAccountId: 'worker' })
  const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, derive: { policy: { mode: 'execute' } } })
  context.onTestFinished(() => app.close())
  await app.sync()
  const loop = wat(`(module (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32))) (memory (export "memory") 1)
    (func (export "_start") (local $i i32) (loop $l (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 160000)))) (call $exit (i32.const 7))))`)
  const program = await putWasmContinuationProgram(app.cas, await compileWasmContinuation(loop, { maxMemoryBytes: 1 << 20, stackMemoryBytes: 65536, allowWasi: true, polls: 'io+fuel' }), 'public')
  const descriptor = await putWasiProcV3Descriptor(app.cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 1 << 20, maxFuel: 10_000_000_000, program })
  const std = await seedStandardModules(app.cas)
  await app.session.bindTopic({ topic: 'procs', module: std['chronolog/proc-tree']!, imports: std, config: { derive: { descriptors: [descriptor] } } })
  await app.sync()
  /** Steps the process until it ends or takes no step any more: what it is then. */
  const life = async (pid: string, args: Record<string, JsonValue>) => {
    const send = async (command: string, rest: Record<string, JsonValue>) => {
      await app.submit({ updates: [{ topic: 'procs', input: { command, arguments: { pid, ...rest } } }] })
      await app.sync()
      return app.query<{ status: string; step: number; exitCode: number | null; fuelUsed: string }>('procs', { query: 'get', arguments: { pid } })
    }
    let proc = await send('spawn', { spec: { format: 'chronolog-proc-spec/v1', program: { descriptor, entry: '_start' } }, ...args })
    for (let step = 0; proc.status !== 'exited' && proc.step > step;) {
      step = proc.step
      proc = await send('step', {})
    }
    return proc
  }
  const plain = await life('plain', {})
  expect(plain).toMatchObject({ status: 'exited', exitCode: 7 })
  expect(plain.step).toBeGreaterThan(20)
  // A step may be as large as the caller says, and the process costs the same
  expect(await life('large', { halt: { quantumFuel: 5_000_000 } })).toMatchObject({ status: 'exited', exitCode: 7, step: 1, fuelUsed: plain.fuelUsed })
  const bounded = await life('bounded', { capabilities: { fuelBudget: 120_000 } })
  expect(bounded.exitCode).not.toBe(7)
  expect(Number(bounded.fuelUsed)).toBeLessThanOrEqual(120_000)
}, 120_000)

it('runs a C++ program that throws and catches where it waits, in one quantum or many, and as a one-shot run', async () => {
  const cxx = readFileSync(new URL('./fixtures/cxx-exceptions/main.wasm', import.meta.url))
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const limits = { maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000 }
  const descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, ...limits,
    program: await putWasmContinuationProgram(cas, await compileWasmContinuation(cxx, {
      allowWasi: true, maxMemoryBytes: limits.maxMemoryBytes, stackMemoryBytes: 64 * 1024,
    }), 'public'),
  }
  interface Output { status?: string; stdout?: string; checkpointRoot?: string; cumulativeFuelUsed?: string }
  const run = async (quantum: Record<string, JsonValue>) => (await executeWasiProcV3({
    cas, descriptor, partition: 'public', context: {},
    inputs: { quantum: { entry: '_start', tty: { raw: true }, ...quantum } },
  })).output as Output
  const done = 'start\ncleanup:b\ncaught:c\nint ok\n'
  // It waits before it throws, in a destructor while the exception unwinds, and in the handler.
  let state = await run({})
  const stdout = [state.stdout]
  for (const data of 'abc') {
    expect(state).toMatchObject({ status: 'suspended', waitReason: 'stdin' })
    state = await run({ checkpointRoot: state.checkpointRoot!, deliveries: [{ kind: 'stdin', data }] })
    stdout.push(state.stdout)
  }
  expect(stdout).toEqual(['start\n', 'start\n', 'start\ncleanup:b\n', done])
  expect(state).toMatchObject({ status: 'exited', exitCode: 0 })
  // Given all input at once, quanta of 150 fuel stop it anywhere, unwinding included. It ends the
  // same, at the same cost.
  const whole = await run({ stdin: 'abc' })
  expect(whole).toMatchObject({ status: 'exited', exitCode: 0, stdout: done })
  let sliced = await run({ stdin: 'abc', quantumFuel: 150 })
  let stops = 0
  while (sliced.status === 'suspended') {
    stops++
    sliced = await run({ checkpointRoot: sliced.checkpointRoot!, quantumFuel: 150 })
  }
  expect(stops).toBeGreaterThan(25)
  expect(sliced).toMatchObject({ status: 'exited', exitCode: 0, stdout: done, cumulativeFuelUsed: whole.cumulativeFuelUsed })
  // The same program as a one-shot run. Nearest refusal: an exception that escapes main is a trap.
  const oneShot = { ...descriptor, program: casRef(await cas.put(cxx, [], 'public')) }
  const once = async (stdin: string) => (await executeWasiProcV3({
    cas, descriptor: oneShot, partition: 'public', context: {}, inputs: { stdinBase64: bytesToBase64(utf8(stdin)) },
  })).output
  expect(await once('abc')).toMatchObject({ exitCode: 0, stdout: done })
  expect(await once('ab!')).toEqual({ rejected: 'wasi:trapped' })
  expect(await run({ stdin: 'ab!' })).toEqual({ rejected: 'wasi:wasm_continuation_guest_trap' })
})

it('a step that starts a large /pkg child compiles it beside its parent without running the step again; output, fuel and reads match the sync-only path', async () => {
  // The child prints its message; 70 KB of data make it a large module
  const message = 'hello-from-a-large-quantum-child'
  const child = wat(`(module
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 2)
    (data (i32.const 16) "${message}")
    (data (i32.const 1024) "${'x'.repeat(70_000)}")
    (func (export "_start")
      (i32.store (i32.const 0) (i32.const 16))
      (i32.store (i32.const 4) (i32.const ${message.length}))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  )`)
  expect(child.byteLength).toBeGreaterThan(WASM_SYNC_COMPILE_LIMIT)
  const parent = wat(`(module
    (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 64) "/pkg/child")
    (func (export "_start")
      (if (i32.ne (call $spawn (i32.const 64) (i32.const 10) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 128)) (i32.const 0))
        (then (unreachable))))
  )`)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(parent, {
    allowWasi: true, maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024,
  }), 'public')
  const descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 256 * 1024, maxFuel: 10_000_000,
    packages: { child: casRef(await cas.put(child, [], 'public')) },
  }
  const run = async () => {
    clearPureWasiProcV3Memo()
    clearCompiledWasiProcV3Modules()
    clearSideBuilds()
    resetWasmCompileCounters()
    resetPerfCounters()
    // A run that ends in an error is recorded as one, so the comparison below reports it
    const res = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {},
      inputs: { quantum: { entry: '_start', quantumFuel: 5_000_000 } } })
      .catch((error: unknown) => ({ output: { error: String(error) } as JsonValue, reads: null }))
    return { output: res.output, reads: res.reads, counters: { ...wasmCompileCounters }, built: perfCounters()['wasi-proc-v3.program-built'] ?? 0, restarts: perfCounters()['wasi-proc-v3.compile-restart'] ?? 0 }
  }
  const prepared = await run()
  expect(prepared.restarts).toBe(0)
  expect(prepared.output).toMatchObject({ status: 'exited', stdout: message })
  expect(prepared.counters).toMatchObject({ sync: 0, syncLarge: 0 })
  expect(prepared.built).toBe(1)
  setSyncWasmCompiles(true)
  let syncOnly: Awaited<ReturnType<typeof run>>
  try { syncOnly = await run() } finally { setSyncWasmCompiles(false) }
  expect(syncOnly.built).toBe(1)
  expect(syncOnly.restarts).toBe(0)
  expect(syncOnly.output).toEqual(prepared.output)
  expect(syncOnly.reads).toEqual(prepared.reads)
})

it('goes on in a next step once it changed as many drive paths as one fold call takes, and leaves none out', async () => {
  // Writes a file at /mnt/note/0000 up to `count`, then waits. With `renames`, after each 350 it moves a file away and back
  const writer = (count: number, renames: boolean) => wat(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_rename" (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
    (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 100) "mnt/note/0000")
    (data (i32.const 200) "mnt/note/a")
    (data (i32.const 220) "mnt/note/b")
    (func $ok (param $rc i32) (if (local.get $rc) (then (unreachable))))
    (func (export "_start") (local $n i32) (local $at i32) (local $rest i32)
      (loop $next
        (local.set $rest (local.get $n)) (local.set $at (i32.const 112))
        (loop $digit
          (i32.store8 (local.get $at) (i32.add (i32.const 48) (i32.rem_u (local.get $rest) (i32.const 10))))
          (local.set $rest (i32.div_u (local.get $rest) (i32.const 10)))
          (br_if $digit (i32.gt_u (local.tee $at (i32.sub (local.get $at) (i32.const 1))) (i32.const 108))))
        (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 13) (i32.const 1) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 0)))
        (call $ok (call $close (i32.load (i32.const 0))))
        (local.set $n (i32.add (local.get $n) (i32.const 1)))
        ${renames ? `(if (i32.eqz (i32.rem_u (local.get $n) (i32.const 350))) (then
          (call $ok (call $rename (i32.const 3) (i32.const 200) (i32.const 10) (i32.const 3) (i32.const 220) (i32.const 10)))
          (call $ok (call $rename (i32.const 3) (i32.const 220) (i32.const 10) (i32.const 3) (i32.const 200) (i32.const 10)))))` : ''}
        (br_if $next (i32.lt_u (local.get $n) (i32.const ${count}))))
      (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0))))))
  )`)
  const run = async (count: number, { renames = false, paths }: { renames?: boolean; paths?: number } = {}) => {
    const { cas, drive } = await fixture('')
    const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(writer(count, renames), { maxMemoryBytes: 1 << 20, stackMemoryBytes: 65536, allowWasi: true, polls: 'io+fuel' }), 'public')
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 1 << 20, maxFuel: 1_000_000_000 } as const
    const steps: [string, unknown][] = []
    let from: string | undefined
    do {
      const { output } = await executeWasiProcV3({ cas, descriptor, context: { drive: drive('A') }, partition: 'public',
        inputs: { quantum: { entry: '_start', quantumFuel: 100_000_000, vfsAllow: ['/mnt/note'], ...(paths === undefined ? {} : { paths }), ...(from === undefined ? {} : { checkpointRoot: from }) } } })
      const step = output as { waitReason: string; checkpointRoot: string; commands: unknown }
      from = step.checkpointRoot
      steps.push([step.waitReason, withoutInodes(cas, step.commands)])
    } while (steps.at(-1)![0] === 'quantum')
    return steps
  }
  // One command names the files of a step
  const files = (from: number, to: number) => driveTreeCommands([{ path: '/note', files: Array.from({ length: to - from }, (_, i): [string, string, number] =>
    [String(from + i).padStart(4, '0'), casRef(computeBlobDagHash(new Uint8Array(0))), 0]) }], [])
  expect(await run(2000, { paths: 800 })).toEqual([['quantum', files(0, 800)], ['quantum', files(800, 1600)], ['input', files(1600, 2000)]])
  // One path short of the limit stays one step
  expect(await run(799, { paths: 800 })).toEqual([['input', files(0, 799)]])
  // A request that names no limit has one
  expect(await run(700)).toEqual([['quantum', files(0, 600)], ['input', files(600, 700)]])
  // A rename seals what the step wrote before it into a command: its files count all the same, and it changes two paths itself
  const awayAndBack = [['a', 'b'], ['b', 'a']].map(([from, to]) => ({ command: 'move', arguments: { from: `/note/${from}`, to: `/note/${to}` } }))
  expect(await run(1900, { renames: true, paths: 800 })).toEqual([
    ['quantum', [...files(0, 350), ...awayAndBack, ...files(350, 700), ...awayAndBack, ...files(700, 792)]],
    ['quantum', [...files(792, 1050), ...awayAndBack, ...files(1050, 1400), ...awayAndBack, ...files(1400, 1584)]],
    ['input', [...files(1584, 1750), ...awayAndBack, ...files(1750, 1900)]],
  ])
})

it('charges identical host-call fuel in quantum and one-shot modes for all 14 zero-byte WASI calls', async () => {
  const raw = wat(`(module
    (import "wasi_snapshot_preview1" "args_sizes_get" (func $args_sizes (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "args_get" (func $args_get (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "environ_sizes_get" (func $env_sizes (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "environ_get" (func $env_get (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "clock_res_get" (func $clock_res (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "clock_time_get" (func $clock_time (param i32 i64 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_prestat_get" (func $prestat (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_prestat_dir_name" (func $prestat_name (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_fdstat_get" (func $fdstat (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_fdstat_set_flags" (func $fdstat_flags (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_seek" (func $seek (param i32 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_tell" (func $tell (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 64) "/tmp/f")
    (func (export "_start")
      (drop (call $args_sizes (i32.const 0) (i32.const 4)))
      (drop (call $args_get (i32.const 128) (i32.const 256)))
      (drop (call $env_sizes (i32.const 0) (i32.const 4)))
      (drop (call $env_get (i32.const 128) (i32.const 512)))
      (drop (call $clock_res (i32.const 0) (i32.const 16)))
      (drop (call $clock_time (i32.const 1) (i64.const 0) (i32.const 16)))
      (drop (call $prestat (i32.const 3) (i32.const 16)))
      (drop (call $prestat_name (i32.const 3) (i32.const 32) (i32.const 1)))
      (drop (call $fdstat (i32.const 3) (i32.const 16)))
      (drop (call $fdstat_flags (i32.const 1) (i32.const 0)))
      (drop (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 6) (i32.const 9) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 0)))
      (drop (call $seek (i32.load (i32.const 0)) (i64.const 0) (i32.const 0) (i32.const 16)))
      (drop (call $tell (i32.load (i32.const 0)) (i32.const 16)))
      (drop (call $close (i32.load (i32.const 0))))
      (drop (call $yield))
    )
  )`)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const moduleHash = await cas.put(raw, [], 'public')
  const oneShotDesc = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
    profile: WASI_PROC_V3_PROFILE,
    program: casRef(moduleHash),
    maxMemoryBytes: 256 * 1024,
    maxFuel: 100_000,
  }
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(raw, {
    allowWasi: true, maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024,
  }), 'public')
  const quantumDesc = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
    profile: WASI_PROC_V3_PROFILE,
    program,
    maxMemoryBytes: 256 * 1024,
    maxFuel: 100_000,
  }
  const env = { HOME: '/tmp' }
  const oneShot = await executeWasiProcV3({ cas, descriptor: oneShotDesc, partition: 'public', context: {}, inputs: { args: ['p'], env } })
  const quantum = await executeWasiProcV3({ cas, descriptor: quantumDesc, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', args: ['p'], env, quantumFuel: 50_000 } } })
  expect(oneShot.output).toMatchObject({ exitCode: 0 })
  expect(quantum.output).toMatchObject({ status: 'exited', exitCode: 0 })
  expect((quantum.output as { fuelUsed: number }).fuelUsed).toBe((oneShot.output as { fuelUsed: number }).fuelUsed)
})
