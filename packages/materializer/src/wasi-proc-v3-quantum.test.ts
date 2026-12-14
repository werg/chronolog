import binaryen from 'binaryen'
import { expect, it } from 'vitest'
import { createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import type { JsonValue, TopicUpdate } from '@chronolog/protocol'
import { perfCounters, resetPerfCounters, resetWasmCompileCounters, setSyncWasmCompiles, utf8, WASM_SYNC_COMPILE_LIMIT, wasmCompileCounters } from '@chronolog/canonical'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly'
import { casRef, ContentAddressedStore, MemoryBytesStore, MerklePageFile } from '@chronolog/records'
import { compileWasmContinuationPrototype } from '../../../tools/prototypes/compile-wasm-continuation.js'
import { seedStandardModules } from './std-modules.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { clearCompiledWasiProcV3Modules, clearPureWasiProcV3Memo, executeWasiProcV3, putWasiProcV3Descriptor, validateWasiProcV3Reads, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

const open = (path: number, length: number, flags = 0) =>
  `(call $open (i32.const 3) (i32.const 0) (i32.const ${path}) (i32.const ${length}) (i32.const ${flags}) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 0))`
const fd = '(i32.load (i32.const 0))'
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
    (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (import "chronolog_proc" "user_lookup" (func $user (param i32 i32 i32 i32 i32) (result i32)))
    (import "chronolog_proc" "last_out_len" (func $last_len (result i32)))
    (import "chronolog_proc" "read_last_out" (func $last_read (param i32 i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 64) "/mnt/note/a")
    (data (i32.const 80) "/mnt/note/new")
    (func (export "_start") ${body})
  )`)
  const bytes = wasm.emitBinary()
  wasm.dispose()
  const store = new MemoryBytesStore()
  const cas = appCas ?? new ContentAddressedStore({ store })
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuationPrototype(bytes, {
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

it.each(['public', 'private'] as const)('reads committed %s files in a suspended quantum and reopens against the next tree', async partition => {
  const { drive, run } = await fixture(`${read} ${wait} ${read}`, partition)
  const first = await run(drive('A'))
  expect(first.output).toMatchObject({ status: 'suspended', stdout: 'A' })
  expect(first.reads).toEqual({ entries: { '/note/a': expect.stringMatching(/^[a-f0-9]{64}$/u) }, dirs: {}, log: [], pure: false })
  const second = await run(drive('B'), {
    checkpointRoot: (first.output as { checkpointRoot: string }).checkpointRoot,
    deliveries: [{ kind: 'message', data: 'go' }],
  })
  expect(second.output).toMatchObject({ status: 'exited', stdout: 'AB', commands: [] })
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

it.each(['suspended', 'exited'] as const)('rejects disallowed path operations in the %s quantum', async status => {
  const { drive, run } = await fixture(`
    ${check(open(64, 11), 76)}
    ${check(open(64, 11, 9), 76)}
    ${check('(call $stat (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 11) (i32.const 256))', 76)}
    ${check('(call $dir (i32.const 3) (i32.const 256) (i32.const 64) (i64.const 0) (i32.const 16))', 76)}
    ${check('(call $mkdir (i32.const 3) (i32.const 80) (i32.const 13))', 76)}
    ${check('(call $unlink (i32.const 3) (i32.const 64) (i32.const 11))', 76)}
    ${status === 'suspended' ? wait : ''}
  `)
  const result = await run(drive('A'), { vfsAllow: ['/mnt/allowed'] })
  expect(result.output).toMatchObject({ status })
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

for (const initial of ['initialized', 'empty']) {
  it(`commits a suspended save on an ${initial} drive and reopens the externally edited file`, async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const identity = createLogIdentity({ accountId: 'editor' })
    // The service signs the anchors: writes are final SLACK_MS after their author time
    const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
      creator: identity, domains: [{ domain: 'os', isDefaultDomain: true, topics: ['procs', 'vfs'] }],
    })
    const app = await LogApplicationSession.open({
      genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, derive: { policy: { mode: 'execute' }, attest: false },
    })
    context.onTestFinished(() => app.close())
    await app.sync()
    const { descriptor } = await fixture(`${write} ${check(`(call $close ${fd})`)} ${wait} ${read}`, 'public', app.cas)
    const descriptorRef = await putWasiProcV3Descriptor(app.cas, descriptor)
    const std = await seedStandardModules(app.cas)
    expect((await app.session.bindTopic({ domain: 'os', topic: 'vfs', module: std['chronolog/vfs']!, imports: std })).ok).toBe(true)
    expect((await app.session.bindTopic({
      domain: 'os', topic: 'procs', module: std['chronolog/proc-tree']!, imports: std,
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
    if (initial === 'initialized') {
      expect((await submit(update('vfs', 'writeFile', { path: '/note/a', text: 'A' }))).outcome).toBe('accepted')
    }
    const spawn = update('procs', 'spawn', {
      pid: 'editor', spec: {
        format: 'chronolog-proc-spec/v1', program: { descriptor: descriptorRef, entry: '_start' },
        halt: { mode: 'quantum', quantumFuel: 50_000, awaitInput: true },
      },
    })
    const apply = update('vfs', 'applyFrom', { topic: 'procs' })
    expect((await submit(spawn, apply, update('vfs', 'delete', { path: '/missing' }))).outcome).toBe('rejected')
    if (initial === 'initialized') expect(await file()).toMatchObject({ text: 'A' })
    else expect(await file()).toBeNull()
    expect((await submit(spawn, apply)).outcome).toBe('accepted')
    expect(await proc()).toMatchObject({ status: 'waiting' })
    expect(await file()).toMatchObject({ text: 'X' })
    expect((await submit(update('vfs', 'writeFile', { path: '/note/a', text: 'B' }))).outcome).toBe('accepted')
    expect((await submit(update('procs', 'deliver', { pid: 'editor', kind: 'message', data: 'go', step: true }))).outcome).toBe('accepted')
    expect(await proc()).toMatchObject({ status: 'exited', stdout: 'B' })
    expect(await file()).toMatchObject({ text: 'B' })
  })
}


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

it('a quantum that spawns a large /pkg child stops to compile it asynchronously, then runs; output, fuel and reads match the sync-only path', async () => {
  const wat = (text: string): Uint8Array => {
    const module = binaryen.parseText(text)
    const bytes = module.emitBinary()
    module.dispose()
    return bytes
  }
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
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuationPrototype(parent, {
    allowWasi: true, maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024,
  }), 'public')
  const descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 256 * 1024, maxFuel: 1_000_000,
    packages: { child: casRef(await cas.put(child, [], 'public')) },
  }
  const run = async () => {
    clearPureWasiProcV3Memo()
    clearCompiledWasiProcV3Modules()
    resetWasmCompileCounters()
    resetPerfCounters()
    // A run that ends in an error is recorded as one, so the comparison below reports it
    const res = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {},
      inputs: { quantum: { entry: '_start', quantumFuel: 500_000 } } })
      .catch((error: unknown) => ({ output: { error: String(error) } as JsonValue, reads: null }))
    return { output: res.output, reads: res.reads, counters: { ...wasmCompileCounters }, restarts: perfCounters()['wasi-proc-v3.compile-restart'] ?? 0 }
  }
  const prepared = await run()
  expect(prepared.restarts).toBe(1)
  expect(prepared.output).toMatchObject({ status: 'exited', stdout: message })
  expect(prepared.counters).toMatchObject({ async: 1, sync: 0, syncLarge: 0 })
  setSyncWasmCompiles(true)
  let syncOnly: Awaited<ReturnType<typeof run>>
  try { syncOnly = await run() } finally { setSyncWasmCompiles(false) }
  expect(syncOnly.counters).toMatchObject({ async: 0, sync: 1, syncLarge: 1 })
  expect(syncOnly.restarts).toBe(0)
  expect(syncOnly.output).toEqual(prepared.output)
  expect(syncOnly.reads).toEqual(prepared.reads)
})
