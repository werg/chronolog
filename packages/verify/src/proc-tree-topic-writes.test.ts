import binaryen from 'binaryen'
import { expect, it, type TestContext } from 'vitest'
import { putWasiProcV3Descriptor, putWasmContinuationProgram, seedStandardModules, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import type { JsonValue } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { compileWasmContinuation } from '../../materializer/src/wasm-continuation-compiler.js'

// What a resident process writes to a topic goes out with the step that syncs it, in that step's
// fact, all or none (docs/WASI_PROCESSES.md): here to a SQL topic through its control file.

const EXEC = '/db/db/exec', OTHER = '/sys/topics/other/ctl'
const SYNC = '(call $ok (call $sync (i32.load (i32.const 0))))'
const WAIT = '(loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))'
const CREATE = 1
const say = (text: string) => ({ text })

/** Opens `path`, and writes, syncs and waits as `steps` say; its end closes the file. */
function program(path: string, steps: readonly (string | { readonly text: string })[], flags = 0): Uint8Array {
  const data: string[] = []
  const body = steps.map((step, i) => {
    if (typeof step === 'string') return step
    data.push(`(data (i32.const ${2048 + i * 256}) "${step.text.replace(/["\n]/gu, c => c === '"' ? '\\22' : '\\0a')}")`)
    return `(i32.store (i32.const 16) (i32.const ${2048 + i * 256})) (i32.store (i32.const 20) (i32.const ${step.text.length}))
      (call $ok (call $write (i32.load (i32.const 0)) (i32.const 16) (i32.const 1) (i32.const 24)))`
  })
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_sync" (func $sync (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 1024) "${path}") ${data.join(' ')}
    (func $ok (param $rc i32) (if (local.get $rc) (then (call $exit (local.get $rc)))))
    (func (export "_start")
      (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 1024) (i32.const ${path.length}) (i32.const ${flags}) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)))
      ${body.join('\n')}))`)
  try { return module.emitBinary() } finally { module.dispose() }
}

const insert = (v: number) => say(`INSERT INTO t VALUES (${v});`)
const PROGRAMS = {
  each: program(EXEC, [insert(1), SYNC, WAIT, insert(2), SYNC]),
  whole: program(EXEC, [insert(1), WAIT, insert(2)]),
  refused: program(EXEC, [insert(1), SYNC, WAIT, insert(2), say('INSERT INTO nope VALUES (3);'), SYNC, WAIT]),
  begin: program(EXEC, [say('BEGIN;'), insert(1), SYNC, WAIT, say('COMMIT;')]),
  file: program('/mnt/f', [WAIT, say('f')], CREATE),
  file2: program('/mnt/g', [WAIT, say('g')], CREATE),
  other: program(OTHER, [say('{"command":"note"}\n'), SYNC, WAIT]),
}

async function fixture(context: TestContext) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), identity = createLogIdentity()
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: 2_500, intervalMs: 0 }),
    creator: identity, creatorAccountId: 'owner', domains: [{ domain: 'os', isDefaultDomain: true, topics: ['procs', 'db', 'vfs'] }] })
  const open = async (derive: 'execute' | 'trust', attest: boolean) => {
    const session = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: { policy: derive === 'execute' ? { mode: derive } : { mode: derive, trustedSigners: '*', threshold: 1 }, attest: attest ? 'all' : false } })
    context.onTestFinished(() => session.close())
    await session.sync()
    return session
  }
  const app = await open('execute', true)
  const imports = await seedStandardModules(app.cas)
  const descriptors: Record<string, string> = {}
  for (const [name, bytes] of Object.entries(PROGRAMS)) {
    descriptors[name] = await putWasiProcV3Descriptor(app.cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, queriesLog: true, maxMemoryBytes: 1 << 20, maxFuel: 1_000_000,
      program: await putWasmContinuationProgram(app.cas, await compileWasmContinuation(bytes, { maxMemoryBytes: 1 << 20, stackMemoryBytes: 65_536, allowWasi: true })) })
  }
  expect((await app.session.bindTopic({ domain: 'os', topic: 'procs', module: imports['chronolog/proc-tree']!, imports, config: { derive: { descriptors: Object.values(descriptors) } } })).ok).toBe(true)
  for (const [topic, name] of [['db', 'sql'], ['vfs', 'vfs']] as const) {
    expect((await app.session.bindTopic({ domain: 'os', topic, module: imports[`chronolog/${name}`]!, imports, config: { takesFrom: ['procs'] } })).ok).toBe(true)
  }
  await app.sync()
  const write = async (topic: string, command: string, args: Record<string, JsonValue>, ...more: { topic: string; input: JsonValue }[]) => {
    const op = await app.submit({ updates: [{ topic, input: { command, arguments: args } }, ...more] })
    await app.sync()
    return op.materialized()
  }
  expect(await write('db', 'migrate', { statements: ['CREATE TABLE t (v INTEGER)'] })).toMatchObject({ outcome: 'accepted' })
  const rows = async (session = app) => (await session.query<{ rows: number[][] }>('db', { query: 'sql', arguments: { sql: 'SELECT v FROM t ORDER BY v' } })).rows.flat()
  const get = (pid: string, session = app) => session.query<Record<string, JsonValue>>('procs', { query: 'get', arguments: { pid } })
  const spawn = (pid: string, name: keyof typeof PROGRAMS, topics = ['db']) => write('procs', 'spawn', { pid, descriptorRef: descriptors[name]!, wasi: true, entry: '_start', capabilities: { topicWrites: topics } })
  const go = (pid: string, ...more: { topic: string; input: JsonValue }[]) => write('procs', 'deliver', { pid, kind: 'message', data: 'go', step: true }, ...more)
  /** A file of the drive: its text, and how often it was written. */
  const file = async (path: string, session = app) => {
    const read = await session.query<{ text?: string; version?: number } | null>('vfs', { query: 'readRange', arguments: { path, encoding: 'utf8' } })
    return read && [read.text, read.version]
  }
  return { open, write, rows, get, spawn, go, file }
}

it('sends what a step synced in the fact of that step, once, and a fork sends only its own', async context => {
  const { open, write, rows, get, spawn, go } = await fixture(context)
  expect(await spawn('a', 'each')).toMatchObject({ outcome: 'accepted' })
  expect(await get('a')).toMatchObject({ status: 'waiting' })
  expect(await rows()).toEqual([1])
  expect(await write('procs', 'fork', { pid: 'a', childPid: 'b' })).toMatchObject({ outcome: 'accepted' })
  expect(await go('a')).toMatchObject({ outcome: 'accepted' })
  expect(await rows()).toEqual([1, 2])
  expect(await go('b')).toMatchObject({ outcome: 'accepted' })
  expect(await rows()).toEqual([1, 2, 2])
  for (const pid of ['a', 'b']) expect(await get(pid)).toMatchObject({ status: 'exited', exitCode: 0 })
  for (const mode of ['execute', 'trust'] as const) {
    const replica = await open(mode, false)
    expect(await rows(replica)).toEqual([1, 2, 2])
    expect(await get('a', replica)).toEqual(await get('a'))
  }
})

it('sends what was written over several steps and synced once whole, or not at all when the process is killed', async context => {
  const { write, rows, get, spawn, go } = await fixture(context)
  for (const pid of ['ends', 'ends-too', 'killed']) expect(await spawn(pid, 'whole')).toMatchObject({ outcome: 'accepted' })
  expect(await rows()).toEqual([])
  expect(await write('procs', 'signal', { pid: 'killed', signal: 'SIGKILL' })).toMatchObject({ outcome: 'accepted' })
  expect(await get('killed')).toMatchObject({ status: 'killed' })
  expect(await rows()).toEqual([])
  // Two commands of the tree in one write: each one's commands go out with it
  expect(await go('ends', { topic: 'procs', input: { command: 'deliver', arguments: { pid: 'ends-too', kind: 'message', data: 'go', step: true } } })).toMatchObject({ outcome: 'accepted' })
  expect(await get('ends')).toMatchObject({ status: 'exited', exitCode: 0 })
  expect(await rows()).toEqual([1, 1, 2, 2])
})

it('refuses a step whose write its topic refuses or that has no such topic, and the process stays before it', async context => {
  const { rows, get, spawn, go } = await fixture(context)
  expect(await spawn('a', 'refused')).toMatchObject({ outcome: 'accepted' })
  const before = await get('a')
  expect(await go('a')).toMatchObject({ outcome: 'rejected' })
  expect(await get('a')).toEqual(before)
  expect(await rows()).toEqual([1])
  // A transaction is the commands of one sync: none is left open between two
  expect(await spawn('c', 'begin')).toMatchObject({ outcome: 'rejected' })
  expect(await rows()).toEqual([1])
  expect(await spawn('b', 'other', ['other'])).toMatchObject({ outcome: 'rejected', rejectionCode: 'UNKNOWN_TOPIC_IN_DOMAIN:other' })
  expect(await get('b')).toBeNull()
})

it('puts the files each of several commands in one write makes on the drive once, and refuses a step that has no place for its file', async context => {
  const { open, get, spawn, go, file } = await fixture(context)
  for (const [pid, name] of [['a', 'file'], ['b', 'file2'], ['c', 'file']] as const) expect(await spawn(pid, name, ['vfs'])).toMatchObject({ outcome: 'accepted' })
  expect([await file('/f'), await file('/g')]).toEqual([null, null])
  expect(await go('a', { topic: 'procs', input: { command: 'deliver', arguments: { pid: 'b', kind: 'message', data: 'go', step: true } } })).toMatchObject({ outcome: 'accepted' })
  for (const session of [undefined, await open('execute', false), await open('trust', false)]) {
    expect([await file('/f', session), await file('/g', session)]).toEqual([['f', 1], ['g', 1]])
  }
  // Only the fold hands it over: no write asks for it
  const waiting = await get('c')
  expect(await go('c', { topic: 'vfs', input: { command: 'applyFrom', arguments: { topic: 'procs' } } })).toMatchObject({ outcome: 'rejected', rejectionCode: 'APPLY_ONLY_BY_FOLD:vfs' })
  expect(await get('c')).toEqual(waiting)
  // One that may not write to the drive
  expect(await spawn('d', 'file', ['db'])).toMatchObject({ outcome: 'accepted' })
  expect(await go('d')).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:topic_denied' })
  expect(await get('d')).toMatchObject({ status: 'waiting' })
  expect(await file('/f')).toEqual(['f', 1])
})
