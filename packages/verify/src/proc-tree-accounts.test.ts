import { expect, it, type TestContext } from 'vitest'
import { putWasiProcV3Descriptor, putWasmContinuationProgram, seedStandardModules, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { admitPrincipal, createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import type { JsonValue } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { compileWasmContinuation } from '../../materializer/src/wasm-continuation-compiler.js'
import { $, fork, program } from '../../materializer/src/wasi-job-test-fixture.js'
import binaryen from 'binaryen'

// Each process of a job has an account: who started it, and from when it reads input, who typed that. What it writes is sent
// only by a step that a device of the account signs (docs/WASI_PROCESSES.md, "Whose writes a step sends"). Others compute the
// job up to there. A step's writes go out as its author's, so without this a member who steps another's job lends it their rights.

const PIPE = '(drop (call $pipe (i32.const 600) (i32.const 0)))', PIPE_IN = '(i32.load (i32.const 600))', PIPE_OUT = '(i32.load (i32.const 604))'
/** Waits for a message, and writes a row of the database and then a file. */
function told(): Uint8Array {
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_sync" (func $sync (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (import "chronolog_proc" "poll_event" (func $event (param i32 i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 1024) "/db/db/exec") (data (i32.const 1100) "/mnt/told") (data (i32.const 2048) "INSERT INTO t VALUES (1);")
    (func $ok (param $rc i32) (if (local.get $rc) (then (call $exit (local.get $rc)))))
    (func $put (param $path i32) (param $n i32) (param $flags i32)
      (call $ok (call $open (i32.const 3) (i32.const 0) (local.get $path) (local.get $n) (local.get $flags) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)))
      (i32.store (i32.const 16) (i32.const 2048)) (i32.store (i32.const 20) (i32.const 25))
      (call $ok (call $write (i32.load (i32.const 0)) (i32.const 16) (i32.const 1) (i32.const 24)))
      (call $ok (call $sync (i32.load (i32.const 0)))))
    (func (export "_start")
      (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))
      (drop (call $event (i32.const 4096) (i32.const 1024)))
      (call $put (i32.const 1024) (i32.const 11) (i32.const 0))
      (call $put (i32.const 1100) (i32.const 9) (i32.const 9))))`)
  try { return module.emitBinary() } finally { module.dispose() }
}

// Prints the file at a path
const CAT = `(func $cat (param $at i32) (param $n i32) (local $fd i32)
  (if (call $path_open (i32.const 3) (i32.const 1) (local.get $at) (local.get $n) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 16)) (then (unreachable)))
  (local.set $fd (i32.load (i32.const 16)))
  (call $show (local.get $fd))
  (drop (call $close (local.get $fd))))`
const ME = $('cat', "'/proc/self/account'")
// A terminal, and fuel enough that a step ends only where the program waits
const AT_ONCE = { tty: { cols: 80, rows: 24 }, halt: { quantumFuel: 10_000_000 } }

const ASK = `(local.set $m (call $open '/dev/http' (i32.const 0))) (drop (call $put (local.get $m) '{"method":"GET","url":"https://a.example/"}\n'))`

const LOOP = '(loop $l (br_if $l (i32.lt_u (local.tee $n (i32.add (local.get $n) (i32.const 1))) (i32.const 60000))))'
const PROGRAMS = {
  told: told(),
  now: program($('file', "'/mnt/now'")),
  // Computes over several steps, and then starts a child that writes
  child: program(`${LOOP} ${fork("(call $file '/mnt/child')")} (call $wait (i32.const -1) (i32.const 0))`),
  // Computes over several steps, and then writes
  later: program(`(loop $l (br_if $l (i32.lt_u (local.tee $n (i32.add (local.get $n) (i32.const 1))) (i32.const 60000))))
    ${$('file', "'/mnt/later'")}`),
  // A shell with a background job: the child writes once the parent has read a line and written it
  shell: program(`${PIPE} ${fork(`(call $show ${PIPE_IN}) (call $file '/mnt/background')`)}
    (call $show (i32.const 0)) (call $file '/mnt/line') (drop (call $put ${PIPE_OUT} (i32.const 527) (i32.const 1))) (call $wait (i32.const -1) (i32.const 0))`),
  reader: program(`(call $show (i32.const 0)) (call $file '/mnt/typed')`),
  // Says whom it reads for: before it reads, after each of two lines, and then a child of it of itself and of its parent
  who: program(`${ME} (call $show (i32.const 0)) ${ME} (call $show (i32.const 0)) ${ME}
    ${fork(`${ME} ${$('cat', "'/proc/1/account'")}`)} (call $wait (i32.const -1) (i32.const 0))`, CAT),
  // Asks the outside for whoever started it, then for who typed a line
  asks: program(`${ASK} (call $show (i32.const 0)) ${ASK} ${$('all', '(local.get $m)')}`),
}

async function fixture(context: TestContext) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const admin = createLogIdentity(), ada = createLogIdentity(), bob = createLogIdentity()
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: 2_500, intervalMs: 0 }), creator: admin, creatorAccountId: 'admin' })
  for (const member of [ada, bob]) await admitPrincipal(host, genesis.logId, { admitter: admin, principalHex: member.id, role: 'writer' })
  const open = async (identity: typeof admin, derive: 'execute' | 'trust' = 'execute', store = new MemoryBytesStore()) => {
    const session = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0,
      derive: { policy: derive === 'execute' ? { mode: derive } : { mode: derive, trustedSigners: '*', threshold: 1 } } })
    context.onTestFinished(() => session.close())
    await session.sync()
    return session
  }
  const owner = await open(admin)
  const imports = await seedStandardModules(owner.cas)
  const descriptors: Record<string, string> = {}
  for (const [name, bytes] of Object.entries(PROGRAMS)) {
    descriptors[name] = await putWasiProcV3Descriptor(owner.cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, queriesLog: true, processes: WASI_PROC_V3_PROCESSES_V1, maxMemoryBytes: 1 << 20, maxFuel: 100_000_000,
      program: await putWasmContinuationProgram(owner.cas, await compileWasmContinuation(bytes, { maxMemoryBytes: 1 << 20, stackMemoryBytes: 65_536, allowWasi: true })) })
  }
  expect((await owner.session.bindTopic({ topic: 'procs', module: imports['chronolog/proc-tree']!, imports, config: { derive: { descriptors: Object.values(descriptors) } } })).ok).toBe(true)
  expect((await owner.session.bindTopic({ topic: 'vfs', module: imports['chronolog/vfs']!, imports, config: { takesFrom: ['procs'] } })).ok).toBe(true)
  expect((await owner.session.bindTopic({ topic: 'db', module: imports['chronolog/sql']!, imports, config: { takesFrom: ['procs'] } })).ok).toBe(true)
  await owner.submit({ updates: [{ topic: 'db', input: { command: 'exec', arguments: { sql: 'CREATE TABLE t(v INTEGER)' } } }] })
  await owner.sync()
  const sessions = { admin: owner, ada: await open(ada), bob: await open(bob) }
  const members = { admin, ada, bob }
  type Member = keyof typeof sessions
  const send = async (who: Member, command: string, args: Record<string, JsonValue>) => {
    const session = sessions[who]
    await session.sync()
    const op = await session.submit({ updates: [{ topic: 'procs', input: { command, arguments: args } }] })
    await session.session.publishAttestations()
    await session.sync()
    return op.materialized()
  }
  const everyone = { compute: 'writers', deliver: 'writers', signal: 'writers', fork: 'writers' }
  const spawn = (name: keyof typeof PROGRAMS, more: Record<string, JsonValue> = {}) =>
    send('ada', 'spawn', { pid: name, descriptorRef: descriptors[name]!, wasi: true, entry: '_start', permissions: everyone, halt: { quantumFuel: 100_000 }, ...more })
  const type = (who: Member, pid: string, data: string, step = true) => send(who, 'deliver', { pid, kind: 'stdin', data, step })
  const get = async (pid: string, session = owner) => {
    await session.sync()
    return (await session.query<Record<string, JsonValue>>('procs', { query: 'get', arguments: { pid } }))
  }
  /** Who wrote the drive's file, by name; null where there is none. */
  const writer = async (path: string, session = owner) => {
    await session.sync()
    const entry = await session.query<{ updatedBy: string } | null>('vfs', { query: 'stat', arguments: { path: path.slice('/mnt'.length) } })
    return entry === null ? null : Object.entries(members).find(([, m]) => m.id === entry.updatedBy)?.[0] ?? entry.updatedBy
  }
  /** Executing and trusting replicas that read the whole log agree with the live one, and so does one reopened from what it stored. */
  const agree = async (pid: string, paths: readonly string[]) => {
    const expected = [await get(pid), await Promise.all(paths.map(path => writer(path)))]
    const store = new MemoryBytesStore()
    for (const derive of ['execute', 'trust'] as const) {
      const replica = await open(admin, derive, derive === 'execute' ? store : new MemoryBytesStore())
      expect([await get(pid, replica), await Promise.all(paths.map(path => writer(path, replica)))]).toEqual(expected)
      await replica.close()
    }
    const restored = await open(admin, 'execute', store)
    expect([await get(pid, restored), await Promise.all(paths.map(path => writer(path, restored)))]).toEqual(expected)
  }
  /** How many rows the processes have inserted. */
  const rows = async () => {
    await owner.sync()
    return (await owner.query<{ rows: number[][] }>('db', { query: 'sql', arguments: { sql: 'SELECT v FROM t' } })).rows.length
  }
  return { ada, bob, send, spawn, type, get, writer, rows, agree }
}

it('computes another account\'s job up to its first write, which only a device of that account sends', async context => {
  const { ada, send, spawn, get, writer, agree } = await fixture(context)
  expect(await spawn('later')).toMatchObject({ outcome: 'accepted' })
  expect(await get('later')).toMatchObject({ status: 'yielded' })
  let steps = 0
  while ((await get('later')).status === 'yielded' && steps < 20) {
    expect(await send('bob', 'step', { pid: 'later' })).toMatchObject({ outcome: 'accepted' })
    steps++
  }
  expect(await get('later')).toMatchObject({ status: 'waiting', waitReason: 'writer', waitsFor: [ada.id] })
  expect(await writer('/mnt/later')).toBeNull()
  // Nobody but Ada has anything to do here, and an administrator viewing lends nothing
  const waiting = await get('later')
  expect(await send('bob', 'step', { pid: 'later' })).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:input_pending' })
  expect(await send('admin', 'step', { pid: 'later' })).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:input_pending' })
  expect(await get('later')).toEqual(waiting)
  expect(await send('ada', 'step', { pid: 'later' })).toMatchObject({ outcome: 'accepted' })
  expect(await get('later')).toMatchObject({ status: 'exited', exitCode: 0 })
  expect(await writer('/mnt/later')).toBe('ada')
  await agree('later', ['/mnt/later'])
})

it('lends nothing to an administrator who steps the job while it computes', async context => {
  const { ada, send, spawn, get, writer } = await fixture(context)
  expect(await spawn('later')).toMatchObject({ outcome: 'accepted' })
  for (let steps = 0; (await get('later')).status === 'yielded' && steps < 20; steps++) {
    expect(await send('admin', 'step', { pid: 'later' })).toMatchObject({ outcome: 'accepted' })
  }
  expect(await get('later')).toMatchObject({ status: 'waiting', waitReason: 'writer', waitsFor: [ada.id] })
  expect(await writer('/mnt/later')).toBeNull()
})

it('runs a line as who typed it while the starter\'s background process waits for the starter', async context => {
  const { ada, send, spawn, type, get, writer, agree } = await fixture(context)
  expect(await spawn('shell', { tty: { cols: 80, rows: 24 } })).toMatchObject({ outcome: 'accepted' })
  expect(await type('bob', 'shell', 'go\n')).toMatchObject({ outcome: 'accepted' })
  expect(await writer('/mnt/line')).toBe('bob')
  expect(await writer('/mnt/background')).toBeNull()
  expect(await get('shell')).toMatchObject({ status: 'waiting', waitReason: 'writer', waitsFor: [ada.id] })
  await agree('shell', ['/mnt/line', '/mnt/background'])
  expect(await send('ada', 'step', { pid: 'shell' })).toMatchObject({ outcome: 'accepted' })
  expect(await get('shell')).toMatchObject({ status: 'exited', exitCode: 0 })
  expect(await writer('/mnt/background')).toBe('ada')
  await agree('shell', ['/mnt/line', '/mnt/background'])
})

it('takes the typer\'s account when a process reads their input, whoever computes that step', async context => {
  const { bob, send, spawn, type, get, writer, agree } = await fixture(context)
  expect(await spawn('reader', { tty: { cols: 80, rows: 24 } })).toMatchObject({ outcome: 'accepted' })
  expect(await type('bob', 'reader', 'hi\n', false)).toMatchObject({ outcome: 'accepted' })
  expect(await send('ada', 'step', { pid: 'reader' })).toMatchObject({ outcome: 'accepted' })
  expect(await get('reader')).toMatchObject({ status: 'waiting', waitReason: 'writer', waitsFor: [bob.id] })
  expect(await writer('/mnt/typed')).toBeNull()
  expect(await send('bob', 'step', { pid: 'reader' })).toMatchObject({ outcome: 'accepted' })
  expect(await get('reader')).toMatchObject({ status: 'exited', exitCode: 0 })
  expect(await writer('/mnt/typed')).toBe('bob')
  expect((await get('reader')).stdout).toEqual(expect.stringContaining('hi'))
  await agree('reader', ['/mnt/typed'])
})

it('does not end another\'s unfinished line', async context => {
  const { spawn, type, get, writer } = await fixture(context)
  expect(await spawn('reader', { tty: { cols: 80, rows: 24 } })).toMatchObject({ outcome: 'accepted' })
  expect(await type('bob', 'reader', 'planted ')).toMatchObject({ outcome: 'accepted' })
  expect(await type('ada', 'reader', 'mine\n')).toMatchObject({ outcome: 'accepted' })
  expect(await get('reader')).toMatchObject({ status: 'exited', exitCode: 0 })
  expect(await writer('/mnt/typed')).toBe('ada')
  // The terminal showed Bob's characters as they came; what the program read is Ada's line alone
  expect((await get('reader')).stdout).toBe('planted \r\nmine\r\nmine\r\n')
})

it('writes for who sent the message that a process takes, to topics as to the drive', async context => {
  const { bob, send, spawn, get, writer, rows, agree } = await fixture(context)
  expect(await spawn('told', { capabilities: { topicWrites: ['db', 'vfs'] } })).toMatchObject({ outcome: 'accepted' })
  expect(await get('told')).toMatchObject({ status: 'waiting' })
  expect(await send('bob', 'deliver', { pid: 'told', kind: 'message', data: 'go' })).toMatchObject({ outcome: 'accepted' })
  expect(await send('ada', 'step', { pid: 'told' })).toMatchObject({ outcome: 'accepted' })
  expect(await get('told')).toMatchObject({ status: 'waiting', waitReason: 'writer', waitsFor: [bob.id] })
  expect([await rows(), await writer('/mnt/told')]).toEqual([0, null])
  await agree('told', ['/mnt/told'])
  expect(await send('bob', 'step', { pid: 'told' })).toMatchObject({ outcome: 'accepted' })
  expect(await get('told')).toMatchObject({ status: 'exited', exitCode: 0 })
  expect([await rows(), await writer('/mnt/told')]).toEqual([1, 'bob'])
  await agree('told', ['/mnt/told'])
})

it('refuses a first step of another that would write at once', async context => {
  const { send, spawn, get, writer } = await fixture(context)
  expect(await spawn('now', { runFirstQuantum: false })).toMatchObject({ outcome: 'accepted' })
  const spawned = await get('now')
  expect(await send('bob', 'step', { pid: 'now' })).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:wasi:another_writer' })
  expect(await get('now')).toEqual(spawned)
  expect(await send('ada', 'step', { pid: 'now' })).toMatchObject({ outcome: 'accepted' })
  expect(await writer('/mnt/now')).toBe('ada')
})

it('holds back the process that starts one that would write, until a step of its account', async context => {
  const { ada, send, spawn, get, writer, agree } = await fixture(context)
  expect(await spawn('child')).toMatchObject({ outcome: 'accepted' })
  for (let steps = 0; (await get('child')).status === 'yielded' && steps < 20; steps++) {
    expect(await send('bob', 'step', { pid: 'child' })).toMatchObject({ outcome: 'accepted' })
  }
  expect(await get('child')).toMatchObject({ status: 'waiting', waitReason: 'writer', waitsFor: [ada.id] })
  expect(await writer('/mnt/child')).toBeNull()
  await agree('child', ['/mnt/child'])
  expect(await send('ada', 'step', { pid: 'child' })).toMatchObject({ outcome: 'accepted' })
  expect(await get('child')).toMatchObject({ status: 'exited', exitCode: 0 })
  expect(await writer('/mnt/child')).toBe('ada')
})

it('lets another end a job that waits for its account, and writes nothing of it', async context => {
  const { send, spawn, get, writer } = await fixture(context)
  expect(await spawn('later')).toMatchObject({ outcome: 'accepted' })
  for (let steps = 0; (await get('later')).status === 'yielded' && steps < 20; steps++) await send('bob', 'step', { pid: 'later' })
  expect(await send('bob', 'signal', { pid: 'later', signal: 'SIGKILL', step: true })).toMatchObject({ outcome: 'accepted' })
  const ended = await get('later')
  expect(ended).toMatchObject({ status: 'killed' })
  expect(ended.waitsFor).toBeUndefined()
  expect(await writer('/mnt/later')).toBeNull()
})

it('tells a program the account it writes for, its starter\'s until it reads another\'s input', async context => {
  const { ada, spawn, type, get, agree } = await fixture(context)
  // The first step, which is asked for as one for everybody and made again for this starter
  expect(await spawn('who', AT_ONCE)).toMatchObject({ outcome: 'accepted' })
  expect((await get('who')).stdout).toBe(`${ada.id}\r\n`)
  expect(await type('ada', 'who', 'one\n')).toMatchObject({ outcome: 'accepted' })
  expect(await type('ada', 'who', 'two\n')).toMatchObject({ outcome: 'accepted' })
  const said = `${ada.id}\r\n`
  expect((await get('who')).stdout).toBe(`${said}one\r\none\r\n${said}two\r\ntwo\r\n${said}${said}${said}0 `)
  await agree('who', [])
})

it('tells a program a second account once it reads that one\'s input, whoever computes the step', async context => {
  const { ada, bob, send, spawn, type, get, agree } = await fixture(context)
  expect(await spawn('who', AT_ONCE)).toMatchObject({ outcome: 'accepted' })
  expect(await type('bob', 'who', 'one\n', false)).toMatchObject({ outcome: 'accepted' })
  // Ada computes Bob's line: looking is not writing
  expect(await send('ada', 'step', { pid: 'who' })).toMatchObject({ outcome: 'accepted' })
  const first = `${ada.id}\r\n`, second = `${bob.id}\r\n`
  expect((await get('who')).stdout).toBe(`${first}one\r\none\r\n${second}`)
  expect(await type('ada', 'who', 'two\n')).toMatchObject({ outcome: 'accepted' })
  expect((await get('who')).stdout).toBe(`${first}one\r\none\r\n${second}two\r\ntwo\r\n${first}${first}${first}0 `)
  await agree('who', [])
})

it('has what a process asks of the outside answered by whoever it asks for, not by whoever started the job', async context => {
  const { ada, bob, send, spawn, type, get, agree } = await fixture(context)
  expect(await spawn('asks', AT_ONCE)).toMatchObject({ outcome: 'accepted' })
  // The member who signs the step in which it asks has no part in it
  expect(await type('bob', 'asks', 'x\r')).toMatchObject({ outcome: 'accepted' })
  const { exchanges, incarnation } = await get('asks') as { exchanges: { id: number; digest: string; account?: string }[]; incarnation: number }
  expect(exchanges).toMatchObject([{ id: 1 }, { id: 2, account: bob.id, device: bob.id }])
  for (const field of ['account', 'device']) expect(exchanges[0]).not.toHaveProperty(field)
  const answer = (who: 'ada' | 'bob' | 'admin', id: number, signer: string) => send(who, 'deliver', { pid: 'asks', kind: 'http', incarnation, step: true,
    answers: [{ id, digest: exchanges[0]!.digest, n: 0, approval: 'once', via: 'direct', signer, parts: [{ head: { status: 200, headers: [], url: 'https://a.example/' } }, { data: 'YQ==', size: 1 }, { end: true }] }] })
  expect(await answer('ada', 2, ada.id)).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:http_owner_required' })
  expect(await answer('bob', 1, bob.id)).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:http_owner_required' })
  expect(await get('asks')).toMatchObject({ status: 'waiting' })
  expect(await answer('ada', 1, ada.id)).toMatchObject({ outcome: 'accepted' })
  expect(await answer('bob', 2, bob.id)).toMatchObject({ outcome: 'accepted' })
  expect(await get('asks')).toMatchObject({ status: 'exited', exitCode: 0 })
  await agree('asks', [])
})
