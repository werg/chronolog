import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { describe, expect, it, type TestContext } from 'vitest'
import { bytesToBase64, bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  clearPureWasiProcV3Memo, putWasiProcV3Descriptor, putWasmContinuationProgram,
  seedStandardModules, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
} from '@chronolog/materializer'
import { admitPrincipal, createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { requestDigest as exchangeDigest, type ListedExchange } from '../../materializer/src/wasi-exchange.js'
import { $, num, program } from '../../materializer/src/wasi-job-test-fixture.js'
import { compileWasmContinuation } from '../../materializer/src/wasm-continuation-compiler.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine.
 * Every step acts on the provisional state: nothing here waits for it to pass (no finality waits). */
const SLACK_MS = 2_500

interface ProcessRow {
  readonly status: string
  readonly pendingContinuation: { readonly stepId: string; readonly incarnation: number; readonly checkpointRoot: string }
  readonly nextDeadlineMs: number
  readonly fuelUsed: string
  readonly stdout: string
}

/**
 * A write's local outcome, which must come from the provisional fold: within SLACK_MS, before the
 * write could even be final. An outcome that waits for finality fails here by assertion instead of
 * hanging the test.
 */
async function provisionally<T>(outcome: Promise<T>): Promise<T> {
  // Abandoned when late: its later settling (or the session's close) must not surface
  void outcome.catch(() => undefined)
  let timer: ReturnType<typeof setTimeout> | undefined
  const late = new Promise<typeof LATE>(resolve => { timer = setTimeout(() => resolve(LATE), SLACK_MS) })
  const result = await Promise.race([outcome, late]).finally(() => clearTimeout(timer))
  expect(result, `no local outcome within ${SLACK_MS} ms: it waits for finality`).not.toBe(LATE)
  return result as T
}
const LATE = Symbol('late')

function fence(row: ProcessRow) {
  const { stepId, incarnation, checkpointRoot } = row.pendingContinuation
  return { consumedStepId: stepId, expectedCheckpointRoot: checkpointRoot, incarnation }
}

interface FixtureProgram {
  /** What a step may use. */
  readonly maxFuel?: number
  readonly maxMemoryBytes?: number
}

async function fixture(context: TestContext, wat: string | Uint8Array, limits: Record<string, JsonValue> = {}, options: FixtureProgram = {}) {
  clearPureWasiProcV3Memo()
  let bytes = wat
  if (typeof bytes === 'string') {
    const m = binaryen.parseText(bytes)
    m.setFeatures(binaryen.Features.All)
    bytes = m.emitBinary()
    m.dispose()
  }
  const memory = { maxMemoryBytes: options.maxMemoryBytes ?? 256 * 1024, stackMemoryBytes: 64 * 1024 }
  const program = await compileWasmContinuation(bytes, { ...memory, allowWasi: true })
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const identity = createLogIdentity()
  // The service signs the anchors: writes are final SLACK_MS after their author time
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: SLACK_MS, intervalMs: 0 }),
    creator: identity, creatorAccountId: 'observer', domains: [{ domain: 'os', isDefaultDomain: true, topics: ['procs', 'vfs'] }],
  })
  const app = await LogApplicationSession.open({
    genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
    derive: { policy: { mode: 'execute' }, attest: 'all' },
  })
  context.onTestFinished(() => app.close())
  await app.sync()
  const std = await seedStandardModules(app.cas)
  const descriptor = await putWasiProcV3Descriptor(app.cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program: await putWasmContinuationProgram(app.cas, program), maxMemoryBytes: memory.maxMemoryBytes, maxFuel: options.maxFuel ?? 100_000,
  })
  expect((await app.session.bindTopic({ domain: 'os', topic: 'vfs', module: std['chronolog/vfs']!, imports: std, config: { takesFrom: ['procs'] } })).ok).toBe(true)
  expect((await app.session.bindTopic({
    domain: 'os', topic: 'procs', module: std['chronolog/proc-tree']!, imports: std,
    config: { derive: { descriptors: [descriptor] }, ...limits },
  })).ok).toBe(true)
  await app.sync()
  const get = (pid = 'a') => app.query<ProcessRow>('procs', { query: 'get', arguments: { pid } })
  const submitOnly = (command: string, args: Record<string, JsonValue> = {}, authorTimeMs?: number) => app.submit({
    updates: [{ topic: 'procs', input: { command, arguments: { pid: 'a', ...args } } }],
    ...(authorTimeMs !== undefined ? { authorTimeMs } : {}),
  })
  const sync = () => app.sync()
  /** Submit a command and return its outcome as folded here: the next command acts on that provisional state. */
  async function send(command: string, args: Record<string, JsonValue> = {}, authorTimeMs?: number) {
    const op = await submitOnly(command, args, authorTimeMs)
    await app.sync()
    return provisionally(op.materialized())
  }
  type Signer = { readonly id: string }
  /** The delivering fact signs the receipt, which names that device as `signer`. */
  const sign = (fields: Record<string, JsonValue>, signer: Signer = identity) =>
    ({ format: 'chronolog-http-response/v2', logId: genesis.logId, signer: signer.id, ...fields })
  const requestDigest = (payload: JsonValue) =>
    bytesToHex(sha256Sync(utf8('chronolog/http/request/v2:' + canonicalJson(payload))))
  function witness(payload: JsonValue, signer: Signer = identity, extra: Record<string, JsonValue> = {}) {
    return sign({
      id: request.id, requestDigest: requestDigest(payload), origin: 'https://example.org', approval: 'origin', via: 'direct',
      status: 200, base64: 'b2s=', fetchedAtMs: 10, sha256: bytesToHex(sha256Sync(utf8('ok'))), ...extra,
    }, signer)
  }
  function denial(payload: JsonValue, signer: Signer = identity) {
    return sign({ id: request.id, requestDigest: requestDigest(payload), origin: 'https://example.org', approval: 'denied', error: 'denied', fetchedAtMs: 10 }, signer)
  }
  /** Admit another device as a writer and open its replica of the same log. */
  async function member(accountId: string, who = createLogIdentity()) {
    await admitPrincipal(host, genesis.logId, { admitter: identity, principalHex: who.id, role: 'writer', accountId })
    const replica = await LogApplicationSession.open({
      genesis, identity: who, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' }, attest: 'all', claimAnySize: true },
    })
    context.onTestFinished(() => replica.close())
    await replica.sync()
    async function submit(command: string, args: Record<string, JsonValue> = {}) {
      const op = await replica.submit({ updates: [{ topic: 'procs', input: { command, arguments: { pid: 'a', ...args } } }] })
      await replica.sync()
      return provisionally(op.materialized())
    }
    return { who, replica, submit }
  }
  async function reopen(mode: 'execute' | 'trust') {
    const replica = await LogApplicationSession.open({
      genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: { policy: mode === 'execute' ? { mode } : { mode, trustedSigners: '*', threshold: 1 }, attest: false },
    })
    context.onTestFinished(() => replica.close())
    await replica.sync()
    expect(replica.session.interruptedFolds.size).toBe(0)
    return replica
  }
  return { app, get, send, submitOnly, sync, witness, denial, sign, requestDigest, member, reopen }
}

const request = { format: 'chronolog-http/v2', id: 'weather', url: 'https://example.org/', method: 'GET' }
function httpGuest(json: string) {
  return '(module\n' +
    '(import "chronolog_proc" "await_http" (func $await (param i32 i32) (result i32)))\n' +
    '(import "chronolog_proc" "read_last_out" (func $read (param i32 i32) (result i32)))\n' +
    '(import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))\n' +
    '(memory (export "memory") 1 4)\n' +
    '(data (i32.const 128) ' + JSON.stringify(json) + ')\n' +
    '(func (export "_start") (local $n i32)\n' +
    ' (loop $wait (local.set $n (call $await (i32.const 128) (i32.const ' + utf8(json).length + ')))\n' +
    '   (br_if $wait (i32.eqz (local.get $n))))\n' +
    ' (if (i32.lt_s (local.get $n) (i32.const 0)) (then (return)))\n' +
    ' (i32.store (i32.const 0) (i32.const 10240))\n' +
    ' (i32.store (i32.const 4) (call $read (i32.const 10240) (i32.const 16384)))\n' +
    ' (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))))'
}

describe('proc-tree observations', () => {
  it('fences HTTP deliveries across a fork, preserves queued inputs and resumes with only the recorded bytes', async context => {
    const { app, send, submitOnly, sync, get, witness } = await fixture(context, httpGuest(JSON.stringify(request)))
    const receipt = witness(request)
    expect(await send('spawn')).toMatchObject({ outcome: 'accepted' })
    const waiting = await get()
    expect(waiting).toMatchObject({ status: 'waiting', httpRequest: request, waitReason: 'http:weather', nextDeadlineMs: null })
    const rows = await app.query<ProcessRow[]>('procs', { query: 'tree', arguments: {} })
    expect(rows[0]).toMatchObject({ inboxLen: 0, openFds: [0, 1, 2, 3], pendingContinuation: waiting.pendingContinuation })
    expect(Number(waiting.fuelUsed)).toBeGreaterThan(0)
    expect(await send('fork', { childPid: 'b' })).toMatchObject({ outcome: 'accepted' })
    const clone = await get('b')
    expect(clone.pendingContinuation.checkpointRoot).toBe(waiting.pendingContinuation.checkpointRoot)
    const deliver = { kind: 'http', requestId: request.id, data: receipt, step: true, fence: fence(waiting) }
    for (const payload of [
      { ...deliver, pid: 'b' }, { ...deliver, step: false }, { ...deliver, requestId: 'stale' },
      { ...deliver, data: { ...receipt, id: 'other' } }, { ...deliver, data: { ...receipt, base64: 'ab'.repeat(8192) } },
      { ...deliver, data: witness({ ...request, method: 'POST' }) },
      { ...deliver, fence: {} }, { kind: 'message', data: 'other', step: true },
    ]) expect(await send('deliver', payload)).toMatchObject({ outcome: 'rejected' })
    expect(await send('step')).toMatchObject({ outcome: 'rejected' })
    expect(await send('resize', { cols: 90, rows: 40, step: true })).toMatchObject({ outcome: 'rejected' })
    expect(await get()).toEqual({ ...waiting, children: ['b'], forks: { here: true } })
    expect(await send('deliver', { kind: 'message', data: 'queue' })).toMatchObject({ outcome: 'accepted' })
    const queued = await app.query<ProcessRow[]>('procs', { query: 'tree', arguments: {} })
    expect(queued[0]).toMatchObject({ inboxLen: 1, waitReason: 'http:weather' })
    expect(queued[0]).not.toHaveProperty('inbox')
    // The delivery acts on the provisional state: its outcome and the exited row are visible before it is final
    const delivered = await submitOnly('deliver', deliver)
    await sync()
    const provisional = await provisionally(delivered.materialized())
    expect(provisional).toMatchObject({ outcome: 'accepted' })
    expect((await delivered.inspect()).finalized).toBe(false)
    const done = await get()
    expect(done).toMatchObject({ status: 'exited', httpRequest: null, openFds: [] })
    expect(JSON.parse(done.stdout)).toEqual(receipt)
    expect(await send('deliver', deliver)).toMatchObject({ outcome: 'rejected' })
    expect(await get('b')).toEqual(clone)
    expect(await send('resize', { pid: 'b', cols: 90, rows: 40 })).toMatchObject({ outcome: 'accepted' })
    expect(await get('b')).toMatchObject({ status: 'waiting', waitReason: 'http:weather', tty: { cols: 90, rows: 40 } })
    expect(await send('deliver', { ...deliver, pid: 'b', fence: fence(clone) })).toMatchObject({ outcome: 'accepted' })
    expect((await get('b')).stdout).toBe(done.stdout)
    // Once final, the outcome and the state are the provisional ones
    expect(await delivered.finalized()).toMatchObject({ outcome: provisional.outcome, rejectionCode: provisional.rejectionCode })
    const provisionalTree = await app.query('procs', { query: 'tree', arguments: {} })
    await app.whenFinal('os')
    expect(await app.query('procs', { query: 'tree', arguments: {} })).toEqual(provisionalTree)
  })

  it('accepts an HTTP observation only from a device of the owning account, never from an administrator', async context => {
    const { app, get, send, witness, member, reopen } = await fixture(context, httpGuest(JSON.stringify(request)))
    const owner = await member('owner')
    const laptop = await member('owner', createLogIdentity())
    const stranger = await member('stranger')
    expect(await owner.submit('spawn')).toMatchObject({ outcome: 'accepted' })
    await app.sync()
    const waiting = await get()
    expect(waiting).toMatchObject({ status: 'waiting', owner: 'owner', waitReason: 'http:weather' })
    const deliver = (receipt: JsonValue) => ({ kind: 'http', requestId: request.id, data: receipt, step: true, fence: fence(waiting) })
    // The page administrator and another member each sign a valid receipt for themselves.
    expect(await stranger.submit('deliver', deliver(witness(request, stranger.who)))).toMatchObject({
      outcome: 'rejected', rejectionCode: 'proc:http_owner_required' })
    expect(await send('deliver', deliver(witness(request)))).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:http_owner_required' })
    // The owner's other device cannot relay a receipt that its first device signed.
    expect(await laptop.submit('deliver', deliver(witness(request, owner.who)))).toMatchObject({
      outcome: 'rejected', rejectionCode: 'proc:invalid_receipt' })
    await app.sync()
    expect(await get()).toEqual(waiting)
    const receipt = witness(request, laptop.who, { via: 'tendriller-relay', approval: 'once' })
    expect(await laptop.submit('deliver', deliver(receipt))).toMatchObject({ outcome: 'accepted' })
    await app.sync()
    const done = await get()
    expect(done).toMatchObject({ status: 'exited', httpRequest: null })
    expect(JSON.parse(done.stdout)).toEqual(receipt)
    // Executing and trusting replicas that start from nothing replay the same observation.
    for (const mode of ['execute', 'trust'] as const) {
      const cold = await reopen(mode)
      expect(await cold.query('procs', { query: 'get', arguments: { pid: 'a' } })).toEqual(done)
    }
  })

  it('completes a refused or failed request with a signed error receipt and rejects inconsistent ones', async context => {
    const { app, get, send, witness, denial, sign, requestDigest, reopen } = await fixture(context, httpGuest(JSON.stringify(request)))
    expect(await send('spawn')).toMatchObject({ outcome: 'accepted' })
    expect(await send('fork', { childPid: 'b' })).toMatchObject({ outcome: 'accepted' })
    const waiting = await get()
    const deliver = (receipt: JsonValue, row = waiting, pid = 'a') =>
      ({ pid, kind: 'http', requestId: request.id, data: receipt, step: true, fence: fence(row) })
    const base = { id: request.id, requestDigest: requestDigest(request), origin: 'https://example.org', fetchedAtMs: 10 }
    for (const data of [
      sign({ ...base, approval: 'denied', error: 'denied', status: 200 }),
      sign({ ...base, approval: 'once', error: 'denied' }),
      sign({ ...base, approval: 'once', via: 'direct', error: 'teapot' }),
      sign({ ...base, approval: 'once', via: 'carrier-pigeon', error: 'network' }),
      sign({ ...base, origin: 'https://example.org.evil', approval: 'denied', error: 'denied' }),
      sign({ ...base, approval: 'denied', error: 'denied', note: 'extra' }),
      witness(request, undefined, { headers: { 'content-type': 7 } }),
      { ...denial(request), signature: 'ab'.repeat(32) },
      { ...witness(request), signer: createLogIdentity().id },
    ]) expect(await send('deliver', deliver(data))).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:invalid_receipt' })
    expect(await get()).toEqual({ ...waiting })
    const refused = denial(request)
    expect(await send('deliver', deliver(refused))).toMatchObject({ outcome: 'accepted' })
    const done = await get()
    expect(done).toMatchObject({ status: 'exited', httpRequest: null })
    expect(JSON.parse(done.stdout)).toEqual(refused)
    const clone = await get('b')
    const failed = sign({ ...base, approval: 'once', via: 'tendriller-relay', error: 'blocked' })
    expect(await send('deliver', deliver(failed, clone, 'b'))).toMatchObject({ outcome: 'accepted' })
    expect(JSON.parse((await get('b')).stdout)).toEqual(failed)
    const cold = await reopen('execute')
    expect(await cold.query('procs', { query: 'list', arguments: {} })).toEqual(await app.query('procs', { query: 'list', arguments: {} }))
  })

  it('rejects oversized requests in the guest without creating a wait', async context => {
    const { send, get } = await fixture(context, httpGuest(' '.repeat(8193)))
    expect(await send('spawn')).toMatchObject({ outcome: 'accepted' })
    expect(await get()).toMatchObject({ status: 'exited', httpRequest: null, stdout: '' })
  })

  it('uses an exact fence and logical fact time to wake await_input with a timer event', async context => {
    const { send, get, submitOnly, sync } = await fixture(context, '(module ' +
      '(import "chronolog_proc" "await_input" (func $await (param i32) (result i32))) ' +
      '(memory (export "memory") 1 4) (func (export "_start") ' +
      '(loop $wait (br_if $wait (i32.eqz (call $await (i32.const 5000)))))))')
    // The timer is 5 s out: the steps are dated at its deadline, ahead of the clock (held until due),
    // not backdated past the window, where the signer would refuse them as late
    expect(await send('spawn')).toMatchObject({ outcome: 'accepted' })
    const row = await get(), deadlineMs = row.nextDeadlineMs
    const args = { deadlineMs, fence: fence(row) }
    const early = await submitOnly('step', args, deadlineMs - 1)
    const unfenced = await submitOnly('step', { deadlineMs }, deadlineMs)
    const due = await submitOnly('step', args, deadlineMs + 1)
    await sync()
    expect(await early.materialized()).toMatchObject({ outcome: 'rejected' })
    expect(await unfenced.materialized()).toMatchObject({ outcome: 'rejected' })
    expect(await due.materialized()).toMatchObject({ outcome: 'accepted' })
    expect(await get()).toMatchObject({ status: 'exited', nextDeadlineMs: null })
  })
})

const scopedGuest = [
  '(module',
  '(import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))',
  '(import "wasi_snapshot_preview1" "fd_tell" (func $tell (param i32 i32) (result i32)))',
  '(import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))',
  '(import "chronolog_proc" "sql_exec" (func $sql (param i32 i32 i32 i32) (result i32)))',
  '(memory (export "memory") 1 4)',
  '(data (i32.const 128) "/mnt/bot/file")',
  '(data (i32.const 192) "/mnt/bot2/file")',
  '(data (i32.const 256) "/mnt/bot/../file")',
  '(data (i32.const 320) "db/bot")',
  '(data (i32.const 384) "{}")',
  '(func (export "run") (param $at i32) (param $len i32) (param $sleep i32) (result i32) (local $rc i32)',
  ' (if (i32.eq (local.get $at) (i32.const 320)) (then',
  '   (return (call $sql (local.get $at) (local.get $len) (i32.const 384) (i32.const 2)))))',
  ' (local.set $rc (call $open (i32.const 3) (i32.const 0) (local.get $at) (local.get $len)',
  '   (i32.const 9) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 16)))',
  ' (if (local.get $sleep) (then',
  '   (loop $again (br_if $again (i32.eqz (call $wait (i32.const 0)))))',
  '   (return (call $tell (i32.load (i32.const 16)) (i32.const 24)))))',
  ' (local.get $rc)))',
].join('\n')
const ceiling = { vfsAllow: ['/mnt/bot/'], topicWrites: ['vfs', 'db/bot'], fuelBudget: 2000 }
const run = { entry: 'run', wasi: true, args: [128, 13, 0] }

/** A job that asks over `/dev/chronolog` and prints the SHA-256 of the whole answer it reads. */
function deviceHttpGuest(line: string) {
  const bytes = utf8(line)
  return `(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "chronolog_proc" "sha256" (func $sha (param i32 i32 i32) (result i32)))
    (memory (export "memory") 4)
    (data (i32.const 100) "dev/chronolog")
    (data (i32.const 1024) "${Array.from(bytes, b => `\\${b.toString(16).padStart(2, '0')}`).join('')}")
    (func (export "_start") (local $at i32) (local $rc i32)
      (if (call $open (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 13) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0))
        (then (unreachable)))
      (i32.store (i32.const 8) (i32.const 1024)) (i32.store (i32.const 12) (i32.const ${bytes.byteLength}))
      (if (call $write (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 24)) (then (unreachable)))
      (local.set $at (i32.const 65536))
      (block $done (loop $more
        (i32.store (i32.const 8) (local.get $at)) (i32.store (i32.const 12) (i32.const 65536))
        (local.set $rc (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 24)))
        ;; AGAIN until the receipt arrives: the job suspends, and the read is retried after it resumes.
        (br_if $more (i32.eq (local.get $rc) (i32.const 6)))
        (if (local.get $rc) (then (unreachable)))
        (br_if $done (i32.eqz (i32.load (i32.const 24))))
        (local.set $at (i32.add (local.get $at) (i32.load (i32.const 24))))
        (br $more)))
      (drop (call $sha (i32.const 65536) (i32.sub (local.get $at) (i32.const 65536)) (i32.const 512)))
      (i32.store (i32.const 8) (i32.const 512)) (i32.store (i32.const 12) (i32.const 64))
      (drop (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 24)))))`
}

describe('proc-tree HTTP through /dev/chronolog', () => {
  it('waits on the owner\'s receipt like await_http and reads a stored response body, the same on replay and on a trusting replica', async context => {
    const call = { call: 'http', request: { id: request.id, url: request.url, method: request.method } }
    const { app, get, send, sign, requestDigest, reopen } = await fixture(context, deviceHttpGuest(`${JSON.stringify(call)}\n`))
    expect(await send('spawn')).toMatchObject({ outcome: 'accepted' })
    expect(await send('fork', { childPid: 'b' })).toMatchObject({ outcome: 'accepted' })
    // The device's wait is the import's: the same request, reported the same way.
    const waiting = await get()
    expect(waiting).toMatchObject({ status: 'waiting', httpRequest: request, waitReason: 'http:weather', nextDeadlineMs: null })
    // A body too large to inline (100 KiB, two blob chunks) comes as a stored blob.
    const body = Uint8Array.from({ length: 100 * 1024 }, (_, i) => (i * 7 + (i >> 9)) & 0xff)
    const content = await app.content.put(body, { visibility: 'public' }) as { readonly hash: string }
    const sha256 = bytesToHex(sha256Sync(body))
    const receipt = (fields: Record<string, JsonValue>) => sign({
      id: request.id, requestDigest: requestDigest(request), origin: 'https://example.org', approval: 'origin', via: 'direct',
      status: 200, headers: { 'content-type': 'application/octet-stream' }, fetchedAtMs: 10,
      bodyRef: `cas:sha256-${content.hash}`, content, sha256, ...fields,
    })
    const deliver = (data: JsonValue, row: ProcessRow, pid = 'a') =>
      ({ pid, kind: 'http', requestId: request.id, data, step: true, fence: fence(row) })
    expect(await send('deliver', deliver(receipt({}), waiting))).toMatchObject({ outcome: 'accepted' })
    const done = await get()
    const head = utf8(`${JSON.stringify({ value: { status: 200, headers: { 'content-type': 'application/octet-stream' }, sha256, length: body.byteLength } })}\n`)
    const answer = new Uint8Array(head.byteLength + body.byteLength)
    answer.set(head)
    answer.set(body, head.byteLength)
    expect(done).toMatchObject({ status: 'exited', httpRequest: null, stdout: bytesToHex(sha256Sync(answer)) })
    // Nearest refusal: a receipt whose bytes are not the ones it names gives the job an error, not them.
    const fork = await get('b')
    expect(await send('deliver', deliver(receipt({ sha256: 'ab'.repeat(32) }), fork, 'b'))).toMatchObject({ outcome: 'accepted' })
    expect(await get('b')).toMatchObject({ status: 'exited', stdout: bytesToHex(sha256Sync(utf8(`${JSON.stringify({ error: 'http:body_mismatch' })}\n`))) })
    // Replicas that start from nothing, executing and trusting, end with the same bytes.
    for (const mode of ['execute', 'trust'] as const) {
      const cold = await reopen(mode)
      expect(await cold.query('procs', { query: 'get', arguments: { pid: 'a' } })).toEqual(done)
    }
  })

  it('answers a request for several addresses of a site with one receipt, read across steps the same on every replica', async context => {
    const also = ['https://example.org/b', 'https://EXAMPLE.org/c', 'https://example.org/d']
    const asked = { id: request.id, url: request.url, also, accept: 'application/vnd.example+json', method: 'GET' }
    const pending = { format: request.format, ...asked }
    // A step has fuel for part of the answer only, so a checkpoint is made in the middle of it
    const halt = { fuelPolicy: 'per-transition', maxFuel: 100_000, quantumFuel: 25 }
    const { app, get, send, sign, requestDigest, reopen } = await fixture(context, deviceHttpGuest(`${JSON.stringify({ call: 'http', request: asked })}\n`))
    expect(await send('spawn', { halt })).toMatchObject({ outcome: 'accepted' })
    let row = await get()
    for (; row.status === 'yielded'; row = await get()) expect(await send('step', { fence: fence(row) })).toMatchObject({ outcome: 'accepted' })
    expect(row).toMatchObject({ status: 'waiting', httpRequest: pending, waitReason: 'http:weather' })
    const body = Uint8Array.from({ length: 100 * 1024 }, (_, i) => (i * 7 + (i >> 9)) & 0xff)
    const content = await app.content.put(body, { visibility: 'public' }) as { readonly hash: string }
    const sha256 = bytesToHex(sha256Sync(body))
    const parts: JsonValue[] = [{ via: 'direct', status: 200, headers: { 'content-type': 'a/b' }, length: 90_000 }, { via: 'direct', error: 'timeout' },
      { via: 'tendriller-relay', status: 404, length: body.byteLength - 90_000 }, { error: 'deferred' }]
    const receipt = (fields: Record<string, JsonValue>) => sign({
      id: request.id, requestDigest: requestDigest(pending), origin: 'https://example.org', approval: 'origin', fetchedAtMs: 10,
      bodyRef: `cas:sha256-${content.hash}`, content, sha256, parts, ...fields,
    })
    const deliver = (data: JsonValue) => ({ kind: 'http', requestId: request.id, data, step: true, fence: fence(row) })
    for (const fields of [{ parts: parts.slice(1) }, { via: 'direct' }, { status: 200 }, { parts: [...parts.slice(0, 3), { via: 'direct', error: 'deferred' }] },
      { parts: [{ status: 200, length: 1 }, ...parts.slice(1)] }]) {
      expect(await send('deliver', deliver(receipt(fields)))).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:invalid_receipt' })
    }
    expect(await send('deliver', deliver(receipt({})))).toMatchObject({ outcome: 'accepted' })
    let steps = 0
    for (row = await get(); row.status === 'yielded'; row = await get(), steps++) expect(await send('step', { fence: fence(row) })).toMatchObject({ outcome: 'accepted' })
    expect(steps).toBeGreaterThan(1)
    const head = utf8(`${JSON.stringify({ value: { parts: [{ status: 200, headers: { 'content-type': 'a/b' }, length: 90_000 }, { error: 'http:timeout' },
      { status: 404, headers: {}, length: body.byteLength - 90_000 }, { error: 'http:deferred' }], sha256, length: body.byteLength } })}\n`)
    const answer = new Uint8Array(head.byteLength + body.byteLength)
    answer.set(head)
    answer.set(body, head.byteLength)
    expect(row).toMatchObject({ status: 'exited', stdout: bytesToHex(sha256Sync(answer)) })
    for (const mode of ['execute', 'trust'] as const) {
      expect(await (await reopen(mode)).query('procs', { query: 'get', arguments: { pid: 'a' } })).toEqual(row)
    }
  })

  it('makes no wait of a request that names another site, an address twice or a write', async context => {
    const refused = bytesToHex(sha256Sync(utf8(`${JSON.stringify({ error: 'chronolog:invalid_request' })}\n`)))
    for (const fields of [{ also: ['https://example.com/'] }, { also: ['https://example.org.evil/'] }, { also: [request.url] }, { also: [] },
      { also: ['https://example.org/b'], method: 'POST' }, { accept: 'a\r\nb: c' }]) {
      const { get, send } = await fixture(context, deviceHttpGuest(`${JSON.stringify({ call: 'http', request: { url: request.url, method: 'GET', ...fields } })}\n`))
      expect(await send('spawn')).toMatchObject({ outcome: 'accepted' })
      expect(await get()).toMatchObject({ status: 'exited', httpRequest: null, stdout: refused })
    }
  })
})

describe('process capability attenuation', () => {
  it('checks resolved VFS segments, exact topic grants and the binding ceiling', async context => {
    const { send, get } = await fixture(context, scopedGuest, { capabilities: ceiling })
    expect(await send('spawn', { ...run, halt: { fuelPolicy: 'per-transition', maxFuel: 999_999 } })).toMatchObject({ outcome: 'accepted' })
    expect(await get()).toMatchObject({ exitCode: 0, halt: { maxFuel: 2000, fuelPolicy: 'lifetime' } })
    for (const [pid, args, code] of [
      ['sibling', [192, 14, 0], 76], ['traversal', [256, 16, 0], 76],
      ['denied', [320, 2, 0], -3],
    ] as const) {
      expect(await send('spawn', { ...run, pid, args: [...args] })).toMatchObject({ outcome: 'accepted' })
      expect(await get(pid)).toMatchObject({ exitCode: code })
    }
    // Granted: its write goes to the topic, which this log does not have
    expect(await send('spawn', { ...run, pid: 'db', args: [320, 6, 0] })).toMatchObject({ outcome: 'rejected', rejectionCode: 'UNKNOWN_TOPIC_IN_DOMAIN:db/bot' })
    expect(await send('spawn', { ...run, pid: 'none', capabilities: { topicWrites: [] }, args: [320, 6, 0] })).toMatchObject({ outcome: 'accepted' })
    expect(await get('none')).toMatchObject({ exitCode: -3 })
    for (const capabilities of [
      { vfsAllow: ['/mnt'] }, { vfsAllow: ['/mnt/bot/../other'] }, { vfsAllow: ['/mnt/bot2'] },
      { topicWrites: ['other'] }, { fuelBudget: 2001 }, { fuelBudget: 0 }, { misspelled: [] },
    ]) expect(await send('spawn', { ...run, pid: 'invalid', capabilities })).toMatchObject({ outcome: 'rejected' })
    expect(await send('spawn', { ...run, pid: 'tiny', capabilities: { fuelBudget: 1 } })).toMatchObject({ outcome: 'rejected' })
  })

  it('restricts both descendants and open descriptors inherited across a narrowed fork', async context => {
    const { send, get } = await fixture(context, scopedGuest)
    expect(await send('spawn', { ...run, args: [128, 13, 1], capabilities: ceiling })).toMatchObject({ outcome: 'accepted' })
    expect(await get()).toMatchObject({ status: 'waiting', openFds: [0, 1, 2, 3, 4] })
    const wider = { vfsAllow: ['/mnt/bot2'] }
    expect(await send('fork', { childPid: 'b', capabilities: wider })).toMatchObject({ outcome: 'rejected' })
    expect(await send('spawn', { ...run, pid: 'b', parentPid: 'a', capabilities: wider })).toMatchObject({ outcome: 'rejected' })
    expect(await send('fork', { childPid: 'b', capabilities: { vfsAllow: [] } })).toMatchObject({ outcome: 'accepted' })
    for (const pid of ['a', 'b']) {
      expect(await send('deliver', { pid, kind: 'message', data: 'wake', step: true })).toMatchObject({ outcome: 'accepted' })
      expect(await get(pid)).toMatchObject({ exitCode: pid === 'a' ? 0 : 8 })
    }
  })
})

describe('proc-tree C++ exceptions', () => {
  it('forks a process while an exception unwinds, resumes both, and replays them on executing and trusting replicas', async context => {
    const cxx = readFileSync(new URL('../../materializer/src/fixtures/cxx-exceptions/main.wasm', import.meta.url))
    const { get, send, reopen } = await fixture(context, cxx)
    const input = (data: string, pid = 'a') => send('deliver', { pid, kind: 'stdin', data, step: true })
    expect(await send('spawn', { entry: '_start', wasi: true, tty: { cols: 80, rows: 24, raw: true } })).toMatchObject({ outcome: 'accepted' })
    expect(await get()).toMatchObject({ status: 'waiting', waitReason: 'stdin', stdout: 'start\n' })
    // The program throws, and a destructor waits for input while the exception unwinds through it.
    expect(await input('a')).toMatchObject({ outcome: 'accepted' })
    const unwinding = await get()
    expect(unwinding).toMatchObject({ status: 'waiting', waitReason: 'stdin', stdout: 'start\n' })
    expect(await send('fork', { childPid: 'b' })).toMatchObject({ outcome: 'accepted' })
    for (const data of 'bc') expect(await input(data)).toMatchObject({ outcome: 'accepted' })
    const done = await get()
    expect(done).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'start\ncleanup:b\ncaught:c\nint ok\n' })
    // The fork resumes the same exception from the checkpoint. Nearest refusal: input that has
    // the handler rethrow it out of main traps, so that delivery is refused and the fork stays put.
    expect(await input('x', 'b')).toMatchObject({ outcome: 'accepted' })
    const handling = await get('b')
    expect(handling).toMatchObject({ status: 'waiting', waitReason: 'stdin', stdout: 'start\ncleanup:x\n' })
    expect(await input('!', 'b')).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:wasi:wasm_continuation_guest_trap' })
    expect(await get('b')).toEqual(handling)
    expect(await input('y', 'b')).toMatchObject({ outcome: 'accepted' })
    const fork = await get('b')
    expect(fork).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'start\ncleanup:x\ncaught:y\nint ok\n' })
    for (const mode of ['execute', 'trust'] as const) {
      const cold = await reopen(mode)
      for (const [pid, row] of [['a', done], ['b', fork]] as const) {
        expect(await cold.query('procs', { query: 'get', arguments: { pid } })).toEqual(row)
      }
    }
  })
})

describe('proc-tree dynamic linking', () => {
  it('loads libraries written to the drive after spawn, forks while one waits, and replays on executing and trusting replicas', async context => {
    const file = (name: string) => new Uint8Array(readFileSync(new URL(`../../materializer/src/fixtures/dynamic-linking/${name}`, import.meta.url)))
    const { app, get, send, reopen } = await fixture(context, file('main.wasm'), {}, { maxMemoryBytes: 1024 * 1024 })
    const std = await seedStandardModules(app.cas)
    expect((await app.session.bindTopic({ domain: 'os', topic: 'vfs', module: std['chronolog/vfs']!, imports: std, config: { takesFrom: ['procs'] } })).ok).toBe(true)
    await app.sync()
    const input = (data: string, pid = 'a') => send('deliver', { pid, kind: 'stdin', data, step: true })
    expect(await send('spawn', {
      entry: '_start', wasi: true, env: { LD_LIBRARY_PATH: '/mnt/lib' }, tty: { cols: 80, rows: 24, raw: true },
    })).toMatchObject({ outcome: 'accepted' })
    // Nearest refusal: before the library is on the drive, its dlopen fails and the process goes on.
    expect(await input('a')).toMatchObject({ outcome: 'accepted' })
    const missing = 'start\ndlopen liba.so: liba.so: cannot open shared object file\n'
    expect(await get()).toMatchObject({ status: 'waiting', stdout: missing })
    // The libraries arrive after spawn, as a package install writes them; the process builds them
    // from their bytes when it loads them.
    for (const name of ['liba.so', 'libb.so', 'libthrow.so', 'libunresolved.so']) {
      const op = await app.submit({ updates: [{ topic: 'vfs', input: { command: 'writeFile', arguments: { path: `/lib/${name}`, base64: bytesToBase64(file(name)) } } }] })
      await app.sync()
      expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
    }
    // libb waits for input inside its own frame; fork there.
    for (const data of 'ab') expect(await input(data)).toMatchObject({ outcome: 'accepted' })
    const loaded = `${missing}a: liba count=1007 main_counter=101\n`
    expect(await get()).toMatchObject({ status: 'waiting', waitReason: 'stdin', stdout: loaded })
    expect(await send('fork', { childPid: 'b' })).toMatchObject({ outcome: 'accepted' })
    for (const data of 'Xtq') expect(await input(data)).toMatchObject({ outcome: 'accepted' })
    const done = await get()
    expect(done).toMatchObject({
      status: 'exited', exitCode: 0,
      stdout: `${loaded}b: liba got X a_count=1008\nb_entry=52 same=1\nmain caught 10\ncatcher=-8\n`,
    })
    // The fork has the same modules at the same addresses. Its dlopen of a library with an
    // unresolved symbol fails and changes nothing; the loaded modules still work.
    for (const data of 'Yuaq') expect(await input(data, 'b')).toMatchObject({ outcome: 'accepted' })
    const fork = await get('b')
    expect(fork).toMatchObject({
      status: 'exited', exitCode: 0,
      stdout: `${loaded}b: liba got Y a_count=1008\nb_entry=52 same=1\n` +
        'dlopen libunresolved.so: /mnt/lib/libunresolved.so: symbol not found: nobody_defines_this\n' +
        'a: liba count=1008 main_counter=101\n',
    })
    for (const mode of ['execute', 'trust'] as const) {
      const cold = await reopen(mode)
      for (const [pid, row] of [['a', done], ['b', fork]] as const) {
        expect(await cold.query('procs', { query: 'get', arguments: { pid } })).toEqual(row)
      }
    }
  })
})

describe('proc-tree exchanges through /dev/http', () => {
  type Row = ProcessRow & { readonly exchanges?: readonly ListedExchange[]; readonly incarnation: number; readonly waitReason: string; readonly step: number }
  const url = 'https://example.org/', head = { status: 200, headers: [['content-type', 'text/plain']], url }, HEAD = `${canonicalJson(head)}\n`
  const asks = { method: 'GET', url, headers: [] }, digest = exchangeDigest(asks, null)
  const open = (local: string) => `(local.set ${local} (call $open '/dev/http' (i32.const 0))) ${num(`(call $put (local.get ${local}) '{"method":"GET","url":"${url}"}\n')`)}`
  /** Asks twice, and prints the answers one after the other. */
  const twice = program(`${open('$m')} ${open('$s')} ${$('all', '(local.get $m)')} ${$('all', '(local.get $s)')}`)
  const text = (value: string) => ({ data: bytesToBase64(utf8(value)), size: value.length })
  const deliver = (incarnation: number, id: number, n: number, parts: JsonValue[], fields: Record<string, JsonValue> = {}) =>
    ({ kind: 'http', incarnation, step: true, answers: [{ id, digest, n, parts, ...fields }] })

  it('takes parts of answers without a fence, late, twice and in any order between them, the same on every replica', async context => {
    const { app, get, send, submitOnly, sync, reopen } = await fixture(context, twice)
    const row = async (pid = 'a') => await get(pid) as Row, let_out = { approval: 'origin', via: 'direct', signer: app.identity.id }
    expect(await send('spawn')).toMatchObject({ outcome: 'accepted' })
    const waiting = await row(), { incarnation } = waiting
    expect(waiting).toMatchObject({ status: 'waiting', waitReason: 'input', httpRequest: null, stdout: '0 0 ',
      exchanges: [1, 2].map(id => ({ id, digest, ...asks, body: null, n: 0, got: 0, taken: 0 })) })
    // A copy has none of them, and is stepped to hear so
    expect(await send('fork', { childPid: 'b' })).toMatchObject({ outcome: 'accepted' })
    expect(await row('b')).toMatchObject({ status: 'yielded' })
    expect(await row('b')).not.toHaveProperty('exchanges')
    expect(await send('step', { pid: 'b', fence: fence(await row('b')) })).toMatchObject({ outcome: 'accepted' })
    expect(await row('b')).toMatchObject({ status: 'exited', stdout: '0 0 {"error":"uncertain"}\nEOF {"error":"uncertain"}\nEOF ' })
    // Refused: what no device of these rules says
    const before = await row()
    for (const [payload, rejectionCode] of [
      [deliver(incarnation, 1, 0, [{ head }]), 'proc:invalid_receipt'],
      [deliver(incarnation, 1, 0, [{ head }], { ...let_out, signer: createLogIdentity().id }), 'proc:invalid_receipt'],
      [deliver(incarnation, 1, 0, [{ head }], { approval: 'denied', signer: app.identity.id }), 'proc:invalid_receipt'],
      [deliver(incarnation, 1, 0, [text('no head')], let_out), 'proc:invalid_receipt'],
      [deliver(incarnation, 1, 0, [{ head }, { end: true }, text('more')], let_out), 'proc:invalid_receipt'],
      [deliver(incarnation, 1, 0, [{ head }, { data: 'YWI=', size: 3 }], let_out), 'proc:invalid_receipt'],
      [deliver(incarnation, 1, 0, [{ error: 'teapot' }], let_out), 'proc:invalid_receipt'],
      [{ ...deliver(incarnation, 1, 0, [{ head }], { ...let_out, digest: 'ab'.repeat(32) }) }, 'proc:invalid_receipt'],
      [deliver(incarnation, 1, 1, [text('late')]), 'proc:http_gap'],
    ] as [Record<string, JsonValue>, string][]) expect(await send('deliver', payload)).toMatchObject({ outcome: 'rejected', rejectionCode })
    // Nothing to do: another life of the process, and an exchange that is over
    for (const payload of [deliver(incarnation + 1, 1, 0, [{ head }], let_out), deliver(incarnation, 7, 0, [{ head }], let_out)]) expect(await send('deliver', payload)).toMatchObject({ outcome: 'accepted' })
    expect(await row()).toEqual(before)

    expect(await send('deliver', deliver(incarnation, 1, 0, [{ head }, text('one ')], let_out))).toMatchObject({ outcome: 'accepted' })
    const begun = await row()
    expect(begun).toMatchObject({ status: 'waiting', stdout: `0 0 ${HEAD}one `, exchanges: [{ id: 1, n: 2, got: 4, taken: 4 }, { id: 2, n: 0 }] })
    // Again, and two at once of which one has parts that are there
    expect(await send('deliver', deliver(incarnation, 1, 0, [{ head }, text('one ')], let_out))).toMatchObject({ outcome: 'accepted' })
    expect(await row()).toEqual(begun)
    const second = await submitOnly('deliver', deliver(incarnation, 2, 0, [{ head }, text('of the second'), { end: true }], let_out))
    const first = await submitOnly('deliver', { ...deliver(incarnation, 1, 1, [text('one '), text('two')]), step: false })
    await sync()
    for (const op of [first, second]) expect(await provisionally(op.materialized())).toMatchObject({ outcome: 'accepted' })
    // What waits in the inbox is counted, too
    expect(await row()).toMatchObject({ exchanges: [{ id: 1, n: 3, got: 7, taken: 4 }] })
    expect(await send('deliver', deliver(incarnation, 1, 3, [{ end: true }]))).toMatchObject({ outcome: 'accepted' })
    const done = await row()
    expect(done).toMatchObject({ status: 'exited', stdout: `0 0 ${HEAD}one twoEOF ${HEAD}of the secondEOF ` })
    expect(done).not.toHaveProperty('exchanges')
    expect(await send('deliver', deliver(incarnation, 1, 3, [{ end: true }]))).toMatchObject({ outcome: 'accepted' })
    expect(await row()).toEqual(done)
    for (const mode of ['execute', 'trust'] as const) {
      const cold = await reopen(mode)
      expect(await cold.query('procs', { query: 'tree', arguments: {} })).toEqual(await app.query('procs', { query: 'tree', arguments: {} }))
      expect(await cold.query('procs', { query: 'get', arguments: { pid: 'a' } })).toEqual(done)
    }
  })

  it('takes answers from the owner alone, a body in blobs, and no more than its window until the program reads', async context => {
    const { app, get, member, reopen } = await fixture(context, twice)
    const owner = await member('owner'), stranger = await member('stranger')
    expect(await owner.submit('spawn')).toMatchObject({ outcome: 'accepted' })
    await app.sync()
    const { incarnation } = await get() as Row, let_out = (who = owner.who) => ({ approval: 'once', via: 'tendriller-relay', signer: who.id })
    expect(await stranger.submit('deliver', deliver(incarnation, 1, 0, [{ head }], let_out(stranger.who)))).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:http_owner_required' })
    const blob = async (size: number, byte: number) => {
      const content = await owner.replica.content.put(new Uint8Array(size).fill(byte), { visibility: 'public' }) as unknown as { readonly hash: string }
      return { data: { bodyRef: `cas:sha256-${content.hash}`, content: content as unknown as JsonValue }, size }
    }
    const large = await blob(1_100_000, 97), small = await blob(5000, 98)
    // The program reads the first answer first
    expect(await owner.submit('deliver', deliver(incarnation, 2, 0, [{ head }, large], let_out()))).toMatchObject({ outcome: 'accepted' })
    expect(await owner.submit('deliver', deliver(incarnation, 2, 2, [small]))).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:http_window' })
    expect(await owner.submit('deliver', deliver(incarnation, 1, 0, [{ head }, { data: { ...small.data, bodyRef: large.data.bodyRef }, size: 5000 }], let_out()))).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:invalid_receipt' })
    expect(await owner.submit('deliver', deliver(incarnation, 1, 0, [{ head }, small], let_out()))).toMatchObject({ outcome: 'accepted' })
    await app.sync()
    expect(await get()).toMatchObject({ stdout: `0 0 ${HEAD}${'b'.repeat(5000)}`, exchanges: [{ id: 1, n: 2, got: 5000, taken: 5000 }, { id: 2, n: 2, got: 1_100_000, taken: 0 }] })
    expect(await owner.submit('deliver', deliver(incarnation, 1, 2, [{ end: true }]))).toMatchObject({ outcome: 'accepted' })
    await app.sync()
    const row = await get() as Row
    // Its fuel for a step is over within the blob
    expect(row).toMatchObject({ status: 'yielded', exchanges: [{ id: 2, n: 2, got: 1_100_000 }] })
    expect(row.exchanges![0]!.taken).toBeLessThan(1_100_000)
    expect(row.stdout).toMatch(/^a+$/u)
    expect(await owner.submit('deliver', deliver(incarnation, 2, 2, [small, { end: true }]))).toMatchObject({ outcome: 'accepted' })
    await app.sync()
    let done = await get() as Row
    for (; done.status === 'yielded'; done = await get() as Row) {
      expect(await owner.submit('step', { fence: fence(done) })).toMatchObject({ outcome: 'accepted' })
      await app.sync()
    }
    expect(done.status).toBe('exited')
    expect(done.stdout).toMatch(/ab{5000}EOF $/u)
    for (const mode of ['execute', 'trust'] as const) {
      expect(await (await reopen(mode)).query('procs', { query: 'get', arguments: { pid: 'a' } })).toEqual(done)
    }
  })
})

describe('large bodies through /dev/http', () => {
  type Row = ProcessRow & { readonly exchanges?: readonly ListedExchange[]; readonly incarnation: number; readonly exitCode: number }
  const MiB = 1024 * 1024, PIECE = 65_536, BODY = 20 * MiB, m = '(local.get $m)', n = '(local.get $n)', s = '(local.get $s)'
  const url = 'https://example.org/', asks = { method: 'POST', url, headers: [] }, answer = { status: 200, headers: [], url }
  /** Writes the body in pieces that begin with their number, then counts the bytes of the answer. */
  const upload = program(`(local.set $m (call $open '/dev/http' (i32.const 0))) (drop (call $put ${m} '{"method":"POST","url":"${url}","length":${BODY}}\n'))
    (loop $l (i32.store (i32.const ${PIECE}) ${n}) (if (call $put ${m} (i32.const ${PIECE}) (i32.const ${PIECE})) (then (unreachable)))
      (br_if $l (i32.lt_u (local.tee $n (i32.add ${n} (i32.const 1))) (i32.const ${BODY / PIECE}))))
    (local.set $n (i32.const 0))
    (loop $l (if (i32.gt_s (local.tee $s (call $get ${m})) (i32.const 0)) (then (local.set $n (i32.add ${n} ${s})) (br $l)))) ${num(n)}`)

  it('sends 20 MiB and gets 16 MiB in one part, each blob of a size that a page can read and store, the same on every replica', async context => {
    const { app, get, member, reopen } = await fixture(context, upload, {}, { maxFuel: 1_000_000, maxMemoryBytes: 32 * MiB })
    const owner = await member('owner'), row = async () => { await app.sync(); return await get() as Row }
    const halt = { mode: 'quantum', maxFuel: 1_000_000_000, quantumFuel: 2000, onSuspend: 'checkpoint' }
    /** Steps it until it waits or ends: the row, and how many steps that took. */
    const go = async (quantumFuel: number) => {
      let now = await row(), steps = 0
      for (; now.status === 'yielded'; now = await row(), steps++) expect(await owner.submit('step', { fence: fence(now), quantumFuel })).toMatchObject({ outcome: 'accepted' })
      return { now, steps }
    }
    expect(await owner.submit('spawn', { halt })).toMatchObject({ outcome: 'accepted' })
    const { now: asking, steps } = await go(2000)
    // Checkpoints on the way had what there was of the body
    expect(steps).toBeGreaterThan(2)
    const sent = new Uint8Array(BODY), numbers = new DataView(sent.buffer)
    for (let i = 0; i < BODY / PIECE; i++) numbers.setUint32(i * PIECE, i, true)
    const digest = exchangeDigest(asks, { sha256: bytesToHex(sha256Sync(sent)), size: BODY })
    expect(asking).toMatchObject({ status: 'waiting', exchanges: [{ id: 1, digest, ...asks, body: { bytes: BODY }, n: 0 }] })
    const { refs } = asking.exchanges![0]!.body!
    expect(refs).toHaveLength(5)
    // Who has executed it, and who only has the log
    for (const { content } of [owner.replica, await reopen('trust')]) {
      for (const [i, ref] of refs.entries()) {
        const part = await content.get(ref.slice('cas:sha256-'.length), { maxBytes: 4 * MiB })
        expect(Buffer.compare(part as Uint8Array, sent.subarray(i * 4 * MiB, (i + 1) * 4 * MiB))).toBe(0)
      }
    }
    const content = await owner.replica.content.put(new Uint8Array(16 * MiB).fill(1), { visibility: 'public' }) as unknown as { readonly hash: string }
    expect(await owner.submit('deliver', { kind: 'http', incarnation: asking.incarnation, step: true, answers: [{
      id: 1, digest, n: 0, approval: 'once', via: 'direct', signer: owner.who.id,
      parts: [{ head: answer }, { data: { bodyRef: `cas:sha256-${content.hash}`, content: content as unknown as JsonValue }, size: 16 * MiB }, { end: true }],
    }] })).toMatchObject({ outcome: 'accepted' })
    const { now: done } = await go(200_000)
    expect(done).toMatchObject({ status: 'exited', exitCode: 0, stdout: `${canonicalJson(answer).length + 1 + 16 * MiB} ` })
    for (const mode of ['execute', 'trust'] as const) expect(await (await reopen(mode)).query('procs', { query: 'get', arguments: { pid: 'a' } })).toEqual(done)
  }, 120_000)
})

describe('a job that watches the drive (inotify)', () => {
  type Row = ProcessRow & { readonly watching?: { readonly drive: string; readonly paths: readonly string[] }; readonly waitReason: string; readonly step: number }
  const watch = (path: string) => `(drop (call $watch (local.get $m) '${path}' (i32.const 0xfce)))`
  const watcher = program(`(local.set $m ${$('watcher', 0)}) ${watch('/mnt/a')} (call $file '/mnt/a/own') (loop $l ${$('events', '(local.get $m)')} (br $l))`)

  it('wakes for what another writes there, by whoever sees it and as often as they say so, the same on every replica', async context => {
    const { app, get, send, submitOnly, sync, reopen } = await fixture(context, watcher), row = async (pid = 'a') => await get(pid) as Row
    const vfs = async (command: string, args: Record<string, JsonValue>) => {
      const op = await app.submit({ updates: [{ topic: 'vfs', input: { command, arguments: args } }] })
      await sync()
      expect(await provisionally(op.materialized())).toMatchObject({ outcome: 'accepted' })
    }
    const wake = async (args: Record<string, JsonValue> = {}) => { expect(await send('step', { wake: 'drive', ...args })).toMatchObject({ outcome: 'accepted' }) }
    const OWN = `1 256 0 own${'\0'.repeat(13)};1 2 0 own${'\0'.repeat(13)};1 8 0 own${'\0'.repeat(13)};`
    await vfs('mkdir', { path: '/a' })
    expect(await send('spawn')).toMatchObject({ outcome: 'accepted' })
    const waiting = await row()
    expect(waiting).toMatchObject({ status: 'waiting', waitReason: 'input', stdout: OWN, watching: { paths: ['/mnt/a'] } })
    // The drive has what it wrote itself by now, of which it hears nothing more
    await wake()
    const settled = await row()
    expect(settled).toMatchObject({ status: 'waiting', stdout: OWN, step: waiting.step + 1 })
    // It has seen that drive, and no other
    await wake()
    expect(await row()).toEqual(settled)
    expect(await send('step', {})).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:input_pending' })
    expect(await send('step', { wake: 'tea' })).toMatchObject({ outcome: 'rejected', rejectionCode: 'proc:invalid_wake' })

    const changed = (since: string, paths: string[]) => app.query('vfs', { query: 'changed', arguments: { since, paths } }), { drive } = settled.watching!
    await vfs('writeFile', { path: '/elsewhere', base64: 'YQ==' })
    expect(await changed(drive, ['/a'])).toMatchObject({ changed: [] })
    await vfs('writeFile', { path: '/a/new', base64: 'YQ==' })
    expect(await changed(drive, ['/a'])).toEqual({ treeRoot: await app.query('vfs', { query: 'treeRoot', arguments: {} }), changed: ['/a/new'], more: false })
    expect(await changed(`cas:sha256-${'ab'.repeat(32)}`, ['/a'])).toMatchObject({ changed: null })
    const wakes = [await submitOnly('step', { wake: 'drive' }), await submitOnly('step', { wake: 'drive' })]
    await sync()
    for (const op of wakes) expect(await provisionally(op.materialized())).toMatchObject({ outcome: 'accepted' })
    const told = await row(), NEW = `1 256 0 new${'\0'.repeat(13)};1 8 0 new${'\0'.repeat(13)};`
    expect(told).toMatchObject({ status: 'waiting', stdout: OWN + NEW, step: settled.step + 1 })
    expect(told.watching!.drive).not.toBe(settled.watching!.drive)

    // A copy goes on watching for itself
    expect(await send('fork', { childPid: 'b' })).toMatchObject({ outcome: 'accepted' })
    const parent = await row()
    await vfs('writeFile', { path: '/a/own', base64: 'Yg==' })
    await wake({ pid: 'b' })
    expect((await row('b')).stdout).toBe(`${OWN}${NEW}1 2 0 own${'\0'.repeat(13)};1 8 0 own${'\0'.repeat(13)};`)
    expect(await row()).toEqual(parent)
    expect(await send('signal', { signal: 'SIGKILL' })).toMatchObject({ outcome: 'accepted' })
    const killed = await row()
    expect(killed).not.toHaveProperty('watching')
    await wake()
    expect(await row()).toEqual(killed)
    for (const mode of ['execute', 'trust'] as const) {
      const cold = await reopen(mode)
      expect(await cold.query('procs', { query: 'tree', arguments: {} })).toEqual(await app.query('procs', { query: 'tree', arguments: {} }))
      expect(await cold.query('procs', { query: 'get', arguments: { pid: 'b' } })).toEqual(await row('b'))
    }
  })
})
