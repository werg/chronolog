import binaryen from 'binaryen'
import { describe, expect, it, type TestContext } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  clearPureWasiProcV3Memo, putWasiProcV3Descriptor, putWasmContinuationProgram,
  seedStandardModules, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
} from '@chronolog/materializer'
import { createLog, createLogIdentity, LogApplicationSession, LogService } from '@chronolog/peer-session'
import { canonicalJson, signMLDSA65Sync, type JsonValue } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { compileWasmContinuationPrototype } from '../../../tools/prototypes/compile-wasm-continuation.js'

interface ProcessRow {
  readonly status: string
  readonly pendingContinuation: { readonly stepId: string; readonly incarnation: number; readonly checkpointRoot: string }
  readonly nextDeadlineMs: number
  readonly fuelUsed: string
  readonly stdout: string
}

function fence(row: ProcessRow) {
  const { stepId, incarnation, checkpointRoot } = row.pendingContinuation
  return { consumedStepId: stepId, expectedCheckpointRoot: checkpointRoot, incarnation }
}

async function fixture(context: TestContext, wat: string, limits: Record<string, JsonValue> = {}) {
  clearPureWasiProcV3Memo()
  const m = binaryen.parseText(wat)
  m.setFeatures(binaryen.Features.All)
  const bytes = m.emitBinary()
  m.dispose()
  const program = await compileWasmContinuationPrototype(bytes, {
    maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024, allowWasi: true,
  })
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const identity = createLogIdentity({ accountId: 'observer' })
  const genesis = await createLog(host, {
    creator: identity, domains: [{ domain: 'os', label: 'public', isDefaultDomain: true, topics: ['procs', 'vfs', 'other'], order: 'arrival' }],
  })
  const app = await LogApplicationSession.open({
    genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
    derive: { policy: { mode: 'execute' }, attest: true },
  })
  context.onTestFinished(() => app.close())
  await app.sync()
  const std = await seedStandardModules(app.cas)
  const descriptor = await putWasiProcV3Descriptor(app.cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program: await putWasmContinuationProgram(app.cas, program), maxMemoryBytes: 256 * 1024, maxFuel: 100_000,
  })
  expect((await app.session.bindTopic({
    domain: 'os', topic: 'procs', module: std['chronolog/proc-tree']!, imports: std,
    config: { derive: { descriptors: [descriptor] }, ...limits },
  })).ok).toBe(true)
  await app.sync()
  const get = (pid = 'a') => app.query<ProcessRow>('procs', { query: 'get', arguments: { pid } })
  async function send(command: string, args: Record<string, JsonValue> = {}, authorTimeMs?: number) {
    const op = await app.submit({
      updates: [{ topic: 'procs', input: { command, arguments: { pid: 'a', ...args } } }],
      ...(authorTimeMs !== undefined ? { authorTimeMs } : {}),
    })
    await app.sync()
    return op.finalized()
  }
  function witness(payload: JsonValue) {
    const signed = {
      format: 'chronolog-http-response/v1', id: request.id, status: 200, base64: 'b2s=', fetchedAtMs: 10,
      effectId: 'a'.repeat(64), sha256: bytesToHex(sha256Sync(utf8('ok'))),
      logId: genesis.logId, signer: identity.publicKeyHex,
      requestDigest: bytesToHex(sha256Sync(utf8('chronolog/effects/v1/payload:' + canonicalJson(payload)))),
    }
    const signature = signMLDSA65Sync(identity.signingSeed, utf8('chronolog/http/witness/v1:' + canonicalJson(signed)))
    return { ...signed, signature: bytesToHex(signature) }
  }
  return { app, get, send, witness }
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

describe('settled proc-tree observations', () => {
  it('fences HTTP deliveries across a fork, preserves queued inputs and resumes with only the recorded bytes', async context => {
    const { app, send, get, witness } = await fixture(context, httpGuest(JSON.stringify(request)))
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
      { ...deliver, data: { ...receipt, id: 'other' } }, { ...deliver, data: { ...receipt, body: 'ab'.repeat(8192) } },
      { ...deliver, data: { ...receipt, status: 404 } }, { ...deliver, data: witness({ ...request, method: 'POST' }) },
      { ...deliver, fence: {} }, { kind: 'message', data: 'other', step: true },
    ]) expect(await send('deliver', payload)).toMatchObject({ outcome: 'rejected' })
    expect(await send('step')).toMatchObject({ outcome: 'rejected' })
    expect(await send('resize', { cols: 90, rows: 40, step: true })).toMatchObject({ outcome: 'rejected' })
    expect(await get()).toEqual({ ...waiting, children: ['b'] })
    expect(await send('deliver', { kind: 'message', data: 'queue' })).toMatchObject({ outcome: 'accepted' })
    const queued = await app.query<ProcessRow[]>('procs', { query: 'tree', arguments: {} })
    expect(queued[0]).toMatchObject({ inboxLen: 1, waitReason: 'http:weather' })
    expect(queued[0]).not.toHaveProperty('inbox')
    expect(await send('deliver', deliver)).toMatchObject({ outcome: 'accepted' })
    const done = await get()
    expect(done).toMatchObject({ status: 'exited', httpRequest: null, openFds: [] })
    expect(JSON.parse(done.stdout)).toEqual(receipt)
    expect(await send('deliver', deliver)).toMatchObject({ outcome: 'rejected' })
    expect(await get('b')).toEqual(clone)
    expect(await send('resize', { pid: 'b', cols: 90, rows: 40 })).toMatchObject({ outcome: 'accepted' })
    expect(await get('b')).toMatchObject({ status: 'waiting', waitReason: 'http:weather', tty: { cols: 90, rows: 40 } })
    expect(await send('deliver', { ...deliver, pid: 'b', fence: fence(clone) })).toMatchObject({ outcome: 'accepted' })
    expect((await get('b')).stdout).toBe(done.stdout)
  })

  it('rejects oversized requests in the guest without creating a wait', async context => {
    const { send, get } = await fixture(context, httpGuest(' '.repeat(8193)))
    expect(await send('spawn')).toMatchObject({ outcome: 'accepted' })
    expect(await get()).toMatchObject({ status: 'exited', httpRequest: null, stdout: '' })
  })

  it('uses an exact fence and logical fact time to wake await_input with a timer event', async context => {
    const { send, get } = await fixture(context, '(module ' +
      '(import "chronolog_proc" "await_input" (func $await (param i32) (result i32))) ' +
      '(memory (export "memory") 1 4) (func (export "_start") ' +
      '(loop $wait (br_if $wait (i32.eqz (call $await (i32.const 100)))))))')
    expect(await send('spawn')).toMatchObject({ outcome: 'accepted' })
    const row = await get(), deadlineMs = row.nextDeadlineMs
    const args = { deadlineMs, fence: fence(row) }
    expect(await send('step', args, deadlineMs - 1)).toMatchObject({ outcome: 'rejected' })
    expect(await send('step', { deadlineMs }, deadlineMs)).toMatchObject({ outcome: 'rejected' })
    expect(await send('step', args, deadlineMs)).toMatchObject({ outcome: 'accepted' })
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

describe('process capability attenuation', () => {
  it('checks resolved VFS segments, exact topic grants and the binding ceiling', async context => {
    const { send, get } = await fixture(context, scopedGuest, { capabilities: ceiling })
    expect(await send('spawn', { ...run, halt: { fuelPolicy: 'per-transition', maxFuel: 999_999 } })).toMatchObject({ outcome: 'accepted' })
    expect(await get()).toMatchObject({ exitCode: 0, halt: { maxFuel: 2000, fuelPolicy: 'lifetime' } })
    for (const [pid, args, code] of [
      ['sibling', [192, 14, 0], 76], ['traversal', [256, 16, 0], 76],
      ['db', [320, 6, 0], 0], ['denied', [320, 2, 0], -3],
    ] as const) {
      expect(await send('spawn', { ...run, pid, args: [...args] })).toMatchObject({ outcome: 'accepted' })
      expect(await get(pid)).toMatchObject({ exitCode: code })
    }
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

  it('checks the destination of same-fact VFS applyFrom and rolls back a redirected write', async context => {
    const { app, get } = await fixture(context, scopedGuest, { capabilities: ceiling })
    const std = await seedStandardModules(app.cas)
    for (const topic of ['vfs', 'other']) {
      expect((await app.session.bindTopic({ domain: 'os', topic, module: std['chronolog/vfs']!, imports: std })).ok).toBe(true)
    }
    await app.sync()
    async function write(topic: string) {
      const op = await app.submit({ updates: [
        { topic: 'procs', input: { command: 'spawn', arguments: { ...run, pid: 'a' } } },
        { topic, input: { command: 'applyFrom', arguments: { topic: 'procs' } } },
      ] })
      await app.sync()
      return op.finalized()
    }
    expect(await write('other')).toMatchObject({ outcome: 'rejected', rejectionCode: expect.stringContaining('vfs:topic_denied') })
    expect(await get()).toBeNull()
    expect(await write('vfs')).toMatchObject({ outcome: 'accepted' })
  })
})
