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
    expect(rows[0]).toMatchObject({ openFds: [0, 1, 2, 3], pendingContinuation: waiting.pendingContinuation })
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
    expect(await get()).toEqual({ ...waiting, children: ['b'] })
    expect(await send('deliver', { kind: 'message', data: 'queue' })).toMatchObject({ outcome: 'accepted' })
    expect(await send('deliver', deliver)).toMatchObject({ outcome: 'accepted' })
    const done = await get()
    expect(done).toMatchObject({ status: 'exited', httpRequest: null, openFds: [] })
    expect(JSON.parse(done.stdout)).toEqual(receipt)
    expect(await send('deliver', deliver)).toMatchObject({ outcome: 'rejected' })
    expect(await get('b')).toEqual(clone)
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
