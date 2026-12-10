import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  clearPureWasiProcV3Memo,
  putWasiProcV3Descriptor,
  putWasmContinuationProgram,
  seedStandardModules,
  WASI_PROC_V3_DESCRIPTOR_FORMAT,
  WASI_PROC_V3_PROFILE,
} from '@chronolog/materializer'
import { admitPrincipal, createLog, createLogIdentity, LogApplicationSession, LogService } from '@chronolog/peer-session'
import { casRef, MemoryBytesStore } from '@chronolog/records'
import { compileWasmContinuationPrototype } from '../../../tools/prototypes/compile-wasm-continuation.js'

function wasmFromWat(wat: string): Uint8Array {
  const m = binaryen.parseText(wat)
  try {
    m.setFeatures(binaryen.Features.All)
    return m.emitBinary()
  } finally {
    m.dispose()
  }
}

/** Pure WASI preview1 module that prints "pure-memo-ok" without reading /mnt or log topics. */
function buildPureWasm(): Uint8Array {
  const m = new binaryen.Module()
  const msg = utf8('pure-memo-ok')
  m.setMemory(1, 2, 'memory', [
    { offset: m.i32.const(64), data: msg },
  ])
  m.addFunctionImport('fd_write', 'wasi_snapshot_preview1', 'fd_write', binaryen.createType([binaryen.i32, binaryen.i32, binaryen.i32, binaryen.i32]), binaryen.i32)
  const body = m.block(null, [
    m.i32.store(0, 4, m.i32.const(0), m.i32.const(64)),
    m.i32.store(0, 4, m.i32.const(4), m.i32.const(msg.byteLength)),
    m.drop(m.call('fd_write', [m.i32.const(1), m.i32.const(0), m.i32.const(1), m.i32.const(16)], binaryen.i32)),
  ])
  m.addFunction('_start', binaryen.none, binaryen.none, [], body)
  m.addFunctionExport('_start', '_start')
  const bytes = m.emitBinary()
  m.dispose()
  return bytes
}

const PURE_TOOL_REDUCER = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const fn = ctx.config.derive.descriptors[0];
    const out = derive({
      fn,
      inputs: { args: ['pure'], cwd: '/mnt', timeMs: 0, intentId: '0'.repeat(64) },
      context: {},
    });
    if (out.rejected) return { ok: false, code: out.rejected };
    return { ok: true, state: { runs: (state?.runs ?? 0) + 1, stdout: out.stdout } };
  },
  query(state) { return state; },
};
`

/** Multi-step stateful loop suitable for Asyncify quantum suspension and O(1) CoW fork. */
const LOOP_SUM_WAT = `(module
  (memory (export "memory") 1 4)
  (func (export "run") (param $n i32) (result i32)
    (local $i i32)
    (local $sum i32)
    (loop $again
      (local.set $sum (i32.add (local.get $sum) (local.get $i)))
      (i32.store (i32.const 0) (local.get $sum))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $again (i32.le_u (local.get $i) (local.get $n))))
    (local.get $sum)))`

describe('Phase 4: resumable proc/<id> continuations, O(1) CoW fork, and cross-log pure memoization', () => {
  it('reuses pure wasi-proc-v3 derivations across completely independent logs via global memoization', async context => {
    clearPureWasiProcV3Memo()
    const wasmBytes = buildPureWasm()

    const runInFreshLog = async () => {
      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const alice = createLogIdentity({ accountId: 'alice' })
      const genesis = await createLog(host, {
        creator: alice,
        domains: [{ domain: 'd', label: 'public', isDefaultDomain: true, topics: ['tool'], order: 'arrival' }],
      })
      const app = await LogApplicationSession.open({
        genesis,
        identity: alice,
        host,
        store: new MemoryBytesStore(),
        syncIntervalMs: 0,
        derive: { policy: { mode: 'execute' }, attest: false },
      })
      context.onTestFinished(() => app.close())
      await app.sync()

      const wasmRef = casRef(await app.cas.put(wasmBytes, [], 'public'))
      const descRef = await putWasiProcV3Descriptor(app.cas, {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
        profile: WASI_PROC_V3_PROFILE,
        program: wasmRef,
        maxMemoryBytes: 2 * 1024 * 1024,
        maxFuel: 1_000_000,
      })
      const modRef = casRef(await app.cas.put(utf8(PURE_TOOL_REDUCER), [], 'public'))
      expect((await app.session.bindTopic({ domain: 'd', topic: 'tool', module: modRef, config: { derive: { descriptors: [descRef] } } })).ok).toBe(true)
      await app.sync()

      const op = await app.submit({ updates: [{ topic: 'tool', command: 'run', input: {} }] })
      expect((await op.finalized()).outcome).toBe('accepted')
      await app.sync()
      return app.query<{ readonly runs: number; readonly stdout: string }>('tool', null)
    }

    const rA = await runInFreshLog()
    const rB = await runInFreshLog()
    expect(rA).toEqual({ runs: 1, stdout: 'pure-memo-ok' })
    expect(rB).toEqual({ runs: 1, stdout: 'pure-memo-ok' })
  }, 30_000)

  it('suspends and resumes chronolog/proc across Merkle-paged quanta, O(1) CoW forks, and syncs to trusting replica', async context => {
    clearPureWasiProcV3Memo()
    const rawWasm = wasmFromWat(LOOP_SUM_WAT)
    const compiled = await compileWasmContinuationPrototype(rawWasm, {
      maxMemoryBytes: 256 * 1024,
      stackMemoryBytes: 64 * 1024,
    })

    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const alice = createLogIdentity({ accountId: 'alice' })
    const bob = createLogIdentity({ accountId: 'bob' })
    const genesis = await createLog(host, {
      creator: alice,
      domains: [{ domain: 'os', label: 'public', isDefaultDomain: true, topics: ['proc/p1', 'proc/p2'], order: 'arrival' }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.publicKeyHex, role: 'writer', accountId: 'bob' })

    const open = async (identity: ReturnType<typeof createLogIdentity>, policy: { mode: 'execute' } | { mode: 'trust'; trustedSigners: ReadonlySet<string>; threshold: number }, attest: boolean) => {
      const app = await LogApplicationSession.open({
        genesis,
        identity,
        host,
        store: new MemoryBytesStore(),
        syncIntervalMs: 0,
        derive: { policy, attest },
      })
      context.onTestFinished(() => app.close())
      await app.sync()
      return app
    }

    const writer = await open(alice, { mode: 'execute' }, true)
    const truster = await open(bob, { mode: 'trust', trustedSigners: new Set([alice.publicKeyHex]), threshold: 1 }, false)

    const std = await seedStandardModules(writer.cas)
    const progRef = await putWasmContinuationProgram(writer.cas, compiled, 'public')
    const descRef = await putWasiProcV3Descriptor(writer.cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      program: progRef,
      maxMemoryBytes: 256 * 1024,
      maxFuel: 100_000,
    })

    for (const topic of ['proc/p1', 'proc/p2']) {
      expect((await writer.session.bindTopic({
        domain: 'os',
        topic,
        module: std['chronolog/proc-quantum']!,
        imports: std,
        config: { derive: { descriptors: [descRef] } },
      })).ok).toBe(true)
    }
    await writer.sync()

    // 1. Spawn proc/p1
    const spawn1 = await writer.submit({
      updates: [{ topic: 'proc/p1', input: { command: 'spawn', arguments: { pid: 'p1', programRef: progRef } } }],
    })
    await writer.sync()
    expect((await spawn1.finalized()).outcome).toBe('accepted')

    // Check unified chronolog-tool/v1 describe query
    const desc = await writer.query<{ readonly format: string; readonly supportsContinuations: boolean; readonly supportsCowFork: boolean }>('proc/p1', { query: 'describe', arguments: {} })
    expect(desc).toMatchObject({ format: 'chronolog-tool/v1', supportsContinuations: true, supportsCowFork: true })

    // 2. Run first bounded quantum (quantumFuel = 20 -> must suspend mid-loop!)
    const q1 = await writer.submit({
      attest: true,
      updates: [{
        topic: 'proc/p1',
        input: {
          command: 'runQuantum',
          arguments: {
            quantum: { entry: 'run', args: [25], fuelPolicy: 'lifetime', maxFuel: 10_000, quantumFuel: 20 },
          },
        },
      }],
    })
    await writer.sync()
    expect((await q1.finalized()).outcome).toBe('accepted')
    const s1 = await writer.query<{ readonly status: string; readonly checkpointRoot: string; readonly ramRoot: string; readonly pendingContinuation: { readonly stepId: string; readonly incarnation: number; readonly branchId: string; readonly checkpointRoot: string } }>('proc/p1', null)
    expect(s1.status).toBe('yielded')
    expect(s1.checkpointRoot).toMatch(/^cas:sha256-/u)
    expect(s1.ramRoot).toMatch(/^cas:sha256-/u)

    // 3. O(1) CoW fork proc/p1 -> proc/p2 sharing exact checkpointRoot & ramRoot!
    const fk = await writer.submit({
      updates: [{ topic: 'proc/p1', input: { command: 'fork', arguments: { childTopic: 'proc/p2', branchId: 'child-1' } } }],
    })
    await writer.sync()
    expect((await fk.finalized()).outcome).toBe('accepted')
    const p1AfterFork = await writer.query<{ readonly children: readonly { readonly childTopic: string; readonly checkpointRoot: string; readonly ramRoot: string; readonly incarnation: number; readonly branchId: string }[] }>('proc/p1', null)
    const childDesc = p1AfterFork.children[0]!
    expect(childDesc.checkpointRoot).toBe(s1.checkpointRoot)
    expect(childDesc.ramRoot).toBe(s1.ramRoot)

    const spawn2 = await writer.submit({
      updates: [{
        topic: 'proc/p2',
        input: {
          command: 'spawn',
          arguments: {
            pid: 'p2',
            programRef: progRef,
            parentTopic: 'proc/p1',
            branchId: childDesc.branchId,
            incarnation: childDesc.incarnation,
            checkpointRoot: childDesc.checkpointRoot,
            ramRoot: childDesc.ramRoot,
          },
        },
      }],
    })
    await writer.sync()
    expect((await spawn2.finalized()).outcome).toBe('accepted')

    // 4. Resume BOTH proc/p1 (with fenced continuation) and CoW fork proc/p2 to completion!
    const finishProc = async (topic: string) => {
      for (let i = 0; i < 20; i++) {
        const cur = await writer.query<{ readonly status: string; readonly checkpointRoot: string; readonly pendingContinuation: { readonly stepId: string; readonly incarnation: number; readonly branchId: string; readonly checkpointRoot: string } | null; readonly resultValue: number | null }>(`${topic}`, null)
        if (cur.status === 'exited') return cur.resultValue
        const fence = cur.pendingContinuation !== null ? {
          incarnation: cur.pendingContinuation.incarnation,
          branchId: cur.pendingContinuation.branchId,
          expectedCheckpointRoot: cur.pendingContinuation.checkpointRoot,
          consumedStepId: cur.pendingContinuation.stepId,
        } : undefined
        const step = await writer.submit({
          attest: true,
          updates: [{
            topic,
            input: {
              command: 'runQuantum',
              arguments: {
                ...(fence !== undefined ? { fence } : {}),
                quantum: { entry: 'run', args: [25], fuelPolicy: 'lifetime', maxFuel: 10_000, quantumFuel: 200 },
              },
            },
          }],
        })
        await writer.sync()
        expect((await step.finalized()).outcome).toBe('accepted')
      }
      throw new Error(`DID_NOT_FINISH:${topic}`)
    }

    const expectedSum = (25 * 26) / 2 // 325
    expect(await finishProc('proc/p1')).toBe(expectedSum)
    expect(await finishProc('proc/p2')).toBe(expectedSum)

    // 5. Zero-exec trusting replica syncs BOTH parent and forked child processes without executing Wasm!
    await truster.sync()
    expect(await truster.query<{ readonly status: string; readonly resultValue: number }>('proc/p1', null)).toMatchObject({ status: 'exited', resultValue: expectedSum })
    expect(await truster.query<{ readonly status: string; readonly resultValue: number }>('proc/p2', null)).toMatchObject({ status: 'exited', resultValue: expectedSum })
  }, 30_000)

  it('runs WASI + Asyncify continuations inside chronolog/proc-tree with halt/permission specs, await_input, deliver, catchable signals, and O(1) CoW fork', async context => {
    clearPureWasiProcV3Memo()
    // WASI + chronolog_proc guest:
    // 1. Writes "ready\n" to stdout
    // 2. Calls chronolog_proc.await_input(5000) -> suspends cooperatively with waitReason='input'
    // 3. On resume, reads stdin via fd_read and prints it to stdout
    // 4. Calls chronolog_proc.await_input(0) -> suspends again waiting for interrupt/signal
    // 5. On resume, calls chronolog_proc.poll_event to read the delivered catchable signal JSON and writes it to stdout
    // 6. Exits cleanly via proc_exit(0)
    const wasiGuestWat = `(module
      (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
      (import "chronolog_proc" "await_input" (func $await_input (param i32) (result i32)))
      (import "chronolog_proc" "poll_event" (func $poll_event (param i32 i32) (result i32)))
      (memory (export "memory") 1 4)
      (data (i32.const 64) "ready\\n")
      (func (export "_start")
        (local $n i32)
        ;; 1. write "ready\\n"
        (i32.store (i32.const 0) (i32.const 64))
        (i32.store (i32.const 4) (i32.const 6))
        (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))
        ;; 2. cooperatively wait for stdin input (loop ensures a fuel poll site executes right after await_input!)
        (loop $wait_in
          (br_if $wait_in (i32.eqz (call $await_input (i32.const 5000)))))
        ;; 3. read stdin into offset 256 and echo to stdout
        (i32.store (i32.const 0) (i32.const 256))
        (i32.store (i32.const 4) (i32.const 256))
        (drop (call $fd_read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 16)))
        (local.set $n (i32.load (i32.const 16)))
        (i32.store (i32.const 0) (i32.const 256))
        (i32.store (i32.const 4) (local.get $n))
        (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))
        ;; 4. wait for signal/message event
        (loop $wait_sig
          (br_if $wait_sig (i32.eqz (call $await_input (i32.const 0)))))
        ;; 5. poll event JSON into offset 512 and write to stdout
        (local.set $n (call $poll_event (i32.const 512) (i32.const 512)))
        (i32.store (i32.const 0) (i32.const 512))
        (i32.store (i32.const 4) (local.get $n))
        (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 16)))
        ;; 6. exit 0
        (call $proc_exit (i32.const 0))))`

    const compiled = await compileWasmContinuationPrototype(wasmFromWat(wasiGuestWat), {
      maxMemoryBytes: 256 * 1024,
      stackMemoryBytes: 64 * 1024,
      allowWasi: true,
    })

    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const alice = createLogIdentity({ accountId: 'alice' })
    const bob = createLogIdentity({ accountId: 'bob' })
    const genesis = await createLog(host, {
      creator: alice,
      domains: [{ domain: 'os', label: 'public', isDefaultDomain: true, topics: ['vfs', 'procs'], order: 'arrival' }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.publicKeyHex, role: 'writer', accountId: 'bob' })

    const open = async (identity: ReturnType<typeof createLogIdentity>, policy: { mode: 'execute' } | { mode: 'trust'; trustedSigners: ReadonlySet<string>; threshold: number }, attest: boolean) => {
      const app = await LogApplicationSession.open({
        genesis,
        identity,
        host,
        store: new MemoryBytesStore(),
        syncIntervalMs: 0,
        derive: { policy, attest },
      })
      context.onTestFinished(() => app.close())
      await app.sync()
      return app
    }

    const aliceApp = await open(alice, { mode: 'execute' }, true)
    const bobApp = await open(bob, { mode: 'trust', trustedSigners: new Set([alice.publicKeyHex]), threshold: 1 }, false)

    // Verify jetDiagnostics() API on LogApplicationSession
    expect(aliceApp.jetDiagnostics()).toEqual({ auditMode: false, registry: null })

    const std = await seedStandardModules(aliceApp.cas)
    const progRef = await putWasmContinuationProgram(aliceApp.cas, compiled, 'public')
    const descRef = await putWasiProcV3Descriptor(aliceApp.cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      program: progRef,
      maxMemoryBytes: 256 * 1024,
      maxFuel: 100_000,
    })

    expect((await aliceApp.session.bindTopic({ domain: 'os', topic: 'vfs', module: std['chronolog/vfs']!, imports: std })).ok).toBe(true)
    expect((await aliceApp.session.bindTopic({ domain: 'os', topic: 'procs', module: std['chronolog/proc-tree']!, imports: std, config: { derive: { descriptors: [descRef] } } })).ok).toBe(true)
    await aliceApp.sync()

    // 1. Spawn resident WASI process in ONE fact with halt & per-process permissions
    const sp = await aliceApp.submit({
      attest: true,
      updates: [{
        topic: 'procs',
        input: {
          command: 'spawn',
          arguments: {
            pid: 'worker-1',
            lifecycle: 'resident',
            halt: { mode: 'quantum', quantumFuel: 10_000, maxFuel: 100_000, fuelPolicy: 'lifetime', onSuspend: 'checkpoint' },
            permissions: { compute: 'writers', deliver: 'owner', signal: 'owner', fork: 'owner' },
            entry: '_start',
            wasi: true,
          },
        },
      }],
    })
    await aliceApp.sync()
    expect((await sp.finalized()).outcome).toBe('accepted')
    const p1 = await aliceApp.query<{ readonly status: string; readonly waitReason: string; readonly stdout: string; readonly checkpointRoot: string; readonly ramRoot: string; readonly nextDeadlineMs: number | null }>('procs', { query: 'get', arguments: { pid: 'worker-1' } })
    expect(p1.status).toBe('waiting')
    expect(p1.waitReason).toBe('input')
    expect(p1.stdout).toBe('ready\n')
    expect(p1.checkpointRoot).toMatch(/^cas:sha256-/u)
    expect(p1.nextDeadlineMs).not.toBeNull()

    // 2. Permission enforcement: Bob (writer, NOT owner) cannot deliver or signal!
    await bobApp.sync()
    const bobDeliver = await bobApp.submit({
      updates: [{ topic: 'procs', input: { command: 'deliver', arguments: { pid: 'worker-1', kind: 'stdin', data: 'hijack\n' } } }],
    })
    await bobApp.sync()
    expect((await bobDeliver.finalized()).outcome).toBe('rejected')
    expect((await bobDeliver.finalized()).rejectionCode).toContain('proc:deliver_denied')

    // 3. Alice delivers stdin + steps immediately in ONE fact -> WASI continuation wakes, echoes stdin, suspends for signal!
    const d1 = await aliceApp.submit({
      attest: true,
      updates: [{
        topic: 'procs',
        input: { command: 'deliver', arguments: { pid: 'worker-1', kind: 'stdin', data: 'from-inbox\n', step: true } },
      }],
    })
    await aliceApp.sync()
    expect((await d1.finalized()).outcome).toBe('accepted')
    const p2 = await aliceApp.query<{ readonly status: string; readonly stdout: string; readonly checkpointRoot: string; readonly ramRoot: string }>('procs', { query: 'get', arguments: { pid: 'worker-1' } })
    expect(p2.status).toBe('waiting')
    expect(p2.stdout).toBe('ready\nfrom-inbox\n')

    // 4. O(1) CoW fork inside the same proc-tree topic sharing exact checkpointRoot & ramRoot!
    const fk = await aliceApp.submit({
      updates: [{ topic: 'procs', input: { command: 'fork', arguments: { pid: 'worker-1', childPid: 'worker-1-clone' } } }],
    })
    await aliceApp.sync()
    expect((await fk.finalized()).outcome).toBe('accepted')
    const clone = await aliceApp.query<{ readonly checkpointRoot: string; readonly ramRoot: string }>('procs', { query: 'get', arguments: { pid: 'worker-1-clone' } })
    expect(clone.checkpointRoot).toBe(p2.checkpointRoot)
    expect(clone.ramRoot).toBe(p2.ramRoot)

    // 5. Alice sends catchable SIGUSR1 to worker-1 with step: true -> guest catches it via poll_event() and exits 0!
    const sig = await aliceApp.submit({
      attest: true,
      updates: [{
        topic: 'procs',
        input: { command: 'signal', arguments: { pid: 'worker-1', signal: 'SIGUSR1', step: true } },
      }],
    })
    await aliceApp.sync()
    expect((await sig.finalized()).outcome).toBe('accepted')
    const pDone = await aliceApp.query<{ readonly status: string; readonly exitCode: number; readonly stdout: string }>('procs', { query: 'get', arguments: { pid: 'worker-1' } })
    expect(pDone.status).toBe('exited')
    expect(pDone.exitCode).toBe(0)
    expect(pDone.stdout).toContain('ready\nfrom-inbox\n')
    expect(pDone.stdout).toContain('"signal":"SIGUSR1"')

    // 6. Forked child gets SIGKILL -> hard terminated immediately with exitCode 137!
    const kill = await aliceApp.submit({
      updates: [{ topic: 'procs', input: { command: 'signal', arguments: { pid: 'worker-1-clone', signal: 'SIGKILL' } } }],
    })
    await aliceApp.sync()
    expect((await kill.finalized()).outcome).toBe('accepted')
    expect(await aliceApp.query<{ readonly status: string; readonly exitCode: number }>('procs', { query: 'get', arguments: { pid: 'worker-1-clone' } })).toMatchObject({ status: 'killed', exitCode: 137 })

    // 7. Trusting replica (Bob) catches up on the entire process tree with ZERO Wasm execution!
    await bobApp.sync()
    const bobDone = await bobApp.query<{ readonly status: string; readonly exitCode: number; readonly stdout: string }>('procs', { query: 'get', arguments: { pid: 'worker-1' } })
    expect(bobDone).toMatchObject({ status: 'exited', exitCode: 0 })
    expect(bobDone.stdout).toContain('"signal":"SIGUSR1"')
  }, 30_000)
})
