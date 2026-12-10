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
})
