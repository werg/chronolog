import { readFileSync } from 'node:fs'
import * as compiler from '../../materializer/src/wasm-continuation-compiler.js'
import binaryen from 'binaryen'
import { describe, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ZERO_USAGE } from '@chronolog/kernel'
import {
  clearPureWasiProcV3Memo,
  executeWasiProcV3,
  putWasiProcV3Descriptor,
  putWasmContinuationProgram,
  seedStandardModules,
  WASI_PROC_V3_DESCRIPTOR_FORMAT,
  WASI_PROC_V3_PROFILE,
  type WasiProcV3JetInput,
} from '@chronolog/materializer'
import {
  admitPrincipal,
  createLog,
  createLogIdentity,
  JetRegistry,
  LogApplicationSession,
  LogService,
  setDefaultJetRegistry,
  notaryPolicy,
} from '@chronolog/peer-session'
import { connectLogApplication, serveLogApplication } from '@chronolog/peer-session/log-service'
import { casRef, ContentAddressedStore, MemoryBytesStore, MerklePageFile, putTreeDag } from '@chronolog/records'
import { compileWasmContinuation } from '../../materializer/src/wasm-continuation-compiler.js'
import { runWasmContinuationQuantum } from '../../materializer/src/wasm-continuation-prototype.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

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

it('falls back from unsupported engines and never shares unaudited candidate bytes with the oracle', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const hash = await cas.put(buildPureWasm(), [], 'public')
  const registry = new JetRegistry({ auditSampleRate: 1 })
  let hits = 0
  registry.register<WasiProcV3JetInput, undefined, unknown>({
    jetId: 'unsupported', version: '1', programHash: hash, profileId: WASI_PROC_V3_PROFILE,
    async invoke({ runWithEngine }) {
      const value = await runWithEngine(bytes => {
        hits++
        bytes.fill(0)
        throw Object.assign(new Error('unsupported feature'), { code: 'WASI_JET_UNSUPPORTED' })
      })
      return { value, usage: ZERO_USAGE, maxCallDepth: 0 }
    },
  })
  const run = (auditMode: boolean) => executeWasiProcV3({
    cas, partition: 'public', jetRegistry: registry, auditMode, context: {}, inputs: {},
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: casRef(hash), maxFuel: 100_000, maxMemoryBytes: 256 * 1024 },
  })
  const result = await run(false)
  expect(result.output).toMatchObject({ stdout: 'pure-memo-ok' })
  expect(await run(true)).toEqual(result)
  expect(hits).toBe(1)
})

it('gives package headers stable distinct inodes matching readdir only when the request opts in', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const headers = await putTreeDag(cas, { 'a.h': 'same bytes', 'b.h': 'same bytes' }, 'public')
  const program = wasmFromWat(`(module
    (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_readdir" (func $read (param i32 i32 i32 i64 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (memory (export "memory") 1 2)
    (data (i32.const 64) "/pkg/cc/a.h")
    (data (i32.const 96) "/pkg/cc/b.h")
    (func $ino (param $ptr i32) (result i64)
      (if (call $stat (i32.const 3) (i32.const 0) (local.get $ptr) (i32.const 11) (i32.const 128))
        (then (unreachable)))
      (i64.load (i32.const 136)))
    (func (export "_start") (local $a i64) (local $b i64)
      (local.set $a (call $ino (i32.const 64)))
      (local.set $b (call $ino (i32.const 96)))
      (if (i64.eq (local.get $a) (local.get $b)) (then (call $exit (i32.const 5))))
      (if (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 7) (i32.const 2)
            (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 0)) (then (unreachable)))
      (if (call $read (i32.load (i32.const 0)) (i32.const 256) (i32.const 96) (i64.const 0) (i32.const 4))
        (then (unreachable)))
      (if (i64.ne (local.get $a) (i64.load (i32.const 264))) (then (unreachable)))
      (if (i64.ne (local.get $b) (i64.load (i32.const 291))) (then (unreachable)))
      (if (i64.ne (local.get $a) (call $ino (i32.const 64))) (then (unreachable)))))`)
  const hash = await cas.put(program, [], 'public')
  const run = (enable: boolean) => executeWasiProcV3({
    cas, partition: 'public', context: {}, inputs: enable ? { packageInodes: 'path-v1' } : {},
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: casRef(hash), packages: { cc: headers.ref }, maxFuel: 100_000, maxMemoryBytes: 256 * 1024 },
  })
  expect((await run(false)).output).toMatchObject({ exitCode: 5 })
  const first = await run(true)
  expect(first.output).toMatchObject({ exitCode: 0 })
  expect(await run(true)).toEqual(first)
})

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
  it('matches full-scan RAM roots and exact cold codec fuel across retained loop steps', async () => {
    clearPureWasiProcV3Memo()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const maxMemoryBytes = 256 * 1024, maxFuel = 10_000
    const compiled = await compileWasmContinuation(wasmFromWat(LOOP_SUM_WAT), { maxMemoryBytes, stackMemoryBytes: 65_536 })
    const program = await putWasmContinuationProgram(cas, compiled)
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes, maxFuel }
    let checkpoint: Uint8Array | undefined, checkpointRoot: string | undefined
    for (let step = 0; step < 32; step++) {
      const opts = { entry: 'run', args: [25], fuelPolicy: 'per-transition' as const, maxFuel, quantumFuel: 30 + step }
      // The cold run decodes its checkpoint through the codec and takes the whole image; the paged
      // run compares the retained image with the next one word by word and writes the changed pages
      const cold = await runWasmContinuationQuantum(compiled, opts, checkpoint)
      const file = new MerklePageFile({ dbRoot: null, cas, partition: 'public', pageSize: 4096,
        onMissingCas: hash => { throw new Error(hash) } })
      file.writeFrom(0, cold.memory)
      const { output } = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {},
        inputs: { quantum: { ...opts, ...(checkpointRoot ? { checkpointRoot } : {}) } } })
      expect(output).toMatchObject({ memoryRoot: casRef(file.commit()), stepIndex: step + 1,
        quantumFuelUsed: cold.quantumFuelUsed, cumulativeFuelUsed: cold.cumulativeFuelUsed.toString(),
        usage: { wasmOps: cold.quantumFuelUsed } })
      if (cold.status === 'returned') {
        expect(step).toBeGreaterThan(2)
        expect(output).toMatchObject({ status: 'exited', value: cold.value })
        return
      }
      expect(output).toMatchObject({ status: 'suspended', checkpointRoot: expect.any(String) })
      checkpointRoot = (output as { checkpointRoot: string }).checkpointRoot
      checkpoint = cold.checkpoint
    }
    throw new Error('continuation did not return')
  })

  it('reuses pure wasi-proc-v3 derivations across completely independent logs via global memoization', async context => {
    clearPureWasiProcV3Memo()
    const wasmBytes = buildPureWasm()

    const runInFreshLog = async () => {
      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const alice = createLogIdentity()
      // The service signs the anchors: writes are final SLACK_MS after their author time
      const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
        creator: alice, creatorAccountId: 'alice',
        domains: [{ domain: 'd', isDefaultDomain: true, topics: ['tool'] }],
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
  }, 120_000)

  it('suspends and resumes chronolog/proc across Merkle-paged quanta, O(1) CoW forks, and syncs to trusting replica', async context => {
    clearPureWasiProcV3Memo()
    const rawWasm = wasmFromWat(LOOP_SUM_WAT)
    const compiled = await compileWasmContinuation(rawWasm, {
      maxMemoryBytes: 256 * 1024,
      stackMemoryBytes: 64 * 1024,
    })

    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const alice = createLogIdentity()
    const bob = createLogIdentity()
    // The service signs the anchors: writes are final SLACK_MS after their author time
    const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
      creator: alice, creatorAccountId: 'alice',
      domains: [{ domain: 'os', isDefaultDomain: true, topics: ['proc/p1', 'proc/p2'] }],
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

    expect((await writer.session.bindTopic({
      domain: 'os',
      topic: 'procs',
      module: std['chronolog/proc-tree']!,
      imports: std,
      config: { derive: { descriptors: [descRef] } },
    })).ok).toBe(true)
    await writer.sync()

    // 1. Spawn p1 with bounded quantumFuel = 20 (must suspend mid-loop!)
    const spawn1 = await writer.submit({
      attest: true,
      updates: [{
        topic: 'procs',
        input: {
          command: 'spawn',
          arguments: {
            pid: 'p1',
            programRef: progRef,
            entry: 'run',
            args: [25],
            wasi: false,
            halt: { mode: 'quantum', fuelPolicy: 'lifetime', maxFuel: 10_000, quantumFuel: 20 },
          },
        },
      }],
    })
    await writer.sync()
    expect((await spawn1.finalized()).outcome).toBe('accepted')

    // Check unified chronolog-tool/v1 describe query
    const desc = await writer.query<{ readonly format: string; readonly supportsContinuations: boolean; readonly supportsCowFork: boolean }>('procs', { query: 'describe', arguments: {} })
    expect(desc).toMatchObject({ format: 'chronolog-tool/v1', supportsContinuations: true, supportsCowFork: true })

    const s1 = await writer.query<{ readonly status: string; readonly checkpointRoot: string; readonly ramRoot: string; readonly pendingContinuation: { readonly stepId: string; readonly incarnation: number; readonly checkpointRoot: string } }>('procs', { query: 'get', arguments: { pid: 'p1' } })
    expect(s1.status).toBe('yielded')
    expect(s1.checkpointRoot).toMatch(/^cas:sha256-/u)
    expect(s1.ramRoot).toMatch(/^cas:sha256-/u)

    // 2. O(1) CoW fork p1 -> p2 inside the SAME proc-tree topic sharing exact checkpointRoot & ramRoot!
    const fk = await writer.submit({
      updates: [{ topic: 'procs', input: { command: 'fork', arguments: { pid: 'p1', childPid: 'p2' } } }],
    })
    await writer.sync()
    expect((await fk.finalized()).outcome).toBe('accepted')
    const p2Start = await writer.query<{ readonly status: string; readonly checkpointRoot: string; readonly ramRoot: string }>('procs', { query: 'get', arguments: { pid: 'p2' } })
    expect(p2Start.checkpointRoot).toBe(s1.checkpointRoot)
    expect(p2Start.ramRoot).toBe(s1.ramRoot)

    // 3. Resume BOTH p1 (with fenced continuation) and CoW fork p2 to completion!
    const finishProc = async (pid: string) => {
      for (let i = 0; i < 20; i++) {
        const cur = await writer.query<{ readonly status: string; readonly checkpointRoot: string; readonly pendingContinuation: { readonly stepId: string; readonly incarnation: number; readonly checkpointRoot: string } | null; readonly resultValue: number | null }>('procs', { query: 'get', arguments: { pid } })
        if (cur.status === 'exited') return cur.resultValue
        const fence = cur.pendingContinuation !== null ? {
          incarnation: cur.pendingContinuation.incarnation,
          expectedCheckpointRoot: cur.pendingContinuation.checkpointRoot,
          consumedStepId: cur.pendingContinuation.stepId,
        } : undefined
        const step = await writer.submit({
          attest: true,
          updates: [{
            topic: 'procs',
            input: {
              command: 'step',
              arguments: {
                pid,
                quantumFuel: 200,
                ...(fence !== undefined ? { fence } : {}),
              },
            },
          }],
        })
        await writer.sync()
        expect((await step.finalized()).outcome).toBe('accepted')
      }
      throw new Error(`DID_NOT_FINISH:${pid}`)
    }

    const expectedSum = (25 * 26) / 2 // 325
    expect(await finishProc('p1')).toBe(expectedSum)
    expect(await finishProc('p2')).toBe(expectedSum)

    // Fork the retained first snapshot after the parent has advanced and exited. Spawn can
    // promote the very same content-addressed image without executing its first quantum.
    const cut = (command: string, args: Record<string, unknown>) => writer.submit({ updates: [
      { topic: 'procs', input: { command, arguments: args } },
    ] })
    const old = await cut('fork', { pid: 'p1', childPid: 'historic', fromStep: 1, fromCheckpointRoot: s1.checkpointRoot })
    expect(await old.finalized()).toMatchObject({ outcome: 'accepted' })
    const promoted = await cut('spawn', {
      pid: 'promoted', programRef: progRef, entry: 'run', args: [25], wasi: false,
      halt: { mode: 'quantum', fuelPolicy: 'lifetime', maxFuel: 10_000, quantumFuel: 20 },
      initialCheckpointRoot: s1.checkpointRoot, initialRamRoot: s1.ramRoot, runFirstQuantum: false,
    })
    expect(await promoted.finalized()).toMatchObject({ outcome: 'accepted' })
    for (const pid of ['historic', 'promoted']) {
      expect(await writer.query('procs', { query: 'get', arguments: { pid } })).toMatchObject({ checkpointRoot: s1.checkpointRoot, ramRoot: s1.ramRoot })
      expect(await finishProc(pid)).toBe(expectedSum)
    }

    // 4. Zero-exec trusting replica syncs BOTH parent and forked child processes without executing Wasm!
    await truster.sync()
    expect(await truster.query<{ readonly status: string; readonly resultValue: number }>('procs', { query: 'get', arguments: { pid: 'p1' } })).toMatchObject({ status: 'exited', resultValue: expectedSum })
    expect(await truster.query<{ readonly status: string; readonly resultValue: number }>('procs', { query: 'get', arguments: { pid: 'p2' } })).toMatchObject({ status: 'exited', resultValue: expectedSum })
  }, 120_000)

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

    const compiled = await compileWasmContinuation(wasmFromWat(wasiGuestWat), {
      maxMemoryBytes: 256 * 1024,
      stackMemoryBytes: 64 * 1024,
      allowWasi: true,
    })

    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const alice = createLogIdentity()
    const bob = createLogIdentity()
    // The service signs the anchors: writes are final SLACK_MS after their author time
    const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
      creator: alice, creatorAccountId: 'alice',
      domains: [{ domain: 'os', isDefaultDomain: true, topics: ['vfs', 'procs'] }],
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
  }, 120_000)

  it('preserves open WASI file descriptors, offsets, and /mnt writes across Asyncify suspend/resume and O(1) CoW fork', async () => {
    // WASI guest opens /mnt/stream.log (fd), writes "part1:", yields via await_input,
    // then resumes on the next fact and writes "part2" to the SAME open fd, seeks to 0, reads back to stdout!
    const rawWasm = wasmFromWat(`(module
      (import "wasi_snapshot_preview1" "path_open" (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_seek" (func $fd_seek (param i32 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_close" (func $fd_close (param i32) (result i32)))
      (import "chronolog_proc" "await_input" (func $await_input (param i32) (result i32)))
      (import "chronolog_proc" "poll_event" (func $poll_event (param i32 i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 1024) "mnt/stream.log")
      (data (i32.const 1056) "part1:")
      (data (i32.const 1072) "part2")
      (func (export "_start")
        (local $fd i32)
        (local $n i32)
        ;; open /mnt/stream.log with O_CREAT (1) | O_TRUNC (8) = 9
        (drop (call $path_open (i32.const 3) (i32.const 0) (i32.const 1024) (i32.const 14) (i32.const 9) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 1200)))
        (local.set $fd (i32.load (i32.const 1200)))
        ;; write "part1:" (6 bytes) to $fd
        (i32.store (i32.const 1216) (i32.const 1056))
        (i32.store (i32.const 1220) (i32.const 6))
        (drop (call $fd_write (local.get $fd) (i32.const 1216) (i32.const 1) (i32.const 1224)))
        ;; suspend cooperatively across facts while holding $fd open!
        (loop $wait
          (br_if $wait (i32.eqz (call $await_input (i32.const 0))))
        )
        ;; consume wake event
        (drop (call $poll_event (i32.const 1400) (i32.const 256)))
        ;; write "part2" (5 bytes) to the SAME open $fd (preserving offset 6!)
        (i32.store (i32.const 1216) (i32.const 1072))
        (i32.store (i32.const 1220) (i32.const 5))
        (drop (call $fd_write (local.get $fd) (i32.const 1216) (i32.const 1) (i32.const 1224)))
        ;; seek to 0 and read 11 bytes back from $fd -> write to stdout (fd 1)
        (drop (call $fd_seek (local.get $fd) (i64.const 0) (i32.const 0) (i32.const 1232)))
        (i32.store (i32.const 1216) (i32.const 1500))
        (i32.store (i32.const 1220) (i32.const 64))
        (drop (call $fd_read (local.get $fd) (i32.const 1216) (i32.const 1) (i32.const 1224)))
        (local.set $n (i32.load (i32.const 1224)))
        (i32.store (i32.const 1216) (i32.const 1500))
        (i32.store (i32.const 1220) (local.get $n))
        (drop (call $fd_write (i32.const 1) (i32.const 1216) (i32.const 1) (i32.const 1224)))
        (drop (call $fd_close (local.get $fd)))
      )
    )`)
    const prog = await compileWasmContinuation(rawWasm, { maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024, allowWasi: true })
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const alice = createLogIdentity()
    // The service signs the anchors: writes are final SLACK_MS after their author time
    const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
      creator: alice, creatorAccountId: 'alice',
      domains: [{ domain: 'os', isDefaultDomain: true, topics: ['procs', 'vfs'] }],
    })
    const app = await LogApplicationSession.open({
      genesis, identity: alice, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' }, attest: true },
    })
    await app.sync()
    const std = await seedStandardModules(app.cas)
    const progRef = await putWasmContinuationProgram(app.cas, prog, 'public')
    const desc = await putWasiProcV3Descriptor(app.cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      program: progRef,
      // A descriptor admits a resident program compiled for at most its memory cap.
      maxMemoryBytes: 256 * 1024,
      maxFuel: 2_000_000,
    })
    await app.session.bindTopic({
      domain: 'os', topic: 'procs', module: std['chronolog/proc-tree']!, imports: std,
      config: { derive: { descriptors: [desc] } },
    })
    expect((await app.session.bindTopic({ domain: 'os', topic: 'vfs', module: std['chronolog/vfs']!, imports: std })).ok).toBe(true)
    await app.sync()
    const initial = await app.submit({ updates: [{ topic: 'vfs', input: {
      command: 'writeFile', arguments: { path: '/stream.log', text: 'old' },
    } }] })
    await app.sync()
    expect((await initial.finalized()).outcome).toBe('accepted')
    const readFile = () => app.query('vfs', { query: 'readRange', arguments: { path: '/stream.log', encoding: 'utf8' } })

    const s1 = await app.submit({
      attest: true,
      updates: [{
        topic: 'procs',
        input: {
          command: 'spawn',
          arguments: {
            pid: 'fd-worker',
            spec: {
              format: 'chronolog-proc-spec/v1',
              program: { descriptor: desc, entry: '_start' },
              halt: { mode: 'quantum', quantumFuel: 500_000, awaitInput: true },
            },
          },
        },
      }],
    })
    await app.sync()
    expect((await s1.finalized()).outcome).toBe('accepted')
    const mid = await app.query<{ readonly status: string }>('procs', { query: 'get', arguments: { pid: 'fd-worker' } })
    expect(mid.status).toBe('waiting')
    expect(await readFile()).toMatchObject({ text: 'old' })

    // Resume on next fact: must continue writing to the EXACT open fd=4 at offset 6!
    const s2 = await app.submit({
      attest: true,
      updates: [{
        topic: 'procs',
        input: { command: 'deliver', arguments: { pid: 'fd-worker', kind: 'message', data: 'go', step: true } },
      }, {
        topic: 'vfs', input: { command: 'applyFrom', arguments: { topic: 'procs' } },
      }],
    })
    await app.sync()
    expect((await s2.finalized()).outcome).toBe('accepted')
    const done = await app.query<{ readonly status: string; readonly exitCode: number; readonly stdout: string }>('procs', { query: 'get', arguments: { pid: 'fd-worker' } })
    expect(done.status).toBe('exited')
    expect(done.exitCode).toBe(0)
    expect(done.stdout).toBe('part1:part2')
    expect(await readFile()).toMatchObject({ text: done.stdout })
  }, 120_000)

  it('auto-attaches process-wide default JetRegistry and proxies jetDiagnostics over LogOwnerPort', async context => {
    const defaultReg = new JetRegistry({ auditSampleRate: 0.25 })
    defaultReg.register({
      jetId: 'test-native-jet',
      version: '1.0.0',
      programHash: 'a'.repeat(64),
      invoke: () => ({ value: null, usage: ZERO_USAGE, maxCallDepth: 0 }),
    })
    setDefaultJetRegistry(defaultReg)
    context.onTestFinished(() => setDefaultJetRegistry(null))

    const identity = createLogIdentity()
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    // The service signs the anchors: writes are final SLACK_MS after their author time
    const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
      creator: identity, creatorAccountId: 'jet-user',
      domains: [{ domain: 'os', isDefaultDomain: true, topics: ['vfs'] }],
    })
    const app = await LogApplicationSession.open({
      genesis,
      identity,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
    })
    context.onTestFinished(() => app.close())

    const direct = app.jetDiagnostics()
    expect(direct.auditMode).toBe(false)
    expect(direct.registry?.auditSampleRate).toBe(0.25)
    expect(direct.registry?.registered.map(j => j.jetId)).toEqual(['test-native-jet'])

    const ch = new MessageChannel()
    const stop = serveLogApplication(app, ch.port1, { access: 'read' })
    context.onTestFinished(() => { stop(); ch.port1.close(); ch.port2.close() })
    const remote = await connectLogApplication(ch.port2)
    context.onTestFinished(() => remote.close())
    const proxied = await remote.jetDiagnostics()
    expect(proxied).toEqual(direct)

    // The process default is shared: a session deciding finality (the standard verifier jets
    // answer from its own registry) never changes what another session's registry lists or counts
    const shared = { registered: direct.registry?.registered, hits: direct.registry?.hits, audits: direct.registry?.audits }
    await app.sync()
    // Its own finality jets are reported apart, audited at the shared registry's rate
    expect(app.finalityJetDiagnostics()).toMatchObject({ auditSampleRate: 0.25, registered: [expect.objectContaining({ jetId: 'chronolog/finality/anchor-quorum:decideDomain' })] })
    const second = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => second.close())
    expect(second.jetDiagnostics().registry).toMatchObject(shared)
    // Opening over the synced log already decided its domain (no wait for finality): the second
    // session's finality jets are its own, and the shared registry lists none of them
    expect(second.finalityJetDiagnostics()).toMatchObject({ auditSampleRate: 0.25, registered: [expect.objectContaining({ jetId: 'chronolog/finality/anchor-quorum:decideDomain' })] })
    expect(second.jetDiagnostics().registry?.registered.map(j => j.jetId)).toEqual(['test-native-jet'])
    await second.sync()
    expect(second.jetDiagnostics().registry).toMatchObject(shared)
    expect(app.jetDiagnostics().registry).toMatchObject(shared)

    // Explicit `jetRegistry: null` opts out of the process-wide default
    const optOut = await LogApplicationSession.open({
      genesis,
      identity,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      jetRegistry: null,
    })
    context.onTestFinished(() => optOut.close())
    expect(optOut.jetDiagnostics()).toEqual({ auditMode: false, registry: null })
  }, 120_000)

  it('suspends automatically on empty TTY fd_read(0), streams stdoutDelta, handles resize/SIGWINCH, and preserves Canvas2D present_frame across fork', async context => {
    // WASI module that:
    // 1. Writes "ready:" to stdout and presents initial Canvas2D frame `{"v":1,"ops":[]}`
    // 2. Loops calling fd_read(0) until bytes arrive (auto-suspends with waitReason:'stdin' on EAGAIN=6!)
    // 3. Reads tty_size() and echoes received bytes + checks resize, presents updated frame, exits
    const wat = `
      (module
        (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
        (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
        (import "chronolog_proc" "tty_size" (func $tty_size (result i32)))
        (import "chronolog_proc" "present_frame" (func $present_frame (param i32 i32) (result i32)))
        (memory (export "memory") 1 4)
        (data (i32.const 16) "ready:")
        (data (i32.const 32) "{\\"ops\\":[{\\"op\\":\\"clear\\"}]}")
        (data (i32.const 80) "{\\"ops\\":[{\\"op\\":\\"rect\\",\\"w\\":120}]}")
        (func (export "_start") (local $rc i32) (local $nread i32) (local $sz i32)
          ;; write "ready:"
          (i32.store (i32.const 256) (i32.const 16))
          (i32.store (i32.const 260) (i32.const 6))
          (drop (call $fd_write (i32.const 1) (i32.const 256) (i32.const 1) (i32.const 264)))
          ;; present initial frame (24 bytes)
          (drop (call $present_frame (i32.const 32) (i32.const 24)))
          ;; read from stdin (fd=0) until non-EAGAIN with nread > 0
          (i32.store (i32.const 256) (i32.const 512))
          (i32.store (i32.const 260) (i32.const 64))
          (loop $wait
            (local.set $rc (call $fd_read (i32.const 0) (i32.const 256) (i32.const 1) (i32.const 264)))
            (local.set $nread (i32.load (i32.const 264)))
            (br_if $wait (i32.or (i32.eq (local.get $rc) (i32.const 6)) (i32.eqz (local.get $nread))))
          )
          ;; echo received bytes to stdout
          (i32.store (i32.const 256) (i32.const 512))
          (i32.store (i32.const 260) (local.get $nread))
          (drop (call $fd_write (i32.const 1) (i32.const 256) (i32.const 1) (i32.const 264)))
          ;; check tty_size() == (120 << 16) | 40
          (local.set $sz (call $tty_size))
          (if (i32.eq (local.get $sz) (i32.const 7864360))
            (then
              (drop (call $present_frame (i32.const 80) (i32.const 31)))
            )
          )
        )
      )
    `
    const compiled = await compileWasmContinuation(wasmFromWat(wat), {
      maxMemoryBytes: 256 * 1024,
      stackMemoryBytes: 64 * 1024,
      allowWasi: true,
    })

    const alice = createLogIdentity()
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    // The service signs the anchors: writes are final SLACK_MS after their author time
    const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
      creator: alice, creatorAccountId: 'alice-tty',
      domains: [{ domain: 'os', isDefaultDomain: true, topics: ['vfs', 'procs'] }],
    })
    const app = await LogApplicationSession.open({
      genesis,
      identity: alice,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' }, attest: true },
    })
    context.onTestFinished(() => app.close())
    await app.sync()

    const std = await seedStandardModules(app.cas)
    const progRef = await putWasmContinuationProgram(app.cas, compiled, 'public')
    const descRef = await putWasiProcV3Descriptor(app.cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT,
      profile: WASI_PROC_V3_PROFILE,
      program: progRef,
      maxMemoryBytes: 256 * 1024,
      maxFuel: 500_000,
    })
    expect((await app.session.bindTopic({ domain: 'os', topic: 'vfs', module: std['chronolog/vfs']!, imports: std })).ok).toBe(true)
    expect((await app.session.bindTopic({ domain: 'os', topic: 'procs', module: std['chronolog/proc-tree']!, imports: std, config: { derive: { descriptors: [descRef] } } })).ok).toBe(true)
    await app.sync()

    // 1. Spawn interactive TTY process -> should auto-suspend on fd_read(0) with waitReason: 'stdin'
    const sp = await app.submit({
      attest: true,
      updates: [{
        topic: 'procs',
        input: {
          command: 'spawn',
          arguments: {
            pid: 'tui-1',
            lifecycle: 'resident',
            tty: { cols: 80, rows: 24, raw: true },
            halt: { mode: 'quantum', quantumFuel: 200_000, maxFuel: 500_000 },
            entry: '_start',
            wasi: true,
          },
        },
      }],
    })
    await app.sync()
    expect((await sp.finalized()).outcome).toBe('accepted')
    const p1 = await app.query<{ readonly status: string; readonly waitReason: string; readonly stdout: string; readonly stdoutDelta: string; readonly frame: unknown; readonly tty: { cols: number; rows: number } }>('procs', { query: 'get', arguments: { pid: 'tui-1' } })
    expect(p1.status).toBe('waiting')
    expect(p1.waitReason).toBe('stdin')
    expect(p1.stdout).toBe('ready:')
    expect(p1.stdoutDelta).toBe('ready:')
    expect(p1.frame).toEqual({ ops: [{ op: 'clear' }] })
    expect(p1.tty).toEqual({ cols: 80, rows: 24, raw: true })

    // 2. O(1) CoW fork preserves tty + frame before resizing/delivering to original
    const fk = await app.submit({
      attest: true,
      updates: [{ topic: 'procs', input: { command: 'fork', arguments: { pid: 'tui-1', childPid: 'tui-fork' } } }],
    })
    await app.sync()
    expect((await fk.finalized()).outcome).toBe('accepted')
    const forked = await app.query<{ readonly frame: unknown; readonly tty: { cols: number; rows: number } }>('procs', { query: 'get', arguments: { pid: 'tui-fork' } })
    expect(forked.frame).toEqual({ ops: [{ op: 'clear' }] })
    expect(forked.tty).toEqual({ cols: 80, rows: 24, raw: true })

    // 3. Resize tui-1 to 120x40 and deliver stdin -> resumes, echoes delta, sees new tty_size(), presents frame #2
    const rs = await app.submit({
      attest: true,
      updates: [
        { topic: 'procs', input: { command: 'resize', arguments: { pid: 'tui-1', cols: 120, rows: 40, step: false } } },
        { topic: 'procs', input: { command: 'deliver', arguments: { pid: 'tui-1', kind: 'stdin', data: 'hi!', step: true } } },
      ],
    })
    await app.sync()
    expect((await rs.finalized()).outcome).toBe('accepted')
    const p2 = await app.query<{ readonly status: string; readonly stdout: string; readonly stdoutDelta: string; readonly frame: unknown }>('procs', { query: 'get', arguments: { pid: 'tui-1' } })
    expect(p2.status).toBe('exited')
    expect(p2.stdout).toBe('ready:hi!')
    expect(p2.stdoutDelta).toBe('hi!')
    expect(p2.frame).toEqual({ ops: [{ op: 'rect', w: 120 }] })
  }, 120_000)
})

// A dynamic main may never call dlopen. A browser without a compiler must still reach its
// first prompt, with the same output, reads, writes and charges as a compiler-equipped runtime.
it('executes a prebuilt dynamic main without loading its compiler', async () => {
  const limits = { maxMemoryBytes: 4 * 1024 * 1024, stackMemoryBytes: 64 * 1024, allowWasi: true }
  const main = await compileWasmContinuation(new Uint8Array(readFileSync(
    new URL('../../materializer/src/fixtures/dynamic-linking/main.wasm', import.meta.url),
  )), limits)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program: await putWasmContinuationProgram(cas, main, 'public'), maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 20_000_000,
  } as const
  const run = async () => {
    clearPureWasiProcV3Memo()
    return executeWasiProcV3({ cas, descriptor, partition: 'public', context: {},
      inputs: { quantum: { entry: '_start', tty: { raw: true }, stdin: 'q' } } })
  }
  const expected = await run()
  expect(expected.output).toMatchObject({ status: 'exited', stdout: 'start\n' })
  const unavailable = vi.spyOn(compiler, 'loadWasmContinuationCompiler').mockRejectedValue(new Error('WASM_COMPILER_UNAVAILABLE'))
  try {
    expect(await run()).toEqual(expected)
    expect(unavailable).not.toHaveBeenCalled()
  } finally { unavailable.mockRestore() }
})
