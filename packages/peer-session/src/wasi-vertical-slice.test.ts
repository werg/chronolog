import { describe, expect, it } from 'vitest'
import { base64ToBytes, bytesToBase64, bytesToHex, decodeUtf8, sha256Sync, utf8 } from '@chronolog/canonical'
import { evaluateClaimFacts, signClaimFact } from '@chronolog/derivations'
import { computeDerivationHash, type DerivationRecordV2 } from '@chronolog/kernel'
import { QuickJsSandbox, runWasiProcess, STANDARD_MODULE_SOURCES } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createCloudflareDoAlarmScheduler, createWakeScheduler } from './wake-scheduler.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: 1_000, intervalMs: 0 })

function leb(n: number): number[] {
  const out: number[] = []
  let v = n >>> 0
  do {
    let b = v & 0x7f
    v >>>= 7
    if (v !== 0) b |= 0x80
    out.push(b)
  } while (v !== 0)
  return out
}

function sleb(n: number): number[] {
  const out: number[] = []
  let v = n | 0
  for (;;) {
    const b = v & 0x7f
    v >>= 7
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      out.push(b)
      return out
    }
    out.push(b | 0x80)
  }
}

function section(id: number, body: readonly number[]): number[] {
  return [id, ...leb(body.length), ...body]
}

function str(s: string): number[] {
  const b = utf8(s)
  return [...leb(b.length), ...b]
}

/**
 * Minimal valid `wasi-proc-v2` WASM process:
 * Reads 16 bytes from stdin (`fd_read(0)`), mixes with 8 bytes of `intentId`-seeded `random_get`,
 * writes the 24-byte result to stdout (`fd_write(1)`).
 */
function buildWorkerWasm(): Uint8Array {
  const typeSec = section(1, [
    3,
    0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, // fd_read / fd_write
    0x60, 2, 0x7f, 0x7f, 1, 0x7f,             // random_get
    0x60, 0, 0,                                // _start
  ])
  const importSec = section(2, [
    3,
    ...str('wasi_snapshot_preview1'), ...str('fd_read'), 0x00, 0,
    ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0x00, 0,
    ...str('wasi_snapshot_preview1'), ...str('random_get'), 0x00, 1,
  ])
  const funcSec = section(3, [1, 2])
  const memSec = section(5, [1, 0x01, 1, 2])
  const exportSec = section(7, [
    2,
    ...str('memory'), 0x02, 0,
    ...str('_start'), 0x00, 3,
  ])
  // Data segment:
  // offset 0:  iov_in  { ptr=64, len=16 }
  // offset 16: iov_out { ptr=64, len=24 }
  const dataSec = section(11, [
    1,
    0, 0x41, 0, 0x0b,
    24,
    64, 0, 0, 0, 16, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
    64, 0, 0, 0, 24, 0, 0, 0,
  ])
  const body = [
    0,
    // fd_read(0, 0, 1, 32)
    0x41, ...sleb(0), 0x41, ...sleb(0), 0x41, ...sleb(1), 0x41, ...sleb(32), 0x10, 0, 0x1a,
    // random_get(80, 8)
    0x41, ...sleb(80), 0x41, ...sleb(8), 0x10, 2, 0x1a,
    // fd_write(1, 16, 1, 36)
    0x41, ...sleb(1), 0x41, ...sleb(16), 0x41, ...sleb(1), 0x41, ...sleb(36), 0x10, 1, 0x1a,
    0x0b,
  ]
  const codeSec = section(10, [1, ...leb(body.length), ...body])
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...importSec,
    ...funcSec,
    ...memSec,
    ...exportSec,
    ...codeSec,
    ...dataSec,
  ])
}

describe('Phase 6: End-to-End WASI Vertical Slice (vfs + proc + SnapshotHandle + liveRuntime + claims + effects)', () => {
  it('runs a full deterministic WASI workflow with VFS read-set guards, continuation fencing, anchored preview, stale-vs-fraud claims, and verified effect delivery', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity({ accountId: 'alice' })
    const peer = createLogIdentity({ accountId: 'bob' })
    const genesis = await createLog(host, { settlement: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'os', label: 'public', isDefaultDomain: true, topics: ['vfs', 'proc/1'] }],
    })

    // Seed standard `chronolog/schema`, `chronolog/reducer`, `chronolog/vfs`, and `chronolog/proc` into CAS
    const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sandbox = new QuickJsSandbox()
    const schemaRef = `cas:sha256-${await setupCas.put(utf8(STANDARD_MODULE_SOURCES['chronolog/schema']!), [], 'public')}`
    const reducerRef = `cas:sha256-${await setupCas.put(utf8(STANDARD_MODULE_SOURCES['chronolog/reducer']!), [], 'public')}`
    const vfsRef = `cas:sha256-${await setupCas.put(utf8(STANDARD_MODULE_SOURCES['chronolog/vfs']!), [], 'public')}`
    const procRef = `cas:sha256-${await setupCas.put(utf8(STANDARD_MODULE_SOURCES['chronolog/proc']!), [], 'public')}`
    const sharedImports = {
      'chronolog/schema': schemaRef,
      'chronolog/reducer': reducerRef,
      'chronolog/vfs': vfsRef,
      'chronolog/proc': procRef,
    }

    const setup = new LogSession({
      logId: genesis.logId,
      identity: owner,
      host,
      domains: genesis.domains,
      modules: { cas: setupCas, sandbox },
    })
    await setup.bootFromHost()
    expect((await setup.bindTopic({ domain: 'os', topic: 'vfs', module: vfsRef, imports: sharedImports })).ok).toBe(true)
    expect((await setup.bindTopic({ domain: 'os', topic: 'proc/1', module: procRef, imports: sharedImports })).ok).toBe(true)

    // Open live application session & sync bindings + CAS modules
    const app = await LogApplicationSession.open({
      genesis,
      identity: owner,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
    })
    await app.sync()

    // 1. Write input file into `chronolog/vfs` (backed by `chronolog:pages`)
    const writeSub = await app.submit({
      updates: [{ topic: 'vfs', input: { command: 'writeFile', arguments: { path: '/work/input.txt', text: 'INPUT_PAYLOAD_01' } } }],
    })
    await app.sync()
    const writeRes = await writeSub.finalized()
    expect(writeRes.rejectionCode).toBeNull()
    expect(writeRes.outcome).toBe('accepted')

    // Verify cycle-free directory move invariant (`vfs:cycle_detected`)
    await app.submit({ updates: [{ topic: 'vfs', input: { command: 'mkdir', arguments: { path: '/work/sub' } } }] })
    const cycleSub = await app.submit({
      updates: [{ topic: 'vfs', input: { command: 'move', arguments: { from: '/work', to: '/work/sub/loop' } } }],
    })
    await app.sync()
    const cycleRes = await cycleSub.finalized()
    expect(cycleRes.outcome).toBe('rejected')
    expect(cycleRes.rejectionCode).toContain('vfs:cycle_detected')

    // 2. Capture immutable SnapshotHandle (`app.readView()`) before launching WASI worker
    const snap = await app.readView()
    const inputStat = await snap.query<{ pageRoot: string; version: number }>('vfs', { query: 'stat', arguments: { path: '/work/input.txt' } })
    const inputRead = await snap.query<{ base64: string }>('vfs', { query: 'readRange', arguments: { path: '/work/input.txt', offset: 0, length: 16 } })
    const inputBytes = base64ToBytes(inputRead.base64)
    expect(decodeUtf8(inputBytes)).toBe('INPUT_PAYLOAD_01')

    // 3. Execute real `wasi-proc-v2` WASM process against captured snapshot bytes
    const wasmBytes = buildWorkerWasm()
    // The program as content the log holds: a write naming it declares it, and the session publishes it
    const wasmRef = `cas:sha256-${await app.cas.put(wasmBytes, [], 'public')}`
    const intentId = bytesToHex(sha256Sync(utf8(`vertical-slice:${snap.revision.stateRoot}`)))
    const procRun = await runWasiProcess({
      wasmBytes,
      intentId,
      authorTimestampMs: 1_700_000_000_000,
      stdin: inputBytes,
      cas: app.cas,
      metering: 'bytecode',
      sovereign: true,
    })
    expect(procRun.exitCode).toBe(0)
    expect(procRun.stdout.byteLength).toBe(24)

    // 4. Preview on an isolated local branch over the real fold engine (nothing touches the parent log)
    const branch = await app.branch({ domain: 'os' })
    const branchRes = await branch.submit({
      updates: [{
        topic: 'vfs',
        input: {
          command: 'writeFile',
          arguments: {
            path: '/work/output.bin',
            base64: bytesToBase64(procRun.stdout),
            basedOnReads: { '/work/input.txt': inputStat.pageRoot },
          },
        },
      }],
    })
    expect(branchRes.accepted).toBe(true)
    expect(await branch.query('vfs', { query: 'stat', arguments: { path: '/work/output.bin' } })).not.toBeNull()
    expect(await app.query('vfs', { query: 'stat', arguments: { path: '/work/output.bin' } })).toBeNull()

    // 5. Spawn, yield DurableContinuation, schedule wake, and resume on a second runner with continuation fencing!
    const spawnSub = await app.submit({
      updates: [{ topic: 'proc/1', input: { command: 'spawn', arguments: { pid: 'p1', programRef: wasmRef } } }],
    })
    await app.sync()
    expect((await spawnSub.finalized()).outcome).toBe('accepted')
    expect(await app.session.query('os', 'proc/1', { query: 'status', arguments: {} })).toMatchObject({ profileId: 'wasi-proc-v2' })

    const checkpointRoot = bytesToHex(sha256Sync(utf8('checkpoint-1')))
    const yieldSub = await app.submit({
      updates: [{ topic: 'proc/1', input: { command: 'yield', arguments: { stepId: 'step-1', checkpointRoot, wakeAtMs: 1_700_000_005_000 } } }],
    })
    await app.sync()
    expect((await yieldSub.finalized()).outcome).toBe('accepted')

    // Multiplexed wake scheduler fires deterministically
    const scheduler = createWakeScheduler()
    let woken = false
    scheduler.schedule({
      id: 'wake-p1-step-1',
      logId: app.logId,
      topic: 'proc/1',
      wakeAtMs: 1_700_000_005_000,
      onWake: () => { woken = true },
    })
    expect(await scheduler.tick(1_700_000_004_999)).toBe(0)
    expect(woken).toBe(false)
    expect(await scheduler.tick(1_700_000_005_000)).toBe(1)
    expect(woken).toBe(true)
    expect(scheduler.pendingCount).toBe(0)

    const fence = { incarnation: 1, branchId: 'main', expectedCheckpointRoot: checkpointRoot, consumedStepId: 'step-1' }
    const outputRoot = bytesToHex(sha256Sync(procRun.stdout))
    const resume1 = await app.submit({
      updates: [{ topic: 'proc/1', input: { command: 'resume', arguments: { fence, exited: true, exitCode: 0, outputRoot } } }],
    })
    await app.sync()
    expect((await resume1.finalized()).outcome).toBe('accepted')

    // Duplicate resume with the same fence MUST fail (`proc:continuation_fenced`)!
    const dupResume = await app.submit({
      updates: [{ topic: 'proc/1', input: { command: 'resume', arguments: { fence, exited: true, exitCode: 0 } } }],
    })
    await app.sync()
    const dupOut = await dupResume.finalized()
    expect(dupOut.outcome).toBe('rejected')
    expect(dupOut.rejectionCode).toContain('proc:continuation_fenced')

    // An exited process keeps its exit code: a later signal is refused
    const lateKill = await app.submit({ updates: [{ topic: 'proc/1', input: { command: 'signal', arguments: { signal: 'SIGKILL' } } }] })
    await app.sync()
    expect((await lateKill.finalized()).rejectionCode).toContain('proc:already_terminated')

    // 6. Promote branch output to parent VFS guarded by `basedOnReads`; then prove late conflicting write fails `vfs:stale_read`!
    const [promoteOp] = await branch.publish()
    await branch.close()
    await app.sync()
    expect((await promoteOp!.finalized()).outcome).toBe('accepted')
    expect(app.session.factStatus('os', promoteOp!.id)).toBe('final')

    // Mutate `/work/input.txt` -> now an op based on `inputStat.pageRoot` MUST reject with `vfs:stale_read`!
    await app.submit({ updates: [{ topic: 'vfs', input: { command: 'writeFile', arguments: { path: '/work/input.txt', text: 'CONCURRENT_CHANGE' } } }] })
    await app.sync()
    const stalePromote = await app.submit({
      updates: [{
        topic: 'vfs',
        input: {
          command: 'writeFile',
          arguments: {
            path: '/work/output2.bin',
            text: 'stale',
            basedOnReads: { '/work/input.txt': inputStat.pageRoot },
          },
        },
      }],
    })
    await app.sync()
    const staleRes = await stalePromote.finalized()
    expect(staleRes.outcome).toBe('rejected')
    expect(staleRes.rejectionCode).toContain('vfs:stale_read')

    // 7. Unified `SignedFact` claim assertion for `chronolog-drv/v2` + stale claim != fraud!
    const drvOld: DerivationRecordV2 = {
      format: 'chronolog-drv/v2',
      profile: 'wasi-proc-v2',
      fn: wasmRef,
      inputs: [{ name: '/work/input.txt', ref: inputStat.pageRoot }],
      params: { intentId },
      limits: { maxMemoryBytes: 128 * 1024 * 1024, maxFuel: 10_000_000 },
    }
    const drvCurrent: DerivationRecordV2 = {
      ...drvOld,
      inputs: [{ name: '/work/input.txt', ref: app.session.computeStateRoot() }],
    }
    const oldDrvHash = computeDerivationHash(drvOld)
    const staleClaimFact = signClaimFact({
      target: { kind: 'log', logId: app.logId },
      label: 'public',
      authorPublicKey: peer.publicKey,
      signingSeed: peer.signingSeed,
      authorTime: 1_700_000_006_000,
      claim: { kind: 'execution', derivationHash: oldDrvHash, outputRoot, height: 1, runtime: 'wasi-proc-v2', intentId },
    })
    const staleEval = evaluateClaimFacts(drvCurrent, [staleClaimFact], { mode: 'replay' }, () => outputRoot)
    expect(staleEval.basis).toBe('replay')
    expect(staleEval.staleClaims).toHaveLength(1)
    expect(staleEval.sanctions).toHaveLength(0) // Stale claim on older base is NEVER fraud!

    snap.release()
    await app.close()
    sandbox.dispose()
  })

  it('multiplexes $schedules and $hooks onto Cloudflare Durable Object single alarm slot across hibernation', async () => {
    const kv = new Map<string, unknown>()
    let armedAt: number | null = null
    const storage = {
      get: <T>(k: string) => Promise.resolve(kv.get(k) as T | undefined),
      put: <T>(k: string, v: T) => { kv.set(k, structuredClone(v)); return Promise.resolve() },
      setAlarm: (t: number | Date) => { armedAt = typeof t === 'number' ? t : t.getTime(); return Promise.resolve() },
      deleteAlarm: () => { armedAt = null; return Promise.resolve() },
    }
    const sched1 = createCloudflareDoAlarmScheduler({ storage })
    await sched1.schedule({ id: 'hook:b', kind: 'hook', logId: 'log1', topic: '$hooks', wakeAtMs: 5_000, payload: { url: 'https://a' } })
    await sched1.schedule({ id: 'sched:a', kind: 'schedule', logId: 'log1', topic: '$schedules', wakeAtMs: 2_000 })
    await sched1.schedule({ id: 'hook:c', kind: 'hook', logId: 'log2', topic: '$hooks', wakeAtMs: 8_000 })
    expect(armedAt).toBe(2_000)

    // Simulate Durable Object hibernation & fresh instance restore from `storage`
    const sched2 = createCloudflareDoAlarmScheduler({ storage })
    const fired: string[] = []
    const count1 = await sched2.onAlarm(e => { fired.push(`${e.kind}:${e.id}`) }, 5_500)
    expect(count1).toBe(2)
    expect(fired).toEqual(['schedule:sched:a', 'hook:hook:b'])
    expect(armedAt).toBe(8_000)

    // Cancel remaining alarm -> clears DO alarm slot cleanly
    expect(await sched2.cancel('hook:c')).toBe(true)
    expect(armedAt).toBeNull()
    expect(await sched2.list()).toHaveLength(0)
  })
})
