import { describe, expect, it } from 'vitest'
import { base64ToBytes, bytesToBase64, bytesToHex, decodeUtf8, sha256Sync, utf8 } from '@chronolog/canonical'
import { evaluateClaimFacts, signClaimFact } from '@chronolog/derivations'
import { computeDerivationHash, type DerivationRecord } from '@chronolog/kernel'
import {
  evaluateDerivation, putWasiProcV3Derivation, putWasiProcV3Descriptor, QuickJsSandbox, seedStandardModules, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, wasiProcV3Stdout,
} from '@chronolog/materializer'
import { leb, section, sleb, str } from '../../materializer/src/wasi-process-test-fixture.js'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex?: string } }) => notaryPolicy(service.info().anchorKeyHex!, { slackMs: SLACK_MS, intervalMs: 0 })

/**
 * A small WASI program:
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

describe('a program run over a drive, end to end', () => {
  it('reads the drive at a snapshot, previews what the program wrote on a branch, publishes it only while what was read still stands, and never takes a claim about older input for a false one', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const peer = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner, creatorAccountId: 'alice',
      domains: [{ domain: 'os', isDefaultDomain: true, topics: ['vfs'] }],
    })

    // Seed `chronolog/vfs` and what it imports into CAS
    const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sandbox = new QuickJsSandbox()
    const std = await seedStandardModules(setupCas, ['chronolog/vfs'])
    const sharedImports = {
      ...std,
    }

    const setup = new LogSession({
      logId: genesis.logId,
      identity: owner,
      host,
      domains: genesis.domains,
      modules: { cas: setupCas, sandbox },
    })
    await setup.bootFromHost()
    expect((await setup.bindTopic({ domain: 'os', topic: 'vfs', module: std['chronolog/vfs']!, imports: sharedImports })).ok).toBe(true)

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

    // 3. Run a program over the captured bytes, outside the log
    // The program as content the log holds: a write naming it declares it, and the session publishes it
    const wasmRef = `cas:sha256-${await app.cas.put(buildWorkerWasm(), [], 'public')}`
    const intentId = bytesToHex(sha256Sync(utf8(`vertical-slice:${snap.revision.stateRoot}`)))
    const fn = await putWasiProcV3Descriptor(app.cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: wasmRef, maxMemoryBytes: 1 << 20, maxFuel: 1_000_000,
    })
    const { ref: run } = await putWasiProcV3Derivation(app.cas, { fn, inputs: { stdinBase64: inputRead.base64, intentId, timeMs: 1_700_000_000_000 } })
    const { outputRef } = await evaluateDerivation({ cas: app.cas, drvRefOrHash: run })
    const output = JSON.parse(decodeUtf8((await app.cas.get(outputRef.slice('cas:sha256-'.length)))!.bytes)) as JsonValue
    expect(output).toMatchObject({ exitCode: 0 })
    const stdout = await wasiProcV3Stdout(app.cas, output, 'public')
    expect(stdout).toHaveLength(24)
    expect(stdout.subarray(0, 16)).toEqual(inputBytes)
    const outputRoot = bytesToHex(sha256Sync(stdout))

    // 4. Preview on an isolated local branch over the real fold engine (nothing touches the parent log)
    const branch = await app.branch({ domain: 'os' })
    const branchRes = await branch.submit({
      updates: [{
        topic: 'vfs',
        input: {
          command: 'writeFile',
          arguments: {
            path: '/work/output.bin',
            base64: bytesToBase64(stdout),
            basedOnReads: { '/work/input.txt': inputStat.pageRoot },
          },
        },
      }],
    })
    expect(branchRes.accepted).toBe(true)
    expect(await branch.query('vfs', { query: 'stat', arguments: { path: '/work/output.bin' } })).not.toBeNull()
    expect(await app.query('vfs', { query: 'stat', arguments: { path: '/work/output.bin' } })).toBeNull()

    // 5. Promote branch output to parent VFS guarded by `basedOnReads`; then prove late conflicting write fails `vfs:stale_read`!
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

    // 6. Unified `SignedFact` claim assertion for `chronolog-drv/v2` + stale claim != fraud!
    const drvOld: DerivationRecord = {
      format: 'chronolog-drv/v2',
      profile: 'wasi-proc-v3',
      fn: wasmRef,
      inputs: [{ name: '/work/input.txt', ref: inputStat.pageRoot }],
      params: { intentId },
      limits: { maxMemoryBytes: 128 * 1024 * 1024, maxFuel: 10_000_000 },
    }
    const drvCurrent: DerivationRecord = {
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
      claim: { kind: 'execution', derivationHash: oldDrvHash, outputRoot, runtime: 'wasi-proc-v3', intentId },
    })
    const staleEval = evaluateClaimFacts(drvCurrent, [staleClaimFact], { mode: 'replay' }, () => outputRoot)
    expect(staleEval.basis).toBe('replay')
    expect(staleEval.staleClaims).toHaveLength(1)
    expect(staleEval.sanctions).toHaveLength(0) // Stale claim on older base is NEVER fraud!

    snap.release()
    await app.close()
    sandbox.dispose()
  }, 120_000)
})
