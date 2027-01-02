/**
 * End-to-end & adversarial tests for pushing updates, proof-carrying advisories, peer-to-peer
 * signal push delivery, and the agentic upgrade planner + safe apply loop (werg/chronolog#30).
 */
import { rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { PAGE } from '@chronolog/authority'
import { utf8 } from '@chronolog/canonical'
import { casRef, MemoryBytesStore } from '@chronolog/records'
import {
  admitPrincipal,
  createLog,
  createLogIdentity,
  LogApplicationSession,
  LogService,
  notaryPolicy,
  type LogPrincipalIdentity,
} from '@chronolog/peer-session'
import { ownedTempDir } from '../../../tools/lib/owned-temp.ts'
import {
  applyAgenticUpgrade,
  buildAgenticUpgradePlan,
  createReleaseChannelLog,
  createUpdatePushBundle,
  decodeUpdatePushBundle,
  dryRunAgenticUpgrade,
  encodeUpdatePushBundle,
  pushUpdateOverSignals,
  readUpgradeAuditTrail,
  RELEASE_STREAMS,
  ReleaseChannelClient,
  runCli,
  UpdateInbox,
  verifyAndIngestUpdatePush,
  verifyUpdatePushBundle,
  watchUpdates,
  type ReleaseAdvisory,
  type ReleaseChannelEntry,
  type UpdateNotification,
  type UpdatePushRejectionCode,
} from './index.js'

const openSessions: LogApplicationSession[] = []
afterEach(async () => {
  for (const app of openSessions.splice(0)) await app.close()
})

const until = (what: () => unknown, is: unknown, timeout = 20_000) =>
  expect.poll(what, { timeout, interval: 80 }).toEqual(is)

const notesReducer = (form: number, suffix: string, extraPad = '') => `export default {
  reduce(state, tx) {
    const cur = state && state.form ? state : { form: ${form}, items: [] }
    if (cur.form !== ${form}) return { ok: false, code: 'wrong_form' }
    if (tx.intent === 'add') return { ok: true, state: { ...cur, items: [...cur.items, String(tx.payload.text) + '${suffix}'] } }
    return { ok: false, code: 'unknown' }
  },
  query(state) { return state || { form: ${form}, items: [] } },
} // ${extraPad}`

const schemaConverter = (toForm: number, body = '') => `import { get, put } from 'chronolog:cas'
const text = hex => { let out = ''; for (let i = 0; i < hex.length; i += 2) out += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16)); return out }
export default { derive({ inputs }) {
  const before = JSON.parse(text(JSON.parse(get(inputs.state)).bytesHex)) || { form: 1, items: [] }
  ${body}
  return { output: put(JSON.stringify({ passed: true, state: { form: ${toForm}, items: (before.items || []).map(x => x + '>v${toForm}') } }), []) }
} }`

async function openTracked(
  host: LogService,
  genesis: Parameters<typeof LogApplicationSession.open>[0]['genesis'],
  identity: LogPrincipalIdentity,
  store: MemoryBytesStore = new MemoryBytesStore(),
): Promise<LogApplicationSession> {
  const app = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0 })
  openSessions.push(app)
  await app.sync()
  return app
}

async function storePublicCode(app: LogApplicationSession, source: string): Promise<string> {
  const hash = await app.cas.put(utf8(source), [], 'public')
  await app.session.publishContent([hash])
  return casRef(hash)
}

async function waitQuorumSign(sessions: readonly LogApplicationSession[], client: ReleaseChannelClient): Promise<void> {
  await until(async () => {
    for (const s of sessions) await s.sync()
    for (const s of sessions) await s.publishCheckpoint('/')
    for (const s of sessions) await s.sync()
    return client.sign()
  }, true)
}

async function setupQuorumChannel() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const m1 = createLogIdentity()
  const m2 = createLogIdentity()
  const finality = { signers: { keys: [m1.id, m2.id] }, quorum: 2, quietMs: 120, intervalMs: 0 } as const
  const genesis = await createReleaseChannelLog(host, {
    creator: m1,
    finality,
    signers: { devices: [m1.id, m2.id], need: 2 },
  })
  await admitPrincipal(host, genesis.logId, { admitter: m1, principalHex: m2.id, role: 'admin' })
  const s1 = await openTracked(host, genesis, m1)
  const s2 = await openTracked(host, genesis, m2)
  const c1 = await ReleaseChannelClient.bind(s1)
  await s2.sync()
  await waitQuorumSign([s1, s2], c1)
  return { host, m1, m2, genesis, s1, s2, c1 }
}

describe('Pushing updates, proof-carrying advisories, and agentic upgrades (issue #30)', () => {
  it('exports quorum-verified UpdatePushBundles for releases, yanks, and structured advisories, and rejects forged/replayed/tampered pushes', async () => {
    const ch = await setupQuorumChannel()
    const stream = RELEASE_STREAMS.dev
    const key = 'pkg/notes'
    const commitSha = 'a'.repeat(40)

    // 1. Stage v1.0.0 (good) and v1.1.0 (broken)
    const v1Ref = await storePublicCode(ch.s1, notesReducer(1, ''))
    const v11Ref = await storePublicCode(ch.s1, notesReducer(1, ' [BROKEN]'))
    await ch.c1.stage(stream, [{ key, version: '1.0.0', commitSha, pkgRef: v1Ref, stateSchemaVersion: '1', compatibleSchemaVersions: ['1'] }])
    await waitQuorumSign([ch.s1, ch.s2], ch.c1)
    const bundleV1 = await ch.c1.exportPushBundle({ stream, key, includeCas: true })
    expect(bundleV1).not.toBeNull()
    expect(bundleV1!.kind).toBe('release')

    await ch.c1.stage(stream, [{ key, version: '1.1.0', commitSha, pkgRef: v11Ref, stateSchemaVersion: '1', compatibleSchemaVersions: ['1'] }])
    await waitQuorumSign([ch.s1, ch.s2], ch.c1)

    // 2. Reject yank to nonexistent rollback target cleanly
    await expect(ch.c1.yank({ stream, key, rollbackToVersion: '0.0.0-missing', reason: 'bad' })).rejects.toThrow('release:rollback_target_not_found')

    // 3. Discover flaw in v1.1.0 -> publish critical roll-forward yank back to v1.0.0 + structured security advisory
    await ch.c1.yank({ stream, key, rollbackToVersion: '1.0.0', reason: 'v1.1.0 corrupts note suffixes' })
    const expiresAtMs = Date.now() + 60 * 60 * 1000
    await ch.c1.publishAdvisory({
      id: 'sec-2026-notes-yank',
      stream,
      kind: 'yank',
      severity: 'critical',
      title: 'Critical yank: pkg/notes 1.1.0',
      summary: 'v1.1.0 corrupts note suffixes; roll back to 1.0.0 immediately.',
      targetKey: key,
      affected: { key, versions: ['1.1.0'], hashes: [v11Ref] },
      targetVersion: '1.0.0',
      targetRef: v1Ref,
      rollbackTo: '1.0.0',
      requiresMigration: false,
      actionHint: 'applyAgenticUpgrade(session, item, { policy: { allowAutoApply: true } })',
      expiresAtMs,
    })
    await waitQuorumSign([ch.s1, ch.s2], ch.c1)

    // 4. Export compact self-verifying UpdatePushBundles (including inline CAS for offline delivery!)
    const rollbackBundle = await ch.c1.exportPushBundle({ stream, key, includeCas: true })
    const advisoryBundle = await ch.c1.exportPushBundle({ stream, key: 'advisory/sec-2026-notes-yank' })
    expect(rollbackBundle).not.toBeNull()
    expect(advisoryBundle).not.toBeNull()
    expect(rollbackBundle!.kind).toBe('rollback')
    expect(advisoryBundle!.kind).toBe('yank')
    expect(rollbackBundle!.casNodes?.length).toBeGreaterThan(0)

    // Canonical CBOR encode/decode round-trip + zero-trust verification against ONLY `channelLogId`
    const encodedRollback = await encodeUpdatePushBundle(rollbackBundle!)
    const decodedRollback = await decodeUpdatePushBundle(encodedRollback)
    const verifiedRollback = await verifyUpdatePushBundle(encodedRollback, {
      channelLogId: ch.genesis.logId,
      allowedStreams: [stream],
    })
    expect(verifiedRollback.ok).toBe(true)
    if (!verifiedRollback.ok) throw new Error('expected ok')
    expect(verifiedRollback.verified.seq).toBe(3)
    expect(verifiedRollback.verified.severity).toBe('critical')
    expect(verifiedRollback.verified.proofWeight).toBe(2)
    expect((verifiedRollback.verified.payload as ReleaseChannelEntry).version).toBe('1.0.0')
    expect((verifiedRollback.verified.payload as ReleaseChannelEntry).yankedVersion).toBe('1.1.0')
    expect((verifiedRollback.verified.payload as ReleaseChannelEntry).reason).toBe('v1.1.0 corrupts note suffixes')

    const encodedAdv = await encodeUpdatePushBundle(advisoryBundle!)
    const verifiedAdv = await verifyUpdatePushBundle(encodedAdv, {
      channelLogId: ch.genesis.logId,
      allowedStreams: [stream],
    })
    expect(verifiedAdv.ok).toBe(true)
    if (!verifiedAdv.ok) throw new Error('expected ok')
    expect(verifiedAdv.verified.isAdvisory).toBe(true)
    expect((verifiedAdv.verified.payload as ReleaseAdvisory).rollbackTo).toBe('1.0.0')
    expect((verifiedAdv.verified.payload as ReleaseAdvisory).affected?.versions).toEqual(['1.1.0'])

    // 5. CLI `chronolog release verify-push` smoke check
    const tmpDir = ownedTempDir('chronolog-verify-push-')
    try {
      const bundleFile = join(tmpDir, 'rollback.cbor')
      await writeFile(bundleFile, encodedRollback)
      let cliOut = ''
      const okExit = await runCli(
        ['release', 'verify-push', '--bundle', bundleFile, '--channel-log-id', ch.genesis.logId, '--stream', stream],
        { cwd: tmpDir, stdout: s => { cliOut += s }, stderr: () => {} },
      )
      expect(okExit).toBe(0)
      expect(JSON.parse(cliOut)).toMatchObject({ ok: true, key, seq: 3, kind: 'rollback', severity: 'critical' })

      const badExit = await runCli(
        ['release', 'verify-push', '--bundle', bundleFile, '--channel-log-id', 'f'.repeat(64)],
        { cwd: tmpDir, stdout: () => {}, stderr: () => {} },
      )
      expect(badExit).toBe(1)

      // 5b. CLI `chronolog release plan-push` verifies multiple bundles and emits agentic plan JSON
      const advFile = join(tmpDir, 'adv.cbor')
      const instFile = join(tmpDir, 'installed.json')
      await writeFile(advFile, encodedAdv)
      await writeFile(instFile, JSON.stringify({
        versions: { [key]: '1.1.0' },
        seqs: { [key]: 2 },
        schemaVersions: { [key]: '1' },
      }))
      let planOut = ''
      const planExit = await runCli(
        ['release', 'plan-push', '--bundle', bundleFile, '--bundle', advFile, '--channel-log-id', ch.genesis.logId, '--stream', stream, '--installed', instFile, '--allow-auto-apply'],
        { cwd: tmpDir, stdout: s => { planOut += s }, stderr: () => {} },
      )
      expect(planExit).toBe(0)
      const planJson = JSON.parse(planOut) as { ok: boolean; plan: { summary: { autoApplySafe: number; haltedYanked: number; hasActionable: boolean }; notifications: Array<{ classification: string; isYankRollback: boolean; autoApplyPermitted: boolean }> } }
      expect(planJson.ok).toBe(true)
      expect(planJson.plan.summary.autoApplySafe).toBe(1)
      expect(planJson.plan.summary.hasActionable).toBe(true)
      expect(planJson.plan.notifications[0]).toMatchObject({
        classification: 'auto-apply-safe',
        isYankRollback: true,
        autoApplyPermitted: true,
      })

      // Advisory-only bundle with no safe rollback target exits 2 (halted-yanked)
      let haltOut = ''
      const haltExit = await runCli(
        ['release', 'plan-push', '--bundle', advFile, '--channel-log-id', ch.genesis.logId, '--stream', stream, '--installed', instFile],
        { cwd: tmpDir, stdout: s => { haltOut += s }, stderr: () => {} },
      )
      expect(haltExit).toBe(2)
      const haltJson = JSON.parse(haltOut) as { ok: boolean; plan: { summary: { haltedYanked: number } } }
      expect(haltJson.ok).toBe(true)
      expect(haltJson.plan.summary.haltedYanked).toBe(1)

      const planBadExit = await runCli(
        ['release', 'plan-push', '--bundle', bundleFile, '--channel-log-id', 'f'.repeat(64)],
        { cwd: tmpDir, stdout: () => {}, stderr: () => {} },
      )
      expect(planBadExit).toBe(1)
    } finally {
      await rm(tmpDir, { force: true, recursive: true })
    }

    // 6. Adversarial rejection checks (deterministic reason codes!)
    // Wrong channel genesis
    expect(await verifyUpdatePushBundle(encodedRollback, { channelLogId: 'b'.repeat(64) }))
      .toMatchObject({ ok: false, code: 'PUSH_CHANNEL_MISMATCH' })

    // Rogue channel log signed by attacker's own 2-of-2 quorum
    const rogue = await setupQuorumChannel()
    const rogueRef = await storePublicCode(rogue.s1, notesReducer(1, ' [EVIL]'))
    await rogue.c1.stage(stream, [{ key, version: '9.9.9', commitSha, pkgRef: rogueRef }])
    await waitQuorumSign([rogue.s1, rogue.s2], rogue.c1)
    const rogueBundle = await rogue.c1.exportPushBundle({ stream, key })
    expect(await verifyUpdatePushBundle(rogueBundle!, { channelLogId: ch.genesis.logId }))
      .toMatchObject({ ok: false, code: 'PUSH_CHANNEL_MISMATCH' })

    // Disallowed stream
    expect(await verifyUpdatePushBundle(encodedRollback, { channelLogId: ch.genesis.logId, allowedStreams: [RELEASE_STREAMS.production] }))
      .toMatchObject({ ok: false, code: 'PUSH_STREAM_MISMATCH' })

    // Tampered payload field (entryHash catches ANY mutation!)
    const tamperedRelease = {
      ...decodedRollback,
      payload: { ...(decodedRollback.payload as ReleaseChannelEntry), version: '9.9.9-evil' },
    }
    expect(await verifyUpdatePushBundle(tamperedRelease, { channelLogId: ch.genesis.logId }))
      .toMatchObject({ ok: false, code: 'PUSH_PAYLOAD_MISMATCH' })

    // Tampered advisory field (advisoryHash catches ANY mutation!)
    const tamperedAdv = {
      ...advisoryBundle!,
      payload: { ...(advisoryBundle!.payload as ReleaseAdvisory), rollbackTo: '9.9.9-evil' },
    }
    expect(await verifyUpdatePushBundle(tamperedAdv, { channelLogId: ch.genesis.logId }))
      .toMatchObject({ ok: false, code: 'PUSH_PAYLOAD_MISMATCH' })

    // A courier that leaves the hash out of the proof, and brings a payload with code of its own
    const evil = { ...(decodedRollback.payload as ReleaseChannelEntry), pkgRef: `cas:sha256-${'e'.repeat(64)}` }
    delete (evil as { code?: string }).code
    const unhashed = await ch.s1.show('/', ['seq', 'revoked', 'security', 'publishedAtMs', 'version', 'reason'].map(field => ({ path: ['topic', 'releases', 'streams', stream, key, field], taker: null })))
    expect(await verifyUpdatePushBundle({ ...decodedRollback, payload: evil, shown: unhashed! }, { channelLogId: ch.genesis.logId }))
      .toMatchObject({ ok: false, code: 'PUSH_PATH_INVALID' })

    // The same payload under another name
    expect(await verifyUpdatePushBundle({ ...decodedRollback, kind: 'release' }, { channelLogId: ch.genesis.logId }))
      .toMatchObject({ ok: false, code: 'PUSH_PAYLOAD_MISMATCH' })

    // Two at once: the older one is judged by what the newer one left, also while the inbox still loads
    const crowded = new UpdateInbox({ channels: [{ channelLogId: ch.genesis.logId }] })
    expect((await Promise.all([crowded.verifyAndIngest(encodedRollback), crowded.verifyAndIngest(bundleV1!)])).map(r => r.ok || r.code)).toEqual([true, 'PUSH_STALE_SEQ'])
    expect(crowded.highWaterSeq(ch.genesis.logId, stream, key)).toBe(3)

    // Tampered shown root
    const tamperedRoot = {
      ...decodedRollback,
      shown: {
        ...decodedRollback.shown,
        rows: [{ ...decodedRollback.shown.rows[0]!, root: decodedRollback.shown.rows[0]!.root.map(b => b ^ 1) }],
      },
    }
    expect(await verifyUpdatePushBundle(tamperedRoot, { channelLogId: ch.genesis.logId }))
      .toMatchObject({ ok: false, code: 'PUSH_PROOF_INVALID' })

    // Missing signer keys
    const strippedKeys = { ...decodedRollback, shown: { ...decodedRollback.shown, keys: [] } }
    expect(await verifyUpdatePushBundle(strippedKeys, { channelLogId: ch.genesis.logId }))
      .toMatchObject({ ok: false, code: 'PUSH_PROOF_INVALID' })

    // Insufficient minWeight / extra quorum rule
    expect(await verifyUpdatePushBundle(encodedRollback, { channelLogId: ch.genesis.logId, minWeight: 3 }))
      .toMatchObject({ ok: false, code: 'PUSH_QUORUM_INSUFFICIENT' })

    // Tampered inline CAS artifact bytes
    const tamperedCas = {
      ...decodedRollback,
      casNodes: decodedRollback.casNodes!.map(n => ({ ...n, bytes: utf8('tampered-bytecode') })),
    }
    expect(await verifyUpdatePushBundle(tamperedCas, { channelLogId: ch.genesis.logId }))
      .toMatchObject({ ok: false, code: 'PUSH_CAS_HASH_MISMATCH' })

    // Stale / downgrade replay (`seq <= lastSeenSeq`)
    expect(await verifyUpdatePushBundle(bundleV1!, { channelLogId: ch.genesis.logId, lastSeenSeq: 3 }))
      .toMatchObject({ ok: false, code: 'PUSH_STALE_SEQ' })
    expect(await verifyUpdatePushBundle(encodedRollback, { channelLogId: ch.genesis.logId, lastSeenSeq: 3 }))
      .toMatchObject({ ok: false, code: 'PUSH_STALE_SEQ' })

    // Expired advisory
    expect(await verifyUpdatePushBundle(encodedAdv, { channelLogId: ch.genesis.logId, nowMs: expiresAtMs + 1000 }))
      .toMatchObject({ ok: false, code: 'PUSH_EXPIRED' })

    // Corrupted CBOR bytes
    expect(await verifyUpdatePushBundle(encodedRollback.slice(2), { channelLogId: ch.genesis.logId }))
      .toMatchObject({ ok: false, code: 'PUSH_FORMAT_INVALID' })
  }, 60_000)

  it('delivers proof-carrying updates peer-to-peer over live signals (including chunked large bundles) without release-server contact, persists inbox, and rejects forged peer pushes', async () => {
    // Release Channel lives on its own isolated LogService (replica B has ZERO contact with it!)
    const ch = await setupQuorumChannel()
    const stream = RELEASE_STREAMS.dev
    const key = 'pkg/notes'
    const commitSha = 'b'.repeat(40)

    // Large reducer source (>35 KiB) to exercise multi-chunk signal push & reassembly too!
    const largeGoodRef = await storePublicCode(ch.s1, notesReducer(1, ' [SAFE]', 'P'.repeat(38_000)))
    const brokenRef = await storePublicCode(ch.s1, notesReducer(1, ' [BROKEN]'))
    await ch.c1.stage(stream, [{ key, version: '1.0.0', commitSha, pkgRef: largeGoodRef, stateSchemaVersion: '1', compatibleSchemaVersions: ['1'] }])
    await waitQuorumSign([ch.s1, ch.s2], ch.c1)
    await ch.c1.stage(stream, [{ key, version: '1.1.0', commitSha, pkgRef: brokenRef, stateSchemaVersion: '1', compatibleSchemaVersions: ['1'] }])
    await waitQuorumSign([ch.s1, ch.s2], ch.c1)
    await ch.c1.yank({ stream, key, rollbackToVersion: '1.0.0', reason: 'Emergency rollback over P2P signals' })
    await ch.c1.publishAdvisory({
      id: 'yank-p2p-1',
      stream,
      kind: 'yank',
      severity: 'critical',
      title: 'Emergency P2P Yank',
      summary: 'Stop using 1.1.0 immediately',
      targetKey: key,
      affected: { key, versions: ['1.1.0'] },
      rollbackTo: '1.0.0',
    })
    await waitQuorumSign([ch.s1, ch.s2], ch.c1)

    const largeRollbackBundle = await ch.c1.exportPushBundle({ stream, key, includeCas: true })
    const advBundle = await ch.c1.exportPushBundle({ stream, key: 'advisory/yank-p2p-1' })
    expect(largeRollbackBundle).not.toBeNull()
    expect(advBundle).not.toBeNull()

    // Separate application log on a completely different LogService (zero connection to `ch.host`!)
    const appHost = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const peerAId = createLogIdentity()
    const attackerId = createLogIdentity()
    const appGenesis = await createLog(appHost, {
      creator: owner,
      finality: notaryPolicy(appHost.info().voterId, { quietMs: 100, intervalMs: 0 }),
    })
    const replicaB = await openTracked(appHost, appGenesis, owner)
    for (const peer of [peerAId, attackerId]) {
      await replicaB.session.submitAuthority([
        { relation: 'admit', principalHex: peer.id },
        { relation: 'grant', subject: `pid:${peer.id}`, role: 'writer', target: PAGE },
      ])
    }
    await replicaB.sync()
    const peerA = await openTracked(appHost, appGenesis, peerAId)
    const attacker = await openTracked(appHost, appGenesis, attackerId)

    // Replica B starts `watchUpdates` listening ONLY on its own application log signals (no releaseSessions!)
    const persistentStore = new MemoryBytesStore()
    const received: UpdateNotification[] = []
    const rejected: { readonly code: UpdatePushRejectionCode; readonly via: string }[] = []
    const watcher = watchUpdates({
      channels: [{ channelLogId: ch.genesis.logId, streams: [stream] }],
      store: persistentStore,
      signalSessions: [replicaB],
      getInstalledState: () => ({ versions: { [key]: '1.1.0' }, seqs: { [key]: 2 } }),
      onNotification: n => { received.push(n) },
      onRejected: r => { rejected.push({ code: r.code, via: r.via }) },
    })

    // Give signal subscription a tick to attach
    await new Promise(r => setTimeout(r, 80))

    try {
      // Malicious peer pushes a forged bundle from a rogue channel over signals -> rejected!
      const rogue = await setupQuorumChannel()
      const rogueRef = await storePublicCode(rogue.s1, notesReducer(1, ' [FORGED]'))
      await rogue.c1.stage(stream, [{ key, version: '9.9.9', commitSha, pkgRef: rogueRef }])
      await waitQuorumSign([rogue.s1, rogue.s2], rogue.c1)
      const forgedBundle = await rogue.c1.exportPushBundle({ stream, key })
      await pushUpdateOverSignals(attacker, forgedBundle!)
      await until(() => rejected.length, 1)
      expect(rejected[0]).toEqual({ code: 'PUSH_CHANNEL_MISMATCH', via: 'peer-signal' })
      expect(received).toHaveLength(0)

      // Honest Peer A pushes the multi-chunk (>38 KiB!) verified rollback bundle + critical advisory over live signals
      const sentRollback = await pushUpdateOverSignals(peerA, largeRollbackBundle!)
      expect(sentRollback.chunks).toBeGreaterThan(1)
      await pushUpdateOverSignals(peerA, advBundle!)

      await until(() => received.length, 2)
      expect(received.map(n => [n.key, n.kind, n.severity, n.affectedInstalled, n.receivedVia])).toEqual([
        [key, 'rollback', 'critical', true, 'peer-signal'],
        ['advisory/yank-p2p-1', 'yank', 'critical', true, 'peer-signal'],
      ])

      // Verify persistence + monotonic anti-replay across cold restart of `UpdateInbox`!
      const reloadedInbox = new UpdateInbox({
        channels: [{ channelLogId: ch.genesis.logId, streams: [stream] }],
        store: persistentStore,
      })
      await reloadedInbox.load()
      expect(reloadedInbox.highWaterSeq(ch.genesis.logId, stream, key)).toBe(3)
      expect(reloadedInbox.activeAdvisories({ channelLogId: ch.genesis.logId, stream }).map(a => a.id)).toEqual(['yank-p2p-1'])
      // Re-ingesting the same seq after restart is deterministically refused
      const replay = await verifyAndIngestUpdatePush(reloadedInbox, largeRollbackBundle!)
      expect(replay).toMatchObject({ ok: false, code: 'PUSH_STALE_SEQ' })
    } finally {
      await watcher.stop()
    }
  }, 60_000)

  it('classifies upgrades, runs isolated dry-run verification (passing & failing), executes migrations & emergency rollbacks, and rolls back automatically on post-upgrade failure', async () => {
    const ch = await setupQuorumChannel()
    const stream = RELEASE_STREAMS.dev
    const key = 'pkg/notes'
    const commitSha = 'c'.repeat(40)

    const v1Ref = await storePublicCode(ch.s1, notesReducer(1, ''))
    const v11BrokenRef = await storePublicCode(ch.s1, notesReducer(1, ' [BAD]'))
    const v2GoodRef = await storePublicCode(ch.s1, notesReducer(2, ' [V2]'))
    const goodConvRef = await storePublicCode(ch.s1, schemaConverter(2))
    const badConvRef = await storePublicCode(ch.s1, schemaConverter(2, "throw new Error('migration exploded')"))

    // Target application log running v1.0.0 on topic `notes` (following the release channel)
    const appHost = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const appGenesis = await createLog(appHost, {
      creator: owner,
      finality: notaryPolicy(appHost.info().voterId, { quietMs: 100, intervalMs: 0 }),
    })
    const app = await openTracked(appHost, appGenesis, owner)

    // Stage v1.0.0 on channel and bind `notes` on app
    await ch.c1.stage(stream, [{ key, version: '1.0.0', commitSha, pkgRef: v1Ref, stateSchemaVersion: '1', compatibleSchemaVersions: ['1'] }])
    await waitQuorumSign([ch.s1, ch.s2], ch.c1)
    const appV1Ref = await storePublicCode(app, notesReducer(1, ''))
    expect(appV1Ref).toBe(v1Ref)
    await app.setSource('desk', { logId: ch.genesis.logId, domain: '/', topics: ['releases'] })
    await app.bindTopic({
      topic: 'notes',
      module: appV1Ref,
      initialState: { form: 1, items: [] },
      follows: { source: 'desk', path: ['topic', 'releases', 'streams', stream, key], seq: 1, stateSchemaVersion: '1' },
    })
    await (await app.write('notes', 'add', { text: 'alpha' })).materialized()
    expect(app.topic('notes')).toEqual({ form: 1, items: ['alpha'] })

    const inbox = new UpdateInbox({ channels: [{ channelLogId: ch.genesis.logId, streams: [stream] }] })
    const auditStore = new MemoryBytesStore()

    // --- Scenario A: Dry-run FAIL (broken migration) -> refused cleanly, live log 100% untouched ---
    await ch.c1.stage(stream, [{
      key,
      version: '1.2.0',
      commitSha,
      pkgRef: v2GoodRef,
      stateSchemaVersion: '2',
      migration: 'auto-drv',
      migrationProgram: { pkgRef: badConvRef, profile: 'quickjs-inline', fromSchemaVersions: ['1'], toSchemaVersion: '2' },
    }])
    await waitQuorumSign([ch.s1, ch.s2], ch.c1)
    const badMigBundle = await createUpdatePushBundle(ch.s1, { stream, key, includeCas: true })
    expect((await inbox.verifyAndIngest(badMigBundle!)).ok).toBe(true)

    const planBadMig = buildAgenticUpgradePlan({
      inbox,
      channelLogId: ch.genesis.logId,
      stream,
      session: app,
      installedVersions: { [key]: '1.0.0' },
      policy: { allowAutoApply: true },
    })
    expect(planBadMig.items[0]).toMatchObject({ classification: 'auto-apply-safe', requiresMigration: true, autoApplyPermitted: true })
    const beforeHash = app.session.authority!.latest().registers.bindingOf('notes')!.programHash
    const resBadMig = await applyAgenticUpgrade(app, planBadMig, { policy: { allowAutoApply: true, requireDryRun: true }, auditStore })
    expect(resBadMig).toMatchObject({ upgraded: 0, refused: 1 })
    expect(resBadMig.records[0]).toMatchObject({ outcome: 'refused-dry-run', dryRun: { ok: false, stage: 'migration' } })
    // Live log was NOT touched!
    expect(app.session.authority!.latest().registers.bindingOf('notes')!.programHash).toBe(beforeHash)
    expect(app.topic('notes')).toEqual({ form: 1, items: ['alpha'] })

    // --- Scenario B: Dry-run PASS + Real Migration + Apply -> Upgraded cleanly ---
    await ch.c1.stage(stream, [{
      key,
      version: '1.3.0',
      commitSha,
      pkgRef: v2GoodRef,
      stateSchemaVersion: '2',
      migration: 'auto-drv',
      migrationProgram: { pkgRef: goodConvRef, profile: 'quickjs-inline', fromSchemaVersions: ['1'], toSchemaVersion: '2' },
    }])
    await waitQuorumSign([ch.s1, ch.s2], ch.c1)
    const goodMigBundle = await createUpdatePushBundle(ch.s1, { stream, key, includeCas: true })
    expect((await inbox.verifyAndIngest(goodMigBundle!)).ok).toBe(true)

    const planGoodMig = buildAgenticUpgradePlan({
      inbox,
      channelLogId: ch.genesis.logId,
      stream,
      session: app,
      installedVersions: { [key]: '1.0.0' },
      policy: { allowAutoApply: true },
    })
    expect(planGoodMig.notifications[0]).toMatchObject({
      classification: 'auto-apply-safe',
      autoApplyPermitted: true,
      verification: { verified: true, channelLogId: ch.genesis.logId, seq: 3 },
    })
    const dryCheck = await dryRunAgenticUpgrade(app, planGoodMig.items[0]!, {
      dryRunProbe: async sandbox => {
        await (await sandbox.write('notes', 'add', { text: 'probe' })).materialized()
        const state = await sandbox.query<{ form: number; items: string[] }>('notes', null)
        return { ok: state.form === 2 && state.items.includes('alpha>v2') && state.items.includes('probe [V2]'), result: state }
      },
    })
    expect(dryCheck).toMatchObject({ ok: true, migratedState: { form: 2, items: ['alpha>v2'] } })

    const resGoodMig = await applyAgenticUpgrade(app, planGoodMig, { policy: { allowAutoApply: true }, auditStore })
    expect(resGoodMig).toMatchObject({ upgraded: 1, refused: 0, rolledBack: 0 })
    expect(app.topic('notes')).toEqual({ form: 2, items: ['alpha>v2'] })
    await (await app.write('notes', 'add', { text: 'beta' })).materialized()
    expect(app.topic('notes')).toEqual({ form: 2, items: ['alpha>v2', 'beta [V2]'] })

    // --- Scenario C: Post-upgrade verification FAILURE -> Automatic Rollback ---
    const v21Ref = await storePublicCode(ch.s1, notesReducer(2, ' [V2.1]'))
    await ch.c1.stage(stream, [{ key, version: '1.4.0', commitSha, pkgRef: v21Ref, stateSchemaVersion: '2', compatibleSchemaVersions: ['2'] }])
    await waitQuorumSign([ch.s1, ch.s2], ch.c1)
    const v21Bundle = await createUpdatePushBundle(ch.s1, { stream, key, includeCas: true })
    expect((await inbox.verifyAndIngest(v21Bundle!)).ok).toBe(true)

    const preV21Hash = app.session.authority!.latest().registers.bindingOf('notes')!.programHash
    const planV21 = buildAgenticUpgradePlan({
      inbox,
      channelLogId: ch.genesis.logId,
      stream,
      session: app,
      installedVersions: { [key]: '1.3.0' },
      policy: { allowAutoApply: true },
    })
    const resRollback = await applyAgenticUpgrade(app, planV21, {
      policy: { allowAutoApply: true, autoRollback: true },
      verifyPostUpgrade: async () => ({ ok: false, reason: 'canary SLO check failed' }),
      auditStore,
    })
    expect(resRollback).toMatchObject({ upgraded: 0, rolledBack: 1 })
    expect(resRollback.records[0]).toMatchObject({
      outcome: 'rolled-back',
      reason: 'canary SLO check failed',
      rollback: { attempted: true, ok: true, restoredProgramHash: preV21Hash },
    })
    expect(app.session.authority!.latest().registers.bindingOf('notes')!.programHash).toBe(preV21Hash)

    // --- Scenario D: Yanked active build -> Emergency Rollback Plan + Classification Matrix ---
    const v22BrokenRef = await storePublicCode(ch.s1, notesReducer(2, ' [REGRESSED]'))
    await ch.c1.stage(stream, [{ key, version: '1.5.0', commitSha, pkgRef: v22BrokenRef, stateSchemaVersion: '2', compatibleSchemaVersions: ['2'] }])
    await waitQuorumSign([ch.s1, ch.s2], ch.c1)
    const v22Bundle = await createUpdatePushBundle(ch.s1, { stream, key, includeCas: true })
    await inbox.verifyAndIngest(v22Bundle!)
    // Apply 1.5.0 so replica is now running the broken build
    const applyBroken = await applyAgenticUpgrade(app, buildAgenticUpgradePlan({
      inbox, channelLogId: ch.genesis.logId, stream, session: app, installedVersions: { [key]: '1.3.0' }, policy: { allowAutoApply: true },
    }), { policy: { allowAutoApply: true }, auditStore })
    expect(applyBroken.upgraded).toBe(1)

    // Maintainers yank 1.5.0 -> roll forward to 1.3.0!
    await ch.c1.yank({ stream, key, rollbackToVersion: '1.3.0', reason: '1.5.0 regressed formatting' })
    await waitQuorumSign([ch.s1, ch.s2], ch.c1)
    const yankRollbackBundle = await createUpdatePushBundle(ch.s1, { stream, key, includeCas: true })
    expect((await inbox.verifyAndIngest(yankRollbackBundle!)).ok).toBe(true)

    const emergencyPlan = buildAgenticUpgradePlan({
      inbox,
      channelLogId: ch.genesis.logId,
      stream,
      session: app,
      installedVersions: { [key]: '1.5.0' },
      policy: { allowAutoApply: true, allowCriticalRollback: true },
    })
    expect(emergencyPlan.items[0]).toMatchObject({
      classification: 'auto-apply-safe',
      urgency: 'immediate',
      code: 'CRITICAL_YANK_ROLLBACK_READY',
      isYankRollback: true,
      rollbackToVersion: '1.3.0',
      autoApplyPermitted: true,
    })
    const resEmergency = await applyAgenticUpgrade(app, emergencyPlan, {
      policy: { allowAutoApply: true, allowCriticalRollback: true },
      auditStore,
    })
    expect(resEmergency.upgraded).toBe(1)
    await (await app.write('notes', 'add', { text: 'recovered' })).materialized()
    expect((app.topic('notes') as { items: string[] }).items.at(-1)).toBe('recovered [V2]')

    // Verify full persisted audit trail
    const trail = await readUpgradeAuditTrail(auditStore)
    expect(trail.map(r => r.outcome)).toEqual(['refused-dry-run', 'upgraded', 'rolled-back', 'upgraded', 'upgraded'])

    // --- Scenario E: Classification Matrix (needs-approval, blocked, halted-yanked) ---
    const matrixPlan = buildAgenticUpgradePlan({
      channelLogId: ch.genesis.logId,
      stream,
      installedVersions: {
        'std/major-app': '1.0.0',
        'std/sealed-app': '1.0.0',
        'std/custom-tpl': '1.0.0',
        'std/yanked-only': '1.1.0',
      },
      schemaVersions: { 'std/major-app': '1', 'std/sealed-app': '1', 'std/custom-tpl': '1', 'std/yanked-only': '1' },
      sealed: ['std/sealed-app'],
      detachedTargets: ['std/custom-tpl'],
      policy: { allowAutoApply: true, allowMajor: false },
      importedEntries: {
        'std/major-app': { version: '2.0.0', seq: 2, pkgRef: v2GoodRef, stateSchemaVersion: '1', compatibleSchemaVersions: ['1'], security: 'normal', publishedAtMs: 100, revoked: false },
        'std/sealed-app': { version: '1.1.0', seq: 2, pkgRef: v11BrokenRef, stateSchemaVersion: '1', compatibleSchemaVersions: ['1'], security: 'normal', publishedAtMs: 100, revoked: false },
        'std/custom-tpl': { version: '1.1.0', seq: 2, pkgRef: v11BrokenRef, stateSchemaVersion: '1', compatibleSchemaVersions: ['1'], security: 'normal', publishedAtMs: 100, revoked: false },
        'std/yanked-only': { version: '1.1.0', seq: 2, pkgRef: v11BrokenRef, stateSchemaVersion: '1', compatibleSchemaVersions: ['1'], security: 'critical', publishedAtMs: 100, revoked: true, reason: 'Critical CVE — no fix yet' },
      },
    })
    const byKey = Object.fromEntries(matrixPlan.items.map(i => [i.key, i]))
    expect(byKey['std/major-app']).toMatchObject({ classification: 'needs-approval', code: 'MAJOR_VERSION_APPROVAL_REQUIRED', autoApplyPermitted: false })
    expect(byKey['std/sealed-app']).toMatchObject({ classification: 'blocked', code: 'TRACK_BLOCKED_BY_SEAL', autoApplyPermitted: false })
    expect(byKey['std/custom-tpl']).toMatchObject({ classification: 'needs-approval', code: 'TRACK_DETACHED_LOCAL_OVERRIDE', autoApplyPermitted: false })
    expect(byKey['std/yanked-only']).toMatchObject({ classification: 'halted-yanked', urgency: 'immediate', code: 'ACTIVE_VERSION_YANKED', autoApplyPermitted: false })
    expect(matrixPlan.summary).toMatchObject({ total: 4, needsApproval: 2, blocked: 1, haltedYanked: 1 })

    // What came without a proof is never put in unattended
    const planUnproven = () => buildAgenticUpgradePlan({
      stream, session: app, policy: { allowAutoApply: true }, schemaVersions: { [key]: '2' }, topicMap: { [key]: 'notes' },
      importedEntries: { [key]: { version: '9.0.0', seq: 99, pkgRef: v2GoodRef, stateSchemaVersion: '2', security: 'critical', publishedAtMs: 100, revoked: false } },
    })
    const unproven = planUnproven()
    expect(unproven.items[0]).toMatchObject({ classification: 'auto-apply-safe', autoApplyPermitted: false, verification: { verified: false } })
    expect(await applyAgenticUpgrade(app, unproven, { policy: { allowAutoApply: true } })).toMatchObject({ upgraded: 0, skipped: 1, records: [{ outcome: 'skipped-policy' }] })

    // A seal counts wherever it stands on the way to the topic
    expect(await app.session.submitAuthority([{ relation: 'rule', at: '/', may: ['bind'], ways: [] }])).toMatchObject({ ok: true })
    expect(planUnproven().items[0]).toMatchObject({ classification: 'blocked', code: 'TRACK_BLOCKED_BY_SEAL' })
  }, 90_000)

  it('supports watchUpdates via live releaseSessions + pollFetch + gossip relay, and evaluates haltedYanked & supersedes in chronolog/upgrade-planner', async () => {
    const ch = await setupQuorumChannel()
    const stream = RELEASE_STREAMS.dev
    const key = 'pkg/notes'
    const commitSha = 'd'.repeat(40)
    const v1Ref = await storePublicCode(ch.s1, notesReducer(1, ''))

    await ch.c1.stage(stream, [{ key, version: '1.0.0', commitSha, pkgRef: v1Ref, stateSchemaVersion: '1', compatibleSchemaVersions: ['1'] }])
    await ch.c1.publishAdvisory({
      id: 'adv-old',
      stream,
      kind: 'security-advisory',
      severity: 'security',
      title: 'Initial advisory',
      summary: 'Old notice',
      targetKey: key,
      affected: { key, versions: ['1.0.0'] },
    })
    await waitQuorumSign([ch.s1, ch.s2], ch.c1)

    // 1. Watcher A watches live `releaseSessions` via `syncNow()`
    const watcherA = watchUpdates({
      channels: [{ channelLogId: ch.genesis.logId, streams: [stream] }],
      releaseSessions: [ch.s1],
      getInstalledState: () => ({ versions: { [key]: '1.0.0' } }),
    })
    try {
      const synced = await watcherA.syncNow()
      expect(synced.map(n => n.key).sort()).toEqual(['advisory/adv-old', key])

      // Supersede `adv-old` and yank `1.0.0` in place (no replacement)
      await ch.c1.publishAdvisory({
        id: 'adv-new',
        stream,
        kind: 'yank',
        severity: 'critical',
        title: 'Critical yank superseding adv-old',
        summary: '1.0.0 has critical flaw',
        targetKey: key,
        affected: { key, versions: ['1.0.0'] },
        supersedes: 'adv-old',
      })
      await ch.c1.yank({ stream, key, reason: 'Critical flaw in 1.0.0' })
      await waitQuorumSign([ch.s1, ch.s2], ch.c1)

      // 2. Watcher B uses `pollFetch` fallback + `gossip: true` to relay critical yank to Peer C over signals
      const appHost = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const owner = createLogIdentity()
      const peerCId = createLogIdentity()
      const appGenesis = await createLog(appHost, {
        creator: owner,
        finality: notaryPolicy(appHost.info().voterId, { quietMs: 100, intervalMs: 0 }),
      })
      const nodeB = await openTracked(appHost, appGenesis, owner)
      await nodeB.session.submitAuthority([
        { relation: 'admit', principalHex: peerCId.id },
        { relation: 'grant', subject: `pid:${peerCId.id}`, role: 'writer', target: PAGE },
      ])
      await nodeB.sync()
      const nodeC = await openTracked(appHost, appGenesis, peerCId)

      const peerCReceived: UpdateNotification[] = []
      const watcherC = watchUpdates({
        channels: [{ channelLogId: ch.genesis.logId, streams: [stream] }],
        signalSessions: [nodeC],
        getInstalledState: () => ({ versions: { [key]: '1.0.0' } }),
        onNotification: n => { peerCReceived.push(n) },
      })
      const pollBundles = await ch.c1.exportStreamPushBundles(stream)
      const watcherB = watchUpdates({
        channels: [{ channelLogId: ch.genesis.logId, streams: [stream] }],
        signalSessions: [nodeB],
        pollFetch: async () => pollBundles,
        gossip: true,
        getInstalledState: () => ({ versions: { [key]: '1.0.0' } }),
      })
      try {
        // Allow both signal subscriptions and topic presence to attach before gossiping
        await new Promise(r => setTimeout(r, 150))
        const polled = await watcherB.syncNow()
        expect(polled.length).toBeGreaterThanOrEqual(2)
        // Gossip relays critical yank & critical advisory to Peer C automatically!
        await until(() => peerCReceived.some(n => n.key === key && n.kind === 'yank'), true)
        await until(() => peerCReceived.some(n => n.key === 'advisory/adv-new' && n.severity === 'critical'), true)

        // 3. Feed verified inbox entries into on-log `chronolog/upgrade-planner`
        const { seedStandardModules } = await import('@chronolog/peer-session/kernel')
        const imports = await seedStandardModules(nodeB.cas)
        await nodeB.session.bindTopic({
          topic: 'planner',
          module: imports['chronolog/upgrade-planner']!,
          exportName: 'upgradePlanner',
          imports,
        })
        const onLogPlan = await nodeB.query<{
          readonly hasUpdates: boolean
          readonly haltedYanked: readonly { readonly key: string; readonly reason: string }[]
          readonly advisories: readonly { readonly id: string; readonly affectedInstalled: boolean }[]
        }>('planner', {
          channel: stream,
          importedEntries: watcherB.inbox.latestEntries(ch.genesis.logId, stream),
          installedVersions: { [key]: '1.0.0' },
          activeSeqs: { [key]: 1 },
        })
        expect(onLogPlan.hasUpdates).toBe(true)
        // `adv-old` was superseded by `adv-new`
        expect(onLogPlan.advisories.map(a => a.id)).toEqual(['adv-new'])
        expect(onLogPlan.advisories[0]!.affectedInstalled).toBe(true)
        expect(onLogPlan.haltedYanked.some(h => h.key === key)).toBe(true)
      } finally {
        await watcherB.stop()
        await watcherC.stop()
      }
    } finally {
      await watcherA.stop()
    }
  }, 60_000)
})
