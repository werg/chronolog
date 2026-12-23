import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { encodeProllyRangeProof } from '@chronolog/prolly'
import { MemoryBytesStore } from '@chronolog/records'
import { decodePeerFactMessage, encodePeerFactMessage } from './log-peer-facts.js'
import {
  assertValidChannelAncestry,
  ChannelFollowerPool,
  sealChannelPayload,
  generateEpochKey, groupEpoch, readPrivateTrack,
  computeRelayBackoffMs,
  createLog,
  createLogIdentity,
  defaultTrackRule,
  LogApplicationSession,
  LogService,
  notaryPolicy,
  signExportedViewCutQuorum,
  signHostRequest,
  signQuorumRotationCert,
  type ReleaseChannelEntry,
} from './index.js'

const jsonBytes = (v: unknown) => utf8(JSON.stringify(v))

describe('Workstream B: Broadcast outbox, shared durable ChannelFollowerPool, and P2P import-cut gossip', () => {
  it('delivers broadcast `to: "*"` and `channel:production` outbox observations to followers with durable shared storage', async () => {
    const svcId = createLogIdentity()
    const host = new LogService({ identity: svcId, store: new MemoryBytesStore() })
    const finality = notaryPolicy(svcId.publicKeyHex, { slackMs: 500, intervalMs: 0 })

    const srcOwner = createLogIdentity()
    const dstOwner = createLogIdentity()
    const srcGenesis = await createLog(host, {
      creator: srcOwner,
      finality,
      domains: [{ domain: 'pub', isDefaultDomain: true, topics: ['app', 'chronolog.outbox'] }],
    })
    const dstGenesis = await createLog(host, {
      creator: dstOwner,
      finality,
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }],
    })

    const srcApp = await LogApplicationSession.open({ genesis: srcGenesis, identity: srcOwner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const dstStore = new MemoryBytesStore()
    const dstApp = await LogApplicationSession.open({ genesis: dstGenesis, identity: dstOwner, host, store: dstStore, syncIntervalMs: 0 })

    try {
      const modRef = `cas:sha256-${await srcApp.cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: { v: tx.payload.v } } }, query(s) { return s } }'), [], 'public')}`
      await srcApp.session.bindTopic({ domain: 'pub', topic: 'app', module: modRef, imports: {}, initialState: { v: 0 } })
      await (await srcApp.submit({ updates: [{ topic: 'app', input: { v: 42 } }] })).finalized()

      await srcApp.outbox.install('pub')
      const exp = { name: 'latest-release', domain: 'pub', projection: { kind: 'json-path' as const, topic: 'app', path: ['v'] } }
      await srcApp.observations.defineExport(exp)
      await srcApp.observations.consent('latest-release', '*')

      // Broadcast delivery to `channel:production` (single delivery serves ALL followers!)
      await srcApp.outbox.send('latest-release', 'channel:production')

      await dstApp.observations.connect({ name: 'upstream-release', source: srcGenesis.logId, domain: 'pub', projection: exp.projection })
      const follower = await dstApp.observations.follow({
        genesis: srcGenesis,
        host,
        store: dstStore,
        cas: dstApp.cas,
        channels: ['channel:production'],
      })
      const state = await dstApp.observations.get('upstream-release')
      expect(state.status).toBe('verified')
      expect(state.result?.value).toBe(42)
      await follower.stop()
    } finally {
      await srcApp.close()
      await dstApp.close()
    }
  })

  it('shares one durable ChannelFollowerPool replica across pages, supports WebRTC import-cut gossip, detects stale channels, and enforces multi-hop cycle guards', async () => {
    let clock = 50_000
    const svcId = createLogIdentity()
    const host = new LogService({ identity: svcId, store: new MemoryBytesStore(), now: () => clock })
    const m1 = createLogIdentity()
    const m2 = createLogIdentity()
    const channelGenesis = await createLog(host, {
      creator: m1,
      finality: { signers: { keys: [m1.publicKeyHex, m2.publicKeyHex] }, quorum: 2, slackMs: 5_000, intervalMs: 0 },
      domains: [{ domain: 'release', isDefaultDomain: true, topics: ['source', 'builders', 'packages', 'releases'] }],
    })

    const source = await LogApplicationSession.open({ genesis: channelGenesis, identity: m1, host, now: () => clock, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const hash = await source.cas.put(utf8('export default { query() { return 42 }, reduce(s) { return { ok:true, state:s } } }'), [], 'public')
    await source.session.publishContent([hash])
    await source.close()
    const stdEntry: ReleaseChannelEntry = { version: '2.0.0', seq: 1, pkgRef: `cas:sha256-${hash}`, security: 'normal', publishedAtMs: 50_000, revoked: false }
    const body = {
      domain: 'release',
      viewName: 'channel/production',
      keyMode: 'order-keyed' as const,
      entries: [['std/core', jsonBytes(stdEntry)]] as [string, Uint8Array][],
    }
    const draft = await host.draftExportedView(channelGenesis.logId, signHostRequest({ to: host.address, logId: channelGenesis.logId, action: 'publish_export', body, signer: m1, issuedAtMs: clock }))
    const cut = signExportedViewCutQuorum([m1, m2], {
      logId: channelGenesis.logId,
      domain: 'release',
      viewName: 'channel/production',
      cutTimeMs: clock,
      viewRoot: draft.viewRoot,
      authoritySeq: 0,
    })
    await host.publishExportedView(channelGenesis.logId, signHostRequest({ to: host.address, logId: channelGenesis.logId, action: 'publish_export', body: { ...body, cut }, signer: m1, issuedAtMs: clock }))

    const pool = new ChannelFollowerPool({ now: () => clock })
    const rule = defaultTrackRule({
      sourceLogId: channelGenesis.logId,
      keys: ['std/*'],
      expectedCadenceMs: 10_000,
    })

    // Two pages follow the same channel -> pool shares ONE replica (`pool.size === 1`)!
    const h1 = pool.followTrack(rule, { host, sourceGenesis: channelGenesis })
    const h2 = pool.followTrack(rule, { host, sourceGenesis: channelGenesis })
    expect(pool.size).toBe(1)

    const snap = await h1.checkNow()
    expect(snap.cut?.viewRoot).toBe(draft.viewRoot)
    expect(snap.ranges.get('std/')?.has('std/core')).toBe(true)
    expect(snap.staleChannel).toBe(false)

    const tracked = await createLog(host, {
      creator: m1, track: rule, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['core'] }],
    })
    const consumer = await LogApplicationSession.open({ genesis: tracked, identity: m1, host, now: () => clock, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      await consumer.sync()
      const old = await consumer.cas.put(utf8('export default { query() { return 1 }, reduce(s) { return { ok:true, state:s } } }'), [], 'public')
      await consumer.session.bindTopic({ domain: 'app', topic: 'core', module: 'cas:sha256-' + old })
      const connection = await pool.connectTrack(consumer, 'main', { host, sourceGenesis: channelGenesis })
      await connection.refresh()
      connection.release()
      expect(await consumer.query('core', {})).toBe(42)
    } finally { await consumer.close() }

    const epoch = { group: 'a'.repeat(64), epoch: 1n, key: crypto.getRandomValues(new Uint8Array(32)) }
    const privateRule = { ...rule, targetPrivateDomain: 'private' }
    expect(() => pool.followTrack(privateRule, { host })).toThrow('CHANNEL_PRIVATE_EPOCH_REQUIRED')
    const privateOptions = { privateGroupId: epoch.group, privateEpoch: epoch }
    const privateHandle = pool.followTrack(privateRule, privateOptions)
    const sealed = await sealChannelPayload(epoch, { genesis: channelGenesis, cut, proofs: snap.proofs! })
    expect(await privateHandle.ingestGossipedCut(cut, snap.proofs!)).toBe(false)
    expect(await privateHandle.ingestEncrypted(sealed)).toBe(true)
    const wrong = pool.followTrack(privateRule, { ...privateOptions, privateEpoch: { ...epoch, key: new Uint8Array(32) } })
    expect(wrong.snapshot().cut).toBeNull()
    expect(await wrong.ingestEncrypted(sealed)).toBe(false)
    const cold = new ChannelFollowerPool({ store: pool.store })
    expect((await cold.followTrack(privateRule, privateOptions).checkNow()).cut?.viewRoot).toBe(cut.viewRoot)
    await cold.close()
    const group = 'b'.repeat(64)
    const key = generateEpochKey()
    const destination = await createLog(host, {
      creator: m1, createdAtMs: clock, track: privateRule,
      domains: [{ domain: 'private', privacy: { content: { group } }, isDefaultDomain: true, topics: ['chronolog.track.' + group] }],
      initialGroups: [groupEpoch(group, key, 1)],
    })
    const page = await LogApplicationSession.open({ genesis: destination, identity: m1, host, now: () => clock, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      page.session.setGroupKey(group, 1, key)
      await page.sync()
      await privateHandle.relayTo(page, 'main')
      await page.sync()
      const committed = page.session.authority!.latest().registers.imports.get('release')!
      expect(committed.root).toBe(cut.viewRoot)
      expect(committed.entries).toBeUndefined()
      expect(committed.ranges).toBeUndefined()
      const received = await readPrivateTrack(page, 'main')
      expect(received.ranges.get('std/')?.has('std/core')).toBe(true)
    } finally { await page.close() }
    privateHandle.release()
    wrong.release()

    const strict = pool.followTrack({ ...rule, authPolicy: 'observation' }, { host, sourceGenesis: channelGenesis, paranoid: true })
    expect(strict.snapshot().cut).toBeNull()
    expect(await strict.ingestGossipedCut(cut, snap.proofs!)).toBe(false)
    strict.release()
    const extra = pool.followTrack({ ...rule, keys: ['advisory/*'] }, { host, sourceGenesis: channelGenesis })
    expect((await extra.checkNow()).ranges.has('advisory/')).toBe(true)
    extra.release()
    const reopened = new ChannelFollowerPool({ store: pool.store, now: () => clock })
    const restored = reopened.followTrack(rule)
    expect((await restored.checkNow()).ranges.get('std/')?.has('std/core')).toBe(true)
    await reopened.close()

    // Advance clock past `expectedCadenceMs` -> `staleChannel: true` diagnostic!
    clock += 20_000
    expect(h2.snapshot().staleChannel).toBe(true)

    // Offline peer receives the exact same cut via WebRTC `import-cut` gossip (zero host!)
    const offlinePool = new ChannelFollowerPool({ now: () => clock })
    const offlineHandle = offlinePool.follow({
      sourceLogId: channelGenesis.logId,
      sourceGenesis: channelGenesis,
      viewName: 'channel/production',
      mode: 'poll', // Paranoid, zero host!
      keys: ['std/*'],
      authPolicy: 'quorum',
    })
    expect(await offlineHandle.ingestGossipedCut(cut)).toBe(false)
    const stdRange = await host.proveExportedViewRange(channelGenesis.logId, 'channel/production', { prefix: utf8('std/') })
    const gossipWire = encodePeerFactMessage({
      t: 'import-cut',
      alias: 'release',
      sourceLogId: channelGenesis.logId,
      viewName: 'channel/production',
      cut,
      proofs: { ranges: [{ prefix: 'std/', proof: encodeProllyRangeProof(stdRange.proof) }] },
    })
    const gossipMsg = decodePeerFactMessage(gossipWire)
    expect(gossipMsg.t).toBe('import-cut')
    if (gossipMsg.t === 'import-cut') {
      expect(await offlineHandle.ingestGossipedCut(gossipMsg.cut, gossipMsg.proofs)).toBe(true)
      expect(offlineHandle.snapshot().ranges.get('std/')?.has('std/core')).toBe(true)
    }

    // Two-way `attachPeerGossip`: pool gossips current verified cut to a second pool via link bridge
    const peerPool = new ChannelFollowerPool({ now: () => clock })
    const peerHandle = peerPool.follow({
      sourceLogId: channelGenesis.logId,
      sourceGenesis: channelGenesis,
      viewName: 'channel/production',
      mode: 'poll',
      keys: ['std/*'],
      authPolicy: 'quorum',
    })
    const forwarded: Parameters<ReturnType<ChannelFollowerPool['attachPeerGossip']>['onImportCut']>[0][] = []
    const srcBridge = pool.attachPeerGossip({ sendImportCut: msg => forwarded.push(msg) })
    const echoed: unknown[] = []
    const dstBridge = peerPool.attachPeerGossip({ sendImportCut: msg => echoed.push(msg) })
    srcBridge.broadcastCurrent()
    expect(forwarded).toHaveLength(1)
    expect(await dstBridge.onImportCut(forwarded[0]!)).toBe(1)
    expect(peerHandle.snapshot().cut?.viewRoot).toBe(draft.viewRoot)
    // The cut the link brought is not sent back over it, and a cut already sent is not sent again
    dstBridge.broadcastCurrent()
    srcBridge.broadcastCurrent()
    expect(echoed).toEqual([])
    expect(forwarded).toHaveLength(1)
    srcBridge.detach()
    dstBridge.detach()
    await peerPool.close()

    // Multi-step quorum rotation on LogService (`seq 0 -> 1`, steady cut at `seq 1`, then `seq 1 -> 2` with [rot2] only)
    const m3 = createLogIdentity()
    clock += 1_000
    const rot1 = signQuorumRotationCert([m1, m2], {
      logId: channelGenesis.logId,
      authoritySeq: 1,
      nextSigners: [m1.publicKeyHex, m3.publicKeyHex],
      nextThreshold: 2,
      effectiveAtMs: clock,
    })
    const body2 = { domain: 'release', viewName: 'channel/production', keyMode: 'order-keyed' as const, entries: [['std/core', jsonBytes({ ...stdEntry, seq: 2, version: '2.0.1' })]] as [string, Uint8Array][] }
    const draft2 = await host.draftExportedView(channelGenesis.logId, signHostRequest({ to: host.address, logId: channelGenesis.logId, action: 'publish_export', body: body2, signer: m1, issuedAtMs: clock }))
    const cut2 = signExportedViewCutQuorum([m1, m3], { logId: channelGenesis.logId, domain: 'release', viewName: 'channel/production', cutTimeMs: clock, viewRoot: draft2.viewRoot, authoritySeq: 1, rotationChain: [rot1] })
    const pub2 = await host.publishExportedView(channelGenesis.logId, signHostRequest({ to: host.address, logId: channelGenesis.logId, action: 'publish_export', body: { ...body2, cut: cut2 }, signer: m1, issuedAtMs: clock }))
    expect(pub2.quorumState?.authoritySeq).toBe(1)

    clock += 1_000
    const draft3 = await host.draftExportedView(channelGenesis.logId, signHostRequest({ to: host.address, logId: channelGenesis.logId, action: 'publish_export', body: body2, signer: m1, issuedAtMs: clock }))
    const cut3 = signExportedViewCutQuorum([m1, m3], { logId: channelGenesis.logId, domain: 'release', viewName: 'channel/production', cutTimeMs: clock, viewRoot: draft3.viewRoot, authoritySeq: 1 })
    await host.publishExportedView(channelGenesis.logId, signHostRequest({ to: host.address, logId: channelGenesis.logId, action: 'publish_export', body: { ...body2, cut: cut3 }, signer: m1, issuedAtMs: clock }))

    clock += 1_000
    const rot2 = signQuorumRotationCert([m1, m3], {
      logId: channelGenesis.logId,
      authoritySeq: 2,
      nextSigners: [m2.publicKeyHex, m3.publicKeyHex],
      nextThreshold: 2,
      effectiveAtMs: clock,
    })
    const cut4 = signExportedViewCutQuorum([m2, m3], { logId: channelGenesis.logId, domain: 'release', viewName: 'channel/production', cutTimeMs: clock, viewRoot: draft3.viewRoot, authoritySeq: 2, rotationChain: [rot2] })
    const pub4 = await host.publishExportedView(channelGenesis.logId, signHostRequest({ to: host.address, logId: channelGenesis.logId, action: 'publish_export', body: { ...body2, cut: cut4 }, signer: m1, issuedAtMs: clock }))
    expect(pub4.quorumState?.authoritySeq).toBe(2)

    // Multi-hop cycle & depth protection
    expect(() => assertValidChannelAncestry('a'.repeat(64), ['a'.repeat(64)])).toThrow('CHANNEL_CYCLE_DETECTED')
    expect(() => assertValidChannelAncestry('z'.repeat(64), Array.from({ length: 8 }, (_, i) => String(i).repeat(64)))).toThrow('CHANNEL_HOP_LIMIT_EXCEEDED')

    // Deterministic presence-ranked backoff
    const peers = [m1.publicKeyHex, m2.publicKeyHex, svcId.publicKeyHex]
    const delays = peers.map(p => computeRelayBackoffMs(p, peers, draft.viewRoot)).sort((a, b) => a - b)
    expect(delays[0]).toBe(250)
    expect(delays[1]).toBe(2_000)
    expect(delays[2]).toBeGreaterThanOrEqual(3_500)

    h1.release()
    expect(pool.size).toBe(1)
    h2.release()
    expect(pool.size).toBe(0)
    await pool.close()
    await offlinePool.close()
  })
})
