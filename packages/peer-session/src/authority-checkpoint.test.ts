import { describe, expect, it } from 'vitest'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  AUTHORITY_DOMAIN,
  LogApplicationSession,
  LogService,
  LogSession,
  createLog,
  createLogIdentity,
  notaryPolicy,
  publishCheckpointClaim,
  encodeCheckpointBundle,
  signCheckpointClaim,
} from './index.js'
import { checkpointStateRoot } from './log-session-checkpoint-format.js'

const COUNTER_SOURCE = `
export default {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' ? state : { n: 0 }
    return { ok: true, state: { n: cur.n + (tx.payload?.delta ?? 1) } }
  },
  query(state) { return state },
}
`

const SLACK = 1_000

function setupAnchoring() {
  const identity = createLogIdentity()
  const clock = { offsetMs: 0 }
  const now = () => 1_700_000_000_000 + clock.offsetMs
  const host = new LogService({ identity, store: new MemoryBytesStore(), now, autoAnchor: false })
  const settlement = notaryPolicy(identity.publicKeyHex, { slackMs: SLACK, intervalMs: 0 })
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (const app of apps) await app.caughtUp()
    await host.anchor()
    clock.offsetMs += SLACK + 5_000
    await host.anchor()
    for (const app of apps) { await app.caughtUp(); await app.caughtUp() }
  }
  return { host, now, settlement, settle, clock }
}

describe('authority checkpointing & partial boot reuse', () => {
  it('cold-boots in O(1) from a creator-signed authority checkpoint with exact register parity, and refuses untrusted signers', async () => {
    const { host, now, settlement, settle, clock } = setupAnchoring()
    const owner = createLogIdentity()
    const admin = createLogIdentity()
    const reader = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      finality: settlement,
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }],
    })

    const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({
      logId: genesis.logId,
      identity: owner,
      host,
      domains: genesis.domains,
      modules: { cas: setupCas, sandbox: new QuickJsSandbox() },
      now,
    })
    await setup.bootFromHost()
    const modRef = `cas:sha256-${await setupCas.put(new TextEncoder().encode(COUNTER_SOURCE), [], 'public')}`
    await setup.publishContent([modRef.slice('cas:sha256-'.length)])
    expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module: modRef, initialState: { n: 0 } })).ok).toBe(true)
    await setup.close()

    const ownerApp = await LogApplicationSession.open({
      genesis,
      identity: owner,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      now,
    })
    await ownerApp.caughtUp()
    await ownerApp.admitMember({ principalHex: admin.publicKeyHex, role: 'admin' })
    await ownerApp.admitMember({ principalHex: reader.publicKeyHex, role: 'reader' })

    // Simulate 12 authority mutations (display-name updates)
    for (let i = 1; i <= 12; i++) {
      clock.offsetMs += 500
      await ownerApp.setDisplayName(`chronolog-os-r${i}`)
    }
    clock.offsetMs += 500
    await ownerApp.write('counter', 'inc', { delta: 5 })
    await settle(ownerApp)

    const published = await ownerApp.publishCheckpoint()
    const authCp = published.find(cp => cp.claim.domain === AUTHORITY_DOMAIN)
    expect(authCp).toBeDefined()
    expect(authCp?.bundle).toBeDefined()

    // Cold-boot response WITH checkpoints: creator-signed authority checkpoint offered + 0 historical authority entries/anchors
    const coldBoot = await host.boot({ logId: genesis.logId })
    expect(coldBoot.bestCheckpoints[AUTHORITY_DOMAIN]).not.toBeNull()
    expect(coldBoot.deltaEntries[AUTHORITY_DOMAIN]).toEqual([])
    expect(coldBoot.anchors[AUTHORITY_DOMAIN] ?? []).toEqual([])

    const fastReader = await LogApplicationSession.open({
      genesis,
      identity: reader,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      now,
    })
    await fastReader.caughtUp()

    // Cold-boot an audit reader WITHOUT checkpoints: full replay from genesis
    const fullReader = await LogApplicationSession.open({
      genesis,
      identity: reader,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      now,
      checkpoints: { trust: 'none' },
    })
    await fullReader.caughtUp()

    expect(fastReader.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeDefined()
    expect(fullReader.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeUndefined()
    expect(fastReader.members().map(m => [m.principalHex, m.role])).toEqual(fullReader.members().map(m => [m.principalHex, m.role]))
    expect(fastReader.topic('counter')).toEqual({ n: 5 })
    // The owner's checkpoint checks out against the history: nothing to tell the reader
    await fastReader.session.authorityCheckpointChecked()
    expect(fastReader.status.authorityCheckpointWarnings).toEqual([])
    expect(fullReader.topic('counter')).toEqual({ n: 5 })

    // Authority mutation AFTER the checkpoint folds identically on both replicas
    clock.offsetMs += 1_000
    await ownerApp.setDisplayName('post-checkpoint-name')
    await settle(ownerApp, fastReader, fullReader)
    const nameOf = (app: LogApplicationSession, hex: string) => app.members().find(m => m.principalHex === hex)?.displayName
    expect(nameOf(fastReader, owner.publicKeyHex)).toBe('post-checkpoint-name')
    expect(nameOf(fullReader, owner.publicKeyHex)).toBe('post-checkpoint-name')

    // An admin's authority checkpoint is offered and taken like the owner's: its signer anchors the
    // page in the registers it signs, and the registers are checked against the history afterwards
    const adminApp = await LogApplicationSession.open({
      genesis,
      identity: admin,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      now,
      checkpoints: { trust: 'none' },
    })
    await adminApp.caughtUp()
    const adminBundle = await adminApp.session.exportCheckpoint(AUTHORITY_DOMAIN)
    expect(adminBundle).not.toBeNull()
    const adminBytes = encodeCheckpointBundle(adminBundle!)
    const adminClaim = await publishCheckpointClaim(host, genesis.logId, {
      domain: AUTHORITY_DOMAIN,
      throughMs: adminBundle!.header.throughMs,
      stateRoot: adminBundle!.stateRoot,
      signer: admin,
    })
    const bootAfterAdmin = await host.boot({ logId: genesis.logId })
    expect(bootAfterAdmin.bestCheckpoints[AUTHORITY_DOMAIN]?.claim.signer).toEqual(admin.publicKey)
    const bare = () => new LogSession({ logId: genesis.logId, identity: reader, host, domains: genesis.domains, now })
    const probe = bare()
    const probeChecks: string[] = []
    probe.onAuthorityCheckpointChecked(outcome => probeChecks.push(outcome))
    const installRes = await probe.installCheckpoints([{ checkpoint: adminClaim, bundle: adminBytes }])
    expect(installRes).toEqual({ installed: [AUTHORITY_DOMAIN], refused: [] })
    await probe.authorityCheckpointChecked()
    expect(probe.authorityCheckpointWarnings).toEqual([])
    expect(probeChecks).toEqual(['verified'])
    expect(probe.checkpointBaseOf(AUTHORITY_DOMAIN)).toEqual({
      throughMs: adminBundle!.header.throughMs,
      entryCount: adminBundle!.header.entryCount,
      withdrawn: 0,
    })

    // The same registers signed by a key that does not anchor the page in them are refused outright
    const readerSigned = { throughMs: adminBundle!.header.throughMs, stateRoot: adminBundle!.stateRoot,
      claim: signCheckpointClaim(reader, { logId: genesis.logId, domain: AUTHORITY_DOMAIN, throughMs: adminBundle!.header.throughMs, stateRoot: adminBundle!.stateRoot }) }
    const refusedProbe = bare()
    expect(await refusedProbe.installCheckpoints([{ checkpoint: readerSigned, bundle: adminBytes }]))
      .toEqual({ installed: [], refused: [{ domain: AUTHORITY_DOMAIN, reason: 'CHECKPOINT_CLAIMER_UNTRUSTED' }] })

    // Registers the history does not produce, signed by a key that anchors the page: taken at once,
    // then dropped by the background check, which replays the authority from its history
    const header = adminBundle!.header
    const forgedHeader = { ...header, authority: { ...header.authority!, registers: {
      ...header.authority!.registers,
      displayNames: new Map([...header.authority!.registers.displayNames, [`pid:${reader.publicKeyHex}`, 'forged']]),
    } } }
    const forgedRoot = checkpointStateRoot(forgedHeader)
    const forged = { throughMs: header.throughMs, stateRoot: forgedRoot,
      claim: signCheckpointClaim(admin, { logId: genesis.logId, domain: AUTHORITY_DOMAIN, throughMs: header.throughMs, stateRoot: forgedRoot }) }
    const fooled = bare()
    const fooledChecks: string[] = []
    fooled.onAuthorityCheckpointChecked(outcome => fooledChecks.push(outcome))
    expect((await fooled.installCheckpoints([{ checkpoint: forged, bundle: encodeCheckpointBundle({ header: forgedHeader, stateRoot: forgedRoot, nodes: [] }) }])).installed).toEqual([AUTHORITY_DOMAIN])
    await fooled.authorityCheckpointChecked()
    expect(fooled.authorityCheckpointWarnings).toHaveLength(1)
    // Said when it happens (an app pushes its status on it), not at the next sync
    expect(fooledChecks).toEqual(['replayed'])
    expect(fooled.authorityCheckpointWarnings[0]).toMatch(/^AUTHORITY_CHECKPOINT_MISMATCH/u)
    expect(fooled.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeUndefined()
    expect(fooled.authority!.latest().registers.displayNames.get(`pid:${reader.publicKeyHex}`)).toBeUndefined()
    expect(fooled.authority!.latest().registers.displayNames).toEqual(fullReader.session.authority!.latest().registers.displayNames)

    // Persist + reopen: authority checkpoint base survives reopen cleanly
    const persistedStore = new MemoryBytesStore()
    const reopenFirst = await LogApplicationSession.open({
      genesis,
      identity: reader,
      host,
      store: persistedStore,
      syncIntervalMs: 0,
      now,
    })
    await reopenFirst.caughtUp()
    await reopenFirst.close()
    const reopenSecond = await LogApplicationSession.open({
      genesis,
      identity: reader,
      host,
      store: persistedStore,
      syncIntervalMs: 0,
      now,
    })
    await reopenSecond.caughtUp()
    expect(nameOf(reopenSecond, owner.publicKeyHex)).toBe('post-checkpoint-name')

    // Partial boot metadata (`bootPages` + `anchorCursors`) is emitted on uncheckpointed boot
    const uncpBoot = await host.boot({ logId: genesis.logId, checkpoints: false })
    expect(uncpBoot.bootPages?.[AUTHORITY_DOMAIN]).toBeDefined()
    expect(typeof uncpBoot.anchorCursors?.[AUTHORITY_DOMAIN]).toBe('string')

    // Legacy host rejecting authority checkpoints with CHECKPOINT_CLAIM_INVALID:
    // publishCheckpoint() skips authority gracefully and still publishes data domains.
    const legacyHost: typeof host = new Proxy(host, {
      get(target, prop) {
        if (prop === 'publishCheckpoint') {
          return async (logIdArg: string, req: Parameters<typeof host.publishCheckpoint>[1]) => {
            if (req.domain === AUTHORITY_DOMAIN) throw new Error('CHECKPOINT_CLAIM_INVALID')
            return target.publishCheckpoint(logIdArg, req)
          }
        }
        const value = Reflect.get(target, prop, target) as unknown
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
      },
    })
    const legacyOwner = await LogApplicationSession.open({
      genesis,
      identity: owner,
      host: legacyHost,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      now,
      checkpoints: { trust: 'none' },
    })
    await legacyOwner.caughtUp()
    const dataDomain = genesis.domains[0]!.domain
    const legacyPublished = await legacyOwner.publishCheckpoint()
    expect(legacyPublished.some(c => c.claim.domain === dataDomain)).toBe(true)
    expect(legacyPublished.some(c => c.claim.domain === AUTHORITY_DOMAIN)).toBe(false)
    expect(legacyOwner.checkpointNotes.get(AUTHORITY_DOMAIN)).toContain('CHECKPOINT_CLAIM_INVALID')

    await Promise.all([ownerApp.close(), fastReader.close(), fullReader.close(), adminApp.close(), probe.close(), refusedProbe.close(), fooled.close(), reopenSecond.close(), legacyOwner.close()])
  }, 60_000)
})
