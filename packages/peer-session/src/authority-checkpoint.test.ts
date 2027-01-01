import { describe, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  AUTHORITY_DOMAIN,
  LogApplicationSession,
  LogService,
  LogSession,
  createLog,
  createLogIdentity,
  notaryPolicy,
  encodeCheckpointBundle,
} from './index.js'
import { KEY_SCHEME } from '@chronolog/canonical'
import { authorityRoot } from './authority-roots.js'
import { REGISTRY_0_22_4 } from './program-registry.js'
import { offerSaid, otherAuthority, saidBy } from './checkpoint-state-fixture.js'
import { createInProcessSandbox } from '@chronolog/materializer'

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
  const host = new LogService({ identity, store: new MemoryBytesStore(), now, autoVote: false })
  const settlement = notaryPolicy(identity.publicKeyHex, { quietMs: SLACK, intervalMs: 0 })
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (const app of apps) await app.caughtUp()
    await host.vote()
    clock.offsetMs += SLACK + 5_000
    await host.vote()
    for (const app of apps) { await app.caughtUp(); await app.caughtUp() }
  }
  return { host, now, settlement, settle, clock }
}

describe('authority checkpointing', () => {
  it('cold-boots in O(1) from an authority root the creator signed with exact register parity, and refuses one by who signs no roots', async () => {
    const { host, now, settlement, settle, clock } = setupAnchoring()
    const owner = createLogIdentity()
    const admin = createLogIdentity()
    const reader = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      finality: settlement,
    })

    const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({
      logId: genesis.logId,
      identity: owner,
      host,
      genesis,
      modules: { cas: setupCas, sandbox: createInProcessSandbox() },
      now,
    })
    await setup.bootFromHost()
    const modRef = `cas:sha256-${await setupCas.put(new TextEncoder().encode(COUNTER_SOURCE), [], 'public')}`
    await setup.publishContent([modRef.slice('cas:sha256-'.length)])
    expect((await setup.bindTopic({ topic: 'counter', module: modRef, initialState: { n: 0 } })).ok).toBe(true)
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
    await ownerApp.admitMember({ principalHex: admin.id, role: 'admin' })
    await ownerApp.admitMember({ principalHex: reader.id, role: 'reader' })

    // Simulate 12 authority mutations (display-name updates)
    for (let i = 1; i <= 12; i++) {
      clock.offsetMs += 500
      await ownerApp.setDisplayName(`chronolog-os-r${i}`)
    }
    clock.offsetMs += 500
    await ownerApp.write('counter', 'inc', { delta: 5 })
    await settle(ownerApp)

    const published = await ownerApp.publishCheckpoint()
    const authCp = published.find(cp => cp.domain === AUTHORITY_DOMAIN)
    expect(authCp).toBeDefined()
    expect(authCp?.bundle).toBeDefined()

    // Cold-boot response WITH checkpoints: the authority's checkpoint and no authority entry before it, and of the votes the one that later ones go on from
    const coldBoot = await host.boot({ logId: genesis.logId })
    expect(coldBoot.bestCheckpoints[AUTHORITY_DOMAIN]).not.toBeNull()
    expect(coldBoot.deltaEntries[AUTHORITY_DOMAIN]).toEqual([])
    expect(coldBoot.votes[AUTHORITY_DOMAIN]!.filter(v => v.at <= authCp!.throughMs).map(v => v.copy)).toEqual(authCp!.before.map(([, copy]) => copy))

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
    expect(fastReader.status.wrongRoots).toEqual([])
    expect(fullReader.topic('counter')).toEqual({ n: 5 })

    // Authority mutation AFTER the checkpoint folds identically on both replicas
    clock.offsetMs += 1_000
    await ownerApp.setDisplayName('post-checkpoint-name')
    await settle(ownerApp, fastReader, fullReader)
    const nameOf = (app: LogApplicationSession, hex: string) => app.members().find(m => m.principalHex === hex)?.displayName
    expect(nameOf(fastReader, owner.id)).toBe('post-checkpoint-name')
    expect(nameOf(fullReader, owner.id)).toBe('post-checkpoint-name')

    // Whoever isn't on the log's list of those who sign roots offers none, and nobody starts from its word
    const bundle = (await ownerApp.session.exportCheckpoint(AUTHORITY_DOMAIN))!, bytes = encodeCheckpointBundle(bundle), byAdmin = await saidBy(admin, bundle.base)
    await expect(offerSaid(host, bundle.base, byAdmin, admin, now())).rejects.toThrow('PATH_VOTE')
    const bare = () => {
      const session = new LogSession({ logId: genesis.logId, identity: reader, host, genesis, now })
      // A boot brings the signers' keys beside the root; here the bundle comes alone
      for (const { publicKey } of [owner, admin]) session.keys.add(publicKey)
      return session
    }
    const probe = bare(), refusedProbe = bare(), fooled = bare()
    // The keys come beside a checkpoint, as the genesis names them by their ids
    for (const s of [probe, refusedProbe, fooled]) s.passKeys([owner, admin].map(k => [KEY_SCHEME, k.publicKey]))
    expect(await probe.installCheckpoints([{ checkpoint: await saidBy(owner, bundle.base), bundle: bytes }])).toEqual({ installed: [AUTHORITY_DOMAIN], refused: [] })
    expect(probe.checkpointBaseOf(AUTHORITY_DOMAIN)).toEqual({ throughMs: bundle.base.throughMs, entryCount: bundle.count, withdrawn: 0 })
    expect(await refusedProbe.installCheckpoints([{ checkpoint: byAdmin, bundle: bytes }]))
      .toMatchObject({ installed: [], refused: [{ domain: AUTHORITY_DOMAIN, reason: expect.stringMatching(/^PATH_VOTE/u) as string }] })

    // Registers the history does not come to. Beside an honest root nobody takes them; signed by who signs for the page they are taken,
    // and whoever reads the history says so and goes by the history
    const forged = otherAuthority(bundle, { displayNames: new Map([...bundle.base.authority!.registers.displayNames, [`pid:${reader.id}`, 'forged']]) })
    expect(await refusedProbe.installCheckpoints([{ checkpoint: await saidBy(owner, bundle.base), bundle: encodeCheckpointBundle(forged) }]))
      .toEqual({ installed: [], refused: [{ domain: AUTHORITY_DOMAIN, reason: 'CHECKPOINT_STATE_INVALID' }] })
    const told: string[] = []
    fooled.onWrongRoot(({ stateRoot }) => { told.push(stateRoot) })
    expect((await fooled.installCheckpoints([{ checkpoint: await saidBy(owner, forged.base), bundle: encodeCheckpointBundle(forged) }])).installed).toEqual([AUTHORITY_DOMAIN])
    await fooled.snapshotAt({ atMs: genesis.createdAtMs }).catch(() => undefined)
    expect(told).toEqual([forged.base.stateRoot])
    expect(fooled.wrongRoots).toMatchObject([{ domain: AUTHORITY_DOMAIN, stateRoot: forged.base.stateRoot, throughMs: forged.base.throughMs }])
    expect(fooled.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeUndefined()
    expect(fooled.authority!.latest().registers.displayNames).toEqual(fullReader.session.authority!.latest().registers.displayNames)

    // Signed and kept by release 0.22.4, which had its own programs among the registers: taken, started from again offline, and read like the history
    const { registry } = bundle.base.authority!.registers
    const earlier = otherAuthority(bundle, { registry: new Map([...registry, ...[...REGISTRY_0_22_4].map(([name, entry]) => [name, [{ from: 0, ...entry }]] as const)]) })
    expect(earlier.base.stateRoot).not.toBe(bundle.base.stateRoot)
    const keptStore = new MemoryBytesStore(), rootNow = (s: LogSession) => authorityRoot(s.authority!.latest().registers)
    const upgraded = await LogSession.open({ logId: genesis.logId, identity: reader, host, genesis, now, store: keptStore })
    for (const { publicKey } of [owner, admin]) upgraded.keys.add(publicKey)
    upgraded.passKeys([owner, admin].map(k => [KEY_SCHEME, k.publicKey]))
    expect((await upgraded.installCheckpoints([{ checkpoint: await saidBy(owner, earlier.base), bundle: encodeCheckpointBundle(earlier) }])).installed).toEqual([AUTHORITY_DOMAIN])
    expect(rootNow(upgraded)).toBe(bundle.base.stateRoot)
    await upgraded.close()
    const restored = await LogSession.open({ logId: genesis.logId, identity: reader, host: null, genesis, now, store: keptStore })
    expect(restored.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeDefined()
    expect(rootNow(restored)).toBe(authorityRoot(fullReader.session.authority!.registersAt(bundle.base.throughMs)))
    await restored.close()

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
    expect(nameOf(reopenSecond, owner.id)).toBe('post-checkpoint-name')

    await Promise.all([ownerApp.close(), fastReader.close(), fullReader.close(), probe.close(), refusedProbe.close(), fooled.close(), reopenSecond.close()])
  }, 60_000)
})
