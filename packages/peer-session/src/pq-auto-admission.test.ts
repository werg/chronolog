import { describe, expect, it } from 'vitest'
import { KEY_BOX_SUITE_XWING } from '@chronolog/crypto'
import { signHostAttestationV2 } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { keyedMapGet } from './keyed-map.js'
import { createApplicationSession } from './runtime.js'

const ACCOUNT = 'acct:team'

/**
 * Auto-admission by online members: any key-holding reader (not only an administrator) admits a
 * host-attested device, and the device unseals the current (X-Wing) epoch, also when two online
 * members admit it concurrently.
 */
describe('host-attested auto-admission into an X-Wing epoch', () => {
  async function fixture() {
    const [creator, member, device, host] = await Promise.all([0, 1, 2, 3].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const created = await createLogGenesis({
      creator: {
        publicKey: creator!.identity.publicKey, wrapKey: creator!.wrapKey.publicKey, pqWrapKey: creator!.pqWrapKey!.publicKey,
        reader: true, writer: true, administrator: true, publisher: true,
      },
      members: [{ publicKey: member!.identity.publicKey, wrapKey: member!.wrapKey.publicKey, pqWrapKey: member!.pqWrapKey!.publicKey, reader: true, writer: true }],
      privateLog: true,
      admission: { hostKey: host!.identity.publicKey, accounts: [ACCOUNT], grant: { reader: true, writer: true, administrator: false } },
      keysPolicy: { minSuite: KEY_BOX_SUITE_XWING },
      topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    })
    const open = (dev: typeof creator, withKey: boolean) => createApplicationSession({
      device: dev!, genesis: created.genesisBytes, casNodes: created.casNodes,
      ...(withKey ? { epochKeys: new Map([[0, created.epoch0Key!]]) } : {}),
    })
    const sCreator = await open(creator, true)
    // Epoch 0 under X-Wing for every reader.
    await (await sCreator.rotateEpoch({ newEpochKey: created.epoch0Key! })).operation.materialized()
    const sMember = await open(member, false)
    await sMember.mergeFacts(await sCreator.exportFacts())
    const sDevice = await open(device, false)
    const attestation = await signHostAttestationV2({
      logId: created.logId,
      publicKey: device!.identity.publicKey,
      wrapKey: device!.wrapKey.publicKey,
      pqWrapKey: device!.pqWrapKey!.publicKey,
      accountId: ACCOUNT,
      issuedAt: Date.now(),
      expiresAtMs: Date.now() + 600_000,
    }, host!.identity)
    const admission = {
      publicKey: device!.identity.publicKey,
      wrapKey: device!.wrapKey.publicKey,
      pqWrapKey: device!.pqWrapKey!.publicKey,
      reader: true, writer: true, administrator: false,
      attestation,
    }
    return { sCreator, sMember, sDevice, admission }
  }

  it('lets a non-administrator member admit the device with X-Wing lockboxes', async () => {
    const { sCreator, sMember, sDevice, admission } = await fixture()
    try {
      expect(sMember.hasEpochKey(0)).toBe(true)
      expect(sCreator.keysState().groups.default!.epochs['0']!.suite).toBe(KEY_BOX_SUITE_XWING)
      const op = await sMember.admitMember(admission)
      expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
      const box = keyedMapGet(sMember.keysState().groups.default!.epochs['0']!.boxes, admission.publicKey)
      expect(box?.suite).toBe(KEY_BOX_SUITE_XWING)
      await sDevice.mergeFacts(await sMember.exportFacts())
      expect(sDevice.hasEpochKey(0)).toBe(true)
      expect(sDevice.status.keyState).toBe('ready')
      const write = await sDevice.submit({ updates: [{ topic: 'notes', input: { action: 'set', key: 'k', value: 'v' } }] })
      expect((await write.materialized()).outcome).toBe('accepted')
    } finally {
      await Promise.all([sCreator.close(), sMember.close(), sDevice.close()])
    }
  })

  it('converges when two online members admit the same device concurrently', async () => {
    const { sCreator, sMember, sDevice, admission } = await fixture()
    try {
      const [a, b] = [await sCreator.admitMember(admission), await sMember.admitMember(admission)]
      await a.materialized(); await b.materialized()
      const creatorFacts = await sCreator.exportFacts(), memberFacts = await sMember.exportFacts()
      await sCreator.mergeFacts(memberFacts)
      await sMember.mergeFacts(creatorFacts)
      await sDevice.mergeFacts(await sCreator.exportFacts())
      expect(sDevice.admission.roster().readers).toContain(admission.publicKey)
      expect(sDevice.hasEpochKey(0)).toBe(true)
      expect(sDevice.status.keyState).toBe('ready')
    } finally {
      await Promise.all([sCreator.close(), sMember.close(), sDevice.close()])
    }
  })
})
