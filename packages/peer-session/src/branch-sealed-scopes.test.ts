import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'

describe('sealed data across branch origins', () => {
  it('opens retained private attachments in a public destination only for their original reader', async () => {
    const owner = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const reader = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const imports = { '@app/refs': 'export default { reduce(_state, tx) { return { ok: true, state: tx.payload }; }, query(state) { return state; } };' }
    const topics = { refs: { module: '@app/refs' } }
    const creator = { publicKey: owner.identity.publicKey, wrapKey: owner.wrapKey.publicKey, pqWrapKey: owner.pqWrapKey!.publicKey,
      reader: true, writer: true, administrator: true }
    const created = await createLogGenesis({ creator, privateLog: true, imports, topics })
    const source = await createApplicationSession({ device: owner, genesis: created.genesisBytes, casNodes: created.casNodes,
      epochKeys: new Map([[0, created.epoch0Key!]]) })
    let child: ApplicationSession | undefined, stranger: ApplicationSession | undefined
    try {
      await source.rotateEpoch({ newEpochKey: created.epoch0Key! })
      const bytes = new TextEncoder().encode('Original reader only')
      const attachment = await source.content.put(bytes)
      const box = await source.groups.seal('default', { secret: 'original group' })
      await source.submit({ updates: [{ topic: 'refs', input: { attachment: { ...attachment }, box: { ...box } } }], awaitMaterialized: true })
      const origin = await createLogGenesis({ creator, privateLog: false, imports, topics })
      const branch = await source.fork({ origin: origin.genesisBytes, casNodes: origin.casNodes })
      const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true,
        managedSigner: owner.identity, managedWrapKey: owner.wrapKey, managedPqWrapKey: owner.pqWrapKey! })
      child = await createApplicationSession({ device, genesis: branch.genesisBytes, casNodes: branch.casNodes })
      expect(child.genesis.privateLog).toBe(false)
      expect(child.hasEpochKey(0)).toBe(false)
      expect(await child.content.get(attachment)).toEqual(bytes)
      expect(await child.unseal(box)).toEqual({ secret: 'original group' })
      stranger = await createApplicationSession({ device: reader, genesis: branch.genesisBytes, casNodes: branch.casNodes })
      expect(stranger.topic('refs')).toMatchObject({ attachment: { id: attachment.id } })
      await expect(stranger.content.get(attachment)).rejects.toThrow('CONTENT_KEY_MISSING')
      await expect(stranger.unseal(box)).rejects.toThrow('GROUP_KEY_MISSING')
    } finally {
      await stranger?.close(); await child?.close(); await source.close()
    }
  })

  it('keeps opaque SQL cells readable for original recipients without granting source secrets to the child roster', async () => {
    const owner = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const newcomer = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: { publicKey: owner.identity.publicKey, wrapKey: owner.wrapKey.publicKey, pqWrapKey: owner.pqWrapKey!.publicKey,
        reader: true, writer: true, administrator: true, publisher: true },
      privateLog: true,
      topics: { db: { module: 'chronolog/sql' }, groups: { module: 'chronolog/groups', export: 'privateGroups' } },
    })
    const source = await createApplicationSession({ device: owner, genesis: created.genesisBytes, casNodes: created.casNodes,
      epochKeys: new Map([[0, created.epoch0Key!]]) })
    let child: ApplicationSession | undefined, guest: ApplicationSession | undefined
    try {
      await source.rotateEpoch({ newEpochKey: created.epoch0Key! })
      await source.groups.create({ registry: 'groups', id: 'vault', members: [owner.identity.publicKey] })
      const recipient = await source.sealFor([owner.identity.publicKey], { secret: 'recipient' })
      const privateGroup = await source.groups.seal('vault', { secret: 'private-group' }, { registry: 'groups' })
      const envelopeGroup = await source.groups.seal('default', { secret: 'envelope-group' })
      await (await source.command('db:migrate', { statements: ['CREATE TABLE docs (id TEXT PRIMARY KEY, recipient TEXT, private_group TEXT, envelope_group TEXT)'] })).materialized()
      await (await source.command('db:exec', { sql: 'INSERT INTO docs VALUES (?, ?, ?, ?)',
        params: ['row', JSON.stringify(recipient), JSON.stringify(privateGroup), JSON.stringify(envelopeGroup)] })).materialized()

      const branch = await source.fork({ mode: 'closed', label: 'sealed cells' })
      // Separate store: this child can only reopen source epochs from the
      // original recipient boxes retained by the signed branch origin.
      const childDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true,
        managedSigner: owner.identity, managedWrapKey: owner.wrapKey, managedPqWrapKey: owner.pqWrapKey! })
      child = await createApplicationSession({ device: childDevice, genesis: branch.genesisBytes, casNodes: branch.casNodes,
        epochKeys: new Map([[0, branch.epoch0Key!]]) })
      await child.initializeBranchKeys(branch.groupEpochKeys)
      const rows = ((await child.query('db', { sql: 'SELECT recipient, private_group, envelope_group FROM docs' })).value as { rows: JsonValue[][] }).rows
      expect(await child.groups.unsealRows(rows)).toEqual([[{ secret: 'recipient' }, { secret: 'private-group' }, { secret: 'envelope-group' }]])
      expect(child.keysState().groups.default!.epochs['0']!.scopeLogId).toBe(branch.logId)
      expect(child.keysState().groups.default!.epochs['0']!.keyCommitment).not.toBe(envelopeGroup.keyCommitment)

      await child.admitMember({ publicKey: newcomer.identity.publicKey, wrapKey: newcomer.wrapKey.publicKey,
        pqWrapKey: newcomer.pqWrapKey!.publicKey, reader: true, writer: true })
      guest = await createApplicationSession({ device: newcomer, genesis: branch.genesisBytes, casNodes: branch.casNodes })
      await guest.mergeFacts(await child.exportFacts())
      expect(guest.hasEpochKey(0)).toBe(true)
      expect(await guest.groups.unsealRows(rows)).toEqual([[null, null, null]])
      await expect(guest.unseal(recipient)).rejects.toThrow('SEALED_BOX_NOT_A_RECIPIENT')
      await expect(guest.unseal(envelopeGroup)).rejects.toThrow('GROUP_KEY_MISSING')

      // An explicit private-group grant is allowed and seals the old epoch
      // under its original scope, rather than silently relabeling its AAD.
      await child.groups.addMember('vault', newcomer.identity.publicKey, { registry: 'groups' })
      await guest.mergeFacts(await child.exportFacts())
      expect(await guest.unseal(privateGroup)).toEqual({ secret: 'private-group' })
      await child.groups.rotate('vault', { registry: 'groups' })
      const fresh = await child.groups.seal('vault', { secret: 'child-epoch' }, { registry: 'groups' })
      expect(fresh.logId).toBe(branch.logId)
      expect(fresh.epoch).toBe(1)
      expect(await child.unseal(privateGroup)).toEqual({ secret: 'private-group' })
      expect(await child.unseal(fresh)).toEqual({ secret: 'child-epoch' })
      await expect(child.unseal({ ...privateGroup, logId: branch.logId })).rejects.toThrow()
      await expect(child.unseal({ ...recipient, logId: branch.logId })).rejects.toThrow()
    } finally {
      await guest?.close(); await child?.close(); await source.close()
    }
  })
})
