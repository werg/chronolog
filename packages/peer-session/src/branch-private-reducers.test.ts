import { afterEach, describe, expect, it, vi } from 'vitest'
import { assertValidPrivateReducersConfig, assertValidReducersConfig, privateGroupTopic, type JsonValue, controlFamilyTopic, DEFAULT_KEY_GROUP } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { openApplicationDevice, type ApplicationDevice } from './device.js'
import { createLogGenesis, type CreatedLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import { openBranchInitialState, type CreatedLogBranch } from './branches.js'
import type { ApplicationSession } from './session.js'

const sessions: ApplicationSession[] = []
afterEach(async () => { for (const session of sessions.splice(0).reverse()) await session.close() })

const source = (marker: string) => `// ${marker}\nexport default {
  reduce(state, tx) { return { ok: true, state: { count: (state?.count || 0) + tx.payload.delta } }; },
  query(state) { return state; }
};`

async function open(created: CreatedLogGenesis, identity: ApplicationDevice): Promise<ApplicationSession> {
  const keys = (created as Partial<CreatedLogBranch>).groupEpochKeys
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true,
    managedSigner: identity.identity, managedWrapKey: identity.wrapKey,
  })
  const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes,
    ...(keys === undefined ? { epochKeys: new Map([[0, created.epoch0Key!]]) } : { groupEpochKeys: keys }),
  })
  sessions.push(session)
  return session
}

async function fixture() {
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const created = await createLogGenesis({ privateLog: true, enableBranches: true,
    creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true, publisher: true },
  })
  const parent = await open(created, device)
  await parent.rotateEpoch()
  const binding = await parent.updatePrivateReducers({ imports: { 'app/kept': source('kept-private-code'), 'app/omitted': source('omitted-private-code') },
    topics: { kept: { module: 'app/kept' }, omitted: { module: 'app/omitted' } },
  })
  expect((await binding.materialized()).outcome).toBe('accepted')
  const written = await parent.submit({ awaitMaterialized: true, updates: [{ topic: 'kept', input: { delta: 3 } }, { topic: 'omitted', input: { delta: 7 } }] })
  expect((await written.materialized()).outcome).toBe('accepted')
  return { device, created, parent }
}

describe('forks with encrypted reducer registries', () => {
  it('selects private bindings and seals without publishing names or copying omitted code', async () => {
    const { device, parent } = await fixture()
    expect((await (await parent.seal({ reducers: ['kept', 'omitted'] })).materialized()).outcome).toBe('accepted')
    const branch = await parent.fork({ topics: ['kept'] })
    const publicConfig = assertValidReducersConfig(branch.genesis.initialTopics.$reducers)
    expect(Object.keys(publicConfig.topics).every(topic => topic.startsWith('$'))).toBe(true)
    expect(Object.keys(publicConfig.imports).every(specifier => specifier.startsWith('chronolog/'))).toBe(true)
    const sourceConfig = assertValidPrivateReducersConfig(parent.topic(controlFamilyTopic('reducers', DEFAULT_KEY_GROUP)), publicConfig.imports, 'default')
    expect(branch.casNodes.some(node => node.hash === parseCasRef(sourceConfig.imports['app/kept']!) && node.partition === 'private')).toBe(true)
    expect(branch.casNodes.some(node => node.hash === parseCasRef(sourceConfig.imports['app/omitted']!))).toBe(false)
    for (const bytes of [branch.genesisBytes, ...branch.casNodes.filter(node => node.partition === 'public').map(node => node.bytes)]) {
      for (const text of ['app/kept', 'app/omitted', 'kept-private-code', 'omitted-private-code']) expect(Buffer.from(bytes).includes(text)).toBe(false)
    }
    const child = await open(branch, device)
    expect(child.topic('kept')).toEqual({ count: 3 })
    expect(child.topic('omitted')).toBeNull()
    expect(child.topic(controlFamilyTopic('seals', DEFAULT_KEY_GROUP))).toMatchObject({ reducers: { kept: true } })
    expect(JSON.stringify(child.topic(controlFamilyTopic('seals', DEFAULT_KEY_GROUP)))).not.toContain('omitted')
    await child.initializeBranchKeys(branch.groupEpochKeys)
    expect((await (await child.updatePrivateReducers({ imports: { 'app/kept': source('changed') } })).materialized()).rejectionCode).toBe('seal:reducer_locked')
    expect((await (await child.submit({ updates: [{ topic: 'kept', input: { delta: 2 } }], awaitMaterialized: true })).materialized()).outcome).toBe('accepted')
    expect(child.topic('kept')).toEqual({ count: 5 })
  })

  it('accepts a control-only destination and encrypted rewrite bindings for a clean fork', async () => {
    const { device, parent } = await fixture()
    const destination = await createLogGenesis({ privateLog: true, enableBranches: true,
      creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true },
    })
    const copied = await parent.fork({ origin: destination.genesis, casNodes: destination.casNodes, topics: ['kept'] })
    expect((await open(copied, device)).topic('kept')).toEqual({ count: 3 })
    const pub = assertValidReducersConfig(parent.topic('$reducers'))
    const config = assertValidPrivateReducersConfig(parent.topic(controlFamilyTopic('reducers', DEFAULT_KEY_GROUP)), pub.imports, 'default')
    const clean = await parent.fork({ origin: destination.genesis, casNodes: destination.casNodes, topics: [], rewrite: {
      [controlFamilyTopic('reducers', DEFAULT_KEY_GROUP)]: { ...config, topics: { kept: config.topics.kept! } } as unknown as JsonValue,
    } })
    const child = await open(clean, device)
    expect(child.topic('kept')).toBeNull()
    const inherited = assertValidPrivateReducersConfig(child.topic(controlFamilyTopic('reducers', DEFAULT_KEY_GROUP)), pub.imports, 'default')
    expect(Object.keys(inherited.topics)).toEqual(['kept'])
    expect(Object.keys(inherited.imports)).toEqual(['app/kept'])
    expect(clean.casNodes.some(node => node.hash === parseCasRef(config.imports['app/omitted']!))).toBe(false)
    await child.initializeBranchKeys(clean.groupEpochKeys)
    expect((await (await child.submit({ updates: [{ topic: 'kept', input: { delta: 2 } }], awaitMaterialized: true })).materialized()).outcome).toBe('accepted')
    expect(child.topic('kept')).toEqual({ count: 2 })
  })

  it('keeps subgroup metadata and selected execution state under subgroup keys', async () => {
    const { device, parent } = await fixture()
    const { groupId } = await parent.groups.create({ members: [device.identity.publicKey] })
    const topic = privateGroupTopic(groupId, 'vault')
    expect((await (await parent.updatePrivateReducers({ group: groupId, imports: { 'restricted/vault': source('restricted-private-code') }, topics: { [topic]: { module: 'restricted/vault' } } })).materialized()).outcome).toBe('accepted')
    expect((await (await parent.submit({ updates: [{ topic, input: { delta: 11 } }], awaitMaterialized: true })).materialized()).outcome).toBe('accepted')
    const branch = await parent.fork({ topics: [topic] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore(), scope: branch.logId })
    await cas.putManyVerified(branch.casNodes)
    const defaultOnly = await openBranchInitialState({ genesis: branch.genesis, cas, keys: (group, epoch) => group === 'default' && epoch === 0 ? [branch.groupEpochKeys.default!] : [] })
    expect(defaultOnly.topics[topic]).toBeUndefined()
    expect(defaultOnly.topics[controlFamilyTopic('reducers', groupId)]).toBeUndefined()
    const child = await open(branch, device)
    expect(child.topic(topic)).toEqual({ count: 11 })
    expect(child.topic('kept')).toBeNull()
    expect(child.topic(controlFamilyTopic('reducers', DEFAULT_KEY_GROUP))).toBeNull()
    await child.initializeBranchKeys(branch.groupEpochKeys)
    await child.followOperations(await parent.exportBranchOperations())
    expect(child.topic(topic)).toEqual({ count: 11 })
    await child.submit({ updates: [{ topic, input: { delta: 4 } }], awaitMaterialized: true })
    expect(child.topic(topic)).toEqual({ count: 15 })
    expect(child.partitionRoots()[groupId]).toBeDefined()
  })

  it('rejects the public follow preset before checkpoint/publication writes for hidden bindings', async () => {
    const { parent } = await fixture()
    const publication = vi.spyOn(ContentAddressedStore.prototype, 'beginPublication')
    const put = vi.spyOn(ContentAddressedStore.prototype, 'put')
    try {
      await expect(parent.fork({ topics: ['kept'], mode: 'open' })).rejects.toThrow('BRANCH_PRIVATE_FOLLOW_REQUIRES_TARGET_POLICY')
      expect(publication).not.toHaveBeenCalled()
      expect(put).not.toHaveBeenCalled()
    } finally { publication.mockRestore(); put.mockRestore() }
    const pub = assertValidReducersConfig(parent.topic('$reducers'))
    expect(pub.topics.kept).toBeUndefined()
    expect(JSON.stringify(parent.topic('$admission'))).not.toContain('kept')
  })

  it('removes private bindings without listing their names or transferring their code', async () => {
    const { device, parent } = await fixture()
    await parent.seal({ reducers: ['kept', 'omitted'] })
    const branch = await parent.fork({ removeTopics: ['omitted'] })
    expect(Buffer.from(branch.genesisBytes).includes('omitted')).toBe(false)
    const pub = assertValidReducersConfig(parent.topic('$reducers'))
    const config = assertValidPrivateReducersConfig(parent.topic(controlFamilyTopic('reducers', DEFAULT_KEY_GROUP)), pub.imports, 'default')
    expect(branch.casNodes.some(node => node.hash === parseCasRef(config.imports['app/omitted']!))).toBe(false)
    const child = await open(branch, device)
    expect(child.topic('omitted')).toBeNull()
    expect(child.topic(controlFamilyTopic('seals', DEFAULT_KEY_GROUP))).toEqual({ reducers: { kept: true }, paths: {} })
  })

  it('keeps omitted private names out of an explicitly public destination', async () => {
    const { device, parent } = await fixture()
    const destination = await createLogGenesis({ privateLog: false, enableBranches: true,
      creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true },
    })
    const branch = await parent.fork({ origin: destination.genesis, casNodes: destination.casNodes, topics: [], removeTopics: ['omitted'] })
    expect(branch.genesis.privateLog).toBe(false)
    expect(Buffer.from(branch.genesisBytes).includes('omitted')).toBe(false)
    for (const bytes of [branch.genesisBytes, ...branch.casNodes.filter(node => node.partition === 'public').map(node => node.bytes)]) {
      for (const marker of ['app/omitted', 'omitted-private-code']) expect(Buffer.from(bytes).includes(marker)).toBe(false)
    }
    const pub = assertValidReducersConfig(parent.topic('$reducers'))
    const config = assertValidPrivateReducersConfig(parent.topic(controlFamilyTopic('reducers', DEFAULT_KEY_GROUP)), pub.imports, 'default')
    expect(branch.casNodes.some(node => node.hash === parseCasRef(config.imports['app/omitted']!))).toBe(false)
  })
})
