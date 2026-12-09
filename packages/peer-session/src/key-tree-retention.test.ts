import { expect, it } from 'vitest'
import { createSigningIdentity } from '@chronolog/authority'
import { KEY_BOX_SUITE_MLKEM, readKeyTreeFromCas } from '@chronolog/crypto'
import { CAS_COMPRESSED_MAX_PLAIN_BYTES, ContentAddressedStore, decodeCasBody, decodeCasNode, MemoryBytesStore, parseCasRef, type BytesStoreCondition, type BytesStoreMutation, type BytesStoreWriteOptions } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import { keyedMapGet } from '@chronolog/protocol'
import { readLockboxFromSet, resolveGrantedBox } from './lockbox-set.js'

function treeMutation(change: BytesStoreMutation): boolean {
  if (!change.key.startsWith('cas/pub/') || change.value === null) return false
  const bytes = decodeCasNode(decodeCasBody(change.value, CAS_COMPRESSED_MAX_PLAIN_BYTES)).bytes
  if (bytes[0] !== 123) return false
  const value = JSON.parse(new TextDecoder().decode(bytes)) as { readonly format?: unknown }
  return typeof value.format === 'string' && value.format.startsWith('chronolog-keytree-')
}

it('retains tree rotation, admission and removal chunks while another instance collects before their signed reference exists', async () => {
  class CollectingStore extends MemoryBytesStore {
    armed = false
    interruptedWrites = 0
    override async conditionalBatch(check: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
      const committed = await super.conditionalBatch(check, changes, options)
      if (committed && this.armed && changes.some(treeMutation)) {
        this.interruptedWrites++
        const collector = new ContentAddressedStore({ store: this })
        collector.markPartial()
        await collector.collectGarbage([])
      }
      return committed
    }
  }
  const store = new CollectingStore(), owner = await openApplicationDevice({ store, create: true })
  const member = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const created = await createLogGenesis({
    creator: { publicKey: owner.identity.publicKey, wrapKey: owner.wrapKey.publicKey, reader: true, writer: true, administrator: true },
    privateLog: true, keysPolicy: { distribution: 'tree' }, topics: {},
  })
  const session = await createApplicationSession({ device: owner, genesis: created.genesisBytes, casNodes: created.casNodes,
    epochKeys: new Map([[0, created.epoch0Key!]]) })
  let closed = false
  try {
    const roots = new Set<string>()
    const captureRoots = (): void => {
      for (const state of Object.values(session.keysState().groups)) {
        for (const epoch of Object.values(state.epochs)) if (epoch.treeRef !== undefined) roots.add(parseCasRef(epoch.treeRef))
      }
    }
    store.armed = true
    const rotation = await session.rotateTreeEpoch()
    expect(await rotation.operation.materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    captureRoots()
    const admission = await session.admitMember({ publicKey: member.identity.publicKey, wrapKey: member.wrapKey.publicKey, history: 'from-join' })
    expect(await admission.materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    captureRoots()
    const removal = await session.removeMember(member.identity.publicKey)
    expect(await removal.materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    captureRoots()
    const group = await session.groups.create({ members: [owner.identity.publicKey], distribution: 'tree' })
    expect(await group.operation.materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    captureRoots()
    // Linked rotations compact old epoch headers; signed input ownership must still retain
    // those earlier tree graphs even after the current $keys state no longer names them.
    expect(roots.size).toBeGreaterThanOrEqual(4)
    expect(store.interruptedWrites).toBeGreaterThanOrEqual(8)
    store.armed = false
    await session.close(); closed = true
    const cold = new ContentAddressedStore({ store })
    cold.markPartial()
    await cold.collectGarbage([])
    for (const root of roots) {
      const tree = await readKeyTreeFromCas(root, async hash => (await cold.get(hash, 'public'))?.bytes ?? null)
      expect(tree.ok).toBe(true)
    }
    expect((await cold.retention.snapshot()).owners.some(item => item.owner.endsWith('/publication'))).toBe(false)
  } finally {
    store.armed = false
    if (!closed) await session.close()
    await owner.close(); await member.close()
  }
})

it('retains large flat lockbox sets and grant manifests before signed publication and after close', async () => {
  class CollectingStore extends MemoryBytesStore {
    armed = false
    formats = new Set<string>()
    override async conditionalBatch(check: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
      const committed = await super.conditionalBatch(check, changes, options)
      if (!committed || !this.armed) return committed
      let written = false
      for (const change of changes) {
        if (!change.key.startsWith('cas/pub/') || change.value === null) continue
        const bytes = decodeCasNode(decodeCasBody(change.value, CAS_COMPRESSED_MAX_PLAIN_BYTES)).bytes
        if (bytes[0] !== 123) continue
        const value = JSON.parse(new TextDecoder().decode(bytes)) as { readonly format?: unknown }
        if (typeof value.format !== 'string' || !value.format.startsWith('chronolog-lockbox')) continue
        this.formats.add(value.format)
        written = true
      }
      if (written) {
        const collector = new ContentAddressedStore({ store: this })
        collector.markPartial()
        await collector.collectGarbage([])
      }
      return committed
    }
  }
  const store = new CollectingStore(), owner = await openApplicationDevice({ store, create: true })
  const newcomer = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const wrap = { wrapKey: owner.wrapKey.publicKey }
  // Distinct valid signing identities reuse one test wrapping key: enough holders to exercise
  // both CAS representations without creating dozens of otherwise unused devices.
  const members = await Promise.all(Array.from({ length: 64 }, async () => ({
    publicKey: (await createSigningIdentity()).publicKey, ...wrap, reader: true, writer: false,
  })))
  const created = await createLogGenesis({
    creator: { publicKey: owner.identity.publicKey, ...wrap, reader: true, writer: true, administrator: true },
    members, privateLog: true, keysPolicy: { distribution: 'flat', minSuite: KEY_BOX_SUITE_MLKEM }, topics: {},
  })
  const session = await createApplicationSession({ device: owner, genesis: created.genesisBytes, casNodes: created.casNodes,
    epochKeys: new Map([[0, created.epoch0Key!]]) })
  let closed = false
  try {
    store.armed = true
    const rotation = await session.rotateEpoch({ mode: 'flat' })
    expect((await rotation.operation.materialized()).outcome).toBe('accepted')
    const admission = await session.admitMember({ publicKey: newcomer.identity.publicKey, wrapKey: newcomer.wrapKey.publicKey,
      history: 'visible' })
    expect((await admission.materialized()).outcome).toBe('accepted')
    const epoch = session.keysState().groups.default!.epochs[String(rotation.epoch)]!
    expect(epoch.boxesRef).toBeDefined()
    const grant = keyedMapGet(epoch.boxes, newcomer.identity.publicKey)
    expect(grant).toHaveProperty('ref')
    expect([...store.formats].sort()).toEqual(['chronolog-lockbox-grant/v1', 'chronolog-lockbox-set/v1', 'chronolog-lockboxes/v1'])
    store.armed = false
    await session.close(); closed = true
    const cold = new ContentAddressedStore({ store })
    cold.markPartial()
    await cold.collectGarbage([])
    const get = async (hash: string): Promise<Uint8Array | null> => (await cold.get(hash, 'public'))?.bytes ?? null
    expect(await readLockboxFromSet(epoch.boxesRef!, owner.identity.publicKey, get)).toMatchObject({ box: { suite: KEY_BOX_SUITE_MLKEM } })
    expect(await resolveGrantedBox(grant, rotation.epoch, get)).toMatchObject({ box: { suite: KEY_BOX_SUITE_MLKEM } })
    expect((await cold.retention.snapshot()).owners.some(item => item.owner.endsWith('/publication'))).toBe(false)
  } finally {
    store.armed = false
    if (!closed) await session.close()
    await owner.close(); await newcomer.close()
  }
})
