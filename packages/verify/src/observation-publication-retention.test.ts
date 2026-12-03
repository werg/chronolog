import { readFile } from 'node:fs/promises'
import { afterEach, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore, decodeCasNode, parseCasRef, type BytesStoreCondition, type BytesStoreMutation, type BytesStoreWriteOptions } from '@chronolog/records'
import { createApplicationSession, createLogGenesis, openApplicationDevice, type ApplicationDevice, type ApplicationSession } from '@chronolog/peer-session'
import { observationId, putObservationCertificate, type ProofObservationCertificate } from '../../materializer/src/observations.js'
import { observationDisclosureId } from '../../materializer/src/observation-disclosure.js'
import { DEVICE_REGISTRY_VERIFIER_CAS_REF } from '../../materializer/src/device-registry-proof-artifact.js'
import { putDeviceRegistryProjectionProof } from '../../materializer/src/device-registry-proof-cas.js'
import type { DeviceRegistryProjection } from '../../materializer/src/device-registry-proof.js'
import type { ObservationPacket } from '../../peer-session/src/observations.js'

const sessions: ApplicationSession[] = [], devices: ApplicationDevice[] = []
afterEach(async () => {
  for (const session of sessions.splice(0).reverse()) await session.close()
  for (const device of devices.splice(0).reverse()) await device.close()
})

/** A different CAS helper collects after the actual backend commit, before its writer resumes. */
class CollectingStore extends MemoryBytesStore {
  collectAfter: ((change: BytesStoreMutation) => boolean) | null = null
  collections = 0
  override async conditionalBatch(condition: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
    const changed = await super.conditionalBatch(condition, changes, options)
    if (changed && this.collectAfter !== null && changes.some(this.collectAfter)) {
      this.collectAfter = null
      this.collections++
      await this.collect()
    }
    return changed
  }
  async collect() {
    const sibling = new ContentAddressedStore({ store: this })
    sibling.markPartial()
    return sibling.collectGarbage([])
  }
  async publicationOwners() {
    return (await new ContentAddressedStore({ store: this }).retention.snapshot()).owners
      .filter(owner => owner.owner.endsWith('/publication') || owner.parent?.endsWith('/publication'))
  }
}

async function open(store = new CollectingStore(), registry = false) {
  const device = await openApplicationDevice({ store, create: true })
  devices.push(device)
  const origin = await createLogGenesis({ privateLog: false, creator: { publicKey: device.identity.publicKey },
    ...(registry ? { imports: { registry: 'export default { reduce(_state, tx) { return { ok: true, state: tx.payload }; } };' },
      topics: { $registry: { module: 'registry', initialState: { active: false } } } } : {}),
  })
  const session = await createApplicationSession({ device, genesis: origin.genesisBytes, casNodes: origin.casNodes })
  sessions.push(session)
  return { store, session, origin }
}

const projection = { kind: 'json-path' as const, topic: '$registry', path: ['active'] }

async function replaySource() {
  const source = await open(undefined, true)
  await source.session.submit({ visibility: 'public', awaitMaterialized: true,
    updates: [{ topic: '$registry', input: { active: true } }] })
  return source
}

function collectOnPacketImport(store: CollectingStore, packet: ObservationPacket) {
  const keys = new Set(packet.casNodes.map(node => `cas/pub/${node.hash}`))
  store.collectAfter = change => change.value !== null && keys.has(change.key)
}

it.each(['verify', 'receive'] as const)('holds a genuine replay packet through %s and releases transient ownership', async method => {
  const source = await replaySource(), target = await open()
  if (method === 'receive') await target.session.observations.connect({ name: 'active', source: source.session.logId, projection })
  const packet = await source.session.observations.export(projection)
  collectOnPacketImport(target.store, packet)
  const verified = await target.session.observations[method](packet)
  expect(target.store.collections).toBe(1)
  expect(verified.certificate.result).toEqual({ present: true, value: true })
  expect(verified.assurance).toBe('replayed-from-genesis')
  expect(await target.store.publicationOwners()).toEqual([])
  await target.store.collect()
  const cold = new ContentAddressedStore({ store: target.store })
  if (method === 'verify') {
    expect(await cold.get(parseCasRef(verified.id), 'public')).toBeNull()
  } else {
    expect(await cold.get(parseCasRef(verified.id), 'public')).not.toBeNull()
    await target.session.close()
    const reopenedDevice = await openApplicationDevice({ store: target.store })
    devices.push(reopenedDevice)
    const reopened = await createApplicationSession({ device: reopenedDevice, genesis: target.origin.genesisBytes })
    sessions.push(reopened)
    expect(await reopened.observations.get('active')).toMatchObject({ status: 'verified', result: { value: true } })
  }
}, 45_000)

it.each(['export', 'share'] as const)('keeps %s output alive through packet copying and then permits collection', async method => {
  const source = await replaySource(), target = await open()
  if (method === 'share') await source.session.observations.defineExport({ name: 'active', projection,
    recipients: [target.session.logId], disclosure: 'full-replay' })
  source.store.collectAfter = change => {
    if (!change.key.startsWith('cas/pub/') || change.value === null) return false
    return new TextDecoder().decode(decodeCasNode(change.value).bytes).includes('"chronolog-observation/v1"')
  }
  const packet = method === 'export' ? await source.session.observations.export(projection)
    : await source.session.observations.share('active', target.session.logId)
  expect(source.store.collections).toBe(1)
  expect(await source.store.publicationOwners()).toEqual([])
  await source.store.collect()
  const root = packet.disclosure === undefined ? observationId(packet.certificate) : observationDisclosureId(packet.disclosure)
  expect(await new ContentAddressedStore({ store: source.store }).get(parseCasRef(root), 'public')).toBeNull()
  // The returned packet owns complete bytes even after the producer's transient graph is gone.
  const verified = await target.session.observations.receive(packet)
  expect(verified.certificate.result).toEqual({ present: true, value: true })
}, 45_000)

it('releases an invalid verified-statement attempt without retaining its imported graph or granting evidence', async () => {
  const source = await replaySource(), target = await open()
  const packet = await source.session.observations.export(projection)
  const invalid: ObservationPacket = { ...packet, certificate: { ...packet.certificate, result: { present: true, value: false } } }
  collectOnPacketImport(target.store, packet)
  await expect(target.session.observations.receive(invalid)).rejects.toThrow('OBSERVATION_STATEMENT_MISMATCH')
  expect(target.store.collections).toBe(1)
  expect(await target.store.publicationOwners()).toEqual([])
  await target.store.collect()
  const cold = new ContentAddressedStore({ store: target.store })
  expect(await cold.get(parseCasRef(observationId(invalid.certificate)), 'public')).toBeNull()
  expect(await cold.get(parseCasRef(observationId(packet.certificate)), 'public')).toBeNull()
  expect((await target.session.exportFacts()).evidence).toEqual([])
}, 45_000)

it('verifies a real qualified succinct STARK while sibling collection runs during its import', async () => {
  const target = await open(), cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const root = new URL('../../../', import.meta.url)
  const bytes = async (path: string) => new Uint8Array(await readFile(new URL(path, root)))
  const receipt = await bytes('proofs/device-registry/fixtures/receipt.bin')
  const journal = await bytes('proofs/device-registry/fixtures/journal.json')
  const statement = JSON.parse(new TextDecoder().decode(journal)) as DeviceRegistryProjection
  expect(statement).toEqual(JSON.parse(new TextDecoder().decode(await bytes('proofs/device-registry/fixtures/expected.json'))))
  expect(statement.valid).toBe(true)
  expect(`cas:sha256-${await cas.put(await bytes('packages/materializer/assets/device-registry-verifier.wasm'), [], 'public')}`).toBe(DEVICE_REGISTRY_VERIFIER_CAS_REF)
  const proof = await putDeviceRegistryProjectionProof(cas, { receipt, journal })
  const certificate: ProofObservationCertificate = { format: 'chronolog-observation/v1', source: statement.source,
    projection: { kind: 'device-authorized', target: statement.target, publicKey: statement.publicKey, wrapKey: statement.wrapKey },
    coverage: statement.coverage, result: { present: true, value: statement.valid },
    proof: { profile: 'risc0-device-registry/v2', ...proof, verifierRef: DEVICE_REGISTRY_VERIFIER_CAS_REF } }
  const ref = await putObservationCertificate(cas, certificate)
  const packet: ObservationPacket = { certificate, casNodes: await cas.collectSubgraph([parseCasRef(ref)], { allowedPartition: 'public' }) }
  collectOnPacketImport(target.store, packet)
  expect(await target.session.observations.verify(packet)).toMatchObject({ id: ref, assurance: 'proved-from-genesis', certificate })
  expect(target.store.collections).toBe(1)
  expect(await target.store.publicationOwners()).toEqual([])
  await target.store.collect()
  expect(await new ContentAddressedStore({ store: target.store }).get(parseCasRef(ref), 'public')).toBeNull()
}, 45_000)
