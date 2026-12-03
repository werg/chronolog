import { mkdir, writeFile } from 'node:fs/promises'
import { bytesToHex } from '@chronolog/canonical'
import { encodeLogGenesis, generateSigningKeyPair, genesisLogId, operationIdDigest, signOperationCore, type OperationCore, type SignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createDeviceRegistryGenesis } from '../packages/materializer/src/std/device-registry.js'
import { createReplayCheckpoint } from '../packages/materializer/src/replay-derivation.js'

const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
const dir = new URL('../proofs/device-registry/fixtures/', import.meta.url)
await mkdir(dir, { recursive: true })
const template = await createDeviceRegistryGenesis({ cas, administrator: '00'.repeat(1952), salt: new Uint8Array(16) })
await writeFile(new URL('template-genesis.cbor', dir), encodeLogGenesis(template))
const administrator = await generateSigningKeyPair()
const genesis = await createDeviceRegistryGenesis({ cas, administrator: bytesToHex(administrator.publicKeyBytes), salt: new Uint8Array(16).fill(41) })
const target = 'ab'.repeat(32), publicKey = 'cd'.repeat(1952), wrapKey = 'ef'.repeat(1216)
const signed = new Map<string, SignedOperation>()
const inputs = []
for (const [time, author, pk] of [[2, administrator, publicKey]] as const) {
  const core: OperationCore = { version: 1, logId: genesisLogId(genesis), author: author.publicKeyBytes,
    operationId: `add-${time}`, authorTimestampMs: BigInt(time), nonce: new Uint8Array(16).fill(time), visibility: 'public',
    updates: [{ topic: 'devices', input: { action: 'add', target, publicKey: pk, wrapKey } }] }
  const opId = operationIdDigest(core)
  signed.set(bytesToHex(opId), await signOperationCore(core, author.privateKey))
  inputs.push({ core, opId })
}
const checkpoint = await createReplayCheckpoint({ genesis, cas, inputs, signedOperation: async id => signed.get(id) ?? null })
const devices = checkpoint.cache.topics.devices as Record<string, string>
if (devices[`${target}:${publicKey}`] !== wrapKey || Object.keys(devices).length !== 1) throw new Error('PROFILE_REPLAY_PARITY_FAILED')
await writeFile(new URL('witness.json', dir), `${JSON.stringify({ genesis: [...encodeLogGenesis(genesis)], operations: [...signed.values()].map(s => ({ core: [...s.coreBytes], signature: [...s.signature] })), target, publicKey, wrapKey })}\n`)
await writeFile(new URL('expected.json', dir), `${JSON.stringify({ format: 'chronolog-device-registry-projection/v2', source: bytesToHex(genesisLogId(genesis)), target, publicKey, wrapKey, coverage: [...signed.keys()].sort(), valid: true })}\n`)
console.log(`Created signed Chronolog fixture: ${signed.size} operations, one authorized device; full replay matched.`)
