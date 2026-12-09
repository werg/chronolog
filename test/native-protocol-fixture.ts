import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { arch, platform } from 'node:process'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createApplicationSession, createLogGenesis, openApplicationDevice, type ApplicationSession } from '@chronolog/peer-session'
import { consensusContractId } from '@chronolog/authority/settlement'
import { NativeBytesStore } from '@chronolog/records/native'
import { attachConsensusDriver, type SessionConsensusDriver } from '../packages/peer-session/src/consensus-driver.js'
import type { ProtocolEngineFactory, ProtocolEngineManifest, ProtocolEngineProfile } from '../packages/materializer/src/protocol-engine.js'
import { PROTOCOL_ENGINE_MANIFESTS } from '../packages/materializer/src/protocol-artifacts.generated.js'

/**
 * The pinned engine manifest with this machine's native target pinned to the binary built here.
 * The WASI reactor is checked in and reproducible, so its pin stays; a native binary differs per
 * toolchain and linker, so tests pin the one `pnpm test:protocols` just built.
 */
export async function builtProtocolManifest(profile: ProtocolEngineProfile, binaryPath: string): Promise<ProtocolEngineManifest> {
  const pinned = PROTOCOL_ENGINE_MANIFESTS[profile === 'raft-cft' ? 'raft' : 'bft']
  const sha256 = createHash('sha256').update(await readFile(binaryPath)).digest('hex')
  return { ...pinned, artifacts: { ...pinned.artifacts, [`native-${platform}-${arch}`]: sha256 } }
}

const source = `import {defineReducer} from 'chronolog/reducer'; export default defineReducer({initialState:[],
 commands:{add:{input:{type:'integer'},run(state,value){return [...state,value];}}},
 queries:{values:{input:{type:'null'},run(state){return state;}}}});`
export async function nativeProtocolFixture(setup: { readonly members: number; readonly profile: ProtocolEngineProfile; readonly engines: readonly ProtocolEngineFactory[];
  readonly privateLog?: boolean; readonly blind?: readonly number[]; readonly committee?: readonly number[]; readonly cleanup: (cleanup: () => Promise<void>) => void }) {
  const directory = await mkdtemp(join(tmpdir(), 'chronolog-session-consensus-'))
  const identities = await Promise.all(Array.from({ length: setup.members }, async (_, index) => {
    const path = join(directory, 'peer-' + index + '.sqlite'), store = await NativeBytesStore.open(path), device = await openApplicationDevice({ store, create: true })
    return { path, store, device }
  }))
  identities.sort((a, b) => a.device.identity.publicKey.localeCompare(b.device.identity.publicKey))
  const members = identities.map(value => value.device.identity.publicKey), engine = setup.engines[0]!
  const committee = (setup.committee ?? members.map((_, index) => index)).map(index => members[index]!), count = committee.length
  const threshold = setup.profile === 'raft-cft' ? Math.floor(count / 2) + 1 : Math.floor(2 * count / 3) + 1
  const faults = setup.profile === 'raft-cft' ? Math.floor((count - 1) / 2) : Math.floor((count - 1) / 3)
  const genesis = await createLogGenesis({ privateLog: setup.privateLog ?? false, executionEnvironment: 'on-log',
    creator: { publicKey: members[0]!, wrapKey: identities[0]!.device.wrapKey.publicKey, administrator: true, writer: true, reader: true },
    members: identities.slice(1).map((row, index) => ({ publicKey: row.device.identity.publicKey, wrapKey: row.device.wrapKey.publicKey, reader: !setup.blind?.includes(index + 1), writer: false })),
    consensus: { partition: 'log', members: committee, threshold, driver: { profile: setup.profile, engine: engine.id, faults } },
    imports: { 'app/value': source }, topics: { values: { module: 'app/value' } } })
  const sessions: ApplicationSession[] = [], drivers: SessionConsensusDriver[] = []
  setup.cleanup(async () => { for (const driver of drivers) driver.close(); for (const session of sessions) await session.close(); for (const row of identities) { await row.device.close(); await row.store.close() } await rm(directory, { recursive: true, force: true }) })
  const openSession = (index: number) => createApplicationSession({ device: identities[index]!.device, genesis: genesis.genesisBytes,
    casNodes: genesis.casNodes, ...(setup.blind?.includes(index) ? { blindHostMode: true } : {}), ...(setup.privateLog && !setup.blind?.includes(index) ? { epochKeys: new Map([[0, genesis.epoch0Key!]]) } : {}) })
  for (let index = 0; index < setup.members; index++) {
    const session = await openSession(index); sessions.push(session)
    drivers.push(await attachConsensusDriver(session, { engine: setup.engines[index]!, signingKey: identities[index]!.device.identity.privateKey,
      store: identities[index]!.store, owner: 'driver-' + index, expectedFence: 0, create: true }))
  }
  const syncFacts = async (from = 0, targets = sessions.map((_, index) => index)) => {
    for (const to of targets) if (to !== from) await sessions[to]!.mergeFacts(await sessions[from]!.exportFacts({ includePrivateCas: !setup.blind?.includes(to) }))
  }
  const syncCas = async (from: number, to: number) => {
    const { casNodes } = await sessions[from]!.exportFacts({ includePrivateCas: !setup.blind?.includes(to) })
    await sessions[to]!.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes, retentions: [], evidence: [] })
  }
  const committees = new Map<string, readonly string[]>()
  const pump = async (online = drivers.map((_, index) => index), copyCas = true) => {
    for (let round = 0; round < 256; round++) {
      let delivered = 0
      for (const session of sessions) { const authority = session.admission.consensus(); if (authority !== null) committees.set(consensusContractId(authority.contract), (authority.contract.config as { members: readonly string[] }).members) }
      for (const from of online) for (const wire of await drivers[from]!.outbound()) {
        const audience = wire.message.kind === 'settlement' ? members : committees.get(wire.message.contract) ?? members
        const targets = wire.message.recipient === null ? audience.map(member => members.indexOf(member)).filter(index => index >= 0 && index !== from) : [members.indexOf(wire.message.recipient)]
        let complete = true
        for (const to of targets) {
          if (!online.includes(to)) { complete = false; continue }
          if (copyCas) await syncCas(from, to)
          const result = await drivers[to]!.receive(wire)
          if (result.kind !== 'received' && result.kind !== 'retired' && result.kind !== 'invalid') complete = false
        }
        if (complete) { await drivers[from]!.acknowledge(wire); delivered++ }
      }
      for (const index of online) await drivers[index]!.poll()
      if (delivered === 0) return
    }
    throw new Error('test:network-did-not-quiesce')
  }
  const command = async (value: number, timestamp = value) => {
    const operation = await sessions[0]!.command('values:add', value, { operationId: 'request-' + timestamp, authorTimestampMs: BigInt(timestamp) })
    await operation.materialized(); return operation
  }
  const values = async (index: number) => {
    const result = await sessions[index]!.settledReadView()
    if (result.kind !== 'settled') throw new Error(JSON.stringify(result))
    try { return await result.capture.view.query('values', { query: 'values', arguments: null }) }
    finally { result.capture.release() }
  }
  const reopen = async (index: number) => {
    const fence = drivers[index]!.fence
    drivers[index]!.close(); await sessions[index]!.close(); await identities[index]!.device.close(); await identities[index]!.store.close()
    const row = identities[index]!, store = await NativeBytesStore.open(row.path), device = await openApplicationDevice({ store })
    identities[index] = { path: row.path, store, device }; sessions[index] = await openSession(index)
    drivers[index] = await attachConsensusDriver(sessions[index], { engine: setup.engines[index]!, signingKey: device.identity.privateKey, store, owner: 'reopened-' + index, expectedFence: fence })
  }
  return { directory, identities, sessions, drivers, members, genesis, syncFacts, syncCas, pump, command, values, reopen }
}
