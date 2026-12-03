import { afterEach, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { decodeOperationCore, decodeSignedOperation } from '@chronolog/protocol'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice, type ApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'
import type { ApplicationOperation } from './operation.js'

const sessions: ApplicationSession[] = [], devices: ApplicationDevice[] = []
afterEach(async () => {
  for (const session of sessions.splice(0).reverse()) await session.close()
  for (const device of devices.splice(0).reverse()) await device.close()
})

async function device(): Promise<ApplicationDevice> {
  const created = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  devices.push(created)
  return created
}

async function open(): Promise<ApplicationSession> {
  const owner = await device()
  const genesis = await createLogGenesis({ privateLog: false,
    creator: { publicKey: owner.identity.publicKey, wrapKey: owner.wrapKey.publicKey, reader: true, writer: true, administrator: true },
    topics: { $devices: { module: 'chronolog/device-grants' }, $observations: { module: 'chronolog/observations' }, $exports: { module: 'chronolog/exports' } },
  })
  const session = await createApplicationSession({ device: owner, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })
  sessions.push(session)
  return session
}

it('retains explicit operation identities and timestamps for every observation control method that returns an operation', async () => {
  const source = await open(), target = await open(), member = await device()
  const check = async (session: ApplicationSession, name: string,
    invoke: (options: { readonly operationId: string; readonly authorTimestampMs: bigint }) => Promise<ApplicationOperation>): Promise<void> => {
    // Explicit stamps must follow their control prerequisites; wall-clock ties would test
    // backdated reducer installation instead of preservation of the caller's chosen stamp.
    const authorTimestampMs = (await session.exportFacts()).publicOps.reduce((next, raw) => {
      const after = decodeOperationCore(decodeSignedOperation(raw).coreBytes).authorTimestampMs + 1n
      return after > next ? after : next
    }, 1n)
    const options = { operationId: 'observation-' + name, authorTimestampMs }
    const operation = await invoke(options)
    expect(await operation.materialized(), name).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    const info = await operation.inspect()
    expect(info).toMatchObject({ operationId: options.operationId, authorTimestampMs: String(options.authorTimestampMs), stored: true })
    expect((await session.operations.get(options.operationId))?.id).toBe(operation.id)
    expect((await session.operations.retry(options.operationId)).id).toBe(operation.id)
  }
  await check(target, 'trust', options => target.observations.trustDevices({ source: source.logId,
    policy: { topic: '$devices', writer: true } }, options))
  const grant = await source.observations.authorizeDevice({ target: target.logId,
    publicKey: member.identity.publicKey, wrapKey: member.wrapKey.publicKey, generation: '12'.repeat(16) })
  await check(target, 'admit', options => target.observations.admitDevice({ packet: grant.packet,
    source: source.logId, generation: grant.generation, publicKey: member.identity.publicKey, wrapKey: member.wrapKey.publicKey }, options))
  expect(target.isMember(member.identity.publicKey)).toBe(true)
  const projection = { kind: 'query' as const, topic: '$devices', input: { generation: grant.generation } }
  await check(target, 'connect', options => target.observations.connect({ name: 'member', source: source.logId, projection }, options))
  await check(target, 'disconnect', options => target.observations.disconnect('member', options))
  await check(source, 'define', options => source.observations.defineExport({ name: 'member', projection,
    recipients: [target.logId], disclosure: 'full-replay' }, options))
  await check(source, 'withdraw', options => source.observations.withdrawExport('member', options))
  await check(source, 'revoke', options => source.observations.revokeDevice(grant.generation, options))
})
