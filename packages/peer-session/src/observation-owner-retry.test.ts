import { MessageChannel } from 'node:worker_threads'
import { afterEach, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { decodeOperationCore, decodeSignedOperation } from '@chronolog/protocol'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import { createApplicationOwner } from './session-owner.js'
import { connectApplicationOwner, WorkerApplicationOperation } from './worker-application.js'
import type { ApplicationWorkerEndpoint } from './worker-transport.js'

const closes: Array<() => Promise<void>> = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close() })

async function fixture() {
  const store = new MemoryBytesStore()
  const device = await openApplicationDevice({store, create:true})
  const created = await createLogGenesis({privateLog:false,
    creator:{publicKey:device.identity.publicKey,wrapKey:device.wrapKey.publicKey,reader:true,writer:true,administrator:true}})
  let first = true
  const open = async () => {
    const active = first ? device : await openApplicationDevice({store})
    first = false
    const session = await createApplicationSession({device:active,genesis:created.genesisBytes,casNodes:created.casNodes})
    const owner = createApplicationOwner(session), channel = new MessageChannel()
    owner.attach(channel.port1 as unknown as ApplicationWorkerEndpoint)
    const client = await connectApplicationOwner(channel.port2 as unknown as ApplicationWorkerEndpoint,{applicationId:created.logId})
    const close = async () => { await client.detach(); await owner.close() }
    closes.push(close)
    return {session,client,close}
  }
  return {created,open}
}

it('preserves all observation authoring IDs through an owner and retains grant intent across concurrent retries, restart and revocation', async () => {
  const sourceFixture = await fixture(), targetFixture = await fixture()
  let source = await sourceFixture.open()
  const target = await targetFixture.open()
  const newcomer = await openApplicationDevice({store:new MemoryBytesStore(),create:true})
  closes.push(async () => { await newcomer.close() })
  const input = {target:targetFixture.created.logId,publicKey:newcomer.identity.publicKey,wrapKey:newcomer.wrapKey.publicKey}
  const options = {operationId:'owner-grant:' + 'g'.repeat(500),authorTimestampMs:10n}
  const [grant, retry] = await Promise.all([
    source.client.observations.authorizeDevice(input,options),
    source.client.observations.authorizeDevice(input,options),
  ])
  expect(grant.operation).toBeInstanceOf(WorkerApplicationOperation)
  expect(retry.operation.id).toBe(grant.operation.id)
  expect(retry.generation).toBe(grant.generation)
  expect(grant.packet.certificate.result.value).toMatchObject({...input,generation:grant.generation})
  const issuedFacts = await source.client.exportFacts()
  const cores = issuedFacts.publicOps.map(bytes => decodeOperationCore(decodeSignedOperation(bytes).coreBytes))
  expect(cores).toHaveLength(4)
  expect(cores.some(core => core.operationId === options.operationId)).toBe(true)
  expect(new Set(cores.map(core => core.operationId)).size).toBe(4)
  expect(cores.every(core => core.operationId.length <= 512)).toBe(true)
  expect(cores.map(core => core.authorTimestampMs).sort((a,b) => a < b ? -1 : a > b ? 1 : 0)).toEqual([9n,10n,11n,12n])

  const repeat = async (id:string, run:() => Promise<WorkerApplicationOperation>) => {
    const first = await run(), second = await run()
    expect(first).toBeInstanceOf(WorkerApplicationOperation)
    expect(second.id).toBe(first.id)
    expect(first.operationId).toBe(id)
    expect((await first.materialized()).outcome).toBe('accepted')
    return first
  }
  await repeat('owner-trust', () => target.client.observations.trustDevices({source:sourceFixture.created.logId,policy:{topic:'$devices',writer:true}}, {operationId:'owner-trust',authorTimestampMs:20n}))
  await repeat('owner-admit', () => target.client.observations.admitDevice({packet:grant.packet,source:grant.source,generation:grant.generation,publicKey:input.publicKey,wrapKey:input.wrapKey}, {operationId:'owner-admit',authorTimestampMs:30n}))
  expect((await target.client.query('$admission',{kind:'can',capability:'writer',actor:input.publicKey})).value).toBe(true)
  const projection = {kind:'query' as const,topic:'$devices',input:{generation:grant.generation}}
  await repeat('owner-connect', () => target.client.observations.connect({name:'device',source:grant.source,projection},{operationId:'owner-connect',authorTimestampMs:40n}))
  await repeat('owner-disconnect', () => target.client.observations.disconnect('device',{operationId:'owner-disconnect',authorTimestampMs:50n}))
  await repeat('owner-define', () => source.client.observations.defineExport({name:'second',projection,recipients:[input.target],disclosure:'full-replay'},{operationId:'owner-define',authorTimestampMs:60n}))
  await repeat('owner-withdraw', () => source.client.observations.withdrawExport('second',{operationId:'owner-withdraw',authorTimestampMs:70n}))

  await source.close()
  source = await sourceFixture.open()
  // Even different retry arguments cannot change the original issue or its dependent export.
  const reopened = await source.client.observations.authorizeDevice({...input,target:'ab'.repeat(32),generation:'cd'.repeat(16)},options)
  expect(reopened.operation.id).toBe(grant.operation.id)
  expect(reopened.generation).toBe(grant.generation)
  expect(reopened.packet.certificate.result.value).toMatchObject({...input,generation:grant.generation})
  await repeat('owner-revoke', () => source.client.observations.revokeDevice(grant.generation,{operationId:'owner-revoke',authorTimestampMs:80n}))
  const afterRevocation = await source.client.observations.authorizeDevice(input,options)
  expect(afterRevocation.operation.id).toBe(grant.operation.id)
  expect(afterRevocation.generation).toBe(grant.generation)
  expect(afterRevocation.packet.certificate.result.value).toBe(null)
  const finalFacts = await source.client.exportFacts()
  expect(finalFacts.publicOps).toHaveLength(issuedFacts.publicOps.length + 3)
  for (const bytes of issuedFacts.publicOps) expect(finalFacts.publicOps).toContainEqual(bytes)
},60_000)

it('resumes an interrupted grant using its signed timestamp and rejects timestamp overflow before storing a partial grant', async () => {
  const f = await fixture()
  let source = await f.open()
  const input = {target:'ab'.repeat(32),publicKey:source.session.identity.publicKey,wrapKey:source.session.device.wrapKey.publicKey}
  await expect(source.client.observations.authorizeDevice(input,{operationId:'overflow',authorTimestampMs:(1n << 63n) - 2n})).rejects.toThrow('OBSERVATION_TIMESTAMP_OUT_OF_RANGE')
  expect((await source.client.exportFacts()).publicOps).toHaveLength(0)
  const updateReducers = source.session.updateReducers.bind(source.session)
  source.session.updateReducers = options => {
    if (options.topics?.$exports !== undefined) throw new Error('INTERRUPTED_BEFORE_EXPORT_BINDING')
    return updateReducers(options)
  }
  await expect(source.client.observations.authorizeDevice(input,{operationId:'interrupted',authorTimestampMs:100n})).rejects.toThrow('INTERRUPTED_BEFORE_EXPORT_BINDING')
  const partial = await source.client.exportFacts()
  expect(partial.publicOps).toHaveLength(2)
  await source.close()
  source = await f.open()
  const grant = await source.client.observations.authorizeDevice(input,{operationId:'interrupted',authorTimestampMs:2n})
  expect((await grant.operation.inspect()).authorTimestampMs).toBe('100')
  expect(grant.packet.certificate.result.value).toMatchObject(input)
  const completed = await source.client.exportFacts()
  const cores = completed.publicOps.map(bytes => decodeOperationCore(decodeSignedOperation(bytes).coreBytes))
  expect(cores.map(core => core.authorTimestampMs).sort((a,b) => a < b ? -1 : a > b ? 1 : 0)).toEqual([99n,100n,101n,102n])
  for (const bytes of partial.publicOps) expect(completed.publicOps).toContainEqual(bytes)
})
