import { describe, expect, it } from 'vitest'
import { createLogIdentity } from './log-session-identity.js'
import { signNotaryReceipt, verifyNotaryReceipt, signNotaryCheckpoint, verifyNotaryCheckpoint } from './log-notary.js'

describe('notary clock', () => {
  it('authenticates receipt coordinates and the checkpoint cut separately', () => {
    const signer = createLogIdentity()
    const logId = 'a'.repeat(64), domain = 'notes', factId = 'b'.repeat(64)
    const receipt = signNotaryReceipt(signer, { logId, domain, factId, receivedAtMs: 120 })
    expect(verifyNotaryReceipt(receipt, signer.publicKeyHex)).toBe(true)
    expect(verifyNotaryReceipt({ ...receipt, domain: 'other' }, signer.publicKeyHex)).toBe(false)
    const claim = signNotaryCheckpoint(signer, { logId, domain, throughMs: 100, authorityThroughMs: 100, stateRoot: factId })
    expect(verifyNotaryCheckpoint(claim)).toBe(true)
    expect(verifyNotaryCheckpoint({ ...claim, lastAuthorKey: { authorTime: 0, factId } })).toBe(false)
    expect(verifyNotaryCheckpoint({ ...claim, authorityThroughMs: 101 })).toBe(false)
  })
})

it('pages tied receipts by fact id and settles only through the watermark', async () => {
  const { LogService, LogSession, createLog } = await import('./log-session.js')
  const owner = createLogIdentity()
  let ms = 100_000
  const now = () => ms
  const host = new LogService({ now })
  const genesis = await createLog(host, { creator: owner, watermarkLagMs: 50,
    domains: [{domain:'notes',label:'public',isDefaultDomain:true,topics:['notes'],order:'arrival'}] })
  const hash = 'a'.repeat(64)
  const session = new LogSession({host,now,domains:genesis.domains,logId:genesis.logId,identity:owner,
    programs:[{hash,reduce:(_state,_cmd,input)=>({state:input})}], initialBindings:[{domain:'notes',topic:'notes',programHash:hash,initialState:null}]})
  const ids = []
  for (const n of [1,2,3]) ids.push((await session.authorCommand({domain:'notes',topic:'notes',command:'note',input:n})).factId)
  await session.syncWithHost()
  const first = await host.pullAfter(genesis.logId,'notes',ms,{limit:1})
  expect(first.entries.map(e => e.factId)).toEqual(ids.sort().slice(0,1))
  expect(first.more).toBe(true)
  const rest = await host.pullAfter(genesis.logId,'notes',ms,{afterFactId:first.entries[0]!.factId})
  expect(rest.entries.map(e=>e.factId)).toEqual(ids.slice(1))
  expect(ids.every(id => !session.isFinal('notes',id))).toBe(true)
  ms += 50
  await session.syncWithHost()
  expect(ids.every(id => session.isFinal('notes',id))).toBe(true)
})

it('authenticates exported view cuts, permits identical retries and refuses a different root in the same millisecond', async () => {
  const {createLog,LogService} = await import('./log-session.js')
  const {signHostRequest} = await import('./datalog-authority.js')
  const {verifyNotaryExportedView} = await import('./log-notary.js')
  const signer = createLogIdentity(), now = () => 100_000
  const host = new LogService({now}), genesis = await createLog(host,{creator:signer})
  const publish = (byte: number) => host.publishExportedView(genesis.logId,signHostRequest({logId:genesis.logId,signer,action:'publish_export',issuedAtMs:now(),body:{domain:'public',viewName:'items',entries:[['k',new Uint8Array([byte])]]}}))
  const first = await publish(1)
  expect(verifyNotaryExportedView(first.cut,genesis.notaryPublicKeyHex)).toBe(true)
  expect(verifyNotaryExportedView({...first.cut,cutTimeMs:now()+1},genesis.notaryPublicKeyHex)).toBe(false)
  expect(await publish(1)).toEqual(first)
  await expect(publish(2)).rejects.toMatchObject({retryable:true})
})
