import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { AtomicStoreDomain, MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { signSettlementStatement } from '@chronolog/authority/settlement'
import { normalizeJsonValue } from '@chronolog/protocol'
import { ApplicationSpace } from '../../peer-session/src/application-space.js'
import { createLogGenesis } from '../../peer-session/src/genesis.js'
import { openApplicationDevice } from '../../peer-session/src/device.js'

class InterruptedStore extends MemoryBytesStore {
  loseCommitReply = false
  override async conditionalBatch(...args: Parameters<MemoryBytesStore['conditionalBatch']>): Promise<boolean> {
    const result = await super.conditionalBatch(...args)
    if (result && args[0].key.startsWith('chronolog-domain:') && this.loseCommitReply) {
      this.loseCommitReply = false
      throw new Error('lost-commit-reply')
    }
    return result
  }
}
const program = `import {defineReducer} from 'chronolog/reducer'; export default defineReducer({initialState:0,
 commands:{add:{input:{type:'integer'},run(state,value){return state+value;}}},
 queries:{value:{input:{type:'null'},run(state){return state;}}}});`
async function applications(store = new InterruptedStore()) {
  const device = await openApplicationDevice({ store, create: true }), space = new ApplicationSpace({ store, device, transactionDomain: 'shared-authority' })
  const created = await Promise.all([0,1].map(() => createLogGenesis({ privateLog:false, executionEnvironment:'on-log',
    creator:{publicKey:device.identity.publicKey,wrapKey:device.wrapKey.publicKey,administrator:true,writer:true,reader:true},
    consensus:{members:[device.identity.publicKey],threshold:1,transactionDomain:space.transactionDomain},
    imports:{'app/value':program},topics:{value:{module:'app/value'}} })))
  const leases = await Promise.all(created.map(genesis => space.acquire(genesis.logId,{genesis:genesis.genesis,casNodes:genesis.casNodes})))
  const owners = leases.map(lease=>lease.session.logId)
  const add = async (values:readonly number[], time:number) => {
    for (const [index,lease] of leases.entries()) {
      const op = await lease.session.command('value:add',values[index]!,{authorTimestampMs:BigInt(time)})
      expect((await op.materialized()).outcome).toBe('accepted')
    }
  }
  const values = async () => {
    const captured=await space.readSettled(owners)
    if(captured.kind!=='settled')throw new Error(JSON.stringify(captured))
    try { return await Promise.all(owners.map(owner=>captured.capture.owners.get(owner)!.view.query('value',{query:'value',arguments:null}))) }
    finally { await captured.capture.release() }
  }
  return {store,device,space,leases,owners,add,values,close:async()=>{await space.close();await device.close()}}
}
describe('atomic owner publication under a shared on-log authority', () => {
  it('uses the real sessions, rejects a unilateral certificate and captures all participating owners together', async () => {
    const f=await applications()
    try {
      await f.add([3,-3],10)
      const alone=await f.leases[0]!.session.admission.prepareSettlement({throughMs:10})
      if(alone.kind!=='prepared')throw new Error(JSON.stringify(alone))
      const signature=await signSettlementStatement(alone.statement,f.device.identity.privateKey)
      await f.leases[0]!.session.admission.submitEvidence([{kind:'settlement',payload:normalizeJsonValue(alone.statement),data:{commit:{signatures:[signature]},readiness:null}}])
      expect(f.leases[0]!.session.admission.consensus()?.frontier).toBeNull()
      expect((await f.space.commitSettlement({request:'transfer',owners:f.owners,throughMs:10})).kind).toBe('committed')
      expect(await f.values()).toEqual([3,-3])
      const old=await f.space.readSettled(f.owners)
      if(old.kind!=='settled')throw new Error(JSON.stringify(old))
      try {
        await f.add([2,-2],20)
        expect((await f.space.commitSettlement({request:'next',owners:f.owners,throughMs:20})).kind).toBe('committed')
        expect(await f.values()).toEqual([5,-5])
        expect(await Promise.all(f.owners.map(owner=>old.capture.owners.get(owner)!.view.query('value',{query:'value',arguments:null})))).toEqual([3,-3])
      } finally { await old.capture.release() }
      await expect(f.space.commitSettlement({request:'transfer',owners:f.owners,throughMs:20})).rejects.toThrow('REQUEST_CONFLICT')
    } finally {await f.close()}
  })
  it('recovers the same durable joint publication after a lost acknowledgment without signing a second decision', async () => {
    const f=await applications()
    try {
      await f.add([4,-4],10)
      const request={request:'lost',owners:f.owners,throughMs:10}
      f.store.loseCommitReply=true
      await expect(f.space.commitSettlement(request)).rejects.toThrow('lost-commit-reply')
      const recovered=await f.space.commitSettlement(request)
      expect(recovered.kind).toBe('committed')
      expect(await f.values()).toEqual([4,-4])
      const retry=await f.space.commitSettlement(request)
      expect(retry).toEqual(recovered)
      expect(f.leases.map(lease=>lease.session.admission.consensus()?.frontier?.statement.height)).toEqual([1,1])
    } finally {await f.close()}
  })

  it('atomically rejects stale concurrent preparations without rerunning callbacks', async () => {
    await fc.assert(fc.asyncProperty(fc.integer({ min: 1, max: 100 }), async value => {
      const store = new MemoryBytesStore(), left = new AtomicStoreDomain(store, 'shared'), right = new AtomicStoreDomain(store, 'shared')
      let release!: () => void, entered!: () => void
      const gate = new Promise<void>(resolve => { release = resolve })
      const begun = new Promise<void>(resolve => { entered = resolve })
      let calls = 0
      const losing = left.transact(async tx => {
        calls++; await tx.put('a', utf8(String(value))); entered(); await gate; await tx.put('b', utf8(String(value))); return 'left'
      })
      await begun
      expect((await right.transact(async tx => { await tx.put('a', utf8('winner')); await tx.put('b', utf8('winner')); return 'right' })).kind).toBe('committed')
      release()
      expect((await losing).kind).toBe('stale')
      expect(calls).toBe(1)
      const capture = await left.read(async tx => [await tx.get('a'), await tx.get('b')])
      expect(capture.value.map(bytes => new TextDecoder().decode(bytes!))).toEqual(['winner', 'winner'])
    }), { numRuns: 16 })
  })

  it('discards all staged writes on a crash and fences escaped transaction handles', async () => {
    const domain = new AtomicStoreDomain(new MemoryBytesStore(), 'crash')
    let escaped!: BytesStore
    await expect(domain.transact(async tx => { escaped = tx; await tx.put('a', utf8('prepared')); throw new Error('crash') })).rejects.toThrow('crash')
    expect((await domain.read(tx => tx.get('a'))).value).toBeNull()
    expect(() => escaped.put('late', utf8('late'))).toThrow('ATOMIC_DOMAIN_TRANSACTION_CLOSED')
  })

  it('retries a read capture racing publication and never returns mixed owner values', async () => {
    const domain = new AtomicStoreDomain(new MemoryBytesStore(), 'read')
    await domain.transact(async tx => { await tx.put('a', utf8('old')); await tx.put('b', utf8('old')) })
    let raced = false
    const capture = await domain.read(async tx => {
      const a = await tx.get('a')
      if (!raced) {
        raced = true
        await domain.transact(async write => { await write.put('a', utf8('new')); await write.put('b', utf8('new')) })
      }
      return [a, await tx.get('b')]
    })
    expect(capture.value.map(bytes => new TextDecoder().decode(bytes!))).toEqual(['new', 'new'])
  })
})
