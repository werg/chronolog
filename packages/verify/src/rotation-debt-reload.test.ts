import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { signKeyExposure } from '@chronolog/materializer'
import type { AdmissionEvidence } from '@chronolog/authority'
import { createApplicationSession } from '../../peer-session/src/runtime.js'
import { openApplicationDevice } from '../../peer-session/src/device.js'
import { createLogGenesis } from '../../peer-session/src/genesis.js'
import { KeyGroups, type KeyGroupsOptions } from '../../peer-session/src/key-groups.js'

describe('rotation debt remains enforced across retained execution reload', () => {
  it('hydrates retained epoch counts before an offline encrypted write', async () => {
    const store = new MemoryBytesStore()
    const device = await openApplicationDevice({store,create:true})
    const created = await createLogGenesis({privateLog:true,
      creator:{publicKey:device.identity.publicKey,wrapKey:device.wrapKey.publicKey,reader:true,writer:true,administrator:true},
      imports:{app:`export default {reduce(state,tx,ctx){return ctx.can('writer')?{ok:true,state:tx.payload}:{ok:false,code:'writer'}},query(state){return state}}`},
      topics:{app:{module:'app',initialState:null}},
    })
    let session = await createApplicationSession({device,genesis:created.genesisBytes,casNodes:created.casNodes,
      epochKeys:new Map([[0,created.epoch0Key!]]),fold:{high:4,keep:2,checkpoint:2,pack:4}})
    try {
      const key = new Uint8Array(32).fill(93)
      const rotation = await session.rotateEpoch({newEpochKey:key})
      expect((await rotation.operation.materialized()).outcome).toBe('accepted')
      const exposure = signKeyExposure(session.logId,'default',key,{publicKey:device.identity.publicKey,wrapKey:device.wrapKey.publicKey}) as unknown as AdmissionEvidence
      await session.mergeFacts({publicOps:[],encryptedEnvelopes:[],casNodes:[],retentions:[],evidence:[exposure]})
      for (let i=0;i<8;i++) {
        const op = await session.submit({awaitMaterialized:true,updates:[{topic:'app',input:i}]})
        expect((await op.materialized()).outcome).toBe('accepted')
      }
      const before = await session.keysNeedsRotation()
      expect(before).toMatchObject({needsRotation:false,epochOpsCount:8})
      await session.close()
      session = await createApplicationSession({device:await openApplicationDevice({store}),genesis:created.genesisBytes,casNodes:created.casNodes,
        fold:{high:4,keep:2,checkpoint:2,pack:4}})
      expect(await session.keysNeedsRotation()).toEqual(before)
      const next = await session.submit({awaitMaterialized:true,updates:[{topic:'app',input:'after reload'}]})
      expect((await next.materialized()).outcome).toBe('accepted')
      expect((await session.query('app')).value).toBe('after reload')
      expect((await session.keysNeedsRotation()).epochOpsCount).toBe(9)
    } finally { await session.close() }
  })

  it('retains exposure to an unauthorized recipient and rotates before the next offline write', async () => {
    const store = new MemoryBytesStore()
    const device = await openApplicationDevice({ store, create: true })
    const created = await createLogGenesis({ privateLog: true,
      creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      imports: { app: `export default {reduce(state,tx,ctx){return ctx.can('writer')?{ok:true,state:tx.payload}:{ok:false,code:'writer'}},query(state){return state}}` },
      topics: { app: { module: 'app', initialState: null } },
    })
    let session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes,
      epochKeys: new Map([[0, created.epoch0Key!]]) })
    try {
      const key = new Uint8Array(32).fill(94)
      const rotation = await session.rotateEpoch({ newEpochKey: key })
      expect((await rotation.operation.materialized()).outcome).toBe('accepted')
      const exposedEpoch = session.currentEpoch()
      const exposure = signKeyExposure(session.logId, 'default', key, { publicKey: '44'.repeat(1952), wrapKey: '55'.repeat(1184) }) as unknown as AdmissionEvidence
      await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions: [], evidence: [exposure] })
      expect((await session.keysNeedsRotation()).staleGroups).toContain('default')
      await session.close()
      session = await createApplicationSession({ device: await openApplicationDevice({ store }), genesis: created.genesisBytes, casNodes: created.casNodes })
      expect((await session.keysNeedsRotation()).staleGroups).toContain('default')
      const written = await session.submit({ awaitMaterialized: true, updates: [{ topic: 'app', input: 'after exposure' }] })
      expect((await written.materialized()).outcome).toBe('accepted')
      expect(session.currentEpoch()).toBeGreaterThan(exposedEpoch)
      expect((await session.keysNeedsRotation()).staleGroups).not.toContain('default')
      expect((await session.query('app')).value).toBe('after exposure')
      // Redelivering the original valid notice cannot taint an unrelated new epoch.
      await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions: [], evidence: [exposure] })
      expect((await session.keysNeedsRotation()).staleGroups).not.toContain('default')
    } finally { await session.close() }
  })

  it('does not turn a failed debt query into permission to release new ciphertext', async () => {
    const failure = new Error('verification dependency unavailable')
    let releasedKernel = 0, releasedState = 0
    const keys = new KeyGroups({device:{identity:{publicKey:'11'.repeat(1952)}},store:new MemoryBytesStore(),prefix:'test',
      flush:async()=>{},retainKernel:()=>()=>{releasedKernel++},kernel:()=>({
        topic:()=>({groups:{}}),topicReadonly:()=>({groups:{}}),pinState:async(capture:()=>unknown)=>({value:capture(),release:()=>{releasedState++}}),
        topics:{},executionState:{},query:async()=>{throw failure},
      })} as unknown as KeyGroupsOptions)
    await expect(keys.keysNeedsRotation()).rejects.toBe(failure)
    expect(releasedKernel).toBe(1)
    expect(releasedState).toBe(1)
  })
})
