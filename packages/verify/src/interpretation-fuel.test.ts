import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST, decodeLogGenesis, encodeLogGenesis, generateSigningKeyPair, genesisLogId,
  operationIdDigest, signOperationCore, verifySignedOperation, type JsonValue, type LogGenesis, type FuelPolicy } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { TopicKernel, type KernelOperationInput } from '@chronolog/materializer'
import { createLogGenesis } from '../../peer-session/src/genesis.js'
import { deriveInterpretation } from '../../materializer/src/interpretation-program.js'
import { QuickJsSandbox } from '../../materializer/src/quickjs-sandbox.js'

const loop = `export default {derive(input) {let total=0;for(let i=0;i<25000;i++) total+=i;
 return {commands:input.facts.map(f=>f.id),context:{total}};}};`
async function fixture(fuel?: FuelPolicy, allow = false) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const module = 'cas:sha256-' + await cas.put(utf8(loop), [], 'public')
  const genesis: LogGenesis = { version: 1, privateLog: false,
    interpretation: { module, export: 'default', ...(fuel === undefined ? {} : {fuel}) },
    initialTopics: { $reducers: { runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue, imports: {}, topics: {},
      ...(allow ? {fuelPolicy:1,unmetered:[module]} : {}) } },
    limits: { maxFuel: 2, maxMemoryBytes: 32*1024*1024, maxTopicStateBytes: 65536, maxUpdatesPerOp: 16 },
    salt: new Uint8Array(16).fill(91) }
  return { cas, genesis }
}

describe('one declared invocation fuel policy', () => {
  it('honors explicit interpreter limits and exact-code unmetered permission without trusting a requested flag', async () => {
    for (const [fuel, allow, completes] of [
      [undefined,false,false], [{mode:'unmetered'},false,false],
      [{mode:'metered',max:2_000_000},false,true], [{mode:'unmetered'},true,true],
    ] as const) {
      const f=await fixture(fuel,allow), kernel=new TopicKernel(f)
      try {
        expect(decodeLogGenesis(encodeLogGenesis(f.genesis)).interpretation).toEqual(f.genesis.interpretation)
        if(completes) {await kernel.materialize([]);expect(kernel.revision().complete).toBe(true)}
        else await expect(kernel.materialize([])).rejects.toThrow('INTERPRETATION_REJECTED:vm:fuel_exhausted')
      } finally {kernel.dispose()}
    }
    const f=await fixture({mode:'unmetered'},true)
    const other='cas:sha256-'+await f.cas.put(utf8(loop+'// a different pinned program'),[],'public')
    const kernel=new TopicKernel({...f,genesis:{...f.genesis,interpretation:{module:other,export:'default',fuel:{mode:'unmetered'}}}})
    try {await expect(kernel.materialize([])).rejects.toThrow('INTERPRETATION_REJECTED:vm:fuel_exhausted')}
    finally {kernel.dispose()}
  })

  it('checks a receiver capability before both unmetered and oversized metered derive invocations', async () => {
    for(const fuel of [{mode:'unmetered'}, {mode:'metered',max:2_000_000}] as const) {
      const f=await fixture(fuel,true), kernel=new TopicKernel({...f,verificationMaxFuel:1_000_000})
      try {await expect(kernel.materialize([])).rejects.toThrow('OBSERVATION_KERNEL_UNBOUNDED_FUEL');expect(kernel.revision().complete).toBe(false)}
      finally {kernel.dispose()}
    }
    const f=await fixture({mode:'metered',max:2_000_000})
    expect(()=>encodeLogGenesis({...f.genesis,interpretation:{...f.genesis.interpretation!,fuel:{mode:'metered',max:0}}})).toThrow('Invalid fuel policy')
  })

  it('runs explicit metered chronology through its pinned program while preserving the default index', async () => {
    const signer=await generateSigningKeyPair()
    for(const privateLog of [false,true]) {
      const created=await createLogGenesis({privateLog:false,creator:{publicKey:bytesToHex(signer.publicKeyBytes)},
        interpretation:{module:'chronolog/interpretation',export:'chronological',fuel:{mode:'metered',max:1}}})
      const cas=new ContentAddressedStore({store:new MemoryBytesStore()});await cas.putManyVerified(created.casNodes)
      const genesis={...created.genesis,privateLog}, kernel=new TopicKernel({genesis,cas})
      const facts=Array.from({length:128},(_,i):KernelOperationInput=>{
        const core={version:1 as const,logId:genesisLogId(genesis),author:signer.publicKeyBytes,operationId:'order-'+i,
          authorTimestampMs:BigInt(i),nonce:new Uint8Array(16).fill(i),visibility:'public' as const,updates:[{topic:'unbound',input:null}]}
        return {core,opId:operationIdDigest(core)}
      })
      try {expect(kernel.revision().complete).toBe(false);await expect(kernel.materialize(facts)).rejects.toThrow('INTERPRETATION_REJECTED:vm:fuel_exhausted')}
      finally {kernel.dispose()}
    }
  })

  it('derives a large authenticated authority cut under the same explicitly compiled trusted policy', async () => {
    const signer=await generateSigningKeyPair(), author=bytesToHex(signer.publicKeyBytes)
    const created=await createLogGenesis({privateLog:false,creator:{publicKey:author},fuel:'trusted',
      authority:{format:'chronolog-authority/v1',controllers:[author],threshold:1},
      limits:{maxFuel:200000,maxMemoryBytes:64*1024*1024}})
    expect(created.genesis.interpretation?.fuel).toEqual({mode:'unmetered'})
    const cas=new ContentAddressedStore({store:new MemoryBytesStore()});await cas.putManyVerified(created.casNodes)
    const facts:KernelOperationInput[]=[]
    for(let i=0;i<512;i++) {
      const core={version:1 as const,logId:genesisLogId(created.genesis),author:signer.publicKeyBytes,operationId:'large-'+i,
        authorTimestampMs:BigInt(i),nonce:new Uint8Array(16).fill(i%256),visibility:'public' as const,
        updates:[{topic:'unbound',input:{command:'record',arguments:{i}}}]}
      const signed=await signOperationCore(core,signer.privateKey), verified=await verifySignedOperation(signed)
      expect(bytesToHex(verified.opId)).toBe(bytesToHex(operationIdDigest(core)))
      facts.push({...verified,verified:true})
    }
    const sandbox=new QuickJsSandbox()
    try {
      const derived=await deriveInterpretation({genesis:created.genesis,logId:created.logId,cas,sandbox,facts,environment:{}})
      expect(derived.commands).toEqual(facts.map(f=>bytesToHex(f.opId)))
      expect(derived.requirements).toEqual([])
      const binding={...created.genesis.interpretation!,fuel:{mode:'metered' as const,max:2}}
      await expect(deriveInterpretation({genesis:{...created.genesis,interpretation:binding},logId:created.logId,cas,sandbox,facts,environment:{}}))
        .rejects.toThrow('INTERPRETATION_REJECTED:vm:fuel_exhausted')
    } finally {sandbox.dispose()}
  },30000)
})
