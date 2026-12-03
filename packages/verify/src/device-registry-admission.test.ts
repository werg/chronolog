import { readFile } from 'node:fs/promises'
import { expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { decodeLogGenesis, decodeSignedOperation, verifySignedOperation, type SignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { createApplicationSession, openApplicationDevice } from '@chronolog/peer-session'
import { replayBlindHostControl } from '../../peer-session/src/blind-host.js'
import { createDeviceRegistryGenesis } from '../../materializer/src/std/device-registry.js'
import { putDeviceRegistryProjectionProof } from '../../materializer/src/device-registry-proof-cas.js'
import { DEVICE_REGISTRY_VERIFIER_CAS_REF } from '../../materializer/src/device-registry-proof-artifact.js'
import { createObservationCertificate, putObservationCertificate, type ProofObservationCertificate } from '../../materializer/src/observations.js'
import { createReplayCheckpoint } from '../../materializer/src/replay-derivation.js'
import type { DeviceRegistryProjection } from '../../materializer/src/device-registry-proof.js'

it('admits a real device using a private-witness proof, agrees with replay, and retracts its write after source revocation', async () => {
  const base = new URL('../../../proofs/device-registry/fixtures/admission/', import.meta.url)
  const load = async (name:string) => new Uint8Array(await readFile(new URL(name,base)))
  const target = JSON.parse(new TextDecoder().decode(await load('target.json'))) as {genesis:number[];casNodes:{hash:string;bytes:number[];partition:'public'}[];ops:number[][];revocation:number[]}
  const witness = JSON.parse(new TextDecoder().decode(await load('witness.json'))) as {genesis:number[];operations:{core:number[];signature:number[]}[]}
  const receipt = await load('receipt.bin'), journal = await load('journal.json')
  const statement = JSON.parse(new TextDecoder().decode(journal)) as DeviceRegistryProjection
  const cas = new ContentAddressedStore({store:new MemoryBytesStore()})
  await cas.put(new Uint8Array(await readFile(new URL('../../materializer/assets/device-registry-verifier.wasm',import.meta.url))),[],'public')
  const proof = await putDeviceRegistryProjectionProof(cas,{receipt,journal})
  const projection = {kind:'device-authorized' as const,target:statement.target,publicKey:statement.publicKey,wrapKey:statement.wrapKey}
  const certificate:ProofObservationCertificate={format:'chronolog-observation/v1',source:statement.source,projection,coverage:statement.coverage,result:{present:true,value:true},proof:{profile:'risc0-device-registry/v1',...proof,verifierRef:DEVICE_REGISTRY_VERIFIER_CAS_REF}}
  const ref = await putObservationCertificate(cas,certificate)
  const casNodes = await cas.collectSubgraph([parseCasRef(ref)],{allowedPartition:'public'})
  const session = await createApplicationSession({device:await openApplicationDevice({store:new MemoryBytesStore(),create:true}),genesis:Uint8Array.from(target.genesis),casNodes:target.casNodes.map(n=>({...n,bytes:Uint8Array.from(n.bytes)}))})
  try {
    expect(session.logId).toBe(statement.target)
    await session.observations.receive({certificate,casNodes})
    const inputs=await Promise.all(target.ops.map(raw=>verifySignedOperation(decodeSignedOperation(Uint8Array.from(raw)))))
    await session.mergeFacts({publicOps:target.ops.map(raw=>Uint8Array.from(raw)),encryptedEnvelopes:[],casNodes:[],retentions:[],evidence:[]})
    expect((await session.query('$admission',{kind:'can',capability:'writer',actor:statement.publicKey})).value).toBe(true)
    expect(session.topic('app')).toBe('proof-admitted write')
    const facts = await session.exportFacts()
    const blind=await replayBlindHostControl({genesis:session.genesis,publicOps:inputs,publicCasNodes:facts.casNodes,evidence:facts.evidence})
    expect(blind.pendingDependencies).toEqual([])
    expect(blind.topics.$admission).toEqual(session.topic('$admission'))
    // The identical source statement has replay assurance when its witness is disclosed.
    const genesis=decodeLogGenesis(Uint8Array.from(witness.genesis))
    await createDeviceRegistryGenesis({cas,administrator:(genesis.initialTopics.$admission as {administrator:string}).administrator,salt:genesis.salt})
    const signed=new Map<string,SignedOperation>()
    const history=await Promise.all(witness.operations.map(async o=>{
      const op={coreBytes:Uint8Array.from(o.core),signature:Uint8Array.from(o.signature)},input=await verifySignedOperation(op)
      signed.set(bytesToHex(input.opId),op);return input
    }))
    const replay=await createReplayCheckpoint({genesis,cas,inputs:history,signedOperation:async id=>signed.get(id)??null})
    const replayCertificate=await createObservationCertificate(replay.derivation,projection,{cas})
    const send=async (c:typeof replayCertificate)=>{
      const id=await putObservationCertificate(cas,c)
      await session.observations.receive({certificate:c,casNodes:await cas.collectSubgraph([parseCasRef(id)],{allowedPartition:'public'})})
    }
    await send(replayCertificate)
    expect((await session.query('$admission',{kind:'can',capability:'writer',actor:statement.publicKey})).value).toBe(true)
    const remove=decodeSignedOperation(Uint8Array.from(target.revocation)),verified=await verifySignedOperation(remove)
    signed.set(bytesToHex(verified.opId),remove)
    const revoked=await createReplayCheckpoint({genesis,cas,inputs:[...history,verified],signedOperation:async id=>signed.get(id)??null})
    await send(await createObservationCertificate(revoked.derivation,projection,{cas}))
    expect((await session.query('$admission',{kind:'can',capability:'writer',actor:statement.publicKey})).value).toBe(false)
    expect(session.topic('app')).toBe(null)
    // Redelivery of an older genuine proof cannot resurrect authorization.
    await session.observations.receive({certificate,casNodes})
    expect(session.topic('app')).toBe(null)
  } finally {await session.close()}
},30000)
