import {mkdir,writeFile} from 'node:fs/promises'
import {bytesToHex} from '../packages/canonical/src/index.js'
import {generateXWingKeyPair} from '../packages/crypto/src/index.js'
import {encodeLogGenesis,generateSigningKeyPair,genesisLogId,signOperationCore,operationIdDigest,encodeSignedOperation} from '../packages/protocol/src/index.js'
import {ContentAddressedStore,MemoryBytesStore} from '../packages/records/src/index.js'
import {createDeviceRegistryGenesis} from '../packages/materializer/src/std/device-registry.js'
import {createLogGenesis} from '../packages/peer-session/src/genesis.js'
const base=new URL('../proofs/device-registry/fixtures/admission/',import.meta.url).pathname
await mkdir(base,{recursive:true})
const cas=new ContentAddressedStore({store:new MemoryBytesStore()})
const admin=await generateSigningKeyPair(),device=await generateSigningKeyPair()
const sourceGenesis=await createDeviceRegistryGenesis({cas,administrator:bytesToHex(admin.publicKeyBytes),salt:new Uint8Array(16).fill(52)})
const source=bytesToHex(genesisLogId(sourceGenesis))
const created=await createLogGenesis({privateLog:false,creator:{publicKey:bytesToHex(admin.publicKeyBytes),reader:true,writer:true,administrator:true},imports:{app:`export default {reduce(state,tx,ctx){return ctx.can('writer')?{ok:true,state:tx.payload}:{ok:false,code:'writer_required'}}}`},topics:{app:{module:'app',initialState:null}}})
const wrapping=generateXWingKeyPair()
const target=bytesToHex(genesisLogId(created.genesis)),publicKey=bytesToHex(device.publicKeyBytes),wrapKey=bytesToHex(wrapping.publicKey)
wrapping.secretKey.fill(0)
const core={version:1 as const,logId:genesisLogId(sourceGenesis),author:admin.publicKeyBytes,operationId:'allow-device',authorTimestampMs:1n,nonce:new Uint8Array(16),visibility:'public' as const,updates:[{topic:'devices',input:{action:'add',target,publicKey,wrapKey}}]}
const signed=await signOperationCore(core,admin.privateKey)
await writeFile(base+'witness.json',JSON.stringify({genesis:[...encodeLogGenesis(sourceGenesis)],operations:[{core:[...signed.coreBytes],signature:[...signed.signature]}],target,publicKey,wrapKey})+'\n')
await writeFile(base+'expected.json',JSON.stringify({format:'chronolog-device-registry-projection/v2',source,target,publicKey,wrapKey,coverage:[bytesToHex(operationIdDigest(core))],valid:true})+'\n')
const removal=await signOperationCore({...core,operationId:'remove-device',authorTimestampMs:2n,nonce:new Uint8Array(16).fill(2),updates:[{topic:'devices',input:{action:'remove',target,publicKey}}]},admin.privateKey)
const member={publicKey,wrapKey,reader:true,writer:true,observation:{source,projection:{kind:'device-authorized',target,publicKey,wrapKey},expected:true,exportName:'device-registry'}}
const ops=[]
for(const [time,author,updates] of [[10,admin,[{topic:'$admission',input:{action:'setMember',member}}]],[11,device,[{topic:'app',input:'proof-admitted write'}]]] as const){
const op=await signOperationCore({version:1,logId:genesisLogId(created.genesis),author:author.publicKeyBytes,operationId:'target-'+time,authorTimestampMs:BigInt(time),nonce:new Uint8Array(16).fill(time),visibility:'public',updates:updates},author.privateKey)
ops.push([...encodeSignedOperation(op)])}
await writeFile(base+'target.json',JSON.stringify({revocation:[...encodeSignedOperation(removal)],genesis:[...created.genesisBytes],casNodes:created.casNodes.map(n=>({...n,bytes:[...n.bytes]})),ops})+'\n')
admin.privateKey.destroy();device.privateKey.destroy()
console.log('created actual target witness',target)
