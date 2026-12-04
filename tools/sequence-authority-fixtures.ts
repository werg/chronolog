import {writeFile,mkdir} from 'node:fs/promises'
import {hexToBytes} from '@chronolog/canonical'
import {createSigningIdentity} from '@chronolog/authority'
import {createLogGenesis} from '@chronolog/peer-session'
import {authorityCommandId,encodeLogGenesis,genesisLogId,signOperationCore,verifySignedOperation,replayAuthority,queryAuthority,type AuthorityCommand,type AuthorityQuery,type JsonValue} from '@chronolog/protocol'
import {authorityQueryProgram,sequenceSnapshotCommitment,TopicKernel} from '@chronolog/materializer'
import {ContentAddressedStore,MemoryBytesStore} from '@chronolog/records'

const a=await createSigningIdentity(),b=await createSigningIdentity(),c=await createSigningIdentity()
const controllers=[a.publicKey,b.publicKey].sort()
const created=await createLogGenesis({creator:{publicKey:a.publicKey},privateLog:false,
  authority:{format:'chronolog-authority/v1',controllers,threshold:2},limits:{maxFuel:200000,maxMemoryBytes:64*1024*1024}})
const genesis=created.genesis,source=created.logId,cas=new ContentAddressedStore({store:new MemoryBytesStore()})
await cas.putManyVerified(created.casNodes)
const issue:AuthorityCommand={action:'issue',epoch:'root',grant:{nonce:'11'.repeat(16),publicKey:c.publicKey,wrapKey:'22'.repeat(1184),capabilities:['member','scope:write'],audiences:'any',outbox:[{channel:'messages',sources:'self',destinations:'any'}]}}
const generation=authorityCommandId(source,issue)
const rotate:AuthorityCommand={action:'rotate',epoch:'root',nonce:'33'.repeat(16),policy:{controllers:[b.publicKey,c.publicKey].sort(),threshold:2},carry:[generation]}
const epoch=authorityCommandId(source,rotate)
const replacement:AuthorityCommand={...issue,epoch,grant:{...issue.grant,nonce:'44'.repeat(16)}}
const replacementId=authorityCommandId(source,replacement)
let nonce=0
const sign=async(command:AuthorityCommand,time:number,key:typeof a,signingGenesis=genesis)=>{
  const signed=await signOperationCore({version:1,logId:genesisLogId(signingGenesis),author:hexToBytes(key.publicKey),operationId:'same-handle',authorTimestampMs:BigInt(time),nonce:new Uint8Array(16).fill(++nonce),visibility:'public',updates:[{topic:'$authority',input:{action:'endorse',command} as unknown as JsonValue}]},key.privateKey)
  return {signed,...await verifySignedOperation(signed)}
}
const quorum=async(command:AuthorityCommand,time:number,keys=[a,b])=>Promise.all(keys.map((key,i)=>sign(command,time+i,key)))
const issued=await quorum(issue,10),rotation=await quorum(rotate,20),newGrant=await quorum(replacement,30,[b,c]),revocation=await quorum({action:'revoke',epoch:'root',generation},15)
const cases:Array<{name:string;ops:Awaited<ReturnType<typeof sign>>[];query?:AuthorityQuery;genesis?:typeof genesis}>=[]
const add=(name:string,ops:Awaited<ReturnType<typeof sign>>[],query?:AuthorityQuery,caseGenesis?:typeof genesis)=>cases.push({name,ops,...(query?{query}:{}),...(caseGenesis?{genesis:caseGenesis}:{})})
add('empty',[]);add('one endorsement',[issued[0]!]);add('quorum',issued)
add('duplicate controller',[issued[0]!,await sign(issue,12,a)])
add('same retry handle independent revocation',[...issued,...await quorum({action:'revoke',epoch:'root',generation},12)])
add('preissuance removal',[...await quorum({action:'revoke',epoch:'root',generation},1),...issued])
add('rotation carry',[...issued,...rotation])
add('rotation with revoked carry',[...issued,...revocation,...rotation,...newGrant])
add('replacement remains eligible',[...issued,...revocation,...rotation,...newGrant],{kind:'authorized',generation:replacementId,publicKey:c.publicKey,wrapKey:issue.grant.wrapKey,target:source,capability:'member'})
add('old epoch cannot ban future generations',[...await quorum({action:'revoke',epoch:'root',generation:replacementId},1),...issued,...rotation,...newGrant],{kind:'grant',generation:replacementId})
add('new epoch removal of carried generation',[...issued,...rotation,...await quorum({action:'revoke',epoch,generation},25,[b,c])])
add('old controllers inert after rotation',[...issued,...rotation,...await quorum({action:'revoke',epoch:'root',generation},25)])
add('partial command across rotation',[issued[0]!,...rotation,await sign(issue,25,b)])
add('unknown carry does not prevent rotation',rotation,{kind:'controllers'})
add('conflicting successors',[...issued,...rotation,...await quorum({...rotate,nonce:'55'.repeat(16)},22)],{kind:'controllers'})
add('wrong audience',issued,{kind:'authorized',generation,publicKey:c.publicKey,wrapKey:'33'.repeat(1184),target:source,capability:'member'})
const grouped:AuthorityCommand={...issue,grant:{...issue.grant,device:a.publicKey}};
const groupedId=authorityCommandId(source,grouped);
const groupedOps=await quorum(grouped,10);
const retirement:AuthorityCommand={action:'retireDevice',epoch:'root',device:a.publicKey};
const retiredOps=await quorum(retirement,15);
add('grouped grant',groupedOps,{kind:'grant',generation:groupedId});
add('partial group retirement',[...groupedOps,retiredOps[0]!],{kind:'grant',generation:groupedId});
add('group retirement',[...groupedOps,...retiredOps],{kind:'grant',generation:groupedId});
add('group retirement snapshot',[...groupedOps,...retiredOps],{kind:'controllers'});
add('retirement before grant',[...await quorum(retirement,1),...groupedOps],{kind:'grant',generation:groupedId});
// Recovery and peerless linked devices exercise the same native fold in the
// CPU verifier and ZK guest. Keep them in independent, single-controller logs.
const personal=await createLogGenesis({creator:{publicKey:a.publicKey},privateLog:false,
  authority:{format:'chronolog-authority/v1',controllers:[a.publicKey],threshold:1}})
await cas.putManyVerified(personal.casNodes)
const kit:AuthorityCommand={action:'setRecovery',epoch:'root',nonce:'66'.repeat(16),key:b.publicKey}
const enrollment=authorityCommandId(personal.logId,kit)
const recover:AuthorityCommand={action:'recoverController',epoch:'root',enrollment,publicKey:c.publicKey,wrapKey:'77'.repeat(1184)}
const recoveredGeneration=authorityCommandId(personal.logId,recover)
const kitOp=await sign(kit,10,a,personal.genesis),recoveredOp=await sign(recover,20,b,personal.genesis)
const link:AuthorityCommand={action:'linkDevice',epoch:recoveredGeneration,parent:recoveredGeneration,target:source,publicKey:a.publicKey,wrapKey:'88'.repeat(1184)}
const linkedGeneration=authorityCommandId(personal.logId,link),linkedOp=await sign(link,30,c,personal.genesis)
const ownerQuery:AuthorityQuery={kind:'authorized',generation:recoveredGeneration,publicKey:c.publicKey,wrapKey:recover.wrapKey,target:personal.logId,capability:'home:owner'}
const linkQuery:AuthorityQuery={kind:'authorized',generation:linkedGeneration,publicKey:a.publicKey,wrapKey:link.wrapKey,target:source,capability:'member'}
const personalCase=(name:string,ops:Awaited<ReturnType<typeof sign>>[],query:AuthorityQuery)=>add(name,ops,query,personal.genesis)
personalCase('recovery enrollment',[kitOp],{kind:'controllers'})
personalCase('recovered Home owner',[kitOp,recoveredOp],ownerQuery)
personalCase('recovered controller snapshot',[kitOp,recoveredOp],{kind:'controllers'})
personalCase('recovery cannot authorize another target',[kitOp,recoveredOp],{...ownerQuery,target:source})
personalCase('recovery inactive before enrollment',[await sign(recover,1,b,personal.genesis),kitOp],ownerQuery)
personalCase('recovery credential mismatch',[kitOp,await sign({...recover,enrollment:'99'.repeat(32)},20,b,personal.genesis)],ownerQuery)
personalCase('recovery stays active after use',[kitOp,recoveredOp],{kind:'grant',generation:recoveredGeneration})
personalCase('recovered manager disables credential',[kitOp,recoveredOp,await sign({action:'setRecovery',epoch:recoveredGeneration,nonce:'aa'.repeat(16),key:null},30,c,personal.genesis)],ownerQuery)
personalCase('linked device',[kitOp,recoveredOp,linkedOp],linkQuery)
personalCase('linked device audience confined',[kitOp,recoveredOp,linkedOp],{...linkQuery,target:personal.logId})
personalCase('linked device follows parent revocation',[kitOp,recoveredOp,linkedOp,await sign({action:'revoke',epoch:recoveredGeneration,generation:recoveredGeneration},40,c,personal.genesis)],linkQuery)
personalCase('recovered manager replaces lost controller',[kitOp,recoveredOp,linkedOp,await sign({action:'retireController',epoch:recoveredGeneration,device:a.publicKey},40,c,personal.genesis)],{kind:'controllers'})
const results=[]
for(const entry of cases) {
  const caseGenesis=entry.genesis??genesis,caseSource=entry.genesis?personal.logId:source
  const query=entry.query??{kind:'authorized' as const,generation,publicKey:c.publicKey,wrapKey:issue.grant.wrapKey,target:source,capability:'member'}
  const view=replayAuthority(caseGenesis,entry.ops).view,value=queryAuthority(view,caseSource,query)
  const kernel=new TopicKernel({genesis:caseGenesis,cas})
  try {await kernel.materialize([...entry.ops].reverse());if(JSON.stringify(kernel.topic('$authority'))!==JSON.stringify(view))throw new Error('kernel mismatch: '+entry.name)} finally{kernel.dispose()}
  const program=authorityQueryProgram(query)
  // Native query descriptors can disclose objects; the snapshot branch checks all
  // state fields independently when the scalar query language cannot emit them.
  const scalar=value===null || typeof value!=='object'
  const salt=Array.from({length:32},()=>91)
  const eligible=new Set(view.coverage)
  const witness={mode:'project',genesis:[...encodeLogGenesis(caseGenesis)],batches:[{salt:Array.from({length:32},()=>73),operations:entry.ops.filter(op=>eligible.has(Array.from(op.opId,b=>b.toString(16).padStart(2,'0')).join(''))).map(op=>({core:[...op.signed.coreBytes],signature:[]}))}],program:JSON.stringify(scalar?program:{...program,output:{kind:'snapshot'}}),snapshot_salt:scalar?[]:salt}
  results.push({name:entry.name,witness,value:scalar?value:{commitment:sequenceSnapshotCommitment({source:caseSource,coverage:view.coverage,state:view as unknown as JsonValue,salt:new Uint8Array(salt)})}})
}
const dir=new URL('../proofs/sequence/fixtures/',import.meta.url)
await mkdir(dir,{recursive:true})
await writeFile(new URL('authority-differential.json',dir),JSON.stringify(results)+'\n')
// Receipt inputs are inputs to a separately produced, hash-pinned proof bundle. Regenerating
// the differential cases must never overwrite that bundle with newly signed operations.
const receiptOutput = process.env.CHRONOLOG_SEQUENCE_RECEIPT_INPUTS
if (!receiptOutput) {
  console.log(`Checked ${results.length} independent native-kernel histories.`)
  process.exit(0)
}
const receiptDir = new URL('./', (await import('node:url')).pathToFileURL((await import('node:path')).resolve(receiptOutput) + '/'))
await mkdir(receiptDir,{recursive:true})
// An independent one-controller receipt fixture keeps desktop CPU qualification small.
const one=await createLogGenesis({creator:{publicKey:a.publicKey},privateLog:false,authority:{format:'chronolog-authority/v1',controllers:[a.publicKey],threshold:1}})
const oneCommand={...issue},oneGeneration=authorityCommandId(one.logId,oneCommand)
const signed=await signOperationCore({version:1,logId:genesisLogId(one.genesis),author:hexToBytes(a.publicKey),operationId:'authority-fixture',authorTimestampMs:1n,nonce:new Uint8Array(16).fill(1),visibility:'public',updates:[{topic:'$authority',input:{action:'endorse',command:oneCommand} as unknown as JsonValue}]},a.privateKey)
const query:AuthorityQuery={kind:'authorized',generation:oneGeneration,publicKey:c.publicKey,wrapKey:issue.grant.wrapKey,target:one.logId,capability:'member'}
const auth={mode:'authenticate',genesis:[...one.genesisBytes],batches:[{salt:Array.from({length:32},()=>73),operations:[{core:[...signed.coreBytes],signature:[...signed.signature]}]}],program:'',snapshot_salt:[] as number[]}
await writeFile(new URL('authority-authenticate.json',receiptDir),JSON.stringify(auth)+'\n')
await writeFile(new URL('authority-expected-state.json',receiptDir),JSON.stringify(replayAuthority(one.genesis,[await verifySignedOperation(signed)]).view)+'\n')
const projection={...auth,mode:'project',batches:auth.batches.map(b=>({...b,operations:b.operations.map(o=>({...o,signature:[]}))})),program:JSON.stringify(authorityQueryProgram(query))}
await writeFile(new URL('authority-authorization.json',receiptDir),JSON.stringify(projection)+'\n')
await writeFile(new URL('authority-snapshot.json',receiptDir),JSON.stringify({...projection,program:JSON.stringify({...authorityQueryProgram(query),output:{kind:'snapshot'}}),snapshot_salt:Array.from({length:32},()=>91)})+'\n')
console.log(`Checked ${results.length} independent native-kernel histories; authority receipt generation ${oneGeneration}.`)
