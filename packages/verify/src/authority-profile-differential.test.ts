import {readFile} from 'node:fs/promises'
import {expect,it} from 'vitest'
import {bytesToHex,decodeLogGenesis,decodeOperationCore,genesisLogId,operationIdDigest,queryAuthority,replayAuthority,type JsonValue,type AuthorityQuery} from '@chronolog/protocol'
import {ContentAddressedStore,MemoryBytesStore} from '@chronolog/records'
import {TopicKernel,sequenceSnapshotCommitment} from '@chronolog/materializer'

it('keeps the native kernel and Rust authority vectors bound to the same complete operation sequences',async()=>{
  const cases=JSON.parse(await readFile(new URL('../../../proofs/sequence/fixtures/authority-differential.json',import.meta.url),'utf8')) as Array<{name:string;value:JsonValue;witness:{genesis:number[];batches:{operations:{core:number[]}[]}[];program:string;snapshot_salt:number[]}}>
  const names=cases.map(entry=>entry.name)
  expect(new Set(names).size).toBe(cases.length)
  expect(names).toEqual(expect.arrayContaining(['empty','quorum','same retry handle independent revocation',
    'rotation carry','conflicting successors','wrong audience','grouped grant','partial group retirement',
    'group retirement','group retirement snapshot','retirement before grant','recovered Home owner',
    'recovered controller snapshot','linked device','linked device follows parent revocation','recovered manager replaces lost controller']))
  for(const entry of cases) {
    const w=entry.witness,genesis=decodeLogGenesis(Uint8Array.from(w.genesis)),source=bytesToHex(genesisLogId(genesis))
    // These are computation-stage fixtures: authentication is independently tested
    // against original signatures in the proof and representative qualification.
    const inputs=w.batches.flatMap(b=>b.operations).map(op=>{const core=decodeOperationCore(Uint8Array.from(op.core));return {core,opId:operationIdDigest(core)}})
    const view=replayAuthority(genesis,inputs).view
    const program=JSON.parse(w.program) as {profile:{query:AuthorityQuery};output:{kind:string}}
    const result=program.output.kind==='snapshot'?{commitment:sequenceSnapshotCommitment({source,coverage:view.coverage,state:view as unknown as JsonValue,salt:Uint8Array.from(w.snapshot_salt)})}:queryAuthority(view,source,program.profile.query)
    expect(result,entry.name).toEqual(entry.value)
    const kernel=new TopicKernel({genesis,cas:new ContentAddressedStore({store:new MemoryBytesStore()})})
    try {await kernel.materialize([...inputs].reverse());expect(kernel.topic('$authority'),entry.name).toEqual(view)}finally{kernel.dispose()}
  }
})
