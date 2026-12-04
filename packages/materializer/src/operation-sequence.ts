import {bytesToHex,canonicalJson,compareOperationOrder,decodeLogGenesis,decodeOperationCore,decodeSignedOperation,encodeLogGenesis,encodeSignedOperation,genesisLogId,operationIdDigest,verifySignedOperation,type JsonValue,type LogGenesis,type SignedOperation} from '@chronolog/protocol'
import {casRef,parseCasRef,type ContentAddressedStore} from '@chronolog/records'
import {MissingDependencyError,SIGNATURE_VERIFY_FUEL} from './quickjs-sandbox.js'
import {type FuelMeter,hostBytesFuel} from './wasm-sandbox.js'
import {replayHistoryResourceHashes} from './history.js'

export const OPERATION_SEQUENCE_PAGE_OPERATIONS=64
export const OPERATION_SEQUENCE_MAX_OPERATIONS=1_000_000
export const OPERATION_SEQUENCE_MAX_ENTRY_BYTES=4*1024*1024
const MAX_HEADER_BYTES=16384,REF=/^cas:sha256-[0-9a-f]{64}$/u
export interface OperationSequenceRoot {readonly format:'chronolog-operation-sequence/v1';readonly source:string;readonly genesisRef:string;readonly head:string|null;readonly count:number}
export interface OperationSequencePage {readonly format:'chronolog-operation-page/v1';readonly source:string;readonly genesisRef:string;readonly previous:string|null;readonly start:number;readonly operations:readonly string[]}
export type OperationSequenceEntry=Awaited<ReturnType<typeof verifySignedOperation>>&{readonly signed:SignedOperation}
function exact(value:unknown,keys:readonly string[]):Record<string,unknown>{
  if(!value || typeof value!=='object' || Array.isArray(value) || Object.keys(value).length!==keys.length || keys.some(k=>!Object.hasOwn(value,k)))throw new Error('OPERATION_SEQUENCE_INVALID')
  return value as Record<string,unknown>
}
function sameLinks(actual:readonly string[],refs:readonly string[]):boolean{const expected=[...new Set(refs.map(parseCasRef))].sort();return actual.length===expected.length && actual.every((v,i)=>v===expected[i])}
/** Genesis-pinned modules/packages and initial content remain reachable from the
 * signed-sequence root, just as resources named by each original operation do. */
function genesisResourceHashes(genesis:LogGenesis):readonly string[]{
  const hashes=new Set<string>()
  const scan=(value:unknown):void=>{
    if(typeof value==='string'&&REF.test(value))hashes.add(parseCasRef(value))
    else if(Array.isArray(value))for(const child of value)scan(child)
    else if(value!==null&&typeof value==='object'&&!(value instanceof Uint8Array))for(const child of Object.values(value))scan(child)
  }
  scan(genesis);return [...hashes].sort()
}
export async function readOperationSequenceNode(cas:ContentAddressedStore,ref:string,maximum:number,fuel:FuelMeter){
  const hash=parseCasRef(ref),node=await cas.get(hash,'public')
  if(node===null)throw new MissingDependencyError(hash,'cas')
  if(node.bytes.length>maximum)throw new Error('OPERATION_SEQUENCE_NODE_LIMIT')
  fuel.charge(hostBytesFuel(node.bytes.length));return node
}
export async function readOperationSequenceRoot(cas:ContentAddressedStore,ref:string,fuel:FuelMeter):Promise<OperationSequenceRoot>{
  const n=await readOperationSequenceNode(cas,ref,MAX_HEADER_BYTES,fuel),v=exact(JSON.parse(new TextDecoder().decode(n.bytes)),['format','source','genesisRef','head','count'])
  if(v.format!=='chronolog-operation-sequence/v1' || typeof v.source!=='string' || !/^[0-9a-f]{64}$/u.test(v.source) || typeof v.genesisRef!=='string' || !REF.test(v.genesisRef) ||
    (v.head!==null && (typeof v.head!=='string' || !REF.test(v.head))) || typeof v.count!=='number' || !Number.isSafeInteger(v.count) || v.count<0 || v.count>OPERATION_SEQUENCE_MAX_OPERATIONS || (v.count===0)!==(v.head===null) ||
    !sameLinks(n.links,[v.genesisRef,...v.head===null?[]:[v.head]]) || canonicalJson(v as JsonValue)!==new TextDecoder().decode(n.bytes))throw new Error('OPERATION_SEQUENCE_INVALID')
  return v as unknown as OperationSequenceRoot
}
export async function readOperationSequenceGenesis(cas:ContentAddressedStore,root:OperationSequenceRoot,fuel:FuelMeter):Promise<LogGenesis>{
  const n=await readOperationSequenceNode(cas,root.genesisRef,OPERATION_SEQUENCE_MAX_ENTRY_BYTES,fuel)
  const genesis=decodeLogGenesis(n.bytes),links=genesisResourceHashes(genesis)
  if(n.links.length!==links.length||n.links.some((v,i)=>v!==links[i]))throw new Error('OPERATION_SEQUENCE_RESOURCES')
  if(bytesToHex(genesisLogId(genesis))!==root.source)throw new Error('OBSERVATION_SOURCE_MISMATCH')
  return genesis
}
export async function readOperationSequencePage(cas:ContentAddressedStore,ref:string,expected:{readonly source:string;readonly genesisRef:string;readonly end:number;readonly tail:boolean},fuel:FuelMeter):Promise<OperationSequencePage>{
  const n=await readOperationSequenceNode(cas,ref,MAX_HEADER_BYTES,fuel),v=exact(JSON.parse(new TextDecoder().decode(n.bytes)),['format','source','genesisRef','previous','start','operations'])
  if(v.format!=='chronolog-operation-page/v1' || v.source!==expected.source || v.genesisRef!==expected.genesisRef ||
    (v.previous!==null && (typeof v.previous!=='string' || !REF.test(v.previous))) || typeof v.start!=='number' || !Number.isSafeInteger(v.start) || v.start<0 || v.start%OPERATION_SEQUENCE_PAGE_OPERATIONS!==0 ||
    !Array.isArray(v.operations) || !v.operations.length || v.operations.length>OPERATION_SEQUENCE_PAGE_OPERATIONS || v.operations.some(x=>typeof x!=='string'||!REF.test(x)) || v.start+v.operations.length!==expected.end ||
    (v.start===0)!==(v.previous===null) || (!expected.tail && v.operations.length!==OPERATION_SEQUENCE_PAGE_OPERATIONS) ||
    !sameLinks(n.links,[...v.operations as string[],...v.previous===null?[]:[v.previous]]) || canonicalJson(v as JsonValue)!==new TextDecoder().decode(n.bytes))throw new Error('OPERATION_SEQUENCE_INVALID')
  return v as unknown as OperationSequencePage
}
export function compareOperationSequenceEntries(a:OperationSequenceEntry,b:OperationSequenceEntry):number{return compareOperationOrder({...a.core,opId:a.opId},{...b.core,opId:b.opId})}

/** Hash identity and valid signature are deliberately distinct from source acceptance. */
export async function readOperationSequenceEntry(cas:ContentAddressedStore,ref:string,fuel:FuelMeter,maxBytes=OPERATION_SEQUENCE_MAX_ENTRY_BYTES):Promise<OperationSequenceEntry>{
  const node=await readOperationSequenceNode(cas,ref,Math.min(maxBytes,OPERATION_SEQUENCE_MAX_ENTRY_BYTES),fuel)
  return authenticateOperationSequenceNode(node,fuel)
}
export async function authenticateOperationSequenceNode(node:{readonly bytes:Uint8Array;readonly links:readonly string[]},fuel:FuelMeter):Promise<OperationSequenceEntry>{
  const entry=await authenticateOperationSequenceBytes(node.bytes,fuel),expected=replayHistoryResourceHashes([entry.core])
  if(node.links.length!==expected.length || node.links.some((v,i)=>v!==expected[i]))throw new Error('OPERATION_SEQUENCE_RESOURCES')
  return entry
}
export async function authenticateOperationSequenceBytes(bytes:Uint8Array,fuel:FuelMeter):Promise<OperationSequenceEntry>{
  if(bytes.length>OPERATION_SEQUENCE_MAX_ENTRY_BYTES)throw new Error('OPERATION_SEQUENCE_NODE_LIMIT')
  fuel.charge(SIGNATURE_VERIFY_FUEL)
  const signed=decodeSignedOperation(bytes)
  return {...await verifySignedOperation(signed),signed}
}

/** Packing canonical pages confers no legitimacy: receivers authenticate every
 * new operation and apply their independently selected source execution profile. */
export async function putOperationSequence(cas:ContentAddressedStore,genesis:LogGenesis,operations:readonly SignedOperation[]):Promise<{historyRef:string;genesisRef:string;count:number}>{
  if(operations.length>OPERATION_SEQUENCE_MAX_OPERATIONS)throw new Error('OPERATION_SEQUENCE_CAPACITY')
  const genesisRef=casRef(await cas.put(encodeLogGenesis(genesis),genesisResourceHashes(genesis),'public')),source=bytesToHex(genesisLogId(genesis))
  const entries=operations.map(signed=>({core:decodeOperationCore(signed.coreBytes),opId:operationIdDigest(signed.coreBytes),signed})).sort(compareOperationSequenceEntries)
  let head:string|null=null
  for(let start=0;start<entries.length;start+=OPERATION_SEQUENCE_PAGE_OPERATIONS){
    const refs:string[]=[]
    for(const entry of entries.slice(start,start+OPERATION_SEQUENCE_PAGE_OPERATIONS)){
      const bytes=encodeSignedOperation(entry.signed);if(bytes.length>OPERATION_SEQUENCE_MAX_ENTRY_BYTES)throw new Error('OPERATION_SEQUENCE_NODE_LIMIT')
      refs.push(casRef(await cas.put(bytes,replayHistoryResourceHashes([entry.core]),'public')))
    }
    const page:OperationSequencePage={format:'chronolog-operation-page/v1',source,genesisRef,previous:head,start,operations:refs}
    head=casRef(await cas.put(new TextEncoder().encode(canonicalJson(page as unknown as JsonValue)),[...refs,...head===null?[]:[head]].map(parseCasRef),'public'))
  }
  const value:OperationSequenceRoot={format:'chronolog-operation-sequence/v1',source,genesisRef,head,count:entries.length}
  return {historyRef:casRef(await cas.put(new TextEncoder().encode(canonicalJson(value as unknown as JsonValue)),[genesisRef,...head===null?[]:[head]].map(parseCasRef),'public')),genesisRef,count:entries.length}
}
